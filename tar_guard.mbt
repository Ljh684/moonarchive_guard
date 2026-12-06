///|
fn tar_malformed(detail : String) -> Report {
  {
    format: "tar",
    entry_count: 0,
    total_compressed_bytes: 0L,
    total_uncompressed_bytes: 0L,
    entries: [],
    findings: [
      finding("TAR_MALFORMED", Blocking, "", detail),
    ],
    extraction_plan: [],
  }
}

///|
fn tar_zero_block(data : Bytes, offset : Int) -> Bool {
  for index in 0..<512 {
    if data[offset + index] != b'\x00' {
      return false
    }
  }
  true
}

///|
fn tar_text(data : Bytes, offset : Int, length : Int) -> Bytes {
  let mut end = offset
  let limit = offset + length
  while end < limit && data[end] != b'\x00' {
    end = end + 1
  }
  data[offset:end].to_owned()
}

///|
fn tar_decode_text(
  data : Bytes,
  offset : Int,
  length : Int,
  findings : Array[Finding],
  code : String
) -> String {
  let value = tar_text(data, offset, length)
  @utf8.decode(value[:]) catch {
    _ => {
      let ascii = StringBuilder()
      for byte_value in value {
        if byte_value.to_int() < 0x80 {
          ascii.write_char(byte_value.to_char())
        } else {
          ascii.write_char('?')
        }
      }
      let decoded = ascii.to_string()
      findings.push(
        finding(
          code,
          Warning,
          decoded,
          "TAR text is not valid UTF-8 and was approximated.",
        ),
      )
      decoded
    }
  }
}

///|
fn tar_parse_octal(data : Bytes, offset : Int, length : Int) -> Int64? {
  let limit = offset + length
  let mut index = offset
  while index < limit && (data[index] == b'\x00' || data[index] == b' ') {
    index = index + 1
  }
  if index < limit && (data[index].to_int() & 0x80) != 0 {
    return None
  }
  let mut value = 0L
  let mut seen = false
  while index < limit {
    let digit = data[index].to_int()
    if digit == 0 || digit == 32 {
      break
    }
    if digit < 48 || digit > 55 {
      return None
    }
    value = value * 8L + (digit - 48).to_int64()
    seen = true
    index = index + 1
  }
  if seen { Some(value) } else { Some(0L) }
}

///|
fn tar_checksum(data : Bytes, offset : Int) -> Int {
  let mut value = 0
  for index in 0..<512 {
    if index >= 148 && index < 156 {
      value = value + 32
    } else {
      value = value + data[offset + index].to_int()
    }
  }
  value
}

///|
fn tar_parse_decimal(data : Bytes, start : Int, stop : Int) -> Int? {
  if start >= stop {
    return None
  }
  let mut value = 0
  for index in start..<stop {
    let digit = data[index].to_int()
    if digit < 48 || digit > 57 {
      return None
    }
    value = value * 10 + (digit - 48)
  }
  Some(value)
}

///|
fn parse_pax_records(
  data : Bytes,
  offset : Int,
  size : Int64,
  findings : Array[Finding]
) -> Map[String, String]? {
  let payload = match read_bytes(data, offset, size.to_int()) {
    Some(value) => value
    None => {
      findings.push(
        finding(
          "TAR_PAX_TRUNCATED",
          Blocking,
          "",
          "PAX metadata payload extends beyond the archive.",
        ),
      )
      return None
    }
  }
  let records : Map[String, String] = Map([])
  let mut cursor = 0
  let length = payload.length()
  while cursor < length {
    let record_start = cursor
    let mut separator = cursor
    while separator < length && payload[separator] != b' ' {
      separator = separator + 1
    }
    let record_length = match tar_parse_decimal(payload, cursor, separator) {
      Some(value) if value > 0 => value
      _ => {
        findings.push(
          finding(
            "TAR_PAX_INVALID",
            Blocking,
            "",
            "PAX record has an invalid length prefix.",
          ),
        )
        return None
      }
    }
    let record_end = record_start + record_length
    if record_end > length || record_end <= separator + 2 ||
      payload[record_end - 1] != b'\n' {
      findings.push(
        finding(
          "TAR_PAX_INVALID",
          Blocking,
          "",
          "PAX record is truncated or missing its newline.",
        ),
      )
      return None
    }
    let content = payload[separator + 1:record_end - 1]
    let text = @utf8.decode(content) catch {
      _ => {
        findings.push(
          finding(
            "TAR_PAX_ENCODING",
            Blocking,
            "",
            "PAX metadata is not valid UTF-8.",
          ),
        )
        return None
      }
    }
    match text.split_once("=") {
      Some((key, value)) => records.set(key.to_owned(), value.to_owned())
      None => {
        findings.push(
          finding(
            "TAR_PAX_INVALID",
            Blocking,
            "",
            "PAX record is missing '='.",
          ),
        )
        return None
      }
    }
    cursor = record_end
  }
  Some(records)
}

///|
fn tar_link_target_unsafe(target : String) -> Bool {
  if target == "" {
    return false
  }
  if prefix(target, "/") || ascii_drive_prefix(target) ||
    target.contains_char('\\') {
    return true
  }
  target.split("/").any(part => part == "..")
}

///|
fn validate_tar_link(
  target : String,
  is_symlink : Bool,
  is_hardlink : Bool,
  limits : Limits,
  findings : Array[Finding],
  path : String
) -> Unit {
  if is_symlink {
    if !limits.allow_symlinks {
      findings.push(
        finding(
          "TAR_SYMLINK_BLOCKED",
          Blocking,
          path,
          "TAR symbolic links are disabled by policy.",
        ),
      )
    }
    if target == "" {
      findings.push(
        finding(
          "TAR_LINK_TARGET_EMPTY",
          Blocking,
          path,
          "Symbolic link has no target.",
        ),
      )
    }
  }
  if is_hardlink {
    if !limits.allow_hardlinks {
      findings.push(
        finding(
          "TAR_HARDLINK_BLOCKED",
          Blocking,
          path,
          "TAR hard links are disabled by policy.",
        ),
      )
    }
    if target == "" {
      findings.push(
        finding(
          "TAR_LINK_TARGET_EMPTY",
          Blocking,
          path,
          "Hard link has no target.",
        ),
      )
    }
  }
  if (is_symlink || is_hardlink) && tar_link_target_unsafe(target) {
    findings.push(
      finding(
        "TAR_LINK_TARGET_UNSAFE",
        Blocking,
        path,
        "Link target is absolute, uses backslashes, or escapes the archive root.",
      ),
    )
  }
}

///|
fn tar_kind(type_flag : Int) -> String {
  match type_flag {
    0 | 48 => "file"
    49 => "hardlink"
    50 => "symlink"
    53 => "directory"
    _ => "special"
  }
}

///|
/// Inspect an uncompressed USTAR/PAX/GNU TAR archive without extracting it.
pub fn inspect_tar(data : Bytes, limits? : Limits = Limits::default()) -> Report {
  if data.length() < 1024 {
    return tar_malformed("TAR data is shorter than one header and end marker.")
  }
  let findings : Array[Finding] = []
  let entries : Array[Entry] = []
  let exact_paths : Map[String, String] = Map([])
  let folded_paths : Map[String, String] = Map([])
  let pending_pax : Map[String, String] = Map([])
  let mut pending_long_name = ""
  let mut pending_long_link = ""
  let mut offset = 0
  let mut records = 0
  let mut total = 0L
  let mut ended = false
  let mut limit_reported = false

  while offset + 512 <= data.length() {
    if tar_zero_block(data, offset) {
      ended = true
      break
    }
    if records >= limits.max_entries {
      if !limit_reported {
        findings.push(
          finding(
            "TOO_MANY_ENTRIES",
            Blocking,
            "",
            "TAR contains more records than the configured limit.",
          ),
        )
        limit_reported = true
      }
      break
    }
    let stored_checksum = match tar_parse_octal(data, offset + 148, 8) {
      Some(value) => value.to_int()
      None => return tar_malformed("TAR header checksum is not octal.")
    }
    if tar_checksum(data, offset) != stored_checksum {
      findings.push(
        finding(
          "TAR_CHECKSUM_MISMATCH",
          Blocking,
          "",
          "TAR header checksum does not match the header bytes.",
        ),
      )
      break
    }
    let size = match tar_parse_octal(data, offset + 124, 12) {
      Some(value) if value >= 0L => value
      _ => {
        findings.push(
          finding(
            "TAR_SIZE_UNSUPPORTED",
            Blocking,
            "",
            "TAR uses a negative or base-256 size encoding.",
          ),
        )
        break
      }
    }
    let payload_offset = offset + 512
    let payload_end = payload_offset.to_int64() + size
    let padded_size = ((size + 511L) / 512L) * 512L
    let next_offset = payload_offset.to_int64() + padded_size
    if payload_end > data.length().to_int64() ||
      next_offset > data.length().to_int64() {
      findings.push(
        finding(
          "TAR_TRUNCATED",
          Blocking,
          "",
          "TAR entry payload extends beyond the archive.",
        ),
      )
      break
    }
    total = total + size
    records = records + 1
    let type_flag = data[offset + 156].to_int()

    if type_flag == 120 {
      match parse_pax_records(data, payload_offset, size, findings) {
        Some(records) => records.each((key, value) => pending_pax.set(key, value))
        None => break
      }
      offset = next_offset.to_int()
      continue
    } else if type_flag == 76 {
      pending_long_name = tar_decode_text(
        data,
        payload_offset,
        size.to_int(),
        findings,
        "TAR_PATH_ENCODING",
      )
      offset = next_offset.to_int()
      continue
    } else if type_flag == 75 {
      pending_long_link = tar_decode_text(
        data,
        payload_offset,
        size.to_int(),
        findings,
        "TAR_LINK_ENCODING",
      )
      offset = next_offset.to_int()
      continue
    } else if type_flag == 103 {
      findings.push(
        finding(
          "TAR_GLOBAL_PAX_UNSUPPORTED",
          Blocking,
          "",
          "Global PAX headers are not accepted by this version.",
        ),
      )
      offset = next_offset.to_int()
      continue
    }

    let header_name = tar_decode_text(
      data,
      offset,
      100,
      findings,
      "TAR_PATH_ENCODING",
    )
    let header_prefix = tar_decode_text(
      data,
      offset + 345,
      155,
      findings,
      "TAR_PATH_ENCODING",
    )
    let base_name = if header_prefix == "" {
      header_name
    } else {
      header_prefix + "/" + header_name
    }
    let pax_name = pending_pax.get("path").unwrap_or("")
    let effective_name = if pending_long_name != "" {
      pending_long_name
    } else if pax_name != "" {
      pax_name
    } else {
      base_name
    }
    let header_link = tar_decode_text(
      data,
      offset + 157,
      100,
      findings,
      "TAR_LINK_ENCODING",
    )
    let pax_link = pending_pax.get("linkpath").unwrap_or("")
    let effective_link = if pending_long_link != "" {
      pending_long_link
    } else if pax_link != "" {
      pax_link
    } else {
      header_link
    }
    if pending_pax.get("size") != None {
      findings.push(
        finding(
          "TAR_PAX_SIZE_UNSUPPORTED",
          Blocking,
          effective_name,
          "PAX size overrides are not accepted by this version.",
        ),
      )
    }
    let is_directory = type_flag == 53
    let is_symlink = type_flag == 50
    let is_hardlink = type_flag == 49
    validate_tar_link(
      effective_link,
      is_symlink,
      is_hardlink,
      limits,
      findings,
      effective_name,
    )
    if type_flag == 51 || type_flag == 52 || type_flag == 54 ||
      type_flag == 55 || type_flag == 83 {
      findings.push(
        finding(
          "TAR_SPECIAL_FILE",
          Blocking,
          effective_name,
          "TAR contains a device, FIFO, sparse, or other special entry.",
        ),
      )
    } else if type_flag != 0 && type_flag != 48 && type_flag != 49 &&
      type_flag != 50 && type_flag != 53 {
      findings.push(
        finding(
          "TAR_TYPE_UNSUPPORTED",
          Blocking,
          effective_name,
          "Unsupported TAR entry type.",
        ),
      )
    }
    let normalized_path = match normalize_and_validate_path(
      effective_name,
      is_directory,
      false,
      limits,
      findings,
    ) {
      Some(value) => value
      None => ""
    }
    let entry = {
      name: effective_name,
      normalized_path,
      compressed_size: size,
      uncompressed_size: size,
      compression_method: 0,
      flags: 0,
      unix_mode: 0,
      crc32: 0L,
      is_directory,
      is_symlink,
      kind: tar_kind(type_flag),
      link_target: effective_link,
      local_header_offset: offset.to_int64(),
    }
    check_entry_limits(entry, limits, findings)
    check_nested_and_executable(normalized_path, limits, findings)
    register_normalized_path(
      entry.name,
      entry.normalized_path,
      exact_paths,
      folded_paths,
      findings,
    )
    entries.push(entry)
    pending_pax.clear()
    pending_long_name = ""
    pending_long_link = ""
    offset = next_offset.to_int()
  }

  if !ended {
    findings.push(
      finding(
        "TAR_END_MARKER_MISSING",
        Warning,
        "",
        "TAR end-of-archive zero block was not found.",
      ),
    )
  }
  if pending_pax.length() != 0 || pending_long_name != "" ||
    pending_long_link != "" {
    findings.push(
      finding(
        "TAR_METADATA_DANGLING",
        Blocking,
        "",
        "TAR extension metadata is not followed by an entry.",
      ),
    )
  }
  if total > limits.max_uncompressed_bytes {
    findings.push(
      finding(
        "ARCHIVE_TOO_LARGE",
        Blocking,
        "",
        "Aggregate TAR payload size exceeds the configured archive limit.",
      ),
    )
  }
  let plan = entries
    .filter(entry => entry.normalized_path != "" && !entry.is_symlink &&
      entry.kind != "hardlink")
    .map(entry => entry.normalized_path)
  {
    format: "tar",
    entry_count: entries.length(),
    total_compressed_bytes: total,
    total_uncompressed_bytes: total,
    entries,
    findings,
    extraction_plan: plan,
  }
}
