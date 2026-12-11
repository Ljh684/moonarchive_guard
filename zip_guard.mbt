///|
fn malformed(detail : String) -> Report {
  zip_blocked([
    finding("ZIP_MALFORMED", Blocking, "", detail),
  ])
}

///|
fn zip_blocked(findings : Array[Finding]) -> Report {
  {
    format: "zip",
    entry_count: 0,
    total_compressed_bytes: 0L,
    total_uncompressed_bytes: 0L,
    entries: [],
    findings,
    extraction_plan: [],
  }
}

///|
fn data_byte(data : Bytes, offset : Int) -> Int {
  data[offset].to_int()
}

///|
fn read_u16(data : Bytes, offset : Int) -> Int? {
  if offset < 0 || offset + 2 > data.length() {
    None
  } else {
    Some(data_byte(data, offset) | (data_byte(data, offset + 1) << 8))
  }
}

///|
fn read_u32(data : Bytes, offset : Int) -> Int64? {
  if offset < 0 || offset + 4 > data.length() {
    None
  } else {
    let value = data_byte(data, offset).to_int64() |
      (data_byte(data, offset + 1).to_int64() << 8) |
      (data_byte(data, offset + 2).to_int64() << 16) |
      (data_byte(data, offset + 3).to_int64() << 24)
    Some(value)
  }
}

///|
fn read_u64(data : Bytes, offset : Int) -> Int64? {
  if offset < 0 || offset + 8 > data.length() ||
    data_byte(data, offset + 7) >= 0x80 {
    None
  } else {
    let mut value = 0L
    for index in 0..<8 {
      value = value | (data_byte(data, offset + index).to_int64() << (index * 8))
    }
    Some(value)
  }
}

///|
priv struct Zip64ExtraValues {
  uncompressed_size : Int64?
  compressed_size : Int64?
  local_header_offset : Int64?
  disk_start : Int?
}

///|
fn find_zip64_extra(
  data : Bytes,
  offset : Int,
  length : Int,
  need_uncompressed : Bool,
  need_compressed : Bool,
  need_local_offset : Bool,
  need_disk : Bool
) -> Zip64ExtraValues? {
  if offset < 0 || length < 0 || offset + length > data.length() {
    return None
  }
  let end = offset + length
  let mut cursor = offset
  while cursor + 4 <= end {
    let header_id = read_u16(data, cursor).unwrap_or(-1)
    let field_size = read_u16(data, cursor + 2).unwrap_or(-1)
    if header_id < 0 || field_size < 0 || cursor + 4 + field_size > end {
      return None
    }
    if header_id == 0x0001 {
      let mut value_offset = cursor + 4
      let value_end = value_offset + field_size
      let mut uncompressed_size = None
      let mut compressed_size = None
      let mut local_header_offset = None
      let mut disk_start = None
      if need_uncompressed {
        if value_offset + 8 > value_end {
          return None
        }
        uncompressed_size = read_u64(data, value_offset)
        if uncompressed_size == None {
          return None
        }
        value_offset = value_offset + 8
      }
      if need_compressed {
        if value_offset + 8 > value_end {
          return None
        }
        compressed_size = read_u64(data, value_offset)
        if compressed_size == None {
          return None
        }
        value_offset = value_offset + 8
      }
      if need_local_offset {
        if value_offset + 8 > value_end {
          return None
        }
        local_header_offset = read_u64(data, value_offset)
        if local_header_offset == None {
          return None
        }
        value_offset = value_offset + 8
      }
      if need_disk {
        if value_offset + 4 > value_end {
          return None
        }
        let disk = read_u32(data, value_offset)
        if disk == None {
          return None
        }
        disk_start = Some(disk.unwrap().to_int())
        value_offset = value_offset + 4
      }
      return Some({
        uncompressed_size,
        compressed_size,
        local_header_offset,
        disk_start,
      })
    }
    cursor = cursor + 4 + field_size
  }
  None
}

///|
priv struct ZipDirectoryInfo {
  entry_count : Int64
  central_size : Int64
  central_offset : Int64
  multi_disk : Bool
}

///|
fn parse_zip64_directory(data : Bytes, eocd : Int) -> ZipDirectoryInfo? {
  if eocd < 20 {
    return None
  }
  let locator = eocd - 20
  if read_u32(data, locator) != Some(0x07064B50L) {
    return None
  }
  let locator_disk = read_u32(data, locator + 4).unwrap_or(-1L)
  let total_disks = read_u32(data, locator + 16).unwrap_or(-1L)
  let record_offset = read_u64(data, locator + 8).unwrap_or(-1L)
  if record_offset < 0L || record_offset + 56L > data.length().to_int64() {
    return None
  }
  let offset = record_offset.to_int()
  if read_u32(data, offset) != Some(0x06064B50L) {
    return None
  }
  let record_size = read_u64(data, offset + 4).unwrap_or(-1L)
  if record_size < 44L || record_offset + 12L + record_size >
    data.length().to_int64() {
    return None
  }
  let disk = read_u32(data, offset + 16).unwrap_or(-1L)
  let central_disk = read_u32(data, offset + 20).unwrap_or(-1L)
  let entries_on_disk = read_u64(data, offset + 24).unwrap_or(-1L)
  let entries_total = read_u64(data, offset + 32).unwrap_or(-1L)
  let central_size = read_u64(data, offset + 40).unwrap_or(-1L)
  let central_offset = read_u64(data, offset + 48).unwrap_or(-1L)
  if entries_on_disk < 0L || entries_total < 0L ||
    central_size < 0L || central_offset < 0L {
    return None
  }
  Some({
    entry_count: entries_total,
    central_size,
    central_offset,
    multi_disk: locator_disk != 0L || total_disks != 1L || disk != 0L ||
      central_disk != 0L || entries_on_disk != entries_total,
  })
}

///|
fn parse_zip_directory(data : Bytes, eocd : Int) -> ZipDirectoryInfo? {
  let disk = read_u16(data, eocd + 4).unwrap_or(-1)
  let central_disk = read_u16(data, eocd + 6).unwrap_or(-1)
  let legacy_count = read_u16(data, eocd + 10).unwrap_or(-1)
  let legacy_size = read_u32(data, eocd + 12).unwrap_or(-1L)
  let legacy_offset = read_u32(data, eocd + 16).unwrap_or(-1L)
  if disk < 0 || central_disk < 0 || legacy_count < 0 ||
    legacy_size < 0L || legacy_offset < 0L {
    None
  } else if legacy_count == 0xFFFF || legacy_size == 0xFFFF_FFFFL ||
    legacy_offset == 0xFFFF_FFFFL {
    match parse_zip64_directory(data, eocd) {
      Some(info) => Some({
        ..info,
        multi_disk: info.multi_disk ||
          (disk != 0 && disk != 0xFFFF) ||
          (central_disk != 0 && central_disk != 0xFFFF),
      })
      None => None
    }
  } else {
    Some({
      entry_count: legacy_count.to_int64(),
      central_size: legacy_size,
      central_offset: legacy_offset,
      multi_disk: disk != 0 || central_disk != 0,
    })
  }
}

///|
fn read_bytes(data : Bytes, offset : Int, length : Int) -> Bytes? {
  if offset < 0 || length < 0 || offset + length > data.length() {
    None
  } else {
    Some(data[offset:offset + length].to_owned())
  }
}

///|
fn find_eocd(data : Bytes) -> Int? {
  if data.length() < 22 {
    return None
  }
  let minimum = if data.length() > 65_557 { data.length() - 65_557 } else { 0 }
  let mut index = data.length() - 22
  while index >= minimum {
    match read_u32(data, index) {
      Some(0x06054B50L) => return Some(index)
      _ => ()
    }
    index = index - 1
  }
  None
}

///|
fn check_entry_limits(
  entry : Entry,
  limits : Limits,
  findings : Array[Finding]
) -> Unit {
  if entry.uncompressed_size > limits.max_entry_bytes {
    findings.push(
      finding(
        "ENTRY_TOO_LARGE",
        Blocking,
        entry.name,
        "Uncompressed entry size exceeds the per-entry limit.",
      ),
    )
  }
  if entry.uncompressed_size > 0L && entry.compressed_size > 0L {
    let ratio = entry.uncompressed_size.to_double() /
      entry.compressed_size.to_double()
    if ratio > limits.max_compression_ratio {
      findings.push(
        finding(
          "COMPRESSION_RATIO",
          Blocking,
          entry.name,
          "Compression ratio exceeds the configured anti-bomb limit.",
        ),
      )
    }
  }
}

///|
fn validate_local_header(
  data : Bytes,
  entry : Entry,
  findings : Array[Finding]
) -> Unit {
  let offset = entry.local_header_offset
  if offset < 0L || offset + 30L > data.length().to_int64() {
    findings.push(
      finding(
        "LOCAL_HEADER_RANGE",
        Blocking,
        entry.name,
        "Local header offset points outside the archive.",
      ),
    )
    return
  }
  let local_offset = offset.to_int()
  match read_u32(data, local_offset) {
    Some(0x04034B50L) => ()
    _ => {
      findings.push(
        finding(
          "LOCAL_HEADER_SIGNATURE",
          Blocking,
          entry.name,
          "Central directory points to an invalid local header.",
        ),
      )
      return
    }
  }
  let local_flags = read_u16(data, local_offset + 6).unwrap_or(-1)
  let local_method = read_u16(data, local_offset + 8).unwrap_or(-1)
  let local_compressed = read_u32(data, local_offset + 18).unwrap_or(-1L)
  let local_uncompressed = read_u32(data, local_offset + 22).unwrap_or(-1L)
  let local_name_length = read_u16(data, local_offset + 26).unwrap_or(-1)
  let local_extra_length = read_u16(data, local_offset + 28).unwrap_or(-1)
  if local_flags < 0 || local_method < 0 || local_compressed < 0L ||
    local_uncompressed < 0L || local_name_length < 0 || local_extra_length < 0 {
    findings.push(
      finding(
        "LOCAL_HEADER_TRUNCATED",
        Blocking,
        entry.name,
        "Local header fields are truncated.",
      ),
    )
    return
  }
  if local_flags != entry.flags || local_method != entry.compression_method {
    findings.push(
      finding(
        "LOCAL_HEADER_MISMATCH",
        Blocking,
        entry.name,
        "Local and central headers disagree on flags or compression method.",
      ),
    )
  }
  let local_requires_zip64 = local_compressed == 0xFFFF_FFFFL ||
    local_uncompressed == 0xFFFF_FFFFL
  if local_requires_zip64 {
    let extra_offset = local_offset + 30 + local_name_length
    let zip64 = find_zip64_extra(
      data,
      extra_offset,
      local_extra_length,
      local_uncompressed == 0xFFFF_FFFFL,
      local_compressed == 0xFFFF_FFFFL,
      false,
      false,
    )
    match zip64 {
      Some(values) => {
        let actual_compressed = if local_compressed == 0xFFFF_FFFFL {
          values.compressed_size.unwrap_or(-1L)
        } else {
          local_compressed
        }
        let actual_uncompressed = if local_uncompressed == 0xFFFF_FFFFL {
          values.uncompressed_size.unwrap_or(-1L)
        } else {
          local_uncompressed
        }
        if actual_compressed != entry.compressed_size ||
          actual_uncompressed != entry.uncompressed_size {
          findings.push(
            finding(
              "LOCAL_SIZE_MISMATCH",
              Blocking,
              entry.name,
              "Local and central headers disagree on compressed or uncompressed size.",
            ),
          )
        }
      }
      None => findings.push(
        finding(
          "LOCAL_ZIP64_EXTRA_MISSING",
          Blocking,
          entry.name,
          "Local header requires a valid ZIP64 extended-size field.",
        ),
      )
    }
  } else if local_compressed != entry.compressed_size ||
    local_uncompressed != entry.uncompressed_size {
    findings.push(
      finding(
        "LOCAL_SIZE_MISMATCH",
        Blocking,
        entry.name,
        "Local and central headers disagree on compressed or uncompressed size.",
      ),
    )
  }
  let local_name_bytes = read_bytes(data, local_offset + 30, local_name_length)
  let local_name_matches = match local_name_bytes {
    Some(value) => (@utf8.decode(value[:]) catch { _ => "" }) == entry.name
    None => false
  }
  if !local_name_matches {
    findings.push(
      finding(
        "LOCAL_NAME_MISMATCH",
        Blocking,
        entry.name,
        "Local and central filenames differ.",
      ),
    )
  }
  let payload_offset = local_offset + 30 + local_name_length + local_extra_length
  let payload_end = payload_offset.to_int64() + entry.compressed_size
  if payload_end > data.length().to_int64() {
    findings.push(
      finding(
        "PAYLOAD_RANGE",
        Blocking,
        entry.name,
        "Compressed payload extends beyond the archive.",
      ),
    )
  }
}

///|
fn inspect_zip_entry(
  data : Bytes,
  offset : Int,
  limits : Limits,
  findings : Array[Finding]
) -> Entry? {
  match read_u32(data, offset) {
    Some(0x02014B50L) => ()
    _ => return None
  }
  let flags = read_u16(data, offset + 8).unwrap_or(-1)
  let compression_method = read_u16(data, offset + 10).unwrap_or(-1)
  let crc32 = read_u32(data, offset + 16).unwrap_or(-1L)
  let raw_compressed_size = read_u32(data, offset + 20).unwrap_or(-1L)
  let raw_uncompressed_size = read_u32(data, offset + 24).unwrap_or(-1L)
  let name_length = read_u16(data, offset + 28).unwrap_or(-1)
  let extra_length = read_u16(data, offset + 30).unwrap_or(-1)
  let comment_length = read_u16(data, offset + 32).unwrap_or(-1)
  let raw_disk_start = read_u16(data, offset + 34).unwrap_or(-1)
  let external_attributes = read_u32(data, offset + 38).unwrap_or(0L)
  let raw_local_header_offset = read_u32(data, offset + 42).unwrap_or(-1L)
  if flags < 0 || compression_method < 0 || crc32 < 0L ||
    raw_compressed_size < 0L ||
    raw_uncompressed_size < 0L || name_length < 0 || extra_length < 0 ||
    comment_length < 0 || raw_disk_start < 0 || raw_local_header_offset < 0L {
    return None
  }
  let name_bytes = match read_bytes(data, offset + 46, name_length) {
    Some(value) => value
    None => return None
  }
  let needs_zip64 = raw_compressed_size == 0xFFFF_FFFFL ||
    raw_uncompressed_size == 0xFFFF_FFFFL ||
    raw_local_header_offset == 0xFFFF_FFFFL || raw_disk_start == 0xFFFF
  let mut compressed_size = raw_compressed_size
  let mut uncompressed_size = raw_uncompressed_size
  let mut local_header_offset = raw_local_header_offset
  let mut disk_start = raw_disk_start
  if needs_zip64 {
    let extra_offset = offset + 46 + name_length
    let zip64 = find_zip64_extra(
      data,
      extra_offset,
      extra_length,
      raw_uncompressed_size == 0xFFFF_FFFFL,
      raw_compressed_size == 0xFFFF_FFFFL,
      raw_local_header_offset == 0xFFFF_FFFFL,
      raw_disk_start == 0xFFFF,
    )
    match zip64 {
      Some(values) => {
        if raw_uncompressed_size == 0xFFFF_FFFFL {
          uncompressed_size = values.uncompressed_size.unwrap_or(-1L)
        }
        if raw_compressed_size == 0xFFFF_FFFFL {
          compressed_size = values.compressed_size.unwrap_or(-1L)
        }
        if raw_local_header_offset == 0xFFFF_FFFFL {
          local_header_offset = values.local_header_offset.unwrap_or(-1L)
        }
        if raw_disk_start == 0xFFFF {
          disk_start = values.disk_start.unwrap_or(-1)
        }
      }
      None => {
        findings.push(
          finding(
            "ZIP64_EXTRA_INVALID",
            Blocking,
            "",
            "ZIP64 central-directory entry has no valid 0x0001 extra field.",
          ),
        )
        return None
      }
    }
  }
  if compressed_size < 0L || uncompressed_size < 0L ||
    local_header_offset < 0L || disk_start < 0 {
    return None
  }
  if disk_start != 0 {
    findings.push(
      finding(
        "ZIP_MULTIDISK_UNSUPPORTED",
        Blocking,
        "",
        "Multi-disk ZIP entries are not supported.",
      ),
    )
  }
  let name = if (flags & 0x0800) != 0 {
    @utf8.decode(name_bytes[:]) catch {
      _ => {
        findings.push(
          finding(
            "PATH_NOT_UTF8",
            Blocking,
            "",
            "Entry name has the UTF-8 flag but is not valid UTF-8.",
          ),
        )
        return None
      }
    }
  } else {
    @utf8.decode(name_bytes[:]) catch {
      _ => {
        let ascii = StringBuilder()
        for value in name_bytes {
          if value.to_int() < 0x80 {
            ascii.write_char(value.to_char())
          } else {
            ascii.write_char('?')
          }
        }
        findings.push(
          finding(
            "PATH_ENCODING",
            Warning,
            ascii.to_string(),
            "Non-UTF-8 ZIP names are approximated; verify the original encoding.",
          ),
        )
        ascii.to_string()
      }
    }
  }
  let is_directory = suffix(name, "/")
  let unix_mode = (external_attributes >> 16).to_int()
  let file_type = unix_mode & 0xF000
  let is_symlink = file_type == 0xA000
  if file_type != 0 && file_type != 0x8000 && file_type != 0x4000 &&
    file_type != 0xA000 {
    findings.push(
      finding(
        "SPECIAL_FILE",
        Blocking,
        name,
        "Archive entry describes a device, FIFO, or another special file.",
      ),
    )
  }
  if (flags & 0x0001) != 0 && !limits.allow_encrypted_entries {
    findings.push(
      finding(
        "ENCRYPTED_ENTRY",
        Blocking,
        name,
        "Encrypted entries are disabled by policy.",
      ),
    )
  }
  let normalized_path = match normalize_and_validate_path(
    name,
    is_directory,
    is_symlink,
    limits,
    findings,
  ) {
    Some(value) => value
    None => ""
  }
  let entry = {
    name,
    normalized_path,
    compressed_size,
    uncompressed_size,
    compression_method,
    flags,
    unix_mode,
    crc32,
    is_directory,
    is_symlink,
    kind: if is_symlink {
      "symlink"
    } else if is_directory {
      "directory"
    } else {
      "file"
    },
    link_target: "",
    local_header_offset,
  }
  validate_local_header(data, entry, findings)
  check_entry_limits(entry, limits, findings)
  check_nested_and_executable(normalized_path, limits, findings)
  Some(entry)
}

///|
/// Inspect ZIP metadata without decompressing any payload.
pub fn inspect_zip(data : Bytes, limits? : Limits = Limits::default()) -> Report {
  let eocd = match find_eocd(data) {
    Some(value) => value
    None => return malformed("ZIP end-of-central-directory record was not found.")
  }
  let directory = match parse_zip_directory(data, eocd) {
    Some(value) => value
    None => return malformed("ZIP directory or ZIP64 locator is invalid.")
  }
  let findings : Array[Finding] = []
  if directory.multi_disk {
    findings.push(
      finding(
        "ZIP_MULTIDISK_UNSUPPORTED",
        Blocking,
        "",
        "Multi-disk or spanned ZIP archives are not supported.",
      ),
    )
  }
  let declared_entry_count = directory.entry_count
  let central_size = directory.central_size
  let central_offset = directory.central_offset
  if central_offset + central_size > data.length().to_int64() {
    findings.push(
      finding(
        "ZIP_CENTRAL_DIRECTORY_RANGE",
        Blocking,
        "",
        "ZIP central directory points outside the archive.",
      ),
    )
    return zip_blocked(findings)
  }
  if declared_entry_count > data.length().to_int64() {
    findings.push(
      finding(
        "ZIP_ENTRY_COUNT_UNREASONABLE",
        Blocking,
        "",
        "ZIP entry count cannot fit in this archive.",
      ),
    )
    return zip_blocked(findings)
  }

  let entries : Array[Entry] = []
  let exact_paths : Map[String, String] = Map([])
  let folded_paths : Map[String, String] = Map([])
  let mut offset = central_offset.to_int()
  let central_end = (central_offset + central_size).to_int()
  let mut total_compressed = 0L
  let mut total_uncompressed = 0L
  let mut parsed = 0

  if declared_entry_count > limits.max_entries.to_int64() {
    findings.push(
      finding(
        "TOO_MANY_ENTRIES",
        Blocking,
        "",
        "Archive declares more entries than the configured limit.",
      ),
    )
  }

  while offset < central_end && parsed.to_int64() < declared_entry_count &&
  parsed < limits.max_entries {
    let entry = match inspect_zip_entry(data, offset, limits, findings) {
      Some(value) => value
      None => return malformed("Malformed ZIP central-directory entry.")
    }
    register_normalized_path(
      entry.name,
      entry.normalized_path,
      exact_paths,
      folded_paths,
      findings,
    )
    total_compressed = total_compressed + entry.compressed_size
    total_uncompressed = total_uncompressed + entry.uncompressed_size
    entries.push(entry)
    let name_length = read_u16(data, offset + 28).unwrap_or(0)
    let extra_length = read_u16(data, offset + 30).unwrap_or(0)
    let comment_length = read_u16(data, offset + 32).unwrap_or(0)
    let next_offset = offset + 46 + name_length + extra_length + comment_length
    if next_offset <= offset {
      return malformed("ZIP central-directory entry did not advance.")
    }
    offset = next_offset
    parsed = parsed + 1
  }

  if parsed.to_int64() != declared_entry_count {
    findings.push(
      finding(
        "ENTRY_COUNT_MISMATCH",
        Blocking,
        "",
        "Central-directory entry count does not match the declaration.",
      ),
    )
  } else if offset != central_end {
    findings.push(
      finding(
        "CENTRAL_DIRECTORY_LENGTH",
        Blocking,
        "",
        "Central-directory size does not match its records.",
      ),
    )
  }
  if total_uncompressed > limits.max_uncompressed_bytes {
    findings.push(
      finding(
        "ARCHIVE_TOO_LARGE",
        Blocking,
        "",
        "Aggregate uncompressed size exceeds the configured archive limit.",
      ),
    )
  }
  let plan = entries
    .filter(entry => entry.normalized_path != "" && !entry.is_symlink)
    .map(entry => entry.normalized_path)
  {
    format: "zip",
    entry_count: entries.length(),
    total_compressed_bytes: total_compressed,
    total_uncompressed_bytes: total_uncompressed,
    entries,
    findings,
    extraction_plan: plan,
  }
}
