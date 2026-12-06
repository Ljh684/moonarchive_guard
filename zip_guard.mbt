///|
fn malformed(detail : String) -> Report {
  {
    format: "zip",
    entry_count: 0,
    total_compressed_bytes: 0L,
    total_uncompressed_bytes: 0L,
    entries: [],
    findings: [
      finding("ZIP_MALFORMED", Blocking, "", detail),
    ],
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
fn collision_key(path : String) -> String {
  if suffix(path, "/") {
    match path.get_view(start=0, end=path.length() - 1) {
      Some(value) => value.to_lower().to_owned()
      None => path.to_lower()
    }
  } else {
    path.to_lower()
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
  let local_name_length = read_u16(data, local_offset + 26).unwrap_or(-1)
  let local_extra_length = read_u16(data, local_offset + 28).unwrap_or(-1)
  if local_flags < 0 || local_method < 0 || local_name_length < 0 ||
    local_extra_length < 0 {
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
  let compressed_size = read_u32(data, offset + 20).unwrap_or(-1L)
  let uncompressed_size = read_u32(data, offset + 24).unwrap_or(-1L)
  let name_length = read_u16(data, offset + 28).unwrap_or(-1)
  let extra_length = read_u16(data, offset + 30).unwrap_or(-1)
  let comment_length = read_u16(data, offset + 32).unwrap_or(-1)
  let external_attributes = read_u32(data, offset + 38).unwrap_or(0L)
  let local_header_offset = read_u32(data, offset + 42).unwrap_or(-1L)
  if flags < 0 || compression_method < 0 || compressed_size < 0L ||
    uncompressed_size < 0L || name_length < 0 || extra_length < 0 ||
    comment_length < 0 || local_header_offset < 0L {
    return None
  }
  if compressed_size == 0xFFFF_FFFFL ||
    uncompressed_size == 0xFFFF_FFFFL ||
    local_header_offset == 0xFFFF_FFFFL {
    findings.push(
      finding(
        "ZIP64_UNSUPPORTED",
        Blocking,
        "",
        "ZIP64 entries require explicit extended-size handling.",
      ),
    )
    return None
  }
  let name_bytes = match read_bytes(data, offset + 46, name_length) {
    Some(value) => value
    None => return None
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
    is_directory,
    is_symlink,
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
  let declared_entry_count = read_u16(data, eocd + 10).unwrap_or(-1)
  let central_size = read_u32(data, eocd + 12).unwrap_or(-1L)
  let central_offset = read_u32(data, eocd + 16).unwrap_or(-1L)
  if declared_entry_count < 0 || central_size < 0L || central_offset < 0L {
    return malformed("ZIP directory metadata is truncated.")
  }
  if declared_entry_count == 0xFFFF || central_size == 0xFFFF_FFFFL ||
    central_offset == 0xFFFF_FFFFL {
    return malformed("ZIP64 archives require the ZIP64 locator path.")
  }
  if central_offset + central_size > data.length().to_int64() {
    return malformed("ZIP central directory points outside the archive.")
  }

  let findings : Array[Finding] = []
  let entries : Array[Entry] = []
  let exact_paths : Map[String, String] = Map([])
  let folded_paths : Map[String, String] = Map([])
  let mut offset = central_offset.to_int()
  let central_end = (central_offset + central_size).to_int()
  let mut total_compressed = 0L
  let mut total_uncompressed = 0L
  let mut parsed = 0

  if declared_entry_count > limits.max_entries {
    findings.push(
      finding(
        "TOO_MANY_ENTRIES",
        Blocking,
        "",
        "Archive declares more entries than the configured limit.",
      ),
    )
  }

  while offset < central_end && parsed < declared_entry_count &&
  parsed < limits.max_entries {
    let entry = match inspect_zip_entry(data, offset, limits, findings) {
      Some(value) => value
      None => return malformed("Malformed ZIP central-directory entry.")
    }
    if entry.normalized_path != "" {
      match exact_paths.get(entry.normalized_path) {
        Some(previous) => findings.push(
          finding(
            "DUPLICATE_PATH",
            Blocking,
            entry.normalized_path,
            "Path duplicates another entry named " + previous + ".",
          ),
        )
        None => exact_paths.set(entry.normalized_path, entry.name)
      }
      let key = collision_key(entry.normalized_path)
      match folded_paths.get(key) {
        Some(previous) => findings.push(
          finding(
            "CASE_COLLISION",
            Blocking,
            entry.normalized_path,
            "Path collides after case folding with " + previous + ".",
          ),
        )
        None => folded_paths.set(key, entry.name)
      }
    }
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

  if parsed != declared_entry_count {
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
