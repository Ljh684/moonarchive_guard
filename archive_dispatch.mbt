///|
fn unknown_archive(detail : String) -> Report {
  {
    format: "unknown",
    entry_count: 0,
    total_compressed_bytes: 0L,
    total_uncompressed_bytes: 0L,
    entries: [],
    findings: [
      finding("ARCHIVE_FORMAT_UNKNOWN", Blocking, "", detail),
    ],
    extraction_plan: [],
  }
}

///|
fn bytes_match(data : Bytes, offset : Int, magic : Bytes) -> Bool {
  if offset < 0 || offset + magic.length() > data.length() {
    false
  } else {
    let mut matched = true
    for index in 0..<magic.length() {
      if data[offset + index] != magic[index] {
        matched = false
      }
    }
    matched
  }
}

///|
priv enum ArchiveSniff {
  SniffZip
  SniffTar
  SniffGzip
  SniffSevenZip
  SniffRar
  SniffBzip2
  SniffXz
  SniffUnknown
}

///|
fn looks_like_zip(data : Bytes) -> Bool {
  bytes_match(data, 0, b"PK\x03\x04") || bytes_match(data, 0, b"PK\x05\x06")
}

///|
fn looks_like_tar(data : Bytes) -> Bool {
  if data.length() >= 1024 && tar_zero_block(data, 0) &&
    tar_zero_block(data, 512) {
    return true
  }
  if data.length() < 512 {
    return false
  }
  let stored_checksum = match tar_parse_octal(data, 148, 8) {
    Some(value) => value
    None => return false
  }
  let size = match tar_parse_octal(data, 124, 12) {
    Some(value) if value >= 0L => value
    _ => return false
  }
  let type_flag = data[156].to_int()
  let supported_type = type_flag == 0 || type_flag == 48 || type_flag == 49 ||
    type_flag == 50 || type_flag == 51 || type_flag == 52 || type_flag == 53 ||
    type_flag == 54 || type_flag == 55 || type_flag == 75 || type_flag == 76 ||
    type_flag == 103 || type_flag == 120 || type_flag == 83
  supported_type && tar_checksum(data, 0).to_int64() == stored_checksum &&
  512L + size <= data.length().to_int64()
}

///|
fn sniff_archive(data : Bytes) -> ArchiveSniff {
  if looks_like_zip(data) {
    SniffZip
  } else if looks_like_tar(data) {
    SniffTar
  } else if bytes_match(data, 0, b"\x1F\x8B") {
    SniffGzip
  } else if bytes_match(data, 0, b"7z\xBC\xAF\x27\x1C") {
    SniffSevenZip
  } else if bytes_match(data, 0, b"Rar!\x1A\x07") {
    SniffRar
  } else if bytes_match(data, 0, b"BZh") {
    SniffBzip2
  } else if bytes_match(data, 0, b"\xFD7zXZ\x00") {
    SniffXz
  } else {
    SniffUnknown
  }
}

///|
/// Detect a supported or recognized archive format from file content.
pub fn detect_archive_format(data : Bytes) -> String {
  match sniff_archive(data) {
    SniffZip => "zip"
    SniffTar => "tar"
    SniffGzip => "gzip"
    SniffSevenZip => "7z"
    SniffRar => "rar"
    SniffBzip2 => "bzip2"
    SniffXz => "xz"
    SniffUnknown => "unknown"
  }
}

///|
/// Detect ZIP or uncompressed TAR and run its preflight policy.
pub fn inspect_archive(
  data : Bytes,
  limits? : Limits = Limits::default()
) -> Report {
  match sniff_archive(data) {
    SniffZip => inspect_zip(data, limits~)
    SniffTar => inspect_tar(data, limits~)
    SniffGzip => unknown_archive(
      "Compressed streams must be decompressed with bounded output before inspection.",
    )
    SniffSevenZip | SniffRar | SniffBzip2 | SniffXz => unknown_archive(
      "Archive format is recognized but unsupported by this version.",
    )
    SniffUnknown => unknown_archive(
      "Archive format could not be identified from file content.",
    )
  }
}
