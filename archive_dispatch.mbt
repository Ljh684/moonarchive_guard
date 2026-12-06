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
fn looks_like_zip(data : Bytes) -> Bool {
  if data.length() >= 4 && data[0] == b'P' && data[1] == b'K' {
    true
  } else {
    find_eocd(data) != None
  }
}

///|
fn looks_like_gzip(data : Bytes) -> Bool {
  data.length() >= 2 && data[0] == b'\x1F' && data[1] == b'\x8B'
}

///|
/// Detect ZIP or uncompressed TAR and run its preflight policy.
pub fn inspect_archive(
  data : Bytes,
  limits? : Limits = Limits::default()
) -> Report {
  if looks_like_zip(data) {
    inspect_zip(data, limits~)
  } else if looks_like_gzip(data) {
    unknown_archive(
      "Compressed TAR streams must be decompressed with bounded output before inspection.",
    )
  } else if data.length() >= 512 {
    inspect_tar(data, limits~)
  } else {
    unknown_archive("Input is too short to identify a supported archive format.")
  }
}
