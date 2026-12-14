///|
/// How strongly a finding affects an extraction decision.
pub(all) enum Severity {
  Info
  Warning
  Blocking
}

///|
/// One machine-checkable observation about an archive.
pub(all) struct Finding {
  code : String
  severity : Severity
  path : String
  detail : String
}

///|
/// Resource and policy limits used for archive admission.
pub(all) struct Limits {
  max_entries : Int
  max_entry_bytes : Int64
  max_uncompressed_bytes : Int64
  max_compression_ratio : Double
  max_path_length : Int
  max_depth : Int
  allow_symlinks : Bool
  allow_hardlinks : Bool
  allow_encrypted_entries : Bool
  reject_nested_archives : Bool
  max_nested_depth : Int
  max_nested_archives : Int
  max_total_entries : Int
  max_total_uncompressed_bytes : Int64
  max_sniff_entry_bytes : Int64
  max_total_sniff_bytes : Int64
  max_compressed_stream_bytes : Int64
}

///|
pub fn Limits::default() -> Limits {
  {
    max_entries: 10_000,
    max_entry_bytes: 256L * 1024L * 1024L,
    max_uncompressed_bytes: 1024L * 1024L * 1024L,
    max_compression_ratio: 100.0,
    max_path_length: 1024,
    max_depth: 32,
    allow_symlinks: false,
    allow_hardlinks: false,
    allow_encrypted_entries: false,
    reject_nested_archives: false,
    max_nested_depth: 3,
    max_nested_archives: 100,
    max_total_entries: 50_000,
    max_total_uncompressed_bytes: 2L * 1024L * 1024L * 1024L,
    max_sniff_entry_bytes: 16L * 1024L * 1024L,
    max_total_sniff_bytes: 64L * 1024L * 1024L,
    max_compressed_stream_bytes: 256L * 1024L * 1024L,
  }
}

///|
/// Normalized metadata for one ZIP or TAR entry.
pub(all) struct Entry {
  name : String
  normalized_path : String
  compressed_size : Int64
  uncompressed_size : Int64
  compression_method : Int
  flags : Int
  unix_mode : Int
  crc32 : Int64
  is_directory : Bool
  is_symlink : Bool
  kind : String
  link_target : String
  local_header_offset : Int64
}

///|
/// The complete, deterministic admission result.
pub(all) struct Report {
  format : String
  entry_count : Int
  total_compressed_bytes : Int64
  total_uncompressed_bytes : Int64
  entries : Array[Entry]
  findings : Array[Finding]
  extraction_plan : Array[String]
}

///|
pub fn Report::is_safe(self : Report) -> Bool {
  self.findings.all(f => {
    match f.severity {
      Blocking => false
      _ => true
    }
  })
}

///|
pub fn Report::blocking_count(self : Report) -> Int {
  self.findings
  .filter(f => {
    match f.severity {
      Blocking => true
      _ => false
    }
  })
  .length()
}

///|
pub fn Report::warning_count(self : Report) -> Int {
  self.findings
  .filter(f => {
    match f.severity {
      Warning => true
      _ => false
    }
  })
  .length()
}

///|
pub fn Severity::label(self : Severity) -> String {
  match self {
    Info => "info"
    Warning => "warning"
    Blocking => "blocking"
  }
}

///|
fn finding(
  code : String,
  severity : Severity,
  path : String,
  detail : String
) -> Finding {
  { code, severity, path, detail }
}

///|
/// Return a compact deterministic text report suitable for CI logs.
pub fn Report::to_text(self : Report) -> String {
  let status = if self.is_safe() { "SAFE" } else { "BLOCKED" }
  let output = StringBuilder()
  output.write_string("MoonArchive Guard: ")
  output.write_string(status)
  output.write_string("\n")
  output.write_string("format=")
  output.write_string(self.format)
  output.write_string(" entries=")
  output.write_string(self.entry_count.to_string())
  output.write_string(" compressed=")
  output.write_string(self.total_compressed_bytes.to_string())
  output.write_string(" uncompressed=")
  output.write_string(self.total_uncompressed_bytes.to_string())
  output.write_string("\n")
  for item in self.findings {
    output.write_string(item.severity.label())
    output.write_string(" ")
    output.write_string(item.code)
    if item.path != "" {
      output.write_string(" ")
      output.write_string(item.path)
    }
    output.write_string(": ")
    output.write_string(item.detail)
    output.write_string("\n")
  }
  output.to_string()
}

///|
/// Return a stable JSON document for CI, bots, and audit records.
pub fn Report::to_json(self : Report) -> String {
  self.json_value().stringify(indent=2)
}

///|
fn Report::json_value(self : Report) -> Json {
  let findings : Json = self.findings
    .map(item => {
      Map([
        ("code", @json.to_json(item.code)),
        ("severity", @json.to_json(item.severity.label())),
        ("path", @json.to_json(item.path)),
        ("detail", @json.to_json(item.detail)),
      ]) |> @json.to_json
    })
    |> @json.to_json
  let entries : Json = self.entries
    .map(entry => {
      Map([
        ("name", @json.to_json(entry.name)),
        ("normalized_path", @json.to_json(entry.normalized_path)),
        ("compressed_size", @json.to_json(entry.compressed_size)),
        ("uncompressed_size", @json.to_json(entry.uncompressed_size)),
        ("compression_method", @json.to_json(entry.compression_method)),
        ("crc32", @json.to_json(entry.crc32)),
        ("is_directory", @json.to_json(entry.is_directory)),
        ("is_symlink", @json.to_json(entry.is_symlink)),
        ("kind", @json.to_json(entry.kind)),
        ("link_target", @json.to_json(entry.link_target)),
        ("local_header_offset", @json.to_json(entry.local_header_offset)),
      ]) |> @json.to_json
    })
    |> @json.to_json
  Map([
    ("safe", @json.to_json(self.is_safe())),
    ("format", @json.to_json(self.format)),
    ("entry_count", @json.to_json(self.entry_count)),
    ("total_compressed_bytes", @json.to_json(self.total_compressed_bytes)),
    ("total_uncompressed_bytes", @json.to_json(self.total_uncompressed_bytes)),
    ("blocking_count", @json.to_json(self.blocking_count())),
    ("warning_count", @json.to_json(self.warning_count())),
    ("entries", entries),
    ("findings", findings),
    ("extraction_plan", @json.to_json(self.extraction_plan)),
  ]) |> @json.to_json
}
