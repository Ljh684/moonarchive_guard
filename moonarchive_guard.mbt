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
  allow_encrypted_entries : Bool
  reject_nested_archives : Bool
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
    allow_encrypted_entries: false,
    reject_nested_archives: false,
  }
}

///|
/// Metadata read from one ZIP central-directory record.
pub(all) struct Entry {
  name : String
  normalized_path : String
  compressed_size : Int64
  uncompressed_size : Int64
  compression_method : Int
  flags : Int
  unix_mode : Int
  is_directory : Bool
  is_symlink : Bool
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
  let findings : Json = self.findings
    .map(item => {
      Map([
        ("code", item.code.to_json()),
        ("severity", item.severity.label().to_json()),
        ("path", item.path.to_json()),
        ("detail", item.detail.to_json()),
      ]).to_json()
    })
    .to_json()
  let entries : Json = self.entries
    .map(entry => {
      Map([
        ("name", entry.name.to_json()),
        ("normalized_path", entry.normalized_path.to_json()),
        ("compressed_size", entry.compressed_size.to_json()),
        ("uncompressed_size", entry.uncompressed_size.to_json()),
        ("compression_method", entry.compression_method.to_json()),
        ("is_directory", entry.is_directory.to_json()),
        ("is_symlink", entry.is_symlink.to_json()),
        ("local_header_offset", entry.local_header_offset.to_json()),
      ]).to_json()
    })
    .to_json()
  Map([
    ("safe", self.is_safe().to_json()),
    ("format", self.format.to_json()),
    ("entry_count", self.entry_count.to_json()),
    ("total_compressed_bytes", self.total_compressed_bytes.to_json()),
    ("total_uncompressed_bytes", self.total_uncompressed_bytes.to_json()),
    ("blocking_count", self.blocking_count().to_json()),
    ("warning_count", self.warning_count().to_json()),
    ("entries", entries),
    ("findings", findings),
    ("extraction_plan", self.extraction_plan.to_json()),
  ]).to_json().stringify(indent=2)
}
