///|
pub(all) struct ExtractedFile {
  path : String
  data : Bytes
}

///|
/// Result of extracting only entries approved by the root archive report.
pub(all) struct ExtractionReport {
  archive : Report
  files : Array[ExtractedFile]
  extracted_bytes : Int64
  findings : Array[Finding]
}

///|
pub fn ExtractionReport::is_safe(self : ExtractionReport) -> Bool {
  self.archive.is_safe() && self.findings.all(item => {
    match item.severity {
      Blocking => false
      _ => true
    }
  })
}

///|
pub fn ExtractionReport::blocking_count(self : ExtractionReport) -> Int {
  self.archive.blocking_count() +
  self.findings
  .filter(item => {
    match item.severity {
      Blocking => true
      _ => false
    }
  })
  .length()
}

///|
pub fn ExtractionReport::warning_count(self : ExtractionReport) -> Int {
  self.archive.warning_count() +
  self.findings
  .filter(item => {
    match item.severity {
      Warning => true
      _ => false
    }
  })
  .length()
}

///|
pub fn ExtractionReport::to_text(self : ExtractionReport) -> String {
  let output = StringBuilder()
  output.write_string("MoonArchive Guard extraction: ")
  output.write_string(if self.is_safe() { "SAFE" } else { "BLOCKED" })
  output.write_string("\n")
  output.write_string("format=")
  output.write_string(self.archive.format)
  output.write_string(" files=")
  output.write_string(self.files.length().to_string())
  output.write_string(" bytes=")
  output.write_string(self.extracted_bytes.to_string())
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
pub fn ExtractionReport::to_json(self : ExtractionReport) -> String {
  let files : Json = self.files
    .map(item => {
      Map([
        ("path", @json.to_json(item.path)),
        ("size", @json.to_json(item.data.length().to_int64())),
      ]) |> @json.to_json
    })
    |> @json.to_json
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
  let object : Json = Map([
    ("safe", @json.to_json(self.is_safe())),
    ("archive", self.archive.json_value()),
    ("files", files),
    ("extracted_bytes", @json.to_json(self.extracted_bytes)),
    ("findings", findings),
  ]) |> @json.to_json
  object.stringify(indent=2)
}

///|
pub fn ExtractionReport::to_sarif(self : ExtractionReport) -> String {
  let findings : Array[Finding] = []
  for item in self.archive.findings {
    findings.push(item)
  }
  for item in self.findings {
    findings.push(item)
  }
  sarif_document(findings)
}

///|
/// Decode every approved regular file before any caller writes to disk.
pub fn extract_archive(
  data : Bytes,
  limits? : Limits = Limits::default()
) -> ExtractionReport {
  let archive = inspect_archive(data, limits~)
  if !archive.is_safe() {
    return {
      archive,
      files: [],
      extracted_bytes: 0L,
      findings: [
        finding(
          "EXTRACTION_BLOCKED",
          Blocking,
          "",
          "Archive findings block extraction.",
        ),
      ],
    }
  }
  let files : Array[ExtractedFile] = []
  let findings : Array[Finding] = []
  let mut extracted_bytes = 0L
  for entry in archive.entries {
    if entry.kind != "file" ||
      !archive.extraction_plan.contains(entry.normalized_path) {
      continue
    }
    match extract_nested_payload(data, archive, entry, limits) {
      Some(decoded) => {
        extracted_bytes = extracted_bytes + decoded.length().to_int64()
        files.push({
          path: entry.normalized_path,
          data: decoded,
        })
      }
      None => findings.push(
        finding(
          "EXTRACTION_FAILED",
          Blocking,
          entry.normalized_path,
          "Approved entry could not be decoded with verified size and checksum.",
        ),
      )
    }
  }
  let mut conflict_reported = false
  for file in files {
    for path in archive.extraction_plan {
      if !conflict_reported && prefix(path, file.path + "/") {
        findings.push(
          finding(
            "PATH_FILE_DIR_CONFLICT",
            Blocking,
            file.path,
            "A file path is also used as a parent directory by another entry.",
          ),
        )
        conflict_reported = true
      }
    }
  }
  {
    archive,
    files,
    extracted_bytes,
    findings,
  }
}
