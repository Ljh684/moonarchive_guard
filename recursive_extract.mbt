///|
/// Recursive extraction result with logical nested paths such as
/// `outer.zip!/inner.tar!/src/main.mbt`.
pub(all) struct RecursiveExtractionReport {
  audit : RecursiveReport
  files : Array[ExtractedFile]
  extracted_bytes : Int64
  findings : Array[Finding]
}

///|
priv struct RecursiveOutputState {
  exact_files : Map[String, String]
  folded_files : Map[String, String]
  exact_dirs : Map[String, Unit]
  folded_dirs : Map[String, Unit]
}

///|
fn register_recursive_output(
  output : RecursiveOutputState,
  path : String,
  findings : Array[Finding]
) -> Bool {
  match output.exact_files.get(path) {
    Some(previous) => {
      findings.push(
        finding(
          "RECURSIVE_OUTPUT_COLLISION",
          Blocking,
          path,
          "Flattened output path collides with " + previous + ".",
        ),
      )
      return false
    }
    None => ()
  }
  let folded = path.to_lower()
  match output.folded_files.get(folded) {
    Some(previous) => {
      findings.push(
        finding(
          "RECURSIVE_OUTPUT_CASE_COLLISION",
          Blocking,
          path,
          "Flattened output path collides after case folding with " + previous + ".",
        ),
      )
      return false
    }
    None => ()
  }
  if output.exact_dirs.contains(path) || output.folded_dirs.contains(folded) {
    findings.push(
      finding(
        "RECURSIVE_FILE_DIR_CONFLICT",
        Blocking,
        path,
        "Flattened file path is already used as a parent directory.",
      ),
    )
    return false
  }
  let parts = path.split("/").collect()
  let mut parent = ""
  for index in 0..<(parts.length() - 1) {
    parent = if parent == "" {
      parts[index].to_owned()
    } else {
      parent + "/" + parts[index].to_owned()
    }
    let folded_parent = parent.to_lower()
    if output.exact_files.contains(parent) ||
      output.folded_files.contains(folded_parent) {
      findings.push(
        finding(
          "RECURSIVE_FILE_DIR_CONFLICT",
          Blocking,
          path,
          "Flattened file path has a parent that is already a file.",
        ),
      )
      return false
    }
    output.exact_dirs.set(parent, ())
    output.folded_dirs.set(folded_parent, ())
  }
  output.exact_files.set(path, path)
  output.folded_files.set(folded, path)
  true
}

///|
pub fn RecursiveExtractionReport::is_safe(
  self : RecursiveExtractionReport
) -> Bool {
  self.audit.is_safe() && self.findings.all(item => {
    match item.severity {
      Blocking => false
      _ => true
    }
  })
}

///|
pub fn RecursiveExtractionReport::blocking_count(
  self : RecursiveExtractionReport
) -> Int {
  self.audit.blocking_count() +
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
pub fn RecursiveExtractionReport::warning_count(
  self : RecursiveExtractionReport
) -> Int {
  self.audit.warning_count() +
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
fn collect_recursive_files(
  data : Bytes,
  report : Report,
  prefix : String,
  depth : Int,
  limits : Limits,
  files : Array[ExtractedFile],
  findings : Array[Finding],
  state : Array[Int64],
  output : RecursiveOutputState
) -> Unit {
  for entry in report.entries {
    if entry.kind != "file" ||
      !report.extraction_plan.contains(entry.normalized_path) {
      continue
    }
    if files.length() >= limits.max_total_entries {
      findings.push(
        finding(
          "RECURSIVE_EXTRACTION_ENTRY_BUDGET",
          Blocking,
          prefix + entry.normalized_path,
          "Recursive extraction exceeds the global entry budget.",
        ),
      )
      return
    }
    let decoded = match extract_nested_payload(data, report, entry, limits) {
      Some(value) => value
      None => {
        findings.push(
          finding(
            "EXTRACTION_FAILED",
            Blocking,
            prefix + entry.normalized_path,
            "Approved entry could not be decoded with verified size and checksum.",
          ),
        )
        continue
      }
    }
    let logical_path = prefix + entry.normalized_path
    if entry.normalized_path.contains("!/") {
      findings.push(
        finding(
          "RECURSIVE_RESERVED_DELIMITER",
          Blocking,
          logical_path,
          "Entry path contains the reserved nested-output delimiter '!/'.",
        ),
      )
      continue
    }
    match nested_kind_from_content(decoded, limits) {
      Some(NestedZip) | Some(NestedTar) => {
        if depth + 1 > limits.max_nested_depth {
          findings.push(
            finding(
              "RECURSIVE_EXTRACTION_DEPTH",
              Blocking,
              logical_path,
              "Recursive extraction exceeds the configured nesting depth.",
            ),
          )
        } else {
          let child = without_nested_warning(
            inspect_archive(decoded, limits~),
          )
          if !child.is_safe() {
            findings.push(
              finding(
                "RECURSIVE_EXTRACTION_BLOCKED",
                Blocking,
                logical_path,
                "Nested archive became unsafe during extraction.",
              ),
            )
          } else {
            collect_recursive_files(
              decoded,
              child,
              logical_path + "!/",
              depth + 1,
              limits,
              files,
              findings,
              state,
              output,
            )
          }
        }
      }
      Some(NestedCompressed) | Some(NestedUnsupported) => findings.push(
        finding(
          "NESTED_FORMAT_UNSUPPORTED",
          Blocking,
          logical_path,
          "Nested archive format cannot be expanded by recursive extraction.",
        ),
      )
      None => {
        if logical_path.length() > limits.max_path_length {
          findings.push(
            finding(
              "RECURSIVE_PATH_TOO_LONG",
              Blocking,
              logical_path,
              "Logical nested extraction path exceeds the configured limit.",
            ),
          )
        } else {
          let next_size = state[0] + decoded.length().to_int64()
          if next_size > limits.max_total_uncompressed_bytes {
            findings.push(
              finding(
                "RECURSIVE_EXTRACTION_SIZE_BUDGET",
                Blocking,
                logical_path,
                "Recursive extraction exceeds the global byte budget.",
              ),
            )
            return
          }
          state[0] = next_size
          if register_recursive_output(output, logical_path, findings) {
            files.push({
              path: logical_path,
              data: decoded,
            })
          }
        }
      }
    }
  }
}

///|
pub fn extract_recursive_archive(
  data : Bytes,
  limits? : Limits = Limits::default()
) -> RecursiveExtractionReport {
  let audit = audit_recursive(data, limits~)
  if !audit.is_safe() {
    return {
      audit,
      files: [],
      extracted_bytes: 0L,
      findings: [
        finding(
          "RECURSIVE_EXTRACTION_BLOCKED",
          Blocking,
          "",
          "Recursive audit findings block nested extraction.",
        ),
      ],
    }
  }
  let files : Array[ExtractedFile] = []
  let findings : Array[Finding] = []
  let state : Array[Int64] = [0L]
  let output : RecursiveOutputState = {
    exact_files: Map([]),
    folded_files: Map([]),
    exact_dirs: Map([]),
    folded_dirs: Map([]),
  }
  collect_recursive_files(
    data,
    audit.root,
    "",
    0,
    limits,
    files,
    findings,
    state,
    output,
  )
  {
    audit,
    files,
    extracted_bytes: state[0],
    findings,
  }
}

///|
pub fn RecursiveExtractionReport::to_text(
  self : RecursiveExtractionReport
) -> String {
  let output = StringBuilder()
  output.write_string("MoonArchive Guard recursive extraction: ")
  output.write_string(if self.is_safe() { "SAFE" } else { "BLOCKED" })
  output.write_string("\n")
  output.write_string("files=")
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
pub fn RecursiveExtractionReport::to_json(
  self : RecursiveExtractionReport
) -> String {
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
    ("files", files),
    ("extracted_bytes", @json.to_json(self.extracted_bytes)),
    ("findings", findings),
    ("nested_archive_count", @json.to_json(self.audit.nested_archive_count)),
    ("max_depth", @json.to_json(self.audit.max_depth)),
  ]) |> @json.to_json
  object.stringify(indent=2)
}

///|
pub fn RecursiveExtractionReport::to_sarif(
  self : RecursiveExtractionReport
) -> String {
  let findings : Array[Finding] = []
  for item in self.audit.root.findings {
    findings.push(item)
  }
  for nested in self.audit.nested {
    for item in nested.findings {
      findings.push(item)
    }
  }
  for item in self.audit.global_findings {
    findings.push(item)
  }
  for item in self.findings {
    findings.push(item)
  }
  sarif_document(findings)
}
