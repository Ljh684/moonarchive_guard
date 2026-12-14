///|
priv enum NestedKind {
  NestedZip
  NestedTar
  NestedCompressed
  NestedUnsupported
}

///|
/// The result of inspecting one nested archive.
pub(all) struct NestedAudit {
  path : String
  depth : Int
  format : String
  entry_count : Int
  uncompressed_bytes : Int64
  findings : Array[Finding]
}

///|
pub fn NestedAudit::is_safe(self : NestedAudit) -> Bool {
  self.findings.all(item => {
    match item.severity {
      Blocking => false
      _ => true
    }
  })
}

///|
/// Root report plus a depth-first, flattened audit of nested archives.
pub(all) struct RecursiveReport {
  root : Report
  nested : Array[NestedAudit]
  total_entries : Int
  total_uncompressed_bytes : Int64
  nested_archive_count : Int
  max_depth : Int
  global_findings : Array[Finding]
}

///|
pub fn RecursiveReport::is_safe(self : RecursiveReport) -> Bool {
  self.root.is_safe() && self.nested.all(item => item.is_safe()) &&
  self.global_findings.all(item => {
    match item.severity {
      Blocking => false
      _ => true
    }
  })
}

///|
pub fn RecursiveReport::blocking_count(self : RecursiveReport) -> Int {
  let root_count = self.root.blocking_count()
  let nested_count = self.nested
    .map(item => {
      item.findings
      .filter(finding => {
        match finding.severity {
          Blocking => true
          _ => false
        }
      })
      .length()
    })
    .fold(init=0, (acc, value) => acc + value)
  let global_count = self.global_findings
    .filter(item => {
      match item.severity {
        Blocking => true
        _ => false
      }
    })
    .length()
  root_count + nested_count + global_count
}

///|
pub fn RecursiveReport::warning_count(self : RecursiveReport) -> Int {
  let root_count = self.root.warning_count()
  let nested_count = self.nested
    .map(item => {
      item.findings
      .filter(finding => {
        match finding.severity {
          Warning => true
          _ => false
        }
      })
      .length()
    })
    .fold(init=0, (acc, value) => acc + value)
  let global_count = self.global_findings
    .filter(item => {
      match item.severity {
        Warning => true
        _ => false
      }
    })
    .length()
  root_count + nested_count + global_count
}

///|
fn nested_kind(path : String) -> NestedKind? {
  let lower = path.to_lower()
  if suffix(lower, ".zip") || suffix(lower, ".jar") ||
    suffix(lower, ".war") || suffix(lower, ".apk") {
    Some(NestedZip)
  } else if suffix(lower, ".tar") {
    Some(NestedTar)
  } else if suffix(lower, ".tar.gz") || suffix(lower, ".tgz") ||
    suffix(lower, ".tar.bz2") || suffix(lower, ".tbz2") ||
    suffix(lower, ".tar.xz") || suffix(lower, ".txz") {
    Some(NestedCompressed)
  } else if suffix(lower, ".7z") || suffix(lower, ".rar") ||
    suffix(lower, ".gz") || suffix(lower, ".bz2") ||
    suffix(lower, ".xz") {
    Some(NestedUnsupported)
  } else {
    None
  }
}

///|
fn without_nested_warning(report : Report) -> Report {
  {
    ..report,
    findings: report.findings.filter(item => item.code != "NESTED_ARCHIVE"),
  }
}

///|
fn inflate_bounded(compressed : Bytes, output_limit : Int) -> Bytes? {
  if output_limit < 0 {
    return None
  }
  let inflater = @flate.Inflater::new()
  let output = Buffer()
  let chunk = FixedArray::make(8192, b'\x00')
  let mut consumed = 0
  while true {
    let step = @flate.Inflater::step(
      inflater,
      compressed[consumed:],
      chunk.mut_view(),
    ) catch {
      _ => return None
    }
    let (status, taken, produced) = step
    consumed = consumed + taken
    if produced > 0 {
      if output.length() + produced > output_limit {
        return None
      }
      for index in 0..<produced {
        output.write_byte(chunk[index])
      }
    }
    match status {
      @flate.Done => return Some(output.to_bytes())
      @flate.NeedMoreInput => return None
      @flate.NeedMoreOutput => ()
    }
    if taken == 0 && produced == 0 {
      return None
    }
  }
  None
}

///|
fn extract_zip_payload(data : Bytes, entry : Entry) -> Bytes? {
  let local_offset = entry.local_header_offset
  if local_offset < 0L ||
    local_offset + 30L > data.length().to_int64() ||
    entry.compressed_size > data.length().to_int64() {
    return None
  }
  let local_header = local_offset.to_int()
  let name_length = read_u16(data, local_header + 26).unwrap_or(-1)
  let extra_length = read_u16(data, local_header + 28).unwrap_or(-1)
  if name_length < 0 || extra_length < 0 {
    return None
  }
  let payload_offset = local_header + 30 + name_length + extra_length
  let compressed = match read_bytes(
    data,
    payload_offset,
    entry.compressed_size.to_int(),
  ) {
    Some(value) => value
    None => return None
  }
  let extracted = match entry.compression_method {
    0 => Some(compressed)
    8 => inflate_bounded(compressed, entry.uncompressed_size.to_int())
    _ => None
  }
  match extracted {
    Some(value) => {
      if value.length().to_int64() != entry.uncompressed_size {
        return None
      }
      let crc = @checksum.crc32(value).to_uint64().reinterpret_as_int64()
      if crc == entry.crc32 { Some(value) } else { None }
    }
    None => None
  }
}

///|
fn extract_nested_payload(
  parent_data : Bytes,
  parent_report : Report,
  entry : Entry,
  limits : Limits
) -> Bytes? {
  if entry.kind != "file" || entry.normalized_path == "" {
    return None
  }
  if parent_report.format == "tar" || parent_report.format == "tar.gz" {
    let tar_data = if parent_report.format == "tar.gz" {
      match gunzip_bounded(
        parent_data,
        limits.max_compressed_stream_bytes,
      ) {
        GzipDecoded(value) => value
        _ => return None
      }
    } else {
      parent_data
    }
    let payload_offset = entry.local_header_offset.to_int() + 512
    read_bytes(tar_data, payload_offset, entry.uncompressed_size.to_int())
  } else if parent_report.format == "zip" {
    extract_zip_payload(parent_data, entry)
  } else {
    None
  }
}

///|
fn add_global_once(
  findings : Array[Finding],
  flags : Array[Int],
  index : Int,
  code : String,
  path : String,
  detail : String
) -> Unit {
  if flags[index] == 0 {
    findings.push(finding(code, Blocking, path, detail))
    flags[index] = 1
  }
}

///|
fn add_global_warning_once(
  findings : Array[Finding],
  flags : Array[Int],
  index : Int,
  code : String,
  path : String,
  detail : String
) -> Unit {
  if flags[index] == 0 {
    findings.push(finding(code, Warning, path, detail))
    flags[index] = 1
  }
}

///|
fn nested_kind_from_content(data : Bytes, limits : Limits) -> NestedKind? {
  match sniff_archive(data) {
    SniffZip => Some(NestedZip)
    SniffTar => Some(NestedTar)
    SniffGzip =>
      match gunzip_bounded(data, limits.max_compressed_stream_bytes) {
        GzipDecoded(uncompressed) =>
          match sniff_archive(uncompressed) {
            SniffTar => Some(NestedTar)
            _ => Some(NestedCompressed)
          }
        _ => Some(NestedCompressed)
      }
    SniffBzip2 | SniffXz => Some(NestedCompressed)
    SniffSevenZip | SniffRar => Some(NestedUnsupported)
    SniffUnknown => None
  }
}

///|
fn push_blocked_nested(
  nested : Array[NestedAudit],
  path : String,
  depth : Int,
  format : String,
  code : String,
  detail : String
) -> Unit {
  nested.push({
    path,
    depth,
    format,
    entry_count: 0,
    uncompressed_bytes: 0L,
    findings: [finding(code, Blocking, path, detail)],
  })
}

///|
fn audit_children(
  data : Bytes,
  report : Report,
  prefix : String,
  depth : Int,
  limits : Limits,
  nested : Array[NestedAudit],
  global_findings : Array[Finding],
  flags : Array[Int],
  counters : Array[Int],
  sizes : Array[Int64],
  sniff_sizes : Array[Int64]
) -> Unit {
  if !report.is_safe() {
    if report.entries.any(entry => {
      match nested_kind(entry.normalized_path) {
        Some(_) => true
        None => false
      }
    }) {
      add_global_once(
        global_findings,
        flags,
        4,
        "NESTED_PARENT_UNSAFE",
        prefix,
        "Nested entries were not opened because the parent archive is blocked.",
      )
    }
    return
  }
  for entry in report.entries {
    if entry.kind != "file" || entry.normalized_path == "" {
      continue
    }
    let extension_hint = nested_kind(entry.normalized_path)
    let explicit_archive_ext = match extension_hint {
      Some(_) => true
      None => false
    }
    if !explicit_archive_ext {
      if entry.uncompressed_size > limits.max_sniff_entry_bytes {
        add_global_warning_once(
          global_findings,
          flags,
          5,
          "NESTED_SNIFF_ENTRY_SKIPPED",
          entry.normalized_path,
          "File exceeds the content-sniff entry budget.",
        )
        continue
      }
      if sniff_sizes[0] + entry.uncompressed_size >
        limits.max_total_sniff_bytes {
        add_global_warning_once(
          global_findings,
          flags,
          6,
          "NESTED_SNIFF_BUDGET",
          entry.normalized_path,
          "Content-sniff byte budget is exhausted.",
        )
        continue
      }
      sniff_sizes[0] = sniff_sizes[0] + entry.uncompressed_size
    }
    let nested_path = if prefix == "" {
      entry.normalized_path
    } else {
      prefix + "!/" + entry.normalized_path
    }
    let child_data = match extract_nested_payload(data, report, entry, limits) {
      Some(value) => value
      None => {
        if explicit_archive_ext {
          push_blocked_nested(
            nested,
            nested_path,
            depth + 1,
            "unknown",
            "NESTED_EXTRACTION_FAILED",
            "Candidate archive could not be decoded for audit.",
          )
        }
        continue
      }
    }
    let kind = match nested_kind_from_content(child_data, limits) {
      Some(value) => value
      None => {
        if explicit_archive_ext {
          push_blocked_nested(
            nested,
            nested_path,
            depth + 1,
            "unknown",
            "NESTED_CONTENT_NOT_ARCHIVE",
            "Archive extension does not match recognizable archive content.",
          )
        }
        continue
      }
    }
    if depth + 1 > limits.max_nested_depth {
      add_global_once(
        global_findings,
        flags,
        0,
        "NESTING_DEPTH_EXCEEDED",
        nested_path,
        "Nested archive depth exceeds the configured limit.",
      )
      continue
    }
    if counters[1] >= limits.max_nested_archives {
      add_global_once(
        global_findings,
        flags,
        1,
        "NESTED_ARCHIVE_BUDGET",
        nested_path,
        "Nested archive count exceeds the configured limit.",
      )
      continue
    }
    counters[1] = counters[1] + 1
    if depth + 1 > counters[2] {
      counters[2] = depth + 1
    }

    match kind {
      NestedCompressed => {
        let nested_report = {
          path: nested_path,
          depth: depth + 1,
          format: "compressed",
          entry_count: 0,
          uncompressed_bytes: 0L,
          findings: [
            finding(
              "NESTED_COMPRESSED_UNSUPPORTED",
              Blocking,
              nested_path,
              "Compressed nested archives require bounded decompression.",
            ),
          ],
        }
        nested.push(nested_report)
      }
      NestedUnsupported => {
        let nested_report = {
          path: nested_path,
          depth: depth + 1,
          format: "unsupported",
          entry_count: 0,
          uncompressed_bytes: 0L,
          findings: [
            finding(
              "NESTED_FORMAT_UNSUPPORTED",
              Blocking,
              nested_path,
              "Nested archive format is not supported by recursive audit v1.",
            ),
          ],
        }
        nested.push(nested_report)
      }
      NestedZip | NestedTar => {
        if sizes[0] + entry.uncompressed_size >
          limits.max_total_uncompressed_bytes {
          add_global_once(
            global_findings,
            flags,
            3,
            "GLOBAL_SIZE_BUDGET",
            nested_path,
            "Cumulative uncompressed bytes exceed the global limit.",
          )
        } else if counters[0] >= limits.max_total_entries {
          add_global_once(
            global_findings,
            flags,
            2,
            "GLOBAL_ENTRY_BUDGET",
            nested_path,
            "Cumulative archive entries exceed the global limit.",
          )
        } else {
          match extract_nested_payload(data, report, entry, limits) {
            Some(child_data) => {
              if child_data.length().to_int64() != entry.uncompressed_size {
                let nested_report = {
                  path: nested_path,
                  depth: depth + 1,
                  format: match kind {
                    NestedZip => "zip"
                    NestedTar => "tar"
                    _ => "unknown"
                  },
                  entry_count: 0,
                  uncompressed_bytes: 0L,
                  findings: [
                    finding(
                      "NESTED_SIZE_MISMATCH",
                      Blocking,
                      nested_path,
                      "Decoded nested archive size does not match metadata.",
                    ),
                  ],
                }
                nested.push(nested_report)
              } else {
                let child_report = without_nested_warning(
                  inspect_archive(child_data, limits~),
                )
                counters[0] = counters[0] + child_report.entry_count
                sizes[0] = sizes[0] + child_report.total_uncompressed_bytes
                let nested_report = {
                  path: nested_path,
                  depth: depth + 1,
                  format: child_report.format,
                  entry_count: child_report.entry_count,
                  uncompressed_bytes: child_report.total_uncompressed_bytes,
                  findings: child_report.findings,
                }
                nested.push(nested_report)
                if counters[0] > limits.max_total_entries {
                  add_global_once(
                    global_findings,
                    flags,
                    2,
                    "GLOBAL_ENTRY_BUDGET",
                    nested_path,
                    "Cumulative archive entries exceed the global limit.",
                  )
                }
                if sizes[0] > limits.max_total_uncompressed_bytes {
                  add_global_once(
                    global_findings,
                    flags,
                    3,
                    "GLOBAL_SIZE_BUDGET",
                    nested_path,
                    "Cumulative uncompressed bytes exceed the global limit.",
                  )
                }
                audit_children(
                  child_data,
                  child_report,
                  nested_path,
                  depth + 1,
                  limits,
                  nested,
                  global_findings,
                  flags,
                  counters,
                  sizes,
                  sniff_sizes,
                )
              }
            }
            None => {
              let nested_report = {
                path: nested_path,
                depth: depth + 1,
                format: match kind {
                  NestedZip => "zip"
                  NestedTar => "tar"
                  _ => "unknown"
                },
                entry_count: 0,
                uncompressed_bytes: 0L,
                findings: [
                  finding(
                    "NESTED_EXTRACTION_FAILED",
                    Blocking,
                    nested_path,
                    "Nested archive could not be decoded for audit.",
                  ),
                ],
              }
              nested.push(nested_report)
            }
          }
        }
      }
    }
  }
}

///|
/// Recursively inspect ZIP/TAR children using bounded in-memory ZIP decoding.
pub fn audit_recursive(
  data : Bytes,
  limits? : Limits = Limits::default()
) -> RecursiveReport {
  let root = without_nested_warning(inspect_archive(data, limits~))
  let nested : Array[NestedAudit] = []
  let global_findings : Array[Finding] = []
  let flags : Array[Int] = [0, 0, 0, 0, 0, 0, 0]
  let counters : Array[Int] = [root.entry_count, 0, 0]
  let sizes : Array[Int64] = [root.total_uncompressed_bytes]
  let sniff_sizes : Array[Int64] = [0L]
  if counters[0] > limits.max_total_entries {
    add_global_once(
      global_findings,
      flags,
      2,
      "GLOBAL_ENTRY_BUDGET",
      "",
      "Root archive entries exceed the global limit.",
    )
  }
  if sizes[0] > limits.max_total_uncompressed_bytes {
    add_global_once(
      global_findings,
      flags,
      3,
      "GLOBAL_SIZE_BUDGET",
      "",
      "Root uncompressed bytes exceed the global limit.",
    )
  }
  audit_children(
    data,
    root,
    "",
    0,
    limits,
    nested,
    global_findings,
    flags,
    counters,
    sizes,
    sniff_sizes,
  )
  {
    root,
    nested,
    total_entries: counters[0],
    total_uncompressed_bytes: sizes[0],
    nested_archive_count: counters[1],
    max_depth: counters[2],
    global_findings,
  }
}

///|
pub fn RecursiveReport::to_text(self : RecursiveReport) -> String {
  let output = StringBuilder()
  output.write_string("MoonArchive Guard recursive: ")
  output.write_string(if self.is_safe() { "SAFE" } else { "BLOCKED" })
  output.write_string("\n")
  output.write_string("root=")
  output.write_string(self.root.format)
  output.write_string(" nested_archives=")
  output.write_string(self.nested_archive_count.to_string())
  output.write_string(" max_depth=")
  output.write_string(self.max_depth.to_string())
  output.write_string(" total_entries=")
  output.write_string(self.total_entries.to_string())
  output.write_string(" total_uncompressed=")
  output.write_string(self.total_uncompressed_bytes.to_string())
  output.write_string("\n")
  for item in self.nested {
    output.write_string("nested ")
    output.write_string(item.path)
    output.write_string(" depth=")
    output.write_string(item.depth.to_string())
    output.write_string(" format=")
    output.write_string(item.format)
    output.write_string(" status=")
    output.write_string(if item.is_safe() { "safe" } else { "blocked" })
    output.write_string("\n")
    for item_finding in item.findings {
      output.write_string("  ")
      output.write_string(item_finding.severity.label())
      output.write_string(" ")
      output.write_string(item_finding.code)
      output.write_string(": ")
      output.write_string(item_finding.detail)
      output.write_string("\n")
    }
  }
  for item in self.global_findings {
    output.write_string(item.severity.label())
    output.write_string(" ")
    output.write_string(item.code)
    output.write_string(": ")
    output.write_string(item.detail)
    output.write_string("\n")
  }
  output.to_string()
}

///|
pub fn RecursiveReport::to_json(self : RecursiveReport) -> String {
  let nested : Json = self.nested
    .map(item => {
      let findings : Json = item.findings
        .map(finding_value => {
          Map([
            ("code", @json.to_json(finding_value.code)),
            ("severity", @json.to_json(finding_value.severity.label())),
            ("path", @json.to_json(finding_value.path)),
            ("detail", @json.to_json(finding_value.detail)),
          ]) |> @json.to_json
        })
        |> @json.to_json
      Map([
        ("path", @json.to_json(item.path)),
        ("depth", @json.to_json(item.depth)),
        ("format", @json.to_json(item.format)),
        ("safe", @json.to_json(item.is_safe())),
        ("entry_count", @json.to_json(item.entry_count)),
        ("uncompressed_bytes", @json.to_json(item.uncompressed_bytes)),
        ("findings", findings),
      ]) |> @json.to_json
    })
    |> @json.to_json
  let global_findings : Json = self.global_findings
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
    ("root", self.root.json_value()),
    ("nested", nested),
    ("total_entries", @json.to_json(self.total_entries)),
    ("total_uncompressed_bytes", @json.to_json(self.total_uncompressed_bytes)),
    ("nested_archive_count", @json.to_json(self.nested_archive_count)),
    ("max_depth", @json.to_json(self.max_depth)),
    ("blocking_count", @json.to_json(self.blocking_count())),
    ("warning_count", @json.to_json(self.warning_count())),
    ("global_findings", global_findings),
  ]) |> @json.to_json
  object.stringify(indent=2)
}
