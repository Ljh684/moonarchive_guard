///|
/// One deterministic case executed by the built-in security self-check.
pub(all) struct SelfCheckCase {
  name : String
  passed : Bool
  expected : String
  observed : String
}

///|
/// Summary of the built-in adversarial corpus.
pub(all) struct SelfCheckReport {
  cases : Array[SelfCheckCase]
  passed : Int
  failed : Int
}

///|
pub fn SelfCheckReport::is_ok(self : SelfCheckReport) -> Bool {
  self.failed == 0 && self.cases.length() > 0
}

///|
pub fn SelfCheckReport::to_text(self : SelfCheckReport) -> String {
  let output = StringBuilder()
  output.write_string(
    if self.is_ok() {
      "MoonArchive Guard self-check: PASS\n"
    } else {
      "MoonArchive Guard self-check: FAIL\n"
    },
  )
  output.write_string("passed=")
  output.write_string(self.passed.to_string())
  output.write_string(" failed=")
  output.write_string(self.failed.to_string())
  output.write_string("\n")
  for item in self.cases {
    output.write_string(if item.passed { "PASS " } else { "FAIL " })
    output.write_string(item.name)
    output.write_string(": ")
    output.write_string(item.observed)
    if !item.passed {
      output.write_string(" (expected ")
      output.write_string(item.expected)
      output.write_string(")")
    }
    output.write_string("\n")
  }
  output.to_string()
}

///|
pub fn SelfCheckReport::to_json(self : SelfCheckReport) -> String {
  let cases : Json = self.cases
    .map(item => {
      Map([
        ("name", @json.to_json(item.name)),
        ("passed", @json.to_json(item.passed)),
        ("expected", @json.to_json(item.expected)),
        ("observed", @json.to_json(item.observed)),
      ]) |> @json.to_json
    })
    |> @json.to_json
  let document : Json = Map([
    ("ok", @json.to_json(self.is_ok())),
    ("passed", @json.to_json(self.passed)),
    ("failed", @json.to_json(self.failed)),
    ("cases", cases),
  ]) |> @json.to_json
  document.stringify(indent=2)
}

///|
fn self_check_put_u16(bytes : Array[Byte], value : Int) -> Unit {
  bytes.push((value & 0xFF).to_byte())
  bytes.push(((value >> 8) & 0xFF).to_byte())
}

///|
fn self_check_put_u32(bytes : Array[Byte], value : Int64) -> Unit {
  bytes.push((value & 0xFFL).to_byte())
  bytes.push(((value >> 8) & 0xFFL).to_byte())
  bytes.push(((value >> 16) & 0xFFL).to_byte())
  bytes.push(((value >> 24) & 0xFFL).to_byte())
}

///|
fn self_check_zip(
  path : String,
  raw : Bytes,
  compression_method : Int,
  declared_uncompressed_size : Int64,
  corrupt_crc : Bool
) -> Bytes {
  let name = @utf8.encode(path)
  let compressed = if compression_method == 8 {
    @flate.deflate_all(raw)
  } else {
    raw
  }
  let actual_crc = crc32(raw).to_uint64().reinterpret_as_int64()
  let crc = if corrupt_crc { actual_crc ^ 1L } else { actual_crc }
  let bytes : Array[Byte] = []
  self_check_put_u32(bytes, 0x04034B50L)
  self_check_put_u16(bytes, 20)
  self_check_put_u16(bytes, 0x0800)
  self_check_put_u16(bytes, compression_method)
  self_check_put_u16(bytes, 0)
  self_check_put_u16(bytes, 0)
  self_check_put_u32(bytes, crc)
  self_check_put_u32(bytes, compressed.length().to_int64())
  self_check_put_u32(bytes, declared_uncompressed_size)
  self_check_put_u16(bytes, name.length())
  self_check_put_u16(bytes, 0)
  for value in name {
    bytes.push(value)
  }
  for value in compressed {
    bytes.push(value)
  }
  let central_offset = bytes.length().to_int64()
  let central : Array[Byte] = []
  self_check_put_u32(central, 0x02014B50L)
  self_check_put_u16(central, 20)
  self_check_put_u16(central, 20)
  self_check_put_u16(central, 0x0800)
  self_check_put_u16(central, compression_method)
  self_check_put_u16(central, 0)
  self_check_put_u16(central, 0)
  self_check_put_u32(central, crc)
  self_check_put_u32(central, compressed.length().to_int64())
  self_check_put_u32(central, declared_uncompressed_size)
  self_check_put_u16(central, name.length())
  self_check_put_u16(central, 0)
  self_check_put_u16(central, 0)
  self_check_put_u16(central, 0)
  self_check_put_u16(central, 0)
  self_check_put_u32(central, 0x81A4L << 16)
  self_check_put_u32(central, 0)
  for value in name {
    central.push(value)
  }
  for value in central {
    bytes.push(value)
  }
  self_check_put_u32(bytes, 0x06054B50L)
  self_check_put_u16(bytes, 0)
  self_check_put_u16(bytes, 0)
  self_check_put_u16(bytes, 1)
  self_check_put_u16(bytes, 1)
  self_check_put_u32(bytes, central.length().to_int64())
  self_check_put_u32(bytes, central_offset)
  self_check_put_u16(bytes, 0)
  Bytes::from_iter(bytes.iter())
}

///|
fn self_check_write_octal(
  header : FixedArray[Byte],
  offset : Int,
  width : Int,
  value : Int64
) -> Unit {
  let digits = width - 1
  let mut remaining = value
  for index in 0..<digits {
    header[offset + digits - 1 - index] = (48 + (remaining & 7L).to_int()).to_byte()
    remaining = remaining >> 3
  }
  header[offset + digits] = b'\x00'
}

///|
fn self_check_tar(
  path : String,
  payload : Bytes,
  type_flag : Int,
  link_name : String
) -> Bytes {
  let header = FixedArray::make(512, b'\x00')
  let name = @utf8.encode(path)
  for index in 0..<name.length().min(100) {
    header[index] = name[index]
  }
  self_check_write_octal(header, 100, 8, 420L)
  self_check_write_octal(header, 108, 8, 0L)
  self_check_write_octal(header, 116, 8, 0L)
  self_check_write_octal(header, 124, 12, payload.length().to_int64())
  self_check_write_octal(header, 136, 12, 0L)
  for index in 148..<156 {
    header[index] = b' '
  }
  header[156] = type_flag.to_byte()
  let link = @utf8.encode(link_name)
  for index in 0..<link.length().min(100) {
    header[157 + index] = link[index]
  }
  let magic = b"ustar\x00"
  for index in 0..<magic.length() {
    header[257 + index] = magic[index]
  }
  header[263] = b'0'
  header[264] = b'0'
  let mut checksum = 0
  for value in header {
    checksum = checksum + value.to_int()
  }
  let mut remaining = checksum
  for index in 0..<6 {
    header[153 - index] = (48 + (remaining & 7)).to_byte()
    remaining = remaining >> 3
  }
  header[154] = b'\x00'
  header[155] = b' '
  let output : Array[Byte] = []
  for value in header {
    output.push(value)
  }
  for value in payload {
    output.push(value)
  }
  let padding = (512 - (payload.length() % 512)) % 512
  for _ in 0..<padding {
    output.push(b'\x00')
  }
  for _ in 0..<1024 {
    output.push(b'\x00')
  }
  Bytes::from_iter(output.iter())
}

///|
fn self_check_report_case(
  name : String,
  report : Report,
  expected_safe : Bool,
  expected_format : String,
  expected_code : String
) -> SelfCheckCase {
  let code_present = expected_code == "" ||
    report.findings.any(item => item.code == expected_code)
  let passed = report.is_safe() == expected_safe &&
    (expected_format == "" || report.format == expected_format) &&
    code_present
  let expected = "safe=" + expected_safe.to_string() + " format=" +
    expected_format + " code=" +
    (if expected_code == "" { "-" } else { expected_code })
  let observed_code = if expected_code == "" {
    "-"
  } else if code_present {
    expected_code
  } else {
    "missing:" + expected_code
  }
  let observed = "safe=" + report.is_safe().to_string() + " format=" +
    report.format + " entries=" + report.entry_count.to_string() + " code=" +
    observed_code
  { name, passed, expected, observed }
}

///|
fn self_check_recursive_has(
  report : RecursiveReport,
  code : String
) -> Bool {
  if report.root.findings.any(item => item.code == code) ||
    report.global_findings.any(item => item.code == code) {
    return true
  }
  report.nested.any(item => item.findings.any(finding => finding.code == code))
}

///|
fn self_check_recursive_case(
  name : String,
  report : RecursiveReport,
  expected_safe : Bool,
  expected_nested : Int,
  expected_code : String
) -> SelfCheckCase {
  let code_present = expected_code == "" ||
    self_check_recursive_has(report, expected_code)
  let passed = report.is_safe() == expected_safe &&
    report.nested_archive_count == expected_nested && code_present
  let expected = "safe=" + expected_safe.to_string() + " nested=" +
    expected_nested.to_string() + " code=" +
    (if expected_code == "" { "-" } else { expected_code })
  let observed_code = if expected_code == "" {
    "-"
  } else if code_present {
    expected_code
  } else {
    "missing:" + expected_code
  }
  let observed = "safe=" + report.is_safe().to_string() + " nested=" +
    report.nested_archive_count.to_string() + " code=" + observed_code
  { name, passed, expected, observed }
}

///|
fn self_check_extraction_case(
  name : String,
  report : ExtractionReport,
  expected_safe : Bool,
  expected_files : Int,
  expected_code : String,
  expected_content : Bytes?
) -> SelfCheckCase {
  let code_present = expected_code == "" ||
    report.findings.any(item => item.code == expected_code)
  let content_present = match expected_content {
    Some(value) =>
      report.files.length() == 1 && report.files[0].data == value
    None => true
  }
  let passed = report.is_safe() == expected_safe &&
    report.files.length() == expected_files && code_present && content_present
  let expected = "safe=" + expected_safe.to_string() + " files=" +
    expected_files.to_string() + " code=" +
    (if expected_code == "" { "-" } else { expected_code })
  let observed_code = if expected_code == "" {
    "-"
  } else if code_present {
    expected_code
  } else {
    "missing:" + expected_code
  }
  let observed = "safe=" + report.is_safe().to_string() + " files=" +
    report.files.length().to_string() + " code=" + observed_code
  { name, passed, expected, observed }
}

///|
fn self_check_bool_case(
  name : String,
  passed : Bool,
  expected : String
) -> SelfCheckCase {
  {
    name,
    passed,
    expected,
    observed: if passed { expected } else { "not satisfied" },
  }
}

///|
fn self_check_policy_rejects_unknown() -> Bool {
  try {
    ignore(
      Policy::from_json(
        "{\"schema\":\"moonarchive-guard/v1\",\"unknown_field\":1}",
      ),
    )
    false
  } catch {
    PolicyError(message) => message.contains("Unknown policy field")
  }
}

///|
fn self_check_effective_policy() -> Bool {
  try {
    let policy = Policy::from_limits({
      ..Limits::default(),
      max_entries: 25,
      max_nested_depth: 0,
    })
    let restored = Policy::from_json(policy.to_json())
    restored.limits.max_entries == 25 &&
    restored.limits.max_nested_depth == 0 &&
    restored.limits.max_total_entries == Limits::default().max_total_entries
  } catch {
    _ => false
  }
}

///|
fn self_check_policy_directions() -> Bool {
  try {
    let before = Policy::default()
    let looser = Policy::from_limits({
      ..Limits::default(),
      max_entries: 10001,
      max_nested_depth: 4,
    })
    let tighter = Policy::from_limits({
      ..Limits::default(),
      max_entries: 9999,
      reject_nested_archives: true,
    })
    let loose_diff = before.diff(looser)
    let tight_diff = before.diff(tighter)
    loose_diff.is_loosened() &&
    loose_diff.loosened_count == 2 &&
    tight_diff.loosened_count == 0 &&
    tight_diff.tightened_count == 2
  } catch {
    _ => false
  }
}

///|
fn self_check_mutation_sweep(safe_zip : Bytes, safe_tar : Bytes) -> Bool {
  let structural_offsets : ReadOnlyArray[Int] = [
    0, 1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
  ]
  for offset in structural_offsets {
    let bytes = safe_zip.to_fixedarray()
    let eocd = bytes.length() - 22
    bytes[eocd + offset] = bytes[eocd + offset] ^ b'\x01'
    if inspect_archive(Bytes::from_array(bytes)).is_safe() {
      return false
    }
  }
  for offset in 0..<48 {
    let bytes = safe_tar.to_fixedarray()
    bytes[offset] = bytes[offset] ^ b'\x01'
    if inspect_tar(Bytes::from_array(bytes)).is_safe() {
      return false
    }
  }
  true
}

///|
/// Execute the deterministic adversarial corpus covered by the release gate.
pub fn run_self_check() -> SelfCheckReport {
  let cases : Array[SelfCheckCase] = []
  let safe_zip = self_check_zip("docs/readme.txt", b"hello", 0, 5L, false)
  cases.push(
    self_check_report_case(
      "zip-safe",
      inspect_archive(safe_zip),
      true,
      "zip",
      "",
    ),
  )
  let traversal_zip = self_check_zip(
    "../escape.txt",
    b"escape",
    0,
    6L,
    false,
  )
  let traversal_report = inspect_archive(traversal_zip)
  cases.push(
    self_check_report_case(
      "zip-traversal",
      traversal_report,
      false,
      "zip",
      "PATH_TRAVERSAL",
    ),
  )
  let bomb_zip = self_check_zip(
    "bomb.bin",
    b"0123456789",
    0,
    100_000L,
    false,
  )
  cases.push(
    self_check_report_case(
      "zip-compression-ratio",
      inspect_archive(bomb_zip),
      false,
      "zip",
      "COMPRESSION_RATIO",
    ),
  )
  let multidisk_bytes = safe_zip.to_fixedarray()
  multidisk_bytes[multidisk_bytes.length() - 22 + 4] = b'\x01'
  cases.push(
    self_check_report_case(
      "zip-multidisk",
      inspect_archive(Bytes::from_array(multidisk_bytes)),
      false,
      "zip",
      "ZIP_MULTIDISK_UNSUPPORTED",
    ),
  )
  let mutated_eocd = safe_zip.to_fixedarray()
  mutated_eocd[mutated_eocd.length() - 22] = b'\x00'
  cases.push(
    self_check_report_case(
      "zip-mutated-eocd",
      inspect_archive(Bytes::from_array(mutated_eocd)),
      false,
      "zip",
      "ZIP_MALFORMED",
    ),
  )
  let safe_tar = self_check_tar("docs/readme.txt", b"hello", 48, "")
  cases.push(
    self_check_report_case(
      "tar-safe",
      inspect_archive(safe_tar),
      true,
      "tar",
      "",
    ),
  )
  cases.push(
    self_check_report_case(
      "tar-traversal",
      inspect_archive(self_check_tar("../escape.txt", b"escape", 48, "")),
      false,
      "tar",
      "PATH_TRAVERSAL",
    ),
  )
  cases.push(
    self_check_report_case(
      "tar-symlink",
      inspect_archive(self_check_tar("link", b"", 50, "../outside")),
      false,
      "tar",
      "TAR_SYMLINK_BLOCKED",
    ),
  )
  let mutated_tar = safe_tar.to_fixedarray()
  mutated_tar[0] = mutated_tar[0] ^ b'\x01'
  cases.push(
    self_check_report_case(
      "tar-mutated-checksum",
      inspect_tar(Bytes::from_array(mutated_tar)),
      false,
      "tar",
      "TAR_CHECKSUM_MISMATCH",
    ),
  )
  let gzip_tar = @gzip.compress(safe_tar)
  cases.push(
    self_check_report_case(
      "gzip-tar-safe",
      inspect_archive(gzip_tar),
      true,
      "tar.gz",
      "GZIP_TAR_DECODED",
    ),
  )
  cases.push(
    self_check_report_case(
      "gzip-trailing-bytes",
      inspect_archive(gzip_tar + b"trailing"),
      false,
      "tar.gz",
      "GZIP_INVALID",
    ),
  )
  let inner_safe = self_check_zip("a.txt", b"safe", 0, 4L, false)
  let nested_safe = self_check_zip(
    "inner.zip",
    inner_safe,
    0,
    inner_safe.length().to_int64(),
    false,
  )
  cases.push(
    self_check_recursive_case(
      "nested-zip-safe",
      audit_recursive(nested_safe),
      true,
      1,
      "",
    ),
  )
  let inner_unsafe = self_check_zip(
    "../escape.txt",
    b"escape",
    0,
    6L,
    false,
  )
  let nested_unsafe = self_check_zip(
    "inner.zip",
    inner_unsafe,
    0,
    inner_unsafe.length().to_int64(),
    false,
  )
  cases.push(
    self_check_recursive_case(
      "nested-zip-traversal",
      audit_recursive(nested_unsafe),
      false,
      1,
      "PATH_TRAVERSAL",
    ),
  )
  let deflate_payload = b"bounded deflate"
  let deflated = self_check_zip(
    "payload.txt",
    deflate_payload,
    8,
    deflate_payload.length().to_int64(),
    false,
  )
  cases.push(
    self_check_extraction_case(
      "deflate-zip-extract",
      extract_archive(deflated),
      true,
      1,
      "",
      Some(deflate_payload),
    ),
  )
  let corrupt_deflated = self_check_zip(
    "payload.txt",
    deflate_payload,
    8,
    deflate_payload.length().to_int64(),
    true,
  )
  cases.push(
    self_check_extraction_case(
      "deflate-zip-corrupt-crc",
      extract_archive(corrupt_deflated),
      false,
      0,
      "EXTRACTION_FAILED",
      None,
    ),
  )
  cases.push(
    self_check_report_case(
      "unknown-format",
      inspect_archive(b"plain text"),
      false,
      "unknown",
      "ARCHIVE_FORMAT_UNKNOWN",
    ),
  )
  cases.push(
    self_check_bool_case(
      "mutation-sweep-66",
      self_check_mutation_sweep(safe_zip, safe_tar),
      "blocked=66/66",
    ),
  )
  cases.push(
    self_check_bool_case(
      "policy-rejects-unknown-field",
      self_check_policy_rejects_unknown(),
      "rejects=true",
    ),
  )
  cases.push(
    self_check_bool_case(
      "effective-policy-snapshot",
      self_check_effective_policy(),
      "roundtrip=true",
    ),
  )
  cases.push(
    self_check_bool_case(
      "policy-diff-directions",
      self_check_policy_directions(),
      "loosened=2+tightened=2",
    ),
  )
  let json = traversal_report.to_json()
  cases.push(
    self_check_bool_case(
      "json-report-stable",
      json.contains("\"safe\": false") &&
      json.contains("\"code\": \"PATH_TRAVERSAL\""),
      "safe=false+code=PATH_TRAVERSAL",
    ),
  )
  let sarif = traversal_report.to_sarif()
  cases.push(
    self_check_bool_case(
      "sarif-2.1.0",
      sarif.contains("2.1.0") && sarif.contains("PATH_TRAVERSAL"),
      "version=2.1.0+code=PATH_TRAVERSAL",
    ),
  )
  let warning_report = inspect_archive(
    self_check_zip("vendor/runtime.zip", b"data", 0, 4L, false),
  )
  let warning_baseline = Baseline::from_report(warning_report)
  let known_warning = warning_baseline.evaluate_report(warning_report)
  let changed_warning = warning_baseline.evaluate_report(
    inspect_archive(
      self_check_zip("vendor/other.zip", b"data", 0, 4L, false),
    ),
  )
  cases.push(
    self_check_bool_case(
      "baseline-suppresses-known-warning",
      known_warning.suppressed_warnings == 1 &&
      known_warning.new_warnings == 0 &&
      known_warning.blocking_findings == 0 &&
      changed_warning.new_warnings == 1,
      "matched=1+new=1",
    ),
  )
  let blocking_baseline = Baseline::from_report(traversal_report)
  let blocking_decision = blocking_baseline.evaluate_report(traversal_report)
  cases.push(
    self_check_bool_case(
      "baseline-never-suppresses-blocking",
      blocking_baseline.warning_count() == 0 &&
      blocking_decision.blocking_findings > 0 &&
      !blocking_decision.is_clean(),
      "warnings=0+blocking>0",
    ),
  )
  let passed = cases.filter(item => item.passed).length()
  { cases, passed, failed: cases.length() - passed }
}
