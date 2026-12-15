///|
fn baseline_error(text : String) -> String {
  try {
    ignore(Baseline::from_json(text))
    ""
  } catch {
    BaselineError(message) => message
  }
}

///|
test "baseline captures warning findings deterministically" {
  let findings = [
    finding("NESTED_ARCHIVE", Warning, "vendor/a.zip", "first detail"),
    finding("NESTED_ARCHIVE", Warning, "vendor/a.zip", "second detail"),
    finding("PATH_TRAVERSAL", Blocking, "../escape.txt", "blocked"),
    finding("GZIP_TAR_DECODED", Info, "", "info"),
  ]
  let baseline = Baseline::from_findings(findings)
  assert_eq(baseline.entries.length(), 1)
  assert_eq(baseline.entries[0].code, "NESTED_ARCHIVE")
  assert_eq(baseline.entries[0].path, "vendor/a.zip")
  assert_eq(baseline.entries[0].count, 2)
  let json = baseline.to_json()
  assert_eq(json.contains("moonarchive-guard-baseline/v1"), true)
  assert_eq(json.contains("\"count\": 2"), true)
  assert_eq(json.contains("PATH_TRAVERSAL"), false)
}

///|
test "baseline JSON round-trips without losing counts" {
  let original = Baseline::from_findings([
    finding("EXECUTABLE_CONTENT", Warning, "bin/run.sh", "script"),
    finding("EXECUTABLE_CONTENT", Warning, "bin/run.sh", "script"),
    finding("NESTED_ARCHIVE", Warning, "deps/lib.zip", "nested"),
  ])
  let restored = Baseline::from_json(original.to_json()) catch {
    BaselineError(message) => abort(message)
  }
  assert_eq(restored.warning_count(), 3)
  assert_eq(restored.to_json(), original.to_json())
}

///|
test "baseline accepts a leading UTF-8 BOM" {
  let text = "\u{feff}{\"schema\":\"moonarchive-guard-baseline/v1\",\"entries\":[]}"
  let baseline = Baseline::from_json(text) catch {
    BaselineError(message) => abort(message)
  }
  assert_eq(baseline.entries.length(), 0)
}

///|
test "baseline rejects unknown fields and unsupported schemas" {
  let unknown = baseline_error(
    "{\"schema\":\"moonarchive-guard-baseline/v1\",\"entries\":[],\"extra\":1}",
  )
  assert_eq(unknown.contains("Unknown baseline field"), true)
  let schema = baseline_error(
    "{\"schema\":\"moonarchive-guard-baseline/v2\",\"entries\":[]}",
  )
  assert_eq(schema.contains("Unsupported baseline schema"), true)
}

///|
test "baseline rejects duplicate entries and invalid counts" {
  let duplicate = baseline_error(
    "{\"schema\":\"moonarchive-guard-baseline/v1\",\"entries\":[{\"code\":\"A\",\"path\":\"x\",\"count\":1},{\"code\":\"A\",\"path\":\"x\",\"count\":1}]}",
  )
  assert_eq(duplicate.contains("Duplicate baseline entry"), true)
  let invalid = baseline_error(
    "{\"schema\":\"moonarchive-guard-baseline/v1\",\"entries\":[{\"code\":\"A\",\"path\":\"x\",\"count\":0}]}",
  )
  assert_eq(invalid.contains("count must be positive"), true)
  let nul = baseline_error(
    "{\"schema\":\"moonarchive-guard-baseline/v1\",\"entries\":[{\"code\":\"A\",\"path\":\"x\\u0000y\",\"count\":1}]}",
  )
  assert_eq(nul.contains("must not contain NUL"), true)
}

///|
test "baseline suppresses only the recorded number of matching warnings" {
  let baseline = Baseline::from_findings([
    finding("NESTED_ARCHIVE", Warning, "vendor/a.zip", "known"),
  ])
  let decision = baseline.evaluate_findings([
    finding("NESTED_ARCHIVE", Warning, "vendor/a.zip", "known"),
    finding("NESTED_ARCHIVE", Warning, "vendor/a.zip", "new occurrence"),
    finding("PATH_TRAVERSAL", Blocking, "../escape.txt", "blocked"),
  ])
  assert_eq(decision.suppressed_warnings, 1)
  assert_eq(decision.new_warnings, 1)
  assert_eq(decision.blocking_findings, 1)
  assert_eq(decision.is_clean(), false)
}

///|
test "baseline evaluates warnings across root nested and global scopes" {
  let root = {
    format: "zip",
    entry_count: 0,
    total_compressed_bytes: 0L,
    total_uncompressed_bytes: 0L,
    entries: [],
    findings: [
      finding("EXECUTABLE_CONTENT", Warning, "run.sh", "script"),
    ],
    extraction_plan: [],
  }
  let nested = [
    {
      path: "inner.zip",
      depth: 1,
      format: "zip",
      entry_count: 0,
      uncompressed_bytes: 0L,
      findings: [
        finding("NESTED_ARCHIVE", Warning, "inner.zip", "nested"),
      ],
    },
  ]
  let global = [
    finding("NESTED_SNIFF_BUDGET", Warning, "", "budget"),
  ]
  let report = {
    root,
    nested,
    total_entries: 0,
    total_uncompressed_bytes: 0L,
    nested_archive_count: 1,
    max_depth: 1,
    global_findings: global,
  }
  let baseline = Baseline::from_recursive_report(report)
  let decision = baseline.evaluate_recursive_report(report)
  assert_eq(baseline.warning_count(), 3)
  assert_eq(decision.suppressed_warnings, 3)
  assert_eq(decision.new_warnings, 0)
  assert_eq(decision.blocking_findings, 0)
  assert_eq(decision.is_clean(), true)
}
