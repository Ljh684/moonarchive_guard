///|
test "built-in adversarial self-check passes" {
  let report = run_self_check()
  assert_eq(report.is_ok(), true)
  assert_eq(report.cases.length(), 24)
  assert_eq(report.passed, 24)
  assert_eq(report.failed, 0)
}

///|
test "self-check output is machine-readable and complete" {
  let report = run_self_check()
  let text = report.to_text()
  let json = report.to_json()
  assert_eq(text.contains("MoonArchive Guard self-check: PASS"), true)
  assert_eq(text.contains("PASS policy-rejects-unknown-field"), true)
  assert_eq(json.contains("\"ok\": true"), true)
  assert_eq(json.contains("\"failed\": 0"), true)
  assert_eq(json.contains("\"name\": \"nested-zip-traversal\""), true)
}
