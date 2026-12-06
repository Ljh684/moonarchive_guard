///|
test "malformed archives fail closed" {
  let report = @moonarchive_guard.inspect_zip(b"not a zip")
  assert_eq(report.is_safe(), false)
  assert_eq(report.findings[0].code, "ZIP_MALFORMED")
}
