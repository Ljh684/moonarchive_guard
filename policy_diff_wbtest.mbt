///|
test "identical policies produce an empty diff" {
  let policy = Policy::default()
  let diff = policy.diff(policy)
  assert_eq(diff.changes.length(), 0)
  assert_eq(diff.tightened_count, 0)
  assert_eq(diff.loosened_count, 0)
  assert_eq(diff.unchanged_count, 17)
  assert_eq(diff.is_loosened(), false)
  assert_eq(diff.to_text().contains("IDENTICAL"), true)
}

///|
test "policy diff classifies numeric tightening and loosening" {
  let before = Policy::default()
  let after = Policy::from_limits({
    ..Limits::default(),
    max_entries: 9000,
    max_path_length: 2048,
    max_compression_ratio: 50.0,
  }) catch {
    PolicyError(message) => abort(message)
  }
  let diff = before.diff(after)
  assert_eq(diff.tightened_count, 2)
  assert_eq(diff.loosened_count, 1)
  assert_eq(diff.is_loosened(), true)
  assert_eq(diff.to_text().contains("LOOSENED max_path_length"), true)
  assert_eq(diff.to_text().contains("TIGHTENED max_entries"), true)
}

///|
test "policy diff classifies boolean policy changes" {
  let before = Policy::from_limits({
    ..Limits::default(),
    allow_hardlinks: true,
    reject_nested_archives: false,
  }) catch {
    PolicyError(message) => abort(message)
  }
  let after = Policy::from_limits({
    ..Limits::default(),
    allow_hardlinks: false,
    allow_symlinks: true,
    reject_nested_archives: true,
  }) catch {
    PolicyError(message) => abort(message)
  }
  let diff = before.diff(after)
  assert_eq(diff.tightened_count, 2)
  assert_eq(diff.loosened_count, 1)
  assert_eq(diff.to_text().contains("LOOSENED allow_symlinks"), true)
  assert_eq(diff.to_text().contains("TIGHTENED allow_hardlinks"), true)
  assert_eq(diff.to_text().contains("TIGHTENED reject_nested_archives"), true)
}

///|
test "policy diff JSON reports counts and directions" {
  let before = Policy::default()
  let after = Policy::from_limits({
    ..Limits::default(),
    max_nested_depth: 2,
    allow_encrypted_entries: true,
  }) catch {
    PolicyError(message) => abort(message)
  }
  let json = before.diff(after).to_json()
  assert_eq(json.contains("\"loosened\": true"), true)
  assert_eq(json.contains("\"tightened_count\": 1"), true)
  assert_eq(json.contains("\"loosened_count\": 1"), true)
  assert_eq(json.contains("\"field\": \"max_nested_depth\""), true)
  assert_eq(json.contains("\"direction\": \"loosened\""), true)
}
