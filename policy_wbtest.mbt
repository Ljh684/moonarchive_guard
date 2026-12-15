///|
fn policy_error(text : String) -> String {
  try {
    ignore(Policy::from_json(text))
    ""
  } catch {
    PolicyError(message) => message
  }
}

///|
test "minimal policy inherits defaults" {
  let text =
    #|{"schema":"moonarchive-guard/v1"}
  let policy = Policy::from_json(text) catch {
    PolicyError(message) => abort(message)
  }
  let defaults = Limits::default()
  assert_eq(policy.limits.max_entries, defaults.max_entries)
  assert_eq(policy.limits.max_nested_depth, defaults.max_nested_depth)
  assert_eq(policy.limits.max_total_sniff_bytes, defaults.max_total_sniff_bytes)
}

///|
test "policy accepts a leading UTF-8 BOM" {
  let text = "\u{feff}{\"schema\":\"moonarchive-guard/v1\",\"max_entries\":12}"
  let policy = Policy::from_json(text) catch {
    PolicyError(message) => abort(message)
  }
  assert_eq(policy.limits.max_entries, 12)
}

///|
test "policy parses explicit limits and booleans" {
  let text =
    #|{
    #|  "schema": "moonarchive-guard/v1",
    #|  "max_entries": 42,
    #|  "max_entry_bytes": 1024,
    #|  "max_uncompressed_bytes": "4096",
    #|  "max_compression_ratio": 50.5,
    #|  "allow_symlinks": true,
    #|  "max_nested_depth": 2,
    #|  "max_nested_archives": 5,
    #|  "max_total_entries": 100,
    #|  "max_total_uncompressed_bytes": 8192,
    #|  "max_sniff_entry_bytes": 512,
    #|  "max_total_sniff_bytes": 2048,
    #|  "max_compressed_stream_bytes": 2048
    #|}
  let policy = Policy::from_json(text) catch {
    PolicyError(message) => abort(message)
  }
  assert_eq(policy.limits.max_entries, 42)
  assert_eq(policy.limits.max_entry_bytes, 1024L)
  assert_eq(policy.limits.max_uncompressed_bytes, 4096L)
  assert_eq(policy.limits.max_compression_ratio, 50.5)
  assert_eq(policy.limits.allow_symlinks, true)
  assert_eq(policy.limits.max_nested_depth, 2)
  assert_eq(policy.limits.max_nested_archives, 5)
  assert_eq(policy.limits.max_total_sniff_bytes, 2048L)
  assert_eq(policy.limits.max_compressed_stream_bytes, 2048L)
}

///|
test "unknown policy fields fail closed" {
  let text =
    #|{"schema":"moonarchive-guard/v1","max_file_size":1}
  let message = policy_error(text)
  assert_eq(message.contains("Unknown policy field"), true)
}

///|
test "unsupported schema is rejected" {
  let text =
    #|{"schema":"moonarchive-guard/v2"}
  let message = policy_error(text)
  assert_eq(message.contains("Unsupported policy schema"), true)
}

///|
test "invalid policy combinations are rejected" {
  let text =
    #|{
    #|  "schema": "moonarchive-guard/v1",
    #|  "max_entries": 100,
    #|  "max_total_entries": 10
    #|}
  let message = policy_error(text)
  assert_eq(message.contains("cannot exceed max_total_entries"), true)
}

///|
test "policy JSON round-trips the effective limits" {
  let text =
    #|{
    #|  "schema": "moonarchive-guard/v1",
    #|  "max_entries": 12,
    #|  "max_entry_bytes": 2048,
    #|  "max_nested_depth": 1,
    #|  "max_sniff_entry_bytes": 1024,
    #|  "max_total_sniff_bytes": 4096
    #|}
  let original = Policy::from_json(text) catch {
    PolicyError(message) => abort(message)
  }
  let restored = Policy::from_json(original.to_json()) catch {
    PolicyError(message) => abort(message)
  }
  assert_eq(restored.limits.max_entries, 12)
  assert_eq(restored.limits.max_entry_bytes, 2048L)
  assert_eq(restored.limits.max_nested_depth, 1)
  assert_eq(restored.limits.max_total_sniff_bytes, 4096L)
}

///|
test "policy snapshot serializes merged effective limits" {
  let limits = {
    ..Limits::default(),
    max_entries: 25,
    max_nested_depth: 0,
    max_nested_archives: 0,
    allow_symlinks: true,
  }
  let policy = Policy::from_limits(limits) catch {
    PolicyError(message) => abort(message)
  }
  let restored = Policy::from_json(policy.to_json()) catch {
    PolicyError(message) => abort(message)
  }
  assert_eq(restored.schema, "moonarchive-guard/v1")
  assert_eq(restored.limits.max_entries, 25)
  assert_eq(restored.limits.max_nested_depth, 0)
  assert_eq(restored.limits.max_nested_archives, 0)
  assert_eq(restored.limits.allow_symlinks, true)
}
