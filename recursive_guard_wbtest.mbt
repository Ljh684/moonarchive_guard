///|
fn nested_zip_fixture(files : Array[(String, Bytes)]) -> Bytes {
  let archive = @zipc.Archive::empty()
  for item in files {
    let (path, data) = item
    let file = @zipc.File(@zipc.File::deflate_from_bytes(data))
    let archive_member = @zipc.Member::make(path, file) catch {
      _ => abort("failed to create ZIP test member")
    }
    archive.add(archive_member) |> ignore
  }
  archive.to_bytes() catch {
    _ => abort("failed to serialize ZIP test archive")
  }
}

///|
fn has_global(report : RecursiveReport, code : String) -> Bool {
  report.global_findings.any(item => item.code == code)
}

///|
fn nested_file_bytes(name : String, data : Bytes) -> Bytes {
  tar_fixture([
    { name, type_flag: 48, link_name: "", payload: data },
  ])
}

///|
test "recursive audit inspects ZIP inside ZIP" {
  let inner = nested_zip_fixture([("safe.txt", b"safe")])
  let outer = nested_zip_fixture([("nested/inner.zip", inner)])
  let audit = audit_recursive(outer)
  assert_eq(audit.is_safe(), true)
  assert_eq(audit.nested_archive_count, 1)
  assert_eq(audit.max_depth, 1)
  assert_eq(audit.nested[0].path, "nested/inner.zip")
  assert_eq(audit.nested[0].format, "zip")
}

///|
test "recursive audit surfaces a blocked inner ZIP" {
  let inner = nested_zip_fixture([("../../escape.txt", b"escape")])
  let outer = nested_zip_fixture([("nested/inner.zip", inner)])
  let audit = audit_recursive(outer)
  assert_eq(audit.is_safe(), false)
  assert_eq(audit.nested[0].findings.any(item => item.code == "PATH_TRAVERSAL"), true)
}

///|
test "recursive audit inspects TAR inside ZIP" {
  let inner = nested_file_bytes("safe.txt", b"safe")
  let outer = nested_zip_fixture([("nested/inner.tar", inner)])
  let audit = audit_recursive(outer)
  assert_eq(audit.is_safe(), true)
  assert_eq(audit.nested[0].format, "tar")
}

///|
test "recursive audit inspects ZIP inside TAR" {
  let inner = nested_zip_fixture([("safe.txt", b"safe")])
  let outer = nested_file_bytes("nested/inner.zip", inner)
  let audit = audit_recursive(outer)
  assert_eq(audit.is_safe(), true)
  assert_eq(audit.nested[0].format, "zip")
}

///|
test "recursive depth budget blocks deeper nesting" {
  let level_three = nested_zip_fixture([("safe.txt", b"safe")])
  let level_two = nested_zip_fixture([("level3.zip", level_three)])
  let level_one = nested_zip_fixture([("level2.zip", level_two)])
  let audit = audit_recursive(
    level_one,
    limits={ ..Limits::default(), max_nested_depth: 1 },
  )
  assert_eq(audit.is_safe(), false)
  assert_eq(has_global(audit, "NESTING_DEPTH_EXCEEDED"), true)
}

///|
test "recursive global byte budget blocks expansion" {
  let inner = nested_zip_fixture([("payload.bin", Bytes::repeat(b"a", 1000))])
  let outer = nested_zip_fixture([("inner.zip", inner)])
  let audit = audit_recursive(
    outer,
    limits={ ..Limits::default(), max_total_uncompressed_bytes: 100L },
  )
  assert_eq(audit.is_safe(), false)
  assert_eq(has_global(audit, "GLOBAL_SIZE_BUDGET"), true)
}

///|
test "recursive archive-count budget blocks additional members" {
  let first = nested_zip_fixture([("a.txt", b"a")])
  let second = nested_zip_fixture([("b.txt", b"b")])
  let outer = nested_zip_fixture([
    ("first.zip", first),
    ("second.zip", second),
  ])
  let audit = audit_recursive(
    outer,
    limits={ ..Limits::default(), max_nested_archives: 1 },
  )
  assert_eq(audit.is_safe(), false)
  assert_eq(has_global(audit, "NESTED_ARCHIVE_BUDGET"), true)
}

///|
test "compressed nested archives fail closed without a decompressor" {
  let outer = nested_zip_fixture([("inner.tar.gz", b"not-a-real-stream")])
  let audit = audit_recursive(outer)
  assert_eq(audit.is_safe(), false)
  assert_eq(
    audit.nested[0].findings.any(item => item.code == "NESTED_COMPRESSED_UNSUPPORTED"),
    true,
  )
}

///|
test "successful recursion replaces the outer nested warning" {
  let inner = nested_zip_fixture([("safe.txt", b"safe")])
  let outer = nested_zip_fixture([("inner.zip", inner)])
  let audit = audit_recursive(outer)
  assert_eq(audit.root.findings.any(item => item.code == "NESTED_ARCHIVE"), false)
  assert_eq(audit.warning_count(), 0)
}
