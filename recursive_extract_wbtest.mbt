///|
test "recursive extraction flattens nested ZIP paths" {
  let inner = nested_zip_fixture([
    ("a.txt", b"hello"),
    ("dir/b.bin", b"\x00\x01"),
  ])
  let outer = nested_zip_fixture([("inner.zip", inner)])
  let extraction = extract_recursive_archive(outer)
  assert_eq(extraction.is_safe(), true)
  assert_eq(extraction.files.length(), 2)
  assert_eq(extraction.files[0].path, "inner.zip!/a.txt")
  assert_eq(extraction.files[0].data, b"hello")
  assert_eq(extraction.files[1].path, "inner.zip!/dir/b.bin")
}

///|
test "recursive extraction expands nested TAR files" {
  let inner = tar_fixture([
    {
      name: "inside.txt",
      type_flag: 48,
      link_name: "",
      payload: b"tar nested",
    },
  ])
  let outer = nested_zip_fixture([("inner.tar", inner)])
  let extraction = extract_recursive_archive(outer)
  assert_eq(extraction.is_safe(), true)
  assert_eq(extraction.files[0].path, "inner.tar!/inside.txt")
  assert_eq(extraction.files[0].data, b"tar nested")
}

///|
test "unsafe nested archive yields no recursive files" {
  let inner = nested_zip_fixture([("../../escape.txt", b"escape")])
  let outer = nested_zip_fixture([("inner.zip", inner)])
  let extraction = extract_recursive_archive(outer)
  assert_eq(extraction.is_safe(), false)
  assert_eq(extraction.files.length(), 0)
  assert_eq(
    extraction.findings.any(
      item => item.code == "RECURSIVE_EXTRACTION_BLOCKED",
    ),
    true,
  )
}

///|
test "recursive extraction enforces logical path length" {
  let inner = nested_zip_fixture([("this-is-a-long-name.txt", b"data")])
  let outer = nested_zip_fixture([("inner.zip", inner)])
  let extraction = extract_recursive_archive(
    outer,
    limits={ ..Limits::default(), max_path_length: 25 },
  )
  assert_eq(extraction.is_safe(), false)
  assert_eq(
    extraction.findings.any(
      item => item.code == "RECURSIVE_PATH_TOO_LONG",
    ),
    true,
  )
}

///|
test "recursive extraction JSON lists flattened paths without contents" {
  let inner = nested_zip_fixture([("a.txt", b"hello")])
  let outer = nested_zip_fixture([("inner.zip", inner)])
  let json = extract_recursive_archive(outer).to_json()
  assert_eq(json.contains("\"path\": \"inner.zip!/a.txt\""), true)
  assert_eq(json.contains("hello"), false)
}
