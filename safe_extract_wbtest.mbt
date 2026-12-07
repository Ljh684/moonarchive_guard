///|
test "safe extraction returns only approved ZIP files" {
  let result = extract_archive(
    nested_zip_fixture([
      ("a.txt", b"hello"),
      ("dir/b.bin", b"\x00\x01\x02"),
    ]),
  )
  assert_eq(result.is_safe(), true)
  assert_eq(result.files.length(), 2)
  assert_eq(result.files[0].path, "a.txt")
  assert_eq(result.files[0].data, b"hello")
  assert_eq(result.files[1].path, "dir/b.bin")
  assert_eq(result.extracted_bytes, 8L)
}

///|
test "safe extraction skips TAR directories" {
  let result = extract_archive(
    tar_fixture([
      { name: "dir/", type_flag: 53, link_name: "", payload: b"" },
      { name: "dir/a.txt", type_flag: 48, link_name: "", payload: b"tar" },
    ]),
  )
  assert_eq(result.is_safe(), true)
  assert_eq(result.files.length(), 1)
  assert_eq(result.files[0].path, "dir/a.txt")
  assert_eq(result.files[0].data, b"tar")
}

///|
test "unsafe archive produces no extracted files" {
  let result = extract_archive(
    nested_zip_fixture([("../../escape.txt", b"escape")]),
  )
  assert_eq(result.is_safe(), false)
  assert_eq(result.files.length(), 0)
  assert_eq(
    result.findings.any(item => item.code == "EXTRACTION_BLOCKED"),
    true,
  )
}

///|
test "checksum mismatch fails extraction closed" {
  let data = nested_zip_fixture([("a.txt", b"hello")])
  let bytes = data.to_fixedarray()
  let name_length = @utf8.encode("a.txt").length()
  bytes[30 + name_length] = b'X'
  let result = extract_archive(Bytes::from_array(bytes))
  assert_eq(result.is_safe(), false)
  assert_eq(result.files.length(), 0)
  assert_eq(
    result.findings.any(item => item.code == "EXTRACTION_FAILED"),
    true,
  )
}

///|
test "ZIP64 entries use the same safe extraction path" {
  let result = extract_archive(zip64_fixture("zip64.txt", b"zip64 data"))
  assert_eq(result.is_safe(), true)
  assert_eq(result.files[0].path, "zip64.txt")
  assert_eq(result.files[0].data, b"zip64 data")
}

///|
test "extraction JSON omits file contents" {
  let result = extract_archive(
    nested_zip_fixture([("a.txt", b"hello")]),
  )
  let json = result.to_json()
  assert_eq(json.contains("\"path\": \"a.txt\""), true)
  assert_eq(json.contains("\"size\": \"5\""), true)
  assert_eq(json.contains("hello"), false)
}

///|
test "file used as a parent directory is blocked" {
  let result = extract_archive(
    nested_zip_fixture([
      ("a", b"file"),
      ("a/b.txt", b"nested"),
    ]),
  )
  assert_eq(result.is_safe(), false)
  assert_eq(
    result.findings.any(item => item.code == "PATH_FILE_DIR_CONFLICT"),
    true,
  )
}
