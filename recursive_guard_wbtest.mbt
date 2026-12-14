///|
fn nested_zip_fixture_with_method(
  files : Array[(String, Bytes)],
  compression_method : Int,
  corrupt_crc : Bool
) -> Bytes {
  let bytes : Array[Byte] = []
  let central_entries : Array[Byte] = []
  for item in files {
    let (path, data) = item
    let name = @utf8.encode(path)
    let compressed = if compression_method == 8 {
      @flate.deflate_all(data)
    } else {
      data
    }
    let actual_crc = crc32(data).to_uint64().reinterpret_as_int64()
    let crc = if corrupt_crc { actual_crc ^ 1L } else { actual_crc }
    let local_offset = bytes.length().to_int64()
    put_u32(bytes, 0x04034B50L)
    put_u16(bytes, 20)
    put_u16(bytes, 0x0800)
    put_u16(bytes, compression_method)
    put_u16(bytes, 0)
    put_u16(bytes, 0)
    put_u32(bytes, crc)
    put_u32(bytes, compressed.length().to_int64())
    put_u32(bytes, data.length().to_int64())
    put_u16(bytes, name.length())
    put_u16(bytes, 0)
    for value in name {
      bytes.push(value)
    }
    for value in compressed {
      bytes.push(value)
    }

    put_u32(central_entries, 0x02014B50L)
    put_u16(central_entries, 20)
    put_u16(central_entries, 20)
    put_u16(central_entries, 0x0800)
    put_u16(central_entries, compression_method)
    put_u16(central_entries, 0)
    put_u16(central_entries, 0)
    put_u32(central_entries, crc)
    put_u32(central_entries, compressed.length().to_int64())
    put_u32(central_entries, data.length().to_int64())
    put_u16(central_entries, name.length())
    put_u16(central_entries, 0)
    put_u16(central_entries, 0)
    put_u16(central_entries, 0)
    put_u16(central_entries, 0)
    put_u32(central_entries, 0x81A4L << 16)
    put_u32(central_entries, local_offset)
    for value in name {
      central_entries.push(value)
    }
  }
  let central_offset = bytes.length().to_int64()
  let central_size = central_entries.length().to_int64()
  for value in central_entries {
    bytes.push(value)
  }
  put_u32(bytes, 0x06054B50L)
  put_u16(bytes, 0)
  put_u16(bytes, 0)
  put_u16(bytes, files.length())
  put_u16(bytes, files.length())
  put_u32(bytes, central_size)
  put_u32(bytes, central_offset)
  put_u16(bytes, 0)
  Bytes::from_iter(bytes.iter())
}

///|
fn nested_zip_fixture(files : Array[(String, Bytes)]) -> Bytes {
  nested_zip_fixture_with_method(files, 0, false)
}

///|
fn nested_deflated_zip_fixture(files : Array[(String, Bytes)]) -> Bytes {
  nested_zip_fixture_with_method(files, 8, false)
}

///|
fn nested_deflated_bad_crc_fixture(files : Array[(String, Bytes)]) -> Bytes {
  nested_zip_fixture_with_method(files, 8, true)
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
test "safe extraction decodes deflated ZIP payload" {
  let archive = nested_deflated_zip_fixture([
    ("docs/readme.txt", b"bounded deflate payload"),
  ])
  let extraction = extract_archive(archive)
  assert_eq(extraction.is_safe(), true)
  assert_eq(extraction.files.length(), 1)
  assert_eq(extraction.files[0].path, "docs/readme.txt")
  assert_eq(extraction.files[0].data, b"bounded deflate payload")
}

///|
test "deflated ZIP with mismatched CRC fails extraction" {
  let archive = nested_deflated_bad_crc_fixture([
    ("docs/readme.txt", b"bounded deflate payload"),
  ])
  let extraction = extract_archive(archive)
  assert_eq(extraction.is_safe(), false)
  assert_eq(
    extraction.findings.any(item => item.code == "EXTRACTION_FAILED"),
    true,
  )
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
  let outer = nested_zip_fixture([("inner.tar.gz", b"\x1F\x8Bnot-a-real-stream")])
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

///|
test "content sniff identifies ZIP and TAR without extension" {
  let zip_data = nested_zip_fixture([("a.txt", b"a")])
  let tar_data = tar_fixture([
    { name: "a.txt", type_flag: 48, link_name: "", payload: b"a" },
  ])
  assert_eq(detect_archive_format(zip_data), "zip")
  assert_eq(detect_archive_format(tar_data), "tar")
  assert_eq(detect_archive_format(b"not an archive"), "unknown")
}

///|
test "extensionless ZIP inside ZIP is audited" {
  let inner = nested_zip_fixture([("safe.txt", b"safe")])
  let outer = nested_zip_fixture([("payload.bin", inner)])
  let audit = audit_recursive(outer)
  assert_eq(audit.is_safe(), true)
  assert_eq(audit.nested_archive_count, 1)
  assert_eq(audit.nested[0].path, "payload.bin")
  assert_eq(audit.nested[0].format, "zip")
}

///|
test "misleading text extension does not hide a nested ZIP" {
  let inner = nested_zip_fixture([("../../escape.txt", b"escape")])
  let outer = nested_zip_fixture([("notes.txt", inner)])
  let audit = audit_recursive(outer)
  assert_eq(audit.is_safe(), false)
  assert_eq(audit.nested[0].format, "zip")
  assert_eq(
    audit.nested[0].findings.any(item => item.code == "PATH_TRAVERSAL"),
    true,
  )
}

///|
test "extensionless TAR inside TAR is audited" {
  let inner_tar = tar_fixture([
    { name: "safe.txt", type_flag: 48, link_name: "", payload: b"safe" },
  ])
  let outer = tar_fixture([
    { name: "payload.bin", type_flag: 48, link_name: "", payload: inner_tar },
  ])
  let audit = audit_recursive(outer)
  assert_eq(audit.is_safe(), true)
  assert_eq(audit.nested[0].format, "tar")
}

///|
test "archive extension with non-archive content fails closed" {
  let outer = nested_zip_fixture([("fake.zip", b"plain text")])
  let audit = audit_recursive(outer)
  assert_eq(audit.is_safe(), false)
  assert_eq(
    audit.nested[0].findings.any(item => item.code == "NESTED_CONTENT_NOT_ARCHIVE"),
    true,
  )
}

///|
test "content sniff entry budget emits a warning" {
  let outer = nested_zip_fixture([("large.bin", Bytes::repeat(b"x", 64))])
  let audit = audit_recursive(
    outer,
    limits={ ..Limits::default(), max_sniff_entry_bytes: 8L },
  )
  assert_eq(audit.is_safe(), true)
  assert_eq(has_global(audit, "NESTED_SNIFF_ENTRY_SKIPPED"), true)
}

///|
test "content sniff total budget emits a warning" {
  let outer = nested_zip_fixture([("large.bin", Bytes::repeat(b"x", 64))])
  let audit = audit_recursive(
    outer,
    limits={ ..Limits::default(), max_total_sniff_bytes: 8L },
  )
  assert_eq(audit.is_safe(), true)
  assert_eq(has_global(audit, "NESTED_SNIFF_BUDGET"), true)
}
