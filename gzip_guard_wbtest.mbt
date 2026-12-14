///|
fn gzip_tar_fixture() -> Bytes {
  let tar_data = tar_fixture([
    {
      name: "nested/hello.txt",
      type_flag: 48,
      link_name: "",
      payload: b"hello gzip tar",
    },
  ])
  @gzip.compress(tar_data)
}

///|
test "gzip TAR is decompressed within limit and inspected as TAR" {
  let report = inspect_archive(gzip_tar_fixture())
  assert_eq(report.is_safe(), true)
  assert_eq(report.format, "tar.gz")
  assert_eq(report.entry_count, 1)
  assert_eq(
    report.findings.any(item => item.code == "GZIP_TAR_DECODED"),
    true,
  )
}

///|
test "gzip TAR keeps TAR path security findings" {
  let tar_data = tar_fixture([
    {
      name: "../../escape.txt",
      type_flag: 48,
      link_name: "",
      payload: b"escape",
    },
  ])
  let report = inspect_archive(@gzip.compress(tar_data))
  assert_eq(report.is_safe(), false)
  assert_eq(
    report.findings.any(item => item.code == "PATH_TRAVERSAL"),
    true,
  )
}

///|
test "gzip output limit blocks a small compressed stream" {
  let report = inspect_archive(
    gzip_tar_fixture(),
    limits={ ..Limits::default(), max_compressed_stream_bytes: 16L },
  )
  assert_eq(report.is_safe(), false)
  assert_eq(
    report.findings.any(item => item.code == "GZIP_OUTPUT_LIMIT"),
    true,
  )
}

///|
test "gzip decoder enforces exact output limit boundary" {
  let tar_data = tar_fixture([
    {
      name: "bounded.txt",
      type_flag: 48,
      link_name: "",
      payload: b"exact gzip boundary",
    },
  ])
  let compressed = @gzip.compress(tar_data)
  let exact = match gunzip_bounded(compressed, tar_data.length().to_int64()) {
    GzipDecoded(value) => value
    _ => abort("exact gzip limit should decode")
  }
  assert_eq(exact, tar_data)
  assert_eq(
    gunzip_bounded(compressed, tar_data.length().to_int64() - 1L)
    is GzipLimitExceeded,
    true,
  )
}

///|
test "gzip stream with trailing bytes fails closed" {
  let report = inspect_archive(gzip_tar_fixture() + b"trailing")
  assert_eq(report.is_safe(), false)
  assert_eq(
    report.findings.any(item => item.code == "GZIP_INVALID"),
    true,
  )
}

///|
test "gzip CRC corruption is blocking" {
  let data = gzip_tar_fixture()
  let bytes = data.to_fixedarray()
  bytes[bytes.length() - 8] = bytes[bytes.length() - 8] ^ b'\x01'
  let report = inspect_archive(Bytes::from_array(bytes))
  assert_eq(report.is_safe(), false)
  assert_eq(
    report.findings.any(item => item.code == "GZIP_INVALID"),
    true,
  )
}

///|
test "gzip stream containing non-TAR content fails closed" {
  let report = inspect_archive(@gzip.compress(b"not a tar archive"))
  assert_eq(report.is_safe(), false)
  assert_eq(
    report.findings.any(item => item.code == "GZIP_CONTENT_NOT_TAR"),
    true,
  )
}

///|
test "safe extraction supports root gzip TAR" {
  let extraction = extract_archive(gzip_tar_fixture())
  assert_eq(extraction.is_safe(), true)
  assert_eq(extraction.files.length(), 1)
  assert_eq(extraction.files[0].path, "nested/hello.txt")
  assert_eq(extraction.files[0].data, b"hello gzip tar")
}

///|
test "recursive audit and extraction support nested gzip TAR" {
  let outer = nested_zip_fixture([("inner.tar.gz", gzip_tar_fixture())])
  let audit = audit_recursive(outer)
  assert_eq(audit.is_safe(), true)
  assert_eq(audit.nested[0].format, "tar.gz")
  let extraction = extract_recursive_archive(outer)
  assert_eq(extraction.is_safe(), true)
  assert_eq(extraction.files[0].path, "inner.tar.gz!/nested/hello.txt")
  assert_eq(extraction.files[0].data, b"hello gzip tar")
}
