///|
struct TarFixtureEntry {
  name : String
  type_flag : Int
  link_name : String
  payload : Bytes
}

///|
fn tar_write_bytes_at(
  header : FixedArray[Byte],
  offset : Int,
  value : Bytes
) -> Unit {
  for index in 0..<value.length() {
    header[offset + index] = value[index]
  }
}

///|
fn tar_write_octal(
  header : FixedArray[Byte],
  offset : Int,
  length : Int,
  value : Int64
) -> Unit {
  let digits = value.to_string(radix=8)
  let padding = length - 1 - digits.length()
  for index in 0..<padding {
    header[offset + index] = b'0'
  }
  for index in 0..<digits.length() {
    header[offset + padding + index] = digits.get_char(index).unwrap().to_int().to_byte()
  }
  header[offset + length - 1] = b'\x00'
}

///|
fn tar_fixture(entries : Array[TarFixtureEntry]) -> Bytes {
  let output : Array[Byte] = []
  for item in entries {
    let header = FixedArray::make(512, b'\x00')
    tar_write_bytes_at(header, 0, @utf8.encode(item.name))
    tar_write_octal(header, 100, 8, 0x81A4L)
    tar_write_octal(header, 108, 8, 0L)
    tar_write_octal(header, 116, 8, 0L)
    let payload = item.payload
    tar_write_octal(header, 124, 12, payload.length().to_int64())
    tar_write_octal(header, 136, 12, 0L)
    for index in 148..<156 {
      header[index] = b' '
    }
    header[156] = item.type_flag.to_byte()
    tar_write_bytes_at(header, 157, @utf8.encode(item.link_name))
    tar_write_bytes_at(header, 257, b"ustar\x0000")
    let mut checksum = 0
    for value in header {
      checksum = checksum + value.to_int()
    }
    tar_write_octal(header, 148, 8, checksum.to_int64())
    for value in header {
      output.push(value)
    }
    for value in payload {
      output.push(value)
    }
    let padding = (512 - payload.length() % 512) % 512
    for _ in 0..<padding {
      output.push(b'\x00')
    }
  }
  for _ in 0..<1024 {
    output.push(b'\x00')
  }
  Bytes::from_iter(output.iter())
}

///|
fn pax_record(key : String, value : String) -> String {
  let content = key + "=" + value + "\n"
  let content_length = @utf8.encode(content).length()
  let mut record_length = content_length + 2
  record_length = content_length + record_length.to_string().length() + 1
  record_length = content_length + record_length.to_string().length() + 1
  record_length.to_string() + " " + content
}

///|
fn pax_path_record(path : String) -> String {
  pax_record("path", path)
}

///|
test "safe TAR gets a canonical extraction plan" {
  let report = inspect_tar(
    tar_fixture([
      {
        name: "README.md",
        type_flag: 48,
        link_name: "",
        payload: @utf8.encode("# MoonArchive\n"),
      },
      {
        name: "src/",
        type_flag: 53,
        link_name: "",
        payload: b"",
      },
    ]),
  )
  assert_eq(report.format, "tar")
  assert_eq(report.is_safe(), true)
  debug_inspect(
    report.extraction_plan,
    content=(
      #|["README.md", "src/"]
    ),
  )
}

///|
test "PAX path overrides the short USTAR name" {
  let long_name = "packages/moonarchive/very/long/path/README.md"
  let report = inspect_tar(
    tar_fixture([
      {
        name: "PaxHeader",
        type_flag: 120,
        link_name: "",
        payload: @utf8.encode(pax_path_record(long_name)),
      },
      {
        name: "README.md",
        type_flag: 48,
        link_name: "",
        payload: @utf8.encode("hello\n"),
      },
    ]),
  )
  assert_eq(report.is_safe(), true)
  assert_eq(report.entry_count, 1)
  assert_eq(report.entries[0].normalized_path, long_name)
}

///|
test "PAX size overrides fail closed" {
  let report = inspect_tar(
    tar_fixture([
      {
        name: "PaxHeader",
        type_flag: 120,
        link_name: "",
        payload: @utf8.encode(pax_record("size", "999999")),
      },
      {
        name: "payload.bin",
        type_flag: 48,
        link_name: "",
        payload: b"",
      },
    ]),
  )
  assert_eq(report.is_safe(), false)
  assert_eq(has_code(report, "TAR_PAX_SIZE_UNSUPPORTED"), true)
}

///|
test "TAR traversal is blocking" {
  let report = inspect_tar(
    tar_fixture([
      {
        name: "../../escape.txt",
        type_flag: 48,
        link_name: "",
        payload: @utf8.encode("escape\n"),
      },
    ]),
  )
  assert_eq(report.is_safe(), false)
  assert_eq(has_code(report, "PATH_TRAVERSAL"), true)
}

///|
test "TAR symlinks are blocked and targets are inspected" {
  let report = inspect_tar(
    tar_fixture([
      {
        name: "outside",
        type_flag: 50,
        link_name: "../secret",
        payload: b"",
      },
    ]),
  )
  assert_eq(report.is_safe(), false)
  assert_eq(has_code(report, "TAR_SYMLINK_BLOCKED"), true)
  assert_eq(has_code(report, "TAR_LINK_TARGET_UNSAFE"), true)
}

///|
test "TAR hardlinks require an explicit policy" {
  let data = tar_fixture([
    {
      name: "copy.txt",
      type_flag: 49,
      link_name: "original.txt",
      payload: b"",
    },
  ])
  assert_eq(inspect_tar(data).is_safe(), false)
  let allowed = inspect_tar(
    data,
    limits={ ..Limits::default(), allow_hardlinks: true },
  )
  assert_eq(allowed.is_safe(), true)
}

///|
test "TAR checksum corruption fails closed" {
  let data = tar_fixture([
    {
      name: "ok.txt",
      type_flag: 48,
      link_name: "",
      payload: @utf8.encode("ok"),
    },
  ])
  let bytes = data.to_fixedarray()
  bytes[0] = b'X'
  let report = inspect_tar(Bytes::from_array(bytes))
  assert_eq(report.is_safe(), false)
  assert_eq(has_code(report, "TAR_CHECKSUM_MISMATCH"), true)
}

///|
test "TAR truncated payload is blocking" {
  let report = inspect_tar(
    tar_fixture([
      {
        name: "short.txt",
        type_flag: 48,
        link_name: "",
        payload: @utf8.encode("x".repeat(1000)),
      },
    ])[0:1200].to_owned(),
  )
  assert_eq(report.is_safe(), false)
  assert_eq(has_code(report, "TAR_TRUNCATED"), true)
}

///|
test "TAR special files are blocking" {
  let report = inspect_tar(
    tar_fixture([
      {
        name: "console",
        type_flag: 51,
        link_name: "",
        payload: b"",
      },
    ]),
  )
  assert_eq(report.is_safe(), false)
  assert_eq(has_code(report, "TAR_SPECIAL_FILE"), true)
}

///|
test "archive dispatch recognizes ZIP and TAR" {
  let zip_report = inspect_archive(
    zip_fixture([
      {
        name: "a.txt",
        compressed_size: 1L,
        uncompressed_size: 2L,
        unix_mode: 0x81A4,
      },
    ]),
  )
  assert_eq(zip_report.format, "zip")
  let tar_report = inspect_archive(
    tar_fixture([
      {
        name: "a.txt",
        type_flag: 48,
        link_name: "",
        payload: @utf8.encode("a"),
      },
    ]),
  )
  assert_eq(tar_report.format, "tar")
}
