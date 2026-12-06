///|
struct ZipFixtureEntry {
  name : String
  compressed_size : Int64
  uncompressed_size : Int64
  unix_mode : Int
}

///|
fn put_u16(bytes : Array[Byte], value : Int) -> Unit {
  bytes.push((value & 0xFF).to_byte())
  bytes.push(((value >> 8) & 0xFF).to_byte())
}

///|
fn put_u32(bytes : Array[Byte], value : Int64) -> Unit {
  bytes.push((value & 0xFFL).to_byte())
  bytes.push(((value >> 8) & 0xFFL).to_byte())
  bytes.push(((value >> 16) & 0xFFL).to_byte())
  bytes.push(((value >> 24) & 0xFFL).to_byte())
}

///|
fn zip_fixture(entries : Array[ZipFixtureEntry]) -> Bytes {
  let bytes : Array[Byte] = []
  let central : Array[Byte] = []
  for entry in entries {
    let name = @utf8.encode(entry.name)
    let local_offset = bytes.length().to_int64()
    put_u32(bytes, 0x04034B50L)
    put_u16(bytes, 20)
    put_u16(bytes, 0x0800)
    put_u16(bytes, 0)
    put_u16(bytes, 0)
    put_u16(bytes, 0)
    put_u32(bytes, 0L)
    put_u32(bytes, entry.compressed_size)
    put_u32(bytes, entry.uncompressed_size)
    put_u16(bytes, name.length())
    put_u16(bytes, 0)
    for value in name {
      bytes.push(value)
    }
    for _ in 0..<entry.compressed_size.to_int() {
      bytes.push(b'\x00')
    }

    put_u32(central, 0x02014B50L)
    put_u16(central, 0x031E)
    put_u16(central, 20)
    put_u16(central, 0x0800)
    put_u16(central, 0)
    put_u16(central, 0)
    put_u16(central, 0)
    put_u32(central, 0L)
    put_u32(central, entry.compressed_size)
    put_u32(central, entry.uncompressed_size)
    put_u16(central, name.length())
    put_u16(central, 0)
    put_u16(central, 0)
    put_u16(central, 0)
    put_u16(central, 0)
    put_u32(central, entry.unix_mode.to_int64() << 16)
    put_u32(central, local_offset)
    for value in name {
      central.push(value)
    }
  }
  let central_offset = bytes.length().to_int64()
  let central_size = central.length().to_int64()
  for value in central {
    bytes.push(value)
  }
  put_u32(bytes, 0x06054B50L)
  put_u16(bytes, 0)
  put_u16(bytes, 0)
  put_u16(bytes, entries.length())
  put_u16(bytes, entries.length())
  put_u32(bytes, central_size)
  put_u32(bytes, central_offset)
  put_u16(bytes, 0)
  Bytes::from_iter(bytes.iter())
}

///|
fn has_code(report : Report, code : String) -> Bool {
  report.findings.any(item => item.code == code)
}

///|
test "safe archive gets a canonical extraction plan" {
  let data = zip_fixture([
    { name: "docs/readme.md", compressed_size: 40L, uncompressed_size: 100L, unix_mode: 0x81A4 },
    { name: "src/", compressed_size: 0L, uncompressed_size: 0L, unix_mode: 0x41ED },
  ])
  let report = inspect_zip(data)
  assert_eq(report.is_safe(), true)
  assert_eq(report.entry_count, 2)
  debug_inspect(
    report.extraction_plan,
    content=(
      #|["docs/readme.md", "src/"]
    ),
  )
}

///|
test "parent traversal is blocking" {
  let report = inspect_zip(
    zip_fixture([
      { name: "../../etc/passwd", compressed_size: 8L, uncompressed_size: 20L, unix_mode: 0x81A4 },
    ]),
  )
  assert_eq(report.is_safe(), false)
  assert_eq(has_code(report, "PATH_TRAVERSAL"), true)
}

///|
test "absolute and drive paths are blocking" {
  let report = inspect_zip(
    zip_fixture([
      { name: "/etc/passwd", compressed_size: 8L, uncompressed_size: 20L, unix_mode: 0x81A4 },
      { name: "C:\\temp\\payload.exe", compressed_size: 8L, uncompressed_size: 20L, unix_mode: 0x81A4 },
    ]),
  )
  assert_eq(report.is_safe(), false)
  assert_eq(has_code(report, "PATH_ABSOLUTE"), true)
  assert_eq(has_code(report, "PATH_BACKSLASH"), true)
}

///|
test "duplicate and case-folded paths are blocking" {
  let report = inspect_zip(
    zip_fixture([
      { name: "a/./b.txt", compressed_size: 1L, uncompressed_size: 2L, unix_mode: 0x81A4 },
      { name: "a/b.txt", compressed_size: 1L, uncompressed_size: 2L, unix_mode: 0x81A4 },
      { name: "README.md", compressed_size: 1L, uncompressed_size: 2L, unix_mode: 0x81A4 },
      { name: "readme.md", compressed_size: 1L, uncompressed_size: 2L, unix_mode: 0x81A4 },
    ]),
  )
  assert_eq(has_code(report, "DUPLICATE_PATH"), true)
  assert_eq(has_code(report, "CASE_COLLISION"), true)
}

///|
test "compression ratio detects a zip bomb" {
  let report = inspect_zip(
    zip_fixture([
      { name: "bomb.bin", compressed_size: 10L, uncompressed_size: 100_000L, unix_mode: 0x81A4 },
    ]),
    limits={ ..Limits::default(), max_compression_ratio: 100.0 },
  )
  assert_eq(report.is_safe(), false)
  assert_eq(has_code(report, "COMPRESSION_RATIO"), true)
}

///|
test "aggregate limit blocks many medium entries" {
  let report = inspect_zip(
    zip_fixture([
      { name: "a.bin", compressed_size: 90L, uncompressed_size: 99L, unix_mode: 0x81A4 },
      { name: "b.bin", compressed_size: 90L, uncompressed_size: 99L, unix_mode: 0x81A4 },
    ]),
    limits={ ..Limits::default(), max_uncompressed_bytes: 100L },
  )
  assert_eq(report.is_safe(), false)
  assert_eq(has_code(report, "ARCHIVE_TOO_LARGE"), true)
}

///|
test "symlink metadata is blocked by default" {
  let report = inspect_zip(
    zip_fixture([
      { name: "latest", compressed_size: 4L, uncompressed_size: 8L, unix_mode: 0xA1FF },
    ]),
  )
  assert_eq(report.is_safe(), false)
  assert_eq(has_code(report, "SYMLINK_BLOCKED"), true)
}

///|
test "nested archive warning becomes blocking when requested" {
  let data = zip_fixture([
    { name: "vendor/runtime.zip", compressed_size: 30L, uncompressed_size: 50L, unix_mode: 0x81A4 },
  ])
  let warning = inspect_zip(data)
  assert_eq(warning.is_safe(), true)
  assert_eq(has_code(warning, "NESTED_ARCHIVE"), true)
  let blocked = inspect_zip(
    data,
    limits={ ..Limits::default(), reject_nested_archives: true },
  )
  assert_eq(blocked.is_safe(), false)
  assert_eq(has_code(blocked, "NESTED_ARCHIVE_BLOCKED"), true)
}

///|
test "entry count limit blocks before metadata expansion" {
  let report = inspect_zip(
    zip_fixture([
      { name: "a.txt", compressed_size: 1L, uncompressed_size: 2L, unix_mode: 0x81A4 },
      { name: "b.txt", compressed_size: 1L, uncompressed_size: 2L, unix_mode: 0x81A4 },
    ]),
    limits={ ..Limits::default(), max_entries: 1 },
  )
  assert_eq(report.is_safe(), false)
  assert_eq(has_code(report, "TOO_MANY_ENTRIES"), true)
}

///|
test "json report is stable and includes safety fields" {
  let report = inspect_zip(
    zip_fixture([
      { name: "../escape.txt", compressed_size: 1L, uncompressed_size: 2L, unix_mode: 0x81A4 },
    ]),
  )
  let json = report.to_json()
  assert_eq(json.contains("\"safe\": false"), true)
  assert_eq(json.contains("\"code\": \"PATH_TRAVERSAL\""), true)
}

///|
test "local and central header disagreement fails closed" {
  let data = zip_fixture([
    { name: "payload.bin", compressed_size: 8L, uncompressed_size: 16L, unix_mode: 0x81A4 },
  ])
  let bytes = data.to_fixedarray()
  bytes[8] = b'\x08'
  let report = inspect_zip(Bytes::from_array(bytes))
  assert_eq(report.is_safe(), false)
  assert_eq(has_code(report, "LOCAL_HEADER_MISMATCH"), true)
}
