///|
fn put_u64(bytes : Array[Byte], value : Int64) -> Unit {
  for shift in 0..<8 {
    bytes.push(((value >> (shift * 8)) & 0xFFL).to_byte())
  }
}

///|
fn set_u64_fixed(bytes : FixedArray[Byte], offset : Int, value : Int64) -> Unit {
  for shift in 0..<8 {
    bytes[offset + shift] = ((value >> (shift * 8)) & 0xFFL).to_byte()
  }
}

///|
fn zip64_fixture(name : String, payload : Bytes) -> Bytes {
  let bytes : Array[Byte] = []
  let name_bytes = @utf8.encode(name)
  let size = payload.length().to_int64()
  let crc = @checksum.crc32(payload).to_uint64().reinterpret_as_int64()
  // Local header with a ZIP64 extended-size field.
  put_u32(bytes, 0x04034B50L)
  put_u16(bytes, 45)
  put_u16(bytes, 0x0800)
  put_u16(bytes, 0)
  put_u16(bytes, 0)
  put_u16(bytes, 0)
  put_u32(bytes, crc)
  put_u32(bytes, 0xFFFF_FFFFL)
  put_u32(bytes, 0xFFFF_FFFFL)
  put_u16(bytes, name_bytes.length())
  put_u16(bytes, 20)
  for value in name_bytes {
    bytes.push(value)
  }
  put_u16(bytes, 0x0001)
  put_u16(bytes, 16)
  put_u64(bytes, size)
  put_u64(bytes, size)
  for value in payload {
    bytes.push(value)
  }

  let central_offset = bytes.length().to_int64()
  put_u32(bytes, 0x02014B50L)
  put_u16(bytes, 45)
  put_u16(bytes, 45)
  put_u16(bytes, 0x0800)
  put_u16(bytes, 0)
  put_u16(bytes, 0)
  put_u16(bytes, 0)
  put_u32(bytes, crc)
  put_u32(bytes, 0xFFFF_FFFFL)
  put_u32(bytes, 0xFFFF_FFFFL)
  put_u16(bytes, name_bytes.length())
  put_u16(bytes, 28)
  put_u16(bytes, 0)
  put_u16(bytes, 0)
  put_u16(bytes, 0)
  put_u32(bytes, 0x81A4L << 16)
  put_u32(bytes, 0xFFFF_FFFFL)
  for value in name_bytes {
    bytes.push(value)
  }
  put_u16(bytes, 0x0001)
  put_u16(bytes, 24)
  put_u64(bytes, size)
  put_u64(bytes, size)
  put_u64(bytes, 0L)
  let central_size = bytes.length().to_int64() - central_offset

  let zip64_eocd_offset = bytes.length().to_int64()
  put_u32(bytes, 0x06064B50L)
  put_u64(bytes, 44L)
  put_u16(bytes, 45)
  put_u16(bytes, 45)
  put_u32(bytes, 0L)
  put_u32(bytes, 0L)
  put_u64(bytes, 1L)
  put_u64(bytes, 1L)
  put_u64(bytes, central_size)
  put_u64(bytes, central_offset)

  put_u32(bytes, 0x07064B50L)
  put_u32(bytes, 0L)
  put_u64(bytes, zip64_eocd_offset)
  put_u32(bytes, 1L)

  put_u32(bytes, 0x06054B50L)
  put_u16(bytes, 0)
  put_u16(bytes, 0)
  put_u16(bytes, 0xFFFF)
  put_u16(bytes, 0xFFFF)
  put_u32(bytes, 0xFFFF_FFFFL)
  put_u32(bytes, 0xFFFF_FFFFL)
  put_u16(bytes, 0)
  Bytes::from_iter(bytes.iter())
}

///|
test "ZIP64 entry sizes and offset are resolved" {
  let data = zip64_fixture("zip64/readme.txt", b"hello zip64")
  let report = inspect_zip(data)
  assert_eq(report.is_safe(), true)
  assert_eq(report.entry_count, 1)
  assert_eq(report.entries[0].uncompressed_size, 11L)
  assert_eq(report.entries[0].compressed_size, 11L)
  assert_eq(report.entries[0].local_header_offset, 0L)
}

///|
test "ZIP64 requires a locator when legacy fields are saturated" {
  let data = zip64_fixture("safe.txt", b"safe")
  let bytes = data.to_fixedarray()
  let eocd = find_eocd(data).unwrap()
  bytes[eocd - 20] = b'\x00'
  let report = inspect_zip(Bytes::from_array(bytes))
  assert_eq(report.is_safe(), false)
  assert_eq(report.findings[0].code, "ZIP_MALFORMED")
}

///|
test "ZIP64 local and central sizes must agree" {
  let name = "safe.txt"
  let data = zip64_fixture(name, b"safe")
  let bytes = data.to_fixedarray()
  let compressed_value_offset = 30 + @utf8.encode(name).length() + 4 + 8
  set_u64_fixed(bytes, compressed_value_offset, 999L)
  let report = inspect_zip(Bytes::from_array(bytes))
  assert_eq(report.is_safe(), false)
  assert_eq(
    report.findings.any(item => item.code == "LOCAL_SIZE_MISMATCH"),
    true,
  )
}

///|
test "ZIP64 multi-disk entries are blocking" {
  let name = "safe.txt"
  let data = zip64_fixture(name, b"safe")
  let bytes = data.to_fixedarray()
  let central_offset = 30 + @utf8.encode(name).length() + 20 + 4
  bytes[central_offset + 34] = b'\x01'
  bytes[central_offset + 35] = b'\x00'
  let report = inspect_zip(Bytes::from_array(bytes))
  assert_eq(report.is_safe(), false)
  assert_eq(
    report.findings.any(item => item.code == "ZIP_MULTIDISK_UNSUPPORTED"),
    true,
  )
}

///|
test "ZIP64 dispatch and extraction plan remain stable" {
  let report = inspect_archive(zip64_fixture("dir/file.txt", b"payload"))
  assert_eq(report.format, "zip")
  assert_eq(report.is_safe(), true)
  assert_eq(report.extraction_plan[0], "dir/file.txt")
}

///|
test "legacy ZIP disk number blocks even with an otherwise valid archive" {
  let data = zip_fixture([
    {
      name: "safe.txt",
      compressed_size: 1L,
      uncompressed_size: 2L,
      unix_mode: 0x81A4,
    },
  ])
  let bytes = data.to_fixedarray()
  let eocd = find_eocd(data).unwrap()
  bytes[eocd + 4] = b'\x01'
  bytes[eocd + 5] = b'\x00'
  let report = inspect_zip(Bytes::from_array(bytes))
  assert_eq(report.is_safe(), false)
  assert_eq(
    report.findings.any(item => item.code == "ZIP_MULTIDISK_UNSUPPORTED"),
    true,
  )
}

///|
test "legacy central-directory start disk blocks" {
  let data = zip_fixture([
    {
      name: "safe.txt",
      compressed_size: 1L,
      uncompressed_size: 2L,
      unix_mode: 0x81A4,
    },
  ])
  let bytes = data.to_fixedarray()
  let eocd = find_eocd(data).unwrap()
  bytes[eocd + 6] = b'\x01'
  bytes[eocd + 7] = b'\x00'
  let report = inspect_zip(Bytes::from_array(bytes))
  assert_eq(report.is_safe(), false)
  assert_eq(
    report.findings.any(item => item.code == "ZIP_MULTIDISK_UNSUPPORTED"),
    true,
  )
}

///|
test "ZIP64 locator with multiple disks blocks" {
  let data = zip64_fixture("safe.txt", b"safe")
  let bytes = data.to_fixedarray()
  let eocd = find_eocd(data).unwrap()
  let locator = eocd - 20
  bytes[locator + 16] = b'\x02'
  bytes[locator + 17] = b'\x00'
  bytes[locator + 18] = b'\x00'
  bytes[locator + 19] = b'\x00'
  let report = inspect_zip(Bytes::from_array(bytes))
  assert_eq(report.is_safe(), false)
  assert_eq(
    report.findings.any(item => item.code == "ZIP_MULTIDISK_UNSUPPORTED"),
    true,
  )
}

///|
test "ZIP64 EOCD disk fields block" {
  let data = zip64_fixture("safe.txt", b"safe")
  let bytes = data.to_fixedarray()
  let eocd = find_eocd(data).unwrap()
  let locator = eocd - 20
  let record_offset = read_u64(data, locator + 8).unwrap()
  let record = record_offset.to_int()
  bytes[record + 16] = b'\x01'
  bytes[record + 17] = b'\x00'
  bytes[record + 18] = b'\x00'
  bytes[record + 19] = b'\x00'
  let report = inspect_zip(Bytes::from_array(bytes))
  assert_eq(report.is_safe(), false)
  assert_eq(
    report.findings.any(item => item.code == "ZIP_MULTIDISK_UNSUPPORTED"),
    true,
  )
}

///|
test "ZIP64 still checks legacy EOCD disk number" {
  let data = zip64_fixture("safe.txt", b"safe")
  let bytes = data.to_fixedarray()
  let eocd = find_eocd(data).unwrap()
  bytes[eocd + 4] = b'\x01'
  bytes[eocd + 5] = b'\x00'
  let report = inspect_zip(Bytes::from_array(bytes))
  assert_eq(report.is_safe(), false)
  assert_eq(
    report.findings.any(item => item.code == "ZIP_MULTIDISK_UNSUPPORTED"),
    true,
  )
}

///|
test "ZIP64 still checks legacy central-directory start disk" {
  let data = zip64_fixture("safe.txt", b"safe")
  let bytes = data.to_fixedarray()
  let eocd = find_eocd(data).unwrap()
  bytes[eocd + 6] = b'\x01'
  bytes[eocd + 7] = b'\x00'
  let report = inspect_zip(Bytes::from_array(bytes))
  assert_eq(report.is_safe(), false)
  assert_eq(
    report.findings.any(item => item.code == "ZIP_MULTIDISK_UNSUPPORTED"),
    true,
  )
}

///|
test "valid ZIP64 legacy disk sentinels do not cause a false block" {
  let data = zip64_fixture("safe.txt", b"safe")
  let bytes = data.to_fixedarray()
  let eocd = find_eocd(data).unwrap()
  bytes[eocd + 4] = b'\xFF'
  bytes[eocd + 5] = b'\xFF'
  bytes[eocd + 6] = b'\xFF'
  bytes[eocd + 7] = b'\xFF'
  let report = inspect_zip(Bytes::from_array(bytes))
  assert_eq(report.is_safe(), true)
}
