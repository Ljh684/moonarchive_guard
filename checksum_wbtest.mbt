///|
test "crc32 matches IEEE 802.3 reference vectors" {
  assert_eq(crc32(b""), 0U)
  assert_eq(crc32(b"123456789"), 0xCBF43926U)
}
