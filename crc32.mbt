///|
/// Build the reflected IEEE 802.3 CRC-32 lookup table.
fn build_crc32_table() -> FixedArray[UInt32] {
  let table = FixedArray::make(256, 0U)
  for index in 0..<256 {
    let mut value = index.reinterpret_as_uint()
    for _ in 0..<8 {
      value = if (value & 1) != 0 {
        (value >> 1) ^ 0xEDB88320
      } else {
        value >> 1
      }
    }
    table[index] = value
  }
  table
}

///|
let crc32_table : FixedArray[UInt32] = build_crc32_table()

///|
/// Compute the CRC-32 used by ZIP and gzip frames.
fn crc32(data : BytesView) -> UInt32 {
  let mut checksum = 0xFFFFFFFFU
  for byte in data {
    let index = ((checksum ^ byte.to_uint()) & 0xFF).reinterpret_as_int()
    checksum = crc32_table[index] ^ (checksum >> 8)
  }
  checksum ^ 0xFFFFFFFFU
}
