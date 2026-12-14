///|
priv enum GzipDecodeResult {
  GzipDecoded(Bytes)
  GzipLimitExceeded
  GzipInvalid
}

///|
fn gunzip_bounded(data : Bytes, output_limit : Int64) -> GzipDecodeResult {
  if output_limit < 0L || output_limit > 2_147_483_647L {
    return GzipInvalid
  }
  let decoder = @gzip.Decoder::Decoder()
  let output = Buffer()
  let chunk = FixedArray::make(8192, b'\x00')
  let mut offset = 0
  while !decoder.is_finished() {
    let input = if offset < data.length() { data[offset:] } else { b""[:] }
    let step = decoder.step(input, chunk.mut_view()) catch {
      _ => return GzipInvalid
    }
    offset += step.consumed
    let status = step.status
    let produced = step.produced
    if produced > 0 {
      if output.length().to_int64() + produced.to_int64() > output_limit {
        return GzipLimitExceeded
      }
      for index in 0..<produced {
        output.write_byte(chunk[index])
      }
    }
    match status {
      @flate.Done =>
        if offset != data.length() {
          return GzipInvalid
        }
      @flate.NeedMoreOutput => ()
      @flate.NeedMoreInput => {
        if offset >= data.length() {
          let end_status = decoder.check_end() catch {
            _ => return GzipInvalid
          }
          if end_status is @flate.NeedMoreInput {
            return GzipInvalid
          }
        } else if step.consumed == 0 && step.produced == 0 {
          return GzipInvalid
        }
      }
    }
    if step.consumed == 0 && step.produced == 0 &&
      status is @flate.NeedMoreOutput {
      return GzipInvalid
    }
  }
  GzipDecoded(output.to_bytes())
}

///|
fn gzip_blocked(format : String, code : String, detail : String) -> Report {
  {
    format,
    entry_count: 0,
    total_compressed_bytes: 0L,
    total_uncompressed_bytes: 0L,
    entries: [],
    findings: [
      finding(code, Blocking, "", detail),
    ],
    extraction_plan: [],
  }
}

///|
fn inspect_gzip_tar(data : Bytes, limits : Limits) -> Report {
  let tar_data = match gunzip_bounded(
    data,
    limits.max_compressed_stream_bytes,
  ) {
    GzipDecoded(value) => value
    GzipLimitExceeded => {
      return gzip_blocked(
        "tar.gz",
        "GZIP_OUTPUT_LIMIT",
        "gzip stream exceeds the configured decompressed-byte limit.",
      )
    }
    GzipInvalid => {
      return gzip_blocked(
        "tar.gz",
        "GZIP_INVALID",
        "gzip stream is malformed or failed CRC/length verification.",
      )
    }
  }
  match sniff_archive(tar_data) {
    SniffTar => {
      let report = inspect_tar(tar_data, limits~)
      let findings : Array[Finding] = [
        finding(
          "GZIP_TAR_DECODED",
          Info,
          "",
          "Bounded gzip stream decoded to TAR before inspection.",
        ),
      ]
      for item in report.findings {
        findings.push(item)
      }
      {
        ..report,
        format: "tar.gz",
        findings,
      }
    }
    _ => gzip_blocked(
      "tar.gz",
      "GZIP_CONTENT_NOT_TAR",
      "gzip stream does not contain a recognizable TAR archive.",
    )
  }
}
