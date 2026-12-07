///|
fn parse_sarif_root(sarif : String) -> Map[String, Json] {
  let root = @json.parse(sarif) catch {
    _ => abort("SARIF output is not valid JSON")
  }
  @json.from_json(root) catch {
    _ => abort("SARIF root is not an object")
  }
}

///|
fn sarif_first_result(sarif : String) -> Map[String, Json] {
  let root = parse_sarif_root(sarif)
  let runs : Array[Json] = @json.from_json(root.get("runs").unwrap()) catch {
    _ => abort("SARIF runs must be an array")
  }
  let run : Map[String, Json] = @json.from_json(runs[0]) catch {
    _ => abort("SARIF run must be an object")
  }
  let results : Array[Json] = @json.from_json(run.get("results").unwrap()) catch {
    _ => abort("SARIF results must be an array")
  }
  @json.from_json(results[0]) catch {
    _ => abort("SARIF result must be an object")
  }
}

///|
test "report SARIF uses 2.1.0 and maps blocking findings to error" {
  let report = inspect_zip(
    zip_fixture([
      {
        name: "../../escape.txt",
        compressed_size: 1L,
        uncompressed_size: 2L,
        unix_mode: 0x81A4,
      },
    ]),
  )
  let sarif = report.to_sarif()
  let root = parse_sarif_root(sarif)
  let version : String = @json.from_json(root.get("version").unwrap()) catch {
    _ => abort("invalid SARIF version")
  }
  assert_eq(version, "2.1.0")
  let result = sarif_first_result(sarif)
  let rule_id : String = @json.from_json(result.get("ruleId").unwrap()) catch {
    _ => abort("invalid rule id")
  }
  let level : String = @json.from_json(result.get("level").unwrap()) catch {
    _ => abort("invalid level")
  }
  assert_eq(rule_id, "PATH_TRAVERSAL")
  assert_eq(level, "error")
  assert_eq(result.contains("locations"), true)
}

///|
test "report SARIF maps warnings to warning level" {
  let report = inspect_zip(
    zip_fixture([
      {
        name: "inner.zip",
        compressed_size: 10L,
        uncompressed_size: 20L,
        unix_mode: 0x81A4,
      },
    ]),
  )
  let result = sarif_first_result(report.to_sarif())
  let rule_id : String = @json.from_json(result.get("ruleId").unwrap()) catch {
    _ => abort("invalid rule id")
  }
  let level : String = @json.from_json(result.get("level").unwrap()) catch {
    _ => abort("invalid level")
  }
  assert_eq(rule_id, "NESTED_ARCHIVE")
  assert_eq(level, "warning")
}

///|
test "recursive SARIF includes nested findings" {
  let inner = nested_zip_fixture([("../../escape.txt", b"escape")])
  let outer = nested_zip_fixture([("payload.bin", inner)])
  let audit = audit_recursive(outer)
  let sarif = audit.to_sarif()
  assert_eq(sarif.contains("\"ruleId\": \"PATH_TRAVERSAL\""), true)
  assert_eq(sarif.contains("\"level\": \"error\""), true)
}

///|
test "SARIF output is deterministic" {
  let report = inspect_zip(
    zip_fixture([
      {
        name: "../one.txt",
        compressed_size: 1L,
        uncompressed_size: 2L,
        unix_mode: 0x81A4,
      },
      {
        name: "../two.txt",
        compressed_size: 1L,
        uncompressed_size: 2L,
        unix_mode: 0x81A4,
      },
    ]),
  )
  assert_eq(report.to_sarif(), report.to_sarif())
}
