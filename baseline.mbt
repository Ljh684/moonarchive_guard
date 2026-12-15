///|
pub(all) suberror BaselineError {
  BaselineError(String)
}

///|
/// One known warning counted by code and normalized path.
pub(all) struct BaselineEntry {
  code : String
  path : String
  count : Int
}

///|
/// Versioned warning baseline. Blocking findings are never stored.
pub(all) struct Baseline {
  schema : String
  entries : Array[BaselineEntry]
}

///|
/// Gate result after matching warnings against a baseline.
pub(all) struct BaselineDecision {
  suppressed_warnings : Int
  new_warnings : Int
  blocking_findings : Int
}

///|
pub fn BaselineDecision::is_clean(self : BaselineDecision) -> Bool {
  self.blocking_findings == 0 && self.new_warnings == 0
}

///|
pub fn BaselineDecision::to_text(self : BaselineDecision) -> String {
  "suppressed=" + self.suppressed_warnings.to_string() + " new=" +
  self.new_warnings.to_string() + " blocking=" +
  self.blocking_findings.to_string()
}

///|
fn baseline_schema() -> String {
  "moonarchive-guard-baseline/v1"
}

///|
fn baseline_key(code : String, path : String) -> String {
  code + "\u{0}" + path
}

///|
pub fn Baseline::empty() -> Baseline {
  { schema: baseline_schema(), entries: [] }
}

///|
pub fn Baseline::warning_count(self : Baseline) -> Int {
  self.entries.fold(init=0, (total, entry) => total + entry.count)
}

///|
fn baseline_sort(entries : Array[BaselineEntry]) -> Unit {
  entries.sort_by((left, right) => {
    let by_code = left.code.compare(right.code)
    if by_code != 0 {
      by_code
    } else {
      left.path.compare(right.path)
    }
  })
}

///|
/// Build a baseline from warning findings only.
pub fn Baseline::from_findings(findings : Array[Finding]) -> Baseline {
  let grouped : Map[String, BaselineEntry] = Map([])
  for item in findings {
    if item.severity is Warning {
      let key = baseline_key(item.code, item.path)
      match grouped.get(key) {
        Some(entry) =>
          grouped.set(key, { ..entry, count: entry.count + 1 })
        None =>
          grouped.set(key, {
            code: item.code,
            path: item.path,
            count: 1,
          })
      }
    }
  }
  let entries : Array[BaselineEntry] = []
  grouped.each((_, entry) => entries.push(entry))
  baseline_sort(entries)
  { schema: baseline_schema(), entries }
}

///|
pub fn Baseline::from_report(report : Report) -> Baseline {
  Baseline::from_findings(report.findings)
}

///|
fn baseline_append_findings(
  target : Array[Finding],
  findings : Array[Finding]
) -> Unit {
  for item in findings {
    target.push(item)
  }
}

///|
pub fn Baseline::from_recursive_report(report : RecursiveReport) -> Baseline {
  let findings : Array[Finding] = []
  baseline_append_findings(findings, report.root.findings)
  for item in report.nested {
    baseline_append_findings(findings, item.findings)
  }
  baseline_append_findings(findings, report.global_findings)
  Baseline::from_findings(findings)
}

///|
/// Serialize a deterministic, versioned warning baseline.
pub fn Baseline::to_json(self : Baseline) -> String {
  let entries : Json = self.entries
    .map(entry => {
      Map([
        ("code", @json.to_json(entry.code)),
        ("path", @json.to_json(entry.path)),
        ("count", @json.to_json(entry.count)),
      ]) |> @json.to_json
    })
    |> @json.to_json
  let document : Json = Map([
    ("schema", @json.to_json(self.schema)),
    ("entries", entries),
  ]) |> @json.to_json
  document.stringify(indent=2)
}

///|
fn baseline_string_field(
  object : Map[String, Json],
  key : String
) -> String raise BaselineError {
  match object.get(key) {
    None => raise BaselineError("Missing baseline field: " + key)
    Some(value) =>
      @json.from_json(value) catch {
        _ => raise BaselineError("Baseline field '" + key + "' must be a string.")
      }
  }
}

///|
fn baseline_int_field(
  object : Map[String, Json],
  key : String
) -> Int raise BaselineError {
  match object.get(key) {
    None => raise BaselineError("Missing baseline field: " + key)
    Some(value) =>
      @json.from_json(value) catch {
        _ => raise BaselineError("Baseline field '" + key + "' must be an integer.")
      }
  }
}

///|
/// Parse a strict versioned baseline. Unknown fields and duplicate entries fail closed.
pub fn Baseline::from_json(text : String) -> Baseline raise BaselineError {
  let root = @json.parse(strip_json_bom(text)) catch {
    error => raise BaselineError("Invalid baseline JSON: " + error.to_string())
  }
  let object : Map[String, Json] = @json.from_json(root) catch {
    _ => raise BaselineError("Baseline root must be a JSON object.")
  }
  let allowed : ReadOnlyArray[String] = ["schema", "entries"]
  for key in object.keys() {
    if !allowed.contains(key) {
      raise BaselineError("Unknown baseline field: " + key)
    }
  }
  let schema = baseline_string_field(object, "schema")
  if schema != baseline_schema() {
    raise BaselineError("Unsupported baseline schema: " + schema)
  }
  let raw_entries = match object.get("entries") {
    None => raise BaselineError("Missing baseline field: entries")
    Some(value) => value
  }
  let items : Array[Json] = @json.from_json(raw_entries) catch {
    _ => raise BaselineError("Baseline field 'entries' must be an array.")
  }
  if items.length() > 100_000 {
    raise BaselineError("Baseline contains too many entries.")
  }
  let seen : Map[String, Unit] = Map([])
  let entries : Array[BaselineEntry] = []
  for raw_item in items {
    let item : Map[String, Json] = @json.from_json(raw_item) catch {
      _ => raise BaselineError("Baseline entry must be a JSON object.")
    }
    let entry_allowed : ReadOnlyArray[String] = ["code", "path", "count"]
    for key in item.keys() {
      if !entry_allowed.contains(key) {
        raise BaselineError("Unknown baseline entry field: " + key)
      }
    }
    let code = baseline_string_field(item, "code")
    let path = baseline_string_field(item, "path")
    let count = baseline_int_field(item, "count")
    if code == "" {
      raise BaselineError("Baseline entry code must not be empty.")
    }
    if code.contains_char('\u{0}') || path.contains_char('\u{0}') {
      raise BaselineError("Baseline entry must not contain NUL.")
    }
    if count <= 0 {
      raise BaselineError("Baseline entry count must be positive.")
    }
    let key = baseline_key(code, path)
    if seen.contains(key) {
      raise BaselineError("Duplicate baseline entry: " + code + " " + path)
    }
    seen.set(key, ())
    entries.push({ code, path, count })
  }
  baseline_sort(entries)
  { schema, entries }
}

///|
fn baseline_remaining(self : Baseline) -> Map[String, Int] {
  let remaining : Map[String, Int] = Map([])
  for entry in self.entries {
    remaining.set(baseline_key(entry.code, entry.path), entry.count)
  }
  remaining
}

///|
fn baseline_evaluate_findings(
  findings : Array[Finding],
  remaining : Map[String, Int]
) -> BaselineDecision {
  let mut suppressed = 0
  let mut new_warnings = 0
  let mut blocking = 0
  for item in findings {
    if item.severity is Blocking {
      blocking = blocking + 1
    } else if item.severity is Warning {
      let key = baseline_key(item.code, item.path)
      match remaining.get(key) {
        Some(count) if count > 0 => {
          suppressed = suppressed + 1
          remaining.set(key, count - 1)
        }
        _ => new_warnings = new_warnings + 1
      }
    }
  }
  {
    suppressed_warnings: suppressed,
    new_warnings,
    blocking_findings: blocking,
  }
}

///|
/// Match warning findings as a multiset. Each baseline entry suppresses at most `count` matches.
pub fn Baseline::evaluate_findings(
  self : Baseline,
  findings : Array[Finding]
) -> BaselineDecision {
  baseline_evaluate_findings(findings, baseline_remaining(self))
}

///|
pub fn Baseline::evaluate_report(
  self : Baseline,
  report : Report
) -> BaselineDecision {
  self.evaluate_findings(report.findings)
}

///|
pub fn Baseline::evaluate_recursive_report(
  self : Baseline,
  report : RecursiveReport
) -> BaselineDecision {
  let findings : Array[Finding] = []
  baseline_append_findings(findings, report.root.findings)
  for item in report.nested {
    baseline_append_findings(findings, item.findings)
  }
  baseline_append_findings(findings, report.global_findings)
  self.evaluate_findings(findings)
}
