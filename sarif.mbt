///|
fn sarif_level(severity : Severity) -> String {
  match severity {
    Blocking => "error"
    Warning => "warning"
    Info => "note"
  }
}

///|
fn severity_rank(severity : Severity) -> Int {
  match severity {
    Blocking => 2
    Warning => 1
    Info => 0
  }
}

///|
fn sorted_strings(values : Array[String]) -> Array[String] {
  let result = values.copy()
  for index in 1..<result.length() {
    let value = result[index]
    let mut cursor = index
    while cursor > 0 && result[cursor - 1].compare(value) > 0 {
      result[cursor] = result[cursor - 1]
      cursor = cursor - 1
    }
    result[cursor] = value
  }
  result
}

///|
fn sarif_session(findings : Array[Finding]) -> Json {
  let rule_levels : Map[String, Severity] = Map([])
  for item in findings {
    match rule_levels.get(item.code) {
      Some(current) =>
        if severity_rank(item.severity) > severity_rank(current) {
          rule_levels.set(item.code, item.severity)
        }
      None => rule_levels.set(item.code, item.severity)
    }
  }
  let rules : Json = sorted_strings(rule_levels.keys().collect())
    .map(code => {
      let severity = rule_levels.get(code).unwrap_or(Info)
      Map([
        ("id", @json.to_json(code)),
        ("name", @json.to_json(code)),
        (
          "shortDescription",
          @json.to_json(Map([
            ("text", @json.to_json("MoonArchive Guard finding: " + code)),
          ])),
        ),
        (
          "defaultConfiguration",
          @json.to_json(Map([
            ("level", @json.to_json(sarif_level(severity))),
          ])),
        ),
        (
          "properties",
          @json.to_json(Map([
            ("severity", @json.to_json(severity.label())),
          ])),
        ),
      ]) |> @json.to_json
    })
    |> @json.to_json
  let results : Json = findings
    .map(item => {
      let result : Map[String, Json] = Map([
        ("ruleId", @json.to_json(item.code)),
        ("level", @json.to_json(sarif_level(item.severity))),
        (
          "message",
          @json.to_json(Map([
            ("text", @json.to_json(item.detail)),
          ])),
        ),
        (
          "properties",
          @json.to_json(Map([
            ("severity", @json.to_json(item.severity.label())),
            ("path", @json.to_json(item.path)),
          ])),
        ),
      ])
      if item.path != "" {
        result.set(
          "locations",
          @json.to_json([
            Map([
              (
                "physicalLocation",
                @json.to_json(Map([
                  (
                    "artifactLocation",
                    @json.to_json(Map([
                      ("uri", @json.to_json(item.path)),
                      ("uriBaseId", @json.to_json("%SRCROOT%")),
                    ])),
                  ),
                  ("region", @json.to_json(Map([("startLine", @json.to_json(1))]))),
                ])),
              ),
            ]),
          ]),
        )
      }
      result |> @json.to_json
    })
    |> @json.to_json
  Map([
    (
      "tool",
      @json.to_json(Map([
        (
          "driver",
          @json.to_json(Map([
            ("name", @json.to_json("MoonArchive Guard")),
            ("semanticVersion", @json.to_json("0.1.0")),
            (
              "informationUri",
              @json.to_json("https://github.com/Ljh684/moonarchive_guard"),
            ),
            ("rules", rules),
          ])),
        ),
      ])),
    ),
    ("results", results),
  ]) |> @json.to_json
}

///|
fn sarif_document(findings : Array[Finding]) -> String {
  let document : Json = Map([
    ("version", @json.to_json("2.1.0")),
    (
      "$schema",
      @json.to_json("https://json.schemastore.org/sarif-2.1.0.json"),
    ),
    ("runs", @json.to_json([sarif_session(findings)])),
  ]) |> @json.to_json
  document.stringify(indent=2)
}

///|
pub fn Report::to_sarif(self : Report) -> String {
  sarif_document(self.findings)
}

///|
pub fn RecursiveReport::to_sarif(self : RecursiveReport) -> String {
  let findings : Array[Finding] = []
  for item in self.root.findings {
    findings.push(item)
  }
  for nested in self.nested {
    for item in nested.findings {
      findings.push(item)
    }
  }
  for item in self.global_findings {
    findings.push(item)
  }
  sarif_document(findings)
}
