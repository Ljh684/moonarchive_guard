///|
fn usage() -> String {
  let text =
    #|Usage:
    #|  moonarchive_guard <archive.zip|archive.tar> [options]
    #|
    #|Options:
    #|  --json                  Emit stable JSON instead of text
    #|  --sarif                 Emit SARIF 2.1.0 for GitHub Code Scanning
    #|  --policy <file>         Load a JSON policy; CLI options override it
    #|  --extract <new-dir>     Safely extract approved files; add --recursive to flatten nested
    #|  --max-entries <n>       Maximum number of entries
    #|  --max-size <bytes>      Maximum aggregate uncompressed bytes
    #|  --max-ratio <ratio>     Maximum per-entry compression ratio
    #|  --allow-symlinks        Allow symlink metadata
    #|  --reject-nested         Treat nested archives as blocking
    #|  --recursive             Audit supported nested ZIP/TAR archives
    #|  --max-depth <n>         Maximum nested archive depth
    #|  --max-nested <n>        Maximum nested archive count
    #|  --max-total-entries <n> Global entry budget
    #|  --max-total-size <bytes> Global uncompressed byte budget
    #|  --max-sniff-size <bytes> Per-file content-sniff budget
    #|  --max-total-sniff <bytes> Total content-sniff byte budget
    #|  --max-gzip-size <bytes> Bounded gzip decompressed-byte limit
    #|  --baseline <file>       Allow matching known warnings under --strict
    #|  --write-baseline <file> Save current warnings as a reusable baseline
    #|  --show-policy           Print effective JSON policy after all overrides
    #|  --diff-policy <a> <b>   Compare policies; exit 4 when a limit is loosened
    #|  --strict                Treat warnings as a failing result
    #|  --self-test             Run deterministic built-in security checks
    #|  --help                  Show this help
  text
}

///|
#cfg(target="native")
extern "c" fn native_exit(code : Int) = "exit"

///|
#cfg(target="native")
fn exit_process(code : Int) -> Unit {
  native_exit(code)
}

///|
#cfg(not(target="native"))
fn exit_process(code : Int) -> Unit {
  ignore(code)
}

///|
fn parse_int_arg(value : String) -> Int? {
  Some(@string.parse_int(value)) catch {
    _ => None
  }
}

///|
fn parse_int64_arg(value : String) -> Int64? {
  Some(@string.parse_int64(value)) catch {
    _ => None
  }
}

///|
fn parse_percent_arg(value : String) -> Double? {
  Some(@string.parse_double(value)) catch {
    _ => None
  }
}

///|
fn find_policy_path(args : Array[String]) -> String? {
  let mut index = 1
  while index + 1 < args.length() {
    if args[index] == "--policy" {
      return Some(args[index + 1])
    }
    index = index + 1
  }
  None
}

///|
#cfg(target="native")
#borrow(old_path, new_path)
extern "C" fn rename_noreplace_native(
  old_path : Bytes,
  new_path : Bytes
) -> Int = "archive_guard_rename_noreplace"

///|
#cfg(target="native")
fn rename_noreplace(old_path : String, new_path : String) -> Bool {
  let old_bytes = @utf8.encode(old_path) + b"\x00"
  let new_bytes = @utf8.encode(new_path) + b"\x00"
  rename_noreplace_native(old_bytes, new_bytes) == 0
}

///|
#cfg(not(target="native"))
fn rename_noreplace(old_path : String, new_path : String) -> Bool {
  ignore(@utf8.encode(old_path))
  ignore(@utf8.encode(new_path))
  false
}

///|
fn remove_tree(path : String) -> Unit {
  if !@fs.path_exists(path) {
    return
  }
  let is_directory = @fs.is_dir(path) catch {
    _ => false
  }
  if !is_directory {
    @fs.remove_file(path) catch {
      _ => ()
    }
    return
  }
  let children = @fs.read_dir(path) catch {
    _ => return
  }
  for child in children {
    remove_tree(path + "/" + child)
  }
  @fs.remove_dir(path) catch {
    _ => ()
  }
}

///|
fn unique_staging_path(directory : String) -> String {
  let base = directory + ".moonarchive-staging-" + @env.now().to_string()
  let mut candidate = base
  let mut suffix = 0
  while @fs.path_exists(candidate) {
    suffix = suffix + 1
    candidate = base + "-" + suffix.to_string()
  }
  candidate
}

///|
fn write_extraction_tree(
  files : Array[@guard.ExtractedFile],
  directory : String
) -> Bool {
  for file in files {
    let parts = file.path.split("/").collect()
    let mut current = directory
    for index in 0..<(parts.length() - 1) {
      current = current + "/" + parts[index].to_owned()
      if @fs.path_exists(current) {
        let is_directory = @fs.is_dir(current) catch {
          _ => false
        }
        if !is_directory {
          println("Extraction path conflicts with a file: " + current)
          return false
        }
      } else {
        @fs.create_dir(current) catch {
          error => {
            let message = match error {
              IOError(text) => text
            }
            println("Cannot create staging directory: " + message)
            return false
          }
        }
      }
    }
    let target = directory + "/" + file.path
    @fs.write_bytes_to_file(target, file.data) catch {
      error => {
        let message = match error {
          IOError(text) => text
        }
        println("Cannot write staged file: " + message)
        return false
      }
    }
  }
  true
}

///|
fn write_file_tree(
  files : Array[@guard.ExtractedFile],
  directory : String
) -> Bool {
  let destination = directory.trim_end(chars="/\\").to_owned()
  if destination == "" || @fs.path_exists(destination) {
    println("Extraction destination already exists or is invalid; refusing to overwrite: " + directory)
    return false
  }
  let staging = unique_staging_path(destination)
  @fs.create_dir(staging) catch {
    error => {
      let message = match error {
        IOError(text) => text
      }
      println("Cannot create staging directory: " + message)
      return false
    }
  }
  if !write_extraction_tree(files, staging) {
    remove_tree(staging)
    return false
  }
  if !rename_noreplace(staging, destination) {
    remove_tree(staging)
    println("Atomic commit failed; staged extraction was removed.")
    return false
  }
  true
}

///|
fn write_safe_extraction(
  extraction : @guard.ExtractionReport,
  directory : String
) -> Bool {
  write_file_tree(extraction.files, directory)
}

///|
fn write_recursive_safe_extraction(
  extraction : @guard.RecursiveExtractionReport,
  directory : String
) -> Bool {
  write_file_tree(extraction.files, directory)
}

///|
fn report_gate_code(
  report : @guard.Report,
  strict : Bool,
  baseline : @guard.Baseline?
) -> Int {
  match baseline {
    Some(active) => {
      let decision = active.evaluate_report(report)
      eprintln("Baseline: " + decision.to_text())
      if !report.is_safe() {
        2
      } else if strict && decision.new_warnings > 0 {
        3
      } else {
        0
      }
    }
    None =>
      if !report.is_safe() {
        2
      } else if strict && report.warning_count() > 0 {
        3
      } else {
        0
      }
  }
}

///|
fn recursive_gate_code(
  report : @guard.RecursiveReport,
  strict : Bool,
  baseline : @guard.Baseline?
) -> Int {
  match baseline {
    Some(active) => {
      let decision = active.evaluate_recursive_report(report)
      eprintln("Baseline: " + decision.to_text())
      if !report.is_safe() {
        2
      } else if strict && decision.new_warnings > 0 {
        3
      } else {
        0
      }
    }
    None =>
      if !report.is_safe() {
        2
      } else if strict && report.warning_count() > 0 {
        3
      } else {
        0
      }
  }
}

///|
fn extraction_gate_code(
  extraction : @guard.ExtractionReport,
  strict : Bool,
  baseline : @guard.Baseline?
) -> Int {
  if !extraction.is_safe() {
    return 2
  }
  report_gate_code(extraction.archive, strict, baseline)
}

///|
fn recursive_extraction_gate_code(
  extraction : @guard.RecursiveExtractionReport,
  strict : Bool,
  baseline : @guard.Baseline?
) -> Int {
  if !extraction.is_safe() {
    return 2
  }
  recursive_gate_code(extraction.audit, strict, baseline)
}

///|
fn write_baseline_to_file(
  path : String,
  baseline : @guard.Baseline
) -> Bool {
  @fs.write_string_to_file(path, baseline.to_json()) catch {
    error => {
      let message = match error {
        IOError(text) => text
      }
      eprintln("Cannot write baseline: " + message)
      return false
    }
  }
  true
}

///|
fn load_policy_file(
  path : String,
  label : String
) -> @guard.Policy? {
  let text = @fs.read_file_to_string(path, encoding="utf8") catch {
    error => {
      let message = match error {
        IOError(text) => text
      }
      eprintln("Cannot read " + label + " policy: " + message)
      return None
    }
  }
  let policy = @guard.Policy::from_json(text) catch {
    @guard.PolicyError(message) => {
      eprintln("Invalid " + label + " policy: " + message)
      return None
    }
  }
  Some(policy)
}

///|
fn run_policy_diff(args : Array[String]) -> Unit {
  let mut before_path = ""
  let mut after_path = ""
  let mut json = false
  let mut valid = true
  let mut index = 1
  while index < args.length() {
    let arg = args[index]
    if arg == "--diff-policy" {
      if before_path != "" || index + 2 >= args.length() {
        eprintln("Usage: --diff-policy <before.json> <after.json> [--json]")
        valid = false
        break
      }
      before_path = args[index + 1]
      after_path = args[index + 2]
      index = index + 3
    } else if arg == "--json" {
      json = true
      index = index + 1
    } else {
      eprintln("Unexpected argument with --diff-policy: " + arg)
      valid = false
      break
    }
  }
  if !valid || before_path == "" || after_path == "" {
    exit_process(1)
    return
  }
  let before = match load_policy_file(before_path, "before") {
    Some(value) => value
    None => {
      exit_process(1)
      return
    }
  }
  let after = match load_policy_file(after_path, "after") {
    Some(value) => value
    None => {
      exit_process(1)
      return
    }
  }
  let diff = before.diff(after)
  println(if json { diff.to_json() } else { diff.to_text() })
  if diff.is_loosened() {
    exit_process(4)
  }
}

///|
fn main {
  let args = @env.args()
  if args.length() < 2 {
    println(usage())
    return
  }
  let mut self_test_requested = false
  for arg in args {
    if arg == "--self-test" {
      self_test_requested = true
    }
  }
  if self_test_requested {
    let mut self_test_json = false
    let mut valid = true
    for index in 1..<args.length() {
      let arg = args[index]
      if arg == "--self-test" {
        ()
      } else if arg == "--json" {
        self_test_json = true
      } else {
        println("Unexpected argument with --self-test: " + arg)
        valid = false
      }
    }
    if !valid {
      exit_process(1)
      return
    }
    let report = @guard.run_self_check()
    println(if self_test_json { report.to_json() } else { report.to_text() })
    if !report.is_ok() {
      exit_process(1)
    }
    return
  }
  let mut diff_policy_requested = false
  for arg in args {
    if arg == "--diff-policy" {
      diff_policy_requested = true
    }
  }
  if diff_policy_requested {
    run_policy_diff(args)
    return
  }
  let mut path = ""
  let mut json = false
  let mut sarif = false
  let mut strict = false
  let mut recursive = false
  let mut extract_dir = ""
  let mut show_policy = false
  let mut baseline_file = ""
  let mut write_baseline_file = ""
  let mut baseline : @guard.Baseline? = None
  let mut limits = @guard.Limits::default()
  match find_policy_path(args) {
    Some(policy_path) => {
      let policy_text = @fs.read_file_to_string(policy_path, encoding="utf8") catch {
        error => {
          let message = match error {
            IOError(text) => text
          }
          println("Cannot read policy: " + message)
          exit_process(1)
          return
        }
      }
      let policy = @guard.Policy::from_json(policy_text) catch {
        @guard.PolicyError(message) => {
          println("Invalid policy: " + message)
          exit_process(1)
          return
        }
      }
      limits = policy.limits
    }
    None => ()
  }
  let mut index = 1
  while index < args.length() {
    let arg = args[index]
    if arg == "--help" || arg == "-h" {
      println(usage())
      return
    } else if arg == "--json" {
      json = true
      index = index + 1
    } else if arg == "--sarif" {
      sarif = true
      index = index + 1
    } else if arg == "--policy" {
      if index + 1 >= args.length() {
        println("Missing --policy file path.")
        exit_process(1)
        return
      }
      index = index + 2
    } else if arg == "--show-policy" {
      show_policy = true
      index = index + 1
    } else if arg == "--baseline" {
      if index + 1 >= args.length() {
        eprintln("Missing --baseline file path.")
        exit_process(1)
        return
      }
      if baseline_file != "" {
        eprintln("Duplicate --baseline option.")
        exit_process(1)
        return
      }
      baseline_file = args[index + 1]
      index = index + 2
    } else if arg == "--write-baseline" {
      if index + 1 >= args.length() {
        eprintln("Missing --write-baseline file path.")
        exit_process(1)
        return
      }
      if write_baseline_file != "" {
        eprintln("Duplicate --write-baseline option.")
        exit_process(1)
        return
      }
      write_baseline_file = args[index + 1]
      index = index + 2
    } else if arg == "--extract" {
      if index + 1 >= args.length() {
        println("Missing --extract directory path.")
        exit_process(1)
        return
      }
      extract_dir = args[index + 1]
      index = index + 2
    } else if arg == "--allow-symlinks" {
      limits = { ..limits, allow_symlinks: true }
      index = index + 1
    } else if arg == "--reject-nested" {
      limits = { ..limits, reject_nested_archives: true }
      index = index + 1
    } else if arg == "--recursive" {
      recursive = true
      index = index + 1
    } else if arg == "--strict" {
      strict = true
      index = index + 1
    } else if arg == "--max-entries" && index + 1 < args.length() {
      match parse_int_arg(args[index + 1]) {
        Some(value) if value > 0 => limits = {
          ..limits,
          max_entries: value,
        }
        _ => {
          println("Invalid --max-entries value.")
          exit_process(1)
          return
        }
      }
      index = index + 2
    } else if arg == "--max-depth" && index + 1 < args.length() {
      match parse_int_arg(args[index + 1]) {
        Some(value) if value >= 0 => limits = {
          ..limits,
          max_nested_depth: value,
        }
        _ => {
          println("Invalid --max-depth value.")
          exit_process(1)
          return
        }
      }
      index = index + 2
    } else if arg == "--max-nested" && index + 1 < args.length() {
      match parse_int_arg(args[index + 1]) {
        Some(value) if value >= 0 => limits = {
          ..limits,
          max_nested_archives: value,
        }
        _ => {
          println("Invalid --max-nested value.")
          exit_process(1)
          return
        }
      }
      index = index + 2
    } else if arg == "--max-total-entries" && index + 1 < args.length() {
      match parse_int_arg(args[index + 1]) {
        Some(value) if value > 0 => limits = {
          ..limits,
          max_total_entries: value,
        }
        _ => {
          println("Invalid --max-total-entries value.")
          exit_process(1)
          return
        }
      }
      index = index + 2
    } else if arg == "--max-total-size" && index + 1 < args.length() {
      match parse_int64_arg(args[index + 1]) {
        Some(value) if value > 0L => limits = {
          ..limits,
          max_total_uncompressed_bytes: value,
        }
        _ => {
          println("Invalid --max-total-size value.")
          exit_process(1)
          return
        }
      }
      index = index + 2
    } else if arg == "--max-sniff-size" && index + 1 < args.length() {
      match parse_int64_arg(args[index + 1]) {
        Some(value) if value > 0L => limits = {
          ..limits,
          max_sniff_entry_bytes: value,
        }
        _ => {
          println("Invalid --max-sniff-size value.")
          exit_process(1)
          return
        }
      }
      index = index + 2
    } else if arg == "--max-total-sniff" && index + 1 < args.length() {
      match parse_int64_arg(args[index + 1]) {
        Some(value) if value > 0L => limits = {
          ..limits,
          max_total_sniff_bytes: value,
        }
        _ => {
          println("Invalid --max-total-sniff value.")
          exit_process(1)
          return
        }
      }
      index = index + 2
    } else if arg == "--max-gzip-size" && index + 1 < args.length() {
      match parse_int64_arg(args[index + 1]) {
        Some(value) if value > 0L => limits = {
          ..limits,
          max_compressed_stream_bytes: value,
        }
        _ => {
          println("Invalid --max-gzip-size value.")
          exit_process(1)
          return
        }
      }
      index = index + 2
    } else if arg == "--max-size" && index + 1 < args.length() {
      match parse_int64_arg(args[index + 1]) {
        Some(value) if value > 0L => limits = {
          ..limits,
          max_uncompressed_bytes: value,
        }
        _ => {
          println("Invalid --max-size value.")
          exit_process(1)
          return
        }
      }
      index = index + 2
    } else if arg == "--max-ratio" && index + 1 < args.length() {
      match parse_percent_arg(args[index + 1]) {
        Some(value) if value > 0.0 => limits = {
          ..limits,
          max_compression_ratio: value,
        }
        _ => {
          println("Invalid --max-ratio value.")
          exit_process(1)
          return
        }
      }
      index = index + 2
    } else if arg.has_prefix("--") {
      println("Unexpected argument or missing value: " + arg)
      exit_process(1)
      return
    } else if path == "" {
      path = arg
      index = index + 1
    } else {
      println("Unexpected argument: " + arg)
      exit_process(1)
      return
    }
  }
  if show_policy {
    if path != "" || sarif || recursive || strict || extract_dir != "" ||
      baseline_file != "" || write_baseline_file != "" {
      eprintln(
        "--show-policy can only be combined with --policy, limit overrides, and --json.",
      )
      exit_process(1)
      return
    }
    let policy = @guard.Policy::from_limits(limits) catch {
      @guard.PolicyError(message) => {
        eprintln("Invalid effective policy: " + message)
        exit_process(1)
        return
      }
    }
    println(policy.to_json())
    return
  }
  let effective_policy = @guard.Policy::from_limits(limits) catch {
    @guard.PolicyError(message) => {
      eprintln("Invalid effective policy: " + message)
      exit_process(1)
      return
    }
  }
  limits = effective_policy.limits
  if path == "" {
    println(usage())
    exit_process(1)
    return
  }
  if json && sarif {
    println("--json and --sarif cannot be used together.")
    exit_process(1)
    return
  }
  if baseline_file != "" && write_baseline_file != "" {
    eprintln("--baseline and --write-baseline cannot be used together.")
    exit_process(1)
    return
  }
  if write_baseline_file != "" && extract_dir != "" {
    eprintln("--write-baseline cannot be used with --extract.")
    exit_process(1)
    return
  }
  if write_baseline_file != "" && strict {
    eprintln("--write-baseline cannot be used with --strict.")
    exit_process(1)
    return
  }
  if baseline_file != "" {
    let baseline_text = @fs.read_file_to_string(baseline_file, encoding="utf8") catch {
      error => {
        let message = match error {
          IOError(text) => text
        }
        eprintln("Cannot read baseline: " + message)
        exit_process(1)
        return
      }
    }
    baseline = Some(
      @guard.Baseline::from_json(baseline_text) catch {
        @guard.BaselineError(message) => {
          eprintln("Invalid baseline: " + message)
          exit_process(1)
          return
        }
      },
    )
  }
  let data = @fs.read_file_to_bytes(path) catch {
    error => {
      let message = match error {
        IOError(text) => text
      }
      println("Cannot read archive: " + message)
      exit_process(1)
      return
    }
  }
  if extract_dir != "" {
    if recursive {
      let extraction = @guard.extract_recursive_archive(data, limits~)
      if !extraction.is_safe() {
        println(
          if sarif {
            extraction.to_sarif()
          } else if json {
            extraction.to_json()
          } else {
            extraction.to_text()
          },
        )
        exit_process(2)
        return
      }
      let code = recursive_extraction_gate_code(extraction, strict, baseline)
      if code != 0 {
        println(
          if sarif {
            extraction.to_sarif()
          } else if json {
            extraction.to_json()
          } else {
            extraction.to_text()
          },
        )
        exit_process(code)
        return
      }
      if !write_recursive_safe_extraction(extraction, extract_dir) {
        exit_process(1)
        return
      }
      println(
        if sarif {
          extraction.to_sarif()
        } else if json {
          extraction.to_json()
        } else {
          extraction.to_text()
        },
      )
      return
    }
    let extraction = @guard.extract_archive(data, limits~)
    if !extraction.is_safe() {
      println(
        if sarif {
          extraction.to_sarif()
        } else if json {
          extraction.to_json()
        } else {
          extraction.to_text()
        },
      )
      exit_process(2)
      return
    }
    let code = extraction_gate_code(extraction, strict, baseline)
    if code != 0 {
      println(
        if sarif {
          extraction.to_sarif()
        } else if json {
          extraction.to_json()
        } else {
          extraction.to_text()
        },
      )
      exit_process(code)
      return
    }
    if !write_safe_extraction(extraction, extract_dir) {
      exit_process(1)
      return
    }
    println(
      if sarif {
        extraction.to_sarif()
      } else if json {
        extraction.to_json()
      } else {
        extraction.to_text()
      },
    )
    return
  }
  if recursive {
    let audit = @guard.audit_recursive(data, limits~)
    println(
      if sarif {
        audit.to_sarif()
      } else if json {
        audit.to_json()
      } else {
        audit.to_text()
      },
    )
    if write_baseline_file != "" {
      if !audit.is_safe() {
        eprintln("Baseline was not written because the archive is blocked.")
        exit_process(2)
        return
      }
      let new_baseline = @guard.Baseline::from_recursive_report(audit)
      if !write_baseline_to_file(write_baseline_file, new_baseline) {
        exit_process(1)
        return
      }
      eprintln(
        "Wrote baseline: " + write_baseline_file + " entries=" +
        new_baseline.entries.length().to_string(),
      )
      return
    }
    let code = recursive_gate_code(audit, strict, baseline)
    if code != 0 {
      exit_process(code)
    }
  } else {
    let report = @guard.inspect_archive(data, limits~)
    println(
      if sarif {
        report.to_sarif()
      } else if json {
        report.to_json()
      } else {
        report.to_text()
      },
    )
    if write_baseline_file != "" {
      if !report.is_safe() {
        eprintln("Baseline was not written because the archive is blocked.")
        exit_process(2)
        return
      }
      let new_baseline = @guard.Baseline::from_report(report)
      if !write_baseline_to_file(write_baseline_file, new_baseline) {
        exit_process(1)
        return
      }
      eprintln(
        "Wrote baseline: " + write_baseline_file + " entries=" +
        new_baseline.entries.length().to_string(),
      )
      return
    }
    let report_code = report_gate_code(report, strict, baseline)
    if report_code != 0 {
      exit_process(report_code)
    }
  }
}
