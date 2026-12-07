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
    #|  --extract <new-dir>     Safely extract approved root files into a new directory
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
    #|  --strict                Treat warnings as a failing result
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
fn write_safe_extraction(
  extraction : @guard.ExtractionReport,
  directory : String
) -> Bool {
  if @fs.path_exists(directory) {
    println("Extraction destination already exists; refusing to overwrite: " + directory)
    return false
  }
  @fs.create_dir(directory) catch {
    error => {
      let message = match error {
        IOError(text) => text
      }
      println("Cannot create extraction directory: " + message)
      return false
    }
  }
  for file in extraction.files {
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
            println("Cannot create extraction directory: " + message)
            return false
          }
        }
      }
    }
    let target = directory + "/" + file.path
    if @fs.path_exists(target) {
      println("Refusing to overwrite extraction target: " + target)
      return false
    }
    @fs.write_bytes_to_file(target, file.data) catch {
      error => {
        let message = match error {
          IOError(text) => text
        }
        println("Cannot write extracted file: " + message)
        return false
      }
    }
  }
  true
}

///|
fn main {
  let args = @env.args()
  if args.length() < 2 {
    println(usage())
    return
  }
  let mut path = ""
  let mut json = false
  let mut sarif = false
  let mut strict = false
  let mut recursive = false
  let mut extract_dir = ""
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
        return
      }
      index = index + 2
    } else if arg == "--extract" {
      if index + 1 >= args.length() {
        println("Missing --extract directory path.")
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
          return
        }
      }
      index = index + 2
    } else if arg == "--max-depth" && index + 1 < args.length() {
      match parse_int_arg(args[index + 1]) {
        Some(value) if value > 0 => limits = {
          ..limits,
          max_nested_depth: value,
        }
        _ => {
          println("Invalid --max-depth value.")
          return
        }
      }
      index = index + 2
    } else if arg == "--max-nested" && index + 1 < args.length() {
      match parse_int_arg(args[index + 1]) {
        Some(value) if value > 0 => limits = {
          ..limits,
          max_nested_archives: value,
        }
        _ => {
          println("Invalid --max-nested value.")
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
          return
        }
      }
      index = index + 2
    } else if path == "" {
      path = arg
      index = index + 1
    } else {
      println("Unexpected argument: " + arg)
      return
    }
  }
  if path == "" {
    println(usage())
    return
  }
  if json && sarif {
    println("--json and --sarif cannot be used together.")
    exit_process(1)
    return
  }
  if extract_dir != "" && recursive {
    println("--extract and --recursive cannot be used together.")
    exit_process(1)
    return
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
    if strict && extraction.warning_count() > 0 {
      exit_process(3)
    }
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
    if !audit.is_safe() {
      exit_process(2)
    } else if strict && audit.warning_count() > 0 {
      exit_process(3)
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
    if !report.is_safe() {
      exit_process(2)
    } else if strict && report.warning_count() > 0 {
      exit_process(3)
    }
  }
}
