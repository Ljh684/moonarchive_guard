///|
fn prefix(value : String, expected : String) -> Bool {
  if value.length() < expected.length() {
    false
  } else {
    match value.get_view(start=0, end=expected.length()) {
      Some(actual) => actual == expected[:]
      None => false
    }
  }
}

///|
fn suffix(value : String, expected : String) -> Bool {
  if value.length() < expected.length() {
    false
  } else {
    match value.get_view(start=value.length() - expected.length()) {
      Some(actual) => actual == expected[:]
      None => false
    }
  }
}

///|
fn ascii_drive_prefix(value : String) -> Bool {
  if value.length() < 2 || value.get_char(1) != Some(':') {
    false
  } else {
    match value.get_char(0) {
      Some(c) => c.is_ascii_alphabetic()
      None => false
    }
  }
}

///|
fn nested_archive_name(path : String) -> Bool {
  let lower = path.to_lower()
  [
    ".zip", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".7z", ".rar", ".jar",
    ".war", ".apk",
  ].any(ext => suffix(lower, ext))
}

///|
fn executable_name(path : String) -> Bool {
  let lower = path.to_lower()
  [
    ".exe", ".dll", ".so", ".dylib", ".bat", ".cmd", ".ps1", ".sh", ".app",
  ].any(ext => suffix(lower, ext))
}

///|
fn normalize_and_validate_path(
  raw : String,
  is_directory : Bool,
  is_symlink : Bool,
  limits : Limits,
  findings : Array[Finding]
) -> String? {
  if raw.is_empty() {
    findings.push(finding("PATH_EMPTY", Blocking, raw, "Entry name is empty."))
    return None
  }
  if raw.contains_char('\u{0}') {
    findings.push(
      finding("PATH_NUL", Blocking, raw, "Entry name contains a NUL code point."),
    )
    return None
  }
  if is_symlink && !limits.allow_symlinks {
    findings.push(
      finding(
        "SYMLINK_BLOCKED",
        Blocking,
        raw,
        "Symbolic links are disabled by policy.",
      ),
    )
  }
  if raw.contains_char('\\') {
    findings.push(
      finding(
        "PATH_BACKSLASH",
        Blocking,
        raw,
        "Backslashes are ambiguous across platforms; use '/' separators.",
      ),
    )
  }
  if prefix(raw, "/") || prefix(raw, "//") || ascii_drive_prefix(raw) {
    findings.push(
      finding(
        "PATH_ABSOLUTE",
        Blocking,
        raw,
        "Absolute or drive-qualified entry path.",
      ),
    )
  }

  let pieces = raw.split("/").collect()
  let normalized_parts : Array[String] = []
  let mut depth = 0
  let mut traversal_reported = false
  for piece in pieces {
    let part = piece.to_owned()
    if part == ".." {
      if !traversal_reported {
        findings.push(
          finding(
            "PATH_TRAVERSAL",
            Blocking,
            raw,
            "Entry path contains a parent-directory segment.",
          ),
        )
        traversal_reported = true
      }
    } else if part == "." || part.is_empty() {
      if normalized_parts.length() != 0 && !(is_directory && part.is_empty()) {
        findings.push(
          finding(
            "PATH_NON_CANONICAL",
            Warning,
            raw,
            "Entry path contains empty or '.' segments and will be normalized.",
          ),
        )
      }
    } else {
      normalized_parts.push(part)
      depth = depth + 1
    }
  }

  let mut normalized = normalized_parts.join("/")
  if is_directory && normalized != "" && !suffix(normalized, "/") {
    normalized = normalized + "/"
  }
  if normalized.length() > limits.max_path_length {
    findings.push(
      finding(
        "PATH_TOO_LONG",
        Blocking,
        raw,
        "Normalized path exceeds the configured byte limit.",
      ),
    )
  }
  if depth > limits.max_depth {
    findings.push(
      finding(
        "PATH_TOO_DEEP",
        Blocking,
        raw,
        "Normalized path exceeds the configured directory depth.",
      ),
    )
  }
  if normalized == "" {
    None
  } else {
    Some(normalized)
  }
}

///|
fn check_nested_and_executable(
  path : String,
  limits : Limits,
  findings : Array[Finding]
) -> Unit {
  if nested_archive_name(path) {
    findings.push(
      finding(
        if limits.reject_nested_archives {
          "NESTED_ARCHIVE_BLOCKED"
        } else {
          "NESTED_ARCHIVE"
        },
        if limits.reject_nested_archives { Blocking } else { Warning },
        path,
        "Nested archives must be inspected recursively before extraction.",
      ),
    )
  }
  if executable_name(path) {
    findings.push(
      finding(
        "EXECUTABLE_CONTENT",
        Warning,
        path,
        "Archive contains an executable or script; verify provenance before use.",
      ),
    )
  }
}

///|
fn register_normalized_path(
  original : String,
  normalized : String,
  exact_paths : Map[String, String],
  folded_paths : Map[String, String],
  findings : Array[Finding]
) -> Unit {
  if normalized == "" {
    return
  }
  match exact_paths.get(normalized) {
    Some(previous) => findings.push(
      finding(
        "DUPLICATE_PATH",
        Blocking,
        normalized,
        "Path duplicates another entry named " + previous + ".",
      ),
    )
    None => exact_paths.set(normalized, original)
  }
  let key = if suffix(normalized, "/") {
    match normalized.get_view(start=0, end=normalized.length() - 1) {
      Some(value) => value.to_lower().to_owned()
      None => normalized.to_lower()
    }
  } else {
    normalized.to_lower()
  }
  match folded_paths.get(key) {
    Some(previous) => findings.push(
      finding(
        "CASE_COLLISION",
        Blocking,
        normalized,
        "Path collides after case folding with " + previous + ".",
      ),
    )
    None => folded_paths.set(key, original)
  }
}
