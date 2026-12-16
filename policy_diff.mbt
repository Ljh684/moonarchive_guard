///|
pub(all) enum PolicyDirection {
  Tightened
  Loosened
  Unchanged
}

///|
pub fn PolicyDirection::label(self : PolicyDirection) -> String {
  match self {
    Tightened => "tightened"
    Loosened => "loosened"
    Unchanged => "unchanged"
  }
}

///|
pub(all) struct PolicyChange {
  field : String
  before : String
  after : String
  direction : PolicyDirection
}

///|
pub(all) struct PolicyDiff {
  changes : Array[PolicyChange]
  tightened_count : Int
  loosened_count : Int
  unchanged_count : Int
}

///|
pub fn PolicyDiff::is_loosened(self : PolicyDiff) -> Bool {
  self.loosened_count > 0
}

///|
pub fn PolicyDiff::to_text(self : PolicyDiff) -> String {
  let status = if self.loosened_count > 0 {
    "LOOSENED"
  } else if self.tightened_count > 0 {
    "TIGHTENED"
  } else {
    "IDENTICAL"
  }
  let output = StringBuilder()
  output.write_string("Policy diff: ")
  output.write_string(status)
  output.write_string("\n")
  output.write_string("tightened=")
  output.write_string(self.tightened_count.to_string())
  output.write_string(" loosened=")
  output.write_string(self.loosened_count.to_string())
  output.write_string(" unchanged=")
  output.write_string(self.unchanged_count.to_string())
  output.write_string("\n")
  for change in self.changes {
    output.write_string(change.direction.label().to_upper())
    output.write_string(" ")
    output.write_string(change.field)
    output.write_string(": ")
    output.write_string(change.before)
    output.write_string(" -> ")
    output.write_string(change.after)
    output.write_string("\n")
  }
  output.to_string()
}

///|
pub fn PolicyDiff::to_json(self : PolicyDiff) -> String {
  let changes : Json = self.changes
    .map(change => {
      Map([
        ("field", @json.to_json(change.field)),
        ("before", @json.to_json(change.before)),
        ("after", @json.to_json(change.after)),
        ("direction", @json.to_json(change.direction.label())),
      ]) |> @json.to_json
    })
    |> @json.to_json
  let document : Json = Map([
    ("loosened", @json.to_json(self.is_loosened())),
    ("tightened_count", @json.to_json(self.tightened_count)),
    ("loosened_count", @json.to_json(self.loosened_count)),
    ("unchanged_count", @json.to_json(self.unchanged_count)),
    ("changes", changes),
  ]) |> @json.to_json
  document.stringify(indent=2)
}

///|
fn policy_diff_int(
  before : Int,
  after : Int,
  lower_is_tighter : Bool
) -> PolicyDirection {
  if before == after {
    Unchanged
  } else if lower_is_tighter {
    if after < before {
      Tightened
    } else {
      Loosened
    }
  } else if after > before {
    Tightened
  } else {
    Loosened
  }
}

///|
fn policy_diff_int64(
  before : Int64,
  after : Int64,
  lower_is_tighter : Bool
) -> PolicyDirection {
  if before == after {
    Unchanged
  } else if lower_is_tighter {
    if after < before {
      Tightened
    } else {
      Loosened
    }
  } else if after > before {
    Tightened
  } else {
    Loosened
  }
}

///|
fn policy_diff_double(
  before : Double,
  after : Double,
  lower_is_tighter : Bool
) -> PolicyDirection {
  if before == after {
    Unchanged
  } else if lower_is_tighter {
    if after < before {
      Tightened
    } else {
      Loosened
    }
  } else if after > before {
    Tightened
  } else {
    Loosened
  }
}

///|
fn policy_diff_bool(
  before : Bool,
  after : Bool,
  loosen_when_true : Bool
) -> PolicyDirection {
  if before == after {
    Unchanged
  } else if loosen_when_true == after {
    Loosened
  } else {
    Tightened
  }
}

///|
fn policy_diff_add(
  changes : Array[PolicyChange],
  field : String,
  before : String,
  after : String,
  direction : PolicyDirection
) -> Unit {
  if direction is Unchanged {
    ()
  } else {
    changes.push({ field, before, after, direction })
  }
}

///|
/// Compare two validated policy documents from the security-boundary view.
pub fn Policy::diff(self : Policy, after : Policy) -> PolicyDiff {
  let changes : Array[PolicyChange] = []
  policy_diff_add(
    changes,
    "max_entries",
    self.limits.max_entries.to_string(),
    after.limits.max_entries.to_string(),
    policy_diff_int(self.limits.max_entries, after.limits.max_entries, true),
  )
  policy_diff_add(
    changes,
    "max_entry_bytes",
    self.limits.max_entry_bytes.to_string(),
    after.limits.max_entry_bytes.to_string(),
    policy_diff_int64(
      self.limits.max_entry_bytes,
      after.limits.max_entry_bytes,
      true,
    ),
  )
  policy_diff_add(
    changes,
    "max_uncompressed_bytes",
    self.limits.max_uncompressed_bytes.to_string(),
    after.limits.max_uncompressed_bytes.to_string(),
    policy_diff_int64(
      self.limits.max_uncompressed_bytes,
      after.limits.max_uncompressed_bytes,
      true,
    ),
  )
  policy_diff_add(
    changes,
    "max_compression_ratio",
    self.limits.max_compression_ratio.to_string(),
    after.limits.max_compression_ratio.to_string(),
    policy_diff_double(
      self.limits.max_compression_ratio,
      after.limits.max_compression_ratio,
      true,
    ),
  )
  policy_diff_add(
    changes,
    "max_path_length",
    self.limits.max_path_length.to_string(),
    after.limits.max_path_length.to_string(),
    policy_diff_int(
      self.limits.max_path_length,
      after.limits.max_path_length,
      true,
    ),
  )
  policy_diff_add(
    changes,
    "max_depth",
    self.limits.max_depth.to_string(),
    after.limits.max_depth.to_string(),
    policy_diff_int(self.limits.max_depth, after.limits.max_depth, true),
  )
  policy_diff_add(
    changes,
    "allow_symlinks",
    self.limits.allow_symlinks.to_string(),
    after.limits.allow_symlinks.to_string(),
    policy_diff_bool(
      self.limits.allow_symlinks,
      after.limits.allow_symlinks,
      true,
    ),
  )
  policy_diff_add(
    changes,
    "allow_hardlinks",
    self.limits.allow_hardlinks.to_string(),
    after.limits.allow_hardlinks.to_string(),
    policy_diff_bool(
      self.limits.allow_hardlinks,
      after.limits.allow_hardlinks,
      true,
    ),
  )
  policy_diff_add(
    changes,
    "allow_encrypted_entries",
    self.limits.allow_encrypted_entries.to_string(),
    after.limits.allow_encrypted_entries.to_string(),
    policy_diff_bool(
      self.limits.allow_encrypted_entries,
      after.limits.allow_encrypted_entries,
      true,
    ),
  )
  policy_diff_add(
    changes,
    "reject_nested_archives",
    self.limits.reject_nested_archives.to_string(),
    after.limits.reject_nested_archives.to_string(),
    policy_diff_bool(
      self.limits.reject_nested_archives,
      after.limits.reject_nested_archives,
      false,
    ),
  )
  policy_diff_add(
    changes,
    "max_nested_depth",
    self.limits.max_nested_depth.to_string(),
    after.limits.max_nested_depth.to_string(),
    policy_diff_int(
      self.limits.max_nested_depth,
      after.limits.max_nested_depth,
      true,
    ),
  )
  policy_diff_add(
    changes,
    "max_nested_archives",
    self.limits.max_nested_archives.to_string(),
    after.limits.max_nested_archives.to_string(),
    policy_diff_int(
      self.limits.max_nested_archives,
      after.limits.max_nested_archives,
      true,
    ),
  )
  policy_diff_add(
    changes,
    "max_total_entries",
    self.limits.max_total_entries.to_string(),
    after.limits.max_total_entries.to_string(),
    policy_diff_int(
      self.limits.max_total_entries,
      after.limits.max_total_entries,
      true,
    ),
  )
  policy_diff_add(
    changes,
    "max_total_uncompressed_bytes",
    self.limits.max_total_uncompressed_bytes.to_string(),
    after.limits.max_total_uncompressed_bytes.to_string(),
    policy_diff_int64(
      self.limits.max_total_uncompressed_bytes,
      after.limits.max_total_uncompressed_bytes,
      true,
    ),
  )
  policy_diff_add(
    changes,
    "max_sniff_entry_bytes",
    self.limits.max_sniff_entry_bytes.to_string(),
    after.limits.max_sniff_entry_bytes.to_string(),
    policy_diff_int64(
      self.limits.max_sniff_entry_bytes,
      after.limits.max_sniff_entry_bytes,
      true,
    ),
  )
  policy_diff_add(
    changes,
    "max_total_sniff_bytes",
    self.limits.max_total_sniff_bytes.to_string(),
    after.limits.max_total_sniff_bytes.to_string(),
    policy_diff_int64(
      self.limits.max_total_sniff_bytes,
      after.limits.max_total_sniff_bytes,
      true,
    ),
  )
  policy_diff_add(
    changes,
    "max_compressed_stream_bytes",
    self.limits.max_compressed_stream_bytes.to_string(),
    after.limits.max_compressed_stream_bytes.to_string(),
    policy_diff_int64(
      self.limits.max_compressed_stream_bytes,
      after.limits.max_compressed_stream_bytes,
      true,
    ),
  )
  let tightened = changes
    .filter(change => change.direction is Tightened)
    .length()
  let loosened = changes
    .filter(change => change.direction is Loosened)
    .length()
  {
    changes,
    tightened_count: tightened,
    loosened_count: loosened,
    unchanged_count: 17 - changes.length(),
  }
}
