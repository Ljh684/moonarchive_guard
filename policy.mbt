///|
pub(all) suberror PolicyError {
  PolicyError(String)
}

///|
fn strip_json_bom(text : String) -> String {
  match text.strip_prefix("\u{feff}") {
    Some(rest) => rest.to_owned()
    None => text
  }
}

///|
/// Versioned policy document. Missing fields inherit from `Limits::default()`.
pub(all) struct Policy {
  schema : String
  limits : Limits
}

///|
pub fn Policy::default() -> Policy {
  {
    schema: "moonarchive-guard/v1",
    limits: Limits::default(),
  }
}

///|
/// Validate and wrap an effective limits value as a reusable policy document.
pub fn Policy::from_limits(limits : Limits) -> Policy raise PolicyError {
  validate_policy(limits)
  { schema: "moonarchive-guard/v1", limits }
}

///|
fn policy_int(
  object : Map[String, Json],
  key : String,
  default : Int
) -> Int raise PolicyError {
  match object.get(key) {
    None => default
    Some(value) => {
      let parsed : Int = @json.from_json(value) catch {
        _ => raise PolicyError("Field '" + key + "' must be an integer.")
      }
      parsed
    }
  }
}

///|
fn policy_int64(
  object : Map[String, Json],
  key : String,
  default : Int64
) -> Int64 raise PolicyError {
  match object.get(key) {
    None => default
    Some(value) => {
      let as_string : String = @json.from_json(value) catch {
        _ => ""
      }
      if as_string != "" {
        @string.parse_int64(as_string) catch {
          _ => raise PolicyError(
            "Field '" + key + "' must be an integer or decimal string.",
          )
        }
      } else {
        let as_double : Double = @json.from_json(value) catch {
          _ => raise PolicyError("Field '" + key + "' must be numeric.")
        }
        let converted = as_double.to_int64()
        if converted.to_double() != as_double {
          raise PolicyError("Field '" + key + "' must be an integer.")
        }
        converted
      }
    }
  }
}

///|
fn policy_double(
  object : Map[String, Json],
  key : String,
  default : Double
) -> Double raise PolicyError {
  match object.get(key) {
    None => default
    Some(value) => {
      let parsed : Double = @json.from_json(value) catch {
        _ => raise PolicyError("Field '" + key + "' must be numeric.")
      }
      parsed
    }
  }
}

///|
fn policy_bool(
  object : Map[String, Json],
  key : String,
  default : Bool
) -> Bool raise PolicyError {
  match object.get(key) {
    None => default
    Some(value) => {
      let parsed : Bool = @json.from_json(value) catch {
        _ => raise PolicyError("Field '" + key + "' must be boolean.")
      }
      parsed
    }
  }
}

///|
fn validate_policy(limits : Limits) -> Unit raise PolicyError {
  if limits.max_entries <= 0 {
    raise PolicyError("max_entries must be positive.")
  }
  if limits.max_entry_bytes <= 0L {
    raise PolicyError("max_entry_bytes must be positive.")
  }
  if limits.max_uncompressed_bytes <= 0L {
    raise PolicyError("max_uncompressed_bytes must be positive.")
  }
  if limits.max_compression_ratio <= 0.0 {
    raise PolicyError("max_compression_ratio must be positive.")
  }
  if limits.max_path_length <= 0 {
    raise PolicyError("max_path_length must be positive.")
  }
  if limits.max_depth < 0 {
    raise PolicyError("max_depth must be non-negative.")
  }
  if limits.max_nested_depth < 0 {
    raise PolicyError("max_nested_depth must be non-negative.")
  }
  if limits.max_nested_archives < 0 {
    raise PolicyError("max_nested_archives must be non-negative.")
  }
  if limits.max_total_entries <= 0 {
    raise PolicyError("max_total_entries must be positive.")
  }
  if limits.max_total_uncompressed_bytes <= 0L {
    raise PolicyError("max_total_uncompressed_bytes must be positive.")
  }
  if limits.max_sniff_entry_bytes < 0L {
    raise PolicyError("max_sniff_entry_bytes must be non-negative.")
  }
  if limits.max_total_sniff_bytes < 0L {
    raise PolicyError("max_total_sniff_bytes must be non-negative.")
  }
  if limits.max_compressed_stream_bytes <= 0L {
    raise PolicyError("max_compressed_stream_bytes must be positive.")
  }
  if limits.max_entries > limits.max_total_entries {
    raise PolicyError("max_entries cannot exceed max_total_entries.")
  }
  if limits.max_uncompressed_bytes > limits.max_total_uncompressed_bytes {
    raise PolicyError(
      "max_uncompressed_bytes cannot exceed max_total_uncompressed_bytes.",
    )
  }
  if limits.max_sniff_entry_bytes > limits.max_total_sniff_bytes &&
    limits.max_total_sniff_bytes != 0L {
    raise PolicyError(
      "max_sniff_entry_bytes cannot exceed max_total_sniff_bytes.",
    )
  }
}

///|
/// Parse a strict JSON policy. Unknown fields and invalid combinations fail closed.
pub fn Policy::from_json(text : String) -> Policy raise PolicyError {
  let root = @json.parse(strip_json_bom(text)) catch {
    error => raise PolicyError("Invalid JSON: " + error.to_string())
  }
  let object : Map[String, Json] = @json.from_json(root) catch {
    _ => raise PolicyError("Policy root must be a JSON object.")
  }
  let allowed : ReadOnlyArray[String] = [
    "schema",
    "max_entries",
    "max_entry_bytes",
    "max_uncompressed_bytes",
    "max_compression_ratio",
    "max_path_length",
    "max_depth",
    "allow_symlinks",
    "allow_hardlinks",
    "allow_encrypted_entries",
    "reject_nested_archives",
    "max_nested_depth",
    "max_nested_archives",
    "max_total_entries",
    "max_total_uncompressed_bytes",
    "max_sniff_entry_bytes",
    "max_total_sniff_bytes",
    "max_compressed_stream_bytes",
  ]
  for key in object.keys() {
    if !allowed.contains(key) {
      raise PolicyError("Unknown policy field: " + key)
    }
  }
  let schema = match object.get("schema") {
    Some(value) => {
      let parsed : String = @json.from_json(value) catch {
        _ => raise PolicyError("Field 'schema' must be a string.")
      }
      parsed
    }
    None => raise PolicyError("Missing required field: schema")
  }
  if schema != "moonarchive-guard/v1" {
    raise PolicyError("Unsupported policy schema: " + schema)
  }
  let defaults = Limits::default()
  let limits = {
    max_entries: policy_int(object, "max_entries", defaults.max_entries),
    max_entry_bytes: policy_int64(
      object,
      "max_entry_bytes",
      defaults.max_entry_bytes,
    ),
    max_uncompressed_bytes: policy_int64(
      object,
      "max_uncompressed_bytes",
      defaults.max_uncompressed_bytes,
    ),
    max_compression_ratio: policy_double(
      object,
      "max_compression_ratio",
      defaults.max_compression_ratio,
    ),
    max_path_length: policy_int(
      object,
      "max_path_length",
      defaults.max_path_length,
    ),
    max_depth: policy_int(object, "max_depth", defaults.max_depth),
    allow_symlinks: policy_bool(
      object,
      "allow_symlinks",
      defaults.allow_symlinks,
    ),
    allow_hardlinks: policy_bool(
      object,
      "allow_hardlinks",
      defaults.allow_hardlinks,
    ),
    allow_encrypted_entries: policy_bool(
      object,
      "allow_encrypted_entries",
      defaults.allow_encrypted_entries,
    ),
    reject_nested_archives: policy_bool(
      object,
      "reject_nested_archives",
      defaults.reject_nested_archives,
    ),
    max_nested_depth: policy_int(
      object,
      "max_nested_depth",
      defaults.max_nested_depth,
    ),
    max_nested_archives: policy_int(
      object,
      "max_nested_archives",
      defaults.max_nested_archives,
    ),
    max_total_entries: policy_int(
      object,
      "max_total_entries",
      defaults.max_total_entries,
    ),
    max_total_uncompressed_bytes: policy_int64(
      object,
      "max_total_uncompressed_bytes",
      defaults.max_total_uncompressed_bytes,
    ),
    max_sniff_entry_bytes: policy_int64(
      object,
      "max_sniff_entry_bytes",
      defaults.max_sniff_entry_bytes,
    ),
    max_total_sniff_bytes: policy_int64(
      object,
      "max_total_sniff_bytes",
      defaults.max_total_sniff_bytes,
    ),
    max_compressed_stream_bytes: policy_int64(
      object,
      "max_compressed_stream_bytes",
      defaults.max_compressed_stream_bytes,
    ),
  }
  validate_policy(limits)
  { schema, limits }
}

///|
/// Serialize the complete effective policy, including inherited defaults.
pub fn Policy::to_json(self : Policy) -> String {
  let object : Json = Map([
    ("schema", @json.to_json(self.schema)),
    ("max_entries", @json.to_json(self.limits.max_entries)),
    ("max_entry_bytes", @json.to_json(self.limits.max_entry_bytes)),
    (
      "max_uncompressed_bytes",
      @json.to_json(self.limits.max_uncompressed_bytes),
    ),
    (
      "max_compression_ratio",
      @json.to_json(self.limits.max_compression_ratio),
    ),
    ("max_path_length", @json.to_json(self.limits.max_path_length)),
    ("max_depth", @json.to_json(self.limits.max_depth)),
    ("allow_symlinks", @json.to_json(self.limits.allow_symlinks)),
    ("allow_hardlinks", @json.to_json(self.limits.allow_hardlinks)),
    (
      "allow_encrypted_entries",
      @json.to_json(self.limits.allow_encrypted_entries),
    ),
    (
      "reject_nested_archives",
      @json.to_json(self.limits.reject_nested_archives),
    ),
    ("max_nested_depth", @json.to_json(self.limits.max_nested_depth)),
    (
      "max_nested_archives",
      @json.to_json(self.limits.max_nested_archives),
    ),
    ("max_total_entries", @json.to_json(self.limits.max_total_entries)),
    (
      "max_total_uncompressed_bytes",
      @json.to_json(self.limits.max_total_uncompressed_bytes),
    ),
    (
      "max_sniff_entry_bytes",
      @json.to_json(self.limits.max_sniff_entry_bytes),
    ),
    (
      "max_total_sniff_bytes",
      @json.to_json(self.limits.max_total_sniff_bytes),
    ),
    (
      "max_compressed_stream_bytes",
      @json.to_json(self.limits.max_compressed_stream_bytes),
    ),
  ]) |> @json.to_json
  object.stringify(indent=2)
}
