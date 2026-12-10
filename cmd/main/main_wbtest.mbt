///|
fn test_extraction_report(files : Array[@guard.ExtractedFile]) -> @guard.ExtractionReport {
  {
    archive: {
      format: "zip",
      entry_count: 0,
      total_compressed_bytes: 0L,
      total_uncompressed_bytes: 0L,
      entries: [],
      findings: [],
      extraction_plan: [],
    },
    files,
    extracted_bytes: files.fold(init=0L, (total, file) => {
      total + file.data.length().to_int64()
    }),
    findings: [],
  }
}

///|
test "atomic extraction commits a complete staging directory" {
  let destination = "_build/atomic-success-" + @env.now().to_string()
  let extraction = test_extraction_report([
    { path: "dir/a.txt", data: b"hello" },
  ])
  assert_eq(write_safe_extraction(extraction, destination), true)
  assert_eq(@fs.path_exists(destination), true)
  assert_eq(
    @fs.read_file_to_bytes(destination + "/dir/a.txt"),
    b"hello",
  )
  remove_tree(destination)
}

///|
test "failed staging write removes staging and never creates destination" {
  let name = "atomic-failure-" + @env.now().to_string()
  let destination = "_build/" + name
  let extraction = test_extraction_report([
    { path: "a", data: b"file" },
    { path: "a/b.txt", data: b"conflict" },
  ])
  assert_eq(write_safe_extraction(extraction, destination), false)
  assert_eq(@fs.path_exists(destination), false)
  let prefix = name + ".moonarchive-staging-"
  let leftovers = @fs.read_dir("_build") catch {
    IOError(message) => abort(message)
  }
  assert_eq(leftovers.any(name => prefix_of(name, prefix)), false)
}

///|
test "existing destination is never replaced" {
  let destination = "_build/atomic-existing-" + @env.now().to_string()
  @fs.create_dir(destination) catch {
    IOError(message) => abort(message)
  }
  @fs.write_string_to_file(destination + "/keep.txt", "keep")
  let extraction = test_extraction_report([
    { path: "new.txt", data: b"new" },
  ])
  assert_eq(write_safe_extraction(extraction, destination), false)
  assert_eq(@fs.read_file_to_string(destination + "/keep.txt"), "keep")
  assert_eq(@fs.path_exists(destination + "/new.txt"), false)
  remove_tree(destination)
}

///|
test "native rename never replaces an existing empty directory" {
  let source = "_build/rename-source-" + @env.now().to_string()
  let destination = "_build/rename-destination-" + @env.now().to_string()
  @fs.create_dir(source) catch {
    IOError(message) => abort(message)
  }
  @fs.create_dir(destination) catch {
    IOError(message) => abort(message)
  }
  @fs.write_string_to_file(destination + "/keep.txt", "keep")
  assert_eq(rename_noreplace(source, destination), false)
  assert_eq(@fs.path_exists(source), true)
  assert_eq(@fs.read_file_to_string(destination + "/keep.txt"), "keep")
  remove_tree(source)
  remove_tree(destination)
}

///|
fn prefix_of(value : String, expected : String) -> Bool {
  if value.length() < expected.length() {
    false
  } else {
    match value.get_view(start=0, end=expected.length()) {
      Some(actual) => actual == expected[:]
      None => false
    }
  }
}
