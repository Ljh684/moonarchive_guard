// Learn more about moon.mod configuration:
// https://docs.moonbitlang.com/en/latest/toolchain/moon/module.html
//
// To add a dependency, run this command in your terminal:
//   moon add moonbitlang/x
//
// Or manually declare it in `import`, for example:
// import {
//   "moonbitlang/x@0.4.6",
// }

name = "Ljh684/moonarchive_guard"

version = "0.1.2"

readme = "README.md"

repository = "https://github.com/Ljh684/moonarchive_guard"

license = "Apache-2.0"

keywords = ["archive", "zip", "zip64", "tar", "security", "zip-bomb", "path-traversal", "content-sniffing", "policy", "safe-extraction"]

preferred_target = "native"

description = "Preflight security and resource limits for archives before extraction."

import {
  "moonbitlang/x@0.5.5",
  "moonbit-community/flate@0.2.0",
}
