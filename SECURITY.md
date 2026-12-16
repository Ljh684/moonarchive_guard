# Security Policy

MoonArchive Guard is a defense-in-depth preflight layer. It does not make an
untrusted extractor safe by itself.

The trust boundaries, attacker capabilities, implemented controls, and
residual risks are documented in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

Please report bypasses privately to the repository owner rather than opening a
public issue with a working exploit. Include:

- the archive structure needed to reproduce the bypass;
- the configured `Limits`;
- the expected finding;
- the actual report or CLI output.

Unknown or unsupported archive structures must fail closed. Multi-disk ZIP,
encrypted entries, global PAX metadata, bzip2/xz compressed TAR, malformed headers, and
inconsistent central/local ZIP metadata are currently treated as blocking
conditions.

gzip TAR decompression uses MoonBit's official `compress/gzip` streaming decoder
and is bounded by `max_compressed_stream_bytes`; it verifies gzip CRC-32 and
ISIZE, and rejects trailing bytes after the member before accepting TAR.

Nested Deflate entries use MoonBit's official `compress/flate` decoder with
exact input and bounded output, followed by a local IEEE CRC-32 verification.

Recursive audit opens only supported, non-blocked nested ZIP/TAR entries. It
applies depth, archive-count, entry-count, and cumulative uncompressed-size
limits before every decode. Compressed nested archives are rejected unless a
separate bounded decompression layer is added.

Content sniffing uses known file signatures rather than trusting extensions.
Unknown files are opened only within the per-entry and total sniff budgets;
oversized or exhausted sniff candidates produce explicit warnings.

JSON policies are versioned, reject unknown fields, and validate relationships
between per-entry, per-archive, recursive, and global budgets. Command-line
overrides intentionally take precedence over a policy file. `--show-policy`
exports the complete merged policy and validates the final relationship
constraints before any archive analysis starts.

`--diff-policy` compares two validated policies from the security-boundary view.
It labels every changed limit as tightened or loosened and exits with code `4`
when any limit is loosened, so CI can reject a weakened security baseline.

Warning baselines use the strict `moonarchive-guard-baseline/v1` schema and match
warning counts by code and path. Blocking findings are never stored in a baseline
and cannot be suppressed by `--baseline`; creating a baseline requires a safe
analysis result.

SARIF output preserves all root, nested, and global findings. Blocking findings
map to `error`, warnings to `warning`, and informational findings to `note`.

Safe extraction decodes the complete approved file set in memory before its CLI
adapter creates a destination. Files are staged in a sibling directory and
committed with a no-replace rename. Any write failure removes the staging tree,
so an incomplete destination is never exposed. Symlinks are not extracted, and
file/directory prefix conflicts fail closed.

Recursive extraction validates the flattened output namespace after joining
`!/` routes. Exact collisions, case-folded collisions, file/directory prefix
conflicts, and literal `!/` entry paths are blocking.
