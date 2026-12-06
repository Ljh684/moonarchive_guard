# Security Policy

MoonArchive Guard is a defense-in-depth preflight layer. It does not make an
untrusted extractor safe by itself.

Please report bypasses privately to the repository owner rather than opening a
public issue with a working exploit. Include:

- the archive structure needed to reproduce the bypass;
- the configured `Limits`;
- the expected finding;
- the actual report or CLI output.

Unknown or unsupported archive structures must fail closed. ZIP64, encrypted
entries, malformed headers, and inconsistent central/local metadata are
currently treated as blocking conditions.
