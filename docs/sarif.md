# GitHub Code Scanning

MoonArchive Guard 可以直接输出 SARIF 2.1.0：

```bash
moon run cmd/main --target native -- release.zip --recursive --sarif > moonarchive.sarif
```

GitHub Actions 示例：

```yaml
name: Archive security

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  archive-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5

      - name: Install MoonBit
        run: |
          curl -fsSL https://cli.moonbitlang.com/install/unix.sh | bash
          echo "$HOME/.moon/bin" >> "$GITHUB_PATH"

      - name: Sync dependencies
        run: moon update

      - name: Inspect archive
        continue-on-error: true
        run: |
          moon run cmd/main --target native -- \
            release.zip --recursive --sarif > moonarchive.sarif

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: moonarchive.sarif
```

严重级别映射：

| MoonArchive Guard | SARIF |
|---|---|
| `Blocking` | `error` |
| `Warning` | `warning` |
| `Info` | `note` |

结果中的归档内部路径使用 `%SRCROOT%` 作为 `uriBaseId`。规则按 finding code
去重并稳定排序，同一规则出现多个结果时不会重复注册。
