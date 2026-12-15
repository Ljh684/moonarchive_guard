# Warning Baseline

`moonarchive-guard-baseline/v1` 为已有项目提供可审计的警告基线，防止历史警告长期阻断
`--strict` 门禁。基线只匹配 `Warning`，`Blocking` 永远不能写入基线，也不能被基线豁免。

## 创建基线

```bash
moon run cmd/main --target native -- release.zip \
  --recursive --write-baseline moonarchive-baseline.json
```

- 只有分析结果为安全时才写入文件；
- 存在任何阻断项时退出码为 `2`，不会创建基线文件；
- 基线写入路径和摘要输出到 stderr，报告仍保持 stdout 纯净。

基线格式：

```json
{
  "schema": "moonarchive-guard-baseline/v1",
  "entries": [
    {
      "code": "NESTED_ARCHIVE",
      "path": "vendor/runtime.zip",
      "count": 1
    }
  ]
}
```

条目按 `code + path` 计数，不依赖说明文字，因此升级提示文案不会使基线失效。
同一个条目出现次数超过基线计数时，多出的部分计为新警告。

## 在 CI 中使用

```bash
moon run cmd/main --target native -- release.zip \
  --recursive --strict --baseline moonarchive-baseline.json
```

退出码：

| 退出码 | 含义 |
|---:|---|
| `0` | 无阻断项，且 `--strict` 下没有新增警告 |
| `2` | 存在阻断项；基线不会降低该退出码 |
| `3` | 存在未写入基线的新警告 |

基线统计输出到 stderr，例如：

```text
Baseline: suppressed=1 new=0 blocking=0
```

因此 `--json` 或 `--sarif` 的 stdout 仍可交给解析器处理。

## 严格校验

基线解析失败时退出码为 `1`。以下情况 fail closed：

- schema 不是 `moonarchive-guard-baseline/v1`；
- 根对象或条目包含未知字段；
- 条目 code 为空、count 不为正数或包含重复条目；
- `--baseline` 文件不存在或不可读。

兼容 Windows PowerShell 生成的 UTF-8 BOM：只剥离文件开头的单个 BOM，出现在其它
位置的 BOM 仍视为非法 JSON。

`--write-baseline` 不能与 `--baseline`、`--strict` 或 `--extract` 同时使用，以避免
写入与门禁含义不明确或产生部分文件系统副作用。
