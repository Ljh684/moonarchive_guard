# Effective Policy Snapshot

`--show-policy` 将“默认值、策略文件、命令行覆盖”合并后的最终限制导出为标准
`moonarchive-guard/v1` JSON，便于 CI 记录、审查和精确复现准入条件。

## 导出默认策略

```bash
moon run cmd/main --target native -- --show-policy
```

## 合并策略文件与命令行覆盖

```bash
moon run cmd/main --target native -- \
  --show-policy --policy policies/strict.json \
  --max-entries 123 --max-depth 0
```

优先级固定为：

```text
命令行覆盖 > 策略文件 > Limits::default()
```

输出可直接保存并再次作为策略文件使用：

```bash
moon run cmd/main --target native -- \
  --show-policy --policy policies/strict.json --max-entries 123 \
  > effective-policy.json
```

## 校验规则

导出前会通过 `Policy::from_limits` 重新执行完整策略校验。以下情况退出码为 `1`，
不会进入档案分析：

- `max_entries > max_total_entries`；
- `max_uncompressed_bytes > max_total_uncompressed_bytes`；
- `max_sniff_entry_bytes > max_total_sniff_bytes`；
- 数值、布尔值、路径长度、嵌套深度或压缩比不在允许范围内。

策略文件和有效策略输出均兼容文件开头单个 UTF-8 BOM，适用于 Windows PowerShell
生成的 JSON 文件。

## 组合边界

`--show-policy` 可以与 `--policy`、预算覆盖、布尔策略开关和 `--json` 使用；
不能与档案路径、`--recursive`、`--extract`、`--sarif`、`--strict`、基线参数或
`--self-test` 混用，避免输出含义不明确。

导出的完整策略包含所有继承默认值，因此不会依赖隐含配置；适合写入 CI artifact、
代码评审记录或发布证据包。

## 策略差异审查

```bash
moon run cmd/main --target native -- \
  --diff-policy before.json after.json

moon run cmd/main --target native -- \
  --diff-policy before.json after.json --json
```

`--diff-policy` 按安全边界逐项比较 17 个限制：

- 条目数、大小、路径长度、深度、压缩比和解压上限降低为 `tightened`，升高为 `loosened`；
- `allow_symlinks`、`allow_hardlinks`、`allow_encrypted_entries` 变为 `true` 为 `loosened`；
- `reject_nested_archives` 变为 `true` 为 `tightened`。

退出码：

| 退出码 | 含义 |
|---:|---|
| `0` | 策略仅相同或收紧，没有放宽项 |
| `4` | 至少一个限制被放宽，需人工审查 |
| `1` | 参数、文件或策略格式错误 |

文本输出示例：

```text
Policy diff: LOOSENED
tightened=1 loosened=1 unchanged=15
LOOSENED max_entries: 10000 -> 10001
TIGHTENED max_nested_depth: 3 -> 2
```

`--diff-policy` 是独立审查模式，不能与档案检查、策略覆盖或 `--show-policy` 混用。
