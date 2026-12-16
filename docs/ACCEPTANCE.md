# Acceptance Checklist

本文件给出初审可直接复现的验收路径。

## 1. 源码与后端

需要包含 `moonbitlang/core/compress` 的 MoonBit 工具链；本轮验证版本为
`0.1.20261207`。

```bash
moon test --target native --deny-warn
moon check --target js --deny-warn
moon check --target wasm-gc --deny-warn
```

通过标准：

- Native 107/107 测试通过；
- JS 与 Wasm-GC 严格警告检查通过；
- Native 测试覆盖临时目录中的真实原子提交与失败回滚。

## 2. 打包

```bash
moon package --list
```

通过标准：

- 生成 `_build/publish/Ljh684-moonarchive_guard-0.1.8.zip`；
- 包内包含核心库、CLI、策略示例、测试和文档。

## 3. CLI 与配置

```bash
moon run cmd/main --target native -- --help
moon run cmd/main --target native -- archive.zip --policy policies/strict.json
moon run cmd/main --target native -- --show-policy --policy policies/strict.json --max-entries 123 --max-depth 0
moon run cmd/main --target native -- --diff-policy before.json after.json --json
moon run cmd/main --target native -- archive.zip --recursive --write-baseline moonarchive-baseline.json
moon run cmd/main --target native -- archive.zip --recursive --strict --baseline moonarchive-baseline.json
moon run cmd/main --target native -- archive.tar --recursive --sarif
```

通过标准：

- `--policy` 生效且 CLI 参数可覆盖；
- `--show-policy` 输出完整、可复用的有效策略 JSON；
- `--diff-policy` 标记 tightened/loosened/unchanged，并在策略放宽时返回 `4`；
- `--recursive` 执行内容嗅探与全局预算；
- `--sarif` 输出 2.1.0 文档。

## 4. 安全提取

```bash
moon run cmd/main --target native -- safe.zip --extract ./clean-output
```

通过标准：

- 只提取 `extraction_plan` 中的普通文件；
- 先写同级暂存目录；
- 成功后才不覆盖切换为正式目录；
- 写盘失败时暂存目录被递归删除；
- 已有目标目录不会进入暂存或提交阶段。

递归提取还可使用：

```bash
moon run cmd/main --target native -- archive.zip --recursive --extract ./clean-output

```

通过标准：内层批准文件以 `outer.zip!/inner.tar!/file` 逻辑路径展开，并继续遵守全局
条目、字节、深度和路径长度限制。

## 5. 一键运行

```powershell
.\scripts\acceptance.ps1
```

脚本会运行 Native 测试、JS/Wasm-GC 检查、内置自检、非法参数检查、打包和 CLI 帮助检查，并打印最新发布包路径。

## 6. 依赖与压缩后端加固

通过标准：

- ZIP/gzip 后端使用 MoonBit 官方 `compress/flate` 与 `compress/gzip`，不再依赖已弃用的社区 `flate` 包；
- gzip 输出上限采用精确边界校验，超出 1 字节即阻断，尾随在成员后的多余字节 fail closed；
- Deflate ZIP 的输入边界、输出上限和 IEEE CRC-32 均有回归测试；
- `moon check --target native/js/wasm-gc --deny-warn` 无弃用或实验性依赖警告。

## 7. 内建对抗自检与跨平台验收

```bash
moon run cmd/main --target native -- --self-test
moon run cmd/main --target native -- --self-test --json
```

通过标准：

- 文本输出 `passed=24 failed=0`，JSON 输出 `ok=true`；
- 覆盖安全/恶意 ZIP、TAR、gzip、多磁盘、压缩比、递归、Deflate、CRC、策略、JSON 与 SARIF；
- 未知 CLI 参数与缺失参数值返回非零退出码；
- GitHub Actions 在 Ubuntu、Windows 和 macOS 上执行 Native 测试及原子重命名回归。

## 8. 警告基线与严格门禁

```bash
moon run cmd/main --target native -- release.zip --recursive --write-baseline moonarchive-baseline.json
moon run cmd/main --target native -- release.zip --recursive --strict --baseline moonarchive-baseline.json
```

通过标准：

- 已有 Warning 按 `code + path + count` 匹配，摘要写入 stderr，stdout 保持纯 JSON/SARIF；
- 新 Warning 在 `--strict` 下返回退出码 `3`；
- Blocking 不写入基线，也不会被基线豁免，仍返回退出码 `2`；
- 安全归档才能创建基线；阻断归档不会写出基线文件；
- 策略和基线兼容文件开头的单个 UTF-8 BOM；
- `--strict` 或基线门禁失败时不会创建提取目录；
- schema、未知字段、重复条目和非法 count 全部 fail closed。

## 9. 有效策略快照

```bash
moon run cmd/main --target native -- --show-policy
moon run cmd/main --target native -- --show-policy --policy policies/strict.json --max-entries 123 --max-depth 0
```

通过标准：

- 输出包含 `moonarchive-guard/v1` 与全部继承默认值；
- 最终值遵循“命令行 > 策略文件 > 默认值”；
- 输出可保存并重新作为策略文件解析；
- 非法预算组合返回退出码 `1`，且在读取档案前失败；
- `--show-policy` 不与档案路径、递归、提取、SARIF、严格门禁或基线参数混用。

## 10. 策略差异审查

```bash
moon run cmd/main --target native -- --diff-policy before.json after.json
moon run cmd/main --target native -- --diff-policy before.json after.json --json
```

通过标准：

- 逐项比较 17 个限制并标记 `tightened`、`loosened` 或 unchanged；
- 条目数、大小、比例、深度等限制降低，或 `reject_nested_archives` 变为 true，视为 tightened；
- 任一限制提高，或允许类布尔开关变为 true，视为 loosened 并返回退出码 `4`；
- 无放宽项返回 `0`，参数或策略错误返回 `1`；
- 文本和 JSON 输出顺序稳定，适合策略评审和 CI。

## 11. 最终验收证据

- 完整结果与标准映射见 [ACCEPTANCE_EVIDENCE.md](ACCEPTANCE_EVIDENCE.md)；
- 信任边界、威胁控制和残余风险见 [THREAT_MODEL.md](THREAT_MODEL.md)；
- 跨平台 CI 在 Ubuntu、Windows、macOS 上执行 Native 测试、自检和 CLI 冒烟。
