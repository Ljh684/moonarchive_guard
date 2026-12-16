# Changelog

本项目的公开版本变更记录遵循 Apache-2.0 发布规则。

## 0.1.8 - 2026-12-16

### Added

- 增加 `Policy::diff` 与 `PolicyChange`/`PolicyDiff` 公开 API；
- 增加 `--diff-policy <before> <after>` 策略差异审查；
- 任一安全限制被放宽时返回专用退出码 `4`；
- 内建自检扩展到 24 个确定性场景。
- 增加威胁模型与最终验收证据包。

### Changed

- 测试规模扩展到 107 项；
- 策略差异支持文本和稳定 JSON 输出，并区分 tightened、loosened、unchanged。

## 0.1.7 - 2026-12-16

### Added

- 增加 `--show-policy` 有效策略快照，导出默认值、策略文件与 CLI 覆盖的最终结果；
- 增加 `Policy::from_limits` 校验与序列化入口；
- 增加 `docs/policy.md`；
- 内建自检扩展到 23 个确定性场景。

### Changed

- CLI 覆盖完成后统一校验有效策略，非法预算组合在读取档案前 fail closed；
- 有效策略 JSON 可直接保存并重新作为 `moonarchive-guard/v1` 策略文件使用；
- 测试规模扩展到 103 项。

## 0.1.6 - 2026-12-16

### Added

- 增加 `moonarchive-guard-baseline/v1` 警告基线与多集合计数匹配；
- CLI 增加 `--baseline <file>` 与 `--write-baseline <file>`；
- 基线只接纳 Warning，Blocking 永不写入或被豁免；
- 内建自检扩展到 22 个确定性场景；
- 增加 `docs/baseline.md` 与发布变更记录。

### Changed

- `--strict` 可结合基线只拦截新增警告；
- 基线统计写入 stderr，保持 JSON/SARIF stdout 纯净；
- 基线 schema、未知字段、重复条目和非法计数均 fail closed。
- `--strict` / 基线门禁在写盘前执行，门禁失败不会创建提取目录。
- 策略与基线 JSON 兼容文件开头的单个 UTF-8 BOM。

## 0.1.5 - 2026-12-15

### Added

- 增加 20 场景内建对抗自检和 `--self-test` CLI；
- GitHub Actions 扩展为 Windows/Linux/macOS 矩阵。

### Fixed

- 非法 CLI 参数和缺失参数值返回非零退出码；
- `--max-depth 0` 与 `--max-nested 0` 可以正确设置。

## 0.1.4 - 2026-12-15

### Changed

- 压缩后端迁移到 MoonBit 官方 `compress/flate` 与 `compress/gzip`；
- 移除已弃用的 `moonbit-community/flate` 依赖；
- gzip 增加精确输出边界和尾随字节拒绝。

## 0.1.3 - 2026-12-14

### Added

- ZIP64 各层磁盘字段、递归输出冲突和多磁盘回归加固；
- 递归审计、安全提取、SARIF、JSON 策略和原子提交验证。
