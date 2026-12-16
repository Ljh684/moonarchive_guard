# MoonArchive Guard

**在解压之前，先判断这个压缩包是否值得信任。**

初审申报书：[MoonArchiveGuard.md](MoonArchiveGuard.md)。

MoonArchive Guard 是一个纯 MoonBit 编写的归档安全检查与资源预算引擎。它不重复实现
归档解压，而是补上解压器普遍缺少的前置闸门：读取 ZIP/TAR 元数据，检查路径逃逸、
符号链接、重复路径、ZIP 炸弹、头部歧义和嵌套归档，并输出可审计的放行计划。

## 为什么做这个项目

归档库通常关心“能不能解开”，安全边界却发生在更早一步：

- `../../etc/passwd` 会写出目标目录；
- 符号链接可能把后续文件写到目录之外；
- 很小的 ZIP 或 TAR 头可以声明巨大的内容；
- 中央目录与本地文件头可以被构造成不同的文件名或方法；
- 大小写不同、Unicode 近似或重复路径会在不同平台上互相覆盖；
- 嵌套压缩包会绕过只看外层大小的限制。

MoonArchive Guard 的核心输出不是解压后的文件，而是一份稳定、可测试的
`Report`。调用方可以先检查 `report.is_safe()`，再决定是否交给真正的归档库。

按 2026-12-06 的 mooncakes.io 检索，已有 ZIP、TAR 和压缩算法包，但没有与
MoonArchive Guard 同职责的归档安全预检引擎。本项目把“安全检查”和“格式解码”解耦，
因此可以服务于多个解压实现。

## 当前能力

- 解析 ZIP 中央目录和本地文件头，拒绝两者不一致的条目；
- 支持 ZIP64 EOCD、扩展大小、64 位本地头偏移和本地 ZIP64 扩展字段；
- 解析 USTAR、PAX path/linkpath 和 GNU longname/longlink；
- 校验 TAR 头校验和、payload 边界和结束标记；
- 阻止绝对路径、Windows 盘符、反斜杠、NUL 和 `..` 路径穿越；
- 阻止未授权的符号链接、硬链接、特殊文件和加密条目；
- 检测重复路径及大小写折叠冲突；
- 校验单条目大小、总解压大小、条目数、路径长度、路径深度和压缩比；
- 校验本地文件名、压缩方法和 payload 范围；
- 对嵌套归档和可执行文件给出警告，可将嵌套归档设为强制阻断；
- 根据文件签名识别 ZIP/TAR，不依赖扩展名；
- 流式解码 gzip 压缩 TAR，校验 CRC/ISIZE 并执行解压字节上限；
- 对无扩展名、错误扩展名和伪装的嵌套归档继续递归审计；
- 递归审计安全 ZIP/TAR 内的 ZIP/TAR，并限制深度、数量、总条目和总解压量；
- 递归模式使用 MoonBit 官方 `compress/flate` 做有界内存解压，并以本地 IEEE CRC-32 校验条目；
- 输出确定性的文本或 JSON 报告，以及归一化后的提取计划；
- 输出 SARIF 2.1.0，可直接上传到 GitHub Code Scanning；
- 提供内存 safe extraction adapter，只返回 `extraction_plan` 中的文件；
- 递归提取把内层批准文件展开为 `outer.zip!/inner.tar!/file` 逻辑路径；
- 递归输出阻断精确同名、大小写同名、文件/目录冲突及保留分隔符伪装；
- CLI 先写同级暂存目录，成功后原子切换为正式目录；
- 不覆盖已有目标；写入失败会递归清理暂存目录；
- 普通 EOCD、ZIP64 locator 和 ZIP64 EOCD 的磁盘字段只要表明多磁盘就阻断；
- 提取前完成大小、路径、CRC 和文件/目录冲突校验；
- 加载版本化 JSON 策略，严格拒绝未知字段和无效预算组合；
- 配置优先级固定为“命令行 > 策略文件 > 默认值”；
- `--show-policy` 导出合并后的有效策略快照，并可重新作为策略文件复用；
- `--diff-policy` 审查策略收紧/放宽，任一放宽项返回退出码 `4`；
- 支持版本化警告基线，`--strict` 只拦截新增警告，Blocking 永不豁免；
- 内建 `--self-test` 对抗语料自检，确定性地验证 24 个安全与输出场景；
- CI 在 Windows、Linux 和 macOS 上执行 Native 测试与原子提取回归；
- Native、JavaScript 和 Wasm-GC 后端均可编译，核心库不执行 I/O。

多磁盘 ZIP、全局 PAX 头、加密 ZIP 以及 bzip2/xz 压缩 TAR 会被明确拒绝。
压缩形式的嵌套归档也会 fail closed，必须先通过受控解压器展开。

## 快速使用

发布到 mooncakes.io 后：

```bash
moon add Ljh684/moonarchive_guard
```

库调用：

```moonbit
let report = @moonarchive_guard.inspect_archive(data)
if not(report.is_safe()) {
  println(report.to_text())
  abort("archive blocked")
}

for path in report.extraction_plan {
  println("approved: " + path)
}
```

CLI：

```bash
moon run cmd/main --target native -- archive.zip
moon run cmd/main --target native -- archive.tar
moon run cmd/main --target native -- archive.tar.gz --json
moon run cmd/main --target native -- archive.zip --recursive
moon run cmd/main --target native -- archive.tar --recursive --json
moon run cmd/main --target native -- archive.tar.gz --max-gzip-size 268435456
moon run cmd/main --target native -- archive.zip --recursive --max-total-sniff 67108864
moon run cmd/main --target native -- archive.zip --policy policies/strict.json
moon run cmd/main --target native -- --show-policy --policy policies/strict.json --max-entries 123 --max-depth 0
moon run cmd/main --target native -- --diff-policy before.json after.json --json
moon run cmd/main --target native -- archive.zip --recursive --write-baseline moonarchive-baseline.json
moon run cmd/main --target native -- archive.zip --recursive --strict --baseline moonarchive-baseline.json
moon run cmd/main --target native -- archive.zip --recursive --sarif > moonarchive.sarif
moon run cmd/main --target native -- archive.zip --extract ./clean-output
moon run cmd/main --target native -- archive.zip --recursive --extract ./clean-output
moon run cmd/main --target native -- archive.zip --json
moon run cmd/main --target native -- archive.zip --max-size 104857600
moon run cmd/main --target native -- archive.zip --max-ratio 80 --strict
moon run cmd/main --target native -- --self-test
moon run cmd/main --target native -- --self-test --json
```

退出码：

| 退出码 | 含义 |
|---:|---|
| `0` | 放行 |
| `1` | 参数、有效策略、读取、写入或内建自检失败 |
| `2` | 存在阻断项 |
| `3` | `--strict` 模式下存在未写入基线的新警告 |
| `4` | `--diff-policy` 检测到至少一个安全限制被放宽 |

可用于 CI：

```bash
moon run cmd/main --target native -- release.zip --json > archive-report.json
```

策略文件使用 `moonarchive-guard/v1` schema。未填写字段继承默认值；未知字段、
不支持的 schema 和互相冲突的限制会直接报错。示例见
[policies/strict.json](policies/strict.json)。命令行参数优先于策略文件。
有效策略合并与导出流程见 [docs/policy.md](docs/policy.md)。
警告基线格式与 CI 流程见 [docs/baseline.md](docs/baseline.md)。

GitHub Code Scanning 上传示例见 [docs/sarif.md](docs/sarif.md)。
提取适配器的内存与 CLI 语义见 [docs/extraction.md](docs/extraction.md)。
完整验收步骤见 [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md)，复审边界回应见
[docs/REVIEW_RESPONSE.md](docs/REVIEW_RESPONSE.md)。
最终验收证据见 [docs/ACCEPTANCE_EVIDENCE.md](docs/ACCEPTANCE_EVIDENCE.md)，
威胁与残余风险见 [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)。
本轮初审整改说明见 [docs/REJECTION_RESPONSE.md](docs/REJECTION_RESPONSE.md)。

## 策略边界

`Limits::default()` 的默认限制：

| 项目 | 默认值 |
|---|---:|
| 最大条目数 | 10,000 |
| 单条目最大解压大小 | 256 MiB |
| 总解压大小 | 1 GiB |
| 最大压缩比 | 100:1 |
| 最大路径长度 | 1,024 bytes |
| 最大目录深度 | 32 |
| 符号链接 | 阻断 |
| 硬链接 | 阻断 |
| 加密条目 | 阻断 |
| 嵌套归档 | 警告 |
| 最大嵌套深度 | 3 |
| 最大嵌套归档数 | 100 |
| 全局最大条目数 | 50,000 |
| 全局最大解压量 | 2 GiB |
| 单文件内容嗅探上限 | 16 MiB |
| 总内容嗅探上限 | 64 MiB |
| gzip 解压输出上限 | 256 MiB |

这些值不是安全常数。生产调用方应根据应用场景收紧限制。

## 本地开发

需要包含 `moonbitlang/core/compress` 的 MoonBit 工具链；本轮使用
`moon 0.1.20261207` 完成三后端验证。

```bash
moon check --target native --deny-warn
moon check --target js --deny-warn
moon check --target wasm-gc --deny-warn
moon test --target native --deny-warn
moon run cmd/main --target native -- --self-test
```

当前共有 107 个测试，内建自检还包含 24 个确定性对抗场景。测试覆盖策略差异审查、有效策略快照、警告基线、gzip TAR、Deflate ZIP 解码与 CRC、递归输出冲突、递归提取、普通/ZIP64 多磁盘回归、原子提取与回滚、安全提取、
SARIF、JSON 策略解析、ZIP64、内容嗅探、伪装扩展名、ZIP/TAR 正常归档、
递归 ZIP/TAR 组合、嵌套深度与全局预算、
PAX 路径与 size 策略、路径穿越、绝对路径、
反斜杠、重复路径、大小写冲突、压缩炸弹、聚合大小限制、符号链接、硬链接、
TAR 校验和与截断、特殊文件、嵌套归档、条目数限制、ZIP 中央/本地文件头不一致，
以及 JSON 输出稳定性。

## 项目结构

```text
moonarchive_guard.mbt   公共类型、策略和报告
zip_guard.mbt           ZIP 元数据解析与一致性校验
zip64_wbtest.mbt        ZIP64 EOCD 与扩展字段测试
tar_guard.mbt           TAR/PAX/GNU 元数据与安全校验
archive_dispatch.mbt    ZIP/TAR 自动格式识别
recursive_guard.mbt     递归嵌套审计与全局预算
policy.mbt              JSON 策略、schema 校验与有效策略快照
policy_diff.mbt         策略收紧/放宽差异审查
baseline.mbt            版本化警告基线、匹配与严格校验
sarif.mbt               SARIF 2.1.0 规则与结果输出
safe_extract.mbt        批准文件解码与内存提取适配器
recursive_extract.mbt   内层批准文件递归展开
gzip_guard.mbt          有界 gzip TAR 解码和封装
crc32.mbt               ZIP/gzip 共用 IEEE CRC-32 校验
self_check.mbt          内建对抗语料与 24 场景自检
path_guard.mbt          路径规范化和安全策略
cmd/main/main.mbt       Native CLI
cmd/main/rename_native.c Windows/Linux/macOS 原子不覆盖重命名
archive_guard_wbtest.mbt
tar_guard_wbtest.mbt
recursive_guard_wbtest.mbt
policy_wbtest.mbt
policy_diff_wbtest.mbt
baseline_wbtest.mbt
sarif_wbtest.mbt
safe_extract_wbtest.mbt
recursive_extract_wbtest.mbt
gzip_guard_wbtest.mbt
checksum_wbtest.mbt
self_check_wbtest.mbt
cmd/main/main_wbtest.mbt 原子提交与失败回滚测试
policies/strict.json    严格策略示例
docs/proposal.zh-CN.md  黑客松申报书
docs/baseline.md        警告基线与 CI 门禁流程
docs/policy.md          有效策略快照与覆盖规则
docs/THREAT_MODEL.md    威胁模型与残余风险
docs/ACCEPTANCE_EVIDENCE.md 最终验收证据与标准映射
docs/landscape.md       选题去重与生态边界
CHANGELOG.md            版本变更记录
```

## 非目标

- 不做病毒扫描；
- 不声称能安全解码所有恶意文件；
- 不负责执行解压；
- 当前不处理多磁盘/分卷 ZIP、加密 ZIP、全局 PAX、bzip2/xz 压缩 TAR；
- 内容嗅探只识别已实现签名的 ZIP、TAR、gzip、7z、RAR、bzip2 和 xz；
- 当前只支持 JSON 策略，不支持 TOML；
- 可执行文件检查只是风险提示，不是内容信任结论。

## 路线图

1. 增加跨版本策略迁移与规则元数据文档；
2. 增加分卷 ZIP 和更多归档后端。

## 许可证

Apache-2.0。详见 [LICENSE](LICENSE)。
