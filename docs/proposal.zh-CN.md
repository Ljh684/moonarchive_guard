# MoonArchive Guard 项目申报书

## 项目名称

MoonArchive Guard：面向 MoonBit 的归档安全预检与资源预算引擎

## 一句话介绍

在解压之前读取 ZIP/TAR 元数据，识别路径逃逸、ZIP 炸弹、链接、重复路径和头部歧义，
输出可审计的放行报告与提取计划。

## 真实痛点

MoonBit 已有 ZIP、TAR、Gzip、Zstd 等格式库，覆盖了“如何解码”，但调用方仍然缺少
统一的“是否允许解码”策略层。一个很小的压缩包可以声明数 GB 输出；一个 `../` 路径可以
越过目标目录；中央目录与本地文件头还可以被构造得不一致。把这些判断散落在每个应用里，
容易遗漏，也难以测试和审计。

## 与已有项目的区别

MoonArchive Guard 不实现另一个 ZIP/TAR 解压器，也不与 `moonzip`、`zipc` 等格式库竞争。
它定位为这些库之前的安全闸门，输入是归档字节，输出是确定性策略报告。按当前
mooncakes.io 检索，未见同名、同职责的归档安全预检项目。

这一职责拆分的直接价值是：任何解压后端都可以复用同一套边界条件和测试语料。

## 已实现的核心增量

- ZIP 中央目录解析；
- ZIP64 EOCD locator、扩展大小和 64 位本地头偏移；
- 本地文件头签名、名称、flags、压缩方法一致性校验；
- payload 越界检查；
- USTAR、PAX path/linkpath、GNU longname/longlink 解析；
- TAR 头校验和、payload 边界与截断检查；
- 路径穿越、绝对路径、盘符、反斜杠与 NUL 阻断；
- 重复路径和大小写冲突检测；
- 单条目大小、总大小、条目数、路径深度、压缩比预算；
- 默认阻断符号链接、硬链接、特殊文件和加密条目；
- 嵌套归档与可执行文件风险提示；
- 递归审计 ZIP/TAR 内嵌 ZIP/TAR；
- 基于文件签名识别无扩展名或伪装扩展名的归档；
- 独立的内容嗅探单文件与总字节预算；
- 版本化 `moonarchive-guard/v1` JSON 策略；
- 未知字段拒绝、默认值合并与命令行覆盖优先级；
- `--show-policy` 有效策略快照，导出并复用完整的最终准入限制；
- `--diff-policy` 策略差异审查，区分收紧与放宽并阻止安全基线倒退；
- 版本化 `moonarchive-guard-baseline/v1` 警告基线，已知警告可审计放行，新增警告继续阻断；
- Blocking 永不写入基线，也永不因基线豁免；
- SARIF 2.1.0 输出和 GitHub Code Scanning 兼容结果；
- 仅解码 `extraction_plan` 批准文件的内存 safe extraction adapter；
- 递归展开安全内层 ZIP/TAR 的批准文件；
- 递归输出命名空间的精确/大小写/文件目录冲突检查；
- 有界 gzip 压缩 TAR 解码、CRC/ISIZE 校验与输出上限；
- 写入全新目录且拒绝覆盖的 Native CLI 提取；
- 同级暂存目录、原子不覆盖切换和失败回滚；
- 嵌套深度、归档数量、全局条目数与累计解压量预算；
- Native CLI、稳定 JSON、CI 退出码；
- ZIP/TAR 自动格式识别；
- 内建 `--self-test` 对抗语料，固定验证 24 个安全、递归、压缩、变异、基线、策略和输出场景；
- Windows/Linux/macOS 原生 CI 矩阵与 Windows/Linux/macOS 原子不覆盖重命名回归；
- Native/JS/Wasm-GC 三后端编译和 107 个安全测试。

## 技术方案

1. **Sans-I/O 核心**：安全判定只依赖 `Bytes` 和 `Limits`，便于在服务端、CLI 和
   Wasm 中复用；
2. **Fail closed**：格式不完整、多磁盘 ZIP、全局 PAX、加密或不一致头部不会被猜测放行；
3. **双端元数据校验**：同时读取中央目录和本地文件头，避免只相信其中一方；
4. **策略与解码分离**：先得到 `Report`，再由解压库处理已批准的路径；递归模式复用
   MoonBit 官方 `compress/flate`、`compress/gzip` 进行有界解压，并校验 CRC；
5. **内容优先识别**：根归档和嵌套候选优先按文件签名判断格式，扩展名只作为提示；
6. **可审计策略**：JSON schema、固定优先级、有效策略快照、收紧/放宽差异审查和警告基线让 CI 门禁可复现；
7. **Code Scanning 集成**：findings 映射为 SARIF error/warning/note，并生成稳定规则元数据；
8. **批准后提取**：先完成全部安全检查和内存解码，再允许调用方写入；
9. **事务式提取**：Windows 使用 `MoveFileExW`，Linux 使用 `renameat2(RENAME_NOREPLACE)`；
   正式目录只会在完整暂存后出现；
10. **确定性输出**：findings、JSON 字段和提取计划顺序稳定，适合 CI 和审计。

## 一个月内可验收范围

### 第一周

- 完成 ZIP 结构与边界读取；
- 完成路径规范化和安全规则；
- 建立合成 ZIP 测试工具。

### 第二周

- 校验中央/本地文件头一致性；
- 加入压缩比、总量、条目数和嵌套归档策略；
- 完成稳定 JSON 与 CLI 退出码。

### 第三周

- 增加冲突、符号链接、畸形输入和预算边界测试；
- 对真实 ZIP/TAR 做互操作验证；
- 完善 README、威胁模型和 API 文档。

### 第四周

- 增加 CI、发布示例和演示仓库；
- 完成策略迁移与规则元数据文档的下一里程碑；
- 完成 mooncakes.io 发布准备。

## 验收演示

准备三个压缩包：

1. 正常源码包：显示 `SAFE` 和提取计划；
2. 包含 `../../escape.txt` 的包：显示 `BLOCKED` 和 `PATH_TRAVERSAL`；
3. 高压缩比零字节包：显示 `BLOCKED` 和 `COMPRESSION_RATIO`。

同时展示 JSON 报告、CI 退出码和单元测试，证明结果可重复。

## 对 MoonBit 生态的价值

MoonBit 正在补齐网络、数据库、文档和存储生态。只要应用会下载或接收归档，就需要
一致的归档准入策略。本项目可以成为包管理器、构建工具、CI、文档系统和本地应用的公共
安全组件，并为后续策略迁移和更多归档后端提供稳定基础。

## 风险与应对

- **ZIP 格式歧义多**：优先校验中央目录和本地文件头双方，遇到未知结构 fail closed；
- **安全规则误报**：所有限制可配置，并明确区分 Warning 与 Blocking；
- **平台差异**：Windows/Linux/macOS 使用原生原子不覆盖重命名；其它平台直接 fail closed；
- **一个月范围过大**：安全提取仅支持 Stored/Deflate ZIP 和普通 TAR 文件；递归仅支持可审计的 ZIP/TAR，
  多磁盘 ZIP 和 bzip2/xz 压缩嵌套包仍 fail closed；
- **安全结论被误解**：README 明确本项目不是杀毒软件，也不替代受审计的解压实现。
