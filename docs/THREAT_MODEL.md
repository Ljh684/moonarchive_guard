# MoonArchive Guard Threat Model

## 范围与假设

MoonArchive Guard 处理来自不可信来源的归档字节，在交给真实解压器之前输出确定性准入
结论。项目不信任扩展名、归档头声明或嵌套内容来源；调用方仍需按业务收紧 `Limits`，
不能把默认配置视为普适安全常数。

## 资产

- 宿主机与目标提取目录中的文件；
- 进程内存、CPU、磁盘空间和 I/O 预算；
- CI 策略、警告基线和审计记录的可信性；
- 下游解压器收到的 `extraction_plan` 与批准文件集合。

## 信任边界

```text
untrusted archive bytes
      -> pure parser and bounded decoder (untrusted data, no host writes)
      -> deterministic policy decision
      -> trusted caller chooses to extract
      -> staging directory -> no-replace atomic commit
```

归档字节、策略 JSON、基线 JSON 和嵌套条目的文件名一律视为不可信输入。核心库保持
Sans-I/O；只有 Native CLI 的提取适配器在批准后接触文件系统。

## 威胁与控制

| 威胁 | 控制措施 | 失败行为 |
| --- | --- | --- |
| `../`、绝对路径、盘符、反斜杠、NUL | 路径分段规范化与平台歧义检查 | `Blocking` |
| 大小写冲突、重复路径、文件/目录前缀冲突 | 精确与折叠命名空间登记 | `Blocking` |
| 符号链接、硬链接、特殊文件、加密条目 | 默认策略阻断，链接目标额外检查 | `Blocking` |
| ZIP 炸弹、超大条目、超量条目 | 单条目、总大小、压缩比、条目数预算 | `Blocking` |
| 嵌套炸弹、深层递归、嵌套数量爆炸 | 深度、数量、总条目、全局字节和嗅探预算 | `Blocking` |
| 头字段歧义、本地/中央不一致、多磁盘 | 双端元数据校验、ZIP64 各层磁盘字段检查 | `Blocking` |
| 伪装扩展名或无扩展名归档 | 文件签名、TAR checksum 与结构识别 | 未知格式 `Blocking` |
| gzip 损坏、CRC/ISIZE 错误、尾随字节 | 官方 gzip 解码、精确输出上限与成员边界检查 | `GZIP_INVALID` / 上限阻断 |
| Deflate 数据损坏或输出炸弹 | 官方 flate 精确输入、最大输出限制、长度与 CRC-32 二次校验 | 解码失败即阻断 |
| 提取覆盖或 TOCTOU 替换 | 同级暂存目录、Windows/Linux/macOS 原生不覆盖重命名 | 失败清理暂存，不暴露半成品 |
| 递归展开同名覆盖 | 展开后统一检查 `!/` 命名空间与保留分隔符 | `Blocking` |
| 策略被静默放宽 | 版本化 schema、有效策略快照、收紧/放宽差异审查 | 放宽策略返回 `4` |
| 基线隐藏新问题或阻断项 | 仅接受 Warning；按 code/path/count 匹配；Blocking 永不入库 | 新 Warning `3`，Blocking `2` |
| 恶意输入导致解析资源失控 | 先校验边界再切片，预算限制，内建 66 字节结构变异回归 | fail closed |

## 残余风险

- CRC-32 只检测意外损坏，不具备密码学真实性；项目不验证签名或来源身份。
- 当前只处理单卷 ZIP、USTAR/PAX/GNU TAR 和 gzip TAR；分卷 ZIP、bzip2/xz TAR、
  7z、RAR 与通用解压 API 不在范围内。
- 路径折叠覆盖大小写冲突，但不实现完整 Unicode NFC/NFD 等价归一化；调用方若运行在
  会主动归一化文件名的文件系统上，应增加相应上游约束。
- 可执行文件检查是提示而非病毒或供应链信誉判断；项目不执行归档内容。
- 不支持的平台没有原子不覆盖重命名原语时直接 fail closed。
- 调用方若故意放宽策略或关闭阻断规则，安全边界由该策略决定；发布流程应使用
  `--diff-policy` 审查并保留有效策略快照。

## 安全报告

请遵循 [SECURITY.md](../SECURITY.md) 私下报告可复现绕过，不要公开提交带利用方法的
Issue。报告中应包含归档结构、生效策略、预期 finding 与实际输出。
