# Review Response

## 不是通用解压器

MoonArchive Guard 的主要价值是解压前的准入决策。普通检查只读取元数据；
递归模式仅解码可审计的 ZIP/TAR；安全提取只处理根 `extraction_plan` 中的普通文件。

## 不是正则扫描

ZIP 使用中央目录、本地头、ZIP64 扩展字段和 CRC；TAR 使用 512 字节头、
checksum、PAX/GNU 扩展和 payload 边界。路径安全基于规范化 segment，而不是匹配样例字符串。

## 真实资源边界

单条目、单归档、递归深度、嵌套数量、累计条目、累计解压量和内容嗅探均有限额。
未知格式、普通/ZIP64 各层磁盘字段表明的多磁盘 ZIP、全局 PAX 和压缩嵌套包均 fail closed。
递归提取在解码后还会校验展开路径的精确同名、大小写同名和文件/目录前缀冲突。

## 可审计输出

所有发现都有稳定 code、严重级别、路径和说明；支持文本、JSON 和 SARIF 2.1.0。
JSON 策略严格拒绝未知字段，命令行覆盖优先级固定。
`--show-policy` 可导出合并全部覆盖后的有效策略 JSON；最终限制在读取档案前重新
通过关系校验，非法组合不会进入分析。
`--diff-policy` 按安全边界比较两个策略，限制放宽时返回专用退出码 `4`，便于审查
策略变更是否削弱既有防护。

## 可复现自检

`moon run cmd/main --target native -- --self-test` 在本地生成并验证 24 个确定性
对抗场景，覆盖 ZIP/TAR/gzip、多磁盘、压缩比、递归嵌套、Deflate CRC、66 字节结构变异、策略、
策略快照、策略差异、基线、JSON 和 SARIF。CLI 对未知参数、缺失值返回非零退出码；CI 在 Windows、Linux 和
macOS 上执行 Native 测试，验证三个平台的原生原子不覆盖重命名路径。

## 基线不会削弱安全门禁

`moonarchive-guard-baseline/v1` 只记录 Warning，按 `code + path` 和次数匹配；说明文字
变化不会破坏基线，同一条目多出的出现次数仍算新警告。Blocking 永远不写入基线，
`--baseline` 也不会降低阻断项的退出码 `2`。创建基线前仍须通过全部阻断检查，
因此基线只解决历史噪声，不提供安全豁免。

## 不夸大的边界

- 不是杀毒软件；
- 不实现 ZIP64 分卷；
- 支持有界 gzip 压缩 TAR；bzip2/xz 压缩包仍 fail closed；
- 安全提取可选递归展开已审计的 ZIP/TAR，其它嵌套格式仍 fail closed；
- 无原生原子不覆盖重命名原语的平台直接 fail closed，不使用 check-then-rename。
