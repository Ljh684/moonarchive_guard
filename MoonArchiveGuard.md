# 2026 MoonBit 黑客松 · 项目申报书

| 项目名称 | MoonArchive Guard — MoonBit 原生归档准入与安全提取引擎 |
| --- | --- |
| 参赛者 | Ljh684 |
| 开源仓库 | https://github.com/Ljh684/moonarchive_guard （公开，Apache-2.0，CI 绿） |
| 当前交付 | GitHub `main`；发布包 `Ljh684-moonarchive_guard-0.1.8.zip`；mooncakes 尚未发布 |
| 语言与依赖 | MoonBit；官方 `moonbitlang/x`、`compress/flate`、`compress/gzip`，原子重命名使用最小 native C FFI |
| 规模 | Native 107 个测试通过；内置 24 场景自检通过；Windows/Linux/macOS CI |

## 一、目标与场景

**目标**：为 MoonBit 提供解压前的归档准入层：检查 ZIP/TAR/ZIP64 元数据、路径逃逸、资源炸弹、嵌套归档和内容伪装，并只在批准后安全提取普通文件。

**场景**：包管理器、CI、下载服务、构建系统、文档系统、本地应用和 AI 工具处理不可信归档时，用于预检、递归审计、Code Scanning、策略门禁与事务式提取，不绑定具体业务。

## 二、对初审问题的直接回应

**不是通用解压器。** 普通检查不执行解压；递归模式只解码可审计 ZIP/TAR；安全提取只处理根 `extraction_plan` 中通过全部策略的普通文件。

**不是正则或扩展名判断。** ZIP 使用中央目录、本地头、ZIP64 扩展和 CRC；TAR 使用 checksum、PAX/GNU 扩展和 payload 边界；无扩展名或伪装归档由文件签名与结构共同识别。

**是受约束的归档准入模型。** 每项 finding 都有稳定 code、严重级别、路径和说明；未知格式、多磁盘 ZIP、非法链接、全局 PAX 和压缩嵌套包均 fail closed。

**覆盖可机器验证。** 107 个测试与 24 个确定性自检场景覆盖 ZIP32/64、USTAR/PAX/gzip、Deflate ZIP、递归预算/提取冲突、JSON 策略、有效策略快照、策略差异、警告基线、SARIF、CRC 失败、原子提交和回滚。

**已按意见整改。** 普通 EOCD 磁盘字段不再忽略；POSIX 删除 check-then-rename，Windows/Linux/macOS 使用原生不覆盖重命名；压缩后端迁移到官方 `compress/flate` 与 `compress/gzip`。

## 三、技术路线

```text
bytes -> content sniff -> ZIP/TAR parser -> path and budget policy
      -> recursive audit -> report/JSON/SARIF -> approved in-memory extraction
      -> sibling staging -> no-replace atomic commit
```

| 阶段 | 实现与依据 | 精度声明 |
| --- | --- | --- |
| 内容识别 | ZIP/TAR/gzip/7z/RAR/bzip2/xz 签名与 TAR checksum | 对已实现签名精确，未知格式阻断 |
| ZIP/TAR 解析 | 中央/本地头、ZIP64 EOCD/extra、CRC、USTAR/PAX/GNU、checksum | 对文档化单卷子集精确，多磁盘拒绝 |
| 安全策略 | 规范化路径、大小、比例、深度、链接、嵌套和嗅探预算 | 所有限制可配置、可快照、可比较且可审计 |
| 递归审计/提取 | 内容优先发现内层 ZIP/TAR，全局累计预算，展开后检查输出命名空间 | 冲突或未知内层 fail closed |
| 安全提取 | 完整内存解码后写同级暂存目录，原生不覆盖重命名 | 无原子原语的平台 fail closed |

**支持范围**：单卷 ZIP32/64、Stored/Deflate、USTAR/PAX/GNU TAR、gzip TAR、ZIP/TAR 递归审计与安全提取、JSON 策略、策略快照与差异、警告基线、SARIF 2.1.0。

**明确不建模**：分卷 ZIP、ZipCrypto/AES、bzip2/xz 压缩 TAR、7z/RAR 解包、杀毒扫描和通用解压 API。

## 四、交付与生态

| 能力 | 交付物 | 状态 |
| --- | --- | --- |
| ZIP/TAR/ZIP64、内容嗅探与递归审计/提取 | `zip_guard.mbt`、`tar_guard.mbt`、`archive_dispatch.mbt`、`recursive_guard.mbt` | 已完成 |
| 策略文件、有效策略快照、差异审查与警告基线 | `policy.mbt`、`policy_diff.mbt`、`baseline.mbt`、`docs/policy.md`、`docs/baseline.md` | 已完成 |
| SARIF、内存安全提取、暂存原子提交与回滚 | `sarif.mbt`、`safe_extract.mbt`、`cmd/main/main.mbt`、`rename_native.c` | 已完成 |
| 内建对抗语料、跨平台 CI 与发布文档 | `self_check.mbt`、GitHub Actions 矩阵、`CHANGELOG.md` | 已完成 |

## 五、验收

| 测试 | 功能 |
| --- | --- |
| `moon test --target native --deny-warn` | 107/107 通过：归档格式、安全规则、策略、差异、基线、SARIF、提取与回滚 |
| `moon check --target js/wasm-gc --deny-warn` | JavaScript 与 Wasm-GC 严格警告检查通过 |
| `moon package --list` | 生成 `Ljh684-moonarchive_guard-0.1.8.zip`，包含核心、CLI、策略、测试和文档 |
| `--self-test` / `--show-policy` / `--diff-policy` / `--baseline` | 24/24 自检；导出并审查最终策略；放宽策略返回 4；基线永不豁免 Blocking |
| `.\scripts\acceptance.ps1` | 一键执行三后端检查、107 测试、自检、策略快照/差异、非法参数、打包与 CLI 冒烟 |

**材料**：[README](https://github.com/Ljh684/moonarchive_guard/blob/main/README.md)、[验收证据](https://github.com/Ljh684/moonarchive_guard/blob/main/docs/ACCEPTANCE_EVIDENCE.md)、[威胁模型](https://github.com/Ljh684/moonarchive_guard/blob/main/docs/THREAT_MODEL.md)、[策略快照与差异](https://github.com/Ljh684/moonarchive_guard/blob/main/docs/policy.md)、[基线流程](https://github.com/Ljh684/moonarchive_guard/blob/main/docs/baseline.md)、[复审说明](https://github.com/Ljh684/moonarchive_guard/blob/main/docs/REVIEW_RESPONSE.md)、[SARIF 接入](https://github.com/Ljh684/moonarchive_guard/blob/main/docs/sarif.md) 与 CI 记录。
