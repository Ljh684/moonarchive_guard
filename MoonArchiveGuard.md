# 2026 MoonBit 黑客松 · 项目申报书

| 项目名称 | MoonArchive Guard — MoonBit 原生归档准入与安全提取引擎 |
| --- | --- |
| 参赛者 | Ljh684 |
| 开源仓库 | https://github.com/Ljh684/moonarchive_guard （公开，Apache-2.0，CI 绿） |
| 当前交付 | GitHub `main`；发布包 `Ljh684-moonarchive_guard-0.1.7.zip`；mooncakes 尚未发布 |
| 语言与依赖 | MoonBit；官方 `moonbitlang/x`、`compress/flate`、`compress/gzip`，原子重命名使用最小 native C FFI |
| 规模 | Native 103 个测试通过；内置 23 场景自检通过；Windows/Linux/macOS CI |

## 一、目标与场景

**目标**：为 MoonBit 提供解压前的归档准入层：检查 ZIP/TAR/ZIP64 元数据、路径逃逸、资源炸弹、嵌套归档和内容伪装，并只在批准后安全提取普通文件。

**场景**：包管理器、CI、下载服务、构建系统、文档系统、本地应用和 AI 工具处理不可信归档时，用于预检、递归审计、Code Scanning、策略门禁与事务式提取，不绑定具体业务。

## 二、对初审问题的直接回应

**不是通用解压器。** 普通检查不执行解压；递归模式只解码可审计 ZIP/TAR；安全提取只处理根 `extraction_plan` 中通过全部策略的普通文件。

**不是正则或扩展名判断。** ZIP 使用中央目录、本地头、ZIP64 扩展和 CRC；TAR 使用 checksum、PAX/GNU 扩展和 payload 边界；无扩展名或伪装归档由文件签名与结构共同识别。

**是受约束的归档准入模型。** 每项 finding 都有稳定 code、严重级别、路径和说明；未知格式、多磁盘 ZIP、非法链接、全局 PAX 和压缩嵌套包均 fail closed。

**覆盖可机器验证。** 103 个测试与 23 个确定性自检场景覆盖 ZIP32/64、普通/ZIP64 各层磁盘字段、USTAR/PAX/gzip、Deflate ZIP、内容嗅探、递归预算/提取/输出冲突、JSON 策略、有效策略快照、警告基线、SARIF、CRC 失败、原子提交和回滚。

**已按初审意见整改。** 普通 EOCD 磁盘字段不再忽略；POSIX 删除 check-then-rename，Windows/Linux/macOS 使用原生不覆盖重命名，其它平台 fail closed；压缩后端已迁移到官方 `compress/flate` 与 `compress/gzip`。

## 三、技术路线

```text
bytes -> content sniff -> ZIP/TAR parser -> path and budget policy
      -> recursive audit -> report/JSON/SARIF -> approved in-memory extraction
      -> sibling staging -> no-replace atomic commit
```

| 阶段 | 实现与依据 | 精度声明 |
| --- | --- | --- |
| 内容识别 | ZIP/TAR/gzip/7z/RAR/bzip2/xz 签名与 TAR checksum | 对已实现签名精确，未知格式阻断 |
| ZIP 解析 | 中央目录、本地头、ZIP64 EOCD/extra、CRC、多磁盘拒绝 | 对单卷 Stored/Deflate 子集精确 |
| TAR 解析 | USTAR、PAX path/linkpath、GNU longname/longlink、checksum | 对文档化子集精确 |
| 安全策略 | 规范化路径、大小、比例、深度、链接、嵌套和嗅探预算 | 所有限制可配置且可审计 |
| 递归审计/提取 | 内容优先发现内层 ZIP/TAR，全局累计预算，展开后再次检查输出命名空间 | 冲突或未知内层 fail closed |
| 安全提取 | 完整内存解码后写同级暂存目录，原生不覆盖重命名 | 无原子原语的平台 fail closed |

**支持范围**：单卷 ZIP32/64、Stored/Deflate、USTAR/PAX/GNU TAR、gzip TAR、ZIP/TAR 递归审计与安全提取、JSON 策略和 SARIF。

**明确不建模**：分卷 ZIP、ZipCrypto/AES、bzip2/xz 压缩 TAR、7z/RAR 解包、杀毒扫描和通用解压 API。

## 四、交付与生态

| 能力 | 交付物 | 状态 |
| --- | --- | --- |
| ZIP/TAR/ZIP64 与路径安全 | `zip_guard.mbt`、`tar_guard.mbt`、`path_guard.mbt` | 已完成 |
| 内容嗅探与递归全局预算 | `archive_dispatch.mbt`、`recursive_guard.mbt` | 已完成 |
| 版本化 JSON 策略、有效策略快照与 CLI 覆盖 | `policy.mbt`、`policies/strict.json`、`docs/policy.md` | 已完成 |
| 可审计警告基线与新增警告门禁 | `baseline.mbt`、`docs/baseline.md` | 已完成 |
| 内建对抗语料自检与跨平台 CI | `self_check.mbt`、GitHub Actions 矩阵 | 已完成 |
| 普通/递归 SARIF 2.1.0 | `sarif.mbt`、`docs/sarif.md` | 已完成 |
| 批准文件内存适配器 | `safe_extract.mbt` | 已完成 |
| 暂存、不覆盖原子提交、失败回滚 | `cmd/main/main.mbt`、`rename_native.c` | 已完成 |
| 生态差异：准入、审计和事务提取，而非重复格式解码 | `docs/landscape.md` | 已核对 |

## 五、验收

| 测试 | 功能 |
| --- | --- |
| `moon test --target native --deny-warn` | 103/103 通过：有效策略、警告基线、官方压缩后端、gzip TAR、Deflate ZIP、多磁盘、格式、安全、递归冲突、策略、SARIF、提取与回滚 |
| `moon check --target js/wasm-gc --deny-warn` | 两个目标严格警告检查通过 |
| `moon package --list` | 生成 `Ljh684-moonarchive_guard-0.1.7.zip`，清单包含核心、CLI、策略和文档 |
| `moon run cmd/main -- --self-test` | 23/23 场景通过：ZIP/TAR/gzip、递归、Deflate、66 字节变异、策略、基线、JSON 与 SARIF |
| `moon run cmd/main -- --show-policy` | 导出合并默认值与 CLI 覆盖的完整有效策略 JSON |
| `--write-baseline` / `--baseline` | 已知警告可审计放行，新增警告返回 3，Blocking 永不豁免 |
| `archive.zip --policy policies/strict.json` | 策略生效，命令行参数可覆盖 |
| `archive.zip --recursive --sarif` | 内层审计与全局预算结果生成 SARIF 2.1.0 |
| `archive.zip --recursive --extract <new-dir>` | 展开已审计内层文件；失败清理暂存；已有目录绝不替换 |
| `.\scripts\acceptance.ps1` | 一键执行三后端检查、103 测试、自检、有效策略、非法参数、打包与 CLI 冒烟 |

**材料**：[README](https://github.com/Ljh684/moonarchive_guard/blob/main/README.md)、[整改说明](https://github.com/Ljh684/moonarchive_guard/blob/main/docs/REJECTION_RESPONSE.md)、[功能清单](https://github.com/Ljh684/moonarchive_guard/blob/main/docs/ACCEPTANCE.md)、[复审说明](https://github.com/Ljh684/moonarchive_guard/blob/main/docs/REVIEW_RESPONSE.md)、[策略快照](https://github.com/Ljh684/moonarchive_guard/blob/main/docs/policy.md)、[基线流程](https://github.com/Ljh684/moonarchive_guard/blob/main/docs/baseline.md)、[提取模型](https://github.com/Ljh684/moonarchive_guard/blob/main/docs/extraction.md)、[SARIF 接入](https://github.com/Ljh684/moonarchive_guard/blob/main/docs/sarif.md) 与仓库 CI 记录。
