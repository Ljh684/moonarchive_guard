# MoonArchive Guard 最终验收证据

发布版本：`0.1.8`  
功能提交：`151f565f5a31710885d7fa97b9603f2c406e6fcf`  
验证工具链：`moon 0.1.20261207`

## 本地可复现结果

| 检查 | 命令 | 结果 |
| --- | --- | --- |
| Native 单元与集成测试 | `moon test --target native --deny-warn` | 107/107 通过 |
| 内建对抗语料 | `moon run cmd/main --target native -- --self-test` | 24/24 通过 |
| JavaScript 编译检查 | `moon check --target js --deny-warn` | 通过 |
| Wasm-GC 编译检查 | `moon check --target wasm-gc --deny-warn` | 通过 |
| 发布打包 | `moon package --list` | 生成 `0.1.8` 包 |
| 一键验收 | `.\scripts\acceptance.ps1` | `ACCEPTANCE PASSED` |
| 策略快照与差异 | `--show-policy`、`--diff-policy` | 快照可复用；放宽策略退出码 4 |
| 严格门禁与基线 | `--strict --baseline` | 已知警告放行；新警告 3；Blocking 永不豁免 |

## 跨平台 CI

- 工作流：`.github/workflows/ci.yml`
- 平台：`ubuntu-latest`、`windows-latest`、`macos-latest`
- 各平台执行：依赖同步、Native 严格检查、107 项 Native 测试、24 场景自检、CLI 冒烟
- Linux 额外执行：JavaScript、Wasm-GC 严格检查与发布包构建
- 功能提交对应运行：[GitHub Actions 49835323035](https://github.com/Ljh684/moonarchive_guard/actions/runs/49835323035)
- 队列说明：macOS 首次因宿主机排队被 GitHub 取消，重跑后三平台全部成功

## 验收标准映射

| 维度 | 证据 |
| --- | --- |
| 功能完整 | ZIP32/64、Stored/Deflate、TAR/PAX/GNU、gzip TAR、递归审计、安全提取 |
| 安全正确 | fail-closed 规则、双端 ZIP 元数据、资源预算、66 字节结构变异全阻断 |
| 可审计性 | 文本/JSON/SARIF 2.1.0、有效策略快照、策略差异、版本化警告基线 |
| 工程质量 | 107 项测试、24 场景内建自检、三平台 CI、CHANGELOG、威胁模型 |
| 发布可复现 | `moon package` 产物、严格警告检查、固定命令与签名式策略审查 |
| 平台兼容 | Windows `MoveFileExW`、Linux `renameat2(RENAME_NOREPLACE)`、macOS `renamex_np(RENAME_EXCL)` |

## 现场复现命令

```bash
moon test --target native --deny-warn
moon check --target js --deny-warn
moon check --target wasm-gc --deny-warn
moon run cmd/main --target native -- --self-test
moon run cmd/main --target native -- --show-policy --policy policies/strict.json
moon package --list
```

## 已知边界

- 不提供密码学签名验证、杀毒扫描或通用解压 API；
- 不支持分卷 ZIP、ZipCrypto/AES、bzip2/xz TAR、7z、RAR；
- 不实现完整 Unicode NFC/NFD 归一化；
- 无原生原子不覆盖重命名原语的平台直接 fail closed；
- 威胁与残余风险详见 [THREAT_MODEL.md](THREAT_MODEL.md)。

## 收尾结论

既定功能范围、自动化验证、跨平台构建、策略治理、审计输出、文档和发布包已经形成
完整闭环。在不再扩展格式范围的前提下，可以提交最终验收。
