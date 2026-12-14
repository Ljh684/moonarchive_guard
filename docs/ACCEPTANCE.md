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

- Native 94/94 测试通过；
- JS 与 Wasm-GC 严格警告检查通过；
- Native 测试覆盖临时目录中的真实原子提交与失败回滚。

## 2. 打包

```bash
moon package --list
```

通过标准：

- 生成 `_build/publish/Ljh684-moonarchive_guard-0.1.5.zip`；
- 包内包含核心库、CLI、策略示例、测试和文档。

## 3. CLI 与配置

```bash
moon run cmd/main --target native -- --help
moon run cmd/main --target native -- archive.zip --policy policies/strict.json
moon run cmd/main --target native -- archive.tar --recursive --sarif
```

通过标准：

- `--policy` 生效且 CLI 参数可覆盖；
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

- 文本输出 `passed=20 failed=0`，JSON 输出 `ok=true`；
- 覆盖安全/恶意 ZIP、TAR、gzip、多磁盘、压缩比、递归、Deflate、CRC、策略、JSON 与 SARIF；
- 未知 CLI 参数与缺失参数值返回非零退出码；
- GitHub Actions 在 Ubuntu、Windows 和 macOS 上执行 Native 测试及原子重命名回归。
