# Acceptance Checklist

本文件给出初审可直接复现的验收路径。

## 1. 源码与后端

```bash
moon test --target native --deny-warn
moon check --target js --deny-warn
moon check --target wasm-gc --deny-warn
```

通过标准：

- Native 80/80 测试通过；
- JS 与 Wasm-GC 严格警告检查通过；
- Native 测试覆盖临时目录中的真实原子提交与失败回滚。

## 2. 打包

```bash
moon package --list
```

通过标准：

- 生成 `_build/publish/Ljh684-moonarchive_guard-0.1.2.zip`；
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

脚本会运行 Native 测试、JS/Wasm-GC 检查、打包和 CLI 帮助检查，并打印最新发布包路径。
