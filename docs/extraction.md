# Safe Extraction Adapter

MoonArchive Guard 提供两层安全提取：

1. `extract_archive`：纯内存解码；
2. CLI `--extract <new-dir>`：把已经完整解码的文件写入全新目录。

## 内存 API

```moonbit
let extraction = @moonarchive_guard.extract_archive(data)
if extraction.is_safe() {
  for file in extraction.files {
    println(file.path)
  }
}
```

只有同时满足以下条件的条目会进入 `files`：

- 是普通文件；
- 出现在根归档 `extraction_plan` 中；
- 路径、大小、压缩比和资源预算通过；
- payload 可以完整解码；
- ZIP 长度和 CRC-32 校验通过；
- 不存在“文件同时被当作父目录”的路径冲突。

目录条目不会进入 `files`。符号链接、硬链接、设备文件和 FIFO 默认阻断。

## CLI

```bash
moon run cmd/main --target native -- archive.zip --extract ./clean-output
```

CLI 约束：

- 目标目录必须不存在，程序不会覆盖已有目录；
- 所有文件先完成内存解码，再开始写盘；
- 自动创建缺失的父目录；
- 再次检查目标文件不会覆盖；
- 恶意或不安全归档不会创建目标目录；
- 不支持 `--recursive` 与 `--extract` 同时使用。

## 非原子写入

当前 CLI 在正式写入阶段不是原子事务。如果磁盘空间不足、权限变化或 I/O 中断，
目标目录可能保留部分已写文件。下一次独立功能应加入暂存目录、原子提交和失败回滚。
