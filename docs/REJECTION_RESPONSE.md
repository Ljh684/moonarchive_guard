# 初审驳回整改说明

## 驳回问题一：多磁盘 ZIP 未一律阻断

原实现对普通 EOCD 的 disk number 和 central-directory start disk 只读取、不判断。

整改：

- 普通 EOCD 的 `disk_number` 非零即 `ZIP_MULTIDISK_UNSUPPORTED`；
- 普通 EOCD 的 `central_directory_start_disk` 非零即阻断；
- ZIP64 locator 的 disk、total disks 和 ZIP64 EOCD 的 disk 字段均纳入判断；
- ZIP64 中 entries-on-disk 与 total-entries 不一致也阻断；
- 新增 4 个回归测试，覆盖普通 EOCD 两个字段、ZIP64 locator 和 ZIP64 EOCD。

相关代码：`zip_guard.mbt`；测试：`zip64_wbtest.mbt`。

## 驳回问题二：POSIX 回退可能替换空目录

原实现缺失原子原语时使用 `access` 后 `rename`，存在 check-then-rename 窗口。

整改：

- Linux：`renameat2(..., RENAME_NOREPLACE)`；
- macOS：`renamex_np(..., RENAME_EXCL)`；
- Windows：UTF-16 路径上的 `MoveFileExW`；
- 其它平台：返回 `ENOTSUP`，暂存目录被删除，正式目录不会出现；
- 删除所有 check-then-rename 回退；
- 增加 native 测试，目标空目录已存在时重命名必须失败且双方内容不改变。

相关代码：`cmd/main/rename_native.c`；测试：`cmd/main/main_wbtest.mbt`。

## 复验

```bash
moon test --target native --deny-warn
moon check --target js --deny-warn
moon check --target wasm-gc --deny-warn
moon package
```

当前结果：Native 68/68 通过，JS/Wasm-GC 严格检查通过。
