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

## 第二次初审追加整改

### ZIP64 普通 EOCD 磁盘标记

ZIP64 路径现在仍会检查普通 EOCD 的 disk number 和 central-directory start disk。
除规范的 `0xFFFF` 哨兵外，任何非零值都阻断。

### 递归展开同名输出

递归提取增加独立输出命名空间：

- 精确同名 `RECURSIVE_OUTPUT_COLLISION`；
- 大小写同名 `RECURSIVE_OUTPUT_CASE_COLLISION`；
- 文件/目录前缀冲突 `RECURSIVE_FILE_DIR_CONFLICT`；
- 原始路径包含保留分隔符 `!/` 时 `RECURSIVE_RESERVED_DELIMITER`。

新增 7 个针对第二次驳回意见的回归测试，包括 ZIP64 合法 `0xFFFF` 哨兵不误报。

当前结果：Native 107/107 通过，内置 24 场景自检通过，JS/Wasm-GC 严格检查通过。

## 验收加固：官方压缩后端迁移

- 移除已弃用的 `moonbit-community/flate@0.2.0` 依赖，改用 MoonBit 官方
  `moonbitlang/core/compress/flate` 与 `compress/gzip`；
- 项目内实现并验证 IEEE CRC-32，ZIP 条目解压后继续执行长度与 CRC 双重校验；
- gzip 解压支持精确输出上限、CRC/ISIZE 校验，并拒绝成员后的尾随字节；
- 新增 gzip 精确边界、尾随字节、CRC 标准向量、Deflate ZIP 提取和 CRC 失败回归测试。
