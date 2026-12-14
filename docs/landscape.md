# 选题去重记录

检索时间：2026-12-06

检索来源：mooncakes.io 公共模块索引与搜索 API。

## 已存在的相邻项目

| 项目 | 负责范围 | 与 MoonArchive Guard 的边界 |
|---|---|---|
| `moonbitstack/moonzip` | 压缩、解压、归档格式支持 | 负责“怎么解开”；本项目负责“是否允许解开” |
| `moonbit-community/zipc` | 内存 ZIP 与 Deflate | 相邻格式库；本项目只用官方 `compress/flate` 做受限内层解码 |
| `bobzhang/zipc` | ZIP/Deflate | 同上 |
| `bobzhang/tar` | TAR 读写与流式处理 | 格式实现；本项目提供独立的 TAR 安全预检 |
| `bikallem/compress` | 多种压缩算法 | 编解码；本项目只读取元数据和预算 |

## 本次检索的空白

对模块名称、关键词和描述检索以下组合：

- `archive security`
- `zip bomb`
- `path traversal`
- `safe extraction`
- `decompression bomb`
- `archive preflight`

没有发现与 MoonArchive Guard 同职责的项目。现有包解决格式解码或完整解压流程，
但没有提供独立、可用于任意解压器的安全判定层。

## 保持差异化的产品边界

MoonArchive Guard 不捆绑解压能力，也不把自身定位成“安全解压器”。它输出：

- findings：带严重级别的可审计问题；
- limits：调用方可调整的资源预算；
- extraction_plan：只包含已归一化、未触发阻断规则的路径。

这种边界让项目可以与已有 ZIP/TAR 库组合，而不是替代它们。

递归审计模式只使用 MoonBit 官方 `compress/flate` 作为受限的内层 Deflate 解码器；所有准入决策、深度控制、
路径规则和全局预算仍由 MoonArchive Guard 负责。
