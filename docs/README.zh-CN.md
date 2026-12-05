# Maint 文档中心导航（Documentation Hub）

> [English](README.md) · [简体中文](README.zh-CN.md) · [项目主页 README](../README.zh-CN.md) · [更新日志](../CHANGELOG.zh-CN.md)
>
> 最后验证：2026-12-05（`v0.19.0`）
>
> **Maint**（前身项目标识 `pc-maintenance-rs`）技术文档总览：涵盖设计初衷、双权限安全模型、泛化中立架构、Win32/NT 内核原语、Agent MCP 协议与全部历史版本档案。

---

## 1. `Maint` 命名含义

| 维度 | 含义解读 | 工程映射 |
| :--- | :--- | :--- |
| **直觉缩写** | **Maintenance**（系统维护）的标准 Unix 工程简写 | 主命令 `maint.exe` · GitHub 仓库 `guilingzhouyi-creator/Maint` |
| **架构缩写** | **M**achine-agnostic **A**I-native **I**nfrastructure & **N**etwork **T**elemetry | `maint-core` · `maint-win32` · `maint-analytics` · `maint-cli` |
| **运行族谱** | 核心 `maint` + 守护 `d`（`daemon`）+ 开发 `dev` | `maintd-user.exe`（Medium IL）、`maintd-sys.exe`（High IL）、`maint-dev.exe` |

---

## 2. 按角色推荐阅读路径

| 读者角色 | 第一站入口 | 进阶参考 |
| :--- | :--- | :--- |
| **桌面用户与系统管理员** | [`../README.zh-CN.md`](../README.zh-CN.md) | [`../CHANGELOG.zh-CN.md`](../CHANGELOG.zh-CN.md) · [`../SUPPORT.zh-CN.md`](../SUPPORT.zh-CN.md) |
| **AI Coding Agent 与 MCP 客户端** | [`../AGENTS.md`](../AGENTS.md) · [`agent-guide.zh-CN.md`](agent-guide.zh-CN.md) | [`agent-telemetry-contract.zh-CN.md`](agent-telemetry-contract.zh-CN.md) |
| **核心贡献者与内核研发** | [`config-driven-architecture.zh-CN.md`](config-driven-architecture.zh-CN.md) | [`win32-kernel-internals.zh-CN.md`](win32-kernel-internals.zh-CN.md) · [`../CONTRIBUTING.zh-CN.md`](../CONTRIBUTING.zh-CN.md) |
| **性能与发版维护者** | [`benchmarking.zh-CN.md`](benchmarking.zh-CN.md) | [`evolution-and-architecture.zh-CN.md`](evolution-and-architecture.zh-CN.md) · [`releases/v0.19.0.md`](releases/v0.19.0.md) |

---

## 3. 文档库全景结构

```text
Maint/
├── README.{md,zh-CN.md}                     # 项目定位、四大痛点解决、快速上手与实测基准
├── AGENTS.md                                # AI Agent 根目录总纲、Crate 分层与安全红线
├── CHANGELOG.{md,zh-CN.md}                  # 中英双语完整发版日志（v0.1.0 .. vX.Y.Z）
├── CONTRIBUTING.{md,zh-CN.md}               # 零 Panic 门禁、PR 检查与 SemVer 规范
├── SECURITY.{md,zh-CN.md}                   # Dual-IL 信任边界、PathPrefixTrie 与漏洞披露
├── SUPPORT.{md,zh-CN.md}                    # 问题分流与免写入自诊命令
├── CODE_OF_CONDUCT.{md,zh-CN.md}            # 社区行为准则（Contributor Covenant v2.1）
└── docs/
    ├── README.{md,zh-CN.md}                 # 本双语文档中心总索引
    ├── agent-guide.{md,zh-CN.md}            # Agent 操作手册（T0 只读 -> T1/T3 可逆变更）
    ├── agent-telemetry-contract.{md,zh-CN.md} # 退出码、CLI/MCP 接口契约与 22 条 CON-* 规则
    ├── config-driven-architecture.{md,zh-CN.md} # 中立默认、auto_proxy/预设、ProbeIR 与对象池
    ├── evolution-and-architecture.{md,zh-CN.md} # Era 1 -> Era 7 (v0.1.0 .. v0.19.0) 演进编年史
    ├── win32-kernel-internals.{md,zh-CN.md} # Dual-IL、NT/MFT/USN、WOF、VHDX、icu.dll 与 SIMD
    ├── compat-policy.{md,zh-CN.md}          # 兼容性最大阈值清理门禁、T1-T4 棘轮上限与 maint migrate
    ├── benchmarking.{md,zh-CN.md}           # 三层防退化基准门禁与 SLA 基线
    └── releases/                            # 各版本不可变发版清单与差异报告
```
