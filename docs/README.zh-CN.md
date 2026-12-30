# Maint 文档中心（Documentation Hub）

> [English](README.md) · [简体中文](README.zh-CN.md) · [项目主页 README](../README.zh-CN.md) · [更新日志](../CHANGELOG.zh-CN.md) · [v4→v5 迁移指南](migrations/v4-to-v5.zh-CN.md)
>
> 最后验证：2026-12-30（`v5.5.0`）
>
> **Maint** 全量技术文档导航：涵盖 Windows 10/11 x64 产品定位、OCap 线性持证与声明式治理预设（`maint gov` / `SecurityGovernanceProfile` / `GovernanceRuntimeCfg`）、8 目标 Draft 2020-12 配置平面、25 项磁盘数据集管控、普通/高权限分离架构、配置驱动中立设计、Win32/NT 内核原语、无状态 MCP（`2026-07-28`）协议契约与历代版本档案。

---

## 1. `Maint` 命名含义

| 维度 | 含义解读 | 工程映射 |
| :--- | :--- | :--- |
| **直觉简写** | **Maintenance**（系统维护）的标准 Unix 工程缩写 | 主 CLI `maint.exe` · GitHub 仓库 `guilingzhouyi-creator/Maint` |
| **架构缩写** | **M**odular, **A**I-native **I**nfrastructure & **N**etwork **T**elemetry | Core：`maint-primitives`、`maint-data-core`、`maint-governance-core` · Domain：`maint-core`、`maint-data`、`maint-governance`、`maint-protocol`、`maint-sessions` · Platform：`maint-win32`、`maint-posix` · Engine：`maint-observe`、`maint-bus`、`maint-remediate`、`maint-ops` · Apps：`maint-cli`、`maintd-user`、`maintd-sys` |
| **运行与验证家族** | 核心 CLI + 守护进程（`d`）+ 独立非生产开发验证域 | `maint.exe`、`maintd-user.exe`（普通权限）、`maintd-sys.exe`（高权限）、`maint-dev.exe`（`maint-testkit` / `maint-prof` / `maint-formal-proofs`） |

---

## 2. 按角色推荐入口

| 读者角色 | 第一站入口 | 深入参考 |
| :--- | :--- | :--- |
| **桌面用户与系统管理员** | [`../README.zh-CN.md`](../README.zh-CN.md) | [`migrations/v4-to-v5.zh-CN.md`](migrations/v4-to-v5.zh-CN.md) · [`../CHANGELOG.zh-CN.md`](../CHANGELOG.zh-CN.md) · [`../SUPPORT.zh-CN.md`](../SUPPORT.zh-CN.md) · [`../SECURITY.zh-CN.md`](../SECURITY.zh-CN.md) |
| **AI Coding Agent 与 MCP 客户端** | [`../AGENTS.md`](../AGENTS.md) · [`agent-guide.zh-CN.md`](agent-guide.zh-CN.md) · [`subsystems/README.zh-CN.md`](subsystems/README.zh-CN.md) | [`interface-contract-standard.zh-CN.md`](interface-contract-standard.zh-CN.md) · [`agent-telemetry-contract.zh-CN.md`](agent-telemetry-contract.zh-CN.md) · [`lessons.zh-CN.md`](lessons.zh-CN.md) |
| **核心贡献者与 Win32 研发** | [`config-driven-architecture.zh-CN.md`](config-driven-architecture.zh-CN.md) · [`contributors.zh-CN.md`](contributors.zh-CN.md) | [`win32-kernel-internals.zh-CN.md`](win32-kernel-internals.zh-CN.md) · [`../CONTRIBUTING.zh-CN.md`](../CONTRIBUTING.zh-CN.md) |
| **性能、兼容性与发版维护者** | [`benchmarking.zh-CN.md`](benchmarking.zh-CN.md) · [`compat-policy.zh-CN.md`](compat-policy.zh-CN.md) | [`evolution-and-architecture.zh-CN.md`](evolution-and-architecture.zh-CN.md) · [`releases/v4.x/v4.0.0.md`](releases/v4.x/v4.0.0.md) |
| **置顶 Issue 与 PR 规范（GitHub）** | [`#101`（OS 区）](https://github.com/guilingzhouyi-creator/Maint/issues/101) · [`#102`（治理内核）](https://github.com/guilingzhouyi-creator/Maint/issues/102) · [`#107`（四轨道 PR）](https://github.com/guilingzhouyi-creator/Maint/issues/107) | [`commit-and-release-standard.zh-CN.md`](commit-and-release-standard.zh-CN.md) · [`../SUPPORT.zh-CN.md`](../SUPPORT.zh-CN.md) |

---

## 3. 文档库全景结构

```text
Maint/
├── README.{md,zh-CN.md}                         # 项目概览、快速开始、同类对比与 v5.5.0 基准
├── AGENTS.md                                    # AI Agent 根目录总纲、21 Crate 分域与工程红线
├── CHANGELOG.{md,zh-CN.md}                      # 中英双语完整发版日志（v0.1.0 .. v5.5.0）
├── CONTRIBUTING.{md,zh-CN.md}                   # 零 Panic、Rustdoc、架构隔离与 SemVer 规范
├── justfile · clippy.toml · rustfmt.toml        # 统一任务入口与严格工具链门禁
├── deny.toml · cliff.toml · .editorconfig       # 供应链置信度、变更日志与换行卫生配置
├── SECURITY.{md,zh-CN.md}                       # 分权信任边界、OCap 治理与漏洞上报
├── SUPPORT.{md,zh-CN.md}                        # 问题分诊与只读自检命令
├── CODE_OF_CONDUCT.{md,zh-CN.md}                # 社区行为准则（Contributor Covenant v2.1）
├── .github/
│   ├── ISSUE_TEMPLATE/                          # 严格中英分表 Issue 表单（blank_issues_enabled: false）
│   ├── PULL_REQUEST_TEMPLATE/                   # 分区双语 PR 模板（?template=...）
│   └── workflows/                               # CI、CodeQL、Kani、Miri、自动分拣与四轨道 PR 门禁
├── examples/presets/                            # 可选外部中立/工作站/服务端/集成配置预设包
└── docs/
    ├── README.{md,zh-CN.md}                     # 本双语文档中心总索引
    ├── agent-guide.{md,zh-CN.md}                # Agent 安全操作手册（只读探测 -> OCap 持证可逆流）
    ├── interface-contract-standard.{md,zh-CN.md} # 分层 DAG、PAL 启动契约、ServiceEnvelope 与 Operation IR
    ├── agent-telemetry-contract.{md,zh-CN.md}   # 退出码、CLI / 无状态 MCP (2026-07-28) 六聚类契约与 22 项约束
    ├── config-driven-architecture.{md,zh-CN.md} # 中立默认、8 目标 Draft 2020-12、25 项数据集与泛型池
    ├── evolution-and-architecture.{md,zh-CN.md} # 架构演进编年史（v0.1.0 -> v5.5.0）
    ├── win32-kernel-internals.{md,zh-CN.md}     # 分权守护进程、NT/MFT/USN、WOF、VHDX、icu.dll 与 SIMD
    ├── compat-policy.{md,zh-CN.md}              # v5.0.0-strict-governance 兼容、模块体积与隔离门禁
    ├── commit-and-release-standard.{md,zh-CN.md} # 统一 CS001-CS012 提交、双轨合入路由与打标发布规范
    ├── contributors.{md,zh-CN.md}              # Harm-First 停审红线、Co-authored-by 与审查深度分级
    ├── lessons.{md,zh-CN.md}                   # 历史合入复盘台账（3 次复现升格门禁规则）
    ├── subsystems/README.{md,zh-CN.md}         # 21 宿主 crate 子系统速查索引表（Agent 与审查者导航）
    ├── benchmarking.{md,zh-CN.md}               # 112 项六维 Schema v4 本机参考基线与稳健 SLA 门禁
    ├── migrations/v4-to-v5.{md,zh-CN.md}        # v4.x -> v5.0.0 完整词汇、MCP 与配置迁移对照表
    └── releases/                                # 各版本不可变发版清单与基准档案（v0.x .. v4.x）
```
