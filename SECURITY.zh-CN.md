# 安全策略（Security Policy）

> [English](SECURITY.md) · [简体中文](SECURITY.zh-CN.md) · [文档中心](docs/README.zh-CN.md) · [参与贡献](CONTRIBUTING.zh-CN.md)
>
> 最后验证：2026-12-09（`v1.0.0`）

## 架构安全信任边界

`Maint` 在系统架构层强制执行显式权限隔离、防误删路径保护与可逆变更设计：

1. **双完整性级别（Dual-IL）职责分权与扩展隔离墙**：
   - `maintd-user.exe` 始终运行于 **Medium IL（普通用户权限）**，负责内核/PDH 遥测、EcoQoS 调速、日志/会话蒸馏、用户态 AutoGC 准备及用户态伴生托管（`third-party-extensions.json` 仅限 `Limited` 权限，静态拒绝 Shell 跳板与核心 `\Maint-*` 任务覆盖）。
   - `maintd-sys.exe` 与提权后的 `maint.exe uac-batch` 仅以 **High IL（管理员权限）** 执行严格白名单化的系统维护操作（显式启用的网络/DoH 守卫、管理员授权 `.pbprofile` 重载、DISM `/StartComponentCleanup`、经活跃设备二次校验的废弃 OEM 驱动包清理、可回滚 MSI 隔离、Defender/内存调优及原子二进制同步）。
   - `maintd-sys.exe` **绝不读取用户可写文件**（`third-party-extensions.json`），从根源上阻断低权限配置向高权限守护进程注入命令或诱导提权的通路。
2. **默认 Dry-Run 与可逆隔离机制**：
   - `clean`、`apply`、`autogc` 与 `dedup` 默认处于只读干跑模式（`--dry-run` 优先级永远高于 `--approve`）。
   - `plan` / `apply` 生成带 30 分钟有效期与 SHA-256 摘要校验的计划文件，并将清理目标迁至 `<out_dir>\quarantine\<planId>\`，附带 `rollback.json` 支持完整还原。
   - `UacPlan` 提权动作内置严格白名单验证：`dism_component_cleanup` 禁用 `/ResetBase` 不可逆操作；`remove_stale_drivers` 仅接受正则匹配 `oem\d+\.inf` 且未被任何活跃硬件引用的驱动；`quarantine_orphan_msi` 迁入隔离归档并记录回执而非直接物理删除。
3. **`PathPrefixTrie` 保护前缀与网络中立原则**：
   - 任何写入、删除或 ReFS 块克隆前均强制调用 `Policy::require_mutation_safelist()`；若 `protected_prefixes` 为空，或路径落入系统核心根目录、受保护用户目录、重解析点（软链接/联接点）或 `.git/` 目录，直接 fail-closed 拦截（退出码 `20` / `E_PROTECTED_PATH`）。
   - 网络治理默认处于中立态（`network_profile.enabled = false`）；通过 MCP `maint_net_config` 与 `maint net-stacks` 修改配置时先校验 Schema 与 LKG（Last-Known-Good）快照再原子落盘。
4. **凭证脱敏与剥离态生产制品**：
   - 日志蒸馏、`EXT` 伴生日志与多 Agent 会话入库前统一经 `maint_core::redaction`（`Aho-Corasick` / 正则流）抹除 Bearer Token、API Key、URL 密码等敏感字段。
   - 生产产物剔除 `dev-ops` 与 `testing` 代码并剥离调试符号（`DebugDirectory == 0`），由 `maint.exe verify-prod` 静态解析 PE32+ 头与导出表面强制核验。

---

## 漏洞上报流程

请**勿**在公开 GitHub Issue 中披露尚未修复的安全漏洞细节。

如发现提权越界、路径穿越或 `PathPrefixTrie` 绕过、`UacPlan` / 扩展校验缺陷、敏感信息泄露或 Win32 FFI 内存安全隐患，请通过 [GitHub Security Advisories](https://github.com/guilingzhouyi-creator/Maint/security/advisories/new) 私密提交（已发布公告见 [Maint 安全公告](https://github.com/guilingzhouyi-creator/Maint/security/advisories)）。报告时建议提供：

- 受影响的 crate/子命令、commit 哈希或 `vX.Y.Z` 版本号
- Windows 系统版本及复现进程完整性级别（`Medium` / `High`）
- 最小可复现命令与预期/实测退出码或行为偏差

### 响应时效与协调披露原则

- **初步响应**：收到私密报告后 **72 小时内** 在 Advisory 线程确认受理。
- **修复与披露周期**：涉及 Dual-IL 权限边界或 `PathPrefixTrie` / `UacPlan` / 扩展防线的确认缺陷将优先修复，并在发布补丁或 **90 天** 协调披露期内同步公布。
