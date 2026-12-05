# 兼容性生命周期与最大阈值清理门禁规范（`Maint`）

[English](compat-policy.md) · [简体中文](compat-policy.zh-CN.md) · [文档中心](README.zh-CN.md) · [参与贡献](../CONTRIBUTING.zh-CN.md)

> 最后验证：2026-12-05

兼容层天然呈“只增不减”的熵增趋势：旧路径、SQLite 双读壳与 `#[serde(alias)]` 一旦堆积，就会拖慢演进。
**Maint** 通过 `crates/maint-core/src/compat.rs` 与 `maint-dev compat gate` 实施 **可计量、带 TTL、单调收紧** 的清理门禁。

---

## 1. 核心工程准则

1. **禁止未登记的野生兼容层**：
   任何代码变更均不得在 `COMPAT_REGISTRY` 之外私自引入 `#[serde(alias = ...)]`、运行期静默双路径降级、退场品牌字符（`PC-Maintenance` / `PCMaint`）或盘符/代理强耦合旧键（`cFreeGb`、`rFreeGb`、`clashOnline`）。
2. **强制 TTL 生命周期与最小边界**：
   `COMPAT_REGISTRY` 中的每条受控迁移项都必须明确声明：`introduced_ver`、`max_ttl_minors`、`sunset_ver`、`owner_module`、`target_replacement`、`cleanup_procedure`，并锁定最小 `allowed_files` 白名单与 `max_hits` 命中上限。
3. **单调棘轮上限（Ratchet · 只降不升）**：
   `CURRENT_COMPAT_BUDGET` 只允许随旧兼容层退役而向下收紧；严禁通过调高全局预算来规避清理责任。
4. **Fail-Closed 门禁强制阻断**：
   满足下列任一条件时，`maint-dev compat gate`、单元测试与推送流程立即返回非零失败码阻断合入与发版：
   - 在白名单之外出现任意未登记兼容模式或别名；
   - 任一登记条目超出 `max_hits` 命中上限，或到达 `current_version >= sunset_ver` 仍未清零（`expired_entries > 0`）；
   - 全局任一维度指标超过 `CURRENT_COMPAT_BUDGET`。

---

## 2. 四大最大阈值清理门禁（`CURRENT_COMPAT_BUDGET`）

| 阈值维度 | 门禁监控指标 | 干净基线上限 | 超阈值触发动作 |
| :--- | :--- | :---: | :--- |
| **T1 · 配置别名** | `crates/` 下非注释 `#[serde(..., alias = ...)]` 行数 | **`0`** | 阻断 `ssot_drift`、`git push` 与 CI |
| **T2 · 品牌与任务残留** | 迁移器之外的 `PC-Maintenance` / `PCMaint` 引用 | **`0`** | 阻断构建；统一平替为 `Maint` 命名空间 |
| **T3 · 盘符与代理耦合** | 迁移器之外的 `cFreeGb` / `rFreeGb` / `rDriveBreakdownGb` / `cUsn*` / `clashOnline` | **`0`** | 阻断合入；切换为通用 `systemDrive` / `devDrive` / `volumes` / `proxyOnline` |
| **T4 · 数据壳与超期条目** | 热路径双读兼容壳或 `current_ver >= sunset_ver` 未清理条目 | **`0`** | 禁止发版；强制执行四步迁删流程 |

---

## 3. 四步强制迁移与退役清理流转

一旦兼容条目达到阈值上限或抵达 `sunset_ver`，必须按序完成以下四步迁移与清理流程方可合入或发布：

1. **幂等数据层无损迁移（`maint migrate`）**：
   - 停守护并执行 SQLite `PRAGMA wal_checkpoint(TRUNCATE)`，确保 WAL 安全落盘；
   - 按 SHA-256 校验将 `%LOCALAPPDATA%\PC-Maintenance` 无损迁入 `%LOCALAPPDATA%\Maint`；
   - 合并遗留扁平账本与解析缓存，规范重写旧配置（保留 `.pre-migrate.bak`）并切换 `\Maint-*` 任务。
2. **新架构全量平替适配**：
   将全部内核结构体、CLI/MCP 接口契约、计划任务模板、IPC 互斥锁前缀及发行版包名（`maint-v{ver}-win64.zip`）统一切换到 `Maint` 通用契约。
3. **双端等价与幂等性验证**：
   运行沙箱端到端迁移测试（含 WAL 合库完整性、重复运行 100% 幂等、回滚备份验证）、`ssot_drift`、`cargo nextest`、`bench --sandbox-only` 与 `docs-verify`。
4. **物理删除与棘轮收紧**：
   彻底移除热路径旧兼容分支与冗余别名，向下收紧 `CURRENT_COMPAT_BUDGET` 上限，并确认 `maint-dev compat gate` 通过（`ok: true`）。

---

## 4. 常用治理与迁移命令

```powershell
# 查看 COMPAT_REGISTRY 台账及当前各文件实际命中数
.\target\release-dev\maint-dev.exe compat inventory --format json

# 运行 Fail-Closed 兼容性最大阈值清理门禁检查
.\target\release-dev\maint-dev.exe compat gate --format json

# 预览或执行本机旧目录/数据库/配置/计划任务一站式无损迁移
.\target\release\maint.exe migrate --dry-run --format json
.\target\release\maint.exe migrate --approve --format json
```
