# 兼容性生命周期与纯净契约门禁规范（`Maint`）

> [English](compat-policy.md) · [简体中文](compat-policy.zh-CN.md) · [文档中心](README.zh-CN.md) · [参与贡献](../CONTRIBUTING.zh-CN.md)
>
> 最后验证：2026-12-09（`v1.0.0`）
>
> 历史别名与双读兼容壳会随着版本迭代持续制造架构熵增。**`Maint`** 通过 `crates/maint-core/src/compat.rs`、`maint-dev compat gate`、`ssot_drift`、`.githooks` 与 CI 强制实施只降不升的 **`v1.0.0-clean-contract`** 清理门禁。

---

## 1. 核心工程准则

1. **零野生兼容漂移**：严禁私自新增 `#[serde(alias)]`、Clap CLI 参数别名、无注解 JSON `.or_else()` 双读回退、历史品牌残留或盘符/特定代理耦合键。
2. **外部互操作显式标注（`// INTEROP_EXTERNAL:`）**：仅针对第三方外部格式（AI 会话解析、暂停旗标时间戳、GeoIP 接口）的兼容解析，必须附带清晰的 `// INTEROP_EXTERNAL:` 注释。
3. **单调棘轮上限（`CURRENT_COMPAT_BUDGET`）**：契约上限从 `v0.28.0-architecture-pure` 进一步收紧至 `v1.0.0-clean-contract`，一旦归零便永不回放。
4. **Fail-Closed 自动阻断**：`maint-dev compat gate` 扫描全工作区 Crate、`agent_catalog.default.json` 及根目录 `.mcp.json*`，任一指标超限或条目过期立即阻断合入与发版。

---

## 2. `v1.0.0-clean-contract` 全零清理上限（`CURRENT_COMPAT_BUDGET`）

| 审计维度 | 门禁检查内容 | 干净上限 | 超限触发动作 |
| :--- | :--- | :---: | :--- |
| **`serde_aliases`** | `crates/` 下单行及跨行 `#[serde(..., alias = ...)]` | **`0`** | 阻断 `compat gate`、`git preflight` 与 CI |
| **`cli_aliases`** | CLI 参数中的 `alias=`、`visible_alias=`、`short_alias=` | **`0`** | 阻断合入；仅保留唯一规范参数 |
| **`unregistered_brand_refs`** | 非仓库 Slug 位置的遗留 `PC-Maintenance` / `PCMaint` | **`0`** | 阻断构建；统一使用 `Maint` 命名空间 |
| **`unregistered_drive_proxy_keys`** | `cFreeGb`、`rFreeGb`、`clashOnline`、`clash_detected`、`clash=` | **`0`** | 阻断合入；统一泛化为 `proxy_*` 与卷结构 |
| **`unregistered_storage_shims`** | `dev_memory_sync`、`REL_MEMORY_BRIDGE`、`--json-only`、`--main-dir`、`audit-only` | **`0`** | 阻断合入；统一使用 `memory_bridge`、`--format`、`--home`、`audit` |
| **`dual_read_fallbacks`** | 无注解 JSON `.or_else()` 双读降级链（`T6` 门禁） | **`0`** | 除非明确标注 `// INTEROP_EXTERNAL:`，否则阻断 |
| **`registered_migrator_hits` & `expired_entries`** | 活跃迁移桥接或到期未退役条目 | **`0`** | 禁止发版，强制物理移除 |

---

## 3. 四步强制迁删流程

1. **剥离内部兼容壳**：内部契约不再保留 JSON/SQLite 双读退化，直接更新规范结构体与 `.local.json` 覆盖层。
2. **统一切换规范命名**：对齐 CLI 标志、根目录 `.mcp.json*` 服务名（`"maint"`）、规则 ID（`session.*` / `gateway.*`）与分包构建档案。
3. **跨层等价校验**：运行 `ssot_drift`、`cargo test --workspace`、`maint-dev bench --sandbox-only` 与 `maint docs-verify`。
4. **物理清理与锁死**：删除过时路径，并确认 `maint-dev compat gate --format json` 返回 `ok: true` 且违例数为 `0`。

---

## 4. 常用治理命令

```powershell
# 查看 COMPAT_REGISTRY 台账及各文件命中情况
.\target\release\maint-dev.exe compat inventory --format json

# 按 v1.0.0-clean-contract 上限执行全工作区兼容门禁扫描
.\target\release\maint-dev.exe compat gate --format json
```
