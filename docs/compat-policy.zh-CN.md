# 兼容性生命周期与纯净契约门禁规范（`Maint`）

> [English](compat-policy.md) · [简体中文](compat-policy.zh-CN.md) · [文档中心](README.zh-CN.md) · [参与贡献](../CONTRIBUTING.zh-CN.md)
>
> 最后验证：2026-12-29（`v5.3.1`）
>
> 历史别名、双读兼容壳、无理由 lint 抑制、热路径重复编译正则、生产源码测试/剖析残留、模块膨胀与 Crate 依赖越界会持续制造架构熵增。**`Maint`** 通过 `crates/dev/maint-dev/src/compat/mod.rs`（`scanners.rs`、`repo_hygiene.rs`、`module_size_gate.rs`）、`.ast-grep/rules/`、`maint-dev compat`、`maint-dev review`、`cargo test`、`.githooks` 与 CI（`trusted-gate-overlay.yml` 独立运行 Fail-Closed 的 `compat gate`）强制实施只降不升的 **`v5.0.0-strict-governance`** 门禁。

---

## 1. 核心工程准则

1. **零野生兼容漂移**：严禁私自新增 `#[serde(alias)]`、`cfg_attr` 变体别名、Clap CLI 参数别名、环境变量 `.or_else()` 回退、`#[deprecated]` 残留、遗留品牌引用或盘符/特定代理耦合键（临时注册条目 TTL 封顶 `<= 3` 个次版本）。
2. **互操作与抑制双审（`// INTEROP_EXTERNAL:` 与 `// ALLOW_REASON:`）**：第三方外部格式解析必须附带 `>= 12` 字符的非敷衍 `// INTEROP_EXTERNAL: <reason>`（禁止 `todo`/`temp`/`hack`/`workaround`）；测试与基准之外的高风险 `#[allow(...)]` 抑制须附 `>= 10` 字符的 `// ALLOW_REASON:` 不变式说明。
3. **热路径、源码纯洁度与隔离硬边界**：生产 Rust 代码仅允许在 `OnceLock` / `LazyLock` / `static_regex!` 内编译字面量 `Regex::new(...)`；生产 `src/` 严禁残留任何 `#[cfg(test)]`、`#[cfg(kani)]` 或非生产特性门控（`ProdSourcePurity` 与 `no-test-or-kani-in-prod-src.yml`）；强制校验 `maint-core`/`maint-data`/`maint-governance`/`maint-protocol`/`maint-sessions`/`maint-bus` 零 Win32 Crate，`14` 个跨平台 Crate 在 Linux CI 原生验证，`maintd-user` 零 `sqlite-sessions`/`rusqlite`/`zstd`/`blake3`/`fastcdc`/`md-reports`，`maintd-sys` 零 `maint-protocol`/`maint-observe`/`maint-remediate`/`maint-sessions`/`rayon`，`maint-cli` 仅依赖 `maint-core`/`maint-protocol`/`maint-ops`；并由 `ast-grep` 错误级规则阻断解释器跳板（`no-spawn-in-non-interactive.yml`）、无头生产代码中的 `<svg`/HTML 标记（`no-svg-html-in-headless.yml`）、手写别名匹配（`no-manual-alias-match.yml`）、私人主机绑定（`no-personal-host-bindings.yml`）、缩略简称标识符（`no-shorthand-jargon-identifiers.yml`）及 `serde_json` 前置冗余 UTF-8 转换（`no-redundant-utf8-before-serde.yml`）。
4. **Fail-Closed 多端触发**：`maint-dev compat gate`（及 `compat diff --base <ref> --sarif <path>`）全量扫描 `655+` 个分层 Crate（`crates/{core,domain,platform,engine,apps,dev}/`）、`typos.toml`、Fuzz、Workflows、Hooks、根目录配置与编目；任一指标超限、`ModuleSizeGate` 受管源码（覆盖 `14` 个重构宿主 Crate：`maint-data-core`、`maint-data`、`maint-governance-core`、`maint-governance`、`maint-protocol`、`maint-sessions`、`maint-posix`、`maint-observe`、`maint-bus`、`maint-remediate`、`maint-ops`、`maint-cli`、`maintd-user`、`maintd-sys`）超 `450` 行、全部 `27` 项 `#[kani::proof]` 缺失 `#[kani::unwind(...)]` 或未登记 `3` 个并行 CI 分片、条目到期或路径悬空均立即阻断合入与发版；历史 MCP 修订版、旧版归档格式、有状态 MCP 握手/日志级别方法以及遗留盘符/缓存/回收简称标识均已按 `PROTOCOL_SUNSET_SCHEDULE` 物理清零（详见 [v4 到 v5 迁移指南](migrations/v4-to-v5.zh-CN.md)）。

---

## 2. `v5.0.0-strict-governance` 全零清理上限（`CURRENT_COMPAT_BUDGET`）

| 审计维度 | 门禁检查内容 | 干净上限 | 超限触发动作 |
| :--- | :--- | :---: | :--- |
| **`serde_aliases`** | 单行/跨行 `#[serde(..., alias = ...)]` 与 `cfg_attr` 变体 | **`0`** | 阻断 `compat gate`、`git preflight`、SARIF PR 审查与 CI |
| **`cli_aliases`** | CLI 参数中的 `alias=`、`visible_alias=`、`short_alias=` | **`0`** | 阻断合入；仅保留唯一规范参数 |
| **`unregistered_brand_refs`** | 遗留旧品牌标识符（`UNREGISTERED_BRAND_PATTERNS`） | **`0`** | 阻断构建；统一使用 `Maint` 命名空间 |
| **`unregistered_drive_proxy_keys`** | 硬编码特定盘符容量键与耦合特定代理厂商的状态键 | **`0`** | 阻断合入；统一泛化为 `proxy_*` 与卷结构 |
| **`unregistered_storage_shims`** | 已退役 CLI 标志与遗留存储桥接兼容键 | **`0`** | 阻断合入；统一使用 `memory_bridge`、`--format`、`--home`、`audit` |
| **`dual_read_fallbacks`** | 无实证 JSON `.or_else()` 双读降级链（`T6` 门禁） | **`0`** | 除非标注有效 `// INTEROP_EXTERNAL:`，否则阻断 |
| **`unregistered_env_fallbacks`** | 无注解 `env::var().or_else()` 回退或已退役 `PCMAINT_` / `PC_MAINTENANCE_` 变量 | **`0`** | 阻断合入；统一规范 `MAINT_*` 环境变量 |
| **`unregistered_deprecated_attrs`** | 生产 Rust 代码中无日落期限的 `#[deprecated]` 属性 | **`0`** | 阻断合入；删除或登记 TTL `<= 3` 条目 |
| **`undocumented_lint_suppressions`** | 高风险 `#[allow(...)]`（`unwrap_used`/`expect_used`/`panic`/`dead_code`/`deprecated`/安全 Lint）缺少 `// ALLOW_REASON:` | **`0`** | 阻断合入；消除抑制或补充不变式说明 |
| **`eager_regex_compilations`** | 生产代码脱离 `OnceLock` / `static_regex!` 编译字面量 `Regex::new("...")` | **`0`** | 阻断合入；提取至静态惰性正则缓存 |
| **`invalid_interop_annotations`** | `// INTEROP_EXTERNAL:` 理由不足 12 字符或使用 `temp`/`todo`/`hack` 敷衍 | **`0`** | 阻断合入；补充明确上游厂商格式说明 |
| **`architecture_isolation_violations`** | Crate 依赖/纯洁度越界（`ProdSourcePurity`、`OsBoundaryPurity`、分层 Crate DAG、`maintd-user`/`maintd-sys` 特性隔离）、未消耗 `GovernancePermit` 或壳进程拉起 | **`0`** | 阻断 `cargo test`、`compat gate` 与 CI |
| **`module_size_and_repo_hygiene`** | `ModuleSizeGate`（受管目录单文件 `<= 450` 行、零无条件 `#[allow(dead_code)]`）、`KANI_HARNESS_UNWIND_MISSING`、`KANI_SHARD_UNREGISTERED`、`DEAD_CONFIG_GLOB`（含 `typos.toml` 路径校验）、`VAGUE_MODULE_OR_FILE`、`NON_RUST_ASSET_IN_SRC` | **`0`** | 阻断 `compat gate`、`compat diff` 与 CI |
| **`registered_migrator_hits` & `expired_entries`** | 活跃迁移桥接、`TTL > 3`、悬空路径或到期/空壳条目 | **`0`** | 禁止发版，强制物理移除 |

### 迁移许可与退出条件

临时条目使用唯一的 `COMPAT-` ID，后缀由连字符分隔的 ASCII 大写字母或数字组成。登记仓库内以正斜杠分隔的相对文件路径、非空单行模式、正数命中上限、替代方案与清理步骤。

`registry.rs` 只在 `introduced_ver <= current_ver < sunset_ver` 时按类别、文件和模式精确授权。旧品牌、旧字段、存储兼容函数和完整的单行弃用属性均单独匹配。无效、重复 ID 或过期的条目不授予许可。

每个条目每行最多记一次命中。到期仍有命中时删除剩余引用，零命中时删除登记。局部检查只能统计所选文件，退出前需跑全仓门禁。当前注册表为空，全局预算仍为零。

Rust 双读豁免只认实际行注释中的 `// INTEROP_EXTERNAL:`。字符串或块注释中的标记无效。作用范围为当行及后续 10 行，遇到无效说明立即失效。迁移登记不能替代外部协议说明。

---

## 3. 四步强制迁删流程

1. **剥离内部兼容壳**：内部契约不再保留 JSON/SQLite 双读退化，直接更新规范结构体与 `.local.json` 覆盖层。
2. **统一切换规范命名**：对齐 CLI 标志、根目录 `.mcp.json*` 服务名（`"maint"`）、规则 ID（`session.*` / `gateway.*`）、`SecurityGovernanceProfile`（`schemaVersion = 5`）、`maint.control.gov.*.v5`、严格无状态 `MCP 2026-07-28`、Draft 2020-12 `8` 目标配置体系（`maint config migrate` 已于 `v5.3.0` 移除）与分包构建档案至现行 `v5.x` 契约。
3. **跨层等价校验**：运行 `ssot_drift`、`cargo test --workspace`、`maint-dev bench --sandbox-only` 与 `maint docs-verify`。
4. **物理清理与锁死**：删除过时路径，并确认 `maint-dev compat gate --format json` 返回 `ok: true` 且违例数为 `0`。

---

## 4. 常用治理命令

```powershell
# 查看 COMPAT_REGISTRY 台账、已校验 INTEROP_EXTERNAL 边界及 ALLOW_REASON 抑制清单
.\target\release-dev\maint-dev.exe compat inventory --format json

# 按 v5.0.0-strict-governance 上限执行全仓扫描并输出 SARIF/Markdown 报告
.\target\release-dev\maint-dev.exe compat gate --sarif target/compat.sarif --format md

# 仅针对相对 origin/main 的增量修改执行兼容与架构隔离审查
.\target\release-dev\maint-dev.exe compat diff --base origin/main --format md

# 运行自动化 Diff 风险分级、AST 规则与基线审查（支持输出 SARIF 2.1.0）
.\target\release-dev\maint-dev.exe review --base origin/main --sarif target/review.sarif --format md
```
