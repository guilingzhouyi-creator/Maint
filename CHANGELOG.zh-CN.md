# 更新日志（Changelog）

> [English Changelog](CHANGELOG.md) · [简体中文更新日志](CHANGELOG.zh-CN.md) · [项目主页 (中文)](README.zh-CN.md) · [README (EN)](README.md)

本文件以面向终端用户与开发者的清晰可读结构，完整记录 **Maint** *(前身 `pc-maintenance-rs`)* 自 `v0.1.0` 起全部版本的**新增能力（Added）、安全与协议加固（Security）、问题修复（Fixed）、性能优化（Performance）、架构与变更（Changed）以及文档完善（Documentation）**。完整 Git Diff 与基准指标档案另见 [`docs/releases/`](docs/releases/)。

## [Unreleased]

## [2.6.0] - 2026-12-12

### 新增能力（Added）
- **零依赖纯 Rust 时间引擎与 Fuzz 目标（`maint-core`、`fuzz/`）**：
  - 新增零外部依赖的 UTC 与公历时间模块 `maint_core::utc_time`（`UtcTimestamp`、`TimeDelta`、`CivilDate`、`CivilDateTime`、`OffsetDateTime`、`Weekday`、`parse_rfc3339`、`format_local_rfc3339_from_civil`），并在 `fuzz/Cargo.toml` 注册 `fuzz_utc_time` 目标。
- **静态 PE 测试残留扫描与 SSOT/AST 门禁（`maint-win32`、`maint-ops`、`maint-dev`、`.ast-grep/rules/`）**：
  - 在 `pe_audit.rs` 新增静态 PE 拆分字节扫描 `inspect_prod_pe_markers` / `verify_prod_pe_hygiene` 并接入 `maint deploy` 与 `maint verify-prod`，阻断测试/沙盒/Mock 符号渗入生产制品。
  - 新增 5 条 `.ast-grep/rules/*.yml` 架构规则与 `compat` `T13`（`SSOT_CONSTANT_BYPASS`）门禁，禁止绕过 `maint_core::config::catalog` 与 `maint_win32::constants`。

- **workspace,mcp,security**: separate prod/test boundaries, replace chrono with utc_time, and align Open Bus SSE (`7c3fbfd`)

### 安全与协议加固（Security）
- **全工作区清零 `chrono` / `parking_lot` 并清除 `RUSTSEC-2026-0543` 忽略（`Cargo.toml`、`Cargo.lock`、`deny.toml`、`.cargo/audit.toml`、`osv-scanner.toml`、`.github/workflows/ci.yml`、`justfile`）**：
  - 9 个 Workspace Crate 全部迁移脱离 `chrono 0.4` 与 `parking_lot`，`Cargo.lock` 依赖缩减至 `93` 个；清空所有 `"RUSTSEC-2026-0543"` 漏洞忽略项，并在 CI、`justfile` 与 `maint-dev git` 锁死传递依赖隔离检查。

### 问题修复（Fixed）
- **MCP 与 Open Bus 契约对齐及流式推送升级（`maint-analytics`、`maint-ops`、`maint-cli`、`maint-core`）**：
  - 将 Open Bus `POST /mcp`（`Accept: text/event-stream`）升级为真正的 `Transfer-Encoding: chunked` SSE 流式响应（`event: progress` + `event: message`）。
  - 修复 `maint_extensions("companion_logs")` 只读白名单缺失，对齐 Stdio 与 Open Bus 的 `maint_observe(action="audit")` `cachedOnly` 语义，补齐 `McpStdioProgressSink` 的 `total` 进度字段与 `ExecutionContext` 取消检测，并新增 `maint://telemetry/otlp-logs` 处理。

- **win32**: XOR-encode PE test markers to prevent LTO string-fusion self-match (`ac8d55b`)
- **ci**: pass --edges normal to cargo tree isolation checks (`03dc863`)

### 架构与变更（Changed）
- **生产域与测试/沙盒边界彻底解耦及遥测查询去重（`maint-core`、`maint-analytics`、`maint-ops`、`maint-cli`、`maint-dev`、`maintd-user`）**：
  - 将发布暂存重命名为 `TempStageDir`，12 处单测迁移至 `tempfile::tempdir()`，将源码内巨石单测拆离至 `crates/maint-cli/tests/mcp_server_tests.rs` 与 `maint-analytics/src/{audit,autogc,governor}/tests.rs`，清理死 PAL/流包装并收口 `VecStreamSink` 至 `testing` 特性。
  - Stdio MCP 资源与模板统一由 `mcp_contract::canonical_open_bus_resources*` 单源投影生成，并通过 `SqlSessionLedgerProvider` 将 `handle_maint_reports` 去重收敛至 `facade::query_telemetry_report`。
- **统一配置 SSOT 常量、预检门禁对齐与守护/Win32 单测补强（`maint-core`、`maint-ops`、`maint-dev`、`maintd-user`、`maintd-sys`、`maint-win32`）**：
  - 将 `ConfigDomainSpec`、`HomePaths::catalog_overrides` 与 `config_doctor` 中的残留配置路径/文件名字符串统一收敛至 `maint_core::config::catalog` 常量（`FILE_CATALOG_OVERRIDES_JSON`、`REL_*`、`FILE_THIRD_PARTY_EXTENSIONS_JSON`）。
  - 将 `maint-dev git preflight` 与 `justfile` / `.github/workflows/ci.yml` 彻底对齐：升级至 `8` 矩阵 Clippy 与 `8` 条 `cargo tree --locked --edges normal` 依赖隔离校验，抽出共享 `should_skip_repo_scan_dir` 目录过滤表，并新增三端安全公告忽略一致性检查（`advisory-ignore-parity`）与原生 `lf-line-endings` 校验。
  - 在 `maintd-user`（`cli`、`state`、`governor_tick`、`tz_proxy_tick`）、`maintd-sys`（`cli`、`state`、`rescue`）、`maint-win32`（`pal_ports`、`services`）、`maint-core`（`config_plane`）与 `maint-dev`（`git`）补充纯沙箱单元测试。
- **workspace,dev**: unify config SSOT, align preflight gates, and boost unit coverage (`ec628ba`)

### 工程与流水线（CI & Build）
- **daemons**: expand deterministic sandbox tests for maintd-user and maintd-sys (`89c9348`)

## [2.5.0] - 2026-12-12

### 新增能力（Added）
- **74 项基准体系与 Ops/MCP 微基准套件（`benches/baseline.json`、`maint-ops`、`maint-core`、`maint-win32`、`maint-sessions`、`maint-analytics`、`maint-dev`）**：
  - 新增 `crates/maint-ops/benches/ops_mcp_hotpaths.rs`（`5` 项 MCP/配置热路径基准），并将跨工作区三层基线从 `49` 项扩展至 `74` 项（`3` 项体积 SLA、`50` 项微基准、`14` 项沙箱/CLI、`7` 项只读 LiveHost）。
  - 在 `maint-dev bench` 强制校验全部 `cargo bench` 指标已登记，将 `just clippy` 与 CI 升级为 `8` 矩阵全特性检查，将 `.ast-grep/rules/no-value-rolling-store.yml` 覆盖扩展至 `benches/**`，新增 `.ast-grep/rules/no-shell-interpreter-spawn.yml`，并收紧 `cargo tree --locked` 依赖隔离断言（`regex`、`ruzstd`、`maint-ops`）。
- **仓库与门禁忽略目录配置全面收敛（`.gitignore`、`.antigravityignore`、`.gitattributes`、`.editorconfig`、`typos.toml`、`.githooks/pre-commit`、`.github/workflows/ci.yml`、`maint-dev`）**：
  - 统一规范 Git、IDE 索引、拼写检查、Pre-commit Hook、CI 行尾脚本与 `maint-dev compat` 扫描器对覆盖率、SARIF、Cargo 计时、fuzz 产物及多端 Agent 目录的忽略策略，同时精确保留 `build/winres_embed.rs` 与 `.env.example` 等白名单路径。

### 问题修复（Fixed）
- **CI 特性幂集组合与 Fuzz 锁文件修复（`maint-analytics`、`fuzz/Cargo.lock`、`maint-dev`）**：
  - 在 `crates/maint-analytics/src/lib.rs` 为 `sessions_pipeline`（`sqlite-sessions + full-scanners`）与 `plan_engine`（`sqlite-sessions + dedup + full-scanners`）补齐联合特性门控，修复 `cargo hack check --feature-powerset --depth 2` 在部分特征组合下的编译失败。
  - 同步刷新 `fuzz/Cargo.lock`（移除过期 `ruzstd` 关联）并在 `maint-dev release` 流程接入 `fuzz/Cargo.lock` 自动离线同步。
  - 补充 `maint-dev` 中 `sarif.rs`、`git_util.rs` 与 `compat/scanners.rs` 忽略目录的单测覆盖，保障 CI 覆盖率稳定高于 52% 红线。

- **ci,pr,dev**: replace clippy-sarif fallback with stdlib SARIF emitter and boost coverage (`d28b7fc`)
  - Replace failing Windows clippy-sarif taiki-e/install-action fallback with zero-dependency Python clippy-to-SARIF 2.1.0 converter in pr-review.yml
  - Align ci.yml llvm-cov features with nextest (maint-core/testing,maint-cli/testing)
  - Add unit tests in maint-dev review.rs and audit_ledger.rs and update CHANGELOG*.md [Unreleased]

### 性能优化（Performance）
- **去单态化、零分配优化与 Crate 特性精准隔离（`maint-core`、`maint-win32`、`maint-sessions`、`maint-analytics`、`maintd-user`、`maintd-sys`）**：
  - 对 `RollingStore`（`RollingStoreOps`）、`logging::reader` 与 `walk_kernel_tree_dyn` 完成去单态化瘦身；将常量与路径模板集中收口至 `maint_core::config::catalog`，抽离共享原语 `net_url`、`NdjsonWriterSink`、`DaemonStateHeader` 与 `wait_sys_cycle`，将 `maint.exe` 与 `maintd-user.exe` 体积分别收敛至 `9.40 MB` 与 `4.29 MB`。
  - 为 `maint-win32`（`win32-admin-com`/`win32-tasks`/`win32-firewall`）、`maint-analytics`（`full-scanners`）与 `maint-sessions`（`legacy-v1-zstd`）建立独立按需特性边界。

- **workspace**: de-monomorphize hot paths, isolate features, fix cargo-hack CI, and expand 74-metric baseline (`82033e2`)

### 架构与变更（Changed）
- **PR 规范性、Dependabot 与 CI 门禁治理升级（`.github/`、`justfile`、`maint-dev`）**：
  - 修复 `.github/labeler.yml` 中 `area: docs` 反向通配误触发问题（`!CHANGELOG.md` 导致 `Cargo.toml` 等 PR 误标 `area: docs`），清理重复 `SECURITY*.md` 规则并补齐 `fuzz/**` 与 `config/governance.rs` 映射。
  - 更新 `.github/PULL_REQUEST_TEMPLATE.md`、`.github/CODEOWNERS` 与 `.github/copilot-instructions.md` 至现行 `target/release-dev`、分包构建（`just build-prod`）、`just review`/`stats` 与 `GovernanceMatrix::default_baseline()` 规范口径。
  - 加固 `.github/workflows/pr-review.yml`（补充 `fetch-depth: 0`、切换 `release-dev` 构建、内置纯 Python Clippy→SARIF 2.1.0 转换以根治 Windows `clippy-sarif` 缺 `unzip` 报错、`unsafe-review` 自动标签与 Dependabot 免噪音提醒），在 `.github/dependabot.yml` 将 `windows*` 归组并暂忽略 `>= 0.100.0` 断代升级，并在 `.github/workflows/ci.yml` 与 `just workflow-audit` 加入零依赖 `pwsh` 脚本 AST 校验及覆盖率特性对齐。
  - 抽取 `maint-dev` 共享 `sarif.rs` 与 `git_util.rs` 模块消除重复实现。

- **ci,repo,docs**: converge ignore rules, harden gates, and sync v2.5.0 docs (`ca4060c`)
- **ci,pr**: harden PR review, labeler, dependabot, and workflow pwsh AST gates (`a9e9ae3`)
  - Fix .github/labeler.yml negated !CHANGELOG glob triggering area: docs on non-doc PRs and deduplicate SECURITY*.md
  - Update PULL_REQUEST_TEMPLATE.md, CODEOWNERS, and copilot-instructions.md to target/release-dev, per-package builds, and GovernanceMatrix SSOT
  - Upgrade pr-review.yml (fetch-depth=0, release-dev maint-dev, unsafe-review label, Dependabot exemption) and issue-triage.yml crate mappings
  - Group/ignore windows* >= 0.100.0 in dependabot.yml and add pure-pwsh workflow AST validation to ci.yml and just workflow-audit

### 文档完善（Documentation）
- **双语版本与 74 项基准说明同步（`AGENTS.md`、`README*.md`、`docs/README*.md`、`docs/benchmarking*.md`）**：
  - 同步更新中英双语发行下载链接、`benches/baseline.json` `74` 项分层指标与最新剥离态 PE32+ 二进制体积基线。

## [2.4.2] - 2026-12-11

### 问题修复（Fixed）
- **无 WSL 宿主下的 UAC 计划执行修复（`maint-ops`）**：
  - 在 `uac_worker::sys_ops::compact_plan_vhdx` 解析 WSL 发行版前增加 `plan.vhdx_paths.is_empty()` 早退守卫，避免无 WSL 环境的纯净 Windows 宿主及 CI  runner 在执行无 VHDX 的 `uac-batch` / `deploy` / 单元测试时报错。
- **ops**: skip WSL resolution in compact_plan_vhdx when vhdx_paths is empty (`f0de8f9`)
  - Guard compact_plan_vhdx in uac_worker/sys_ops.rs to return early on empty vhdx_paths before calling resolve_wsl_distro
  - Add unit regression test compact_plan_vhdx_skips_wsl_resolution_when_vhdx_paths_empty and update CHANGELOG/README links for v2.4.2

## [2.4.1] - 2026-12-11

### 问题修复（Fixed）
- **CI Fuzz 编译与发版工作流语法修复（`fuzz/Cargo.toml`、`fuzz/Cargo.lock`、`.github/workflows/release.yml`、`justfile`）**：
  - 在 `fuzz/Cargo.toml` 为 `maint-sessions` 启用 `sqlite-sessions` 特性并补齐 `serde_json` 依赖（同步更新 `fuzz/Cargo.lock`），修复 Linux CI 中 `cargo check --manifest-path fuzz/Cargo.toml --bins` 缺符号/缺依赖报错。
  - 修复 `.github/workflows/release.yml` 中 PowerShell `if (...)` 条件缺失外层括号导致的 `ParserError`，并在 `just workflow-audit` 增加全量工作流 `pwsh` 语法解析校验。
- **ci,release**: fix fuzz crate deps and PowerShell syntax in release.yml (`af269cf`)
  - Enable maint-sessions sqlite-sessions feature and add serde_json in fuzz/Cargo.toml (+ sync fuzz/Cargo.lock)
  - Fix missing outer parentheses in release.yml PowerShell if condition and add pwsh AST check to just workflow-audit
  - Update CHANGELOG*.md [Unreleased] and README*.md v2.4.1 download links

## [2.4.0] - 2026-12-11

### 新增能力（Added）
- **自动化 Diff 审查与累计量化台账（`maint-dev`、`.githooks/`、`.github/workflows/pr-review.yml`、`justfile`）**：
  - 新增 `maint-dev review`（`review.rs`），支持变更风险分级、逐行 `unsafe`/`#[allow]`/`.unwrap()` 扫描、`ast-grep` 结构化检查、`compat diff`、可选变异/覆盖率联动、SARIF 2.1.0 + Markdown 报告输出及台账落盘。
  - 新增 `maint-dev stats`（`audit_ledger.rs`），汇总 `docs/releases/` 全量归档清单、`<out_dir>/dev/audit-ledger.jsonl`（`RollingStore`）历史记录、实时 `sccache` 统计、退化告警与基线自动收紧候选指标。
  - 新增 `maint-dev git preflight --verify-stamp` 与 `.git/maint-preflight-stamp.json`，使 `.githooks/pre-push` 可复用近期完整预检戳记；并在 `.githooks/pre-commit` 增加暂存区 `unsafe` / `// SAFETY:` 同步核验。

- **dev,docs**: accelerate compile/preflight, add review & stats ledger, and sync v2.4.0 docs (`6b957fe`)
  - Extend [profile.dev.package.*] opt-level=2 and consolidate 6-matrix clippy/nextest across justfile and CI
  - Add maint-dev review (risk classification, unsafe/allow audit, ast-grep, compat diff, SARIF 2.1.0) and maint-dev stats cumulative audit ledger
  - Parallelize non-Cargo preflight checks, inject CARGO_INCREMENTAL=0 for sccache, and add .git/maint-preflight-stamp.json (--verify-stamp) + pre-commit unsafe check
  - Synchronize AGENTS.md, README*.md, CONTRIBUTING*.md, CHANGELOG*.md, and all docs/*.md pairs to 9-crate v2.4.0 topology and 49-metric baseline

### 性能优化（Performance）
- **编译速度与预检流程提速（`Cargo.toml`、`justfile`、`.github/workflows/ci.yml`、`crates/maint-dev/src/git.rs`）**：
  - 将 `[profile.dev.package.*]` `opt-level = 2` 扩展至哈希、JSON 与并发热点依赖（`sha2`、`digest`、`fastcdc`、`serde`、`serde_json`、`rayon`、`crossbeam-*`、`hashbrown`、`chrono`、`itoa`、`zmij`）。
  - 将 `just clippy` 与 CI 精简为无冗余 `6` 矩阵校验，合并重复的 workspace `nextest` 套件；在 `maint-dev git preflight` 中统一注入 `CARGO_INCREMENTAL=0` 以最大化 `sccache` 命中率，并通过 `std::thread::scope` 并发执行 11 项非 Cargo 静态门禁。
  - 新增 `just test-fast`、`just review`、`just stats` 与 `just timings` 任务入口。

### 文档完善（Documentation）
- **中英双语文档中心全面对齐同步（`AGENTS.md`、`README*.md`、`CONTRIBUTING*.md`、`docs/*.md`）**：
  - 全面刷新 9-Crate 依赖拓扑（含 `maint-ops` 与独立 `maint-dev`）、CLI/MCP 六聚类总表、49 项 `benches/baseline.json` 基线指标、Win32 `DriverDatabase` / `MFT_ENUM_SLAB` 原语说明、`v1.2.0-strict-governance` 兼容门禁与 `v0.1.0 -> v2.4.0` 架构演进编年史。

## [2.3.0] - 2026-12-11

### 新增能力（Added）
- **门禁与 Hooks 对齐升级（`maint-dev`、`.githooks/`、`.ast-grep/rules/`、`justfile`）**：
  - 在 `maint-dev` 新增 `docs-verify` 子命令与 `check_workspace_crate_area_parity` 工作区覆盖校验，补充 `maint-analytics --no-default-features` 依赖隔离检查，并在变更日志/发行区域分类器补全 `maint-sessions`、`maint-ops` 与 `maint-dev`。
  - 新增 3 条 `severity: error` 结构化 AST 规则（`no-unscoped-adapter-none`、`no-value-rolling-store`、`no-hardcoded-log-rotation`），在 `ssot_drift` 增补 `safe_clean_categories_ssot_stays_consistent_with_cleanup_rules`，并同步加固 `.githooks/{commit-msg,pre-commit}` 与 `justfile` `contracts` / `isolation-audit`。

- **workspace**: close config wiring, harden gates, optimize DOD & align Rust 1.100.1 (`7afa794`)
  - Upgrade .githooks, justfile, maint-dev docs-verify/compat, and 3 error-level ast-grep rules
  - Close Policy/NetworkConfig/LoggingPolicy/CatalogOverridesDoc/ProtobufWireMapSpec execution paths and consolidate SSOT tables
  - Cache static MCP/OTLP schemas, replace untyped RollingStore<Value>, batch SQLite writes & reuse MFT_ENUM_SLAB
  - Validate under rustc 1.100.1, bump sha2 0.11 + rusqlite 0.44, drop duplicate cpufeatures v0.2.17, and sync README/CONTRIBUTING/CHANGELOG

### 性能优化（Performance）
- **热路径 DOD、零分配与批量化（`maint-core`、`maint-win32`、`maint-sessions`、`maint-analytics`、`maint-ops`）**：
  - 采用 `OnceLock` 缓存 MCP 与遥测静态 Schema，以零分配 `JsonByteCounter` 计算载荷长度；全面替换 `RollingStore<Value>` 为强类型 `PrevHistoryRow` / `DigestHistoryEntry`；消除 `subagent_gc` O(N^2) 查找、重复目录扫描与重复网关探针；启用时间窗截断趋势读取、SQLite 事务批写（`record_wof_skips_batch`、`archive.rs`）、缓冲 JSONL 导出与线程局部 `MFT_ENUM_SLAB` 复用。

- **analytics**: hoist env prefix lookup out of build_usn_dirty_zone_mask hot loop (`877ef5c`)
  - Resolve TOOLCHAIN_CACHE_ENV_KEYS lazily at most once per call and short-circuit once ZONE_BIT_DEV_DRIVE is set

### 架构与变更（Changed）
- **配置链路闭环与 SSOT 收口泛化（全工作区）**：
  - 贯通 `Policy`、`NetworkConfig`、`CatalogOverridesDoc`、`LoggingPolicy`、`RuntimePoolsCfg`、`DeployPipelineCfg`、`HttpClientPolicyCfg`、`AutoGcCfg`、`WslGovCfg`、`ProtobufWireMapSpec` 与 `ManagedResourceSpec::circuit_policy()` 的执行透传，修复 `HOST_LOCAL_POLICY_POINTERS` 指针列表与守护进程 `tz_log` 路径解析，消除无作用域 `resolve_effective_adapters_for_home(..., None)` 旁路。
  - 将 `DEFAULT_BUILD_TOOL_NAMES`、`DEFAULT_WSL_COMPUTE_WORKER_COMMS`、`DEFAULT_LZX_EST_SAVINGS_RATIO`（`0.65`）、`DEFAULT_SAFE_PROGRAM_CACHE_SUBDIRS`、`is_safe_cache_leaf_segment`、`DEFAULT_SQLITE_READONLY_TIMEOUT_MS` 与 `all_t1_safe_clean_categories` 统一收敛至核心 SSOT，清除残留代理名/内存硬编码字面量，并对齐 `README*.md` 与 `CONTRIBUTING*.md` 工具链说明。

### 工程与流水线（CI & Build）
- **工具链与依赖供应链对齐（`rustc 1.100.1`、`sha2 0.11`、`rusqlite 0.44`）**：
  - 在保持 MSRV `1.89` 约束下对齐 Rust `1.100.1` 工具链与 Clippy 门禁（修复 `redundant_clone` 并为 `maint-core`/`maint-dev`/`maint-cli` 正确继承 `repository.workspace = true`）；升级 `sha2` 至 `0.11`、`rusqlite` 至 `0.44` 并刷新 `Cargo.lock`，彻底消除依赖树中冗余 `cpufeatures v0.2.17`（同步收敛 `deny.toml` 与 CI 检查）。

## [2.2.1] - 2026-12-11

### 问题修复（Fixed）
- **生产部署发版报告校验分离（`maint-ops`）**：在 `verify-prod` 中将发版报告路径泄露检查（`contains_dev_path_leak`）与配置文件宿主机字面量检查（`contains_dev_leak`）分离，避免 `releases/v*.md` 中描述历史兼容移除的文档触发误报回滚。
- **ops**: separate dev-path check from config host-literal check in verify-prod (`2e2364f`)

## [2.2.0] - 2026-12-11

### 破坏性变更（Breaking Changes）
- **通用 CLI 网关开关切换（`maint-cli`）**：将 `--skip-magpie` 直接切换为 `--skip-gateway`（`Cmd::Distill`），并在 `maint token-ledger` 中移除 `"magpie"` / `"magpie.com"` 硬编码回退，严格从 `session_governance.gateway_interop` 激活项（`GatewayInteropProfileCfg`）或 `--csv` 解析执行入口与参数。

### 新增能力（Added）
- **workspace**: generalize defaults, locale-independent Win32 probes & HOST_PERSONAL_LEAK gate (`879fcc6`)
  - Fix dev_drive_root fallback, opt-in lfsvc TZ lookup, main_dir plumbing, nvme_temp_defer_c clamp, and resolve_wsl_distro relocation
  - Strip personal/vendor literals and duplicate catalogs across core/sessions/analytics/ops/cli/daemons; add native DriverDatabase, SetupAPI disk, ICU TZ, GeoID, and Lxss VHDX probes
  - Hard-switch --skip-magpie to --skip-gateway, enforce HOST_PERSONAL_LEAK in compat gate, and update [Unreleased] changelogs

### 问题修复（Fixed）
- **能力探测边界与配置生效链路修复（`maint-core`、`maint-win32`、`maint-analytics`、`maint-ops`）**：
  - 移除 `maint capabilities` 中将非系统盘静默回退为 `dev_drive_root` 的逻辑（仅采纳 `v.is_dev_drive == true` 卷）。
  - 新增显式开关 `network.profile.enable_location_service_for_tz`（默认 `false`），按需控制是否启用定位服务 `lfsvc` / `LocationConsent`。
  - 贯通 `main_dir` 至 AutoGC（`LzxPolicyMatcher`、`scan_dormant_tools`）、Runtime Governor（`ProtectedProcSet`、`ws_trim`、`EcoQoS`）与 Context Telemetry，接入 `SCCACHE_DIR`/`GRADLE_USER_HOME` 与 `sparse_punch_extensions`，取消 NVMe 温度阈值 `max(65)` 硬夹持，并将 `resolve_wsl_distro` 下沉至 `maint-win32` 修复 VHDX `auto` 发行版解析。

### 架构与变更（Changed）
- **全仓库去硬编码泛化与多语言无关 Win32 探测（全 9 Crate）**：
  - 清除生产源码与默认配置中的个人宿主机路径、私有插件/工具字面量、游戏/求解器白名单与冗余静态表，统一收敛至配置驱动策略（`ContextGovCfg`、`InferenceGovCfg`、`WslGovCfg`、`AutoGcCfg`、`CleanBehaviorCfg`、`CatalogOverridesDoc`、`ExternalReadOnlySourceSpec`、`DISALLOWED_SHELL_EXECUTABLES`、`default_safe_clean_categories`）及通用 `PluginDriftItem`/`MonitoredPluginsDrift` 上下文遥测模型。
  - 将 `sys_store_audit.rs` 的 `pnputil.exe` 中英文文本抓取替换为原生 `DriverDatabase` 注册表 + `oem*.inf` 解析，落地 SetupAPI 动态物理盘枚举（`discover_physical_drive_indices`）、`icu.dll` 优先时区映射、`EnumSystemGeoID`/`GetGeoInfoW` 国家/地区查询及 HKCU `Lxss\*\BasePath` 自定义 WSL2 VHDX 发现。
  - 将 `wsl_audit.sh` 改造为 `MAINT_WSL_*` 参数注入，补全 `HOST_LOCAL_POLICY_POINTERS`，接通守护进程 `companion_worker_pool_size`、`LoggingPolicy` 异步日志环参数与 `cascade_node_options`/`cascade_curlrc_files`，并在 `maint-dev compat gate` 新增 `HOST_PERSONAL_LEAK` 防退化扫描规则。

## [2.1.0] - 2026-12-11

### 新增能力（Added）
- **统一运行上下文、协作式取消与跨协议真源互通（`maint-core`、`maint-win32`、`maint-sessions`、`maint-analytics`、`maint-ops`、`maint-cli`）**：
  - 引入 OS 无关 `ExecutionContext`、`MaintError::Cancelled` 与单一真源路由/事件/工具表（`OPEN_BUS_ROUTES`、`OPEN_BUS_CLOUD_EVENT_TYPES`、`project_mcp_tools`），全面贯通 CLI、Open Bus HTTP/SSE/Named Pipe 与 Stdio MCP 2.0。
  - 落地 Stdio MCP 读写并发分离（支持 `notifications/cancelled` 取消信号与实时 `notifications/progress` 推送）、Open Bus `/mcp` 安全与脱敏流式帧修复、`traceparent`/`X-Trace-Id` -> `TraceScope` 链路传播、8 槽并发 Named Pipe 监听池、守护进程目录监听修复、只读 `maint-analytics::facade` 及 `protocol_interop_e2e`/`compat_gate` 集成测试。

- **workspace,core,win32,sessions,analytics,ops,cli,dev**: decouple 9-crate DAG, unify ExecutionContext & normalize layout (`21d466f`)
  - Extract crates/maint-ops and standalone dev tooling crate crates/maint-dev (strip dev-ops from maint-core/maint-cli)
  - Introduce OS-agnostic ExecutionContext, MaintError::Cancelled, OPEN_BUS_ROUTES/OPEN_BUS_CLOUD_EVENT_TYPES SSOT, concurrent Stdio MCP cancel+progress, 8-slot Named Pipe pool, and protocol_interop_e2e
  - Relocate build/winres_embed.rs, archive docs/releases/v{0,1,2}.x/, deduplicate round_n to maint_core::math, strip redundant win_/sessions_ prefixes, split oversized logging/policy/autogc modules, and sync .ast-grep, compat, hooks, justfile, and CI

### 架构与变更（Changed）
- **9-Crate 严格有向无环分层解耦（`maint-ops` 与 `maint-dev`）**：抽离变更、部署、UAC 与 MCP 控制台后端至独立库 crate `crates/maint-ops`，并将非生产发版/基准/兼容门禁工具链从 `maint-core`/`maint-cli` 彻底剥离至独立二进制 crate `crates/maint-dev`（`maint-dev.exe`）。
- **目录结构、前缀与巨石文件归一化**：归位 `build/winres_embed.rs`、按主版本归档 `docs/releases/v{0,1,2}.x/`、收敛 `round_n` 至 `maint_core::math`、去除冗余 `win_`（`tasks.rs`）与 `sessions_`（`antigravity`、`archive.rs`、`catalog`、`core`、`other`）前缀，并拆分 `logging`（`rotation.rs`/`reader.rs`）、`policy`（`task_catalog_cfg.rs`/`companion_cfg.rs`）及 `autogc`（`dormant_scan.rs`）大文件。

### 文档完善（Documentation）
- **changelog**: update Unreleased notes for 9-crate interop release (`715785b`)

### 工程与流水线（CI & Build）
- **9-Crate 门禁、AST 规则、Hooks 与 CI 对齐**：同步 `compat` 隔离门禁（`T11b`/`T12` 与 `Cargo.toml` 依赖矩阵）、`.ast-grep/rules/`、`.githooks/{pre-commit,pre-push}`、`justfile`、`.github/workflows/`、`AGENTS.md` 与 `CONTRIBUTING*.md`（`compat gate` 351 文件 `0` 违规）。

## [2.0.0] - 2026-12-11

### 破坏性变更（Breaking Changes）
- **workspace**: strip legacy v1.3 compat, replace clap/zstd-sys/daemon regex, expand DOD, and converge MCP to 6 clusters (`1a7d785`)

### 新增能力（Added）
- **统一 NDJSON 逐帧流式输出（`--stream` / `maint.stream.v1`）与 Open Bus 标准 API（`maint-core`、`maint-win32`、`maint-analytics`、`maint-cli`）**：
  - 在 `maint_core::stream` 提取 OS 无关流式契约（`NdjsonFrameV1`、`StreamFrameKind`、`StreamSink`、带节流刷写/取消检测/自动脱敏的 `NdjsonWriterSink`、`NoopStreamSink` 与 `VecStreamSink`），并在扫描核内部落地实时逐帧下沉（`run_audit_with_sink`、`run_auto_gc_with_sink`、`run_dedup_with_sink`），全面接入 CLI 全局 `--stream`（`audit`、`plan`、`autogc`、`dedup` 与 `report logs`）。
  - 升级 Open Telemetry 总线（`push_bus/http_router.rs`、`sse.rs`、`mod.rs`）与 `TelemetryPipeListener`（`maint-win32::sync`）：新增 `GET /v1/telemetry/openapi.json`（OpenAPI 3.1.0）、分块 NDJSON 与游标分页路由 `GET /v1/streams/logs` 与 `GET /v1/streams/audit-history`、2 秒 TTL 单飞合并缓存（`snapshot_cache`）、OpenMetrics 总线计数、回环 `Host` DNS 重绑定防御（`403 Forbidden`）、非阻塞双工 Named Pipe 控制命令通道（`maint.pipe.ctrl.v1` `ping`/`subscribe` 订阅过滤且向下兼容只读客户端）、统一 `MaintErrorEnvelope` 脱敏错误信封，以及 SSE 序列断裂显式告警事件 `dev.maint.telemetry.overrun.v1`。

- **win32,analytics,cli**: stream live scanner frames & duplex pipe (`ce169b2`)
- **analytics,cli,daemons**: add --stream, Open Bus & MCP 6-cluster (`2c93dc2`)
- **core**: add stream NDJSON contract & 6-cluster MCP SSOT (`eb659e2`)

### 性能优化（Performance）
- **core,win32,sessions,analytics,cli,daemons**：为 `maint-analytics` 拆分 `full-scanners` 默认特性（使 `maintd-user.exe` 编译期剥离 `audit`/`audit_findings`/`clean`）；消除工作区 `serde_json::to_vec`/`to_writer(&mut Vec<u8>)`/`PrettyFormatter` 与配置 `from_value` 重复泛型单态化；Open Bus `/v1/telemetry/{discovery,openapi.json,schema}` 改用零中间 `Value` 直出；并发化 `probe_capabilities`；拓展 DOD 与单遍强类型反序列化至关键热路径（`nt_walk` `HotspotSoA`、`context_telemetry`、`maint-sessions` 零分配 borrow 结构体 + `ExtractedText` Visitor + 合并扫盘、`telemetry_digest/aggregator` 单遍标量统计与 `[f64; 26]` 定长盘符数组、`audit_findings` FNV-1a 64-bit 缓存键与 `ZoneBuckets`、`logs/` 倒序字节扫描 `read_tail_lines` + `partition_point` 尖峰关联 + 单遍 `distill.rs`、`RollingStore` 与 `benches/baseline.json` 棘轮收紧）。
- **analytics,core,sessions,cli**: split full-scanners & trim serde bloat (`2f2bfb3`)
- **win32,sessions,analytics**: expand DOD UTF-16, arena & SoA paths (`273f539`)

### 架构与加固（Changed & Hardened）
- **ci,hooks,compat,toolchain**：修复 `release.yml` SBOM Python 脚本语法错误；补齐 CI `cargo tree -d --depth 0` 重复 crate、40 位 Action SHA 固定校验、`fuzz/Cargo.toml` 编译检查与 LF 行尾校验；将 `deny.toml` 升级为 `multiple-versions = "deny"` 并为 `dependabot.yml` 增加 7 天供应链冷却期；新增 `sgconfig.yml` + `.ast-grep/rules/` Rust 结构化 AST 规则、`.config/mutants.toml` 变异测试配置、确定性 fuzz 种子回放单元测试（`maint-core`、`maint-sessions`）、7 项严格 Clippy 工作区门禁、fail-closed `.githooks/pre-commit`，并在宿主机与 `maint-dev git preflight` 打通 `actionlint` / `zizmor` / `ast-grep` / `cargo-audit` 1:1 校验。
- **core,win32,sessions,analytics,cli,daemons**：消除全部 22 处 `#[allow(clippy::too_many_arguments)]` 与 `#[allow(unused_mut)]`，收口为强类型参数/上下文结构体；将 `maint-analytics` 有界 Rayon 池从 `maint-sessions` 解耦（`sqlite-sessions` 可选依赖）并将 `maint-sessions` 纳入 `maintd-user` 依赖隔离禁令。
- **MCP 6 大正交聚类物理收敛与双端统一内核（`maint-core`、`maint-analytics`、`maint-cli`）**：
  - 将原 13 个 `maint_*` 工具彻底物理收口为 6 个正交聚类工具（`maint_observe`、`maint_telemetry`、`maint_remediate`、`maint_storage_policy`、`maint_control_plane`、`maint_extensions`），删除冗余 `schemas_output.rs`，移除旧 `maint_zones` 探针与 `maint_net_config.tz_probe`（统一归位 `maint_observe(inspect)`），并在 `McpBackendEngine` + `dispatch_mcp_jsonrpc` 统一 stdio `maint mcp-serve` 与 Open Bus `POST /mcp`（支持 `tools/list` 按 `cluster`/`compact` 渐进式裁剪、`prompts/*`、`resources/templates/list`、`logging/setLevel`、`Accept: text/event-stream`、表驱动 `ACTION_REQ_RULES`、`validate_reports_kind_section`、`canonical_tool_output_schema`、`maint://protocol/catalog`、`1 MiB` stdio 行上限、`1.5 MiB` `structuredContent` 截断与全链路脱敏 `MaintErrorEnvelope`）。
- **v2.0 兼容层永久净空与二进制极限减脂（`maint-core`、`maint-win32`、`maint-sessions`、`maint-analytics`、`maint-cli`、`maintd-user`、`maintd-sys`）**：
  - 永久移除 v1.3 迁移引擎（`ops_config_migrate.rs`、`maint config migrate`、部署自动迁移钩子、独立 `ports.json`/`dns-doh-config.json` 兼容分支、死配置缓存 `GLOBAL_*_CACHE` 与旧 `HomePaths` 辅助），并将双套 `companion` 状态机收敛至 `LifecycleReconciler`（`ManagedSlotState::evaluate_step`）。
  - 以零依赖表驱动状态机（`cli_parser.rs`）彻底替换 `clap`/`clap_derive`，以纯 Rust `flate2`/`zlib-rs`（`MAINTPK2`）+ `ruzstd`（只读兼容 v1 Zstd 包与 `.jsonl.zst`）彻底移除 C 依赖 `zstd-sys`；引入 `regex-rules` 特性开关将 `regex` 从 `maintd-user.exe` 与 `maintd-sys.exe` 彻底剥离并重写静态字节/`AhoCorasick` 扫描器，同时剔除 `regex/unicode-case`。

- **core,analytics,cli**: unify MCP 6-cluster engine & progressive list (`96553c9`)

### 文档完善（Documentation）
- sync 6-cluster MCP contracts, v2.0 config architecture, and Unreleased changelog (`970ed96`)
- **changelog,contracts**: sync streaming, duplex pipe & MCP docs (`e019774`)
- **changelog,contracts**: sync Unreleased notes & telemetry docs (`8ec182a`)

### 工程与流水线（CI & Build）
- **gates,ci,hooks**: enforce deny, AST rules, mutants & preflight (`2b43f9f`)

## [1.4.0] - 2026-12-10

### 新增能力（Added）
- **4+1 统一配置收口与 8 域控制平面（`maint-core`、`maint-cli`、`maintd-user`、`maintd-sys`）**：
  - 将历史 9 文件管理员配置收口为 4 个管理员核心文件（`policy(.local).json`、`network(.local).json`、`logging-policy(.local).json`、`catalog-overrides.local.json`）加用户态 `third-party-extensions.json`，新增 `ConfigPlanePool`、`CatalogOverridesDoc` 与无损升级命令 `maint config migrate`。
  - 在 `maint config`、MCP `maint_config`、Open Bus `/v1/config/domains` 及 `maint://config/domains` 上打通 `--domain` / `domains` 逻辑域路由与 `doctor` 自动 UAC 兜底修补。
- **第三方通用生命周期编排引擎与跨域依赖 DAG（`maint-core::lifecycle`、`maintd-user`、`maintd-sys`）**：
  - 新增 OS 无关 `CircuitBreaker` + `BackoffSchedule`、带环路与同 ID 跨类型（`companion:` / `task:` / `net:`）隔离校验的 `DependencyDag`、三阶段 `ProbeSpec` / `ProbeRunner`（`Startup` / `Readiness` / `Liveness`），以及基于 `(spec_generation, observed_generation)` 代际收敛的水平触发 `ManagedSlotState` + `ManagedResourceSpec`。
  - 将 `maintd-user` 伴生/任务循环与 `maintd-sys` `ProxyBridge` 退避全面收敛至统一熔断状态机与代际追踪，且通过 `ProcessIsolationCfg.kill_on_daemon_exit = false` 确保热部署期间 `qq-agent-stack` 不断流。
- **Win32 Job Object 进程隔离与事件驱动 `NativeDirWatcher`（`maint-win32`）**：
  - 新增 `Win32JobGuard`（Job Object + IOCP 账务与 `execution_timeout_sec` 超时整树清理）、有界线程池 `CompanionWorkerPool`、`exec_companion_command_isolated`（`CompanionExecOpts`）、`Win32ProbeRunner` 以及基于重叠 I/O `ReadDirectoryChangesW` + `CancelIoEx` 的 `NativeDirWatcher`，取代空转 3 秒全量目录遍历。
- **声明式网络栈 2.0、阴影冲突诊断与有界 LKG 环（`maint-core::network_stacks`、`maint-cli`、MCP、Open Bus）**：
  - 引入 `CidrRadixSet`、`DomainSuffixTrie`、`PortRangeSet` 与规则阴影冲突分析（`analyze_compiled_rule_shadows`），新增 `NetworkEnvCaseMode`（`DualCase` / `UppercaseOnly` / `Preserve`）、伴生环境变量预解析缓存、规则级 `diff_pb_profiles` 与 SHA-256 自校检 `LkgCompileRing`（`state\network-lkg-ring\`，支持已同步态无损初始化第 1 代基线）。
  - 新增 CLI `maint companion topology`、`maint companion circuit-reset`、`maint net-stacks diff`、`maint net-stacks rollback --gen <N>`，MCP `maint_extensions`（`topology` / `circuit_reset`）、`maint_net_config`（`compile_diagnostics` / `lkg_history` / `diff_stacks` / `rollback_lkg_gen`）、资源 `maint://extensions/topology`，以及无头 Open Bus 端点 `/v1/extensions/topology` 与 `/v1/network/compiled`。
- **core,win32,analytics,cli,daemons,docs**: consolidate 4+1 config plane and generalize lifecycle & network-stack orchestration (`f0809de`)

### 性能优化（Performance）
- **cli,analytics,build**: trim maint.exe release binary size below 10.5MB SLA (`f36adb7`)

## [1.3.0] - 2026-12-10

### 新增能力（Added）
- **自适应多层级磁盘热点下钻与 `$MFT` 任意深度叶名检索（`maint-win32`、`maint-analytics`、`maint-core`）**：
  - 在 `filesystem_ntfs/nt_walk.rs` 新增单遍并发内核聚合引擎 `probe_dir_hotspot_tree` 与 `select_adaptive_hotspot_nodes`（关闭 `NEEDS_PARENT_DIR` 零 `PathBuf` 解码、64 分片硬链接 `FileId` 去重、全深度向上汇总，深层体积零遗漏）。
  - 新增 `discover_dev_hotspots`（`autogc/scanners.rs`），重构 `scan_blind_spot_dirs`（`audit_findings.rs`）打破此前整目录跳过 `Microsoft` / `Google` / `Programs` 等大厂商容器的盲区，精准下钻定位 2~8 层真实膨胀缓存子目录；升级 `find_safe_program_cache_subdir`（`probe_engine.rs`）支持多层级热点回退探测，并扩展 `scan_dormant_tools` 穿透大厂商与工具容器。
  - 在 `AutoGcCfg` 与 `GitGcCfg` 新增可配置探测深度控制项（`project_discovery_max_depth = 12`、`git_gc.max_discovery_depth = 12`、`git_gc.scan_nested_repos = true`、`cold_asset_max_depth = 16`、`hotspot_drilldown_depth = 8`），并在 `MftArenaIndex`（`usn_journal.rs`）新增 $O(N)$ 任意深度叶名索引方法 `find_paths_by_leaf_names`。

- **win32,analytics,core,docs**: add adaptive multi-level hotspot probes, deep recursion hardening, and v1.3.0 docs (`adf6ced`)

### 架构调整与问题修复（Changed & Fixed）
- **极深递归安全、Cargo 桶任意深度探测与 `>260` 字符超长路径加固（`maint-core`、`maint-win32`、`maint-analytics`）**：
  - 为 `KernelEntryRef` 直接透传零分配 `depth` 字段；修复 `walk_kernel_tree_with` 与 `collect_cold_wof_and_sparse` 传入 `workers == 0` 退化单线程的缺陷；通过 `symlink_metadata_long_safe` 与显式 `\\?\` 扩展路径加固入口 `root` 与 `find_dangling_reparse_points`（改用原生 NT 目录扫描 + 词法相对链接解析）。
  - 将 `remove_dir_tree_clearing_readonly`、`collect_pdb_files_in` 与 `dir_logical_size_pal` 从纯函数递归彻底重构为带 512/256 层防环上限的**显式迭代栈**，消除极端深层树栈溢出风险。
  - 抽取统一 `discover_cargo_build_buckets`（支持 `1..=6` 层与交叉编译 `<target-triple>` 目录）取代 3 处重复 2 层硬编码；将 `match_root_from_dep_files` 扩展至全自定义 Cargo Profile、Kondo 工作区标记前缀扫描放宽至 `32 KiB`；将 `B5` 失效 `.venv` 探针（`collect_dev_stale_venvs`）升级为多层核内遍历，同步放宽 `A6`（4 层）、`clean_a8_updaters`、`clean_a12_dumps_and_agy`（3 层日志）、`.git` 内部遍历（12 层）与 `audit/docs`（4 层）。
- **规则引擎并行核快路径（`maint-analytics`）**：
  - 在 `HostRuleEvaluator` 中为 `AgedLogsAndBackups` 与 `GlobFiles` 接入直连 `walk_kernel_tree_with` 的并发筛选路径（免除每文件 WOF IOCTL 放大与中间 `DirEntryMeta` 堆分配），并将多目标目录体积汇总改为 Rayon 并行统计、将冷资产 `is_file_locked` 校验后置过滤。
- **autogc**: prevent cross-volume USN cache blindspot and TTL doubling on ReFS dev drives (`6d29ea7`)
- **compat,ci**: harden compat AST/isolation gates, PE/prod checks, and release workflows (`5db023e`)
- **ci**: drop --no-dev-deps from locked cargo-hack check and gate read_live_telemetry_binding (`5834416`)
- **ci**: resolve remaining typos word-split hits and fix overlaid typo (`91ec92e`)
- **ci**: exempt code identifiers in typos and add maint-sessions microbenchmarks (`79d594a`)
- **ci**: scope file URI literal check away from Rust unit tests (`bf0861d`)

### 性能优化（Performance）
- **bench,docs**: upgrade 5-tier gradient SLA engine, 49-metric coverage, and anti-relaxation lock (`835cc59`)
- **win32,core,sessions,analytics,daemons**: optimize kernel probes, event loops, IO, and SQLite (`9c39871`)

### 架构与变更（Changed）
- **core,win32,sessions,analytics,cli,daemons**: remove dead wrappers, deduplicate helpers, and isolate test/dev-ops code (`b016a38`)

### 工程与流水线（CI & Build）
- **gates,lint**: enforce 9 new clippy lints, baseline lock, and full preflight/pre-push parity (`f94b16e`)
- **gates**: fix actionlint installer, fuzz target, release SBOM, and compat AST depth (`5fb7c64`)
- **gates**: enforce Clippy perf/safety lints, MSRV 1.89, cargo-hack, machete, typos, and actionlint (`4bb2421`)
  - Enable workspace redundant_clone, mem_forget, manual_let_else, await_holding_lock, zero_sized_map_values, large_types_passed_by_value, match_same_arms, inefficient_to_string, rc_mutex, and unused_import_braces = deny and fix all existing sites
  - Enforce [lints] workspace = true, package workspace inheritance, and zero default testing/dev-ops feature leaks in compat scanners
  - Add typos.toml, nextest CI JUnit/leak profile, cargo-machete in preflight/hooks/justfile, and CI jobs for typos, actionlint, MSRV 1.89 check, and cargo-hack feature powerset

## [1.2.0] - 2026-12-09

### 新增能力（Added）
- **全面对齐 MCP `2025-11-25` 与 Open Bus Streamable HTTP `/mcp`（`maint-analytics`、`maint-cli`）**：
  - 为 stdio MCP 全部 **13/13** 个工具补齐 Draft 2020-12 `outputSchema`（`schemas_output.rs`），按规范在审计/报告结果附带轻量 `ResourceLink`（含 `annotations.priority` 与 `lastModified`），在 `maint_reports` 上线严格的 `kind × section` 二维契约校验，新增陈旧二进制热升级检测（`serverInfo._meta.binaryStale` 与 `maint_inspect(daemons)`），并将资源模板描述对齐到全部 9 项配置目标。
  - 在环回 Open Telemetry 总线新增 T0 只读 **Streamable HTTP `/mcp`**（支持 `POST` / `DELETE`、`Mcp-Session-Id`、`Mcp-Protocol-Version: 2025-11-25` 及非环回 `Origin` 严格 `403 Forbidden` 拦截），并补全 `/v1/runtime/capabilities` `configsPresent` 至全部 9 配置目标 + `thirdPartyExtensions`。
- **遥测 Wire Contract 全双向 Schema 同步（`maint-analytics`）**：
  - 补全 `telemetry-v1.schema.json` 中 `domains.{diskGc,memoryCache,auditHealth,aiSessions}`、`OpenBusDiscoveryV1` 与 `LogHealthV1` 的全部 `properties` 与 `required` 字段约束，并升级为全结构递归契约单测校验。
- **高严苛仓库工具链门禁与 14 维兼容/架构隔离引擎（`maint-core`、`maint-cli`、CI）**：
  - 在工作区 `[workspace.lints.clippy]` 开启 `dbg_macro`、`missing_safety_doc` 与 `undocumented_unsafe_blocks = deny` 编译器强制检查，补齐 `clippy.toml`、`rustfmt.toml`、`.editorconfig`、`cliff.toml`、`justfile`，并将 `deny.toml` 许可证置信度提升至 `0.9` 且封禁 `openssl-sys` / `native-tls`。
  - 将兼容门禁升级拆分为 `crates/maint-core/src/compat/` 14 维全零清理引擎（纳入环境变量别名、`#[deprecated]`、`// ALLOW_REASON:` 抑制依据、`OnceLock` / `static_regex!` 正则收敛与双权限 Crate 依赖隔离校验），并新增 `maint-dev compat diff --sarif`、严格 `RUSTDOCFLAGS=-D warnings` 文档编译与 PR SARIF 行内批注流水线。

### 问题修复（Fixed）
- **内核遥测与 SQLite Token 账本数据流打通（`maint-sessions`、`maint-analytics`）**：
  - 修复 `aggregate_ai_from_sqlite`（`telemetry_digest/aggregator.rs`）误传目录句柄 `out_dir` 给 `open_ledger` 导致 `digest` 始终退化为 `0` 的缺陷，并新增零 DDL 的 `open_ledger_readonly`（`usage_ledger/ingest.rs`）消除只读遥测与 `token_ledger` 查询的 Schema 写锁开销。
  - 为无 SQLite 依赖的 `maintd-user.exe`（`sqlite-sessions` 隔离）接入 `token-analytics-latest.json` 只读缓存（`cached_token_analytics`），彻底根除后台刷新覆盖清零 AI 请求数与费用的问题。
  - 统一 `autogc` 中心日志域标识为 `DISK`，修复 `audit/report.rs` 中外部记忆体 24 小时告警簇统计漏计，为 `push-stream.jsonl` 新增跨进程互斥锁 `IPC_MUTEX_PUSH_STREAM` 保护 `maintseq` 单调性，并将日志蒸馏锁与会话蒸馏锁解耦（`IPC_MUTEX_LOG_DISTILL`）。

### 性能与日志架构（Performance & Architecture）
- **有界异步环形日志引擎与双权限旁路归口（`maint-core`、`maint-win32`、`maint-analytics`、`maintd-user`、`maintd-sys`）**：
  - 将 `maint-core::logging` 拆分为 `logging/{mod.rs, async_sink.rs, storm_guard.rs}`，在双守护进程启用 512 槽位 `AsyncLogRingSink` 后台合批落盘（消除高频热路径阻塞、多次策略 `stat` 及调用线程同步 9 级 gzip `sync_all` 卡顿），并细分 `droppedLockTimeout` / `ioErrors` / `asyncRingDropped` 计数器、LRU 风暴守卫驱逐与 `OnceLock` Trace 环境变量缓存。
  - 为 `Local\Maint_*` `NamedMutex` 统一挂载跨 IL SDDL（`DEFAULT_DUAL_IL_MUTEX_SDDL`），将 `audit.log`、`autogc` 与 `dns-guard.log` 纳入互斥脱敏轮转管理。
  - 实现 `RollingStore` O(1) 行数缓存追加与 16 KiB 尾块原地替换（`maint-core/src/store.rs`）、10 秒 stat 签名 `DIGEST_REPORT_CACHE`、O(1) 尾读 `collect_otlp_log_records`、`DistillFileCursor` 增量文件游标、`write_maint_gc_event` 零反序列化预过滤、`maintd-user` 异步后台 Digest 刷新与 `maint-geoip-bg` 探测线程以及命名管道空闲自适应退避。

## [1.1.0] - 2026-12-09

### 新增能力（Added）
- **9 目标统一配置控制面与 `config doctor` 自愈巡检（`maint-core`、`maint-cli`）**：
  - 将 `ConfigTargetKind`（`maint config` CLI 与 MCP `maint_config`）由 7 项扩展至 **9 项**，完整纳管 `network_stacks`（`<MAINT_HOME>\config\network-stacks(.local).json`）与 Medium-IL 用户态 `third_party_extensions`（`<out_dir>\config\third-party-extensions.json`，严守 High-IL 不读用户存储的安全隔离边界）。
  - 新增 `maint config doctor [--fix --approve]`（`ops_config_doctor.rs`）与 MCP `maint_config(action: "doctor")`，自动识别并安全修复 `config\` 内残余 `.bak`/同步临时文件、已废弃日志影子字段、与基线等价的冗余 `.local.json` 覆盖键、base `policy.json` 本机路径泄露、根目录遗留 `service.log` 以及 DoH/Ports 双源分叉；配合共享的高权限 `uac-batch` 回退器（`commit_high_il_file_ops`）实现锁定主目录免手动逐一提权修复。
  - 新增 `OutPaths::config_backups_dir()`（`<out_dir>\backups\config\`，上限保留 24 份快照），彻底将配置回滚备份移出 `<MAINT_HOME>\config\`。

- **config,win32,docs**: unify 9-target config plane, DoH/ports SSOT, and config doctor (`9218b67`)

### 架构与变更（Changed）
- **`ports` / `dns-doh-config` 单一真源路径收敛与热重载签名补全（`maint-core`、`maint-win32`、`maint-analytics`、`maint-cli`、`maintd-user`、`maintd-sys`）**：
  - 将运行态代理目录解析（`Policy::resolved_proxy_setup_dir[_in]`，基于 `network_profile.proxy_root`）与声明式配置真源路径（`Policy::resolved_ports_config_path[_in]`、`Policy::resolved_doh_config_path_in`）解耦，彻底移除 Win32 DoH Guard/Resolver、网络审计、`maint doh apply` 与双权限守护进程中的三路 `dns-doh-config.json` 路径猜测。
  - 扩展 `ports_file_sig` 同时追踪 `ports.json` 与 `ports.local.json` 变更，并在 `aux_configs_sig` 中补齐 `network-stacks(.local).json` 与规范 `dns-doh-config(.local).json` 监控。
  - 移除 `LoggingPolicy` 中失效/误导性影子字段 `logDir`、`reportDir`、`incidentDir` 与 `runtimeTrendMaxRows`，默认目录统一由 `OutPaths` 推导；并将 `config split-local` 升级为支持 17 项顶层与嵌套主机 Pointer 的深层抽离。

- **deps**: bump serde/serde_core/serde_derive 1.0.229 -> 1.0.230 (`9484552`)

### 文档完善（Documentation）
- 同步更新 `AGENTS.md`、`README.{md,zh-CN.md}`、`docs/README.{md,zh-CN.md}`、`docs/agent-guide.{md,zh-CN.md}`、`docs/agent-telemetry-contract.{md,zh-CN.md}`、`docs/config-driven-architecture.{md,zh-CN.md}` 及架构演进编年史 `docs/evolution-and-architecture.{md,zh-CN.md}`，补齐 9 配置控制面、`config doctor`、独立配置备份区及 `v1.1.0` 版本信息。

## [1.0.0] - 2026-12-09

### 新增能力（Added）
- **声明式第三方网络栈、进程别名隔离与 High-IL `.pbprofile` 热重载（`maint-core`、`maint-win32`、`maint-cli`、`maintd-user`、`maintd-sys`）**：
  - 新增配置驱动的 `network_stacks` 注册表（`network-stacks.json`、`network-stacks.local.json` 与 `third-party-extensions.json` 用户态扩展）、带冲突校验与 `.base`/`.lkg` 回滚快照的 `.pbprofile` 规则编译器、CLI `maint net-stacks <status|register|remove|sync|env>` 与 MCP `maint_net_config` 栈动作（`get_stacks`、`sync_stacks`、`rollback_stacks`、`register_stack`、`remove_stack`）。
  - 新增 SHA-256 校重的可执行进程别名同步（`ensure_process_aliases`，优先 NTFS 硬链接并支持跨卷原子复制）、伴生服务 `network_stack_id` 与 `CompanionSpawnEnv` 环境注入（`exec_companion_command_with_env`），以及 High-IL `maintd-sys` `.pbprofile` SHA-256 变更热重载感知（`last_profile_sha256` / `[PROFILE_RELOAD]`），同时严守高权限守护进程不读取用户可写扩展存储的安全边界。

### 架构与变更（Changed）
- **重大纯净契约里程碑：彻底退役历史兼容层并升级 `CompatGate`（工作区全量 Crate、`.mcp.json`）**：
  - 将 `DevMemorySyncCfg` 合并入 `MemoryBridgeCfg`（`memory_bridge` + `kind = "dev-memory"`），彻底移除 `dev_memory_sync` 配置回落与 `REL_MEMORY_BRIDGE` 路径垫片；统一 `"audit-only"` 为 `"audit"`，移除 `--main-dir`、`--json-only` 与 `compact_legacy` 参数；将 `ProxyCapability.clash_detected` / `DEFAULT_USER_CLASH_WARMUP_SEC` / `clash_*` 全部规范化为厂商中立 `proxy_*` 命名；统一 `.mcp.json` 服务名为 `"maint"`，并将 `agent_catalog.default.json` 规则 ID 收敛为规范 `session.*` 与 `gateway.request_archive_prune`。
  - 彻底移除 `maint-analytics` 对 `maint_sessions::*` 与 `compute_guard.rs` 的通配符重导出门面，上游消费方直接声明对 `maint_sessions` 的显式依赖；仅保留显式标注 `// INTEROP_EXTERNAL:` 的外部网关/AI 会话/GeoIP 解析逻辑。
  - 将 `maint-core::compat` 升级至 `v1.0.0-clean-contract`，新增多行 `#[serde(alias)]` 扫描（`T1`）、Clap 别名与无注解双读回落 `T6` 门禁以及根目录 `.mcp.json*` 校验（`maint-dev compat gate`）。
- **日志加锁统管、重载辅助收敛与 `maintd-sys` 模块化拆分（`maint-core`、`maint-win32`、`maint-cli`、`maintd-sys`）**：
  - 在 `maint-core::logging` 新增 `append_rotating_component_lines_locked` 并为 `append_user_log_cfg`、`append_svc_log` 与 `append_rotating_component_lines` 补齐互斥轮转保护；将重复 `NamedEvent` 热重载信号抽离为 `maint_win32::daemon_rt::signal_daemons_reload`；为 MCP `maint_maintain(distill)` 路径补齐 `IPC_MUTEX_DISTILL` 互斥锁；并将 `maintd-sys` 拆分为 `cli`、`state`、`rescue` 与 `main` 清晰子模块。

### 性能优化（Performance）
- **全域热路径系统调用、堆分配与 I/O 压缩（`maint-core`、`maint-win32`、`maint-sessions`、`maint-analytics`、`maint-cli`）**：
  - `maint-core` / `maint-win32`：`RollingStore::write_capped`/`append_raw_line_capped` 单句柄原子字节流写入、流式 `for_each_any_log_line`、栈缓冲区 `[u8; 256]` 哈希与 `redact_text_cow`、无锁 `VOLUME_SERIAL_CACHE` 与紧凑 `WalkWorkItem`、任务计划程序 COM 遍历裁剪 `\Microsoft\*`（`query_user_and_custom_tasks`）、单趟 `TCP_TABLE_OWNER_PID_LISTENER` 以及自适应 `NT_PROC_HIGH_WATER_U64S`。
  - `maint-analytics` / `maint-sessions`：`FlexOptF64Visitor` 零分配浮点解析、`Cow<'static, str>` 趋势分类与时间戳前置预过滤（`read_trend_pts_windowed`）、前置编译并缓存 `PathPrefixTrie`、整数 `FILETIME` 阈值比对、`third-party-extensions.json` mtime 缓存与 PDH 并行重叠巡检，以及 `usage_ledger` SQLite `prepare_cached` 语句复用。
- **特性剪裁、冷启动加速与零无效空转唤醒（`Cargo.toml`、`maint-analytics`、`maint-cli`、`maintd-user`、`maintd-sys`）**：
  - 按需隔离 `dedup`/`blake3` 与 `flate2`（`maintd-user.exe` 不再链接去重哈希），移除 `maintd-sys`/`maint-analytics` 冗余依赖，跳过冷启动只读命令的同步残留清扫与急切 `Policy` 克隆，为 `load_session_lifecycle_state` 与 SSE 心跳超时（`push_bus` Condvar）引入缓存与退避，将日常 `aux_configs_sig` 轮询降频至 `30s`（显式热重载事件仍瞬时唤醒），并将无主动代理守护空转休眠延长至 `>= 60s`。

### 问题修复（Fixed）
- 修复 MCP `maint_reports` 的 `"subagents"` 白名单遗漏（`handlers_ops.rs`）及 `logs/retention.rs` 归档行数统计偏差。

## [0.30.0] - 2026-12-09

### 新增能力（Added）
- **第三方应用生命周期托管、语义化保活探针与日志严格分流（`maint-core`、`maint-win32`、`maint-analytics`、`maint-cli`、`maintd-user`）**：
  - 新增 Medium-IL 非提权扩展存储 `<out_dir>\config\third-party-extensions.json`（`--user-scope` / `userScope: true`），支持 `maintd-user` 热重载与严格安全校验（仅限 `Limited` 权限、禁止命令行 Shell 包装、禁止覆盖核心 `maint_*` / `maintd-*`），并与 High-IL `maintd-sys` 完全隔离；`run_audit` 自动合并用户扩展输出完整 `managedTasksHealth` 与 `companionSummary`。
  - 在 `maint-win32::companion` 与 `maintd-user::companion_loop` 新增 HTTP/JSON 语义化存活探针（`CompanionLivenessProbeSpec`，支持环境变量/`.env` Bearer Token、JSON 指针断言、精准 `recover_command` 或回退重启与冷却退避）、按需声明式防抖源码/配置热重载监视器（`watch_reload: CompanionWatchReloadCfg` + 纯 Rust 有界目录扫描与 JSON 校验）、Maint 托管 TTL 暂停旗标（`state\companion-pause-<id>.json`、`maint companion pause|resume` 与 MCP `pause_companion|resume_companion`、以及 `expires_at`/`expiresAt`/`expiresAtUtc` TTL 过期解析），并引入单趟 `CompanionProbeContext` 内核端口/进程缓存复用及 `maintd-user` 状态快照中的 `companions` 实时状态字段。
  - 为 `ScheduledTaskTemplateSpec` 与 `CompanionSupervisorSpec` 新增 `optional`、`owner` 与 `log_component` 属性：可选第三方任务未注册或禁用时不拉低主机审计健康评分或在 `task_watch` 中产生误报风暴。
  - 实现内核核心流与第三方日志彻底分离：第三方守护及任务日志独立落盘至 `logs\companions\<stem>.log`（`ThirdPartyLogCfg` / `logging.thirdParty`），结构化事件打标 `domain = "EXT"` 与 `sourceScope = "core" | "third_party"`，并开放 `maint companion <register|remove|pause|resume|logs [--cluster-errors] [--prune-app-logs]>`、`app_log_retention`、`maint report logs --scope <all|core|third_party>`、Open Bus `?scope=` 与 MCP `maint_reports`/`maint_tasks`/`maint_extensions`（含 `companion_logs`）。
- **kernel,companion,logging**: support Medium-IL third-party lifecycle, liveness probes, watch-reload, and EXT logs (`daaf9ad`)

## [0.29.0] - 2026-12-08

### 新增能力（Added）
- **独立 `maint-sessions` 会话内核 Crate 与原生 NT/ReFS 遥测扩展（`maint-core`、`maint-win32`、`maint-sessions`、`maint-analytics`）**：
  - 将多 Agent 会话脱敏/蒸馏、`usage-ledger` SQLite 台账、AI 助手适配器、`.maintpack` 冷备归档及 SQLite 压缩工具正式拆分为独立工作区 Crate `crates/maint-sessions`（默认零 SQLite 依赖，按需启用 `sqlite-sessions` 特性），通过 `maint_sessions::pool` 共享有界 Rayon 调度池并通过 `maint_core::json_val` 复用 JSON 解析原语，同时在 `maint_analytics` 保持 100% 向后兼容的重导出路径。
  - 在 `maint_win32::memory_pdh::os_cpu` 新增原生 NT CPU 性能计数器采集（`query_cpu_perf_nt` / `NtQuerySystemInformation`）与物理内存页合并原语（`combine_physical_memory_pages`），在 `pdh_sampler` 新增原生磁盘 IOCTL 与内存采样填充（`query_disks_ioctl_into`、`fill_native_mem_quick`），并在 `maint_win32::usn_journal` 引入基于 `ReadDirectoryChangesExW` 与 `CompactName` 的扩展目录监控回落路径（`resolve_read_dir_changes_ex`）。

- **kernel,sessions,win32**: isolate winreg FFI, extract maint-sessions crate, and upgrade Win32 NT/ReFS I/O (`a319cbf`)

### 问题修复（Fixed）
- **弹性 POSIX 隔离区迁移与 `LongPathsEnabled` 注册表备份修复（`maint-win32`、`maint-analytics`）**：
  - 在 `maint_win32::filesystem_ntfs::ops` 与 `maint_analytics::plan_engine` 新增 POSIX 删除/重命名回落及锁感知弹性隔离迁移（`delete_path_posix_or_clear_readonly`、`rename_posix_or_std`、`move_to_quarantine_resilient`、`QuarantineTransferReport` + RestartManager 占用进程定位），确保遭遇局部文件锁时仍能准确记录可回滚清单。
  - 修复 `maint_win32::reg_helpers::export_hklm_subkey_backup` 未放行 `REG_FILESYSTEM_SUBKEY`（`LongPathsEnabled`）导致提权修改前 `.reg` 安全备份失败的问题。

### 性能优化（Performance）
- **无缓冲页对齐顺序去重哈希、NT 相对父句柄遍历与开发档位编译提速（`maint-win32`、`maint-analytics`、`Cargo.toml`）**：
  - 在 `maint_win32::filesystem_ntfs::wof_sparse` 新增页对齐无缓冲顺序读取器（`UnbufferedSequentialReader`：`FILE_FLAG_NO_BUFFERING` + `FILE_FLAG_SEQUENTIAL_SCAN`，256 KiB 块对齐），供 `maint_analytics::dedup` 对 `>= 1 MiB` 大文件执行 BLAKE3 哈希时绕过 OS 页缓存抖动。
  - 在 `maint_win32::filesystem_ntfs::nt_walk` 引入有界相对父目录句柄复用（`open_dir_relative_nt`、`SharedDirHandle`，上限 512 个），并在根 `Cargo.toml` `[profile.dev.package]` 为 `blake3`、`zstd`、`aho-corasick`、`memchr` 启用 `opt-level = 2`。

### 架构与变更（Changed）
- **100% OS FFI 边界收拢与超大单文件模块化治理（全工作区）**：
  - 将 `maint-cli/src/uac_worker/sys_ops.rs` 剩余 HKLM 注册表提权操作迁移至 `maint_win32::reg_helpers`（`prune_dead_hklm_uninstall_subkey`、`apply_memory_mgmt_and_hiberboot_tuning`、`enable_win32_long_paths`），彻底移除 `maint-cli`、`maintd-user`、`maintd-sys` 的直接 `winreg` 依赖。
  - 将 9 组超长源文件（`catalog.rs`、`clean_catalog.rs`、`push_bus.rs`、`autogc/runner.rs`、`sessions_pipeline/mod.rs`、`mcp_server.rs`、`handlers_config.rs`、`ops_deploy.rs`、`maintd-user/src/main.rs`）拆解为清晰子模块树，消除配置覆盖层/HTTP 响应/生命周期跳步报告构造重复，并将开发态 `maint_core::compat` 限定于 `#[cfg(any(feature = "dev-ops", test))]`。

### 文档完善（Documentation）
- synchronize full documentation library to v0.28.0 and expand domain label taxonomy (`0a4cd75`)
  - Update bilingual guide headers and architecture docs (evolution, config-driven, win32-kernel, agent-guide, benchmarking, compat-policy, contract) to v0.28.0
  - Add 6 functional domain labels (domain: open-bus, logging, mcp, storage-gc, network-tz, governance) to .github/labels.yml, labeler.yml, and issue-triage.yml

### 工程与流水线（CI & Build）
- drop retired --cleanup-legacy-shims flag from sandbox-deploy (`fcedae3`)

## [0.28.0] - 2026-12-08

### 安全与协议加固（Security）
- **Win32 路由表指针 Provenance 与供应链安全策略加固（`maint-win32`、仓库根策略）**：
  - 使用 `MaybeUninit` 输出槽位、`NonNull` RAII 释放守卫（`MibIpForwardTableGuard` -> `FreeMibTable`）及 `std::mem::offset_of!` 逐项偏移读取重写 `crates/maint-win32/src/network_win/adapters_routes.rs` 中的 `query_default_routes()`，根除 CodeQL `rust/access-invalid-pointer` 与 `[MIB_IPFORWARD_ROW2; 1]` 切片越界 UB，并补充多行合成测试。
  - 新增根目录 `osv-scanner.toml` 对齐 `.cargo/audit.toml` 与 `deny.toml` 对 `RUSTSEC-2026-0543`（`chrono` unmaintained 信息提示）的处理策略，并在 `SECURITY.md` / `SECURITY.zh-CN.md` 补全 GitHub Security Advisories 链接与 72 小时/90 天披露 SLA。

### 新增能力（Added）
- **外部 UI 标准开放总线与面向 Agent 的结构化日志（`maint-core`、`maint-analytics`、`maint-cli`、`maintd-user`）**：
  - 标准化只读开放总线端点（回环 HTTP `GET`/`OPTIONS` `/v1/telemetry/{discovery,health,snapshot,series,openmetrics,otlp-metrics,schema,asyncapi,stream}`、`/v1/runtime/{daemons,capabilities}`、`/v1/logs/health`、`/v1/reports/*`、`/metrics` OpenMetrics 1.0、`/v1/otlp/{metrics,logs}` OTLP/HTTP JSON 与当前用户 SDDL ACL 命名管道 `\\.\pipe\MaintTelemetryV1`），完善 CloudEvents v1.0 SSE 流过滤（`?types=`、`?includeSnapshot=true`、`Last-Event-ID` 断点续传）。
  - 升级 `LoggingPolicy` v4，支持按组件路由（`minLevel`/`componentLevels`）、`stormDedupSecs` 突刺折叠、锁外 `.pending -> .gz` 无阻塞轮转、`traceId`/`parentOpId`/`sigId`/`hintCmd` 诊断字段，以及 `gc/sync.rs` 的 `schema = 2` 增量字节偏移游标（`live_offsets`）。

### 性能优化（Performance）
- **零分配 `ProcessTableSoA` 与 64 字节对齐有序 `MDED05` 去重索引（`maint-win32`、`maint-analytics`）**：
  - 全工作区下线旧 AoS `WinProcessInfo`/`WinProcessName` 与冗余快照接口，统一切换至纯列式 `ProcessTableSoA`（`CompactName` 22B 内联栈字符串），`snapshot_processes_soa` 延迟降至 `2.47–4.46 ms`，剥离产物 `maint.exe` 体积缩小 `-6.5%`、`maintd-sys.exe` 缩小 `-6.6%`。
  - 退役 `MDED04` / `FastHashMap<String, _>` / JSON 边缓存，落地 64B 缓存行对齐有序 `EdgeCacheRecord`（`MDED05`）纯 BLAKE3 索引与 $O(\log N)$ 二分查找（`mded05_edge_cache_lookup`），并以单文件轮转 `logs\clean.log` 替代碎片化日志抓取。

### 架构与变更（Changed）
- **`v0.28.0` 架构纯化清理与协议面收敛（`maint-core`、`maint-win32`、`maint-analytics`、`maint-cli`）**：
  - 物理移除 `ops_migrate.rs`（`maint migrate`）、`--algo sha256`、`DoH`/`Clash` 兼容包装层、11 组 `GcLedger` 正则刮擦器、`merge_usage_ledger_sqlite`、`telemetry/{digest,curves}` 冗余路由别名及 `Full` Profile 14 个重复 MCP 工具（统一收敛至动态 `maint_inspect`）。
  - 统一中立契约键名（`agent_storage_governance`、`reclaimStalePlainLogsAfterDays`、`candidates.antigravity`），并将 `CURRENT_COMPAT_BUDGET`（`v0.28.0-architecture-pure`）全量棘轮阈值清零。

## [0.27.0] - 2026-12-08

### 新增能力（Added）
- **Adapter 配置统一 SSOT 收拢与无损台账压缩（`maint-core`、`maint-analytics`）**：
  - 将 `expand_adapter_path`、`apply_adapter_overrides`、`resolve_effective_adapters` 与 `resolve_effective_adapters_for_home` 收拢至 `maint_analytics::discovery`，并将审计、AutoGC、清理、上下文遥测（`context_telemetry`）、CLI 与 MCP 读取路径统一接入 `agent-catalog.json` + `policy.agent_adapters` 合并 SSOT，解决未覆写本地 Adapter 时 Context 遥测归零问题。
  - 新增 `SessionGovernanceCfg.ledger_retain_days`（默认 `0`，按需开启无损滚动聚合）及 `usage_ledger` `api_calls_rollups` 月聚合压缩表（`compact_api_calls_before_days`）与 `UNION ALL` 查询视图，在有界控制 `usage-ledger.sqlite` 体积的同时精确保留全量历史/模型/Agent 统计。
- **伴生服务防抖动状态机与零入侵端口探测（`maint-core`、`maint-win32`、`maintd-user`）**：
  - 为 `CompanionSupervisorSpec` 新增 `probe_mode`（`"auto" | "listen_socket" | "tcp_connect"`）、`unhealthy_threshold`（默认连续失败 `3` 次触发重启）与 `probe_interval_sec`（默认 `15s`）并纳入 `Policy::validate()` 校验。
  - 在 `probe_companion_health` 新增基于内核回环监听表的 `query_listening_port_set()` 非入侵式探测，配合 `evaluate_companion_transition` 连续失败迟滞计数，彻底消除面向 WebSocket 等伴生服务的无效 TCP 握手报错与频繁抖动重启。

- **perf,companion,telemetry**: unify adapter ssot, companion anti-flap, rollup compaction, and payload reduction (`952be85`)

### 性能优化（Performance）
- **审计报告瘦身、AutoGC 热缓存复用与锁/IO 热路径优化（`maint-win32`、`maint-analytics`、`logs`）**：
  - 新增 `summarize_agent_sessions_for_audit` 裁剪 `audit-latest.json` 中冗余的 `reclaimCandidates`、`candidates` 与 `lzxPendingPaths` 明细数组（保留汇总指标并附加 `detailReportPath` 指向明细报告，报告体积下降约 98%）。
  - 在只读 AutoGC 扫盘路径复用 `<600s` 内的 `sessions-analytics-latest.json` 快照，新增增量差分持久化 `save_parse_cache_diff_lru`（跳过未变更 `session_parse_cache` 行的全量重写）、`state/dedup-edge-cache*.{json,bin}` 有界老化淘汰、`push_bus` 阻塞 Accept 线程 + `Condvar` 等待替代 `80ms` 轮询，并消除 `query_power_and_idle_status()` 中的堆字符串分配。

### 架构与变更（Changed）
- **守护进程与 Win32 NTFS 内核模块拆解（`maint-win32`、`maintd-user`）**：
  - 将超长单文件 `crates/maint-win32/src/filesystem_ntfs.rs` 拆分为职责清晰的 `filesystem_ntfs/{mod,nt_walk,wof_sparse,ops,tests}.rs` 模块树，并将 `maintd-user` 计划任务巡检与伴生监管循环拆分为 `task_watch.rs` / `companion_loop.rs`，对外公共导出与零 Panic 门禁保持 100% 兼容。

## [0.26.0] - 2026-12-08

### 新增能力（Added）
- **通用计划任务全生命周期注册与守护监控引擎（`maint-core`、`maint-win32`、`maint-analytics`、`maint-cli`、`maintd-user`）**：
  - 升级 `maint_win32::win_tasks`（`ScheduledTaskInfo`、`TaskRunState`、`query_task`、`ensure_task_folder_and_leaf`），通过 COM Task Scheduler 2.0 原生读取任务运行状态、上次/下次运行时间、上次退出码与漏跑次数，并扩展 `MaintTaskTrigger` / `build_task_xml` 支持 `Interval` 重复触发、`Boot`、`Idle` 与 `<RestartOnFailure>` 失败重启策略。
  - 新增 `TaskHealthPolicyCfg`、`DaemonScheduleCfg.task_watch_interval_sec` 与 `ScheduledTaskTemplateSpec::validate` / `TasksCatalogCfg::validate`（涵盖 `trigger_kind`、`HH:MM:SS`、ISO-8601 Duration、`\Microsoft\` 受保护命名空间隔离与 `custom_specs` 去重），并在 `audit` 产出 `managedTasksHealth` 健康摘要。
  - 补齐单任务 CLI 控制面（`maint tasks status --target`、`register [--spec-json|--spec-file] [--register-elevation]`、`unregister [--keep-config]`、`run`、`stop`、`enable`、`disable`）、受安全门控的 MCP 工具 `maint_tasks` 与 `maintd-user` 常驻巡检状态机（异常捕获、超时卡死/超期告警与熔断冷却自愈重跑）。
- **伴生服务协同监管（`maint-core`、`maint-win32`、`maint-cli`、`maintd-user`）**：新增 `CompanionSupervisorSpec`、CLI `maint companion <status|sync|stop>`、MCP `maint_extensions` 伴生管理路由（`list_companions`、`upsert_companion`、`remove_companion`、`sync_companion`、`stop_companion`）以及 `maintd-user` 依赖门控启停与退出联动关闭。
- **开放遥测总线增强与规则可配置泛化（`maint-core`、`maint-analytics`、`maint-cli`）**：增强 `telemetry_digest` SSE（`?types=`、`?includeSnapshot=true`、`?domain=` 曲线过滤、`maint capabilities`/`schema` `openBus` 元数据及 `/v1/runtime/*`、`/v1/reports/*` 只读端点），并新增 `mcp_worker_cmd_tokens_extra` 与 `custom_ledger_category_rules`。

- **tasks**: support generic scheduled task lifecycle, companion supervision, OpenBus filters, and v0.26.0 docs (`109ced4`)

### 问题修复（Fixed）
- **计划任务哨兵日期、系统 PATH 命令与触发器文案修复（`maint-win32`、`maint-cli`）**：过滤 COM `1999-11-30`“从未运行”哨兵日期，修复 `template_to_task_spec` 将 `cmd.exe`/`pwsh.exe` 等系统 `PATH` 命令错误拼接到 `<MAINT_HOME>\bin\` 的问题，并修复 `describe_trigger` 硬编码日程文案。

### 文档完善（Documentation）
- **双语架构、契约与导读同步（`README*.md`、`AGENTS.md`、`docs/`）**：同步更新 `README*.md`、`AGENTS.md`、`docs/README*.md`、`docs/agent-guide*.md`、`docs/agent-telemetry-contract*.md` 与 `docs/config-driven-architecture*.md`，对齐通用计划任务全生命周期控制面、伴生服务协同与 `v0.26.0` 口径。

## [0.25.2] - 2026-12-07

### 新增能力（Added）
- **宿主机配置一键剥离工具（`maint-cli`）**：新增 `maint config split-local [--clean-legacy-backups]`（默认 `--dry-run` 只读预演，加 `--approve` 落盘并在遇 High-IL 权限拦截时自动回落单次 `UacPlan` 提权），将 `policy.json` 中宿主机绑定键（`dev_drive_root`、`code_roots`、`extra_workspace_roots`、`workspace_aliases`、`archive_path`、`manual_path`、`network_ssot_path`）迁出至 `policy.local.json` 并按需清理 `.bak` / `.pre-migrate.bak` 遗留备份。
- **USN 瞬态噪声前置过滤与 `auxGeneration` 重载遥测（`maint-core`、`maint-win32`、`maintd-user`、`maintd-sys`）**：在 `ScanZoneCfg` 新增中性可配置 `usn_noise_substrings`（`DEFAULT_USN_NOISE_SUBSTRINGS`），在写入 128 槽 `sticky_dirty_prefixes` 前过滤 OS/浏览器缓存及着色器暂态目录；新增 `aux_configs_sig`、`invalidate_all_config_caches` 与 `auxGeneration` / `auxGenerationBefore` / `auxGenerationAfter`，完善双守护辅助配置热重载核验。

- **cli**: add maint config split-local command and full cache invalidation (`58a2c1e`)

### 性能优化（Performance）
- **零分配 Magpie CSV 流式入库（`maint-core`、`maint-analytics`）**：将 `ingest_magpie_csv` 重构为基于 `memchr` 的单趟流式切片（复用 `Vec<Cow<str>>` 与键/小写缓冲）、内联 UTC RFC3339 快速解析路径 `parse_utc_rfc3339_fast` 及栈上 `sha256_parts_hex_buf`，将 `usage_ledger_idempotent_reingest_1k` 由 `1976.65 us`（`+50.20%` WARN）压缩至 `323.60 us`（较基线 `1316.30 us` 提速 **75.4%**）。
- **单线程无锁原地 DFS 与审计目录会话缓存（`maint-win32`、`maint-analytics`）**：抽出共享 `visit_dir_into_sink`，使 `walk_kernel_tree_with` 在 `workers <= 1` 时彻底跳过 `crossbeam_deque` 与 `std::thread::scope` 线程创建，直接在调用栈上迭代 DFS 并优化单槽 `ParallelStatsSink::merge`；为 `scan_audit_findings_dynamic` 引入单次会话级 `DirStatsSessionCache` 消除重复目录核统计。
- **7 目标配置快照缓存池统一收拢（`maint-core`、`maint-analytics`、`maint-cli`）**：补齐 `GLOBAL_AGENT_CATALOG_CACHE`（`cached_agent_catalog`）与 `GLOBAL_ELEVATION_REGISTRY_CACHE`（`cached_elevation_registry`），切换 `discovery`、`adapters` 与 `net_sec` 热调用路径，并在 `invalidate_target_cache` 补全全部 7 个配置目标的缓存失效。
- **kernel,analytics**: zero-alloc csv ingest, single-worker dfs, usn filter, and 7-target cache pool (`e93a904`)

## [0.25.1] - 2026-12-07

### 新增能力（Added）
- **deploy,daemons**: add graceful stop, hot-reload verification, multi-gen rollback, and archive upgrade (`7cc2e5d`)

### 架构与变更（Changed）
- **改动范围与涉及模块（21 个文件，`+1851` / `-147` 行）**：`maint-cli` (9 files: cli_args.rs, dispatch_admin.rs)、`maint-core` (5 files: capabilities.rs, catalog.rs)、`maint-win32` (5 files: daemon_rt.rs, lib.rs)、`maintd-sys` (1 files: main.rs)、`maintd-user` (1 files: main.rs)

## [0.25.0] - 2026-12-07

### 新增能力（Added）
- **可选 Win32 内核 `.git` 仓体检与开发冗余精细感知（`maint-core`、`maint-win32`、`maint-analytics`、`maint-cli`）**：新增默认关闭的 `AutoGcCfg.git_gc`（`GitGcCfg`）、`ACTION_KIND_GIT_MAINTAIN` 与基于单趟 `NtQueryDirectoryFileEx` 的无子进程 `.git` 探针（`maint_win32::git_probe`），精准感知松散对象堆积、碎片 Pack、过期 `tmp_pack_*`/`.git/lfs/tmp`、失联死链 Worktree 与只读 `.git/lfs/objects` 占比；遇 `*.lock` / `MERGE_HEAD` / `REBASE_HEAD` / `CHERRY_PICK_HEAD` 或命中目标仓命令行的 `git.exe`（`has_active_git_process_for_repo`）自动 Fail-Closed 锁定，严禁 `--prune=now` 且永不自动删 LFS objects；新增默认关闭的 `dormant_subcache_independent_age`（子缓存独立冷龄）、`dormant_include_nested_artifacts`（嵌套子工程/缓存发现）、`report_protected_dev_artifacts`（不削弱 `protected_prefixes` 前提下产出 `T0_READONLY` 只读提示）及 `--include-git` / `includeGit` CLI 与 MCP 参数。
- **全端 SubAgent 蒸馏、父级汇总与可选 SubAgent 自动 GC（`maint-core`、`maint-analytics`、`maint-cli`、`maintd-user`）**：新增默认关闭的 `SubAgentGcCfg`（`session_governance.subagent_gc` 四重安全防线），支持 Antigravity `subagents/*.json` 与 SQLite `steps` Protobuf 回退蒸馏、Codex `state_5.sqlite` SubAgent 角色/父 ID 解析、父会话 `subagentRollups` 回卷、历史 `.json.gz` 增量 FTS5 回填、`distill --subagent-gc-mode` 与 MCP `maint_extensions` `subagent_gc` 控制面。
- **发版 Tag 自动 GPG 签名（`maint-cli`）**：升级 `maint-dev release --git-tag`（`ops_release.rs`），当检测到本地配置 `user.signingkey` 时自动使用 `git tag -s` 签名 Annotated Tag，消除 GitHub Releases Tag `unsigned` 状态。

- **autogc,sessions**: add subagent GC, kernel WOF/SSOT optimizations, opt-in Git probe, and signed release tags (`5e631f8`)

### 问题修复（Fixed）
- **SQLite 0 字节侧车误判与 CI 无环境依赖测试修复（`maint-win32`、`maint-cli`）**：修复 `sqlite_has_active_sidecar` 对 0 字节无句柄锁 `-wal`/`-shm` 误判锁定问题；重构 `mcp_session_lifecycle_customization_and_opt_in_roundtrip` 使用沙箱隔离的模拟适配器，消除对宿主 `%USERPROFILE%`/`%APPDATA%` 的隐式依赖以彻底修复干净 Windows CI Runner 上的单测失败。

### 性能优化与架构收敛（Performance & Architecture）
- **发布产物体积优化（`opt-level = "z"`）、WOF/侧车合并探测与全库常量 SSOT 收拢（`Cargo.toml`、`maint-core`、`maint-win32`、`maint-analytics`、`maintd-user`、`maintd-sys`、`maint-cli`）**：将 `[profile.release]` 切换为 `opt-level = "z"`（`maint.exe` 缩减至约 `9.12 MB`，全部 `25` 项沙箱基准测试 `0` 警告通过）；将会话与 AutoGC 管线上的重复 WOF/侧车 `DeviceIoControl` 收拢为单趟 `FastHashMap` 查找，并统一 `open_wal_sqlite` / `SQLITE_WAL_PRAGMAS` / `SQLITE_SIDECAR_SUFFIXES`、字节与时间工具常量（`math.rs`）及 `ActionKind` / `catalog.rs` 命名常量。

### 文档完善（Documentation）
- **双语架构与契约同步（`docs/`）**：同步更新 [`docs/config-driven-architecture.md`](docs/config-driven-architecture.md)、[`docs/config-driven-architecture.zh-CN.md`](docs/config-driven-architecture.zh-CN.md)、[`docs/agent-telemetry-contract.md`](docs/agent-telemetry-contract.md) 与 [`docs/agent-telemetry-contract.zh-CN.md`](docs/agent-telemetry-contract.zh-CN.md)，对齐可选 Git 仓探针、生态精细开关与 `--include-git`。

## [0.24.0] - 2026-12-06

### 新增能力（Added）
- **可选 AI 会话蒸馏与自动化磁盘回收闭环（`maint-core`、`maint-analytics`、`maint-cli`、`maintd-user`）**：新增默认关闭的 `SessionAutoLifecycleCfg`（全部自治开关默认 `false`）、单助手与单规则细粒度覆写层 `AdapterOverrideSpec` / `ReclaimRuleOverrideSpec`、四档声明式生命周期预设 `SessionLifecyclePreset`（`disabled_readonly` / `distill_and_lzx` / `balanced_hygiene` / `full_lifecycle_vault`），以及跨特征隔离的 `session_lifecycle` 状态机（`state/session-lifecycle-state.json`）与共享记忆桥 `run_devmem_sync_bridge`；统一 `run_session_lifecycle_tick` 串联 Dialogue-V3 L3 蒸馏、有界 L1 NTFS WOF 压缩、过滤后 L2 `QuarantineClean` 可逆隔离、严格校验 `distilled_verified` 的有界 L4 FastCDC+Zstd `.maintpack` 冷封存、`GcLedgerEvent` 账本与 AutoGC `ai_agents` / `maintd-user` 无窗口后台周期触发（`maint distill --lifecycle-auto`）。
- **高定制化 MCP 会话生命周期与组件策略控制面（`maint-cli::mcp_server`）**：扩展 `maint_extensions` 支持 `mergeObjects` 局部 JSON 深合并（默认 `true`）与 `session_auto_lifecycle` / `gemini_governance` 组件，新增 T0 只读查询与演练动作（`get_session_lifecycle`、`list_session_presets`、`preview_session_lifecycle`）及双门控配置变更动作（`apply_session_preset`、`set_session_lifecycle`、`upsert_adapter_rule`、`remove_adapter_rule`）；补齐 `maint_maintain(action="distill")` 生命周期参数透传、`maint_reports(kind="sessions")` `lifecycleStatus` 字段与可订阅资源 `maint://analytics/session-lifecycle`。

- **sessions**: add opt-in AI session lifecycle distillation and reclaim pipeline (`8f0cf27`)

### 文档完善（Documentation）
- **双语契约与导读同步（`docs/`、`AGENTS.md`、`README*.md`）**：同步更新 [`docs/agent-telemetry-contract.md`](docs/agent-telemetry-contract.md)、[`docs/agent-telemetry-contract.zh-CN.md`](docs/agent-telemetry-contract.zh-CN.md)、[`docs/agent-guide.md`](docs/agent-guide.md)、[`docs/agent-guide.zh-CN.md`](docs/agent-guide.zh-CN.md)、`README*.md` 与 `AGENTS.md`，对齐可选会话生命周期控制面、`maint distill`、`maint://analytics/session-lifecycle` 与 `v0.24.0` 口径。

## [0.23.0] - 2026-12-06

### 新增能力（Added）
- **arch**: unify UTF-16 kernel traversal, MFT arena index, and retire legacy shims (`f1e1548`)

### 性能优化（Performance）
- **纯 UTF-16 工作窃取内核遍历与紧凑 `MftArenaIndex`（`maint-core`、`maint-win32`、`maint-analytics`）**：将 `walk_kernel_tree_with<S>` 升级为纯 UTF-16 `Vec<u16>` 路径栈（支持 `max_depth`，与 `Win32KernelFsPort` 共用 `NtQueryDirectoryFileEx` `scan_dir_handle_nt` 内核循环），合并 `get_dir_stats_kernel` 与 `get_dir_stats_parallel` 并下线遗留 `get_dir_stats_fast*` 与 `FrnIdHasher`；使用紧凑 `MftArenaIndex`（`PathTrieArena` + `CompactName`）与去重批量父目录属性探测 `stat_mft_parent_dirs_batch` 替换 `usn_journal` 与 `dedup` 中的逐记录 `PathBuf` 堆分配；将 `analytics` 全部 6 处目录枚举（`docs`、`devmem_sync`、`logs/retention`、`sessions_archive`、`sys_store_audit`、`ops_deploy`）迁至 `walk_kernel_tree_with`，彻底移除工作区 `walkdir` 第三方依赖。
- **8 字节步长哈希、单调 LRU 配置缓存与 Win32 探测收敛（`maint-core`、`maint-win32`、`maint-analytics`）**：将 `fnv1a_64` 与 `FastHasher` 升级为基于 `bytes.as_chunks::<8>()` 的 8 字节字步长混洗（`fast_hash_bytes` + `write_u128`），将 20 余个分析热点模块切换至 `FastHashMap`/`FastHashSet`；为 `ConfigSnapshotCache` 增加基于 `last_access` 的真 LRU 淘汰、在 `RollingStore` 新增反向分块 `read_tail_until` 并合并 `.NET` 多位小数时间解析；统一 WOF 压缩（`WofCompressOpts` + `compress_file_wof`/`compress_tree_wof`）、加固 `ProcessTableSoA`（`snapshot_processes_soa()`）并合并 ToolHelp 快照读取；收敛声明式宿主规则求值、工具链根目录自发现与 Cargo Profile 清扫路径。

### 架构与变更（Changed）
- **无头结构化 Markdown 表报、遗留兼容残片硬移除与强类型 MCP 分发（`maint-core`、`maint-analytics`、`maint-cli`、`maintd-user`、`maintd-sys`）**：彻底删除 ASCII 图表模块（`charts.rs`），将 `gc` 与 `memcache` 报告收敛为无头结构化 Markdown 数据表；移除双守护与 CLI 冗余转发空壳文件（`maintd-user/{cascade,https_probe,telemetry_push}.rs`、`maintd-sys/supervisor.rs`、`maint-cli/plan_engine.rs`）及 `ops_deploy` 单行转调函数；硬删除已退役序列化死字段与兼容垫片（`DedupGroup.sha256`、`MigrateReport` 5 个恒零字段、`canonical_event_alias`、`"LZX Compact"` 回退、`import_parse_cache_json_file`、`"mixed_legacy"`）；并以强类型 `parse_typed_args` 反序列化替换 `mcp_server`、`handlers_ops` 与 `handlers_config` 中的手工 JSON 字段提取。

### 文档完善（Documentation）
- **内核原语与契约文档同步（`docs/`、`AGENTS.md`、`README*.md`）**：同步更新 [`docs/win32-kernel-internals.md`](docs/win32-kernel-internals.md) / [`docs/win32-kernel-internals.zh-CN.md`](docs/win32-kernel-internals.zh-CN.md)、[`docs/agent-telemetry-contract.md`](docs/agent-telemetry-contract.md) / [`docs/agent-telemetry-contract.zh-CN.md`](docs/agent-telemetry-contract.zh-CN.md)、[`docs/agent-guide.md`](docs/agent-guide.md) / [`docs/agent-guide.zh-CN.md`](docs/agent-guide.zh-CN.md)、`README*.md` 与 `AGENTS.md`，对齐纯 UTF-16 遍历、`MftArenaIndex`、无头 Markdown 表格契约与 `v0.23.0` 版本口径。

## [0.22.0] - 2026-12-06

### 新增能力（Added）
- **纯 Rust Cargo 产物图精剪器与多生态深度感知（`maint-core`、`maint-analytics`）**：新增原生 `prune_cargo_target_native`（默认 `cargo_pruner_mode = "native"`、`prune_in_repo_targets = true`、`preserve_cargo_binaries = true`），依据 `.fingerprint/` 活跃 16 位哈希与顶层 `.exe`/`.dll` 保护规则，在根目录及交叉编译 `<target-triple>/<profile>` 下按优先级精剪过期 `incremental/`、`deps/`、`build/`、`.fingerprint/`、`doc/`、`examples/` 与 `tmp/`，无需额外子进程；仓库内 `target` 统一走 `CargoSweep` 原生精剪策略，扩展交叉/自定义 Profile 增量会话收集，并补齐多模块 Monorepo 下探（`global.json`、`settings.gradle*`、`Directory.Build.props`）及 `.turbo`/`.vite`/`.parcel-cache`/`.ruff_cache`/`.mypy_cache`/`clangd\index`/`Zig`/`Cypress\Cache`/`Docker\wsl\disk`/Visual Studio `ComponentModelCache` 与 `T3_ELEVATED_BATCH` `VhdxCompact` 观测。
- **泛型零拷贝 Win32 内核遍历抽象与扩展 `FileSystemPort`（`maint-core`、`maint-win32`、`maint-analytics`）**：将内核枚举升级至 `NtQueryDirectoryFileEx`（`FileIdExtdDirectoryInformation`，原生获取 128 位 `file_id_128` 与 `reparse_point_tag` 并逐级回落至 `FileIdFull`/`FindFirstFileExW`）；提供泛型 `DirVisitSink`（`walk_kernel_tree_with<S>`）与 `Win32KernelFsPort`，扩展 `DirEntryMeta` 物理大小/属性/128 位 ID、新增 `PathTrieArena::push_path_str`、`files_share_same_extents`、`query_file_allocated_ranges` 与强类型 `AutoGcAction` 分发。

### 性能优化（Performance）
- **新一代去重引擎（`MDED04`）、多卷 USN 桶级失效与单遍历 AutoGC（`maint-win32`、`maint-analytics`）**：去重流水线直接从 `walk_kernel_tree_with` 流式入池 `PathTrieArena`，基于 `(volume_serial, file_id_128)` 识别硬链接，将边哈希升级为 `4 KiB` 头/中/尾三点采样（`MDED04`，`<= 12 KiB` 免二次打开），引入 `SparseAllocatedReader` 按已分配区段跳过稀疏空洞零读、ReFS `files_share_same_extents`（`alreadySharedFiles`）防虚高统计，以及 `link_immutable_duplicate_ntfs_preverified` 消除重复全盘 SHA-256；新增多卷 `resolve_volume_usn_heads` 与未变动 Cargo 桶缓存复用；恢复 `get_dir_stats_parallel` 硬链接去重、将冷资产扫描与 `compress_path_tree_wof_with_age` 并行化（透传真实文件属性与 EFS/云端按需文件防线）、`RefsDirWatcher` 缓冲扩容至 `64 KiB` 并合并多处冗余目录重扫。

### 架构与变更（Changed）
- **按期完成 `v0.22.0` 兼容层日落收口（`maint-core::compat`、`maint-cli::ops_migrate`）**：如期退役 `v0.19` 遗留迁移兼容常量（`COMPAT-MIGRATE-*`）并将 `CURRENT_COMPAT_BUDGET.max_registered_migrator_hits` 棘轮收紧至 `0`，`maint migrate` 聚焦规范 SQLite WAL 落盘、计划任务对齐与 SHA-256 校验目录合并。

## [0.21.0] - 2026-12-06

### 新增能力（Added）
- **统一路径与常量目录（`maint-core::config::catalog`）**：将分散在多 Crate 的目录、文件名、IPC、计划任务、注册表与默认端点常量收口至单一真相源（`HomePaths`、`OutPaths`、`ProxySetupPaths`、`TASK_PATH_*`、`DEFAULT_*`、`IPC_EVENT_*`、`REG_POLICY_*`、`default_bridge_process_names`、`known_clash_gui_names`、`default_agent_dot_dirs`），并在 `compat.rs` 增设 Fail-Closed `T5` 门禁将历史代理目录字面量隔离在 `catalog.rs`、`network_profile_cfg.rs` 与 `ops_migrate.rs`。
- **核心、Win32 与分析引擎库化抽离（`maint-core`、`maint-win32`、`maint-analytics`）**：在严守 Crate DAG 与特性隔离（`maintd-sys` 零 `maint-analytics` 依赖、`maintd-user` 编译无 `sqlite-sessions` 特性）的前提下，将二进制私有实现沉淀为可复用库模块：`maint_core::tz_state`、`maint_core::{camel_to_snake_key, is_safe_op_id}`、`DaemonScheduleCfg::compute_boot_adaptive_interval_sec`、`maint_win32::{daemon_rt, filesystem_ntfs, win_tasks, usn_journal, network_win::{cascade, https_probe, supervisor_ops}}`、`maint_analytics::plan_engine` 以及 `maint_analytics::telemetry_digest::push_bus`。
- **MCP `2025-11-25` 协议升级与 CLI 能力对齐（`maint-cli::mcp_server`）**：实现 `initialize` 协议版本协商（默认 `2025-11-25`，向后兼容 `2025-06-18` / `2025-03-26` / `2024-11-05`），补齐 `serverInfo.title`、`instructions`、`logging/setLevel`、`resources/templates/list`（支持 `maint://telemetry/digest{?window,bucket}` 与 `maint://reports/logs{?hours,domain,level}` 实参读取）、全量工具/资源/提示词 `title` 与强类型 `outputSchema`，新增 `maint_daemon_reload`、`maint_docs_verify`、`maint_token_ledger`、`maint_doh_status` 工具，并补齐 `maint_reports` 与 `maint_maintain` 缺失参数透传。

### 问题修复（Fixed）
- **OpenMetrics 1.0、OTLP/HTTP JSON、JSON Schema 2020-12、AsyncAPI 3.0 与推送总线标准合规（`maint-analytics`、`maintd-user`、`maint-cli`）**：将滚动窗口 OpenMetrics 指标切换为 `gauge` 并为累计 Counter 样本规范化追加 `_total` 后缀；在 OTLP/HTTP JSON 中填充 `startTimeUnixNano` 并补齐 `maint.memory_vram.reclaimed` 与 `maint.ai.requests`；完善 JSON Schema 2020-12（`oneOf`、`TelemetryCloudEventDataV1`）与 AsyncAPI 3.0（修复 Windows 命名管道 YAML 单引号转义、补齐全部 HTTP 路由、`securitySchemes`、`operations` 与 `text/event-stream`）；修复 SSE >64 事件积压漏推并支持 `?lastEventId=` 回退与回环 CORS；对齐 CloudEvents `dataschema`、Webhook 规范事件匹配及 `1..=30_000 ms` 超时区间；打通 `compare_previous_period`、`schema_discovery_enabled`、`mcp_subscribe_enabled` 与 `telemetry_digest.enabled = false` 跨 CLI/MCP/HTTP/Pipe 严格关闭门禁；并修复 `plan_engine::load_and_validate_plan` 遗漏 `PLAN_KIND_NTFS_HARDLINK_DEDUP` 白名单的缺陷。
- **MCP 契约一致性、只读安全与资源截断保护（`maint-cli::mcp_server`）**：修复 `maint_reports(section="all")` 缺失 `"ok": true` 导致与 `outputSchema` 冲突的问题；在 `Core` 档位对称暴露 `maint_rollback_plan` 与 `maint_apply_plan`；在 `expose_mutation_tools = false` 只读模式下动态收敛 `maint_config` 与 `maint_extensions` 的 `action` 枚举与 `readOnlyHint`；对未知 `resources/subscribe` URI 及错误 JSON 参数类型严格返回 `-32602`；补全 `maint_audit`、`maint_rollback_plan` 及 `policy` 目标的资源更新通知并消除冗余 `resources/list_changed` 广播；避免 >2 MiB 资源截断破坏 JSON/NDJSON 结构；并修正 `maint_reports.window`、`maint_maintain.mode` 与 `maint_inspect(extensions, action="show")` 契约不一致问题。

### 文档完善（Documentation）
- **双语遥测与 MCP 契约文档更新**：同步更新 [`docs/agent-telemetry-contract.md`](docs/agent-telemetry-contract.md) 与 [`docs/agent-telemetry-contract.zh-CN.md`](docs/agent-telemetry-contract.zh-CN.md)，覆盖 MCP `2025-11-25` 协议、新增工具/模板、OpenMetrics/OTLP/AsyncAPI 路由矩阵与 `telemetry_digest.enabled` 总开关行为。

## [0.20.4] - 2026-12-06

### 问题修复（Fixed）
- **守护进程 Winsock SSE 空转与空载轮询降噪（`maintd-user`、`maintd-sys`）**：在 `maintd-user::telemetry_push::handle_http_conn` 应用超时前显式恢复阻塞模式（`stream.set_nonblocking(false)`），修复 Windows Winsock 下接受连接继承监听器非阻塞属性导致 `WouldBlock` 死循环跑满 CPU 的缺陷；将 SSE 增量拉取（`read_push_stream_since`）从全量 `RollingStore::read_all()` 改为基于 `(file_len, mtime_ns)` 文件签名门控与 `Condvar` 唤醒的有界逆向分块尾扫；将 `PushBusRuntime::reconcile` 序列化对比替换为 `PartialEq` 结构体直比；对稳态 `reconcile_toolchain_tz_conflicts` 增加 30 秒防抖（电源恢复、网络或时区变化立即旁路）；并在未启用代理桥接托管时（`!bridge_enabled`）放宽 `USN_MICRO_POLL_SEC`（20 秒）等待上限，按 `snap_interval_sec` 休眠。

### 性能优化（Performance）
- **Win32 低系统调用探测、AutoGC 单次遍历与零分配核心守卫（`maint-core`、`maint-win32`、`maint-analytics`）**：在 `Policy` 中以零分配 `is_candidate_empty_fast` 与 `FastHashMap` `PathPrefixTrie`（含 `(ptr, len)` 环境变量空集旁路）消除候选路径归一化开销；优化 `RollingStore::append_*`（`<= 4 MiB` 免二次全量读取）、`glob_match_ci` ASCII 快速路径、`lookup_env_ci` 直查及 `StdFileSystemPort::read_dir_entries` 免冗余 `symlink_metadata` 系统调用；为 `get_physical_file_size` 增加栈 `[u16; 260]` 快速路径，在 `compress_path_tree_wof` 中前置廉价体积/熵阈值过滤再执行 WOF/NTFS 属性探测，为 `PdhSampler` 与 `processes.rs` 切换 `get_mut` 前置查表及 `FastHashMap`/`FastHashSet`；在 AutoGC 中跨 `cargo_buckets`、废旧工具链与生态清理共享单次 `discover_dev_projects_kondo` 遍历与 `Cargo.toml` 单遍解析；消除 `governor` 中 3 次重复 `EnumWindows`、重复 `snapshot_process_names()` 与重复日志提炼调用；将 `save_maint_boot_snapshot_entry` 聚簇复杂度优化为基于 `BTreeMap<i64, _>` 区间检索的 O(N log N)，合并 `logs/retention` 冗余目录遍历，跳过无变更的 `distill` 索引重写，并合并 `supervisor::forward_engine_errors` 批量写盘与 `VecDeque` + `FastHashSet` 脏前缀跟踪。

### 架构与变更（Changed）
- **仓库 `.gitignore` 工程卫生规范**：完善 [`.gitignore`](.gitignore)，全面忽略 Rust 调试/覆盖率产物、`crates/maint-core/fuzz/{target,corpus,artifacts}`、本机 `.local.json` 配置覆盖文件、IDE 与辅助工具目录（含 `.vscode/`）、运行期日志/报告/隔离目录及系统残留文件。

## [0.20.3] - 2026-12-06

### 安全加固（Security）
- **提交、更新日志与双语文档系统化术语门禁**：在 `maint-core::changelog` 新增统一校验入口 `scan_internal_jargon_violations`，并在提交钩子校验 `validate_commit_message`（`.githooks/commit-msg`）、双语日志门禁 `validate_changelog_doc_inner`（`maint-dev changelog lint`）、发版生成 `compose_release_body_with_diff_localized`（`maint-dev release`）及文档校验 `verify_docs_contract`（`maint docs-verify` `no_internal_jargon` 检查项）全链路启用 Fail-Closed 阻断，杜绝临时性里程碑编号与非规范口语流入提交历史、更新日志与用户文档。

### 问题修复（Fixed）
- **新版本 Rust 原子操作与 Windows Server TLS 探针测试兼容**：在 `maintd-user::telemetry_push` 中以共用 CAS 辅助函数 `try_acquire_slot`（`compare_exchange_weak`）替换已被新版 Rust 弃用的 `AtomicUsize::fetch_update`；完善 `proxy_probe::tls_failure_after_connect_retains_native_error` 的套接字冲刷与读取收尾，并兼容 Windows Server Schannel 断开码（`12029`/`12030` 与 `12157`/`12175`）。

### 文档完善（Documentation）
- **中英文更新日志全量重写与术语规范化**：对 [`CHANGELOG.md`](CHANGELOG.md) 与 [`CHANGELOG.zh-CN.md`](CHANGELOG.zh-CN.md) 自 `v0.1.0` 至 `v0.20.2` 的全部历史条目进行体系化重写，剔除内部研发分期代号、口语俚语及冗余的原始 Commit 复读，并同步清理 `docs/` 中残留的少量不规范表述。

## [0.20.2] - 2026-12-06

### 新增能力（Added）
- **可选仅观测 HTTPS 出站代理探针（`network_profile.https_probe`）**：在 `maint-core`、`maint-win32` 与 `maintd-user` 新增默认关闭（`enabled = false`、`targets = []`）且跨预设保留的显式 HTTP CONNECT 代理 HTTPS 连通性探针；传输层基于 `WINHTTP_FLAG_ASYNC` 强制 8 秒总超时、禁用重定向/自动认证/Cookies，识别代理 `407` 并核验 `WINHTTP_OPTION_SERVER_CERT_CONTEXT`（防止将 `CONNECT 502` 误判为目标响应）；用户守护进程提供非重叠后台采样、按目标独立防抖故障/恢复/慢链路事件与 `daemon-user-state.json` `httpsProbe` 状态快照。
- **原生 NVMe SMART IOCTL、双向 EcoQoS 调度与 GPU 引擎 PDH 遥测**：在 `hw_guard.rs` / `wmi_storage.rs` 中新增基于 `IOCTL_STORAGE_QUERY_PROPERTY`（NVMe Health Log `0x02`）的直通磨损度、通电小时与介质错误读取并跳过 NVMe 盘上的慢速 WMI 可靠性计数器查询；在 `governor` 新增默认关闭（`enable_idle_eco_qos = false`）的可逆外部 PID Windows 11 `EcoQoS` + `MEMORY_PRIORITY_LOW` 双向调度（含 `pid|create_time` 防 PID 复用校验与守护退出自动恢复）；在 `PdhSampler` 与 `sys_info` 新增按需 `\GPU Engine(*)\Utilization Percentage` 与活动电源方案探测；为稀疏打洞与文件空间释放接入 `FSCTL_FILE_LEVEL_TRIM`，并接入 `pendingReboot` 部署提醒/高危前置门禁与显式审批 `LongPathsEnabled` 修复。
- **跨厂商 DXGI 显存感知与系统就绪态探测**：通过 `IDXGIAdapter3::QueryVideoMemoryInfo` 为 `dxgi_gpu.rs` 增加零 WMI 跨厂商实时显存占用/预算感知并接入 `CON-GPU-01`，同时在 `WindowsOptimizationCapability` 中新增 `LongPathsEnabled`、开发者模式与待重启（Pending Reboot）就绪态探测。

### 问题修复（Fixed）
- **Win32 ABI、守护生命周期、MCP 路由与 CI 安全门禁**：修复 `wof.rs` / `filesystem_ntfs.rs` 中 `FSCTL_GET_EXTERNAL_BACKING` 缺失 `Version` 字段导致的 16B/20B ABI 错位；消除 `maintd-user` 冷启动期 `Instant::now() - Duration` 下溢 Panic；修复 `maintd-sys` 指数退避截断与 `--once` 早退并发竞争；修复 `TelemetryPipeListener` `PIPE_NOWAIT` 与 `FILE_FLAG_OVERLAPPED` 契约冲突及 `NamedMutex::acquire` `GetLastError` 覆盖；加固 System32 `nvml.dll` 加载、OS CSPRNG `telemetry_push` 令牌、循环 HTTP 头读取与 SSE 连接原子上限；补齐无 `HostPathEnv` 下的 `Policy::validate()` 校验、IPv6 URL 解析与隔离区跨卷判定；修复 `mcp_server` 资源订阅通知、`maint_extensions` 只读权限、`maint-cli --features dev-ops` 下 `zip_bundle` 单元测试路径断言以及 `.github/workflows/release.yml` 中 `zizmor` `cache-poisoning` 告警。
- **日志降噪裁决、UTC ISO-8601 统一命名与异常邻域封存保留**：将全部约束通过且 `exit_code < 20`（含仅因待清理缓存 >500 MB 返回退出码 `10`）的 `HEALTHY` `audit_done` 日志从误报 `WARN` 调整为 `INFO`（`audit_done_log_level`）；扩展 `anomaly_signature` 归一化模式（`constraints=`、`exec=`、`errs=`、`reclaimed=`、`cleanable=`、`score=`、带符号 `+NNN.NMB` 增量与 `PID|FILETIME|ProcName` 组合），消除 `audit_done` 与 `spike_alert` 聚类碎片；通过 `maint_core::utc_compact_iso_stamp()` 将新生成的日志、报告、OpId 与备份时间戳统一为不受本地时区影响的紧凑 UTC ISO-8601（`YYYYMMDDTHHMMSSZ`）格式并向后兼容旧格式解析；将正常已压缩 `.gz` 默认回收周期收紧至 **7 天**，同时依据事故索引与事故包自动锁定异常命中日**前后 ±3 天（`adjacentDays`）**的历史归档免删封存（超容淘汰优先清理未封存旧分片）；实现 `logs/` 根目录超过 1 天散落 `.gz` 自动归并至 `logs/archive/`、修复 `trim_stream_older_than_days` `.jsonl.gz` 扩展名保留，并打通 `analytics` / `distill` / `gc::sync` 对 `logs/archive/` 的全链路读取与真实分片溯源。

### 架构与变更（Changed）
- **大模块拆分纯化与本地推送门禁对齐**：将 `mcp_server.rs`（`5,389 -> 1,570` 行）和 `config/policy.rs`（`3,330 -> 1,427` 行）拆分为高内聚子模块；统一 `agent_ops` / `ops_deploy` 守护进程探测与 UUID 无正则校验；紧缩 `ConfigSnapshotCache` mtime 命中刷新与 `FrnIdHasher` 哈希混洗；清理死代码与多余抑制属性；并将 `maint-dev git push --full`（`ops_git.rs`）补齐至与 `.github/workflows/ci.yml` 100% 对齐的 5 矩阵 Clippy 与多特性测试配置。

## [0.20.1] - 2026-12-05

### 性能优化（Performance）
- **体积压缩（`opt-level="s"` + 单 CGU）、零系统调用 WOF 探测裁剪与活跃进程礼让**：移除对 `maint-win32`/`maint-analytics` 的整包 `opt-level = 3` 覆盖并收紧 `[profile.release] codegen-units = 1`（`maint.exe` 体积直降 `-908 KiB` 至 `10,020,864 B`、`maintd-user.exe` 降 `-337 KiB` 至 `4,753,920 B`）；利用 `FILE_ID_FULL_DIR_INFORMATION::AllocationSize` 免除未压缩 NTFS 文件逐个 `GetCompressedFileSizeW` 系统调用并改用原生 `Vec<u16>` 目录栈消除 UTF-16↔UTF-8 往返转码；打通 `IoPriorityHintVeryLow`、`ProcessMemoryPriorityGuard`（`MEMORY_PRIORITY_VERY_LOW`）与工作窃取/会话线程后台优先级守护，并将活跃构建进程与近期键鼠交互感知礼让接入 `ComputeGuard`（`live_autogc_interleaved_dry` 由 `5,789.55 ms` 降至 `1,654.92 ms`）。

## [0.20.0] - 2026-12-05

### 新增能力（Added）
- **无头开放遥测内核与标准化推送/抓取总线（`telemetry_digest`、`telemetry_push`）**：严守内核零 SVG/UI 渲染原则，上线可选周期统计组件（支持自定义窗口、`byVolumeGb` 多卷归因、`maint digest [--export-spec <json|openmetrics|otlp-json>]`、`deploy --with-statistics` 与 MCP `maint_reports(kind="digest")`），并在 `maintd-user` 新增标准化开放推送总线：有界 **CNCF CloudEvents v1.0** 事件流（`analytics/push-stream.jsonl`）、可选回环 HTTP/1.1（**OpenMetrics 1.0** `/metrics`、**OTLP/HTTP JSON** `/v1/otlp/metrics`、**WHATWG SSE** `/v1/telemetry/*` + 每启动轮换 Bearer Token + `Last-Event-ID`）、当前用户 SDDL ACL 命名管道 `\\.\pipe\MaintTelemetryV1`、CloudEvents Webhook、**JSON Schema 2020-12** 与 **AsyncAPI 3.0**。
- **7 配置统一控制面与 MCP 2.0 `outputSchema` / 资源订阅（`maint config` / `maint_config`）**：以 RFC 6901 JSON Pointer（`inventory`/`get`/`schema`/`patch`/`reset-overlay`）统一纳管全部 7 类核心配置（`policy`、`logging_policy`、`ports`、`dns_doh`、`agent_catalog`、`governance_matrix`、`elevation_registry`），仅向 `.local.json` 覆盖层原子落盘并留存备份，严锁核心防误删前缀与不可削弱阈值，同步提供 MCP `outputSchema` / `structuredContent` 与 `resources/subscribe`（`notifications/resources/updated`）。
- **静默生态感知 AutoGC、双文件系统去重与卷寿命预测**：引入事件驱动 ReFS `RefsDirWatcher`（`ReadDirectoryChangesW` + `OVERLAPPED` + `CancelIoEx`）、NTFS USN 脏父目录采样、多生态 `GcRootsIndex` 锚定、`FileId` CAS 硬链接物理体积记账、实测有效回缩率 WOF（`compress_file_wof_measured`）、NTFS `immutable_dedup_roots` 硬链接去重与 ReFS CoW 克隆，以及多卷指数移动平均 `RunwayForecast`。
- **洁净兼容基线门禁（`CompatGate`）与幂等主机迁移器（`maint migrate`）**：新增 `COMPAT_REGISTRY`（`maint-core::compat`）、`maint-dev compat {inventory|audit|gate}`、双语兼容策略文档及 CI/`ssot_drift` Fail-Closed 门禁，提供 WAL 安全且带 SHA-256 校验的主机状态无损迁移工具，正式退役运行期旧存储兼容层与全部 `#[serde(alias)]` 别名。

### 文档完善（Documentation）
- **全套文档库同步升级与术语规范化**：将双语根目录文档、演进编年史、配置架构、Win32 内核详解、Agent/MCP 契约与基准指南全面更新至 `v0.20.0`，并将架构图状态根目录及发行包命名统一为 `%LOCALAPPDATA%\Maint` 与 `maint-vX.Y.Z-win64.zip`。

## [0.19.0] - 2026-12-05

### 新增能力（Added）
- **跨代理泛化动态探测、`icu.dll` 通用时区联动、工具链时区探针与防抖动断路器（`auto_proxy`）**：解除 `maintd-user` / `maintd-sys` 对 ProxyBridge 与 Clash 进程名的强制绑定，新增多协议代理/TUN 运行时动态发现（`discover_active_proxy_runtime`、`ProxyTransportKind`：`Http`/`Socks5`/`Mixed`/`Pac`/`TunnelOrDirect`）、支持 IPv4/IPv6/域名与 `Transfer-Encoding: chunked` 解码的纯 Rust RFC 1928 `socks5_http_get` 与三模式 `probe_exit_geoip`（`ExitInfo`）、`IpInterfaceWatcher` 网络接口瞬时重探唤醒、`icu.dll` 全量 IANA↔Windows 时区双向映射（`resolve_iana_to_windows_tz`），以及中权限借道高权限 `maintd-sys`（`Global\MaintSysTzSync` + `state\tz-sync-request.json`）跨权限同步系统时区。新增无厂商绑定预设 `auto_proxy`、`TzSwitchStabilizer` 防抖滞回与滑动窗口断路器、两层工具链时区冲突探针（`HKCU\Environment\TZ`/`WSLENV`/`/etc/timezone`、`maint tz-probe [--deep]`、MCP `maint_inspect("tz_probe")` 与审计字段 `toolchainTzProbe`/`activeProxyRuntime`），并通过 `state\env-tz-baseline.json` 无损还原 OS 时区、Locale/`Geo\Nation`、`HKCU\Environment\TZ` 与 WSL 时区。
- **面向 Agent 高可读低 Token 日志体系与 `NET` 签名聚类（`maint_reports`）**：仅在关键状态跃迁与修复时写入结构化 `MaintEvent` 并消除稳态日志刷屏；在 `redaction` 将网络/时区事件收敛至 `NET` 域并折叠动态非环回 IPv4（`<IP>`）与冷却/端口数值确保跨出口 IP 聚合为单簇；新增 `format_logs_agent_summary_value` 省略空数组/零告警域并压缩单瞬时跨度，同时在 MCP `maint_reports(kind="logs")` 开放 `section="agent"|"trace"`、`domain`/`level`/`component`/`opId` 过滤与默认 `compact=true` 输出。

### 问题修复（Fixed）
- **修复无 ProxyBridge 场景下 `CON-PORT-04` 误报及后台时区修复边界**：在 `NetworkSectionReport` 新增 `proxyBridgeExpected`，避免 `auto_proxy`/`local_ports` 等非桥接代理在 `CON-PORT-04` 误判离线，并在 `Quick`/`Network` 域直报 `toolchainTzProbe` 活跃时区冲突；守护后台纠偏屏蔽父进程继承 `TZ` 变量；对挂起中的 `tz-sync-request.json` 去重并完善 `::1` 纯 IPv6 回环监听识别。

## [0.18.0] - 2026-12-04

### 新增能力（Added）
- **跨代理 `O(1)` 内置端口规范化映射表与首次安装协议/端口段公示**：在 `maint-core` / `maint-analytics` 新增声明式代理客户端清单 `KNOWN_PROXY_STACK_SPECS`（统一识别 `v2rayN`/`Xray`、`sing-box`、`Nekoray`、`FlClash`、`Shadowsocks`、`Hysteria`/`Surge`、`Clash Verge`/`Mihomo` 与 `ProxyBridge`）及应用分类规则 `KNOWN_PORT_APP_RULES`；新增 65,536 槽位 `O(1)` `NormalizedPortMap`，在中立探测模式与自定义 `ports.json` 模式下（`PortRole` / `BandPlanEntry` / `RegisteredService` 新增可选 `protocol` 字段）统一将外部监听端口映射为规范域分类；同步升级 `PortsConfig::build_neutral_managed_template`、`NetworkManagementDisclosure`、`maint_net_config` 与网络审计输出（`normalizedPorts`）。

### 问题修复（Fixed）
- **修复 `maintd-user` 级联启停不对称、自定义 `.curlrc` 覆写与旧端口漏清（`#12`）**：`Cascade UP` 写入 `.curlrc` / `_curlrc` 前先校验是否为单行托管格式，保护用户自定义多行配置不被覆盖；消除 `Cascade DOWN` 对 `WM_SETTINGCHANGE` / `WinINET` 的重复广播并补全 `removed_curlrc_files` 日志条件；热重载切换 `upstream_port` 时按持久化的旧端口先行退场并收敛至 `maint-core` SSOT 常量。
- **修复 `maint doh restore` 误删非环回代理、遗漏清理项与 IPv6 截断（`#13`）**：`--full` 恢复路径收口至 `cleanup_cascade_proxy_artifacts`（保护企业/非环回代理与自定义 `NODE_OPTIONS`，清理 `NO_PROXY`、`WSLENV(BASH_ENV)`、单行 `.curlrc`/`_curlrc` 与环回 PAC），非 `--full` 路径仅经 `cleanup_dead_wininet_entries` 清除失活环回代理；保留全部静态 `DnsBaseline.ipv6` 地址并移除恢复过程中的浏览器策略重施，CLI `--full` 同步重置 `state\cascade-proxy-state.json`。
- **修复切换为中性模式时 High-IL WSL `PortProxy` 与防火墙规则滞留（`#14`）**：新增 `remove_wsl_portproxy_with` 与 `delete_firewall_rule` 对称清理，接入 `maintd-sys`（禁用态启动/热重载/关闭）、`restore_dns_baseline_with --full` 与 `maint_net_config` 停用分支。
- **修复 `CON-PORT-04` SSOT 漂移、`Quick` 快速巡检盲区与 `triage` 动作分流（`#15`）**：同步 `GovernanceMatrix::default_baseline()` 与 `ssot_drift` 中的 `CON-PORT-04` 描述；为默认 `maint audit --scope Quick` 接入轻量 `probe_proxy_hygiene` 并输出 `CON-PORT-04` 约束行；为脏 `proxyHygiene` 失败生成 `maint doh restore --full` 修复建议并更新双语契约文档。

## [0.17.1] - 2026-12-04

### 问题修复（Fixed）
- **修复禁用网络配置文件时级联代理残留与巡检盲区（`CON-PORT-04`）**：在写入用户态级联代理时同步持久化 `state\cascade-proxy-state.json`，确保在 `network_profile.enabled = false`（守护启动对账、热重载切换为中性模式或调用 `maint_net_config` 停用）时自动回收 `HKCU\Environment` 代理变量、残留 `%USERPROFILE%\.curlrc` / `_curlrc` 及禁用态下的 WinINET 环回代理，同步扩展 `maint audit` `CON-PORT-04`（`proxyHygiene`）在中性模式下持续检测死端口环回代理与孤儿级联状态。

## [0.17.0] - 2026-12-04

### 新增能力（Added）
- **四级无损优先 AI 会话压缩与 SQLite FTS5 全文目录（`sessions_catalog`、`sessions_archive`）**：引入声明式 SSOT 目录清单（`agent_catalog.default.json`）与 `SessionGovernanceCfg`（支持 `policy.local.json` 覆盖），以 `sessions-catalog.sqlite`（自动迁移旧版 `extraction-cache.json` 的有界 LRU 解析缓存、`agent_sessions`、`v_normalized_sessions` 规范化视图、`session_capsules_fts` FTS5 `unicode61` 检索、`wof_skip_cache` 与 `cold_archives`）替代单体缓存；导出开放规范化 `sessions-ir.jsonl` 供外部统计网关消费；新增基于 `FastCDC` 内容分块与训练 Zstd 字典的 `.maintpack` 超冷封存（`seal_cold_session`）及带 SHA-256 校验的一键无损还原（`restore_cold_session`）。
- **Win32 SQLite 感知分级 WOF 压缩与只读 NTFS 去重（`maint-win32`）**：新增 `FSCTL_GET_EXTERNAL_BACKING` 真实算法探测（`query_wof_backing_state`）、`-wal`/`-shm`/`-journal` 活锁避让（`sqlite_has_active_sidecar`）、首中尾三窗口 `4 KiB` 香农熵采样、面向空闲 SQLite 的 `XPRESS4K` 与顺序 JSONL 的 `LZX` 分级压缩，以及可选高安全只读 NTFS 硬链接去重（`link_immutable_duplicate_ntfs`）。
- **无缝融合现有 `PlanEngine`、MCP 工具与 CLI**：扩展 `maint_plan(target="sessions")` / `maint plan --target sessions`（统筹 `QuarantineClean`、`Xpress4kCompress`、`LzxCompress` 及受门控 `SealColdArchive` 与完整 `rollback.json` 回滚）、`maint_reports(kind="sessions")`、`maint_maintain(action="distill", mode="seal|restore|export-ir")`、`maint_extensions(component="session_governance")`、`maint distill` 查询/导出/封存/还原标志，以及 `maint://analytics/sessions-ir` 与 `maint://config/gateway-interop` 资源。

### 问题修复（Fixed）
- **去除硬编码、修复 CJK 字符截断与默认发现盲区**：默认启用 `adapter_discovery_mode = "auto_present_readonly"`（实机扫描由 `0` 恢复至全量现存助手目录并保持 `/resume` 与统计网关完全兼容），修复 `compact_dialogue_turns` 将 UTF-8 字节误作字符数导致中文过早截断的问题，为 Codex SQLite 增加严格时序排序与 JSONL 流式行解析，并清空核心代码中的所有私人噪点关键词及固定第三方路径/服务器数组。

### 架构与变更（Changed）
- **AutoGC 蒸馏模式配置收口**：将 `autogc` 执行模式收敛至 `policy.session_governance.resolved_autogc_distill_mode()` 与后缀自适应 `XPRESS4K`/`LZX` WOF 策略，移除固定 `"clean"` 分支。

## [0.16.0] - 2026-12-04

> **版本核心亮点（`v0.16.0`）**：
> - **内核与 ReFS 并发安全加固**：将 `LockFreeRing` 拆分为 `!Sync` 单生产/单消费通道（`RingProducer`/`RingConsumer`），强化影子计划与桥接程序 Fail-Closed 校验，补齐 `< 4 GiB` 分块 ReFS 克隆并根除 `punch_zero_ranges_sparse` TOCTOU 竞态。
> - **整机存储感知、多发行版 WSL 与去重完善**：全盘扫描 `A–Z` 回收站，补充 `LocalAppDataLow` 图形缓存、`HF_HOME`/`OLLAMA_MODELS`、主流包管理器、`WebView2` 与系统转储清理，精细区分 NTFS 联接点与 OneDrive 本地云盘目录，扩展多 WSL 发行版清理，升级多卷粘性 USN 游标与 8 KiB 全量特征去重。
> - **纯 Win32 Dev Drive 探测、>64 核拓扑与零阻塞 I/O**：彻底移除 `query_volumes_devdrive_info` 中的 `MSFT_Volume` WMI 开销，给 WMI/`reg.exe`/`netsh.exe`/`wsl.exe` 全面设定硬超时，严格校验 WinHTTP 读取错误、UDP DNS 事务 ID/来源 IP、PDH `CStatus` 与 `s-1-1-0` 多账户 MSI，消除审计冗余遍历并持久化 `RuntimeGovernor` PDH 采样器。
> - **SSOT 常量统一、强类型结构与语义化错误码**：引入强类型枚举 `ActionTier`，收敛所有 `REG_*`/`EXE_*`/`TASK_*`、超时与阈值配置，提供 `maint_core::static_regex!` 宏，热路径 `json!` 替换为强类型 `#[derive(Serialize)]`，并将部署/发版配置校验异常对齐至 `MaintError` 语义退出码（`20`/`30`）。

### 新增能力（Added）
- **自动化多维度变更识别与双语同步机制（`4490cf8`，`cc8dc75`）**：扩展 `maint-core::changelog` 与 `maint-dev changelog`（支持 `security` / `docs` / `ci` 独立归类、`merge_markdown_sections` 同节自动合并去重、`format_change_scope_note` 基于 Diff 自动补全模块/行数范围，并同步生成 `renderedNotesZh` 中文预览），完整补写 `v0.1.0–v0.14.4` 面向用户的双语历史更新日志。
- **整机清理规则与深度存储感知升级**：在 `clean_catalog` 与 `audit_findings` 新增 `LocalAppDataLow` GPU 着色器/WebGPU 缓存、`HF_HOME`/`OLLAMA_MODELS` AI 模型目录、`Yarn`/`Conda`/`vcpkg`/`Gradle`/`Maven`/`GoMod`、`EdgeWebView2`、多配置浏览器目录（`Profile *`）、`Minidump`/`LiveKernelReports`、Win11 传递优化及全固定卷 `A7` 回收站统计。
- **多卷粘性 USN 游标与多 WSL 发行版治理**：在 `usn_journal`、`scan_zones` 与 `maintd-sys` 中追踪 `journalId`、`lowestValidUsn`、日志回卷/不完整标记、卷剩余空间变动失效判定以及自定义 `usn_watch_prefixes` 监听路径；`wsl_clean` 支持轮询本机多套 WSL 发行版。

### 安全加固（Security）
- **中英文更新日志一致性与 Fail-Closed 信任边界**：升级 `maint-dev changelog lint --strict-version` 与 `pr-review.yml` 校验双语对等性与无重复分类标题；将完整计划字段与回滚策略纳入 SHA-256 指纹验签，堵住 `quarantinedPath` 越界与损坏 `policy.json` 回退风险，强化 High-IL 桥接 Fail-Closed 校验，在注册表巡检中跳过 UNC/SMB 网络路径防阻塞，并基于 `FSCTL_GET_REPARSE_POINT` 放行本地固定 OneDrive 目录而拦截危险 Junction。
- **并发与句柄生命期收敛**：移除 `LockFreeRing` 冗余 `Sync` 实现并改用 `split()`，显式标注 `NamedMutex` 与 `BackgroundThreadPriorityGuard` 为 `!Send + !Sync`，彻底隔离唤醒信号防止误自激，并将 `.zip` / `.dedup` 原子写入统一迁移至单调序列 `write_atomic_bytes`。

### 问题修复（Fixed）
- **修复内核、网络、数据库与去重系列边界缺陷**：修复 `punch_zero_ranges_sparse` TOCTOU 及密实文件误标稀疏问题、`FileIdFullDirHeader` 未对齐读取与 64 位 `file_id` 高位截断、`refs_clone` 超 `4 GiB` 溢出、只读文件 `is_file_locked`/`remove_tree_safe` 失效、WinHTTP 分片读取出错仍返回截断 `Ok`、UDP DNS 事务 ID/来源 IP 校验缺失、SQLite `VACUUM` 前漏做 `wal_checkpoint`、MSI `s-1-1-0` 多账户与 `ERROR_MORE_DATA` 缓冲区不足、`reg_del_if_present` 漏删非字符串键、服务暂停轮询反复重开句柄、PDH `CStatus` 有效性校验、`clean.rs` 规则遮蔽、DISM 字节解析、`dedup` 8 KiB 特征与边缘缓存淘汰策略，以及 `sandbox_audit_quick` 环境变量隔离（`eca23d6`）。

### 性能优化（Performance）
- **纯 Win32 Dev Drive 探测、去冗余遍历与持久 PDH**：以纯 Win32 句柄/卷标志重写 `query_volumes_devdrive_info`；在单次 `audit` 与 `governor` 周期内共享卷列表、计划任务、TCP 表及 VHDX 遍历成果；在 `governor` 中持久化复用 `PdhSampler`；WOF 压缩前直接跳过已压缩文件；`snapshot_processes(true)` 复用内核 `Reserved7` 累计 I/O 计数并消除 `utf16_decode_with_lower` 3 遍冗余 ASCII 扫描。
- **O(1) 硬件缓存与单飞刷新**：新增 `GetLogicalProcessorInformationEx`（支持 >64 逻辑核/多处理器组）+ `OnceLock` 拓扑缓存、NVML/`NtSetSystemInformation` 函数指针缓存、`is_rotational_disk`/`query_volume_cluster_bytes` 定长盘符缓存与单飞互斥防并发刷新；审计基线与构建清单热路径改为零中间 Map 的强类型 `#[derive(Serialize)]`。

### 架构与变更（Changed）
- **SSOT 常量收敛、消除双重默认与 `static_regex!` 宏**：上线强类型 `ActionTier`（统一 `CON-DISK-01` 至 `T2_USER_APPROVAL_GATED`），消除 `runtime_trend_max_rows`（统一 `3072`）、`CON-LOG-01` 天数（收敛至 `LoggingPolicy`）、`:3435` 端口以及 `ThresholdsCfg::resolved_*` 的分散字面值；集中管理 `REG_*`/`EXE_*`/`TASK_*` 与超时常量；提供 `maint_core::static_regex!` 消除 7 处独立 `expect_used` 豁免；部署与发版异常改抛强类型 `MaintError`，并扩展 `ssot_drift` 消除测试路径硬编码。

### 文档完善（Documentation）
- **双语架构与内核指南更新（`793cc2f`）**：同步将中英文双语文档库（`README`、架构演进史、Win32 内核原语、配置泛化指南、Agent 导读与遥测契约）更新至 `v0.16.0`。

## [0.15.1] - 2026-12-04

### 问题修复（Fixed）
- **修复 GitHub Release CycloneDX SBOM 生成引号解析问题（`e00b815`）**：改用 PowerShell 字面量 Here-String 执行 Python SBOM 脚本，消除 `\"` 转义截断导致的 CI 发版失败，确保完整产出 Windows 发行包、SBOM 与 SLSA 溯源证明，并刷新双语验证日期元数据。

## [0.15.0] - 2026-12-04

> **版本亮点速览（`v0.15.0`）**：
> - **AI 助手（MCP 2.0）安全闭环更严密**：严格按当前 Profile 与开关裁剪可调用工具及巡检目标；当关闭变更权限时，彻底禁止通过 MCP 触发网络或配置修改；规范参数错误（`-32602`）与通知协议。
> - **后台监控更轻更快、护盘更精细**：直接从内核进程表 `Reserved7` 读取累计 I/O 字节（每次 `RuntimeGovernor` 采样免去 4 个额外线程与逐进程句柄打开）；加速 MFT 全卷索引、`<= 4 KiB` 去重跳检与 `Aho-Corasick` 会话清洗。
> - **通用环境感知与开源协作完善**：完整覆盖 A–Z 全盘符与无点号 Dev Drive 工具链缓存保护；修复普通用户权限下 Defender 排除项探测失真；完善自动化标签、PR/Issue 分流与不可变安全发版流水线。

### 新增能力（Added）
- **泛化全盘符与开发工具链探测（`#10`，`dbc7fa3`）**：统一收敛 `TOOLCHAIN_CACHE_ENV_KEYS`、`TOOLCHAIN_PROBES`（新增 `bun`、`dotnet`、`npm`、`pip` 探测）与 `%APPDATA%\go\env` 回退解析，并将 `gc_drive_key` 扩展至任意 `A–Z` 盘符。
- **低磨损有界容器与双守护公共底座（`dbc7fa3`）**：上线基于 `memchr` 高水位惰性压缩的 `RollingStore<T>`（覆盖 `deploy-audit.jsonl` 与 `sessions-index.jsonl`）、平摊 $O(1)$ 的 `BoundedLruCache<K, V>`、`BoundedRing<T, N>`、`BoundedTopK<T>`、`RunningStats`、栈上 UTF-16 零堆路径 `with_wide_nul`、统一 `DIR_CONTEXT` / `logs\incidents` 路径真源与共用 `maint_win32::daemon_rt`。
- **左移发布与 GitHub 协作自动化（`#11`，`449c350`，`353d351`）**：为 `maint-dev release` 增加 `--reuse-prebuilt-bins` 避免重复 LTO 编译；在本地 `git push` 与 Pre-Push Hook 中强制校验 Annotated Tag 与 `Cargo.toml` 版本一致性；引入声明式标签体系（`labels.yml` + `labels-sync.yml`）、PR 标题与变更规模门禁（`pr-review.yml`）、结构化 Issue 表单自动分流以及 `Draft -> SLSA 溯源 -> Publish` 不可变发行流程。

### 安全加固（Security）
- **严格工具面与权限边界（`d32fbd7`）**：在 MCP 请求派发路径补全 `is_tool_exposed` 与 `maint_inspect` target 能力核验；将 `maint_net_config` 与含写操作语义的 `maint_extensions` 严格纳入 `expose_mutation_tools = true` 门控；当写权限关闭时将 `maint_maintain` 安全降级为只读 `audit`；全 Profile 默认保持 `dryRun = true`。
- **JSON-RPC 2.0 与 CLI 契约对齐（`d32fbd7`）**：为非法枚举与未知参数补充 `-32602` 明确报错；正确区分无回复 JSON-RPC Notification 与 `"id": null` 请求；对 MCP 资源读取设置大小/条数上限（`2 MiB` / `20` 条）；统一参数解析退出码 `30` 与 DoH 退出码 `0`/`1`，并补全 CLI 命令帮助与 `schema` 元数据。

### 性能优化（Performance）
- **免额外线程的内核 SoA I/O 采集（`d32fbd7`）**：直接在 `ProcessTableSoA` 中读取 `SYSTEM_PROCESS_INFORMATION::Reserved7[3..=4]`（`spi_io_transfer_bytes`），配合 $O(1)$ `OpenProcess` + `GetExitCodeProcess` 进程存活判定，取消后台调速器每拍的额外线程与反复 `GetProcessIoCounters` 调用。
- **MFT、去重、清理与 SQLite 全面提速（`d32fbd7`）**：为 NTFS MFT FRN 构建增加目录路径记忆化缓存；在 WOF 压缩与统计前检查 `FILE_ATTR_CLOUD_PLACEHOLDER_MASK` 云盘离线存根保护；对 `<= 4 KiB` 小文件跳过冗余的去重全量哈希；增加无锁 ReFS 盘符缓存、流式 `Aho-Corasick` 会话模板剥离、`usage-ledger.sqlite` 覆盖索引与无锁 WAL 检查点整理，以及零拷贝 `ToolArgsPreview<'a>` 预览提取。

### 架构与变更（Changed）
- **淘汰旧版兼容层与补齐文档（`dbc7fa3`，`930b113`）**：正式退役 `CLEAN_CATALOG` 中间包装、`scan_audit_findings_zoned`、`ElevationRegistry` 旧版 v1 数组、`PortsConfig` 遗留 `clash_mixed`/`proxy_bridge_socks` 字段与旧版 `wsl_audit` 键名；将 `LzxPolicyMatcher` 升级为 `AcPatternMatcher` + `PathPrefixTrie`，热路径全面采用强类型 `#[derive(Serialize)]` 与缓存 MCP Schema，并新增本中文更新日志 `CHANGELOG.zh-CN.md`。

### 问题修复（Fixed）
- **修复普通权限 Defender 排除路径数失真（`#8`，`75fddfe`）**：Medium-IL 遇到注册表 `ERROR_ACCESS_DENIED` 不再错误归零，改为 `Option<usize>` 并通过只读 WMI（`MSFT_MpPreference`）回退探测。
- **修复无点号 Dev Drive 缓存误清理/压缩（`#9`，`75fddfe`）**：完善 `LzxPolicyMatcher`、`kondo`、`B1`（`NUGET_PACKAGES`）与 `A13`（`RUSTUP_HOME`）的环境变量根目录防护，并在记录清理释放量前先规范化真实路径。
- **修复 CI 安全扫描与发版契约断言（`75fddfe`，`784b638`）**：升级 `ossf/scorecard-action` 至 `v2.6.0`、改用原生 `gh release create --verify-tag`，并更新 `verify-prod`（`ops_verify.rs`）以匹配精简生产路由语义退出码 `30`。

## [0.14.4] - 2026-12-04

### 性能优化（Performance）
- **全链路内核热路径与 SoA 零拷贝重构（`74ca9aa`）**：打通 `audit/hw_probe.rs`、`audit/probe_helpers.rs` 与 `governor/runner.rs` 端到端 `ProcessTableSoA` 消费，新增 `compute_proc_perf_deltas_soa` 消除中间 AoS 结构体反复转换开销；重构 `pdh_sampler.rs` 数组计数器采样为预分配缓冲复用（`fetch_pdh_array_into`、`collect_sum_array`、`collect_disk_array`）；按进程一次性缓存 `system_page_size_bytes()` 与管理员权限探测 `IsInRole`；`dedup` 边缘缓存切换至 `FastHashMap`；`memcache` 引入强类型 SoA 构建管线（`memcache_3072_report_build` 降至 `7.31 ms` `-25.5%`，`sandbox_plan_clean` 降至 `338.19 ms` `-60.6%`）。

### 架构与变更（Changed）
- **Win32 RAII 托管与 SSOT 配置缓存普及（`74ca9aa`）**：在 `os_env.rs` 统一收敛 `OwnedWinHandle`、`OwnedScHandle` 与 `ComApartmentGuard` RAII 句柄守卫；将日志/策略高频读取切入 `cached_logging_policy` 与 `update_policy_local_overlay`；泛化 `LzxPolicyMatcher` 与 `gc_drive_key` 盘符推导并整理 99 个文件中的协议适配器。

## [0.14.3] - 2026-12-04

### 新增能力（Added）
- **跨完整性级别 Standby List 救援与 WSL 三态精细调控（`15f7418`）**：上线 `evaluate_low_priority_standby_rescue`（`os_cpu.rs`）与高权限 `maintd-sys` `Global\MaintSysMemRescue` 零载荷信号机制，区分冷备用缓存膨胀与活跃内存压力；上线受保护的闲置进程工作集修剪 `trim_process_working_set_measured`（自动跳过 PID `<= 4`、前台窗口、`vmmem*`、CPU/IO 活跃进程及 `DEFAULT_WS_TRIM_PROTECTED_NAMES`），新增 WSL 计算进程判定（`is_wsl_compute_worker_comm`）与配置驱动的 `OrphanPruneRuleSpec` 规则。

### 问题修复（Fixed）
- **修正 `verify-prod` 可选网络守护进程互斥锁断言（`ced98db`）**：`verify-prod --expect-daemons` 始终验证用户态 `userDaemon`，仅当开启 `network_profile.enabled` 或显式传入 `--expect-network-proxy` 时才检查 `sysDaemon` 互斥锁，避免默认中立安装误报失败。

## [0.14.2] - 2026-12-04

### 问题修复（Fixed）
- **基于 SIMD `memmem` 精确识别本地 `file:///` URI（`6941a6b`）**：在 `maint-core::sync` 新增 `contains_local_file_uri` 并在 `docs-verify` 与 `verify-prod` 共享，只拦截真实磁盘 URI 链接而不误伤说明文档中的协议字面介绍。

### 性能优化（Performance）
- **16-CGU 混合 FatLTO 编译与 `sandbox_plan_clean` 沙箱彻底隔离（`7170311`，`a3df8ab`）**：在 `[profile.release]` 恢复 `lto = "fat"` + `codegen-units = 16` 兼顾多核并行编译速度与紧凑零警告剥离体积，合并 `maintd-user` / `maintd-sys` 构建步骤缩短编译时间，并向 `sandbox_plan_clean` 注入隔离环境变量根除宿主机系统临时目录抖动。

## [0.14.1] - 2026-12-03

### 问题修复（Fixed）
- **PE32+ 零 `.pdb` 剥离与 MSVC 2 MiB 栈空间对齐（`12667ac`，`545d60f`，`fbc4625`）**：向 MSVC `link.exe` 传入 `/DEBUG:NONE` 并设置 `debug = 0`；在 `pe_audit` 按条目类型严格甄别 DebugDirectory（允许惰性 MSVC 结构标签、严禁 CodeView/PDB 路径残留）；在 `check_no_pdbs_in` 忽略 Cargo 构建中间目录 scratch 仅严审顶层发行制品；对大型 CLI 结构体实施 `Box` 堆分配并传 `/STACK:2097152` 消除未优化 Debug 构建下的 `0xC00000FD` 栈溢出。
- **MFT 截断保护、多语言系统码页与 RustSec 安全依赖升级（`50e8a64`，`bb64666`）**：`FSCTL_ENUM_USN_DATA` 触及 `rec_cap` 上限时安全返回 `None`；`dedup` `Auto` 模式将 MFT 限定于盘符根目录；新增 `decode_win_cli_bytes_with_codepages` 解决多语言本地码页测试兼容；升级 `rusqlite` 至 `0.43.0`（解决 `RUSTSEC-2026-0459`），放紧 Markdown `file:///` 规则并升级 GitHub Actions 至最新版本。

### 工程与流水线（CI & Build）
- **CI 结构化诊断与仓库主页徽章接通（`2f814c4`，`e42103e`，`597ac1f`）**：增加工作流测试失败上下文与发行契约注解；在根 `Cargo.toml` 写入 GitHub 主页元数据并为双语 `README` 接入实时 CI、Security 与 Release 状态徽章。

## [0.14.0] - 2026-12-03

### 新增能力（Added）
- **原生 `NtQueryDirectoryFileEx` 内核遍历、SWAR 小写化与 Standby `0..=7` 剖析（`691c5a5`）**：将内核目录引擎升级至原生 `NtQueryDirectoryFileEx(FileIdFullDirectoryInformation)`（80 字节精确帧头防短名截断），内置 `FILE_ATTR_CLOUD_PLACEHOLDER_MASK` 防云盘回源水合与 `SHGetKnownFolderPath` 无环境变量定位；新增 `SystemMemoryListInformation` Standby Priority `0..=7` 内存分析、零系统调用 `KUSER_SHARED_DATA` 中断时钟、64-bit SWAR 栈上 UTF-16 小写化与全链路 `ProcessTableSoA` 迁移；收敛 `TOOLCHAIN_CACHE_ENV_KEYS` 与 `KNOWN_AGENT_STORE_SPECS`，引入 `AcPatternMatcher` USN 脏区分类与 `memchr` 趋势预过滤，扩充 Winapp2 与 Kondo 清理生态。

### 工程与流水线（CI & Build）
- **双语门面现代化改造与供应链安全流水线落地（`7363733`）**：将双语 `README`、`AGENTS.md` 与技术指南全面同步至通用化标准，补齐 `.mcp.json.example`，新增 `security-audit.yml`（RustSec + UTF-8/BOM/`file:///`/Commit Lint）并全面升级 CI/Bench/Release/Dependabot/PR 与 Issue 模板。

## [0.13.2] - 2026-12-03

### 问题修复（Fixed）
- **发行文档链接净化与计划任务守护重启防抖（`ae1f5d3`）**：新增多根目录探测 `rewrite_unresolvable_doc_links_for_doc` 使随包 `agent-telemetry-contract.md` 稳定通过现网 `docs-verify`；在 `uac_worker::fs_ops` 为 Task Scheduler 重启增加退避重试。

## [0.13.1] - 2026-12-03

### 新增能力（Added）
- **中立配置核心泛化与按需 MCP 扩展面板（`3ea5e78`）**：维持 `policy.json` 绝对跨机中立，通过 `init --discover` 写入局部覆盖层 `policy.local.json`，新增按需露出（9→10 工具动态切换、`dryRun=true` 门控、禁止 Shell 包装器）的 `maint_extensions` MCP 工具。
- **原生 DXGI GPU / IOCTL NVMe / 无 `pnputil` 驱动审计与路径真源库（`3ea5e78`）**：新增 DXGI 1.1 `<2 ms` GPU 枚举、`IOCTL_STORAGE_QUERY_PROPERTY` (`id=49`) NVMe 测温、`%WINDIR%\INF\oem*.inf` + `SetupGetInfDriverStoreLocationW` 原生驱动审计、多源 `list_installed_app_footprints`、`.NET`/`CMake`/`Unreal` 项目标记、`find_dangling_reparse_points` 失效重解析点检测、统一 `HomePaths`/`OutPaths`/`RepoPaths` 与保守 Diff 影响面 SemVer 分级器。

### 性能优化（Performance）
- **并发重叠与缓冲复用大幅加速（`3ea5e78`）**：并发重构 `build_security_section` 并将 `run_runtime_governor` 探测重叠进 `500 ms` PDH 采样窗口（`live_audit_security` `1031 ms -> ~502 ms`，`live_governor_dry` `1668 ms -> ~847 ms`）；引入零分配 `\\?\` WOF 探测与搜索模板复用、`FILE_FLAG_SEQUENTIAL_SCAN` + 机械盘并发限流、跨模块共享 TTL `$MFT` 快照缓存与 `FindFirstFileExW` 遍历。

### 文档完善（Documentation）
- **全套双语技术架构文档重建与 34 文件日期校对（`3ea5e78`）**：重建中英文演进编年史、配置架构、Win32 内核原语、Agent 指南与契约手册，更新工作流适配 `maint-dev.exe`，扩展 `docs-verify` 校验验证日期。

## [0.13.0] - 2026-12-03

### 新增能力（Added）
- **权威 Win32 清理原语、MFT FRN 全卷索引与系统存储审计（`8a76ac6`）**：
  - `maint-core`：新增 `CleanBehaviorCfg`、`WofAlgorithm`/`AutoGcCfg`、`RuntimeMonCfg` 救援与 EcoQoS 开关、`RegisteredRuleSpec::{detect_paths, service_deps}` 与零堆 `GlobFiles` 匹配器。
  - `maint-win32`：新增 `rstrtmgr.dll` 文件锁持有者归因（`lock_probe.rs`）、原生 `virtdisk.dll` 离线 VHDX 压缩（`vhd_compact.rs`，替代 `diskpart`）、泛化 WOF + 4 KiB 零堆香农熵预跳（`wof.rs`）、静默回收站 `SHEmptyRecycleBinW` 与稀疏文件打孔 `FSCTL_SET_ZERO_DATA`、`ProcessEcoQosGuard`、受控 `ScopedServicePauseGuard`、单遍 `FSCTL_ENUM_USN_DATA` MFT FRN 全卷索引（`usn_journal.rs`）及 `msi.dll` + `DriverStore` 只读审计（`sys_store_audit.rs`）。
  - `maint-analytics` / `maint-cli` / `maintd-user`：打通锁源日志追踪、`dedup --scan-backend auto|mft|worksteal`、`A16`/`A17` 审计，以及白名单 T3 `quarantine_orphan_msi`、`oem*.inf` 与 `DISM /StartComponentCleanup` 可逆处置。

### 性能优化（Performance）
- **消除 `Quick` 体检 `%TEMP%` 与 `.vscode` 扫描瓶颈（`0ba6579`）**：上线单遍 `FindFirstFileExW(FindExInfoBasic | LARGE_FETCH)`（`list_top_level_entries_win32`）消灭 2.1 万文件的逐项 `stat` 调用（`os_temp` `2005 ms -> 106 ms`），配合 `RuleEvalOpts` 裁剪无谓的全子树体积计算（`caches_blindspot` `3343 ms -> 330 ms`）及 WMI/COM 并发执行。

## [0.12.0] - 2026-12-03

### 新增能力（Added）
- **无锁内核事件环、USN 脏区掩码、SoA 原地复用与去重加固（`543e72c`）**：`maint-core` 增加 `InlineText<N>`（`N<=255`）与零 SipHash `U64PassBuild` 驻留表/前缀树桶；`maint-win32` 增加 NTFS worksteal 回落与自旋/让渡/休眠三段退避、`ProcessTableSoA::refresh_from_kernel` 原地缓冲复用及 `LockFreeRing` 内核事件环；`maint-analytics` & `maintd-sys` 支持去重 NTFS/ReFS 硬链接跳过、按算法独立二进制边缘缓存、严格 `sha256` 字段校验及 `cUsnDirtyPrefixes` 脏区掩码并持续排空写入状态快照。

## [0.11.0] - 2026-12-02

### 新增能力（Added）
- **配置驱动中立网络栈、首次安装公示与泛型对象池（`82b708f`）**：将站点代理、端口及 DoH 专有设置抽离至可选命名预设（`preset_local_ports`、`preset_proxypair`），保持默认态 `network_profile.enabled = false`（`neutral`）跨机器通用；上线 `NetworkManagementDisclosure` 首次安装监听端口公示（`init --network-mode ask|managed|skip|preset`）与 MCP `maint_net_config` 实时配置管理（带 LKG 校验与守护热重载）；实现泛型 `ConfigSnapshotCache<T>`、共享内核/UTF-16 缓冲区池与强类型 MCP 分发辅助原语，将所有配置加载切换至共享快照池。

### 性能优化（Performance）
- **单遍进程快照、WinHTTP 池化与 Zone 应急冷却**：重构 `snapshot_processes` 单遍扫描（`-53.1%` 降至 `6.65 ms`），池化 NTFS/WinHTTP 缓冲并加入同盘 `120s` 应急扫描冷却期。

## [0.10.0] - 2026-12-02

### 新增能力（Added）
- **`maint-dev` 开发域物理隔离与外部数据盘低水位看护（`f9ef19b`）**：将 `release`/`changelog`/`bench` 剥离进独立的 `maint-dev.exe`（`--features dev-ops`），缩小生产 `maint.exe` 攻击面；新增 `watched_data_drives` 外部数据盘低水位监控。

### 性能优化（Performance）
- **二进制瘦身 `-48%` 与 DriftSort 泛型消胀**：为工作区定制 `opt-level = "s"` + 核心计算 Crate `opt-level = 3` 混合策略、从守护进程卸载 SQLite 特性并抽出非内联通用浮点排序器 `sort_f64_by_total`，使 `maint.exe` 降至 `8.06 MB`（`-26.25%`）、`maintd-sys.exe` 降至 `2.23 MB`（`-31.51%`）、`maintd-user.exe` 降至 `3.76 MB`（`-48.31%`）。

## [0.9.0] - 2026-12-02

### 新增能力（Added）
- **开源清理生态核心算法融汇与 USN 游标（`19d5ba3`）**：引入 `< 0.1 ms` `FSCTL_QUERY_USN_JOURNAL` 卷变动探测、Monorepo Cargo 构建桶精准归因、精细应用子缓存目标、WOF LZX 熵预筛选与 4 KiB 头部去重边缘缓存。

## [0.8.0] - 2026-12-02

### 新增能力（Added）
- **运行时 AVX2/SSE2、Aho-Corasick 流与 `ComputeGuard` 硬件护航（`ee766c6`）**：上线封顶 256-bit 的运行时 `simd_utf16`、`BackgroundThreadPriorityGuard` + NVMe 测温防过热守卫、AC 自动机/`memchr` 日志脱敏与 `memcache` SoA 列式重构。

### 性能优化（Performance）
- **微内核基准大幅提速**：`memcache_3072_report_build` 加速 **51.1%**（`20.41 ms -> 9.99 ms`），日志异常签名检测提速 **22.6%**，脱敏提速 **13.7%**。

## [0.7.0] - 2026-12-02

### 新增能力（Added）
- **`PathPrefixTrie`、`ProbeIR` 泛型与 `FileId` 硬链接去重（`c8e97f9`）**：新增组件级大小写无关前缀防御树（$O(\text{depth})$）、无状态 `ProbeIR` / `HostRuleEvaluator` 投影、NTFS `FileId` 硬链接识别、MCP 自定义 AutoGC 发现与三 Crate 微基准测试集。

## [0.6.0] - 2026-12-02

### 新增能力（Added）
- **影子 UAC 部署、自动回滚与守护热重载流水线（`4dc5aca`）**：实现事务级 Shadow UAC 部署与自动失败回滚、`catalog.rs`/`network_cfg.rs` 规范化真源目录、`PoolStats` 有界缓冲/正则/配置热加载池及守护联动监督。

## [0.5.0] - 2026-12-02

### 新增能力（Added）
- **动态水位与配置外置化内核阈值（`b8a9675`）**：将扫描、分诊、AutoGC 与守护调度阈值全部外置为 SSOT `Policy` 结构，支持按真实磁盘可用空间动态标定 AutoGC 水位线。

## [0.4.0] - 2026-12-02

### 新增能力（Added）
- **手册台账引擎、泛化探针与安全 WSL 清理（`7d47b32`）**：新增无 BOM 手册历史段落解析维护（`ops_manual.rs`）、仅扫描运行中发行版而不唤醒休眠虚拟机的 `wsl_clean.rs`，以及扩展注册表/计划任务探针。

### 性能优化（Performance）
- **限制 `A1`/`A12`/`A14` 扫描上界（`fee74a9`）**：压降慢路径枚举消耗并调优 `Quick` 应急阈值，`usage_ledger_query_analytics_1k` 提速 **14%** 至 `1,317.9 us`。

## [0.3.0] - 2026-12-02

### 新增能力（Added）
- **纯 OS 无关 Zone/Rule 内核与 MCP v2 路由扩展（`2ca58b4`）**：抽出解耦 Win32 I/O 的 `RecognitionZoneSpec` 与纯规则求值原语（`pal.rs`），并扩展 MCP v2 服务路由与注册表/NTFS 辅助探针。

## [0.2.7] - 2026-12-02

### 问题修复（Fixed）
- **修复压缩包会话、SQLite 缓存与旧版 LZX 账本识别（`2967baa`）**：采用原生路径拼接对齐 `sha256(<db_path>#<session_id>)` 找回 `opencode` 与 `zcode` 命中记录，补齐 `antigravity` `transcript_full.jsonl` 回落、Codex/WorkBuddy 蒸馏去重及 `LZX Compact` 历史类别统计。

## [0.2.6] - 2026-12-02

### 新增能力（Added）
- **开关机/睡眠生命周期持久化与冷启动静默保护（`6083c52`）**：
  - 守护进程新增隐藏消息窗口响应 `WM_QUERYENDSESSION`/`PBT_APMSUSPEND`，持久化 `cleanShutdown` / `bootTimeUtc` 并在异常重启后自动清理孤儿锁。
  - 新增 `boot_quiet_minutes`（15m）冷启动静默保护与 `--ignore-boot-quiet` 覆盖开关；完善 `m6.heavyWorkerDetails`、`m9.vhdxFootprints`、`m9.devDriveVolumes`、SMART 健康字段及扩展本地推理索引只读探测（`unindexedTotal` / `unindexedWarning`）。

### 问题修复（Fixed）
- **修正 `rUsedGb` / `watermarkAfter`、`GC-09` LZX 权限归因与开机快照去重（`6083c52`）**：修正清理后水位统计、`AUDIT_ONLY` 归类、`±60s` `bootTimeUtc` 快照去重及调速告警分类。

## [0.2.5] - 2026-12-01

### 新增能力（Added）
- **可溯源发行档案（`vX.Y.Z.md`）与现网部署台账（`516a5c5`）**：在 `maint release` 自动汇总 Diff 统计、测试计数与基准对比生成 `docs/releases/vX.Y.Z.md`；`deploy`/`verify-prod` 自动原子维护 `releases/deployments.jsonl`；新增 `maint releases` 与 MCP `maint_releases`。

### 问题修复（Fixed）
- **基准门禁失败输出精确超标指标名称与阈值（`01fda6d`）**：在发版门禁拦截时精确汇报失败层级、指标名、实测值与 SLA 上限。

## [0.2.4] - 2026-12-01

### 新增能力（Added）
- **实时 GC 水位校正、工具链单遍扫描与 CleanCatalog 扩展（`2261d5f`）**：`report gc` 动态校正过期水位；新增零子进程 13 种 `PATH` 工具链、Windows 优化状态及 4 种重负载进程家族识别，`cli_capabilities_jsonl` 从 `305.14 ms` 降至 `166.96 ms`。

## [0.2.3] - 2026-12-01

### 新增能力（Added）
- **重复 SQLite 账本自动迁移清洗、句柄归因与体积优化（`43a8285`）**：自动合并清理重复 `usage-ledger.sqlite`、为 `CON-MEM-03` 补充高占用句柄/GDI TOP 归因、调优冷启动 `audit --scope Quick`（`1412.93 ms -> 1146.90 ms`）并扩展 MCP 至 13 个工具与 `--target dedup`。

## [0.2.2] - 2026-12-01

### 新增能力（Added）
- **自动化更新日志校验与 Conventional Commits Git Hook（`4aa5a2e`）**：引入 `maint_core::changelog`、`maint changelog` 命令族、`.githooks/commit-msg` 门禁、`ReleaseFileGuard` 发版异常原子回滚与 `verify-prod` 日志校验。

## [0.2.1] - 2026-12-01

### 新增能力（Added）
- **CleanCatalog 规则元数据、`kondo` 清理、ReFS 去重与 SQLite 整理（`fdf92fe`，`32f2a1a`）**：引入 CleanerML 风格规则清单、工程构建残留扫描、`maint dedup` ReFS 块克隆去重、WAL `VACUUM` 维护、OS 边界隔离与大文件模块切分。

## [0.2.0] - 2026-12-01

### 新增能力（Added）
- **三层防退化基准门禁体系与 GitHub 开源仓库基础设施**：搭建零第三方依赖 Rust 微基准、PE32+ 体积与沙箱 SLA 检查（`benches/baseline.json`），启用发版前 `--run-bench` 拦截；上线中英文双语主页、CI 工作流、`CONTRIBUTING.md` 与安全策略文档。

### 架构与变更（Changed）
- **全原生 Rust 脚本收敛、无控制台闪烁托管与 4-Zone 自适应调度**：将 `deploy`、`verify-prod`、COM 任务托管（`maint tasks`）与 `uac-batch` 全部收敛入 Rust，借由无窗口子系统守护彻底消除登录控制台窗口闪烁；落地 4-Zone SSD 防磨损轮巡、`3s/9s` 退避调速、`0..15m` 冷启动包络归并、22 条 `CON-*` 规则基线以及 Medium-IL 用户态深度指标采集。

## [0.1.0] - 2026-11-30

### 新增能力（Added）
- **6-Crate 纯 Rust 维护内核首发**：正式替代碎片化 PowerShell 维护脚本，落地跨平台 `maint-core`、Win32/NT/PDH 层 `maint-win32`、审计清理分析引擎 `maint-analytics`、`maint.exe` CLI/MCP、双完整性级别守护进程 `maintd-user.exe` / `maintd-sys.exe`、可逆 30 分钟 TTL SHA-256 隔离箱、WAL SQLite 会话台账及零测试路由剥离（`#[cfg(feature = "testing")]`）。
