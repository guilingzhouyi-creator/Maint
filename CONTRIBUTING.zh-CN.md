# 参与贡献（`Maint`）

> [English](CONTRIBUTING.md) · [简体中文](CONTRIBUTING.zh-CN.md) · [AI Agent 总纲](AGENTS.md) · [文档中心](docs/README.zh-CN.md) · [安全策略](SECURITY.zh-CN.md)
>
> 最后验证：2026-12-12（`v2.4.0`）

感谢关注并参与 **`Maint`** *(前身标识 `pc-maintenance-rs`)*。由于本项目作为 Windows 双完整性级别系统维护内核、存储调优器与 Agent 遥测后端运行，所有改动均须遵循以下工程红线与零退化门禁。

---

## 核心工程红线

1. **工作区零 Panic 与编译器级 Unsafe/文档门禁**：
   工作区在 `[workspace.lints]` 中统一将 `unwrap_used`、`expect_used`、`panic`、`panic_in_result_fn`、`todo`、`unimplemented`、`dbg_macro`、`missing_safety_doc`、`undocumented_unsafe_blocks` 与 `unsafe_op_in_unsafe_fn` 设为 **`deny`**，并配合 `clippy.toml`（`msrv = "1.89"`、禁用 `std::env::set_var` / `remove_var`）与 `rustfmt.toml`（100 列 + LF）。错误必须通过 `maint_core::MaintError` 或安全回退处理；每处 `unsafe` 块须带编译器强制校验的 `// SAFETY:` 说明，高风险 `#[allow(...)]` 须附具体 `// ALLOW_REASON:` 说明。
2. **双向 SSOT 契约一致性**：
   `crates/maint-analytics/src/audit/rules.rs` 中的 `CONSTRAINT_SPECS`（22 条 `CON-*`）必须与 `GovernanceMatrix::default_baseline()` / `governance-matrix.json` 保持严格双向同步，由 `ssot_drift` 测试强制把关。
3. **中立默认核心与边缘覆盖隔离**：
   严禁将个人目录、本机特定盘符、第三方站点进程或强制网络劫持写入核心源码默认值（`Policy::default()` / `policy.json`）。本机差异应通过 `maint init --discover`、`*.local.json`、`ports.json`、`network-stacks.local.json` 或 `NetworkPreset` 注入。
4. **OS 无关层、Win32 FFI 与显式 Crate 边界**：
   保持 `crates/maint-core` 纯 OS 无关（依赖 `pal::testing` 替身做单测）；所有 `windows` / `windows-sys` / `winreg` 与 `CREATE_NO_WINDOW` 原语集中在 `crates/maint-win32`；禁止在热路径拉起交互式 `powershell.exe` / `cmd.exe`；需要会话能力的上游 Crate 须显式依赖 `maint-sessions`（不再通过 `maint-analytics` 通配重导出）。
5. **生产域与开发域隔离及分包构建规范**：
   - 生产 `maint.exe` 绝不携带开发工具路由或 `testing`；`release`、`bench`、`compat`、`changelog`、`review`、`stats`、`docs-verify` 与 `git` 独占于独立非生产 Crate **`crates/maint-dev`**（**`maint-dev.exe`**），测试辅助逻辑锁定在 `#[cfg(feature = "testing")]`（保证 `DebugDirectory == 0` 且零 `.pdb`）。
   - 务必按包分别构建 `maint`、`maintd-user` 与 `maintd-sys`，防止特性合并把 `dedup`/`sqlite-sessions` 带入 `maintd-user.exe`。
   - 严格保持保守 SemVer（默认 `PATCH`；跨 Crate 公共契约 `feat` 可通过 `--follow-commits`/`--bump-minor` 升 `MINOR`；破坏性移除必须显式 `--bump-major --confirm-major`）。
6. **文档卫生与双语同步**：
   全部 Markdown 须保持无 BOM UTF-8、零占位词（禁止 `TODO`/`TBD`/`FIXME`/`待补`）、零内部开发阶段措辞与零 `file:///` URI；改动 CLI/MCP/规则契约时请同步更新对应 `*.md` 与 `*.zh-CN.md`。
7. **`v1.2.0-strict-governance` 兼容性与架构隔离清理门禁**：
   严禁在 `COMPAT_REGISTRY`（`crates/maint-dev/src/compat/mod.rs`）之外引入未登记的 `#[serde(alias)]`、`cfg_attr(..., serde(alias))`、Clap CLI 别名、环境变量 `.or_else()` 回退、`#[deprecated]` 残留、无 `// ALLOW_REASON:` 的危险 `#[allow(...)]`、热路径裸字面量 `Regex::new(...)`、敷衍/无注解 JSON 双读回退（外部解析仅限 `>=12` 字符实证 `// INTEROP_EXTERNAL:`）、Crate 特性隔离泄漏、遗留品牌引用或盘符/代理强耦合字段（`cFreeGb`/`rFreeGb`/`clashOnline`）。超限立即阻断 `cargo test`、`maint-dev compat gate`、`maint-dev compat diff`、`maint-dev git preflight` 与 CI。详见 [`docs/compat-policy.zh-CN.md`](docs/compat-policy.zh-CN.md)。

---

## 提交 PR 前自检清单

在仓库根目录执行以下命令（Windows 10/11 `pwsh`）：

```powershell
# 0. 克隆后一键启用仓库全套 Git Hooks（commit-msg / pre-commit / pre-push）
just install-hooks
# 或手动执行：
git config core.hooksPath .githooks

# 1. 代码格式化、6 矩阵 Clippy、严格 Rustdoc、双向契约与全量 nextest 测试
just fmt
just clippy
just doc
just contracts
just test

# 2. 供应链、AST 与工作流卫生门禁
cargo deny check
just ast-audit
just workflow-audit

# 3. 分别编译无调试生产二进制与开发版 maint-dev（按包隔离构建）
just build-prod
just build-dev

# 4. 推前全套门禁预检（写入预检戳）、自动差分审查、累计台账统计与沙箱基准校验
.\target\release-dev\maint-dev.exe git preflight --full
.\target\release-dev\maint-dev.exe review --base origin/main --format md
.\target\release-dev\maint-dev.exe stats --format md
.\target\release-dev\maint-dev.exe compat gate --format json
.\target\release-dev\maint-dev.exe compat diff --base origin/main --format md
.\target\release-dev\maint-dev.exe bench --sandbox-only --exe-path .\target\release\maint.exe

# 5. 文档契约校验与生产部署校验（将 <MAINT_HOME> 替换为初始化主目录）
.\target\release-dev\maint-dev.exe docs-verify --setup-dir .
.\target\release\maint.exe --home <MAINT_HOME> verify-prod --expect-daemons
```

若改动涉及多个模块或性能优化，请在 Git Commit 正文中列出简洁真实的要点列表，以便 `maint-dev changelog` 与 `docs/releases/v{major}.x/vX.Y.Z.md` 自动生成可溯源的发布档案。

---

## PR 审查、Issue 自动分诊与发行版标签（Tag）规范

- **PR 标题与自动标记**：PR 标题须遵循 Conventional Commits（`<type>(<scope>): <subject>`）。`.github/labeler.yml`（`actions/labeler`）按变更 Crate 路径自动标定 `area:*`，`pr-review.yml` 集成 `maint-dev review`（输出 SARIF 2.1.0 与 PR 摘要）、中英双语文档配对检查、`CON-*` SSOT 提示、`size/*` 分级、`breaking-change` 识别与新增 `unsafe` 审查提示。`.githooks/pre-push` 支持复用近期 `maint-dev git preflight --verify-stamp` 戳记以避免重复全量预检。
- **标签体系 SSOT**：全仓库标准标签集中声明于 `.github/labels.yml`，由 `labels-sync.yml` 幂等同步。
- **Issue 自动分诊**：`.github/ISSUE_TEMPLATE/*.yml` 结构化字段在开启 Issue 时由 `issue-triage.yml` 自动分配 `area:*`、`priority:*` 与 `status: needs-triage`；待维护者标记优先级或分诊结论后自动摘除 `needs-triage`。
- **附注 Tag 与不可变发行版**：生产发布标签（`vX.Y.Z`）必须为 **Annotated Tag**（`git tag -a vX.Y.Z -m "Release vX.Y.Z"`），且版本须与 `Cargo.toml` 和 `CHANGELOG.md` 严格一致，通过 `maint-dev git push --tag vX.Y.Z --approve` 单标签防限流推送。`.github/workflows/release.yml` 采用单次构建（`maint-dev release --reuse-prebuilt-bins`）、两段式 Draft 创建 → SLSA 溯源签名 → 转正发布流程以契合 Immutable Releases。
