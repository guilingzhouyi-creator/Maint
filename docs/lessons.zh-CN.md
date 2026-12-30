<!-- reviewed-through: 9f29d475 (2026-12-27) -->
# 历史合入与发布复盘台账（Lessons）

> [English](lessons.md) · [简体中文](lessons.zh-CN.md) · [文档中心](README.zh-CN.md) · [贡献审查](contributors.zh-CN.md) · [提交与发布规范](commit-and-release-standard.zh-CN.md)
>
> 最后验证：2026-12-30（`v5.5.0`）

记录在 PR 审查、Git Hooks 与发布过程中捕获的真实踩坑。**升格规则**：同一根因累计出现 **3 次**，必须固化为 CI 门禁、`ast-grep` 规则、回归单测或 `AGENTS.md` 硬约束。

---

## 现行教训清单

| 规则 | 原因 | 证据 | 次数 |
| :--- | :--- | :--- | :--- |
| 夹具测试调用 `git` 前必须剥离继承的 `GIT_*` 环境变量 | 钩子会注入 `GIT_DIR`、`GIT_WORK_TREE`、`GIT_INDEX_FILE`；子进程继承后会误写父仓分支甚至修改 `core.bare = true` | PR #50（`df4969e3`，意外产生 `small-fix` 分支）；后续外部仓库 `pre-push` 亦复现同因 | 2 |
| `Cargo.toml` 改为 `license-file` 时须同步校验 `cargo-deny` | 非 OSI 自定义协议（如 `MITNC-1.0`）会触发 `no-license-field` / `unlicensed`；对 `publish = false` 工作区配 `private = { ignore = true }`，或用 `[[licenses.clarify]]` 锁定哈希 | PR #53（`76d1fd6f`） | 1 |
| 合入预告性新 crate 目录注册前须先对齐 RFC 与无头边界 | `Trusted Base-Branch Gate` 读取 `main` 上的 `classify_repo_area`，因此贡献者会提前注册目录；须先确认是否符合无头架构再放行 | PR #57（`maint-desk` 讨论） | 1 |
| PR 合入必须绑定已审查的精确 Head SHA（`--match-head-commit`） | 审查后 rebase 或新推送会导致部分检查被 `cancelled`，裸跑 merge 可能带入未经验证的新提交 | PR #53 rebase 周期；已由 `maint-dev git merge-pr` 制度化 | 2 |
| `cancelled` CI 绝不算绿灯；发布须强制核对最高 SemVer 的 `Latest` 标记 | 被取消的工作流不代表通过；补发或重跑旧版本标签会误抢占 GitHub `Latest` | `auto-release-tag.yml` 与 `release.yml` Highest-SemVer 护栏 | 1 |
| 修改 Windows 路径时同步检查跨平台 `#[cfg(not(windows))]` 编译 | 仅在 Windows 验证可能遗漏 Linux `clippy` / `rustdoc` / Miri 下的条件编译与文档链接问题 | PR #42、PR #43、PR #45 | 3 *（已升格入 Linux CI 矩阵）* |
| 归并型时间序列存储必须独立记录 `lastSampleAt`，不能仅对比保留的基准 `capturedAt` | 保留较早行时间戳会导致重复回放新样本时 `same_sample == false`、计数器递增并反复触发 NTFS `sync_data()` 尖峰（修复后 `windows-latest` 从 `4,684.6 us` 降至 `226.1 us`） | PR #77（`9f29d475`、`boot_snapshots.rs`） | 1 |
| 周期探针仅在状态跃迁时置 `changed = true`，并确保每个 `has_dir_watch` 标志实际接通 | `60s` `https_probe` 无条件置脏绕过了 `300s` 快照节流并把轮询压回 `3s`，造成 `~19 ops/s` `Other I/O`（修复后稳态降约 `78%`） | PR #77（`9f29d475`、`https_probe.rs`、`lifecycle.rs`、`policy_reload.rs`） | 1 |
| 执行 `maint deploy` 时必须显式传入 `--target <MAINT_HOME>` | 省略 `--target` 会默认写入状态目录 `%LOCALAPPDATA%\Maint`（含历史 `.pre-migrate.bak`）并改写计划任务路径 | `v5.3.1` 现网部署与 `README.zh-CN.md` 修正 | 1 |
| 将 `release.yml` 失败告警拆分为独立最小权限 job（`issues: write`） | 放在构建 job 内因缺少 `issues: write` 权限在失败时会报 `403 Resource not accessible by integration` | `v5.2.0` 发布告警异常；PR #77（`9f29d475`）修复 | 1 |

---

## 维护节奏

每次批量复盘已合入 PR 或发布异常后，更新顶部的 `reviewed-through` 水位线。条目须保持事实化、简洁并关联具体 PR、提交或门禁规则。
