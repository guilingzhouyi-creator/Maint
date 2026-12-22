<!-- reviewed-through: 7d72a45f (2026-12-22) -->
# 历史合入与发布复盘台账（Lessons）

> [English](lessons.md) · [简体中文](lessons.zh-CN.md) · [文档中心](README.zh-CN.md) · [贡献审查](contributors.zh-CN.md) · [提交与发布规范](commit-and-release-standard.zh-CN.md)
>
> 最后验证：2026-12-22（`v5.1.1`）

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

---

## 维护节奏

每次批量复盘已合入 PR 或发布异常后，更新顶部的 `reviewed-through` 水位线。条目须保持事实化、简洁并关联具体 PR、提交或门禁规则。
