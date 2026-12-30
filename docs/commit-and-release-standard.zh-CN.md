# 统一提交、合入与打标发布规范

> [English](commit-and-release-standard.md) · [简体中文](commit-and-release-standard.zh-CN.md) · [文档中心](README.zh-CN.md) · [参与贡献](../CONTRIBUTING.zh-CN.md) · [AI Agent 总纲](../AGENTS.md)
>
> 最后验证：2026-12-30（`v5.5.0`）

`Maint` 对本地提交、本地主干 `main` 压缩合入、远端 Pull Request 与注解发布标签（`vX.Y.Z`）执行**同一套单一权威规范**。本地钩子（`.githooks/`）与 CI（`.github/workflows/`）共同调用 `maint-dev`（`crates/dev/maint-dev/src/commit_spec/`），杜绝本地与远端规则漂移。

---

## 1. 提交与 Squash 合入信息格式（`CS001`–`CS012`）

所有非 `Merge`、非 `Revert` 提交或 Squash 合入信息必须符合以下布局：

```text
<type>(<scope>)[!]: <subject>

- <具体变更点 1>
- <具体变更点 2>
Impact: <受影响的 crate 或二进制档位>
Verification: <实测命令> (PASS)
```

### 规则速查

| 规则码 | 说明 |
| :--- | :--- |
| `CS001` | 提交信息不能为空。 |
| `CS002` | 首行必须满足 `<type>(<scope>)[!]: <subject>`。 |
| `CS003` | 允许类型：`feat`、`fix`、`perf`、`security`、`refactor`、`docs`、`style`、`test`、`build`、`ci`、`chore`（已移除旧 `sec` 别名）。 |
| `CS004` | `scope` 必填，仅允许 ASCII 字母、数字、`-`、`_`、`.`、`,`、`/` 与空格。 |
| `CS005` | 标题总长 `<= 88` 字符；`<subject>` `>= 6` 字符、末尾不加句号 `.`、禁止空洞词（`update`、`fix`、`wip`、`temp`、`misc`、`changes`、`stuff`、`cleanup`）。 |
| `CS006` | 第 2 行必须为空行，清晰分隔标题与正文。 |
| `CS007` | 正文必须包含实质变更说明（不可仅复述标题）。 |
| `CS008` | 必须包含 `Verification:` 行及显式结论（`PASS`、`FAIL`、`SKIPPED`、`BLOCKED` 或 `NOT RUN`）。 |
| `CS009` | 标题 `!` 标记与正文 `BREAKING CHANGE: <迁移说明>` 必须严格成对一致。 |
| `CS010` | Issue 引用须为 `Fixes #N` / `Closes #N` / `Refs #N`；身份 Trailer 须含 `<email@domain>`。 |
| `CS011` | 禁止内部开发编号或未定义缩略术语。 |
| `CS012` | 文本须为无 BOM UTF-8、仅 LF（`\n`）换行，且禁止本地 `file:///` URI。 |

> **受信任机器人豁免（`dependabot[bot]`）**：仅当 `actor`、`author` 均为 `dependabot[bot]` 且源分支属于本仓时，豁免 CI 中的 `CS007`/`CS008` 正文与 `Verification:` 校验；`CS002` 标题格式、`HARM001`/`HARM004` 标签、安全扫描与测试仍严格执行（绝不按标题前缀豁免）。

---

## 2. 双轨统一路由（本地 `main` vs Pull Request）

两条轨道执行**完全相同**的规范校验、预检、审查与双语 `CHANGELOG` 检查，仅按变更规模与风险选择合入通道：

| 轨道 | 准入条件 | 标准命令 |
| :--- | :--- | :--- |
| **本地 `main` 合入（`local_main`）** | 文件数 `<= 5`、净变更行数（`add + del`）`<= 250`、涉及 Rust crate `<= 2`，且**未触及**任何高危边界 | `maint-dev git integrate --from <BRANCH> --message-file <MSG> --dry-run`（确认后改用 `--approve`；需联动推送则显式附加 `--push --approve`） |
| **Pull Request（`pull_request`）** | 任一阈值超限，或触及 `security_boundary`（含 `maint-governance*`、`maint-protocol`、`governance_port.rs`）、`ssot`、`gate-touched`（`.github/`、`.githooks/`、`.ast-grep/`、`compat/`、`review`、`commit_spec/`、`git_integrate.rs`、`git_merge_pr*`、`release_tag.rs`、`justfile`、`clippy.toml`、`rustfmt.toml`）、`benches/baseline.json`、`Cargo.lock` 依赖变更、`os/`、`fuzz/` 或破坏性变更（`!`） | `gh pr create --base main --head <BRANCH> --title "<type>(<scope>): <subject>" --body-file <PR_BODY.md>` |

### 四轨道分区与跨区硬隔离

| 轨道 | 适用范围 | 必过检查（须为 `SUCCESS`，禁 `SKIPPED`） | Review Receipt | 触发宿主 `vX.Y.Z`？ |
| :--- | :--- | :--- | :--- | :--- |
| `local_main` | 宿主微改（`<=5` 文件、`<=250` 行、`<=2` crate、零高危、零 `os/`） | `commit_spec` + `preflight` + `review` | 否 | 是 |
| `track: host` | 宿主 `maint-*` / `maintd-*` / 文档（零 `os/`、零治理/门禁） | `Format, Multi-Feature Clippy & Tests`、`Analyze Rust Workspace`、`Conventional PR Title Gate`、`Compat & Architecture Isolation SARIF Review`、`Repo Neutrality, UTF-8 & Commit Lint` | 可选 | 是 |
| `track: os` | 独立 `os/**` 工作区 | `Bare-Metal Targets, Clippy, Tests & os-gates`、`Conventional PR Title Gate`、`Repo Neutrality, UTF-8 & Commit Lint` | 可选 | **否** |
| `track: gov` | 治理内核、`security-boundary`、`gate-touched`、`baseline.json`、`Cargo.lock`、`!` | 全套 `track: host` + `Trusted Base-Branch Gate & Semantic Anti-Gaming Audit`、`GitHub Actions Security Lint (zizmor)`、`Fast Format, Machete, Typos & Actionlint`（改依赖时另加 `Cargo.lock` 两项审计） | **必填**（`--auto-receipt` 或 `--review-note`） | 仅涉宿主运行时 |
| `track: mixed` | 同时改动 `os/**` 与宿主 `crates/**` | **默认硬阻断（`E_CROSS_ZONE_MIX`）**；仅限加 `allow-cross-zone` 标签并附 `Cross-Zone Justification:` 豁免 | **必填** | 若涉宿主运行时 |

合入或提 PR 前先做自动分类：

```powershell
maint-dev git route --base main --head HEAD --format json
```

远端 `main` 采用 **Squash-Only** 合并策略（使用 `PR_TITLE` + `PR_BODY`），保持主干线性且每条提交可溯源审计。合入须绑定已审查的精确 Head SHA，防止审查后新增未验证提交被一并合入：

```powershell
# 只读 AI Agent 合入契约校验（返回结构化 blockers、nextAction 与 receiptPreview）
maint-dev git merge-pr --pr <N> --match-head <REVIEWED_SHA> --auto-receipt --agent-actor <AGENT> --dry-run --format json

# 自动发布 SHA-locked Review Receipt（maint.review_receipt.v1）并按精确 Head SHA 执行 Squash 合入
maint-dev git merge-pr --pr <N> --match-head <REVIEWED_SHA> --auto-receipt --agent-actor <AGENT> --approve --format json
```

自动化 Agent 严禁裸跑不带 `--match-head-commit` 的 `gh pr merge`。

### Harm-First 与双视图 PR Digest

- `pr-review.yml` 运行 `maint-dev review --harm-first --pr-digest` 并上传只读产物 `pr-digest-<N>`（`maint.pr_digest.v1`）。
- `pr-fork-commenter.yml`（`workflow_run`，绝不 checkout 或执行 Fork 代码）发布单个粘性评论（10 秒人类决策卡 + 折叠 `<!-- maint-agent-digest:v1 ... -->` JSON）。
- 参考：[`docs/contributors.zh-CN.md`](contributors.zh-CN.md) 与 [`docs/subsystems/README.zh-CN.md`](subsystems/README.zh-CN.md)。

### 分支与远端跟踪引用卫生规范

- GitHub 的 `deleteBranchOnMerge` 仅自动删除 **MERGED** PR 的源分支。关闭被取代或废弃的 PR（含整合 PR 合并后关闭旧 PR）时，一律附加 `--delete-branch`（`gh pr close <N> --delete-branch`），或手动执行 `git push origin --delete <branch>`。
- 建议在本地仓库启用自动剪枝陈旧 `origin/*` 引用：`git config fetch.prune true`（或定期执行 `git fetch --prune origin`）。
- 所有在临时夹具目录中调用 `git` 的集成测试必须清除钩子继承的仓库定位环境变量（`GIT_DIR`、`GIT_WORK_TREE`、`GIT_INDEX_FILE`、`GIT_COMMON_DIR`、`GIT_OBJECT_DIRECTORY`、`GIT_ALTERNATE_OBJECT_DIRECTORIES`、`GIT_PREFIX`、`GIT_QUARANTINE_PATH`），严禁 `pre-push` 期间污染主仓库。

---

## 3. PR 正文强校验

`pr-review.yml` 在 `compat-sarif-review` 中调用 `maint-dev changelog lint-commit --mode pr-body` 进行权威校验：

- 必选章节：`## Summary`、`## Scope`、`## Safety & Contracts`、`## Verification Gate`。
- `## Scope` 至少勾选 1 项（`- [x]`），`## Verification Gate` 至少勾选 1 项或写入明确结果状态。
- 禁止保留未替换的模板示例文本，且 PR 标题 `!` 与正文 `BREAKING CHANGE:` 必须严格一致。

---

## 4. 打标联动生产制品封装发布（`vX.Y.Z`）

宿主版本发布（`vX.Y.Z`）与 `os/` 版本号及标签保持完全独立。

```powershell
# 1. 只读就绪检查（版本、origin/main 祖先可达、双语 CHANGELOG、main CI 全绿）
maint-dev release readiness --format json

# 2. 预览标准化注解标签正文
maint-dev release cut-tag --dry-run --format json

# 3. 本地创建注解标签（加 --push 单标签推送并触发 release.yml 封装发布）
maint-dev release cut-tag --approve --push

# 4. 验收已发布的线上 GitHub Release（Tag != Release：非草稿、>= 5 资产、最高 SemVer Latest 一致性）
maint-dev release verify-live --tag vX.Y.Z --format json
```

- `.github/workflows/auto-release-tag.yml` 校验 `main` 上必检工作流（`CI`、`Benchmarks`、`CodeQL SAST`、`Security & Repo Hygiene`）终态全绿（`cancelled` 不算绿灯）。
- 纯 `docs`/`test`/`ci`/`chore` 及纯 `os/` 提交范围自动跳过，避免无变更发版。
- `release.yml` 内置 Highest-SemVer `--latest` 护栏、发布说明非空与未替换模板字段校验，并通过独立最小权限 `alert-release-failure` job（`permissions: { issues: write }`）承载单 Issue 失败告警。

### 注解标签正文标准布局

```text
release(vX.Y.Z): Maint release vX.Y.Z

- <核心变更摘要 1>
- <核心变更摘要 2>

Verification: main CI green; release.yml verifies bundle, SBOM, and checksums (PASS)
Checksums: SHA256SUMS-vX.Y.Z.txt
SBOM: maint-vX.Y.Z-sbom.cdx.json (CycloneDX 1.5)
```

`.github/workflows/release.yml` 强制执行：
1. 严格 SemVer 标签格式与注解标签对象（`git cat-file -t == tag`）。
2. 标签目标提交必须可达 `origin/main`。
3. `Cargo.toml`、`CHANGELOG.md`、`CHANGELOG.zh-CN.md` 三方版本严格一致。
4. 标签正文通过 `maint-dev changelog lint-commit --mode release-tag`。
5. 分包隔离 Release 构建、`compat gate`、`bench --check-baseline`、零 `.pdb`、`docs-verify`、二进制体积门禁、沙箱部署冒烟、CycloneDX 1.5 SBOM、Draft Release、SLSA 溯源证明、SHA-256 逐文件复核与发布后资产校验。

已发布的不可变标签禁止删除或强推覆盖；后续修复一律通过新的补丁标签发布。
