# Unified Commit, Merge & Release Tag Standard

> [English](commit-and-release-standard.md) · [简体中文](commit-and-release-standard.zh-CN.md) · [Docs Hub](README.md) · [Contributing](../CONTRIBUTING.md) · [AI Agent Guide](../AGENTS.md)
>
> Last Verified: 2026-12-30 (`v5.5.0`)

`Maint` enforces **one unified specification** across local commits, local `main` squash integrations, Pull Requests, and annotated release tags (`vX.Y.Z`).
Local hooks (`.githooks/`) and CI (`.github/workflows/`) both delegate to `maint-dev` (`commit_spec/`) to prevent drift.

---

## 1. Commit & Squash-Merge Message Format (`CS001`–`CS012`)

Every non-`Merge`, non-`Revert` commit or squash-merge message must follow:

```text
<type>(<scope>)[!]: <subject>

- <concrete change 1>
- <concrete change 2>
Impact: <affected crate(s) or binary profile(s)>
Verification: <exact command> (PASS)
```

### Rule Summary

| Code | Rule |
| :--- | :--- |
| `CS001` | Message must not be empty. |
| `CS002` | Header must match `<type>(<scope>)[!]: <subject>`. |
| `CS003` | Allowed types: `feat`, `fix`, `perf`, `security`, `refactor`, `docs`, `style`, `test`, `build`, `ci`, `chore` (legacy `sec` alias removed). |
| `CS004` | `scope` is mandatory and may contain only ASCII letters, digits, `-`, `_`, `.`, `,`, `/`, or space. |
| `CS005` | Header length `<= 88` chars; `<subject>` `>= 6` chars, no trailing `.`, and not a vague placeholder (`update`, `fix`, `wip`, `temp`, `misc`, `changes`, `stuff`, `cleanup`). |
| `CS006` | Line 2 must be blank between header and body. |
| `CS007` | Body must contain concrete change explanation lines (never just repeat the header). |
| `CS008` | `Verification:` line is required with an explicit outcome (`PASS`, `FAIL`, `SKIPPED`, `BLOCKED`, or `NOT RUN`). |
| `CS009` | Header `!` marker and `BREAKING CHANGE: <migration>` trailer must match strictly. |
| `CS010` | Issue trailers use `Fixes #N` / `Closes #N` / `Refs #N`; identity trailers include `<email@domain>`. |
| `CS011` | Disallowed internal jargon or numbering labels are rejected. |
| `CS012` | Text must be UTF-8 without BOM, LF (`\n`) only, and free of local `file:///` URIs. |

> **Trusted bot exemption (`dependabot[bot]`)**: Same-repo PRs opened by `dependabot[bot]`
> are exempt from `CS007`/`CS008` prose checks in CI while keeping `CS002` header format,
> `HARM001`/`HARM004` labels, security scans, and tests enforced. Title prefixes such as
> `build(deps)` are never accepted as exemptions.

---

## 2. Dual-Track Merge Routing (`local_main` vs `pull_request`)

Both tracks run the **exact same** specification, preflight, review, and changelog checks. Only the landing vehicle differs based on size and risk:

| Track | Eligibility | Command |
| :--- | :--- | :--- |
| **Local `main` Squash (`local_main`)** | `<= 5` files, `<= 250` churn lines (`add + del`), `<= 2` Rust crates, and **zero** high-risk triggers | `maint-dev git integrate --from <BRANCH> --message-file <MSG> --dry-run` (then `--approve`; add `--push --approve` to publish) |
| **Pull Request (`pull_request`)** | Any threshold exceeded **or** touches `security_boundary` (incl. `maint-governance*`, `maint-protocol`, `governance_port.rs`), `ssot`, `gate-touched` (`.github/`, `.githooks/`, `.ast-grep/`, `compat/`, `review`, `commit_spec/`, `git_integrate.rs`, `git_merge_pr*`, `release_tag.rs`, `justfile`, `clippy.toml`, `rustfmt.toml`), `benches/baseline.json`, `Cargo.lock` dependency changes, `os/`, `fuzz/`, or breaking changes (`!`) | `gh pr create --base main --head <BRANCH> --title "<type>(<scope>): <subject>" --body-file <PR_BODY.md>` |

### Four-Track PR Routing & Cross-Zone Quarantine

| Track | Scope | Required Checks (`SUCCESS`, never `SKIPPED`) | Review Receipt | Host `vX.Y.Z`? |
| :--- | :--- | :--- | :--- | :--- |
| `local_main` | Host micro-change (`<=5` files, `<=250` lines, `<=2` crates, zero high-risk, zero `os/`) | `commit_spec` + `preflight` + `review` | N/A | Yes |
| `track: host` | Host `maint-*` / `maintd-*` / docs (zero `os/`, zero gov/gate) | `Format, Multi-Feature Clippy & Tests`, `Analyze Rust Workspace`, `Conventional PR Title Gate`, `Compat & Architecture Isolation SARIF Review`, `Repo Neutrality, UTF-8 & Commit Lint` | Optional | Yes |
| `track: os` | Independent `os/**` workspace only | `Bare-Metal Targets, Clippy, Tests & os-gates`, `Conventional PR Title Gate`, `Repo Neutrality, UTF-8 & Commit Lint` | Optional | **No** |
| `track: gov` | Governance kernel, `security-boundary`, `gate-touched`, `baseline.json`, `Cargo.lock`, `!` | All `track: host` + `Trusted Base-Branch Gate & Semantic Anti-Gaming Audit`, `GitHub Actions Security Lint (zizmor)`, `Fast Format, Machete, Typos & Actionlint` (+ `Cargo.lock` audits if changed) | **Mandatory** (`--auto-receipt` or `--review-note`) | Only if host runtime touched |
| `track: mixed` | Both `os/**` and host `crates/**` | **Hard-blocked (`E_CROSS_ZONE_MIX`)** unless labeled `allow-cross-zone` with `Cross-Zone Justification: <reason>` | **Mandatory** | If host runtime touched |

Check classification before integrating or opening a PR:

```powershell
maint-dev git route --base main --head HEAD --format json
```

GitHub `main` enforces **Squash-Only** merges with `PR_TITLE` + `PR_BODY`, keeping history linear and fully audited. Prefer head-SHA-locked merges so pushes made after review never slip in unverified:

```powershell
# Read-only AI-Agent pre-merge contract check (structured blockers + nextAction + receiptPreview)
maint-dev git merge-pr --pr <N> --match-head <REVIEWED_SHA> --auto-receipt --agent-actor <AGENT> --dry-run --format json

# Post SHA-locked Review Receipt (maint.review_receipt.v1) and squash-merge locked to exact reviewed SHA
maint-dev git merge-pr --pr <N> --match-head <REVIEWED_SHA> --auto-receipt --agent-actor <AGENT> --approve --format json
```

Bare `gh pr merge` calls without `--match-head-commit` are prohibited for automated agents.

### Harm-First & Dual-Surface PR Digest

- `pr-review.yml` runs `maint-dev review --harm-first --pr-digest` and uploads read-only artifact `pr-digest-<N>` (`maint.pr_digest.v1`).
- `pr-fork-commenter.yml` (`workflow_run`, never executing fork code) publishes one sticky comment pairing a 10-second human decision card with collapsed `<!-- maint-agent-digest:v1 ... -->` JSON.
- References: [`docs/contributors.md`](contributors.md) and [`docs/subsystems/README.md`](subsystems/README.md).

### Branch & Tracking Ref Hygiene

- `deleteBranchOnMerge` removes head branches only for **MERGED** PRs. When closing a superseded or abandoned PR (including after consolidating into a bundle PR), always pass `--delete-branch` (`gh pr close <N> --delete-branch`), or delete stale remote branches with `git push origin --delete <branch>`.
- Enable automatic pruning of stale `origin/*` tracking refs locally: `git config fetch.prune true` (or run `git fetch --prune origin`).
- Fixture tests that shell out to `git` must strip inherited hook repository-location variables (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_COMMON_DIR`, `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_PREFIX`, `GIT_QUARANTINE_PATH`) so `pre-push` runs never mutate the parent repository.

---

## 3. Pull Request Body Validation

PR bodies are validated by `maint-dev changelog lint-commit --mode pr-body` inside `pr-review.yml` (`compat-sarif-review`):

- Required headings: `## Summary`, `## Scope`, `## Safety & Contracts`, `## Verification Gate`.
- At least one checked box (`- [x]`) under `## Scope` and at least one checked box or explicit result status under `## Verification Gate`.
- No unreplaced template placeholders and strict `!` ↔ `BREAKING CHANGE:` parity with the PR title.

---

## 4. Tag-Linked Production Release Packaging (`vX.Y.Z`)

Host releases (`vX.Y.Z`) remain strictly independent from `os/` versioning and tags.

```powershell
# 1. Read-only readiness check (version, origin/main ancestry, bilingual CHANGELOG, CI green)
maint-dev release readiness --format json

# 2. Preview standardized annotated tag message
maint-dev release cut-tag --dry-run --format json

# 3. Create annotated tag locally (or add --push to publish single tag and trigger release.yml)
maint-dev release cut-tag --approve --push

# 4. Verify live published GitHub Release (Tag != Release: non-draft, >= 5 assets, Highest-SemVer Latest)
maint-dev release verify-live --tag vX.Y.Z --format json
```

- `.github/workflows/auto-release-tag.yml` verifies all required `main` workflows (`CI`, `Benchmarks`, `CodeQL SAST`, `Security & Repo Hygiene`) finished green (`cancelled` never counts as green).
- Pure `docs`/`test`/`ci`/`chore` and `os/`-only commit ranges skip release evaluation without cutting unreviewed tags.
- `release.yml` enforces a Highest-SemVer `--latest` guard, non-empty release notes free of template tokens, and failure alerting via the dedicated minimal-privilege `alert-release-failure` job (`permissions: { issues: write }`).

### Annotated Tag Message Format

```text
release(vX.Y.Z): Maint release vX.Y.Z

- <headline change 1>
- <headline change 2>

Verification: main CI green; release.yml verifies bundle, SBOM, and checksums (PASS)
Checksums: SHA256SUMS-vX.Y.Z.txt
SBOM: maint-vX.Y.Z-sbom.cdx.json (CycloneDX 1.5)
```

`.github/workflows/release.yml` validates:
1. Strict SemVer tag name and annotated tag object (`git cat-file -t == tag`).
2. Tag commit is an ancestor of `origin/main`.
3. `Cargo.toml`, `CHANGELOG.md`, and `CHANGELOG.zh-CN.md` all match `vX.Y.Z`.
4. Tag message passes `maint-dev changelog lint-commit --mode release-tag`.
5. Isolated per-package release builds, `compat gate`, `bench --check-baseline`, zero `.pdb`, `docs-verify`, binary size gates, sandbox deploy smoke test, CycloneDX 1.5 SBOM, draft release, SLSA provenance attestations, SHA-256 re-verification, and final post-publish asset verification.

Immutable release tags are never deleted or force-moved; ship subsequent fixes as a new patch tag.
