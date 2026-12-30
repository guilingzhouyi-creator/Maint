# Community PRs, Harm-First Gate, Attribution & Escalation

> [English](contributors.md) · [简体中文](contributors.zh-CN.md) · [Docs Hub](README.md) · [Contributing](../CONTRIBUTING.md) · [Subsystems](subsystems/README.md) · [Lessons](lessons.md)
>
> Last Verified: 2026-12-30 (`v5.5.0`)

- `Maint` welcomes external contributions (subject to [`LICENSE`](../LICENSE), `MITNC-1.0`).
- Every PR passes a **harm-first static check** before local execution or full behavioral review.

---

## 1. Harm-First Stop Conditions (`HARM001`–`HARM006`)

- Before running any PR locally, run `maint-dev review --base origin/main --harm-first`.
- Any hit on a `stop` rule halts execution and labels the PR `harm-stop` until cleared:

| Rule | Severity | Trigger | Why It Stops |
| :--- | :--- | :--- | :--- |
| `HARM001` | `stop` | Modifies `.github/`, `.githooks/`, `.ast-grep/`, `CODEOWNERS`, `deny.toml`, `release.yml`, or `maint-dev` gate definitions | CI, signing, and anti-gaming boundaries require trusted maintainer review |
| `HARM002` | `stop` | Introduces a new non-loopback external URL, upload, telemetry sink, or outbound network client | Prevents unintended data exfiltration or hardcoded vendor endpoints |
| `HARM003` | `stop` | Adds credential/token/cookie file reads, registry persistence, or path traversal outside `PathPrefixTrie` safelist | Protects host secrets and dual-privilege boundaries |
| `HARM004` | `stop` | Adds/changes external crates in `Cargo.toml` / `Cargo.lock`, `[patch]` / `[replace]`, or build-script installers | Supply-chain expansion must be explicitly justified and audited |
| `HARM005` | `stop` | Adds binary blobs, encoded payloads, or runtime string-evaluated command trampolines | Prevents opaque or obfuscated code execution |
| `HARM006` | `stop` | Introduces GUI, WebView, charting, or SVG rendering dependencies inside headless core/daemon crates | Enforces `Maint`'s strictly headless kernel architecture |

---

## 2. Close Without Full Review

Close concisely with a factual reason (without executing untrusted code) when a PR:

- reverses a settled architectural decision without an aligned RFC/Issue (for example, introducing UI rendering into `maint-core` / `maint-observe`);
- resubmits a previously rejected approach with no new evidence addressing the rejection reason;
- arrives as a machine-burst duplicate opened seconds apart with overlapping low-value churn.

---

## 3. Attribution & `Co-authored-by`

Prose thanks alone do **not** credit contributors in GitHub's commit graph. Whenever a change incorporates or adapts a contributor's patch, fixture, repro, or root-cause analysis:

- Merge a fork PR directly via squash while preserving authorship, or add a Git trailer:
  `Co-authored-by: <login> <id+login@users.noreply.github.com>`
  (query `<id>` via `gh api users/<login> --jq .id` when no email is public).
- For bug reports that supplied only the symptom, reference `#<issue>, @<login>` in the PR body without a `Co-authored-by` trailer.
- Validate trailers before merge (`maint-dev git merge-pr` verifies email formatting).

---

## 4. Review Depth Tiers

| Tier | Scope | Required Action |
| :--- | :--- | :--- |
| `Standard` | Clean scoped PR with no `harm-stop` signals | Run automated gates, review diff & Red→Green test evidence, merge with `--match-head-commit` |
| `Extra Care` | First-time fork PR, `security-boundary`, `unsafe-review`, `gate-touched`, or prior low-signal history | Inspect every changed line beyond the summary, verify sibling code paths, run on latest `main` in an isolated sandbox |
| `Blocked` | Repeated deceptive changes, hidden out-of-scope edits, fake verification claims, or persistent policy breaches | Agent **only compiles factual evidence** (PR numbers, dates, rule IDs) and proposes blocking; the maintainer decides |

- External PR automation uses a read-only `workflow_run` commenter that **never** checks out or executes fork PR code.
- See [`commit-and-release-standard.md`](commit-and-release-standard.md) and pinned [Issue #107](https://github.com/guilingzhouyi-creator/Maint/issues/107) for 4-track routing, bilingual forms, stale `harm-stop` hints, and `maint-dev git merge-pr --auto-receipt`.
