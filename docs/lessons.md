<!-- reviewed-through: 9f29d475 (2026-12-27) -->
# Lessons from Merged PRs & Releases

> [English](lessons.md) · [简体中文](lessons.zh-CN.md) · [Docs Hub](README.md) · [Contributors](contributors.md) · [Commit & Release Standard](commit-and-release-standard.md)
>
> Last Verified: 2026-12-30 (`v5.5.0`)

Concrete failures caught during PR reviews, hooks, and releases. **Promotion rule:** any lesson seen **3 times** promotes into a permanent CI gate, `ast-grep` rule, unit test, or `AGENTS.md` invariant.

---

## Active Lessons

| Rule | Why | Evidence | Seen |
| :--- | :--- | :--- | :--- |
| Strip inherited `GIT_*` env vars before spawning fixture `git` commands | Hook runs export `GIT_DIR`, `GIT_WORK_TREE`, and `GIT_INDEX_FILE`; child fixture tests inherit them and can mutate the parent repository or set `core.bare = true` | PR #50 (`df4969e3`, stray `small-fix` branch); same root cause later observed in external `pre-push` fixture tests | 2 |
| Verify `cargo-deny` when switching `Cargo.toml` to `license-file` | Non-OSI custom licenses (`MITNC-1.0`) trigger `no-license-field` / `unlicensed` in `cargo-deny`; add `private = { ignore = true }` for `publish = false` workspaces or pinned `[[licenses.clarify]]` hashes | PR #53 (`76d1fd6f`) | 1 |
| Align PR body/design RFC before merging preparatory crate registrations | `Trusted Base-Branch Gate` reads `classify_repo_area` from `main`, so contributors sometimes pre-register upcoming crates; confirm headless layering before adding an unbacked area | PR #57 (`maint-desk` discussion) | 1 |
| Lock PR merges to the exact reviewed head SHA (`--match-head-commit`) | Rebases or concurrent pushes after review can cancel checks or ship unreviewed commits without matching verification evidence | PR #53 rebase cycle; `maint-dev git merge-pr` addresses this structurally | 2 |
| Treat `cancelled` CI runs as NOT green; require explicit highest-SemVer `Latest` | Cancelled runs never verify the tip commit, and re-running or backfilling an older release tag can steal GitHub's `Latest` mark | `auto-release-tag.yml` and `release.yml` highest-SemVer guard | 1 |
| Check cross-OS `#[cfg(not(windows))]` builds alongside Windows edits | Windows-only PRs can break Linux `clippy` / `rustdoc` / Miri on gated types or intra-doc links | PR #42, PR #43, PR #45 | 3 *(promoted to `MSRV`/Linux CI matrix)* |
| Track `lastSampleAt` separately from earliest baseline `capturedAt` in merge stores | Keeping only the earlier row's timestamp caused replayed later samples to fail equality, bump counters, and trigger NTFS `sync_data()` spikes (`4,684.6 us -> 226.1 us` on `windows-latest` once fixed) | PR #77 (`9f29d475`, `boot_snapshots.rs`) | 1 |
| Mark daemon probe state `changed = true` only on transitions, and wire every `has_dir_watch` flag | Unconditional `changed = true` on `60s` `https_probe` ticks bypassed the `300s` snapshot throttle and dropped polling to `3s`, driving `~19 ops/s` `Other I/O` (`-78%` after fix) | PR #77 (`9f29d475`, `https_probe.rs`, `lifecycle.rs`, `policy_reload.rs`) | 1 |
| Pass explicit `--target <MAINT_HOME>` on `maint deploy` | Omitting `--target` falls back to default state home `%LOCALAPPDATA%\Maint` (which may retain historical `.pre-migrate.bak` files) and redirects scheduled task actions | `v5.3.1` live rollout & `README.md` fix | 1 |
| Isolate `issues: write` inside a standalone `release.yml` failure-alert job | Running the alert step inside `package-windows-x64` without `issues: write` caused `403 Resource not accessible by integration` on tag failures | `v5.2.0` release incident; fixed in PR #77 (`9f29d475`) | 1 |

---

## Review Cadence

Update the `reviewed-through` HTML marker at the top whenever a new batch of merged PRs or release incidents is triaged. Keep entries factual, concise, and linked to concrete PRs, commits, or gate rules.
