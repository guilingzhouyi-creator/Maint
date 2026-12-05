# Compatibility Lifecycle & Maximum-Threshold Sunset Policy (`Maint`)

[English](compat-policy.md) · [简体中文](compat-policy.zh-CN.md) · [Docs Hub](README.md) · [Contributing](../CONTRIBUTING.md)

> Last Verified: 2026-12-05

Compatibility layers accrue asymmetric entropy when old paths and aliases accumulate unchecked.

**Maint** enforces a **fail-closed, monotonically ratcheted Compatibility Sunset Gate** via `crates/maint-core/src/compat.rs`, `maint-dev compat`, `ssot_drift`, `git push`, and CI.

---

## 1. Non-Negotiable Governance Rules

1. **Zero Unregistered Drift**: No PR may add unregistered `#[serde(alias)]`, dual-read fallbacks, `PC-Maintenance`/`PCMaint` refs, or `cFreeGb`/`rFreeGb`/`clashOnline` keys.
2. **Mandatory TTL & Ceilings (`T1–T4`)**: Every `COMPAT_REGISTRY` entry must declare `introduced_ver`, `max_ttl_minors`, `sunset_ver`, `owner_module`, `target_replacement`, `allowed_files`, and `max_hits`.
3. **Monotonic Ratchet**: `CURRENT_COMPAT_BUDGET` tightens as entries retire and never loosens without shrinking the surface.
4. **Fail-Closed Triggers**: `maint-dev compat gate` blocks merges and releases when any unregistered pattern appears, `max_hits` overflows, or `current_ver >= sunset_ver` with active hits.

---

## 2. Clean-Baseline Ratchet Ceilings (`CURRENT_COMPAT_BUDGET`)

| Dimension | Enforced Metric | Clean-Baseline Ceiling | Triggered Action on Breach |
| :--- | :--- | :---: | :--- |
| **T1 · Config Aliases** | Non-comment `#[serde(..., alias = ...)]` count in `crates/` | **`0`** | Fail `ssot_drift`, `git push`, and CI |
| **T2 · Brand / Task Leakage** | Retired `PC-Maintenance` / `PCMaint` refs outside `ops_migrate.rs` | **`0`** | Fail gate; migrate callers to `Maint` |
| **T3 · Drive & Proxy Coupling** | `cFreeGb` / `rFreeGb` / `rDriveBreakdownGb` / `cUsn*` / `clashOnline` outside `ops_migrate.rs` | **`0`** | Fail gate; use `systemDrive` / `devDrive` / `volumes` / `proxyOnline` |
| **T4 · Storage Shims & TTL** | Runtime dual-read shims outside `ops_migrate.rs` or `current_ver >= sunset_ver` | **`0`** | Block release; run mandatory 4-step sunset |

---

## 3. Mandatory 4-Step Cleanup & Migration Protocol

Whenever a compatibility threshold is hit or an entry reaches `sunset_ver`, engineering changes must complete all four steps in order before merging or tagging:

1. **Idempotent Data Migration (`maint migrate`)**: Stop daemons, run `PRAGMA wal_checkpoint(TRUNCATE)`, move `%LOCALAPPDATA%\PC-Maintenance` ➔ `%LOCALAPPDATA%\Maint` (SHA-256 verified), merge DBs/caches, rewrite configs (`.pre-migrate.bak`), and switch `\Maint-*` tasks.
2. **Full Target Adaptation**: Switch structs, CLI/MCP schemas, task templates, IPC prefixes, and release packages (`maint-v{ver}-win64.zip`) to unified `Maint` contracts.
3. **Cross-Layer Parity**: Pass sandbox migration roundtrips (with idempotency), `ssot_drift`, `cargo nextest`, `bench --sandbox-only`, and `docs-verify`.
4. **Physical Removal & Ratchet**: Delete obsolete paths, tighten `CURRENT_COMPAT_BUDGET`, and verify `maint-dev compat gate` returns `ok: true`.

---

## 4. Operator & Maintainer Commands

```powershell
# Inspect registered allowances and current hit counts
.\target\release-dev\maint-dev.exe compat inventory --format json

# Run fail-closed threshold & expiration audit across crates and workflows
.\target\release-dev\maint-dev.exe compat gate --format json

# Preview or execute idempotent host data/config/task migration
.\target\release\maint.exe migrate --dry-run --format json
.\target\release\maint.exe migrate --approve --format json
```
