# Compatibility Lifecycle & Clean-Contract Policy (`Maint`)

> [English](compat-policy.md) · [简体中文](compat-policy.zh-CN.md) · [Docs Hub](README.md) · [Contributing](../CONTRIBUTING.md)
>
> Last Verified: 2026-12-12 (`v2.4.0`)
>
> Legacy aliases, dual-read fallbacks, undocumented lint suppressions, eager hot-path regexes, and crate boundary leaks accumulate asymmetric complexity over time. **`Maint`** enforces a fail-closed, monotonically ratcheted **`v1.2.0-strict-governance`** gate via `crates/maint-dev/src/compat/mod.rs` (`scanners.rs`), `.ast-grep/rules/`, `maint-dev compat`, `maint-dev review`, `cargo test`, `.githooks`, and CI.

---

## 1. Non-Negotiable Governance Rules

1. **Zero Unregistered Drift**: No change may introduce unregistered `#[serde(alias)]`, `cfg_attr(..., serde(alias))`, Clap CLI aliases, env var `.or_else()` fallbacks, `#[deprecated]` shims, retired brand refs, or host/proxy-coupled keys outside `COMPAT_REGISTRY` (maximum TTL `<= 3` minor releases).
2. **Audited Vendor Exceptions (`// INTEROP_EXTERNAL:` & `// ALLOW_REASON:`)**: Legitimate parsing of third-party external payloads must carry a non-evasive `// INTEROP_EXTERNAL: <reason>` (`>= 12` chars; `todo`/`temp`/`hack`/`workaround` rejected). Any monitored `#[allow(...)]` outside tests/benches requires `// ALLOW_REASON: <reason>` (`>= 10` chars).
3. **Architecture & Hot-Path Discipline**: Production Rust code must compile literal `Regex::new(...)` only inside `OnceLock` / `LazyLock` / `static_regex!`. `maint-core` must stay free of Win32 crates, `maintd-user` free of `sqlite-sessions` / `rusqlite` / `zstd` / `blake3` / `fastcdc`, and `maintd-sys` free of `maint-analytics` / `maint-sessions` / `rayon`.
4. **Fail-Closed Gate Triggers**: `maint-dev compat gate` (and `compat diff --base <ref> --sarif <path>`) scans 300+ files across crates, scripts, fuzz targets, workflows, hooks, root configs, and catalogs, failing immediately whenever any ceiling is exceeded or any registry entry reaches `sunset_ver` / references a dangling file.

---

## 2. `v1.2.0-strict-governance` Ceilings (`CURRENT_COMPAT_BUDGET`)

| Metric | What Is Audited | Ceiling | Enforcement Action |
| :--- | :--- | :---: | :--- |
| **`serde_aliases`** | Single/multi-line `#[serde(..., alias = ...)]` and `cfg_attr` variants | **`0`** | Fail `compat gate`, `git preflight`, SARIF PR review, and CI |
| **`cli_aliases`** | Clap `alias=`, `visible_alias=`, `short_alias=` in CLI args | **`0`** | Fail gate; keep canonical flags only |
| **`unregistered_brand_refs`** | Retired `PC-Maintenance` / `PCMaint` refs outside repo slugs | **`0`** | Fail gate; use canonical `Maint` namespace |
| **`unregistered_drive_proxy_keys`** | `cFreeGb`, `rFreeGb`, `clashOnline`, `clash_detected`, `clash=` | **`0`** | Fail gate; use vendor-neutral `proxy_*` / volume schemas |
| **`unregistered_storage_shims`** | Retired `dev_memory_sync`, `REL_MEMORY_BRIDGE`, `--json-only`, `--main-dir`, `audit-only` | **`0`** | Fail gate; use `memory_bridge`, `--format`, `--home`, `audit` |
| **`dual_read_fallbacks`** | Unannotated JSON `.or_else()` dual-read fallback chains (`T6`) | **`0`** | Fail gate unless explicitly justified with valid `// INTEROP_EXTERNAL:` |
| **`unregistered_env_fallbacks`** | Unannotated `env::var().or_else()` chains or retired `PCMAINT_` / `PC_MAINTENANCE_` vars | **`0`** | Fail gate; keep canonical `MAINT_*` env vars |
| **`unregistered_deprecated_attrs`** | Long-lived `#[deprecated]` attributes in production Rust code | **`0`** | Fail gate unless registered with bounded TTL `<= 3` minors |
| **`undocumented_lint_suppressions`** | High-risk `#[allow(...)]` (`unwrap_used`, `expect_used`, `panic`, `dead_code`, `deprecated`, safety lints) without `// ALLOW_REASON:` | **`0`** | Fail gate; eliminate or document concrete invariant |
| **`eager_regex_compilations`** | Literal `Regex::new("...")` outside `OnceLock` / `static_regex!` | **`0`** | Fail gate; hoist literal regex into `static_regex!` / `OnceLock` |
| **`invalid_interop_annotations`** | `// INTEROP_EXTERNAL:` comments shorter than 12 chars or using `temp`/`todo`/`hack` | **`0`** | Fail gate; require concrete upstream contract reason |
| **`architecture_isolation_violations`** | Crate dependency/feature leaks across `maint-core` / `maintd-user` / `maintd-sys` or raw `Command::new` spawns | **`0`** | Fail `cargo test`, `compat gate`, and CI |
| **`registered_migrator_hits` & `expired_entries`** | Active migration bridges, `TTL > 3`, dangling paths, or expired/stale entries | **`0`** | Block release until physically deleted |

---

## 3. Mandatory 4-Step Cleanup Protocol

1. **Remove Runtime Shims**: Avoid dual-read JSON/SQLite fallbacks in internal schemas; update canonical structs and overlays directly.
2. **Adopt Canonical Contracts**: Align CLI flags, `.mcp.json*` server names (`"maint"`), catalog IDs (`session.*`, `gateway.*`), and binary profiles (`maint` / `maintd-user` / `maintd-sys`) directly to canonical `v2.x` schemas.
3. **Verify Parity Across Layers**: Run `ssot_drift`, `cargo test --workspace`, `maint-dev bench --sandbox-only`, and `maint docs-verify`.
4. **Delete & Ratchet**: Remove retired bridges physically and confirm `maint-dev compat gate --format json` reports `ok: true` with zero violations.

---

## 4. Maintainer Commands

```powershell
# Inspect COMPAT_REGISTRY inventory, verified INTEROP_EXTERNAL bounds, and ALLOW_REASON suppressions
.\target\release-dev\maint-dev.exe compat inventory --format json

# Audit all dimensions against v1.2.0-strict-governance ceilings (and emit SARIF/Markdown)
.\target\release-dev\maint-dev.exe compat gate --sarif target/compat.sarif --format md

# Inspect compatibility drift only across changed files vs origin/main
.\target\release-dev\maint-dev.exe compat diff --base origin/main --format md

# Run full automated diff risk classification, AST hygiene & baseline checks (with SARIF 2.1.0 output)
.\target\release-dev\maint-dev.exe review --base origin/main --sarif target/review.sarif --format md
```
