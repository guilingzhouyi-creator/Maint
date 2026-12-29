# Compatibility Lifecycle & Clean-Contract Policy (`Maint`)

> [English](compat-policy.md) · [简体中文](compat-policy.zh-CN.md) · [Docs Hub](README.md) · [Contributing](../CONTRIBUTING.md)
>
> Last Verified: 2026-12-29 (`v5.3.1`)
>
> Legacy aliases, dual-read fallbacks, undocumented lint suppressions, eager hot-path regexes, test/profiling leaks in production code, oversized modules, and crate boundary leaks accumulate asymmetric complexity over time. **`Maint`** enforces a fail-closed, monotonically ratcheted **`v5.0.0-strict-governance`** gate via `crates/dev/maint-dev/src/compat/mod.rs` (`scanners.rs`, `repo_hygiene.rs`, `module_size_gate.rs`), `.ast-grep/rules/`, `maint-dev compat`, `maint-dev review`, `cargo test`, `.githooks`, and CI (`trusted-gate-overlay.yml` runs standalone `compat gate` with fail-closed exit status).

---

## 1. Non-Negotiable Governance Rules

1. **Zero Unregistered Drift**: No change may introduce unregistered `#[serde(alias)]`, `cfg_attr(..., serde(alias))`, Clap CLI aliases, env var `.or_else()` fallbacks, `#[deprecated]` shims, retired brand refs, or host/proxy-coupled keys outside `COMPAT_REGISTRY` (maximum TTL `<= 3` minor releases).
2. **Audited Vendor Exceptions (`// INTEROP_EXTERNAL:` & `// ALLOW_REASON:`)**: Legitimate parsing of third-party external payloads must carry a non-evasive `// INTEROP_EXTERNAL: <reason>` (`>= 12` chars; `todo`/`temp`/`hack`/`workaround` rejected). Any monitored `#[allow(...)]` outside tests/benches requires `// ALLOW_REASON: <reason>` (`>= 10` chars).
3. **Architecture, Purity & Hot-Path Discipline**: Production Rust code must compile literal `Regex::new(...)` only inside `OnceLock` / `LazyLock` / `static_regex!`. Production `src/` trees must contain **0** `#[cfg(test)]`, `#[cfg(kani)]`, or non-prod feature gates (`ProdSourcePurity` via `no-test-or-kani-in-prod-src.yml`). `maint-core`, `maint-data`, `maint-governance`, `maint-protocol`, `maint-sessions`, and `maint-bus` must stay free of Win32 crates; `14` portable crates verify cleanly on Linux CI; `maintd-user` excludes `sqlite-sessions` / `rusqlite` / `zstd` / `blake3` / `fastcdc` / `md-reports`; `maintd-sys` excludes `maint-protocol` / `maint-observe` / `maint-remediate` / `maint-sessions` / `rayon`; `maint-cli` depends solely on `maint-core` / `maint-protocol` / `maint-ops`; and `ast-grep` error rules block shell spawns (`no-spawn-in-non-interactive.yml`), `<svg`/HTML markup in headless prod code (`no-svg-html-in-headless.yml`), manual alias matching (`no-manual-alias-match.yml`), personal host bindings (`no-personal-host-bindings.yml`), shorthand identifiers (`no-shorthand-jargon-identifiers.yml`), and redundant UTF-8 checks before `serde_json` (`no-redundant-utf8-before-serde.yml`).
4. **Fail-Closed Gate Triggers**: `maint-dev compat gate` (and `compat diff --base <ref> --sarif <path>`) scans `655+` files across layered crates (`crates/{core,domain,platform,engine,apps,dev}/`), `typos.toml`, fuzz targets, workflows, hooks, root configs, and catalogs, failing immediately whenever any ceiling is exceeded, any `ModuleSizeGate` file (`<= 450` lines/file across `14` governed host crates: `maint-data-core`, `maint-data`, `maint-governance-core`, `maint-governance`, `maint-protocol`, `maint-sessions`, `maint-posix`, `maint-observe`, `maint-bus`, `maint-remediate`, `maint-ops`, `maint-cli`, `maintd-user`, `maintd-sys`) exceeds its cap, any of the `27` `#[kani::proof]` harnesses omits `#[kani::unwind(...)]` or registration across the `3` CI shards, or any registry entry reaches `sunset_ver` / references a dangling file. Legacy pre-v5 MCP revisions, zstd v1 archive shims, stateful MCP setup/log-level methods, pre-v3 archive headers, and legacy drive/cache/GC shorthand identifiers are permanently purged under `PROTOCOL_SUNSET_SCHEDULE` (see [v4-to-v5 migration guide](migrations/v4-to-v5.md)).

---

## 2. `v5.0.0-strict-governance` Ceilings (`CURRENT_COMPAT_BUDGET`)

| Metric | What Is Audited | Ceiling | Enforcement Action |
| :--- | :--- | :---: | :--- |
| **`serde_aliases`** | Single/multi-line `#[serde(..., alias = ...)]` and `cfg_attr` variants | **`0`** | Fail `compat gate`, `git preflight`, SARIF PR review, and CI |
| **`cli_aliases`** | Clap `alias=`, `visible_alias=`, `short_alias=` in CLI args | **`0`** | Fail gate; keep canonical flags only |
| **`unregistered_brand_refs`** | Retired legacy app/brand identifiers (`UNREGISTERED_BRAND_PATTERNS`) | **`0`** | Fail gate; use canonical `Maint` namespace |
| **`unregistered_drive_proxy_keys`** | Hardcoded host drive capacity keys and vendor-coupled proxy keys | **`0`** | Fail gate; use vendor-neutral `proxy_*` / volume schemas |
| **`unregistered_storage_shims`** | Retired CLI flags and legacy storage bridge shims | **`0`** | Fail gate; use `memory_bridge`, `--format`, `--home`, `audit` |
| **`dual_read_fallbacks`** | Unannotated JSON `.or_else()` dual-read fallback chains (`T6`) | **`0`** | Fail gate unless explicitly justified with valid `// INTEROP_EXTERNAL:` |
| **`unregistered_env_fallbacks`** | Unannotated `env::var().or_else()` chains or retired `PCMAINT_` / `PC_MAINTENANCE_` vars | **`0`** | Fail gate; keep canonical `MAINT_*` env vars |
| **`unregistered_deprecated_attrs`** | Long-lived `#[deprecated]` attributes in production Rust code | **`0`** | Fail gate unless registered with bounded TTL `<= 3` minors |
| **`undocumented_lint_suppressions`** | High-risk `#[allow(...)]` (`unwrap_used`, `expect_used`, `panic`, `dead_code`, `deprecated`, safety lints) without `// ALLOW_REASON:` | **`0`** | Fail gate; eliminate or document concrete invariant |
| **`eager_regex_compilations`** | Literal `Regex::new("...")` outside `OnceLock` / `static_regex!` | **`0`** | Fail gate; hoist literal regex into `static_regex!` / `OnceLock` |
| **`invalid_interop_annotations`** | `// INTEROP_EXTERNAL:` comments shorter than 12 chars or using `temp`/`todo`/`hack` | **`0`** | Fail gate; require concrete upstream contract reason |
| **`architecture_isolation_violations`** | Crate dependency/feature leaks (`ProdSourcePurity`, `OsBoundaryPurity`, layered crate DAG, `maintd-user`/`maintd-sys` profiles), unconsumed `GovernancePermit`, or shell/interpreter spawns | **`0`** | Fail `cargo test`, `compat gate`, and CI |
| **`module_size_and_repo_hygiene`** | `ModuleSizeGate` (`<= 450` lines/file on governed host crates, zero unconditional `#[allow(dead_code)]`), `KANI_HARNESS_UNWIND_MISSING`, `KANI_SHARD_UNREGISTERED`, `DEAD_CONFIG_GLOB` (including `typos.toml` path validation), `VAGUE_MODULE_OR_FILE`, `NON_RUST_ASSET_IN_SRC` | **`0`** | Fail `compat gate`, `compat diff`, and CI |
| **`registered_migrator_hits` & `expired_entries`** | Active migration bridges, `TTL > 3`, dangling paths, or expired/stale entries | **`0`** | Block release until physically deleted |

### Migration permissions and retirement

Use a unique `COMPAT-` ID with hyphen-separated uppercase ASCII words or digits. Use repo-relative paths with forward slashes, nonempty single-line patterns, a positive hit cap, a replacement and cleanup steps.

`registry.rs` grants exact category, file and pattern matches only while `introduced_ver <= current_ver < sunset_ver`. Invalid entries, duplicate IDs and expired entries grant no permission.

Register each retired brand, schema key, storage helper or single-line deprecation attribute separately. Count one hit per matching line and entry. At sunset remove remaining references or delete the empty entry.

Scoped audits count selected files only. Run the full gate before retirement. The registry remains empty and the global budget stays at zero.

Rust dual reads require a `// INTEROP_EXTERNAL:` line comment. Strings, block comments and migration entries cannot grant this exception. It covers that line and the next 10 lines. Invalid notes cancel it.

---

## 3. Mandatory 4-Step Cleanup Protocol

1. **Remove Runtime Shims**: Avoid dual-read JSON/SQLite fallbacks in internal schemas; update canonical structs and overlays directly.
2. **Adopt Canonical Contracts**: Align CLI flags, `.mcp.json*` server names (`"maint"`), catalog IDs (`session.*`, `gateway.*`), `SecurityGovernanceProfile` (`schemaVersion = 5`), `maint.control.gov.*.v5`, strictly stateless `MCP 2026-07-28`, Draft 2020-12 `8`-target config schemas (`maint config migrate` was removed in `v5.3.0`), and binary profiles (`maint` / `maintd-user` / `maintd-sys`) directly to canonical `v5.x` contracts.
3. **Verify Parity Across Layers**: Run `ssot_drift`, `cargo test --workspace`, `maint-dev bench --sandbox-only`, and `maint docs-verify`.
4. **Delete & Ratchet**: Remove retired bridges physically and confirm `maint-dev compat gate --format json` reports `ok: true` with zero violations.

---

## 4. Maintainer Commands

```powershell
# Inspect COMPAT_REGISTRY inventory, verified INTEROP_EXTERNAL bounds, and ALLOW_REASON suppressions
.\target\release-dev\maint-dev.exe compat inventory --format json

# Audit all dimensions against v5.0.0-strict-governance ceilings (and emit SARIF/Markdown)
.\target\release-dev\maint-dev.exe compat gate --sarif target/compat.sarif --format md

# Inspect compatibility drift only across changed files vs origin/main
.\target\release-dev\maint-dev.exe compat diff --base origin/main --format md

# Run full automated diff risk classification, AST hygiene & baseline checks (with SARIF 2.1.0 output)
.\target\release-dev\maint-dev.exe review --base origin/main --sarif target/review.sarif --format md
```
