# Compatibility Lifecycle & Clean-Contract Policy (`Maint`)

> [English](compat-policy.md) · [简体中文](compat-policy.zh-CN.md) · [Docs Hub](README.md) · [Contributing](../CONTRIBUTING.md)
>
> Last Verified: 2026-12-09 (`v1.0.0`)
>
> Legacy aliases and dual-read fallbacks accumulate asymmetric complexity over time. **`Maint`** enforces a fail-closed, monotonically ratcheted **`v1.0.0-clean-contract`** sunset gate via `crates/maint-core/src/compat.rs`, `maint-dev compat`, `ssot_drift`, `.githooks`, and CI.

---

## 1. Non-Negotiable Governance Rules

1. **Zero Unregistered Drift**: No change may introduce unregistered `#[serde(alias)]`, Clap CLI aliases, unannotated JSON dual-read `.or_else()` fallbacks, retired brand refs, or host/proxy-coupled keys outside `COMPAT_REGISTRY`.
2. **External Parser Exemption (`// INTEROP_EXTERNAL:`)**: Legitimate parsing of third-party external payloads (AI session formats, pause-flag RFC3339 variants, GeoIP APIs) must carry an explicit `// INTEROP_EXTERNAL:` comment explaining why an external schema requires tolerance.
3. **Monotonic Ratchet (`CURRENT_COMPAT_BUDGET`)**: Ratchet ceilings tighten strictly downward (`v0.28.0-architecture-pure` -> `v1.0.0-clean-contract`) and never loosen once a contract boundary closes.
4. **Fail-Closed Gate Triggers**: `maint-dev compat gate` scans all crates, `agent_catalog.default.json`, and root `.mcp.json*` files, failing immediately whenever any metric exceeds budget or any `COMPAT_REGISTRY` entry passes `sunset_ver`.

---

## 2. `v1.0.0-clean-contract` Ceilings (`CURRENT_COMPAT_BUDGET`)

| Metric | What Is Audited | Ceiling | Enforcement Action |
| :--- | :--- | :---: | :--- |
| **`serde_aliases`** | Single- and multi-line `#[serde(..., alias = ...)]` in `crates/` | **`0`** | Fail `compat gate`, `git preflight`, and CI |
| **`cli_aliases`** | Clap `alias=`, `visible_alias=`, `short_alias=` in CLI args | **`0`** | Fail gate; keep canonical flags only |
| **`unregistered_brand_refs`** | Retired `PC-Maintenance` / `PCMaint` refs outside repo slugs | **`0`** | Fail gate; use canonical `Maint` namespace |
| **`unregistered_drive_proxy_keys`** | `cFreeGb`, `rFreeGb`, `clashOnline`, `clash_detected`, `clash=` | **`0`** | Fail gate; use vendor-neutral `proxy_*` / volume schemas |
| **`unregistered_storage_shims`** | Retired `dev_memory_sync`, `REL_MEMORY_BRIDGE`, `--json-only`, `--main-dir`, `audit-only` | **`0`** | Fail gate; use `memory_bridge`, `--format`, `--home`, `audit` |
| **`dual_read_fallbacks`** | Unannotated JSON `.or_else()` dual-read fallback chains (`T6`) | **`0`** | Fail gate unless explicitly justified with `// INTEROP_EXTERNAL:` |
| **`registered_migrator_hits` & `expired_entries`** | Active migration bridges or expired `COMPAT_REGISTRY` entries | **`0`** | Block release until physically deleted |

---

## 3. Mandatory 4-Step Cleanup Protocol

1. **Remove Runtime Shims**: Avoid dual-read JSON/SQLite fallbacks in internal schemas; update canonical structs and overlays directly.
2. **Adopt Canonical Contracts**: Align CLI flags, `.mcp.json*` server names (`"maint"`), catalog IDs (`session.*`, `gateway.*`), and binary profiles (`maint` / `maintd-user` / `maintd-sys`) directly to `v1.0.0` schemas.
3. **Verify Parity Across Layers**: Run `ssot_drift`, `cargo test --workspace`, `maint-dev bench --sandbox-only`, and `maint docs-verify`.
4. **Delete & Ratchet**: Remove retired bridges physically and confirm `maint-dev compat gate --format json` reports `ok: true` with zero violations.

---

## 4. Maintainer Commands

```powershell
# Inspect COMPAT_REGISTRY inventory and per-file hit counts
.\target\release\maint-dev.exe compat inventory --format json

# Audit all dimensions against v1.0.0-clean-contract ceilings
.\target\release\maint-dev.exe compat gate --format json
```
