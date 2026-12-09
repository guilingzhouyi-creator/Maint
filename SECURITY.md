# Security Policy

> [English](SECURITY.md) · [简体中文](SECURITY.zh-CN.md) · [Docs Hub](docs/README.md) · [Contributing](CONTRIBUTING.md)
>
> Last Verified: 2026-12-09 (`v1.0.0`)

## Architectural Trust Boundaries

`Maint` enforces explicit privilege separation, fail-closed path guards, and reversible remediation semantics:

1. **Dual-IL Privilege Split & Extension Wall**:
   - `maintd-user.exe` executes strictly at **Medium Integrity Level** (standard user privilege) for OS/PDH telemetry, EcoQoS governance, log/session distillation, AutoGC preparation, and user-scope companions (`third-party-extensions.json`, which requires `Limited` privilege and rejects shell wrappers or protected `\Maint-*` overrides).
   - `maintd-sys.exe` and elevated `maint.exe uac-batch` operate at **High Integrity Level** solely for whitelisted administrative actions (opt-in network/DoH guards, validated admin `.pbprofile` reload, DISM `/StartComponentCleanup`, verified unused OEM driver cleanup, reversible MSI quarantine, Defender Dev Drive tuning, and atomic binary replacement).
   - `maintd-sys.exe` **never reads user-writable files** (`third-party-extensions.json`), preventing unprivileged configs from injecting shell commands or privilege escalation paths into High-IL supervisors.
2. **Dry-Run Default & Reversible Quarantine**:
   - `clean`, `apply`, `autogc`, and `dedup` default to non-mutating dry-run inspection (`--dry-run` always takes precedence over `--approve`).
   - `plan` / `apply` creates 30-minute TTL SHA-256 fingerprinted plans and moves file/directory cleanup targets into `<out_dir>\quarantine\<planId>\` with a machine-readable `rollback.json` receipt.
   - Elevated `UacPlan` operations enforce strict static validators (`dism_component_cleanup` forbids `/ResetBase`; `remove_stale_drivers` accepts strictly `oem\d+\.inf` verified unused by active devices; `quarantine_orphan_msi` moves orphaned installers into `quarantine\<opId>\msi` with a rollback receipt).
3. **`PathPrefixTrie` Safelist & Neutral Network Defaults**:
   - Any disk/extent mutation invokes `Policy::require_mutation_safelist()`, failing closed (exit code `20` / `E_PROTECTED_PATH`) if `protected_prefixes` is empty or if a target hits OS system roots, protected folders, reparse points, or active `.git/` metadata.
   - `network_profile` ships neutral (`enabled: false`) by default; `maint_net_config` and `maint net-stacks` validate overlays cleanly with atomic last-known-good (`LKG` / `.lkg`) backups before signaling daemon hot-reload.
4. **Credential Redaction & Stripped Production Artifacts**:
   - Log distillation, `EXT` companion streams, and multi-agent SQLite analytics strip bearer tokens, API keys, URL credentials, and high-entropy secret patterns via `maint_core::redaction` before persisting reports.
   - Production release binaries omit `dev-ops` tooling, strip symbols (`DebugDirectory == 0`), and exclude `testing` / `self-test` routes, verified natively via `maint.exe verify-prod`.

---

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities in public GitHub issues.

Report privilege-escalation paths, path-traversal / `PathPrefixTrie` bypasses, `UacPlan` or `third_party` validator flaws, secret-redaction gaps, or unsafe Win32 memory handling privately via [GitHub Security Advisories](https://github.com/guilingzhouyi-creator/Maint/security/advisories/new) (see published advisories at [Maint Security Advisories](https://github.com/guilingzhouyi-creator/Maint/security/advisories)). Please include:

- Affected crate/command and commit hash or `vX.Y.Z` tag
- Windows version and integrity level (`Medium` vs `High`)
- Minimal reproduction steps plus expected vs. observed exit code or behavior

### Disclosure Policy & Response Timeline

- **Initial acknowledgment**: within **72 hours** via the private advisory thread.
- **Triage & fix target**: confirmed issues impacting Dual-IL trust boundaries or `PathPrefixTrie` / `UacPlan` / extension guards are prioritized immediately, with coordinated disclosure targeted within **90 days** (or sooner upon patch release).
