# Security Policy

## Architectural Trust Boundaries

`pc-maintenance-rs` enforces explicit privilege separation and fail-closed mutation safety:

1. **Dual-IL Privilege Split**:
   - `maintd-user.exe` runs at **Medium Integrity Level** (standard user privilege) for OS/process/PDH telemetry, timezone/proxy cascades, and log/session distillation.
   - `maintd-sys.exe` and `maint.exe uac-batch` operate at **High Integrity Level** solely for whitelisted administrative tasks (network proxy/DoH rules, volume LZX compression, Defender Dev Drive exclusions, and atomic binary synchronization).
2. **Default Read-Only & Reversible Execution**:
   - `clean`, `apply`, and `autogc` default to non-mutating `--dry-run` behavior (`--dry-run` always overrides `--approve`).
   - `plan` / `apply` generates SHA-256 fingerprinted plans with a 30-minute TTL and moves cleaned targets into `<out_dir>\quarantine\<planId>\` with a `rollback.json` manifest before irreversible removal.
   - `protected_prefixes` in `policy.json` (plus refusal to operate on empty, root, or traversal paths) blocks destructive access to protected paths (`exit 20` / `E_PROTECTED_PATH`).
3. **Credential Redaction & Zero-Debug Binaries**:
   - Session distillation and log redaction (`maint_core::redaction`) strip bearer tokens, API keys, URL passwords, and base64 payloads before writing reports or SQLite analytics.
   - Release builds strip symbols and exclude test/debug routes (`zeroTest`, `DebugDirectory == 0`, verified by `scripts/Test-ProdDeployment.ps1`).

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities in public GitHub issues.

Report privilege-escalation paths, path-traversal bypasses, command-injection risks, or secret-redaction gaps privately via **GitHub Security Advisories** (or open an issue requesting a private channel without posting exploit details). Include:

- Affected crate/command and commit hash
- OS version and integrity level (`Medium` vs `High`)
- Minimal reproduction steps and expected vs. observed exit code/behavior

Confirmed reports affecting trust boundaries or destructive-action guards are prioritized immediately.
