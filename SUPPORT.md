# Support & Community Channels

[English](SUPPORT.md) · [简体中文](SUPPORT.zh-CN.md) · [Contributing](CONTRIBUTING.md) · [Security Policy](SECURITY.md)

Thank you for using `pc-maintenance-rs`. Use the right channel below so maintainers and community contributors can respond effectively.

| Topic | Where to Go | What to Include |
| :--- | :--- | :--- |
| **Questions, Architecture & Tuning** | **GitHub Discussions** (`Architecture & Win32 Q&A` / `Benchmarks & Ideas`) | `maint.exe --version`, `maint.exe capabilities` summary, policy overlay snippet (redacted) |
| **Bugs & Win32 / Probe Failures** | **GitHub Issues** (`Bug Report` template) | Exact command, exit code, `MaintErrorEnvelope` JSON, Windows build, Integrity Level (`Medium`/`High`) |
| **Performance or Binary Size Regressions** | **GitHub Issues** (`Performance Regression` template) | `maint-dev.exe bench --sandbox-only` JSON/Markdown diff vs `benches/baseline.json` |
| **Feature Proposals & New Adapters** | **GitHub Issues** (`Feature Request` template) | Target crate, `CON-*` parity impact, neutral default behavior, safety/dry-run design |
| **Security Vulnerabilities & Path-Guard Bypasses** | **GitHub Security Advisories** *(private — never open public issues)* | See [`SECURITY.md`](SECURITY.md) |

## Self-Diagnosis Commands Before Asking

```powershell
# 1. Verify binary & SLSA/PE integrity (on official release downloads)
gh attestation verify pc-maintenance-vX.Y.Z-win64.zip -R guilingzhouyi-creator/Maint
.\maint.exe verify-prod --home <MAINT_HOME>

# 2. Gather redacted machine-readable diagnostics
.\maint.exe --home <MAINT_HOME> capabilities --format jsonl
.\maint.exe --home <MAINT_HOME> daemon status
.\maint.exe --home <MAINT_HOME> audit --scope Quick --no-wsl --agent-summary
```

Never attach unredacted credential files, personal `.local.json` secrets, or raw proxy configs to public tickets.
