# Support & Community Channels

> [English](SUPPORT.md) · [简体中文](SUPPORT.zh-CN.md) · [Contributing](CONTRIBUTING.md) · [Security Policy](SECURITY.md)
>
> Last Verified: 2026-12-29 (`v5.3.1`)

Use the channel below that matches your issue so maintainers and contributors can triage quickly.

| Topic | Where to Go | What to Include |
| :--- | :--- | :--- |
| **Questions, Architecture & Tuning** | **GitHub Discussions** (`Architecture & Win32 Q&A` / `Benchmarks & Ideas`) | `maint.exe --version`, `maint.exe capabilities` summary, redacted `policy.local.json` snippet |
| **Bugs & Win32 / Probe Failures** | **GitHub Issues** (`bug_report.yml` / `bug_report_zh.yml`) | Exact command, exit code, `MaintErrorEnvelope` JSON, Windows build, Integrity Level (`Medium`/`High`) |
| **Performance or Binary Size Regressions** | **GitHub Issues** (`perf_regression.yml` / `perf_regression_zh.yml`) | `maint-dev.exe bench --sandbox-only` diff vs `benches/baseline.json` (112-metric Schema v4) |
| **Feature Proposals & New Adapters** | **GitHub Issues** (`feature_request.yml` / `feature_request_zh.yml`) | Target crate, canonical rule ID parity impact, neutral default behavior, dry-run/rollback design |
| **OS Workspace & Governance Kernel Specs** | **Pinned Issues** ([`#101` OS](https://github.com/guilingzhouyi-creator/Maint/issues/101) · [`#102` Gov](https://github.com/guilingzhouyi-creator/Maint/issues/102) · [`#107` PR](https://github.com/guilingzhouyi-creator/Maint/issues/107)) | Use matching EN/zh-CN zone form (`blank_issues_enabled: false`) |
| **Security Vulnerabilities & Guard Bypasses** | **GitHub Security Advisories** *(private — never open public issues)* | See [`SECURITY.md`](SECURITY.md) |

## Self-Diagnosis Commands Before Asking

```powershell
# 1. Verify release provenance and deployed production integrity
gh attestation verify maint-v5.3.1-win64.zip -R guilingzhouyi-creator/Maint
.\maint.exe verify-prod --home <MAINT_HOME>

# 2. Gather redacted machine-readable diagnostics
.\maint.exe --home <MAINT_HOME> capabilities --format jsonl
.\maint.exe --home <MAINT_HOME> daemon status
.\maint.exe --home <MAINT_HOME> companion status
.\maint.exe --home <MAINT_HOME> net-stacks status
.\maint.exe --home <MAINT_HOME> audit --scope Quick --no-wsl --agent-summary
```

Never attach unredacted credential files, personal `.local.json` secrets, or raw proxy configs to public tickets.
