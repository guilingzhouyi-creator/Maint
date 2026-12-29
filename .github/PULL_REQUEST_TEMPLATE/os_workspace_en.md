## Summary

<!-- Describe what changed in the independent `os/` workspace, why, and affected binaries/images. -->
<!-- Keep host `Maint` crates strictly independent of `os/`. -->

## Issue Linkage

<!-- CS010: `Fixes #N` / `Closes #N` / `Refs #N` / `None: <reason>` -->

## Scope

- [ ] `track: os` — Kernel Core / ABI & TCB
- [ ] `track: os` — Architecture & Bootloader
- [ ] `track: os` — User Runtime & Graphics Raster
- [ ] `track: os` — System Services (`sysd` / `storaged` / `logd` / `compd` / `procmgr` / `rescue` / `devmgr`)
- [ ] `track: os` — Device Drivers (`block` / `display` / `input` / `accel` / `platform`)
- [ ] `track: os` — Desktop / Console / Explorer / Wire & MCP Bridge
- [ ] `track: os` — Dev Gates / Bench / Formal Proofs / IDL / Diff Tests

## Safety & Contracts

- [ ] Strictly scoped to `os/` (zero host `crates/` changes; excluded from host `vX.Y.Z` release tags)
- [ ] No new `unwrap()` / `expect()` / `panic!()` and all production `unsafe` blocks include `// SAFETY:` invariants
- [ ] Caller -> validation -> state transition -> observable effect -> cleanup traced; no mock/placeholder production paths
- [ ] Module size, density, and ELF page-cliff budgets preserved (no weakened baselines)

## Verification Gate

- [ ] `cargo fmt --manifest-path os/Cargo.toml --all -- --check`
- [ ] `just os-gates` (structural checks + `ast-grep`)
- [ ] `os-baremetal-ci.yml` (bare-metal / UEFI Clippy, ELF builds, hosted tests)
- [ ] `zero_alloc_trap` test (core hot paths)
- [ ] Miri / VOPR DST (record seed) / Kani (explicit unwind) / `just qemu-smoke` (distinguish build vs QEMU vs hardware)
- [ ] `just os-bench <base>` (same-host rerun; disclose batch-average `p99`)
