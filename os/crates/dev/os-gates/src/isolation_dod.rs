//! Gates #22–#28:
//! - #22 `OS_DATA_DRIVER_STRICT_ISOLATION`: enforces strict separation between Ring 1 data/service
//!   crates and isolated hardware driver crates (zero cross-layer deps or raw MMIO leakage).
//! - #23 `OS_STATIC_MUT_AUDIT_BUDGET`: forbids `static mut` outside `os-kernel` and ratchets the
//!   existing `os-kernel` `static mut` count strictly at `<= 16`.
//! - #24 `OS_ZERO_DATA_AND_CACHELINE_DOD`: verifies strict W^X `PHDRS` across all bare-metal
//!   linker scripts and compile-time size/alignment locks on hot cross-ring ABI structs.
//! - #25 `OS_NO_SCATTERED_ARCH_OR_PAGE_LITERALS`: forbids duplicating raw 52-bit page masks,
//!   LAPIC/higher-half base addresses, or private `PAGE_ALIGN_BYTES` outside `os-abi::constants::memory`.
//! - #26 `OS_ZERO_HEAP_STRICT_RING0_DRIVERS`: enforces zero heap containers (`extern crate alloc`,
//!   `Vec`, `Box`, `String`, `BTreeMap`, `HashMap`) across Ring 0, Arch, Boot, Drivers, and core Ring 1.
//! - #27 `OS_SINGLE_AUTHORITY_NO_DUAL_COMPAT`: forbids re-introducing deleted dual-read/dual-write
//!   telemetry/reply paths, legacy compatibility shims, or duplicate `DmaWindowTable` structs.
//! - #28 `OS_BAREMETAL_ICF_AND_SIZE_RATCHET`: enforces `[profile.release-baremetal]` `opt-level = "z"`
//!   and `--icf=all` + `--strip-all` across all 7 bare-metal ELF `build.rs` scripts.

use std::fs;
use std::path::Path;

use crate::checks::{GateViolation, collect_rs_files, rel_path};

const PURE_DATA_SERVICE_CRATES: &[&str] = &[
    "os-svc-storage",
    "os-svc-governance",
    "os-svc-bus",
    "os-svc-procmgr",
    "os-svc-rescue",
    "os-svc-compositor",
    "os-svc-devmgr",
    "os-svc-time",
];

const FORBIDDEN_RAW_HW_IN_DATA_SERVICES: &[(&str, &str)] = &[
    ("read_volatile", "raw volatile MMIO read"),
    ("write_volatile", "raw volatile MMIO write"),
    ("EcamReadWindow", "PCIe ECAM hardware window"),
    ("EcamControlWindow", "PCIe ECAM control window"),
    ("VtdHwController", "Intel VT-d IOMMU controller"),
    ("Uart16550", "raw UART hardware port driver"),
];

const MAX_KERNEL_STATIC_MUT: usize = 12;

const FORBIDDEN_SCATTERED_ARCH_LITERALS: &[(&str, &str)] = &[
    (
        "0x000F_FFFF_FFFF_F000",
        "use `os_abi::constants::ABI_PAGE_FRAME_MASK_52`",
    ),
    (
        "0xFEE0_0000",
        "use `os_arch_x86_64::apic::LAPIC_DEFAULT_PHYS_BASE`",
    ),
    (
        "0xFFFF_8000_0000_0000",
        "use `os_abi::constants::KERN_HIGHER_HALF_MIN`",
    ),
    (
        "0xFFFF_FFFF_8000_0000",
        "use `os_abi::constants::KERN_HIGHER_HALF_VMA`",
    ),
    (
        "const PAGE_ALIGN_BYTES",
        "use `os_abi::constants::ABI_PAGE_BYTES_U64`",
    ),
];

const STRICT_ZERO_HEAP_RING1_CRATES: &[&str] = &[
    "os-svc-bus",
    "os-svc-compositor",
    "os-svc-devmgr",
    "os-svc-governance",
    "os-svc-procmgr",
    "os-svc-rescue",
    "os-svc-storage",
    "os-svc-time",
    "os-sysd-bin",
    "os-storaged-bin",
    "os-logd-bin",
    "os-compd-bin",
    "os-devmgrd-bin",
    "os-fontd-bin",
];

/// Opt-in host-only `alloc-bridge` / `pkg-txn` adapter files excluded from bare-metal zero-heap scan.
const OPTIONAL_HOST_ALLOC_BRIDGE_FILES: &[&str] = &[
    "crates/ring1/os-svc-governance/src/lib.rs",
    "crates/ring1/os-svc-governance/src/policy_bridge.rs",
    "crates/ring1/os-svc-governance/src/radix_bridge.rs",
    "crates/ring1/os-svc-rescue/src/lib.rs",
    "crates/ring1/os-svc-rescue/src/pkg_txn.rs",
    "crates/ring1/os-svc-storage/src/lib.rs",
    "crates/ring1/os-svc-storage/src/media/engine.rs",
    "crates/ring1/os-svc-storage/src/pool/core_index.rs",
];

const FORBIDDEN_HEAP_TOKENS: &[&str] = &[
    "extern crate alloc",
    "alloc::vec::",
    "alloc::boxed::",
    "alloc::string::",
    "BTreeMap",
    "HashMap",
];

const FORBIDDEN_DUAL_COMPAT_TOKENS: &[(&str, &str)] = &[
    (
        "ConsoleLiveTelemetry",
        "use 128 B Seqlock `KernelFastStatus`",
    ),
    ("read_live_telemetry", "use `read_fast_status`"),
    ("write_live_telemetry", "use `publish_fast_status`"),
    (
        "REPLY_KIND_STREAM_CHUNKS",
        "use single Domain D `ConsoleTypedTableReply`",
    ),
    (
        "ConsoleStreamChunkInline",
        "use single Domain D `ConsoleTypedTableReply`",
    ),
    ("stream_table_into_reply", "use `seal_typed_table_reply`"),
    (
        "with_fallback_table",
        "write directly into Domain D `ConsoleTypedTableReply`",
    ),
    (
        "build_fallback_rows",
        "read live Ring 0 `KernelProcessTableSnapshot`",
    ),
    (
        "ZeroAllocCircuitBreaker",
        "use `os_abi::circuit_breaker::CircuitBreakerCell`",
    ),
    ("Cpl3SlotState", "use `os_tcb::sched::ProcessSlotState`"),
];

const BAREMETAL_ELF_BUILD_SCRIPTS: &[&str] = &[
    "crates/boot/os-kernel/build.rs",
    "crates/ring1/os-sysd-bin/build.rs",
    "crates/ring1/os-storaged-bin/build.rs",
    "crates/ring1/os-logd-bin/build.rs",
    "crates/ring1/os-compd-bin/build.rs",
    "crates/ring1/os-devmgrd-bin/build.rs",
    "crates/ring1/os-fontd-bin/build.rs",
    "crates/ring2/os-console-bin/build.rs",
    "crates/ring2/os-desktop-bin/build.rs",
    "crates/ring2/os-explorer-bin/build.rs",
    "crates/drivers/os-blkdrv-bin/build.rs",
    "crates/drivers/os-inputdrv-bin/build.rs",
    "crates/drivers/os-gpudrv-bin/build.rs",
];

/// True only for actual `static mut NAME` item declarations (excludes `&'static mut T` borrows).
fn is_static_mut_item_decl(code: &str) -> bool {
    let mut rest = code;
    while let Some(pos) = rest.find("static mut ") {
        let before = &rest[..pos];
        let is_lifetime = before.ends_with('\'');
        let prev_ok = before
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_' && c != '\'');
        if !is_lifetime && prev_ok {
            return true;
        }
        rest = &rest[pos + "static mut ".len()..];
    }
    false
}

fn check_manifest_prod_deps(
    os_root: &Path,
    manifest: &Path,
    forbidden_prefixes: &[&str],
    rule_desc: &str,
    out: &mut Vec<GateViolation>,
) {
    let Ok(raw) = fs::read_to_string(manifest) else {
        return;
    };
    let rel = rel_path(os_root, manifest);
    let mut in_deps = false;
    for (idx, line) in raw.lines().enumerate() {
        let t = line.trim();
        if t.starts_with('[') {
            in_deps = t == "[dependencies]" || t.ends_with(".dependencies]");
            continue;
        }
        if !in_deps || t.is_empty() || t.starts_with('#') {
            continue;
        }
        let dep_name = t
            .split(|c: char| c == '=' || c == '.' || c.is_whitespace())
            .next()
            .unwrap_or("");
        for pref in forbidden_prefixes {
            if dep_name.starts_with(pref) {
                out.push(GateViolation {
                    code: "OS_DATA_DRIVER_STRICT_ISOLATION",
                    file: rel.clone(),
                    line: idx + 1,
                    message: format!("Forbidden production dependency `{dep_name}` ({rule_desc})."),
                });
            }
        }
    }
}

pub(crate) fn check_data_driver_isolation_and_dod(
    os_root: &Path,
    crates: &[(String, String, std::path::PathBuf)],
    out: &mut Vec<GateViolation>,
) {
    let mut kernel_static_mut_count = 0usize;

    for (tier, pkg, dir) in crates {
        if tier == "dev" {
            continue;
        }
        let manifest = dir.join("Cargo.toml");
        if PURE_DATA_SERVICE_CRATES.contains(&pkg.as_str()) {
            check_manifest_prod_deps(
                os_root,
                &manifest,
                &["os-drv-", "os-arch-"],
                "pure Ring 1 data/service crates must stay hardware- and driver-agnostic",
                out,
            );
        }
        if tier == "drivers" {
            check_manifest_prod_deps(
                os_root,
                &manifest,
                &["os-svc-", "os-console", "maint-"],
                "isolated driver crates must not depend on Ring 1/Ring 2 business services",
                out,
            );
        }

        let src_dir = dir.join("src");
        if !src_dir.is_dir() {
            continue;
        }
        let is_pure_service = PURE_DATA_SERVICE_CRATES.contains(&pkg.as_str());
        let is_driver_crate = tier == "drivers";
        let is_strict_zero_heap = matches!(tier.as_str(), "kernel" | "arch" | "boot" | "drivers")
            || STRICT_ZERO_HEAP_RING1_CRATES.contains(&pkg.as_str());
        for file in collect_rs_files(&src_dir) {
            let Ok(raw) = fs::read_to_string(&file) else {
                continue;
            };
            let rel = rel_path(os_root, &file);
            let is_memory_const_ssot = rel == "crates/kernel/os-abi/src/constants/memory.rs"
                || rel == "crates/arch/os-arch-x86_64/src/paging.rs"
                || rel == "crates/arch/os-arch-x86_64/src/apic/lapic.rs";
            for (idx, line) in raw.lines().enumerate() {
                let code = line.trim().split("//").next().unwrap_or("");
                if !is_memory_const_ssot {
                    for (lit, hint) in FORBIDDEN_SCATTERED_ARCH_LITERALS {
                        if code.contains(lit) {
                            out.push(GateViolation {
                                code: "OS_NO_SCATTERED_ARCH_OR_PAGE_LITERALS",
                                file: rel.clone(),
                                line: idx + 1,
                                message: format!(
                                    "Scattered arch/page literal `{lit}` in `{pkg}`; {hint}."
                                ),
                            });
                        }
                    }
                }
                if is_strict_zero_heap && !OPTIONAL_HOST_ALLOC_BRIDGE_FILES.contains(&rel.as_str())
                {
                    for tok in FORBIDDEN_HEAP_TOKENS {
                        if code.contains(tok) {
                            out.push(GateViolation {
                                code: "OS_ZERO_HEAP_STRICT_RING0_DRIVERS",
                                file: rel.clone(),
                                line: idx + 1,
                                message: format!("Forbidden heap allocation token `{tok}` in zero-heap crate `{pkg}`."),
                            });
                        }
                    }
                }
                for (tok, hint) in FORBIDDEN_DUAL_COMPAT_TOKENS {
                    if code.contains(tok) {
                        out.push(GateViolation {
                            code: "OS_SINGLE_AUTHORITY_NO_DUAL_COMPAT",
                            file: rel.clone(),
                            line: idx + 1,
                            message: format!(
                                "Forbidden legacy dual-compat/shim token `{tok}` in `{pkg}`; {hint}."
                            ),
                        });
                    }
                }
                if code.contains("struct DmaWindowTable")
                    && rel != "crates/kernel/os-abi/src/driver/dma_window.rs"
                {
                    out.push(GateViolation {
                        code: "OS_SINGLE_AUTHORITY_NO_DUAL_COMPAT",
                        file: rel.clone(),
                        line: idx + 1,
                        message: "Duplicate `struct DmaWindowTable`; reuse `os_abi::DmaWindowTable` SSOT.".to_owned(),
                    });
                }
                if is_pure_service {
                    for (pat, desc) in FORBIDDEN_RAW_HW_IN_DATA_SERVICES {
                        if code.contains(pat) {
                            out.push(GateViolation {
                                code: "OS_DATA_DRIVER_STRICT_ISOLATION",
                                file: rel.clone(),
                                line: idx + 1,
                                message: format!(
                                    "Pure data/service crate `{pkg}` references {desc} (`{pat}`); isolate hardware I/O in Tier 1 drivers."
                                ),
                            });
                        }
                    }
                }
                if is_driver_crate
                    && (code.contains("use os_svc_") || code.contains("use os_console"))
                {
                    out.push(GateViolation {
                        code: "OS_DATA_DRIVER_STRICT_ISOLATION",
                        file: rel.clone(),
                        line: idx + 1,
                        message: format!(
                            "Driver crate `{pkg}` imports Ring 1/Ring 2 service module; communicate exclusively through `os-abi` contracts."
                        ),
                    });
                }
                if is_static_mut_item_decl(code) {
                    if pkg == "os-kernel" {
                        kernel_static_mut_count += 1;
                    } else {
                        out.push(GateViolation {
                            code: "OS_STATIC_MUT_AUDIT_BUDGET",
                            file: rel.clone(),
                            line: idx + 1,
                            message: format!(
                                "Forbidden `static mut` in `{pkg}`; use atomics, Seqlock, or explicit state ownership."
                            ),
                        });
                    }
                }
            }
        }
    }

    if kernel_static_mut_count > MAX_KERNEL_STATIC_MUT {
        out.push(GateViolation {
            code: "OS_STATIC_MUT_AUDIT_BUDGET",
            file: "crates/boot/os-kernel/src".to_owned(),
            line: 1,
            message: format!(
                "`os-kernel` `static mut` count ({kernel_static_mut_count}) exceeded locked budget ({MAX_KERNEL_STATIC_MUT})."
            ),
        });
    }

    // Gate #24: Linker scripts must enforce explicit W^X PHDRS separation (RX vs RW).
    let targets_dir = os_root.join("targets");
    if let Ok(entries) = fs::read_dir(&targets_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("ld") {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&p) else {
                continue;
            };
            let rel = rel_path(os_root, &p);
            let has_phdrs = raw.contains("PHDRS");
            let has_rx = raw.contains("FLAGS(5)");
            let has_rw = raw.contains("FLAGS(6)");
            let has_rwx = raw.contains("FLAGS(7)");
            if !has_phdrs || !has_rx || !has_rw || has_rwx {
                out.push(GateViolation {
                    code: "OS_ZERO_DATA_AND_CACHELINE_DOD",
                    file: rel,
                    line: 1,
                    message: "Linker script must enforce strict W^X PHDRS (`FLAGS(5)` RX + `FLAGS(6)` RW, zero `FLAGS(7)` RWX).".to_owned(),
                });
            }
        }
    }

    // Gate #24: Critical T1-T5 cross-ring ABI descriptors must keep compile-time size/align assertions.
    let required_abi_locks = [
        (
            "crates/kernel/os-abi/src/driver/gpudrv_shm.rs",
            "size_of::<GpuCommandDesc>() == 64",
        ),
        (
            "crates/kernel/os-abi/src/process/pt_xray.rs",
            "size_of::<PageTableFaultSnapshot>() == 128",
        ),
        (
            "crates/kernel/os-abi/src/process/sys_log.rs",
            "size_of::<NormalLogEntry>() == 64",
        ),
        (
            "crates/kernel/os-abi/src/process/sys_log.rs",
            "size_of::<AnomalyLogRecord>() == 96",
        ),
        (
            "crates/kernel/os-abi/src/sync/circuit_breaker.rs",
            "size_of::<CircuitBreakerCell>() == 64",
        ),
        (
            "crates/drivers/os-drv-core/src/host_engine.rs",
            "size_of::<DriverTelemetrySnapshot>() == 64",
        ),
        (
            "crates/kernel/os-abi/src/process/fast_status.rs",
            "size_of::<KernelFastStatus>() == 128",
        ),
        (
            "crates/kernel/os-abi/src/ipc/console_shm.rs",
            "size_of::<ConsoleIpcReply>() == 64",
        ),
        (
            "crates/ring1/os-sysd-bin/src/lib.rs",
            "size_of::<SysdHotLoopState>() == 64",
        ),
    ];
    for (rel_file, lock_expr) in required_abi_locks {
        let p = os_root.join(rel_file);
        let raw = fs::read_to_string(&p).unwrap_or_default();
        if !raw.contains(lock_expr) {
            out.push(GateViolation {
                code: "OS_ZERO_DATA_AND_CACHELINE_DOD",
                file: rel_file.to_owned(),
                line: 1,
                message: format!("Missing compile-time ABI DOD layout lock `{lock_expr}`."),
            });
        }
    }

    // Gate #27: Deleted compatibility shim files must stay deleted.
    if os_root
        .join("crates/ring1/os-svc-procmgr/src/circuit.rs")
        .exists()
    {
        out.push(GateViolation {
            code: "OS_SINGLE_AUTHORITY_NO_DUAL_COMPAT",
            file: "crates/ring1/os-svc-procmgr/src/circuit.rs".to_owned(),
            line: 1,
            message: "Deleted circuit breaker re-export shim must not be recreated; import `os_abi::circuit_breaker`.".to_owned(),
        });
    }

    // Gate #28: Bare-metal release profile (`opt-level = "z"`) and `--icf=all`/`--strip-all` on all 7 ELFs.
    let cargo_raw = fs::read_to_string(os_root.join("Cargo.toml")).unwrap_or_default();
    if !cargo_raw.contains("[profile.release-baremetal]")
        || !cargo_raw.contains("opt-level = \"z\"")
    {
        out.push(GateViolation {
            code: "OS_BAREMETAL_ICF_AND_SIZE_RATCHET",
            file: "Cargo.toml".to_owned(),
            line: 1,
            message:
                "Missing `[profile.release-baremetal]` with `opt-level = \"z\"` in `os/Cargo.toml`."
                    .to_owned(),
        });
    }
    for rel_build in BAREMETAL_ELF_BUILD_SCRIPTS {
        let raw = fs::read_to_string(os_root.join(rel_build)).unwrap_or_default();
        if !raw.contains("--icf=all") || !raw.contains("--strip-all") {
            out.push(GateViolation {
                code: "OS_BAREMETAL_ICF_AND_SIZE_RATCHET",
                file: (*rel_build).to_owned(),
                line: 1,
                message: "Bare-metal ELF `build.rs` must pass both `--icf=all` and `--strip-all` in release builds.".to_owned(),
            });
        }
    }
}
