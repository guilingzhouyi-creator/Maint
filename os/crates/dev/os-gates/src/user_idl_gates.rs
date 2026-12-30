//! Gates #15..#18:
//! - #15 `OS_USER_ALLOC_ISOLATION`: `os-alloc` and `os-user-rt` must stay strictly out of
//!   Ring 0 / arch / boot / drivers / Ring 1, with audited unsafe budgets (`os-alloc` shim `<= 6`,
//!   `os-user-rt` `<= 4`).
//! - #16 `OS_IDL_SSOT_NO_HARDCODED_COMMANDS`: `os-console` must not reintroduce hardcoded
//!   `COMMAND_SPECS` or legacy `FLAG_BIT_*` tables; all verbs/params come from `os-svc-bus` SSOT.
//! - #17 `OS_ARCH_NO_RAW_MSR_OR_PORT_LITERALS`: `os-arch-x86_64` must centralize MSR and legacy
//!   port hex literals inside `cpu/msr.rs` / `cpu/syscall.rs`.
//! - #18 `OS_NO_HARDCODED_RUNTIME_EXPECTATIONS`: `os-kernel` and `os-boot-uefi` must not embed
//!   hardcoded runtime mock telemetry (`procs=3`), legacy Ring 0 CLI loops, hardcoded resolution
//!   clamps, or scattered `boot_info_phys + <offset>` literals.

use std::fs;
use std::path::Path;

use crate::checks::{GateViolation, collect_rs_files, parse_normal_deps, rel_path};

const MAX_USER_ALLOC_SHIM_UNSAFE: usize = 6;
const MAX_USER_RT_UNSAFE: usize = 4;

const FORBIDDEN_ARCH_RAW_LITERALS: &[&str] = &[
    "0x277",
    "0x6E0",
    "0x6e0",
    "0xC000_0080",
    "0xC000_0081",
    "0xC000_0082",
    "0xC000_0084",
    "0x0060",
    "0x0064",
    "0x0020",
    "0x0021",
    "0x00A0",
    "0x00A1",
    "0x00a0",
    "0x00a1",
];

pub(crate) fn check_user_alloc_idl_and_arch_literals(
    os_root: &Path,
    crates: &[(String, String, std::path::PathBuf)],
    out: &mut Vec<GateViolation>,
) {
    check_user_alloc_isolation(os_root, crates, out);
    check_console_idl_ssot(os_root, out);
    check_arch_no_raw_msr_or_port_literals(os_root, out);
    check_no_hardcoded_runtime_expectations(os_root, out);
    check_no_cross_layer_duplication(os_root, crates, out);
}

fn check_user_alloc_isolation(
    os_root: &Path,
    crates: &[(String, String, std::path::PathBuf)],
    out: &mut Vec<GateViolation>,
) {
    for (tier, pkg, dir) in crates {
        let cargo_p = dir.join("Cargo.toml");
        if let Ok(raw) = fs::read_to_string(&cargo_p) {
            let rel = rel_path(os_root, &cargo_p);
            if tier != "dev" && pkg != "os-sysd-bin" && pkg != "os-user-rt" {
                for (idx, line) in raw.lines().enumerate() {
                    if line.contains("ring1-broker") {
                        out.push(GateViolation {
                            code: "OS_USER_ALLOC_ISOLATION",
                            file: rel.clone(),
                            line: idx + 1,
                            message: format!(
                                "Only `os-sysd-bin` may enable `os-user-rt/ring1-broker` (forbidden in `{pkg}`)."
                            ),
                        });
                    }
                }
            }
            if matches!(
                tier.as_str(),
                "kernel" | "arch" | "boot" | "drivers" | "ring1"
            ) {
                for (line, dep, _) in parse_normal_deps(&raw) {
                    let allowed_cpl3_rt = matches!(
                        pkg.as_str(),
                        "os-sysd-bin"
                            | "os-storaged-bin"
                            | "os-logd-bin"
                            | "os-compd-bin"
                            | "os-devmgrd-bin"
                            | "os-fontd-bin"
                            | "os-blkdrv-bin"
                            | "os-inputdrv-bin"
                            | "os-gpudrv-bin"
                    ) && dep == "os-user-rt";
                    if (dep == "os-alloc" || dep == "os-user-rt") && !allowed_cpl3_rt {
                        out.push(GateViolation {
                            code: "OS_USER_ALLOC_ISOLATION",
                            file: rel.clone(),
                            line,
                            message: format!(
                                "Tier `{tier}` crate `{pkg}` must NEVER depend on CPL3 `{dep}`."
                            ),
                        });
                    }
                }
            }
        }
    }

    let alloc_src = os_root.join("crates/user/os-alloc/src");
    if !alloc_src.is_dir() {
        return;
    }
    let mut shim_unsafe_count = 0usize;
    for file in collect_rs_files(&alloc_src) {
        let Ok(raw) = fs::read_to_string(&file) else {
            continue;
        };
        let rel = rel_path(os_root, &file);
        let is_shim = rel.ends_with("/global_shim.rs");
        let lines: Vec<&str> = raw.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            let t = line.trim();
            if t.starts_with("//") {
                continue;
            }
            let code = t.split("//").next().unwrap_or("");
            let is_unsafe_block_or_impl = code.contains("unsafe {") || code.contains("unsafe impl");
            let is_unsafe_fn = code.contains("unsafe fn");
            if is_unsafe_block_or_impl || is_unsafe_fn {
                if !is_shim {
                    out.push(GateViolation {
                        code: "OS_USER_ALLOC_ISOLATION",
                        file: rel.clone(),
                        line: idx + 1,
                        message: "Non-shim `os-alloc` modules must contain zero `unsafe` tokens."
                            .to_owned(),
                    });
                } else {
                    shim_unsafe_count += 1;
                    if is_unsafe_block_or_impl {
                        let start = idx.saturating_sub(3);
                        let has_safety = lines[start..=idx].iter().any(|l| l.contains("SAFETY:"));
                        if !has_safety {
                            out.push(GateViolation {
                                code: "OS_USER_ALLOC_ISOLATION",
                                file: rel.clone(),
                                line: idx + 1,
                                message: "`os-alloc/src/global_shim.rs` unsafe block/impl missing `// SAFETY:`."
                                    .to_owned(),
                            });
                        }
                    }
                }
            }
        }
    }
    if shim_unsafe_count > MAX_USER_ALLOC_SHIM_UNSAFE {
        out.push(GateViolation {
            code: "OS_USER_ALLOC_ISOLATION",
            file: "crates/user/os-alloc/src/global_shim.rs".to_owned(),
            line: 1,
            message: format!(
                "`os-alloc/src/global_shim.rs` unsafe item count {shim_unsafe_count} exceeds budget {MAX_USER_ALLOC_SHIM_UNSAFE}."
            ),
        });
    }

    let user_rt_src = os_root.join("crates/user/os-user-rt/src");
    if user_rt_src.is_dir() {
        let mut rt_unsafe_count = 0usize;
        for file in collect_rs_files(&user_rt_src) {
            let Ok(raw) = fs::read_to_string(&file) else {
                continue;
            };
            let rel = rel_path(os_root, &file);
            let lines: Vec<&str> = raw.lines().collect();
            for (idx, line) in lines.iter().enumerate() {
                let t = line.trim();
                if t.starts_with("//") {
                    continue;
                }
                let code = t.split("//").next().unwrap_or("");
                if code.contains("unsafe {") || code.contains("unsafe fn") {
                    rt_unsafe_count += 1;
                    let start = idx.saturating_sub(5);
                    let has_safety = lines[start..=idx]
                        .iter()
                        .any(|l| l.contains("SAFETY:") || l.contains("# Safety"));
                    if !has_safety {
                        out.push(GateViolation {
                            code: "OS_USER_ALLOC_ISOLATION",
                            file: rel.clone(),
                            line: idx + 1,
                            message: "`os-user-rt` unsafe item missing `// SAFETY:` or `# Safety`."
                                .to_owned(),
                        });
                    }
                }
            }
        }
        if rt_unsafe_count > MAX_USER_RT_UNSAFE {
            out.push(GateViolation {
                code: "OS_USER_ALLOC_ISOLATION",
                file: "crates/user/os-user-rt/src".to_owned(),
                line: 1,
                message: format!(
                    "`os-user-rt` unsafe item count {rt_unsafe_count} exceeds budget {MAX_USER_RT_UNSAFE}."
                ),
            });
        }
    }
}

fn check_console_idl_ssot(os_root: &Path, out: &mut Vec<GateViolation>) {
    let console_src = os_root.join("crates/ring2/os-console/src");
    if !console_src.is_dir() {
        return;
    }
    for file in collect_rs_files(&console_src) {
        let Ok(raw) = fs::read_to_string(&file) else {
            continue;
        };
        let rel = rel_path(os_root, &file);
        for (idx, line) in raw.lines().enumerate() {
            let t = line.trim();
            if t.starts_with("//") {
                continue;
            }
            let code = t.split("//").next().unwrap_or("");
            if code.contains("const COMMAND_SPECS")
                || code.contains("static COMMAND_SPECS")
                || code.contains("FLAG_BIT_OLDER_THAN")
                || code.contains("FLAG_BIT_DRY_RUN")
            {
                out.push(GateViolation {
                    code: "OS_IDL_SSOT_NO_HARDCODED_COMMANDS",
                    file: rel.clone(),
                    line: idx + 1,
                    message:
                        "Hardcoded `COMMAND_SPECS` or legacy `FLAG_BIT_*` table forbidden in `os-console`; resolve via `os-svc-bus` IDL SSOT."
                            .to_owned(),
                });
            }
        }
    }
}

fn check_arch_no_raw_msr_or_port_literals(os_root: &Path, out: &mut Vec<GateViolation>) {
    let arch_src = os_root.join("crates/arch/os-arch-x86_64/src");
    if !arch_src.is_dir() {
        return;
    }
    for file in collect_rs_files(&arch_src) {
        let rel = rel_path(os_root, &file);
        if rel.ends_with("/cpu/msr.rs") || rel.ends_with("/cpu/syscall.rs") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&file) else {
            continue;
        };
        for (idx, line) in raw.lines().enumerate() {
            let t = line.trim();
            if t.starts_with("//") {
                continue;
            }
            let code = t.split("//").next().unwrap_or("");
            for lit in FORBIDDEN_ARCH_RAW_LITERALS {
                if code.contains(lit) {
                    out.push(GateViolation {
                        code: "OS_ARCH_NO_RAW_MSR_OR_PORT_LITERALS",
                        file: rel.clone(),
                        line: idx + 1,
                        message: format!(
                            "Raw x86 MSR/port hex literal `{lit}` forbidden outside `cpu/msr.rs` and `cpu/syscall.rs`."
                        ),
                    });
                }
            }
        }
    }
}

fn check_no_hardcoded_runtime_expectations(os_root: &Path, out: &mut Vec<GateViolation>) {
    let kernel_src = os_root.join("crates/boot/os-kernel/src");
    if kernel_src.is_dir() {
        const FORBIDDEN_KERNEL: &[(&str, &str)] = &[
            ("procs=3", "hardcoded mock process count `procs=3`"),
            (
                "paint_boot_console_chrome",
                "legacy Ring 0 hardcoded GOP console chrome renderer",
            ),
            ("\"sys.status\"", "hardcoded Ring 0 CLI verb `sys.status`"),
            ("\"power.halt\"", "hardcoded Ring 0 CLI verb `power.halt`"),
            (
                ".min(1024)",
                "hardcoded framebuffer width clamp `.min(1024)`",
            ),
            (
                ".min(768)",
                "hardcoded framebuffer height clamp `.min(768)`",
            ),
            (
                ".max(2)",
                "hardcoded minimum discovered device count `.max(2)`",
            ),
            (
                "mem_map_entries).saturating_mul(",
                "synthetic memory page count estimate from mem_map_entries",
            ),
        ];
        for file in collect_rs_files(&kernel_src) {
            let Ok(raw) = fs::read_to_string(&file) else {
                continue;
            };
            let rel = rel_path(os_root, &file);
            for (idx, line) in raw.lines().enumerate() {
                let t = line.trim();
                if t.starts_with("//") {
                    continue;
                }
                let code = t.split("//").next().unwrap_or("");
                for (pat, desc) in FORBIDDEN_KERNEL {
                    if code.contains(pat) {
                        out.push(GateViolation {
                            code: "OS_NO_HARDCODED_RUNTIME_EXPECTATIONS",
                            file: rel.clone(),
                            line: idx + 1,
                            message: format!(
                                "Forbidden {desc} in `os-kernel`; query live state or delegate to Ring 2 CPL3 console."
                            ),
                        });
                    }
                }
            }
        }
    }

    let uefi_src = os_root.join("crates/boot/os-boot-uefi/src");
    if uefi_src.is_dir() {
        for file in collect_rs_files(&uefi_src) {
            let Ok(raw) = fs::read_to_string(&file) else {
                continue;
            };
            let rel = rel_path(os_root, &file);
            for (idx, line) in raw.lines().enumerate() {
                let t = line.trim();
                if t.starts_with("//") {
                    continue;
                }
                let code = t.split("//").next().unwrap_or("");
                if code.contains("boot_info_phys + ") && !code.contains("KERN_BOOT_INFO_") {
                    out.push(GateViolation {
                        code: "OS_NO_HARDCODED_RUNTIME_EXPECTATIONS",
                        file: rel.clone(),
                        line: idx + 1,
                        message:
                            "Raw `boot_info_phys + <literal>` offset forbidden in `os-boot-uefi`; use `KERN_BOOT_INFO_*_OFF` SSOT constants."
                                .to_owned(),
                    });
                }
            }
        }
    }
}

/// Gate #19 `OS_NO_CROSS_LAYER_DUPLICATION`: mechanically blocks reintroduction of retired
/// cross-layer duplicate structs, helpers, syscall constants, display fonts, or redundant wrappers.
fn check_no_cross_layer_duplication(
    os_root: &Path,
    crates: &[(String, String, std::path::PathBuf)],
    out: &mut Vec<GateViolation>,
) {
    for (tier, pkg, dir) in crates {
        if tier == "dev" {
            continue;
        }
        let src = dir.join("src");
        if !src.is_dir() {
            continue;
        }
        for file in collect_rs_files(&src) {
            let Ok(raw) = fs::read_to_string(&file) else {
                continue;
            };
            let rel = rel_path(os_root, &file);
            for (idx, line) in raw.lines().enumerate() {
                let t = line.trim();
                if t.starts_with("//") {
                    continue;
                }
                let code = t.split("//").next().unwrap_or("");
                if !rel.ends_with("os-abi/src/sync/shared_epoch.rs")
                    && code.contains("struct SharedEpochTracker")
                {
                    out.push(GateViolation {
                        code: "OS_NO_CROSS_LAYER_DUPLICATION",
                        file: rel.clone(),
                        line: idx + 1,
                        message: "Duplicate `struct SharedEpochTracker` forbidden; reuse `os_abi::shared_epoch::SharedEpochTracker`.".to_owned(),
                    });
                }
                if pkg == "os-tcb" && code.contains("struct SmpScheduler") {
                    out.push(GateViolation {
                        code: "OS_NO_CROSS_LAYER_DUPLICATION",
                        file: rel.clone(),
                        line: idx + 1,
                        message: "Retired duplicate `struct SmpScheduler` forbidden; use `TopologySmpScheduler`.".to_owned(),
                    });
                }
                if !rel.ends_with("os-abi/src/display/display_geom.rs")
                    && (code.contains("fn encode_pixel(") || code.contains("fn encode_pixel_rgb("))
                {
                    out.push(GateViolation {
                        code: "OS_NO_CROSS_LAYER_DUPLICATION",
                        file: rel.clone(),
                        line: idx + 1,
                        message: "Duplicate pixel encoder forbidden; reuse `os_abi::display_geom::encode_pixel`.".to_owned(),
                    });
                }
                if !rel.ends_with("os-abi/src/codec/crc32c.rs")
                    && (code.contains("fn wrap_idx(") || code.contains("fn wrap_e("))
                {
                    out.push(GateViolation {
                        code: "OS_NO_CROSS_LAYER_DUPLICATION",
                        file: rel.clone(),
                        line: idx + 1,
                        message: "Duplicate ring wrap helper forbidden; reuse `os_abi::codec::wrap_ring_index`.".to_owned(),
                    });
                }
                if (pkg == "os-drv-display" || matches!(tier.as_str(), "kernel" | "arch" | "boot"))
                    && (code.contains("font_8x16")
                        || code.contains("ASCII_GLYPHS_8X16")
                        || code.contains("fn glyph_8x8")
                        || code.contains("fn glyph_8x16")
                        || code.contains("fn rasterize_packed_grid_band"))
                {
                    out.push(GateViolation {
                        code: "OS_NO_CROSS_LAYER_DUPLICATION",
                        file: rel.clone(),
                        line: idx + 1,
                        message: "Font/glyph/raster code forbidden inside kernel/boot/arch/scanout driver; use `os-gfx-raster`.".to_owned(),
                    });
                }
                if pkg == "os-user-rt" && code.contains("const SYSCALL_") {
                    out.push(GateViolation {
                        code: "OS_NO_CROSS_LAYER_DUPLICATION",
                        file: rel.clone(),
                        line: idx + 1,
                        message: "Local `const SYSCALL_*` forbidden in `os-user-rt`; import `os_abi::syscall_abi::KERN_SYS_*`.".to_owned(),
                    });
                }
                if pkg == "os-kernel" && code.contains("fn ps2_set1_ascii(") {
                    out.push(GateViolation {
                        code: "OS_NO_CROSS_LAYER_DUPLICATION",
                        file: rel.clone(),
                        line: idx + 1,
                        message: "Duplicate `ps2_set1_ascii` forbidden in `os-kernel`; use `os_abi::input_abi::ps2_set1_to_ascii`.".to_owned(),
                    });
                }
                if (pkg == "os-svc-procmgr" || pkg == "os-svc-bus")
                    && code.contains("ServiceSupervisor")
                {
                    out.push(GateViolation {
                        code: "OS_NO_CROSS_LAYER_DUPLICATION",
                        file: rel.clone(),
                        line: idx + 1,
                        message: "Retired redundant `ServiceSupervisor` forbidden; use `os-svc-procmgr::SystemProcManager`."
                            .to_owned(),
                    });
                }
                if pkg == "os-native-runtime" && code.contains("pub mod compositor") {
                    out.push(GateViolation {
                        code: "OS_NO_CROSS_LAYER_DUPLICATION",
                        file: rel.clone(),
                        line: idx + 1,
                        message:
                            "Ambiguous `os-native-runtime::compositor` forbidden; use `trusted_ui`."
                                .to_owned(),
                    });
                }
            }
        }
    }
}
