//! Gate #29 (`OS_NO_MOCK_TELEMETRY_OR_HARDCODED_BUS`):
//! - Forbids hardcoded mock bus/policy strings (`ps2+virtio+usb-hid`, `pcie+acpi+fw+usb-hid`,
//!   `ring0-ocap-exclusive`) anywhere inside `os/crates/`.
//! - Forbids static zero telemetry literals (`async_pending: 0`, `storage_epoch: 0`) inside
//!   Ring 0 `os-kernel/src/ipc/shm_io.rs`.
//! - Locks compile-time DOD size assertions for `KernelRuntimeTelemetry` (256 B) and
//!   `KernelFirmwareSnapshot<8>` (576 B).

use std::fs;
use std::path::Path;

use crate::checks::{GateViolation, collect_rs_files, rel_path};

const FORBIDDEN_MOCK_BUS_STRINGS: &[(&str, &str)] = &[
    (
        "ps2+virtio+usb-hid",
        "derive live device rows from Domain A `HardwareInventorySnapshot<24>`",
    ),
    (
        "pcie+acpi+fw+usb-hid",
        "derive live bus topology from Domain A `HardwareInventorySnapshot<24>`",
    ),
    (
        "ring0-ocap-exclusive",
        "derive live isolation state from `KernelRuntimeTelemetry::vtd_enforced`",
    ),
];

const FORBIDDEN_STATIC_ZERO_SHM_IO: &[(&str, &str)] = &[
    (
        "async_pending: 0",
        "wire live waitset blocked count into `KernelFastStatus::async_pending`",
    ),
    (
        "storage_epoch: 0",
        "wire live `vtd_blk` grant/storage epoch into `KernelFastStatus::storage_epoch`",
    ),
];

pub(crate) fn check_no_mock_telemetry_and_page0_locks(
    os_root: &Path,
    crates: &[(String, String, std::path::PathBuf)],
    out: &mut Vec<GateViolation>,
) {
    for (tier, pkg, dir) in crates {
        if tier == "dev" {
            continue;
        }
        let src_dir = dir.join("src");
        if !src_dir.is_dir() {
            continue;
        }
        for file in collect_rs_files(&src_dir) {
            let Ok(raw) = fs::read_to_string(&file) else {
                continue;
            };
            let rel = rel_path(os_root, &file);
            let is_shm_io = rel == "crates/boot/os-kernel/src/ipc/shm_io.rs";
            for (idx, line) in raw.lines().enumerate() {
                let code = line.trim().split("//").next().unwrap_or("");
                for (pat, hint) in FORBIDDEN_MOCK_BUS_STRINGS {
                    if code.contains(pat) {
                        out.push(GateViolation {
                            code: "OS_NO_MOCK_TELEMETRY_OR_HARDCODED_BUS",
                            file: rel.clone(),
                            line: idx + 1,
                            message: format!(
                                "Forbidden hardcoded mock bus/policy string `{pat}` in `{pkg}`; {hint}."
                            ),
                        });
                    }
                }
                if is_shm_io {
                    for (pat, hint) in FORBIDDEN_STATIC_ZERO_SHM_IO {
                        if code.contains(pat) {
                            out.push(GateViolation {
                                code: "OS_NO_MOCK_TELEMETRY_OR_HARDCODED_BUS",
                                file: rel.clone(),
                                line: idx + 1,
                                message: format!(
                                    "Forbidden static zero telemetry literal `{pat}` in `shm_io.rs`; {hint}."
                                ),
                            });
                        }
                    }
                }
            }
        }
    }

    let page0_locks = [
        (
            "crates/kernel/os-abi/src/process/runtime_telemetry.rs",
            "size_of::<KernelRuntimeTelemetry>() == 256",
        ),
        (
            "crates/kernel/os-abi/src/process/firmware_abi.rs",
            "size_of::<KernelFirmwareSnapshot<8>>() == 576",
        ),
    ];
    for (rel_file, lock_expr) in page0_locks {
        let raw = fs::read_to_string(os_root.join(rel_file)).unwrap_or_default();
        if !raw.contains(lock_expr) {
            out.push(GateViolation {
                code: "OS_NO_MOCK_TELEMETRY_OR_HARDCODED_BUS",
                file: rel_file.to_owned(),
                line: 1,
                message: format!("Missing Page 0 telemetry DOD layout lock `{lock_expr}`."),
            });
        }
    }
}

/// Gate #30 (`OS_NO_BLOCKING_MODAL_OR_STRING_DECISION`):
/// - Forbids nested blocking `sys_wait_notify` inside `os-sysd-bin/src/ui/` and `src/dispatch/`.
/// - Forbids string-matching `"BLOCKED:"` in `os-console-bin/src/` (use `REPLY_FLAG_ACTION_COMMITTED`).
/// - Forbids `unwrap_or(ProcessRealm::UserSession)` in `os-kernel/src/proc/context_switch.rs`.
pub(crate) fn check_no_blocking_modal_or_string_decision(
    os_root: &Path,
    crates: &[(String, String, std::path::PathBuf)],
    out: &mut Vec<GateViolation>,
) {
    for (_, pkg, dir) in crates {
        if !matches!(pkg.as_str(), "os-sysd-bin" | "os-console-bin" | "os-kernel") {
            continue;
        }
        let src_dir = dir.join("src");
        if !src_dir.is_dir() {
            continue;
        }
        for file in collect_rs_files(&src_dir) {
            let Ok(raw) = fs::read_to_string(&file) else {
                continue;
            };
            let rel = rel_path(os_root, &file);
            for (idx, line) in raw.lines().enumerate() {
                let code = line.trim().split("//").next().unwrap_or("");
                if (rel.starts_with("crates/ring1/os-sysd-bin/src/ui/")
                    || rel.starts_with("crates/ring1/os-sysd-bin/src/dispatch/"))
                    && code.contains("sys_wait_notify")
                {
                    out.push(GateViolation {
                        code: "OS_NO_BLOCKING_MODAL_OR_STRING_DECISION",
                        file: rel.clone(),
                        line: idx + 1,
                        message: "Nested blocking `sys_wait_notify` forbidden in `os-sysd-bin/src/{ui,dispatch}/`; use pauseable `PendingT2Modal` in the single top-level event pump.".to_owned(),
                    });
                }
                if rel.starts_with("crates/ring2/os-console-bin/src/")
                    && code.contains("\"BLOCKED:\"")
                {
                    out.push(GateViolation {
                        code: "OS_NO_BLOCKING_MODAL_OR_STRING_DECISION",
                        file: rel.clone(),
                        line: idx + 1,
                        message: "Substring decision on `\"BLOCKED:\"` forbidden in `os-console-bin`; check `REPLY_FLAG_ACTION_COMMITTED`.".to_owned(),
                    });
                }
                if rel == "crates/boot/os-kernel/src/proc/context_switch.rs"
                    && code.contains("unwrap_or(ProcessRealm::UserSession)")
                {
                    out.push(GateViolation {
                        code: "OS_NO_BLOCKING_MODAL_OR_STRING_DECISION",
                        file: rel.clone(),
                        line: idx + 1,
                        message: "Unknown CPL3 realm MUST fail closed via `validate_cpl3_caller_realm` (never fall back to `UserSession`).".to_owned(),
                    });
                }
            }
        }
    }
}

/// Gate #31 (`OS_DEV_PROD_ISOLATION_STRICT`):
/// - Enforces compile-time `dev-mode` feature gating on selfcheck/probe harnesses so production
///   packaging (`--no-default-features`) contains 0 dev/selfcheck code.
/// - Enforces boot-time `boot_dev_mode` lockdown preventing `settings.set --profile dev` in Production Mode.
pub(crate) fn check_dev_prod_isolation_strict(os_root: &Path, out: &mut Vec<GateViolation>) {
    let required_pairs: &[(&str, &str)] = &[
        ("crates/user/os-user-rt/Cargo.toml", "default = []"),
        ("crates/user/os-user-rt/Cargo.toml", "dev-mode = []"),
        (
            "crates/ring1/os-sysd-bin/Cargo.toml",
            "dev-mode = [\"os-user-rt/dev-mode\"]",
        ),
        (
            "crates/ring2/os-console-bin/Cargo.toml",
            "dev-mode = [\"os-user-rt/dev-mode\"]",
        ),
        (
            "crates/ring2/os-desktop-bin/Cargo.toml",
            "dev-mode = [\"os-user-rt/dev-mode\"]",
        ),
        (
            "crates/user/os-user-rt/src/app_rt.rs",
            "#[cfg(feature = \"dev-mode\")]",
        ),
        (
            "crates/ring1/os-sysd-bin/src/lib.rs",
            "#[cfg(feature = \"dev-mode\")]",
        ),
        (
            "crates/ring1/os-sysd-bin/src/providers/ops_ext_mut.rs",
            "if !self.boot_dev_mode",
        ),
    ];
    for &(rel, needle) in required_pairs {
        let raw = fs::read_to_string(os_root.join(rel)).unwrap_or_default();
        if !raw.contains(needle) {
            out.push(GateViolation {
                code: "OS_DEV_PROD_ISOLATION_STRICT",
                file: rel.to_owned(),
                line: 1,
                message: format!("Missing required Dev/Prod isolation guard `{needle}`."),
            });
        }
    }

    // Enforce explicit `default-features = false` on `os-user-rt` in every CPL3 binary manifest
    // so `--no-default-features` production builds can never silently inherit `os-user-rt/dev-mode`.
    let cpl3_manifests: &[&str] = &[
        "crates/ring1/os-sysd-bin/Cargo.toml",
        "crates/ring1/os-storaged-bin/Cargo.toml",
        "crates/ring1/os-logd-bin/Cargo.toml",
        "crates/ring1/os-compd-bin/Cargo.toml",
        "crates/ring1/os-devmgrd-bin/Cargo.toml",
        "crates/ring1/os-fontd-bin/Cargo.toml",
        "crates/ring2/os-console-bin/Cargo.toml",
        "crates/ring2/os-desktop-bin/Cargo.toml",
        "crates/ring2/os-explorer-bin/Cargo.toml",
        "crates/drivers/os-blkdrv-bin/Cargo.toml",
        "crates/drivers/os-inputdrv-bin/Cargo.toml",
        "crates/drivers/os-gpudrv-bin/Cargo.toml",
    ];
    for &rel in cpl3_manifests {
        let raw = fs::read_to_string(os_root.join(rel)).unwrap_or_default();
        let has_isolated_dep = raw.lines().any(|line| {
            let trimmed = line.trim();
            trimmed.starts_with("os-user-rt") && trimmed.contains("default-features = false")
        });
        if !has_isolated_dep {
            out.push(GateViolation {
                code: "OS_DEV_PROD_ISOLATION_STRICT",
                file: rel.to_owned(),
                line: 1,
                message: "CPL3 binary MUST declare `os-user-rt = { ..., default-features = false }` to guarantee zero `dev-mode` leakage into production builds.".to_owned(),
            });
        }
    }
}
