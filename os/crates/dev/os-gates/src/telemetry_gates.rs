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
