//! Gates #11..#13: Isolated driver tier enforcement (`OS_DRIVER_TIER_ISOLATION`),
//! scattered crypto/ACPI byte-literal banning (`OS_NO_SCATTERED_DOMAIN_OR_ACPI_STRINGS`),
//! and duplicate utility / driver hot-loop modulo banning (`OS_NO_DUPLICATE_UTIL_OR_MODULO_RING`).

use std::fs;
use std::path::Path;

use crate::checks::{GateViolation, collect_rs_files, parse_normal_deps, rel_path};

pub(crate) fn check_driver_tier_and_hygiene(
    os_root: &Path,
    crates: &[(String, String, std::path::PathBuf)],
    out: &mut Vec<GateViolation>,
) {
    for (tier, pkg, dir) in crates {
        let cargo_p = dir.join("Cargo.toml");
        if let Ok(raw) = fs::read_to_string(&cargo_p) {
            let rel = rel_path(os_root, &cargo_p);
            for (line, dep, full) in parse_normal_deps(&raw) {
                let is_drv_bin = tier == "drivers" && pkg.ends_with("-bin");
                let allowed_drv_lib_dep = if pkg == "os-drv-core" {
                    dep == "os-abi"
                } else {
                    dep == "os-abi" || dep == "os-drv-core"
                };
                if tier == "drivers"
                    && !is_drv_bin
                    && (!allowed_drv_lib_dep || full.contains("../crates/"))
                {
                    out.push(GateViolation {
                        code: "OS_DRIVER_TIER_ISOLATION",
                        file: rel.clone(),
                        line,
                        message: format!(
                            "Driver crate `{pkg}` may ONLY depend on `os-abi` (or `os-drv-core` SDK), found `{dep}`."
                        ),
                    });
                }
                let allowed_sdk_dep =
                    tier == "drivers" && pkg != "os-drv-core" && dep == "os-drv-core";
                if tier != "dev" && !is_drv_bin && !allowed_sdk_dep && dep.starts_with("os-drv-") {
                    out.push(GateViolation {
                        code: "OS_DRIVER_TIER_ISOLATION",
                        file: rel.clone(),
                        line,
                        message: format!(
                            "Non-dev crate `{pkg}` (tier `{tier}`) must NEVER depend on driver crate `{dep}`."
                        ),
                    });
                }
            }
        }

        let src_dir = dir.join("src");
        if !src_dir.is_dir() {
            continue;
        }
        if tier == "drivers" {
            let lib_rs = src_dir.join("lib.rs");
            if let Ok(root_src) = fs::read_to_string(&lib_rs) {
                let rel = rel_path(os_root, &lib_rs);
                if !root_src.contains("#![no_std]")
                    || !root_src.contains("#![forbid(unsafe_code)]")
                    || root_src.contains("extern crate alloc")
                {
                    out.push(GateViolation {
                        code: "OS_DRIVER_TIER_ISOLATION",
                        file: rel,
                        line: 1,
                        message: format!(
                            "Driver crate `{pkg}` must be `#![no_std]`, `#![forbid(unsafe_code)]`, and zero-alloc."
                        ),
                    });
                }
            }
        }

        if pkg == "os-gates" {
            continue;
        }
        for file in collect_rs_files(&src_dir) {
            let Ok(raw) = fs::read_to_string(&file) else {
                continue;
            };
            let rel = rel_path(os_root, &file);
            let is_const_ssot = rel.contains("os-abi/src/constants/");
            let is_codec_ssot = rel.ends_with("os-abi/src/codec/crc32c.rs");
            for (idx, line) in raw.lines().enumerate() {
                let t = line.trim();
                if t.starts_with("//") {
                    continue;
                }
                let code = t.split("//").next().unwrap_or("");
                if tier != "dev" && !is_const_ssot {
                    let bad_domain = code.contains("domain_hash(b\"")
                        || code.contains("fast_summary16(b\"")
                        || (code.contains("validate_acpi_sdt_table(") && code.contains(", b\""));
                    if bad_domain {
                        out.push(GateViolation {
                            code: "OS_NO_SCATTERED_DOMAIN_OR_ACPI_STRINGS",
                            file: rel.clone(),
                            line: idx + 1,
                            message: "Scattered domain/ACPI byte literal forbidden; import from `os_abi::constants::{crypto_domains, firmware}`.".to_owned(),
                        });
                    }
                }
                if tier != "dev" && !is_codec_ssot && code.contains("fn ranges_overlap") {
                    out.push(GateViolation {
                        code: "OS_NO_DUPLICATE_UTIL_OR_MODULO_RING",
                        file: rel.clone(),
                        line: idx + 1,
                        message:
                            "Duplicate `ranges_overlap` forbidden; reuse `os_abi::codec::ranges_overlap_u64`."
                                .to_owned(),
                    });
                }
                if tier == "drivers" && code.contains("% Q") {
                    out.push(GateViolation {
                        code: "OS_NO_DUPLICATE_UTIL_OR_MODULO_RING",
                        file: rel.clone(),
                        line: idx + 1,
                        message:
                            "Runtime `% Q` ring modulo forbidden in driver tier; reuse `os_abi::FixedRing`."
                                .to_owned(),
                    });
                }
                if pkg == "os-bench" && code.contains("allow(dead_code)") {
                    out.push(GateViolation {
                        code: "OS_NO_DUPLICATE_UTIL_OR_MODULO_RING",
                        file: rel.clone(),
                        line: idx + 1,
                        message:
                            "Dead-code parser suppression forbidden in `os-bench`; unify on `diff::parse_baseline_snapshot`."
                                .to_owned(),
                    });
                }
            }
        }
    }
}
