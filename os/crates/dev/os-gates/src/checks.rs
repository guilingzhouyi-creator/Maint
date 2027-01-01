//! Implementation of the 10 mechanical boundary gates for the independent `os/` workspace.

use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub struct GateViolation {
    pub code: &'static str,
    pub file: String,
    pub line: usize,
    pub message: String,
}

pub fn run_all_gates(os_root: &Path) -> Vec<GateViolation> {
    run_all_gates_with_report(os_root).0
}

pub fn run_all_gates_with_report(
    os_root: &Path,
) -> (Vec<GateViolation>, crate::density::ModuleSizeRatchetReport) {
    let mut out = Vec::new();
    let mut size_ratchet = crate::density::ModuleSizeRatchetReport::default();
    let crates_root = os_root.join("crates");
    if !crates_root.is_dir() {
        return (out, size_ratchet);
    }
    let crates = discover_crates(&crates_root);
    for (tier, pkg, dir) in &crates {
        check_manifest_boundaries(os_root, tier, pkg, dir, &mut out);
        check_crate_sources(os_root, tier, pkg, dir, &mut size_ratchet, &mut out);
    }
    crate::density::check_micro_file_ratchet(&size_ratchet, &mut out);
    check_os_baseline_invariants(os_root, &mut out);
    crate::driver_hygiene::check_driver_tier_and_hygiene(os_root, &crates, &mut out);
    crate::user_idl_gates::check_user_alloc_idl_and_arch_literals(os_root, &crates, &mut out);
    crate::security_gates::check_jargon_secrets_and_color_isolation(os_root, &crates, &mut out);
    crate::isolation_dod::check_data_driver_isolation_and_dod(os_root, &crates, &mut out);
    crate::telemetry_gates::check_no_mock_telemetry_and_page0_locks(os_root, &crates, &mut out);
    crate::telemetry_gates::check_no_blocking_modal_or_string_decision(os_root, &crates, &mut out);
    crate::telemetry_gates::check_dev_prod_isolation_strict(os_root, &mut out);
    crate::arch_kani::check_arch_submodule_unsafe_budgets(os_root, &mut out);
    crate::arch_kani::check_kani_unwind_and_shards(os_root, &mut out);
    crate::compat_sunset::check_os_compat_sunset_gate(os_root, &mut out);
    crate::obs_hygiene::check_module_cycle_ratchet(os_root, &crates, &mut out);
    crate::obs_hygiene::check_telemetry_privacy_boundary(os_root, &crates, &mut out);
    (out, size_ratchet)
}

fn extract_json_f64(line: &str, key: &str) -> Option<f64> {
    let pat = format!("\"{key}\": ");
    let start = line.find(&pat)? + pat.len();
    let rest = &line[start..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '.' && c != '-')
        .unwrap_or(rest.len());
    rest[..end].parse::<f64>().ok()
}

fn check_os_baseline_invariants(os_root: &Path, out: &mut Vec<GateViolation>) {
    let base_p = os_root.join("benches/baseline.json");
    let Ok(raw) = fs::read_to_string(&base_p) else {
        out.push(GateViolation {
            code: "OS_BASELINE_CONTRACT",
            file: "benches/baseline.json".to_owned(),
            line: 1,
            message: "Missing os/benches/baseline.json performance contract.".to_owned(),
        });
        return;
    };
    let linux_ref = os_root.join("benches/linux-reference.json");
    if !linux_ref.is_file() {
        out.push(GateViolation {
            code: "OS_BASELINE_CONTRACT",
            file: "benches/linux-reference.json".to_owned(),
            line: 1,
            message: "Missing os/benches/linux-reference.json comparison contract.".to_owned(),
        });
    }
    let mut section = "";
    let mut metric_count = 0usize;
    let mut footprint_count = 0usize;
    let mut binary_count = 0usize;
    let mut schema_ver = 0u64;
    for (idx, line) in raw.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("\"schemaVersion\"") {
            schema_ver = extract_json_f64(t, "schemaVersion").unwrap_or(0.0) as u64;
            continue;
        }
        if t.starts_with("\"metrics\"") {
            section = "metrics";
            continue;
        } else if t.starts_with("\"footprints\"") {
            section = "footprints";
            continue;
        } else if t.starts_with("\"binaries\"") {
            section = "binaries";
            continue;
        } else if !section.is_empty() && t.starts_with(']') {
            section = "";
            continue;
        }
        if section == "metrics" && t.starts_with('{') {
            metric_count += 1;
            let base = extract_json_f64(t, "baselineNs").unwrap_or(0.0);
            let warn = extract_json_f64(t, "warnNs").unwrap_or(0.0);
            let max = extract_json_f64(t, "maxNs").unwrap_or(0.0);
            let p99_ratio = extract_json_f64(t, "p99RatioWarn").unwrap_or(0.0);
            let allocs = extract_json_f64(t, "maxAllocs").unwrap_or(1.0);
            if allocs > 0.0 || base <= 0.0 || warn < base || max < warn || p99_ratio <= 0.0 {
                out.push(GateViolation {
                    code: "OS_BASELINE_CONTRACT",
                    file: "benches/baseline.json".to_owned(),
                    line: idx + 1,
                    message: format!(
                        "Invalid Schema v2 metric gradient, missing p99RatioWarn, or non-zero maxAllocs (base={base}, warn={warn}, max={max}, p99RatioWarn={p99_ratio}, maxAllocs={allocs})."
                    ),
                });
            }
        } else if section == "footprints" && t.starts_with('{') {
            footprint_count += 1;
        } else if section == "binaries" && t.starts_with('{') {
            binary_count += 1;
        }
    }
    if schema_ver < 3 {
        out.push(GateViolation {
            code: "OS_BASELINE_CONTRACT",
            file: "benches/baseline.json".to_owned(),
            line: 1,
            message: format!("Expected baseline schemaVersion >= 3, found {schema_ver}."),
        });
    }
    if metric_count < 122 {
        out.push(GateViolation {
            code: "OS_BASELINE_CONTRACT",
            file: "benches/baseline.json".to_owned(),
            line: 1,
            message: format!("Expected >= 122 baseline metrics, found {metric_count}."),
        });
    }
    if footprint_count < 45 {
        out.push(GateViolation {
            code: "OS_BASELINE_CONTRACT",
            file: "benches/baseline.json".to_owned(),
            line: 1,
            message: format!("Expected >= 45 struct footprints, found {footprint_count}."),
        });
    }
    if binary_count < 14 {
        out.push(GateViolation {
            code: "OS_BASELINE_CONTRACT",
            file: "benches/baseline.json".to_owned(),
            line: 1,
            message: format!("Expected >= 14 bare-metal binary ceilings, found {binary_count}."),
        });
    }
}

fn discover_crates(crates_root: &Path) -> Vec<(String, String, PathBuf)> {
    let mut list = Vec::new();
    let Ok(tiers) = fs::read_dir(crates_root) else {
        return list;
    };
    for t_ent in tiers.flatten() {
        let t_path = t_ent.path();
        if !t_path.is_dir() {
            continue;
        }
        let tier = t_ent.file_name().to_string_lossy().into_owned();
        let Ok(pkgs) = fs::read_dir(&t_path) else {
            continue;
        };
        for p_ent in pkgs.flatten() {
            let p_path = p_ent.path();
            if p_path.is_dir() && p_path.join("Cargo.toml").is_file() {
                let pkg = p_ent.file_name().to_string_lossy().into_owned();
                list.push((tier.clone(), pkg, p_path));
            }
        }
    }
    list.sort();
    list
}

pub(crate) fn parse_normal_deps(cargo_toml: &str) -> Vec<(usize, String, String)> {
    let mut deps = Vec::new();
    let mut in_deps = false;
    for (idx, raw) in cargo_toml.lines().enumerate() {
        let t = raw.trim();
        if t.starts_with('[') {
            in_deps = t == "[dependencies]"
                || (t.starts_with("[target.") && t.ends_with(".dependencies]"));
            continue;
        }
        if !in_deps || t.is_empty() || t.starts_with('#') {
            continue;
        }
        let key = t.split(['=', '.', ' ']).next().map(str::trim).unwrap_or("");
        if !key.is_empty() {
            deps.push((idx + 1, key.to_owned(), t.to_owned()));
        }
    }
    deps
}

fn is_ring1_core_whitelisted(pkg: &str) -> bool {
    matches!(pkg, "os-svc-governance" | "os-svc-storage" | "os-svc-audit")
}

fn is_allowed_host_core_crate(dep: &str) -> bool {
    matches!(
        dep,
        "maint-primitives" | "maint-data-core" | "maint-governance-core"
    )
}

fn is_allowed_dep_in_dag(tier: &str, pkg: &str, dep: &str) -> bool {
    match tier {
        "kernel" => pkg != "os-abi" && dep == "os-abi",
        "arch" | "user" => dep == "os-abi",
        "drivers" => match pkg {
            "os-drv-core" => dep == "os-abi",
            "os-blkdrv-bin" => matches!(
                dep,
                "os-abi" | "os-drv-core" | "os-drv-block" | "os-user-rt" | "os-arch-x86_64"
            ),
            "os-inputdrv-bin" => matches!(
                dep,
                "os-abi" | "os-drv-core" | "os-drv-input" | "os-user-rt" | "os-arch-x86_64"
            ),
            "os-gpudrv-bin" => matches!(
                dep,
                "os-abi" | "os-drv-core" | "os-drv-accel" | "os-user-rt" | "os-arch-x86_64"
            ),
            _ => matches!(dep, "os-abi" | "os-drv-core"),
        },
        "boot" => matches!(dep, "os-abi" | "os-tcb" | "os-arch-x86_64"),
        "ring1" => match pkg {
            "os-svc-governance" => dep == "os-abi" || is_allowed_host_core_crate(dep),
            "os-svc-storage" => matches!(dep, "os-abi" | "maint-data-core" | "maint-primitives"),
            "os-svc-devmgr" => matches!(dep, "os-abi" | "os-svc-bus"),
            "os-svc-compositor" => matches!(dep, "os-abi" | "os-gfx-raster"),
            "os-storaged-bin" => matches!(dep, "os-abi" | "os-svc-storage" | "os-user-rt"),
            "os-logd-bin" => matches!(dep, "os-abi" | "os-user-rt"),
            "os-compd-bin" => {
                matches!(
                    dep,
                    "os-abi" | "os-gfx-raster" | "os-svc-compositor" | "os-user-rt"
                )
            }
            "os-devmgrd-bin" => matches!(dep, "os-abi" | "os-svc-devmgr" | "os-user-rt"),
            "os-fontd-bin" => matches!(dep, "os-abi" | "os-gfx-raster" | "os-user-rt"),
            "os-sysd-bin" => matches!(
                dep,
                "os-abi"
                    | "os-gfx-raster"
                    | "os-svc-bus"
                    | "os-svc-compositor"
                    | "os-svc-devmgr"
                    | "os-svc-governance"
                    | "os-svc-procmgr"
                    | "os-svc-storage"
                    | "os-svc-time"
                    | "os-user-rt"
            ),
            _ => dep == "os-abi",
        },
        "ring2" => match pkg {
            "os-mcp-bridge" => matches!(dep, "os-abi" | "os-wire-proto"),
            "os-console" => matches!(
                dep,
                "os-abi" | "os-gfx-raster" | "os-user-procmgr" | "os-arch-x86_64"
            ),
            "os-console-bin" => {
                matches!(
                    dep,
                    "os-abi" | "os-gfx-raster" | "os-console" | "os-user-rt" | "os-arch-x86_64"
                )
            }
            "os-explorer-bin" | "os-desktop-bin" => {
                matches!(
                    dep,
                    "os-abi" | "os-gfx-raster" | "os-user-rt" | "os-arch-x86_64"
                )
            }
            _ => dep == "os-abi",
        },
        "dev" => true,
        _ => false,
    }
}

fn check_manifest_boundaries(
    os_root: &Path,
    tier: &str,
    pkg: &str,
    dir: &Path,
    out: &mut Vec<GateViolation>,
) {
    let cargo_p = dir.join("Cargo.toml");
    let Ok(raw) = fs::read_to_string(&cargo_p) else {
        return;
    };
    let rel = rel_path(os_root, &cargo_p);
    let deps = parse_normal_deps(&raw);
    for (line, dep, full) in deps {
        if dep.starts_with("maint-") || full.contains("../crates/") {
            if matches!(tier, "boot" | "arch" | "kernel") {
                out.push(GateViolation {
                    code: "OS_RING0_NO_CORE_OR_ALLOC",
                    file: rel.clone(),
                    line,
                    message: format!(
                        "Ring 0 / boot / arch crate `{pkg}` must NEVER depend on host crate `{dep}`."
                    ),
                });
            } else if tier == "ring1" {
                if !is_ring1_core_whitelisted(pkg) || !is_allowed_host_core_crate(&dep) {
                    out.push(GateViolation {
                        code: "OS_RING1_CORE_WHITELIST",
                        file: rel.clone(),
                        line,
                        message: format!(
                            "Ring 1 crate `{pkg}` cannot depend on `{dep}`; only whitelisted Ring 1 governance services may read-only reuse `crates/core/*`."
                        ),
                    });
                }
            } else if tier != "dev" {
                out.push(GateViolation {
                    code: "OS_RING1_CORE_WHITELIST",
                    file: rel.clone(),
                    line,
                    message: format!(
                        "Crate `{pkg}` in tier `{tier}` must not depend on host crate `{dep}`."
                    ),
                });
            }
        }
        if pkg == "os-tcb" && dep != "os-abi" {
            out.push(GateViolation {
                code: "OS_RING0_NO_CORE_OR_ALLOC",
                file: rel.clone(),
                line,
                message: format!("`os-tcb` may only depend on `os-abi`, found `{dep}`."),
            });
        }
        if pkg == "os-abi" {
            out.push(GateViolation {
                code: "OS_RING0_NO_CORE_OR_ALLOC",
                file: rel.clone(),
                line,
                message: format!("`os-abi` must stay zero-dependency, found `{dep}`."),
            });
        }
        if !is_allowed_dep_in_dag(tier, pkg, &dep) {
            out.push(GateViolation {
                code: "OS_LAYER_DAG_STRICT",
                file: rel.clone(),
                line,
                message: format!(
                    "Layer DAG violation: crate `{pkg}` (tier `{tier}`) must not depend on `{dep}`."
                ),
            });
        }
    }
}

fn check_crate_sources(
    os_root: &Path,
    tier: &str,
    pkg: &str,
    dir: &Path,
    size_ratchet: &mut crate::density::ModuleSizeRatchetReport,
    out: &mut Vec<GateViolation>,
) {
    let src_dir = dir.join("src");
    if !src_dir.is_dir() {
        return;
    }
    if pkg == "os-bench" {
        return;
    }
    let zero_unsafe_crate = !matches!(tier, "arch" | "boot" | "user") || pkg == "os-gfx-raster";
    let scan_unsafe_tokens = zero_unsafe_crate && pkg != "os-gates";
    let governed_size = tier != "dev";
    let zero_alloc_ring0 =
        matches!(pkg, "os-abi" | "os-tcb" | "os-svc-bus" | "os-gfx-raster") || tier == "drivers";
    let arch_neutral_crate = matches!(tier, "kernel" | "ring1" | "drivers")
        || pkg == "os-svc-rescue"
        || pkg == "os-gfx-raster";
    let no_float_ring0 =
        matches!(pkg, "os-abi" | "os-tcb" | "os-svc-bus" | "os-gfx-raster") || tier == "drivers";
    let no_protocol_leak = matches!(tier, "kernel" | "arch" | "boot" | "ring1" | "drivers");

    let root_rs = if src_dir.join("lib.rs").is_file() {
        src_dir.join("lib.rs")
    } else {
        src_dir.join("main.rs")
    };
    if let Ok(root_src) = fs::read_to_string(&root_rs) {
        let rel = rel_path(os_root, &root_rs);
        if zero_unsafe_crate && !root_src.contains("#![forbid(unsafe_code)]") {
            out.push(GateViolation {
                code: "OS_ZERO_UNSAFE_CORE",
                file: rel.clone(),
                line: 1,
                message: format!("Crate `{pkg}` must declare `#![forbid(unsafe_code)]`."),
            });
        }
        if zero_alloc_ring0 && !root_src.contains("#![no_std]") {
            out.push(GateViolation {
                code: "OS_RING0_NO_CORE_OR_ALLOC",
                file: rel.clone(),
                line: 1,
                message: format!("Crate `{pkg}` must be `#![no_std]`."),
            });
        }
        if zero_alloc_ring0 && root_src.contains("extern crate alloc") {
            out.push(GateViolation {
                code: "OS_RING0_NO_CORE_OR_ALLOC",
                file: rel,
                line: 1,
                message: format!("Zero-alloc crate `{pkg}` must not link `extern crate alloc`."),
            });
        }
    }

    let files = collect_rs_files(&src_dir);
    let crate_total_sloc: usize = if governed_size {
        files
            .iter()
            .filter_map(|f| fs::read_to_string(f).ok())
            .map(|r| crate::density::compute_file_density_metrics(&r).effective_sloc)
            .sum()
    } else {
        0
    };
    for file in files {
        let Ok(raw) = fs::read_to_string(&file) else {
            continue;
        };
        let rel = rel_path(os_root, &file);
        let lines: Vec<&str> = raw.lines().collect();
        if governed_size {
            crate::density::check_file_density_v2(&rel, &raw, crate_total_sloc, size_ratchet, out);
        }
        let is_boot_handoff = rel.ends_with("boot_handoff.rs") || rel.ends_with("boot_info.rs");
        for (idx, line) in lines.iter().enumerate() {
            let t = line.trim();
            if t.starts_with("//") {
                continue;
            }
            if t.starts_with("#[allow(dead_code)]") || t.starts_with("#![allow(dead_code)]") {
                out.push(GateViolation {
                    code: "OS_MODULE_SIZE",
                    file: rel.clone(),
                    line: idx + 1,
                    message: "Unconditional `#[allow(dead_code)]` is forbidden.".to_owned(),
                });
            }
            if t.starts_with("#[allow(") {
                let start = idx.saturating_sub(2);
                let has_reason = lines[start..idx]
                    .iter()
                    .any(|prev| prev.contains("ALLOW_REASON:"));
                if !has_reason {
                    out.push(GateViolation {
                        code: "OS_MODULE_SIZE",
                        file: rel.clone(),
                        line: idx + 1,
                        message: "`#[allow(...)]` must carry a preceding `// ALLOW_REASON:`."
                            .to_owned(),
                    });
                }
            }
            if scan_unsafe_tokens && (t.contains("unsafe {") || t.contains("unsafe fn")) {
                out.push(GateViolation {
                    code: "OS_ZERO_UNSAFE_CORE",
                    file: rel.clone(),
                    line: idx + 1,
                    message: format!("Forbidden `unsafe` token inside `{pkg}`."),
                });
            }
            if zero_alloc_ring0
                && (t.contains("use alloc::") || t.contains("use std::") || t.contains("panic!("))
            {
                out.push(GateViolation {
                    code: "OS_RING0_NO_CORE_OR_ALLOC",
                    file: rel.clone(),
                    line: idx + 1,
                    message: format!("Forbidden `alloc`/`std`/`panic!` inside `{pkg}`."),
                });
            }
            if no_float_ring0
                && (t.contains("core::arch::")
                    || t.contains("std::arch::")
                    || t.contains(".split_once(")
                    || t.contains(": f32")
                    || t.contains(": f64")
                    || t.contains("-> f32")
                    || t.contains("-> f64")
                    || t.contains("as f32")
                    || t.contains("as f64"))
            {
                out.push(GateViolation {
                    code: "OS_NO_FLOAT_OR_SIMD_IN_RING0",
                    file: rel.clone(),
                    line: idx + 1,
                    message: "Soft-float/SIMD/arch-intrinsic token forbidden in Ring 0/1 core."
                        .to_owned(),
                });
            }
            if no_protocol_leak {
                let code_part = t.split("//").next().unwrap_or("");
                let low = code_part.to_ascii_lowercase();
                if low.contains("mcp") || low.contains("jsonrpc") {
                    out.push(GateViolation {
                        code: "OS_NO_PROTOCOL_LEAK_IN_RING0",
                        file: rel.clone(),
                        line: idx + 1,
                        message: format!(
                            "External protocol token (`mcp`/`jsonrpc`) leaked into `{pkg}` (tier `{tier}`)."
                        ),
                    });
                }
            }
            if arch_neutral_crate && !is_boot_handoff {
                let low = t.to_ascii_lowercase();
                for leak in [
                    "pml4", "cr3", "lapic", "ioapic", "swapgs", "sysret", "rdrand", "rdseed",
                    "0x3f8",
                ] {
                    if low.contains(leak) {
                        out.push(GateViolation {
                            code: "OS_ARCH_NEUTRALITY",
                            file: rel.clone(),
                            line: idx + 1,
                            message: format!(
                                "Arch-specific token `{leak}` leaked into arch-neutral crate `{pkg}`."
                            ),
                        });
                    }
                }
            }
            if tier != "dev"
                && !rel.ends_with("bitset_pool.rs")
                && t.contains("fn valid_")
                && t.contains("_mask(")
            {
                out.push(GateViolation {
                    code: "OS_NO_DUPLICATE_BITMASK_HELPER",
                    file: rel.clone(),
                    line: idx + 1,
                    message:
                        "Duplicate `valid_*_mask` helper forbidden; reuse `os_abi::valid_mask_u64`."
                            .to_owned(),
                });
            }
            if matches!(tier, "kernel" | "arch" | "boot" | "ring1") {
                let code_part = t.split("//").next().unwrap_or("");
                if code_part.contains("approval_respond_via_endpoint")
                    || code_part.contains("StaticFrameAllocator")
                {
                    out.push(GateViolation {
                        code: "OS_NO_LEGACY_COMPAT_FALLBACK",
                        file: rel.clone(),
                        line: idx + 1,
                        message:
                            "Retired legacy compat fallback symbol forbidden in Ring 0/1/arch/boot."
                                .to_owned(),
                    });
                }
            }
            if (pkg == "os-svc-devmgr" || rel.ends_with("os-svc-storage/src/driver_domain.rs"))
                && t.contains("enum DriverDomainKind")
            {
                out.push(GateViolation {
                    code: "OS_NO_HARDCODED_DRIVER_ENUM",
                    file: rel.clone(),
                    line: idx + 1,
                    message:
                        "Hardcoded `enum DriverDomainKind` forbidden; use open `DriverClassId` + declarative `DriverMatchRule`."
                            .to_owned(),
                });
            }
            if tier == "boot"
                && (rel.ends_with("os-boot-uefi/src/main.rs")
                    || rel.ends_with("os-kernel/src/main.rs")
                    || rel.ends_with("os-kernel/src/boot/main_loop.rs"))
            {
                let code_part = t.split("//").next().unwrap_or("");
                if code_part.contains("\"OS_BOOT_")
                    || code_part.contains("\"OS_KERNEL_")
                    || code_part.contains("0x00F4")
                {
                    out.push(GateViolation {
                        code: "OS_NO_SCATTERED_TELEMETRY_STRINGS",
                        file: rel.clone(),
                        line: idx + 1,
                        message:
                            "Scattered boot/kernel telemetry string or raw QEMU port literal forbidden; use `os_abi::constants::{boot, telemetry}`."
                                .to_owned(),
                    });
                }
            }
        }
    }
}

pub(crate) fn collect_rs_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

pub(crate) fn rel_path(root: &Path, p: &Path) -> String {
    p.strip_prefix(root)
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\\', "/")
}
