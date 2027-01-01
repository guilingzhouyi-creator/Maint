//! Per-submodule arch unsafe budget and Kani unwind/shard registration gates for `os/`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::checks::{GateViolation, collect_rs_files, rel_path};

fn arch_bucket_for_rel(rel: &str) -> (&'static str, usize) {
    if rel.contains("/sync/") {
        ("sync", 2)
    } else if rel.contains("/pci/") {
        ("pci", 2)
    } else if rel.contains("/apic/") {
        ("apic", 16)
    } else if rel.contains("/trap/") {
        ("trap", 12)
    } else if rel.ends_with("/fb_blit.rs") || rel.ends_with("/ps2_port.rs") {
        ("display_io", 6)
    } else if rel.contains("/cpu/") {
        ("cpu", 18)
    } else if rel.contains("/mm/") || rel.ends_with("/paging.rs") {
        ("mm", 10)
    } else if rel.contains("/context/") {
        ("context", 12)
    } else if rel.contains("/acpi/") || rel.contains("/time/") {
        ("acpi_time", 10)
    } else if rel.contains("/iommu/") {
        ("iommu", 14)
    } else if rel.contains("/simd/") {
        ("simd", 11)
    } else {
        ("crypto_serial_core", 16)
    }
}

pub(crate) fn check_arch_submodule_unsafe_budgets(os_root: &Path, out: &mut Vec<GateViolation>) {
    let arch_src = os_root.join("crates/arch/os-arch-x86_64/src");
    if !arch_src.is_dir() {
        return;
    }
    let mut counts: BTreeMap<&'static str, (usize, usize)> = BTreeMap::new();
    for file in collect_rs_files(&arch_src) {
        let Ok(raw) = fs::read_to_string(&file) else {
            continue;
        };
        let rel = rel_path(os_root, &file);
        let (bucket, limit) = arch_bucket_for_rel(&rel);
        let lines: Vec<&str> = raw.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            let t = line.trim();
            if t.starts_with("//") {
                continue;
            }
            if t.contains("unsafe {") || t.contains("unsafe fn") {
                let entry = counts.entry(bucket).or_insert((0, limit));
                entry.0 += 1;
                let start = idx.saturating_sub(5);
                let has_safety = if t.contains("unsafe fn") {
                    lines[start..=idx]
                        .iter()
                        .any(|l| l.contains("# Safety") || l.contains("SAFETY:"))
                } else {
                    lines[idx.saturating_sub(3)..=idx]
                        .iter()
                        .any(|l| l.contains("SAFETY:"))
                };
                if !has_safety {
                    out.push(GateViolation {
                        code: "OS_ARCH_SUBMODULE_UNSAFE_BUDGET",
                        file: rel.clone(),
                        line: idx + 1,
                        message: "Arch unsafe block/fn missing preceding `// SAFETY:` proof."
                            .to_owned(),
                    });
                }
            }
        }
    }
    for (bucket, (used, limit)) in counts {
        if used > limit {
            out.push(GateViolation {
                code: "OS_ARCH_SUBMODULE_UNSAFE_BUDGET",
                file: format!("crates/arch/os-arch-x86_64/src ({bucket})"),
                line: 1,
                message: format!(
                    "Submodule `{bucket}` unsafe count {used} exceeds budget {limit}."
                ),
            });
        }
    }
}

pub(crate) fn check_kani_unwind_and_shards(os_root: &Path, out: &mut Vec<GateViolation>) {
    let kani_dir = os_root.join("crates/dev/os-formal-proofs/src");
    if !kani_dir.is_dir() {
        return;
    }
    let wf_path = os_root
        .parent()
        .map(|r| r.join(".github/workflows/os-formal-vopr.yml"));
    let wf_txt = wf_path
        .and_then(|p| fs::read_to_string(p).ok())
        .unwrap_or_default();
    for file in collect_rs_files(&kani_dir) {
        let name = file.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if !name.starts_with("kani_") {
            continue;
        }
        let stem = name.trim_end_matches(".rs");
        let rel = rel_path(os_root, &file);
        if !wf_txt.contains(&format!("{stem}::")) {
            out.push(GateViolation {
                code: "OS_KANI_UNWIND_AND_SHARD",
                file: rel.clone(),
                line: 1,
                message: format!("Kani module `{stem}` not registered in os-formal-vopr.yml."),
            });
        }
        if let Ok(raw) = fs::read_to_string(&file) {
            let lines: Vec<&str> = raw.lines().collect();
            for (idx, line) in lines.iter().enumerate() {
                if line.trim() == "#[kani::proof]" {
                    let end = (idx + 2).min(lines.len().saturating_sub(1));
                    let has_unwind = lines[idx..=end]
                        .iter()
                        .any(|l| l.trim().starts_with("#[kani::unwind("));
                    if !has_unwind {
                        out.push(GateViolation {
                            code: "OS_KANI_UNWIND_AND_SHARD",
                            file: rel.clone(),
                            line: idx + 1,
                            message: "Kani harness missing explicit `#[kani::unwind(N)]`."
                                .to_owned(),
                        });
                    }
                }
            }
        }
    }
}
