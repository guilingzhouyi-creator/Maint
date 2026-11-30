use maint_core::config::Policy;
use maint_core::math::round_n;
use maint_win32::filesystem_ntfs::{get_dir_stats_fast, remove_tree_safe};
use maint_win32::memory_pdh::WinProcessInfo;
use std::path::Path;

/// Unified runtime process-family normalization shared across `audit` and `governor`.
#[must_use]
pub fn classify_process_family(raw_name: &str) -> &str {
    let base = raw_name.strip_suffix(".exe").unwrap_or(raw_name);
    match base.to_ascii_lowercase().as_str() {
        "antigravity" | "language_server" => "Antigravity",
        "code" => "Code",
        "pf-serve-vulkan" | "magpie-bun" | "magpie" => "magpie",
        _ => base,
    }
}

/// Shared guard recognizing live Rust-analyzer `proc-macro-srv*` temporary folders.
#[must_use]
pub fn is_proc_macro_temp_dir(name: &str, is_dir: bool) -> bool {
    is_dir && name.to_ascii_lowercase().starts_with("proc-macro-srv")
}

/// Shared live compiler detection (`cargo` / `rustc`).
#[must_use]
pub fn is_cargo_or_rustc_running(procs: &[WinProcessInfo]) -> bool {
    procs.iter().any(|p| {
        matches!(
            p.name_lower.as_str(),
            "cargo" | "cargo.exe" | "rustc" | "rustc.exe"
        )
    })
}

/// Shared live language-server detection (`rust-analyzer` / `proc-macro-srv`).
#[must_use]
pub fn is_rust_analyzer_running(procs: &[WinProcessInfo]) -> bool {
    procs.iter().any(|p| {
        matches!(
            p.name_lower.as_str(),
            "rust-analyzer"
                | "rust-analyzer.exe"
                | "rust-analyzer-proc-macro-srv"
                | "rust-analyzer-proc-macro-srv.exe"
        )
    })
}

/// Safe directory/file deletion measuring reclaimed MiB from before/after directory stats.
#[must_use]
pub fn reclaim_tree_measured(
    policy: &Policy,
    target: &Path,
    contents_only: bool,
    use_physical: bool,
) -> (f64, u32) {
    let measure = |p: &Path| -> u64 {
        if !p.exists() {
            return 0;
        }
        if p.is_file() {
            return p.metadata().map(|m| m.len()).unwrap_or(0);
        }
        let st = get_dir_stats_fast(p, use_physical);
        if use_physical {
            st.physical_bytes
        } else {
            st.logical_bytes
        }
    };
    let before = measure(target);
    let skipped = remove_tree_safe(policy, target, contents_only).unwrap_or(1);
    let after = measure(target);
    let freed_mb = round_n(before.saturating_sub(after) as f64 / 1_048_576.0, 2);
    (freed_mb, skipped)
}
