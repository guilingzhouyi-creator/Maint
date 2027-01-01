//! Entry point for `os-gates`: independent mechanical boundary verification for `os/`.
//!
//! Enforces all 29 locked gates (LD-1 through LD-7 + LD-W1/LD-W2 + Driver Isolation + Hygiene + Baseline v2 + User/IDL/Arch/NoHardcoded/Anti-Dup/NoJargon/ColorIsolation/DataDriverIsolation/StaticMutBudget/ZeroDataDOD/NoScatteredLiterals/ZeroHeapStrict/SingleAuthority/BaremetalIcf/NoMockTelemetry SSOT):
//! 1. `OS_RING0_NO_CORE_OR_ALLOC`
//! 2. `OS_RING1_CORE_WHITELIST`
//! 3. `OS_MODULE_SIZE` (<= 600 effective SLOC, <= 900 physical lines, line density <= 96%, column density guards, 0 unconditional dead_code, mandatory ALLOW_REASON)
//! 4. `OS_ZERO_UNSAFE_CORE`
//! 5. `OS_ARCH_SUBMODULE_UNSAFE_BUDGET` (+ mandatory safety proof comments on every unsafe item)
//! 6. `OS_NO_FLOAT_OR_SIMD_IN_RING0`
//! 7. `OS_ARCH_NEUTRALITY`
//! 8. `OS_KANI_UNWIND_AND_SHARD`
//! 9. `OS_NO_PROTOCOL_LEAK_IN_RING0`
//! 10. `OS_LAYER_DAG_STRICT`
//! 11. `OS_DRIVER_TIER_ISOLATION`
//! 12. `OS_NO_SCATTERED_DOMAIN_OR_ACPI_STRINGS`
//! 13. `OS_NO_DUPLICATE_UTIL_OR_MODULO_RING`
//! 14. `OS_BASELINE_CONTRACT` (Schema v2: >= 115 metrics, >= 42 footprints, >= 8 binaries, 0-alloc invariant)
//! 15. `OS_USER_ALLOC_ISOLATION` (CPL3 `os-alloc`/`os-user-rt` isolated from Ring 0/drivers/Ring 1 libs; audited unsafe budgets)
//! 16. `OS_IDL_SSOT_NO_HARDCODED_COMMANDS` (`os-console` zero hardcoded `COMMAND_SPECS`)
//! 17. `OS_ARCH_NO_RAW_MSR_OR_PORT_LITERALS` (MSR/PIC/PS2 hex literals centralized in `cpu/msr.rs`/`cpu/syscall.rs`)
//! 18. `OS_NO_HARDCODED_RUNTIME_EXPECTATIONS` (zero fake `procs=3`/hardcoded CLI/resolution clamps/scattered offsets)
//! 19. `OS_NO_CROSS_LAYER_DUPLICATION` (zero duplicate `SharedEpochTracker`/`SmpScheduler`/`encode_pixel`/`wrap_idx`/`SYSCALL_*`/display fonts)
//! 20. `OS_NO_JARGON_OR_DUMMY_SECRETS` (zero third-party theme brands, jargon buzzwords, or dummy hex secrets in prod `src/`)
//! 21. `OS_COLOR_ISOLATION_STRICT` (zero trusted palette/approval/supervisor authority tokens in Ring 2 `os-console`/`os-console-bin`)
//! 22. `OS_DATA_DRIVER_STRICT_ISOLATION` (zero driver/MMIO leaks in Ring 1 data services; zero service deps in Tier 1 drivers)
//! 23. `OS_STATIC_MUT_AUDIT_BUDGET` (zero `static mut` outside `os-kernel`; strict ratchet inside `os-kernel`)
//! 24. `OS_ZERO_DATA_AND_CACHELINE_DOD` (strict W^X PHDRS on all bare-metal `.ld` scripts + compile-time ABI cache-line locks)
//! 25. `OS_NO_SCATTERED_ARCH_OR_PAGE_LITERALS` (52-bit page masks, LAPIC/higher-half bases centralized in `os-abi::constants::memory`)
//! 26. `OS_ZERO_HEAP_STRICT_RING0_DRIVERS` (zero `alloc`/heap containers across Ring 0, Arch, Boot, Drivers, and core Ring 1)
//! 27. `OS_SINGLE_AUTHORITY_NO_DUAL_COMPAT` (zero dual-read/dual-write telemetry/reply shims or duplicate `DmaWindowTable`)
//! 28. `OS_BAREMETAL_ICF_AND_SIZE_RATCHET` (`[profile.release-baremetal]` `opt-level = "z"` + `--icf=all`/`--strip-all` on all 7 ELFs)
//! 29. `OS_NO_MOCK_TELEMETRY_OR_HARDCODED_BUS` (zero hardcoded bus/policy mocks or static zero Ring 0 telemetry + Page 0 DOD locks)
//! 30. `OS_NO_BLOCKING_MODAL_OR_STRING_DECISION` (zero blocking `sys_wait_notify` inside `sysd` UI/dispatch, zero `"BLOCKED:"` string decision in Ring 2, zero unknown-realm `UserSession` fallback in Ring 0)

#![forbid(unsafe_code)]

use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use os_gates::{checks, compat_sunset};

fn locate_os_root() -> Result<PathBuf, String> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest
        .ancestors()
        .nth(3)
        .map(Path::to_path_buf)
        .ok_or_else(|| "unable to resolve os/ workspace root".to_owned())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mode = args.first().map(String::as_str).unwrap_or("check-all");
    let os_root = match locate_os_root() {
        Ok(p) => p,
        Err(err) => {
            eprintln!("os-gates fatal: {err}");
            return ExitCode::from(2);
        }
    };
    if mode == "compat-sunset" {
        let as_json = args.iter().any(|a| a == "--json");
        let report = compat_sunset::evaluate_os_compat_sunset(&os_root);
        if as_json {
            println!("{}", compat_sunset::render_compat_sunset_json(&report));
        } else if report.passed() {
            println!(
                "os-gates compat-sunset: PASS (0 violations across {} prod files, {} sunset rules)",
                report.counters.files_scanned,
                compat_sunset::OS_PROTOCOL_SUNSET_SCHEDULE.len()
            );
        } else {
            for v in &report.violations {
                eprintln!("[{}] {}:{} — {}", v.code, v.file, v.line, v.message);
            }
            eprintln!(
                "os-gates compat-sunset: FAIL ({} violation(s))",
                report.violations.len()
            );
        }
        return if report.passed() {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        };
    }
    if mode != "check-all" {
        eprintln!("usage: os-gates [check-all | compat-sunset [--json]]");
        return ExitCode::from(2);
    }
    let (violations, size_report) = checks::run_all_gates_with_report(&os_root);
    if violations.is_empty() {
        println!(
            "os-gates: PASS (0 violations across all 34 boundary gates; module_size_v2: in_band={}, micro={}/{}, exempt={})",
            size_report.in_band_files,
            size_report.legacy_micro_files,
            os_gates::density::LEGACY_MICRO_FILE_BUDGET,
            size_report.exempt_files,
        );
        ExitCode::SUCCESS
    } else {
        for v in &violations {
            eprintln!("[{}] {}:{} — {}", v.code, v.file, v.line, v.message);
        }
        eprintln!("os-gates: FAIL ({} violation(s))", violations.len());
        ExitCode::from(1)
    }
}
