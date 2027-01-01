//! Schema v3 6D baseline envelope types, MAD noise-floor guards, `.bss`/W^X ELF security checks,
//! strict zero-dep JSON codec, and verification engine.

use std::fmt::Write as _;

/// Minimum absolute spread (`ns`) before ratio-based jitter warnings fire, suppressing
/// quantization noise on `< 2 ns` batch-average micro-metrics while keeping real spikes visible.
const JITTER_ABS_FLOOR_NS: f64 = 2.0;

#[derive(Debug, Clone)]
pub struct MetricSample {
    pub name: &'static str,
    pub p50_ns: f64,
    pub p95_ns: f64,
    pub p99_ns: f64,
    pub mad_ns: f64,
    pub cycles_per_op: f64,
    pub iqr_ratio: f64,
    pub ok_count: u64,
    pub err_count: u64,
    pub alloc_calls: u64,
    pub target_max_ns: f64,
}

#[derive(Debug, Clone)]
pub struct MetricBaseline {
    pub name: String,
    pub baseline_ns: f64,
    pub warn_ns: f64,
    pub max_ns: f64,
    pub p95_ratio_warn: f64,
    pub p99_ratio_warn: f64,
    pub max_allocs: u64,
}

#[derive(Debug, Clone)]
pub struct FootprintCheck {
    pub name: &'static str,
    pub actual_bytes: usize,
    pub actual_align: usize,
    pub exact_bytes: Option<usize>,
    pub max_bytes: Option<usize>,
    pub exact_align: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct BinaryCheck {
    pub name: &'static str,
    pub rel_path: &'static str,
    pub max_bytes: u64,
    pub max_bss_bytes: u64,
    pub actual_bytes: Option<u64>,
    pub is_elf: bool,
    pub elf_text_bytes: Option<u64>,
    pub elf_rodata_bytes: Option<u64>,
    pub elf_data_bytes: Option<u64>,
    pub elf_bss_bytes: Option<u64>,
    pub elf_wx_violations: u32,
}

#[derive(Debug, Clone)]
pub struct FootprintBaseline {
    pub name: String,
    pub actual_bytes: usize,
    pub max_bytes: usize,
}

#[derive(Debug, Clone)]
pub struct BinaryBaseline {
    pub name: String,
    pub max_bytes: u64,
    pub recorded_bytes: u64,
}

pub fn build_baseline_json(
    samples: &[MetricSample],
    footprints: &[FootprintCheck],
    binaries: &[BinaryCheck],
    prev_metrics: Option<&[MetricBaseline]>,
) -> String {
    let mut out =
        String::from("{\n  \"schemaVersion\": 3,\n  \"binaryBudgetEpoch\": 3,\n  \"metrics\": [\n");
    for (i, s) in samples.iter().enumerate() {
        let mut baseline_ns = s.p50_ns;
        let mut warn_ns = (s.p50_ns * 1.45).max(s.p50_ns + 6.0).min(s.target_max_ns);
        let mut max_ns = (s.p50_ns * 2.50).max(s.p50_ns + 18.0).max(s.target_max_ns);
        if let Some(prev) = prev_metrics.and_then(|list| list.iter().find(|m| m.name == s.name)) {
            warn_ns = warn_ns.min(prev.warn_ns);
            max_ns = max_ns.min(prev.max_ns);
            baseline_ns = baseline_ns.min(warn_ns);
        }
        warn_ns = warn_ns.max(baseline_ns);
        max_ns = max_ns.max(warn_ns);
        let comma = if i + 1 < samples.len() { "," } else { "" };
        let _ = writeln!(
            out,
            "    {{\"name\": \"{}\", \"baselineNs\": {:.2}, \"warnNs\": {:.2}, \"maxNs\": {:.2}, \"p95RatioWarn\": 3.00, \"p99RatioWarn\": 4.00, \"maxAllocs\": 0}}{comma}",
            s.name, baseline_ns, warn_ns, max_ns
        );
    }
    out.push_str("  ],\n  \"footprints\": [\n");
    for (i, f) in footprints.iter().enumerate() {
        let comma = if i + 1 < footprints.len() { "," } else { "" };
        let eb = f.exact_bytes.unwrap_or(0);
        let mb = f.max_bytes.unwrap_or(0);
        let ea = f.exact_align.unwrap_or(0);
        let _ = writeln!(
            out,
            "    {{\"name\": \"{}\", \"actualBytes\": {}, \"actualAlign\": {}, \"exactBytes\": {}, \"maxBytes\": {}, \"exactAlign\": {}}}{comma}",
            f.name, f.actual_bytes, f.actual_align, eb, mb, ea
        );
    }
    out.push_str("  ],\n  \"binaries\": [\n");
    for (i, b) in binaries.iter().enumerate() {
        let comma = if i + 1 < binaries.len() { "," } else { "" };
        let actual = b.actual_bytes.unwrap_or(0);
        let _ = writeln!(
            out,
            "    {{\"name\": \"{}\", \"relPath\": \"{}\", \"maxBytes\": {}, \"recordedBytes\": {}}}{comma}",
            b.name, b.rel_path, b.max_bytes, actual
        );
    }
    out.push_str("  ]\n}\n");
    out
}

pub(crate) fn extract_str_field(line: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\": \"");
    let start = line.find(&pat)? + pat.len();
    let rest = &line[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

pub(crate) fn extract_f64_field(line: &str, key: &str) -> Option<f64> {
    let pat = format!("\"{key}\": ");
    let start = line.find(&pat)? + pat.len();
    let rest = &line[start..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '.' && c != '-')
        .unwrap_or(rest.len());
    rest[..end].parse::<f64>().ok()
}

pub fn check_against_baseline(
    samples: &[MetricSample],
    baseline: &[MetricBaseline],
    footprints: &[FootprintCheck],
    binaries: &[BinaryCheck],
    require_binaries: bool,
) -> (Vec<String>, Vec<String>) {
    let mut warnings = Vec::new();
    let mut failures = Vec::new();

    for s in samples {
        if s.err_count != 0 || s.ok_count == 0 {
            failures.push(format!(
                "[HONEST_COUNT] {}: ok={} err={} (expected err==0, ok>0)",
                s.name, s.ok_count, s.err_count
            ));
        }
        let Some(b) = baseline.iter().find(|m| m.name == s.name) else {
            failures.push(format!(
                "[MISSING_BASELINE] metric `{}` missing from baseline",
                s.name
            ));
            continue;
        };
        if s.alloc_calls > b.max_allocs {
            failures.push(format!(
                "[ZERO_ALLOC] {}: alloc_calls={} > max_allocs={}",
                s.name, s.alloc_calls, b.max_allocs
            ));
        }
        if s.p50_ns > b.max_ns {
            failures.push(format!(
                "[LATENCY_MAX] {}: p50={:.2} ns > maxNs={:.2} ns (baseline={:.2} ns)",
                s.name, s.p50_ns, b.max_ns, b.baseline_ns
            ));
        } else if s.p50_ns > b.warn_ns {
            warnings.push(format!(
                "[LATENCY_WARN] {}: p50={:.2} ns > warnNs={:.2} ns (max={:.2} ns)",
                s.name, s.p50_ns, b.warn_ns, b.max_ns
            ));
        }
        if s.p50_ns > 0.1 {
            let ratio95 = s.p95_ns / s.p50_ns;
            if (s.p95_ns - s.p50_ns) > JITTER_ABS_FLOOR_NS && ratio95 > b.p95_ratio_warn {
                warnings.push(format!(
                    "[JITTER_WARN] {}: p95/p50={:.2}x > {:.2}x (mad={:.2}ns, iqr={:.2}x)",
                    s.name, ratio95, b.p95_ratio_warn, s.mad_ns, s.iqr_ratio
                ));
            }
            let ratio99 = s.p99_ns / s.p50_ns;
            if (s.p99_ns - s.p50_ns) > JITTER_ABS_FLOOR_NS && ratio99 > b.p99_ratio_warn {
                warnings.push(format!(
                    "[TAIL_JITTER_WARN] {}: p99/p50={:.2}x > {:.2}x (mad={:.2}ns, iqr={:.2}x)",
                    s.name, ratio99, b.p99_ratio_warn, s.mad_ns, s.iqr_ratio
                ));
            }
        }
    }

    for f in footprints {
        if let Some(exact) = f.exact_bytes
            && f.actual_bytes != exact
        {
            failures.push(format!(
                "[FOOTPRINT] {}: size={} B != exact {} B",
                f.name, f.actual_bytes, exact
            ));
        }
        if let Some(max_b) = f.max_bytes
            && f.actual_bytes > max_b
        {
            failures.push(format!(
                "[FOOTPRINT] {}: size={} B > max {} B",
                f.name, f.actual_bytes, max_b
            ));
        }
        if let Some(al) = f.exact_align
            && f.actual_align != al
        {
            failures.push(format!(
                "[FOOTPRINT] {}: align={} B != exact {} B",
                f.name, f.actual_align, al
            ));
        }
    }

    for bin in binaries {
        match bin.actual_bytes {
            Some(sz) if sz > bin.max_bytes => {
                failures.push(format!(
                    "[BINARY_SIZE] {}: {} B > max {} B",
                    bin.name, sz, bin.max_bytes
                ));
            }
            None if require_binaries => {
                failures.push(format!(
                    "[BINARY_MISSING] {}: not found at {}",
                    bin.name, bin.rel_path
                ));
            }
            _ => {}
        }
        if bin.actual_bytes.is_some() && bin.is_elf {
            if bin.elf_wx_violations > 0 {
                failures.push(format!(
                    "[ELF_WX_VIOLATION] {}: {} PT_LOAD segment(s) are simultaneously writable and executable",
                    bin.name, bin.elf_wx_violations
                ));
            }
            if let Some(data_sz) = bin.elf_data_bytes
                && data_sz > 0
            {
                failures.push(format!(
                    "[ELF_NONZERO_DATA] {}: .data section is {} B (must be 0 B for DOD zero-initialized .bss layout)",
                    bin.name, data_sz
                ));
            }
            if let Some(bss_sz) = bin.elf_bss_bytes
                && bin.max_bss_bytes > 0
                && bss_sz > bin.max_bss_bytes
            {
                failures.push(format!(
                    "[ELF_BSS_BUDGET] {}: .bss section is {} B > ceiling {} B",
                    bin.name, bss_sz, bin.max_bss_bytes
                ));
            }
            if bin.elf_text_bytes.is_none() {
                failures.push(format!(
                    "[ELF_INVALID] {}: ELF64 binary unreadable or missing .text section",
                    bin.name
                ));
            }
            if let (Some(sz), Some(text_sz), Some(ro_sz)) =
                (bin.actual_bytes, bin.elf_text_bytes, bin.elf_rodata_bytes)
            {
                let payload = text_sz.saturating_add(ro_sz);
                // High Effective Code Carrying Capacity gate (Epoch-3 anti-bloat invariant):
                // 1) For ELFs >= 24 KiB, (.text + .rodata) must carry >= 68% of file size (no padding/junk bloat).
                if sz >= 24_576 && payload.saturating_mul(100) < sz.saturating_mul(68) {
                    let tenths = payload.saturating_mul(1000) / sz.max(1);
                    failures.push(format!(
                        "[ELF_CARRYING_DENSITY] {}: (.text {} + .rodata {}) / file {} B = {}.{}% < 68.0% min effective carrying density",
                        bin.name,
                        text_sz,
                        ro_sz,
                        sz,
                        tenths / 10,
                        tenths % 10
                    ));
                }
                // 2) Keep .rodata share bounded (<= 45% for logic ELFs; <= 75% for font/asset daemon `os-fontd-bin`).
                let max_ro_pct = if bin.name == "os-fontd-bin" { 75 } else { 45 };
                if payload >= 8_192
                    && ro_sz.saturating_mul(100) > payload.saturating_mul(max_ro_pct)
                {
                    let tenths = ro_sz.saturating_mul(1000) / payload.max(1);
                    failures.push(format!(
                        "[ELF_RODATA_RATIO] {}: .rodata {} B / payload {} B = {}.{}% > {}.0% cap (move static tables to shared assets)",
                        bin.name,
                        ro_sz,
                        payload,
                        tenths / 10,
                        tenths % 10,
                        max_ro_pct
                    ));
                }
            }
        }
    }
    (warnings, failures)
}
