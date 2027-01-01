//! Source module size, composite effective LOC, bidirectional line-density, column-density,
//! and micro-file consolidation ratchet mechanical gate (`OS_MODULE_SIZE` / `OS_MODULE_SIZE_V2`).
//!
//! Enforces five orthogonal structural quality bounds on governed non-exempt production modules:
//! 1. Physical total lines `P ∈ [600, 1200]` (`[540, 1320]` with `// MODULE_SIZE_REASON:`).
//! 2. Composite effective LOC `E_eff = ceil(S * max(80, avg_col) / 80) + 2*N_long + 4*N_multi`
//!    in `[300, 800]` (`[270, 880]` with `// MODULE_SIZE_REASON:`).
//! 3. Bidirectional line density (`[45%, 92%]` on full governed modules; `<= 96%` on legacy
//!    micro-files pending M21-M24 consolidation) preventing both blank/comment padding and cramming.
//! 4. Column density (`avg_code_col <= 80`, non-string `> 120`-col lines `<= 5%`, `0` packed `;`).
//! 5. Monotonic `LEGACY_MICRO_FILE_BUDGET` ratchet ensuring fragmentation only decreases toward `0`.

use crate::checks::GateViolation;

pub const MIN_PHYSICAL_LINES: usize = 600;
pub const MAX_PHYSICAL_LINES: usize = 1_200;
pub const MIN_COMPOSITE_EFF_LOC: usize = 300;
pub const MAX_COMPOSITE_EFF_LOC: usize = 800;
/// Legacy alias kept for existing contract callers (= `MAX_COMPOSITE_EFF_LOC`).
pub const MAX_EFFECTIVE_SLOC: usize = MAX_COMPOSITE_EFF_LOC;

/// ±10% comment-justified grace band (requires `// MODULE_SIZE_REASON: <>=12 chars>` in lines 1..=40).
pub const MIN_PHYSICAL_LINES_WAIVED: usize = 540;
pub const MAX_PHYSICAL_LINES_WAIVED: usize = 1_320;
pub const MIN_COMPOSITE_EFF_LOC_WAIVED: usize = 270;
pub const MAX_COMPOSITE_EFF_LOC_WAIVED: usize = 880;

pub const MIN_PHYS_FOR_LINE_DENSITY: usize = 120;
pub const MIN_LINE_DENSITY_PCT: usize = 45;
pub const MAX_LINE_DENSITY_PCT: usize = 92;
pub const MAX_LEGACY_LINE_DENSITY_PCT: usize = 96;
pub const MIN_SLOC_FOR_COL_DENSITY: usize = 40;
pub const MAX_AVG_CODE_COL: usize = 80;
pub const MAX_LONG_CODE_LINE_LEN: usize = 120;
pub const MAX_LONG_CODE_LINE_PCT: usize = 5;
pub const MAX_SEMICOLONS_PER_LINE: usize = 2;

/// Pure routing glue (`lib.rs`/`mod.rs`/`main.rs`) with `S <= 120` is exempt from lower floors.
pub const MAX_GLUE_SLOC: usize = 120;
/// Single-file/minimal crates whose entire crate SLOC is `< 600` are exempt from lower floors.
pub const MIN_CRATE_SLOC_FOR_FLOOR: usize = 600;
/// Non-increasing ratchet ceiling on pre-existing micro-files (`< 600 P` or `< 300 E_eff`).
/// Tightened monotonically across M21 -> M24 consolidation waves until reaching `0`.
pub const LEGACY_MICRO_FILE_BUDGET: usize = 613;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ModuleSizeRatchetReport {
    pub governed_files: usize,
    pub exempt_files: usize,
    pub in_band_files: usize,
    pub legacy_micro_files: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileDensityMetrics {
    pub physical_lines: usize,
    pub effective_sloc: usize,
    pub code_col_sum: usize,
    pub long_code_lines: usize,
    pub multi_stmt_lines: usize,
    pub first_multi_stmt_line: usize,
}

impl FileDensityMetrics {
    #[must_use]
    pub const fn avg_code_col(&self) -> usize {
        match self.code_col_sum.checked_div(self.effective_sloc) {
            Some(v) => v,
            None => 0,
        }
    }

    #[must_use]
    pub const fn line_density_pct(&self) -> usize {
        match (self.effective_sloc * 100).checked_div(self.physical_lines) {
            Some(v) => v,
            None => 0,
        }
    }

    /// Column- and cram-adjusted composite effective LOC (`E_eff`):
    /// `ceil(S * max(80, avg_code_col) / 80) + 2 * N_long + 4 * N_multi`.
    #[must_use]
    pub const fn composite_eff_loc(&self) -> usize {
        let avg = self.avg_code_col();
        let col_factor = if avg > MAX_AVG_CODE_COL {
            avg
        } else {
            MAX_AVG_CODE_COL
        };
        let scaled = (self.effective_sloc * col_factor + (MAX_AVG_CODE_COL - 1)) / MAX_AVG_CODE_COL;
        scaled + 2 * self.long_code_lines + 4 * self.multi_stmt_lines
    }
}

/// Returns `true` iff lines 1..=40 contain a valid `// MODULE_SIZE_REASON: <>=12 chars>` comment.
#[must_use]
pub fn has_module_size_reason(raw: &str) -> bool {
    for line in raw.lines().take(40) {
        let t = line.trim();
        if let Some(idx) = t.find("MODULE_SIZE_REASON:") {
            let reason = t[idx + "MODULE_SIZE_REASON:".len()..].trim();
            if reason.chars().filter(|c| !c.is_whitespace()).count() >= 12 {
                return true;
            }
        }
    }
    false
}

/// Classify the 3 explicit lower-bound exemptions (`GlueRouter`, `MinimalElfEntry`, `GeneratedTable`).
#[must_use]
pub fn is_exempt_module(
    rel: &str,
    raw: &str,
    m: &FileDensityMetrics,
    crate_total_sloc: usize,
) -> bool {
    if raw
        .lines()
        .take(5)
        .any(|l| l.trim_start().starts_with("// GENERATED:"))
    {
        return true;
    }
    let basename = rel.rsplit('/').next().unwrap_or(rel);
    if matches!(basename, "lib.rs" | "mod.rs" | "main.rs") && m.effective_sloc <= MAX_GLUE_SLOC {
        return true;
    }
    if crate_total_sloc < MIN_CRATE_SLOC_FOR_FLOOR {
        return true;
    }
    false
}

/// Lexer-aware SLOC and line/column density scanner for Rust source text.
#[must_use]
pub fn compute_file_density_metrics(raw: &str) -> FileDensityMetrics {
    let mut m = FileDensityMetrics {
        physical_lines: 0,
        effective_sloc: 0,
        code_col_sum: 0,
        long_code_lines: 0,
        multi_stmt_lines: 0,
        first_multi_stmt_line: 0,
    };
    let mut block_depth: usize = 0;

    for (line_idx, line) in raw.lines().enumerate() {
        m.physical_lines += 1;
        let bytes = line.as_bytes();
        let mut i = 0usize;
        let mut in_str = false;
        let mut has_str = false;
        let mut has_code = false;
        let mut bracket_depth = 0usize;
        let mut semicolons = 0usize;

        while i < bytes.len() {
            let b = bytes[i];
            if block_depth > 0 {
                if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    block_depth += 1;
                    i += 2;
                } else if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    block_depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if in_str {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else {
                    if b == b'"' {
                        in_str = false;
                    }
                    i += 1;
                }
                continue;
            }
            if b == b'/' && i + 1 < bytes.len() {
                if bytes[i + 1] == b'/' {
                    break;
                }
                if bytes[i + 1] == b'*' {
                    block_depth += 1;
                    i += 2;
                    continue;
                }
            }
            if b == b'"' {
                in_str = true;
                has_str = true;
                has_code = true;
                i += 1;
                continue;
            }
            if b == b'\'' && i + 2 < bytes.len() {
                if bytes[i + 1] == b'\\' && i + 3 < bytes.len() && bytes[i + 3] == b'\'' {
                    has_code = true;
                    i += 4;
                    continue;
                }
                if bytes[i + 1] != b'\'' && bytes[i + 2] == b'\'' {
                    has_code = true;
                    i += 3;
                    continue;
                }
            }
            if !b.is_ascii_whitespace() {
                has_code = true;
                if b == b'[' {
                    bracket_depth += 1;
                } else if b == b']' {
                    bracket_depth = bracket_depth.saturating_sub(1);
                } else if b == b';' && bracket_depth == 0 {
                    semicolons += 1;
                }
            }
            i += 1;
        }

        if has_code {
            m.effective_sloc += 1;
            let trimmed_len = line.trim_end().chars().count();
            m.code_col_sum += trimmed_len;
            if trimmed_len > MAX_LONG_CODE_LINE_LEN && !has_str {
                m.long_code_lines += 1;
            }
            let trimmed = line.trim_start();
            if semicolons > MAX_SEMICOLONS_PER_LINE
                && !trimmed.starts_with("for ")
                && !trimmed.starts_with("const ")
                && !trimmed.starts_with("static ")
            {
                m.multi_stmt_lines += 1;
                if m.first_multi_stmt_line == 0 {
                    m.first_multi_stmt_line = line_idx + 1;
                }
            }
        }
    }
    m
}

/// Enforce the `OS_MODULE_SIZE_V2` bidirectional bounds + ratchet on one governed source file.
pub fn check_file_density_v2(
    rel: &str,
    raw: &str,
    crate_total_sloc: usize,
    ratchet: &mut ModuleSizeRatchetReport,
    out: &mut Vec<GateViolation>,
) {
    let m = compute_file_density_metrics(raw);
    let e_eff = m.composite_eff_loc();
    let waived = has_module_size_reason(raw);
    let max_p = if waived {
        MAX_PHYSICAL_LINES_WAIVED
    } else {
        MAX_PHYSICAL_LINES
    };
    let max_e = if waived {
        MAX_COMPOSITE_EFF_LOC_WAIVED
    } else {
        MAX_COMPOSITE_EFF_LOC
    };
    let min_p = if waived {
        MIN_PHYSICAL_LINES_WAIVED
    } else {
        MIN_PHYSICAL_LINES
    };
    let min_e = if waived {
        MIN_COMPOSITE_EFF_LOC_WAIVED
    } else {
        MIN_COMPOSITE_EFF_LOC
    };

    if e_eff > max_e {
        out.push(GateViolation {
            code: "OS_MODULE_SIZE",
            file: rel.to_owned(),
            line: m.effective_sloc,
            message: format!(
                "File `{rel}` has composite effective LOC {e_eff} (SLOC {}, avg_col {}, ceiling {max_e}; physical {}).",
                m.effective_sloc,
                m.avg_code_col(),
                m.physical_lines
            ),
        });
    }
    if m.physical_lines > max_p {
        out.push(GateViolation {
            code: "OS_MODULE_SIZE",
            file: rel.to_owned(),
            line: m.physical_lines,
            message: format!(
                "File `{rel}` has {} physical lines (ceiling {max_p}; E_eff {e_eff}).",
                m.physical_lines
            ),
        });
    }
    if m.effective_sloc >= MIN_SLOC_FOR_COL_DENSITY {
        if m.code_col_sum > m.effective_sloc * MAX_AVG_CODE_COL {
            out.push(GateViolation {
                code: "OS_MODULE_SIZE",
                file: rel.to_owned(),
                line: m.effective_sloc,
                message: format!(
                    "File `{rel}` average code column width is {} (ceiling {MAX_AVG_CODE_COL}).",
                    m.avg_code_col()
                ),
            });
        }
        if m.long_code_lines * 100 > m.effective_sloc * MAX_LONG_CODE_LINE_PCT {
            out.push(GateViolation {
                code: "OS_MODULE_SIZE",
                file: rel.to_owned(),
                line: m.long_code_lines,
                message: format!(
                    "File `{rel}` has {}/{} non-string code lines > {MAX_LONG_CODE_LINE_LEN} cols (ceiling {MAX_LONG_CODE_LINE_PCT}%).",
                    m.long_code_lines, m.effective_sloc
                ),
            });
        }
    }
    if m.multi_stmt_lines > 0 {
        out.push(GateViolation {
            code: "OS_MODULE_SIZE",
            file: rel.to_owned(),
            line: m.first_multi_stmt_line,
            message: format!(
                "File `{rel}` packs > {MAX_SEMICOLONS_PER_LINE} statements on one line ({} lines); split for readability.",
                m.multi_stmt_lines
            ),
        });
    }

    if is_exempt_module(rel, raw, &m, crate_total_sloc) {
        ratchet.exempt_files += 1;
        return;
    }
    ratchet.governed_files += 1;
    let below_floor = m.physical_lines < min_p || e_eff < min_e;
    if below_floor {
        ratchet.legacy_micro_files += 1;
        if m.physical_lines >= MIN_PHYS_FOR_LINE_DENSITY
            && m.effective_sloc * 100 > m.physical_lines * MAX_LEGACY_LINE_DENSITY_PCT
        {
            out.push(GateViolation {
                code: "OS_MODULE_SIZE",
                file: rel.to_owned(),
                line: m.physical_lines,
                message: format!(
                    "File `{rel}` line density is {}% ({} SLOC / {} physical > {MAX_LEGACY_LINE_DENSITY_PCT}%); add logical section spacing or comments.",
                    m.line_density_pct(),
                    m.effective_sloc,
                    m.physical_lines
                ),
            });
        }
    } else {
        ratchet.in_band_files += 1;
        if m.effective_sloc * 100 < m.physical_lines * MIN_LINE_DENSITY_PCT {
            out.push(GateViolation {
                code: "OS_MODULE_SIZE",
                file: rel.to_owned(),
                line: m.physical_lines,
                message: format!(
                    "File `{rel}` line density is {}% (< {MIN_LINE_DENSITY_PCT}% floor; {} SLOC / {} physical); avoid comment/blank padding.",
                    m.line_density_pct(),
                    m.effective_sloc,
                    m.physical_lines
                ),
            });
        } else if m.effective_sloc * 100 > m.physical_lines * MAX_LINE_DENSITY_PCT {
            out.push(GateViolation {
                code: "OS_MODULE_SIZE",
                file: rel.to_owned(),
                line: m.physical_lines,
                message: format!(
                    "File `{rel}` line density is {}% (> {MAX_LINE_DENSITY_PCT}% ceiling; {} SLOC / {} physical); add section spacing/doc comments.",
                    m.line_density_pct(),
                    m.effective_sloc,
                    m.physical_lines
                ),
            });
        }
    }
}

/// Enforce the `OS_MODULE_SIZE` gate on one standalone source file (strict upper bounds + density).
pub fn check_file_density(rel: &str, raw: &str, out: &mut Vec<GateViolation>) {
    let mut ratchet = ModuleSizeRatchetReport::default();
    check_file_density_v2(rel, raw, MIN_CRATE_SLOC_FOR_FLOOR, &mut ratchet, out);
}

/// Enforce the workspace-wide non-increasing micro-file consolidation ratchet (`LEGACY_MICRO_FILE_BUDGET`).
pub fn check_micro_file_ratchet(ratchet: &ModuleSizeRatchetReport, out: &mut Vec<GateViolation>) {
    if ratchet.legacy_micro_files > LEGACY_MICRO_FILE_BUDGET {
        out.push(GateViolation {
            code: "OS_MODULE_SIZE",
            file: "crates/dev/os-gates/src/density.rs".to_owned(),
            line: 1,
            message: format!(
                "Micro-file ratchet exceeded: {} governed files below [600..1200]P / [300..800]E_eff > budget {LEGACY_MICRO_FILE_BUDGET} (in_band={}, exempt={}); consolidate instead of adding fragmented files.",
                ratchet.legacy_micro_files, ratchet.in_band_files, ratchet.exempt_files
            ),
        });
    }
}
