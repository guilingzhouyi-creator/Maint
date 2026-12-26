//! Source module size, effective SLOC, line-density, and column-density mechanical gate (`OS_MODULE_SIZE`).
//!
//! Replaces the legacy 450-physical-line ceiling with four orthogonal quality bounds:
//! 1. Effective SLOC (stripping blank lines, `//`/`///`/`//!` comments, and nested `/* ... */` blocks) <= 600.
//! 2. Physical total lines <= 900.
//! 3. Line density (`effective_sloc / physical_lines <= 0.95` for files >= 120 physical lines) so
//!    structured spacing and doc comments are encouraged rather than squeezed out.
//! 4. Column density (`avg_code_col <= 80`, non-string `> 120`-col lines `<= 5%`, and `0` lines with
//!    `>= 3` packed statements separated by `;`) to reject artificial line-cramming.

use crate::checks::GateViolation;

pub const MAX_EFFECTIVE_SLOC: usize = 600;
pub const MAX_PHYSICAL_LINES: usize = 900;
pub const MIN_PHYS_FOR_LINE_DENSITY: usize = 120;
pub const MAX_LINE_DENSITY_PCT: usize = 96;
pub const MIN_SLOC_FOR_COL_DENSITY: usize = 40;
pub const MAX_AVG_CODE_COL: usize = 80;
pub const MAX_LONG_CODE_LINE_LEN: usize = 120;
pub const MAX_LONG_CODE_LINE_PCT: usize = 5;
pub const MAX_SEMICOLONS_PER_LINE: usize = 2;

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

/// Enforce the 4-dimensional `OS_MODULE_SIZE` gate on one governed source file.
pub fn check_file_density(rel: &str, raw: &str, out: &mut Vec<GateViolation>) {
    let m = compute_file_density_metrics(raw);
    if m.effective_sloc > MAX_EFFECTIVE_SLOC {
        out.push(GateViolation {
            code: "OS_MODULE_SIZE",
            file: rel.to_owned(),
            line: m.effective_sloc,
            message: format!(
                "File `{rel}` has {} effective SLOC (ceiling {MAX_EFFECTIVE_SLOC}; physical {}).",
                m.effective_sloc, m.physical_lines
            ),
        });
    }
    if m.physical_lines > MAX_PHYSICAL_LINES {
        out.push(GateViolation {
            code: "OS_MODULE_SIZE",
            file: rel.to_owned(),
            line: m.physical_lines,
            message: format!(
                "File `{rel}` has {} physical lines (ceiling {MAX_PHYSICAL_LINES}; SLOC {}).",
                m.physical_lines, m.effective_sloc
            ),
        });
    }
    if m.physical_lines >= MIN_PHYS_FOR_LINE_DENSITY
        && m.effective_sloc * 100 > m.physical_lines * MAX_LINE_DENSITY_PCT
    {
        out.push(GateViolation {
            code: "OS_MODULE_SIZE",
            file: rel.to_owned(),
            line: m.physical_lines,
            message: format!(
                "File `{rel}` line density is {}% ({} SLOC / {} physical > {MAX_LINE_DENSITY_PCT}%); add logical section spacing or comments.",
                m.line_density_pct(),
                m.effective_sloc,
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
}
