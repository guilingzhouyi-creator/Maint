//! Structured zero-heap error recovery card driven directly by [`KernelErrorCode`] and the live
//! Ring 1-projected [`CatalogProjectionView`] (`0` hardcoded verb tables, `0` heap).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::{
    PAL_BG, PAL_FG, PAL_TOK_COMMAND, PAL_TOK_ERROR, PAL_TOK_MUTED, PAL_TOK_PARAM,
};
use os_abi::constants::SVC_TIER_T0_READ_ONLY;
use os_abi::error::KernelErrorCode;
use os_abi::utf8::{copy_bytes_at, str_from_fixed};

use crate::render::help_grouped::entry_domain_prefix;
use crate::render::terminal_grid::TerminalGridSoA;

/// Stack-allocated structured error recovery card (`<= 3` live suggested T0 diagnostic verbs).
#[derive(Debug, Clone, Copy)]
pub struct ErrorRecoveryCard {
    pub code: KernelErrorCode,
    pub verb: [u8; 40],
    pub verb_len: u8,
    pub suggested: [[u8; 40]; 3],
    pub suggested_lens: [u8; 3],
    pub suggested_count: u8,
}

impl ErrorRecoveryCard {
    #[must_use]
    pub fn verb_str(&self) -> &str {
        str_from_fixed(&self.verb, usize::from(self.verb_len))
    }

    #[must_use]
    pub fn suggested_verb(&self, idx: usize) -> Option<&str> {
        if idx < usize::from(self.suggested_count) {
            Some(str_from_fixed(
                &self.suggested[idx],
                usize::from(self.suggested_lens[idx]),
            ))
        } else {
            None
        }
    }

    /// Actionable recovery guidance keyed strictly on real [`KernelErrorCode`] variants.
    #[must_use]
    pub const fn recovery_hint(&self) -> &'static str {
        match self.code {
            KernelErrorCode::InvalidField | KernelErrorCode::UnknownFlag => {
                "Inspect parameter bounds with F1 <cmd> or console.help --detail"
            }
            KernelErrorCode::ApprovalRequired | KernelErrorCode::ApprovalExpired => {
                "Re-run command and confirm within the T2 approval window"
            }
            KernelErrorCode::TierDenied
            | KernelErrorCode::PermissionDenied
            | KernelErrorCode::PrincipalDenied => {
                "Operation exceeds current session capability tier or rights"
            }
            KernelErrorCode::StalePolicyEpoch | KernelErrorCode::InvalidGeneration => {
                "Policy or capability epoch advanced; refresh status and retry"
            }
            KernelErrorCode::BackpressureFull | KernelErrorCode::Busy => {
                "Target queue busy; wait briefly or cancel pending job with Ctrl+C"
            }
            KernelErrorCode::ResourceNotFound | KernelErrorCode::ToolNotFound => {
                "Target missing in live catalog; inspect available verbs via console.help"
            }
            _ => "Check diag.log --source dag for causal trace details",
        }
    }
}

/// Build an [`ErrorRecoveryCard`] from a real [`KernelErrorCode`], failing verb, and live catalog.
/// Dynamically harvests up to 3 read-only (`T0`) verbs from the same command domain.
#[must_use]
pub fn build_error_card<const CAP: usize>(
    code: KernelErrorCode,
    verb: &str,
    catalog: &CatalogProjectionView<CAP>,
) -> ErrorRecoveryCard {
    let mut card = ErrorRecoveryCard {
        code,
        verb: [0u8; 40],
        verb_len: 0,
        suggested: [[0u8; 40]; 3],
        suggested_lens: [0u8; 3],
        suggested_count: 0,
    };
    let vlen = copy_bytes_at(&mut card.verb, 0, verb.as_bytes());
    card.verb_len = vlen as u8;
    let dom = entry_domain_prefix(verb);
    let total = catalog.len();
    for i in 0..total {
        if usize::from(card.suggested_count) >= 3 {
            break;
        }
        let Some(entry) = catalog.entry(i) else {
            break;
        };
        if entry.required_tier > SVC_TIER_T0_READ_ONLY {
            continue;
        }
        let ename = entry.name_str();
        if ename == verb {
            continue;
        }
        if entry_domain_prefix(ename).eq_ignore_ascii_case(dom) {
            let slot = usize::from(card.suggested_count);
            let n = copy_bytes_at(&mut card.suggested[slot], 0, ename.as_bytes());
            card.suggested_lens[slot] = n as u8;
            card.suggested_count += 1;
        }
    }
    card
}

/// Render an [`ErrorRecoveryCard`] into `grid` starting at `start_row`; returns rows written (`2..=3`).
pub fn render_error_card_to_grid<const COLS: usize, const ROWS: usize, const CELLS: usize>(
    grid: &mut TerminalGridSoA<COLS, ROWS, CELLS>,
    start_row: usize,
    card: &ErrorRecoveryCard,
) -> usize {
    let mut hdr = [0u8; 96];
    let mut p = copy_ascii_at(&mut hdr, 0, "[ERR #");
    p = write_u64_dec(&mut hdr, p, card.code as u64);
    p = copy_ascii_at(&mut hdr, p, "] ");
    if !card.verb_str().is_empty() {
        p = copy_ascii_at(&mut hdr, p, card.verb_str());
        p = copy_ascii_at(&mut hdr, p, ": ");
    }
    p = copy_ascii_at(&mut hdr, p, card.recovery_hint());
    let c0 = grid.write_str_at(start_row, 0, str_from_fixed(&hdr, p), PAL_TOK_ERROR, PAL_BG);
    grid.clear_row_tail(start_row, c0, PAL_BG);
    if card.suggested_count == 0 || start_row + 1 >= grid.scroll_rows() {
        return 1;
    }
    let r1 = start_row + 1;
    let mut col = grid.write_str_at(r1, 2, "Inspect: ", PAL_TOK_MUTED, PAL_BG);
    for idx in 0..usize::from(card.suggested_count) {
        if let Some(sv) = card.suggested_verb(idx) {
            if idx > 0 {
                col = grid.write_str_at(r1, col, " | ", PAL_TOK_MUTED, PAL_BG);
            }
            let pal = if idx == 0 {
                PAL_TOK_COMMAND
            } else {
                PAL_TOK_PARAM
            };
            col = grid.write_str_at(r1, col, sv, pal, PAL_BG);
        }
    }
    grid.clear_row_tail(r1, col, PAL_BG);
    let _ = PAL_FG;
    2
}
