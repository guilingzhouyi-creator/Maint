//! Agent `Draft` semantic isolation diff preview (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//! Visually isolates staged AI/human draft mutations (`[DRAFT] --- ... ---`) with zero auto-commit.
//!
//! Boundary status: `lib-only` (exported and contract-tested; not yet wired to an interactive UI path).

use os_abi::color_abi::{
    PAL_BG, PAL_FG, PAL_PROMPT_ERR, PAL_PROMPT_OK, PAL_TOK_MUTED, PAL_TOK_PARAM, PAL_TOK_TYPE,
};
use os_abi::utf8::{copy_bytes_at, str_from_fixed};

use crate::render::terminal_grid::TerminalGridSoA;

/// Semantic change kind for a staged draft diff line.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DraftDiffKind {
    #[default]
    Keep = 0,
    Add = 1,
    Modify = 2,
    Delete = 3,
}

impl DraftDiffKind {
    #[inline]
    #[must_use]
    pub const fn prefix_and_palette(self) -> (&'static str, u8) {
        match self {
            Self::Keep => ("  ", PAL_TOK_MUTED),
            Self::Add => ("+ ", PAL_PROMPT_OK),
            Self::Modify => ("~ ", PAL_TOK_PARAM),
            Self::Delete => ("- ", PAL_PROMPT_ERR),
        }
    }
}

/// One stack-allocated diff entry (`key: before -> after`).
#[derive(Debug, Clone, Copy)]
pub struct DraftDiffEntry {
    pub kind: DraftDiffKind,
    pub key: [u8; 24],
    pub key_len: u8,
    pub before: [u8; 24],
    pub before_len: u8,
    pub after: [u8; 24],
    pub after_len: u8,
}

impl DraftDiffEntry {
    pub const ZERO: Self = Self {
        kind: DraftDiffKind::Keep,
        key: [0u8; 24],
        key_len: 0,
        before: [0u8; 24],
        before_len: 0,
        after: [0u8; 24],
        after_len: 0,
    };

    #[must_use]
    pub fn key_str(&self) -> &str {
        str_from_fixed(&self.key, usize::from(self.key_len))
    }
    #[must_use]
    pub fn before_str(&self) -> &str {
        str_from_fixed(&self.before, usize::from(self.before_len))
    }
    #[must_use]
    pub fn after_str(&self) -> &str {
        str_from_fixed(&self.after, usize::from(self.after_len))
    }
}

/// Bounded stack-only draft diff preview container (`0` heap, `0` auto-commit).
#[derive(Debug, Clone, Copy)]
pub struct DraftDiffPreview<const N: usize = 16> {
    pub entries: [DraftDiffEntry; N],
    pub count: u8,
    pub sealed_for_review: bool,
}

impl<const N: usize> DraftDiffPreview<N> {
    pub const ZERO: Self = Self {
        entries: [DraftDiffEntry::ZERO; N],
        count: 0,
        sealed_for_review: false,
    };

    pub fn push(&mut self, kind: DraftDiffKind, key: &str, before: &str, after: &str) -> bool {
        let idx = usize::from(self.count);
        if idx >= N {
            return false;
        }
        let mut e = DraftDiffEntry {
            kind,
            ..DraftDiffEntry::ZERO
        };
        e.key_len = copy_bytes_at(&mut e.key, 0, key.as_bytes()) as u8;
        e.before_len = copy_bytes_at(&mut e.before, 0, before.as_bytes()) as u8;
        e.after_len = copy_bytes_at(&mut e.after, 0, after.as_bytes()) as u8;
        self.entries[idx] = e;
        self.count += 1;
        true
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.count as usize
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
}

/// Render clay-dashed `[DRAFT]` semantic diff preview into `grid`; returns rows written.
pub fn render_draft_diff_to_grid<
    const COLS: usize,
    const ROWS: usize,
    const CELLS: usize,
    const N: usize,
>(
    grid: &mut TerminalGridSoA<COLS, ROWS, CELLS>,
    start_row: usize,
    max_rows: usize,
    diff: &DraftDiffPreview<N>,
) -> usize {
    let limit = grid.scroll_rows();
    if max_rows == 0 || start_row >= limit {
        return 0;
    }
    let c_hdr = grid.write_str_at(
        start_row,
        0,
        "[DRAFT] --- staged changes (uncommitted; Enter=approve | Esc=discard) ---",
        PAL_TOK_PARAM,
        PAL_BG,
    );
    grid.clear_row_tail(start_row, c_hdr, PAL_BG);
    let mut written = 1usize;
    for e in diff.entries.iter().take(diff.len()) {
        let row = start_row + written;
        if written >= max_rows || row >= limit {
            break;
        }
        let (pfx, pal) = e.kind.prefix_and_palette();
        let mut col = grid.write_str_at(row, 2, pfx, pal, PAL_BG);
        col = grid.write_str_at(row, col, e.key_str(), PAL_TOK_TYPE, PAL_BG);
        col = grid.write_str_at(row, col, ": ", PAL_TOK_MUTED, PAL_BG);
        if !e.before_str().is_empty() {
            col = grid.write_str_at(row, col, e.before_str(), PAL_TOK_MUTED, PAL_BG);
            col = grid.write_str_at(row, col, " -> ", PAL_TOK_MUTED, PAL_BG);
        }
        col = grid.write_str_at(row, col, e.after_str(), PAL_FG, PAL_BG);
        grid.clear_row_tail(row, col, PAL_BG);
        written += 1;
    }
    written
}
