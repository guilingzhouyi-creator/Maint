//! Zero-heap strongly-typed structured result table (`IdlResultTable`) shared identically
//! by the human interactive console, COM1 rescue terminal, and AI agent/SDK consumers.

use crate::ascii_fmt::{
    copy_ascii_at, u64_dec_digits as u64_dec_len, write_hex32_upper, write_u64_dec,
};
use crate::constants::{IDL_MAX_TABLE_COLS, IDL_MAX_TABLE_ROWS};
use crate::error::KernelErrorCode;
use crate::idl::types::copy_fixed_ascii;
use crate::utf8::{
    copy_bytes_at, floor_char_boundary, is_ascii_swar, sanitize_display_utf8, str_from_fixed,
};

/// Compact typed cell stored inside [`IdlResultTable`] (zero heap, Copy).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdlCell {
    Empty,
    U64(u64),
    Hex32(u32),
    Bytes(u64),
    DurationSecs(u64),
    Bool(bool),
    Status(KernelErrorCode),
    Text([u8; 32], u8),
}

impl IdlCell {
    #[must_use]
    pub const fn text(s: &str) -> Self {
        let (buf, len) = copy_fixed_ascii::<32>(s);
        Self::Text(buf, len)
    }

    /// Outlined runtime constructor producing a display-safe UTF-8 text cell (`<= 32 B`).
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub fn from_str_trunc(s: &str) -> Self {
        Self::from_display_sanitized(s).0
    }

    /// Display-safe text cell replacing forbidden control/Bidi scalars with `'?'` and reporting
    /// any alteration or truncation explicitly (never used for authoritative identity write-back).
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub fn from_display_sanitized(s: &str) -> (Self, bool) {
        let mut buf = [0u8; 32];
        let (n, altered) = sanitize_display_utf8(s, &mut buf);
        (Self::Text(buf, n as u8), altered)
    }

    #[inline(always)]
    #[must_use]
    pub fn as_text_bytes(&self) -> Option<&[u8]> {
        if let Self::Text(buf, len) = self {
            let end = usize::from(*len).min(buf.len());
            Some(&buf[..end])
        } else {
            None
        }
    }

    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        self.as_text_bytes()
            .and_then(|b| core::str::from_utf8(b).ok())
    }

    /// Exact Unicode scalar display width matching [`Self::format_plain_into`] without formatting into a scratch buffer.
    #[must_use]
    pub fn display_width(&self) -> usize {
        match self {
            Self::Empty => 1,
            Self::Bool(b) => {
                if *b {
                    4
                } else {
                    5
                }
            }
            Self::U64(v) => u64_dec_len(*v),
            Self::Bytes(v) | Self::DurationSecs(v) => u64_dec_len(*v) + 1,
            Self::Hex32(_) => 10,
            Self::Status(st) => u64_dec_len(u64::from(st.as_u16())),
            Self::Text(bytes, len) => {
                let end = usize::from(*len).min(bytes.len());
                if is_ascii_swar(&bytes[..end]) {
                    end
                } else {
                    let mut n = 0usize;
                    let mut i = 0usize;
                    while i < end {
                        if (bytes[i] & 0xC0) != 0x80 {
                            n += 1;
                        }
                        i += 1;
                    }
                    n
                }
            }
        }
    }

    /// Format this cell into `dst[pos..]` as canonical plain UTF-8/ASCII, returning the new cursor.
    #[must_use]
    pub fn format_plain_into(&self, dst: &mut [u8], pos: usize) -> usize {
        match self {
            Self::Empty => copy_ascii_at(dst, pos, "-"),
            Self::Bool(b) => copy_ascii_at(dst, pos, if *b { "true" } else { "false" }),
            Self::U64(v) => write_u64_dec(dst, pos, *v),
            Self::Bytes(v) => {
                let p = write_u64_dec(dst, pos, *v);
                copy_ascii_at(dst, p, "B")
            }
            Self::DurationSecs(v) => {
                let p = write_u64_dec(dst, pos, *v);
                copy_ascii_at(dst, p, "s")
            }
            Self::Hex32(v) => {
                let p = copy_ascii_at(dst, pos, "0x");
                write_hex32_upper(dst, p, *v)
            }
            Self::Status(st) => write_u64_dec(dst, pos, u64::from(st.as_u16())),
            Self::Text(bytes, len) => {
                let end = usize::from(*len).min(bytes.len());
                copy_bytes_at(dst, pos, &bytes[..end])
            }
        }
    }
}

/// Column header metadata for [`IdlResultTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdlColumnDesc {
    pub title: [u8; 16],
    pub title_len: u8,
    pub min_width: u8,
}

impl IdlColumnDesc {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            title: [0u8; 16],
            title_len: 0,
            min_width: 0,
        }
    }

    #[must_use]
    pub const fn new(label: &str, min_width: u8) -> Self {
        let (title, title_len) = copy_fixed_ascii::<16>(label);
        Self {
            title,
            title_len,
            min_width,
        }
    }

    #[inline(always)]
    #[must_use]
    pub fn title_bytes(&self) -> &[u8] {
        let end = usize::from(self.title_len).min(self.title.len());
        &self.title[..end]
    }

    #[must_use]
    pub fn title_str(&self) -> &str {
        str_from_fixed(&self.title, usize::from(self.title_len))
    }
}

/// Bounded zero-heap structured result table (`<= 8` cols x `<= 24` rows).
#[derive(Debug, Clone)]
pub struct IdlResultTable {
    pub title: [u8; 48],
    pub title_len: u8,
    pub col_count: u8,
    pub row_count: u8,
    pub truncated: bool,
    pub columns: [IdlColumnDesc; IDL_MAX_TABLE_COLS],
    pub rows: [[IdlCell; IDL_MAX_TABLE_COLS]; IDL_MAX_TABLE_ROWS],
}

impl IdlResultTable {
    #[must_use]
    pub const fn new(title: &str) -> Self {
        let (buf, len) = copy_fixed_ascii::<48>(title);
        Self {
            title: buf,
            title_len: len,
            col_count: 0,
            row_count: 0,
            truncated: false,
            columns: [const { IdlColumnDesc::empty() }; IDL_MAX_TABLE_COLS],
            rows: [[IdlCell::Empty; IDL_MAX_TABLE_COLS]; IDL_MAX_TABLE_ROWS],
        }
    }

    /// Construct an empty table copying raw UTF-8 title bytes (avoids redundant `from_utf8` + byte loop).
    #[must_use]
    pub fn new_from_title_bytes(title: &[u8]) -> Self {
        let len = floor_char_boundary(title, 48);
        let mut buf = [0u8; 48];
        buf[..len].copy_from_slice(&title[..len]);
        Self {
            title: buf,
            title_len: len as u8,
            col_count: 0,
            row_count: 0,
            truncated: false,
            columns: [const { IdlColumnDesc::empty() }; IDL_MAX_TABLE_COLS],
            rows: [[IdlCell::Empty; IDL_MAX_TABLE_COLS]; IDL_MAX_TABLE_ROWS],
        }
    }

    /// Reset table metadata and decode compact packed columns (`<ASCII_NAME><min_width:1..=31>`).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn reset_with_packed_columns(&mut self, title: &[u8], spec: &[u8]) {
        let len = floor_char_boundary(title, self.title.len());
        self.title[..len].copy_from_slice(&title[..len]);
        self.title_len = len as u8;
        self.col_count = 0;
        self.row_count = 0;
        self.truncated = false;
        let mut i = 0usize;
        while i < spec.len() {
            let start = i;
            while i < spec.len() && spec[i] >= 0x2D {
                i += 1;
            }
            if i >= spec.len() {
                break;
            }
            let min_w = spec[i];
            let name_bytes = &spec[start..i];
            let mut col = IdlColumnDesc::empty();
            let n = name_bytes.len().min(col.title.len());
            col.title[..n].copy_from_slice(&name_bytes[..n]);
            col.title_len = n as u8;
            col.min_width = min_w;
            let _ = self.add_column(col);
            i += 1;
        }
    }

    /// Reset table metadata and add columns in-place (shared across all Ring 1 providers).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn reset_with_columns(&mut self, title: &[u8], cols: &[IdlColumnDesc]) {
        self.reset_with_title_bytes(title);
        for &c in cols {
            let _ = self.add_column(c);
        }
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn reset_with_title_bytes(&mut self, title: &[u8]) {
        self.reset_with_packed_columns(title, b"");
    }

    #[inline(always)]
    #[must_use]
    pub fn title_bytes(&self) -> &[u8] {
        let end = usize::from(self.title_len).min(self.title.len());
        &self.title[..end]
    }

    #[must_use]
    pub fn title_str(&self) -> &str {
        str_from_fixed(&self.title, usize::from(self.title_len))
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn add_column(&mut self, col: IdlColumnDesc) -> Result<usize, KernelErrorCode> {
        let idx = usize::from(self.col_count);
        if idx >= IDL_MAX_TABLE_COLS {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        self.columns[idx] = col;
        self.col_count += 1;
        Ok(idx)
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn push_row(&mut self, cells: &[IdlCell]) -> Result<(), KernelErrorCode> {
        let r = usize::from(self.row_count);
        if r >= IDL_MAX_TABLE_ROWS {
            self.truncated = true;
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let cols = usize::from(self.col_count).min(IDL_MAX_TABLE_COLS);
        let n = cells.len().min(cols);
        let mut c = 0usize;
        while c < n {
            self.rows[r][c] = cells[c];
            c += 1;
        }
        self.row_count += 1;
        Ok(())
    }

    #[must_use]
    pub fn columns(&self) -> &[IdlColumnDesc] {
        &self.columns[..usize::from(self.col_count).min(IDL_MAX_TABLE_COLS)]
    }

    #[must_use]
    pub fn row_slice(&self, row: usize) -> Option<&[IdlCell]> {
        if row >= usize::from(self.row_count) {
            return None;
        }
        let cols = usize::from(self.col_count).min(IDL_MAX_TABLE_COLS);
        Some(&self.rows[row][..cols])
    }

    /// Begin writing a row directly into `self.rows[r]` with zero `[IdlCell; N]` stack array.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn begin_row(&mut self) -> Option<IdlRowWriter<'_>> {
        let r = usize::from(self.row_count);
        if r >= IDL_MAX_TABLE_ROWS {
            self.truncated = true;
            return None;
        }
        let max_cols = self.col_count.min(IDL_MAX_TABLE_COLS as u8);
        self.row_count += 1;
        Some(IdlRowWriter {
            row: &mut self.rows[r],
            col: 0,
            max_cols,
        })
    }
}

/// Zero-stack-copy row writer appending [`IdlCell`] values directly into [`IdlResultTable`]
/// (`16 B` register-pair `Option<IdlRowWriter>` via non-null `&mut` niche, zero `sret` spill).
pub struct IdlRowWriter<'a> {
    row: &'a mut [IdlCell; IDL_MAX_TABLE_COLS],
    col: u8,
    max_cols: u8,
}

impl IdlRowWriter<'_> {
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn cell(&mut self, c: IdlCell) -> &mut Self {
        if self.col < self.max_cols {
            self.row[usize::from(self.col)] = c;
            self.col += 1;
        }
        self
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.cell(IdlCell::U64(v))
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn bytes(&mut self, v: u64) -> &mut Self {
        self.cell(IdlCell::Bytes(v))
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn hex32(&mut self, v: u32) -> &mut Self {
        self.cell(IdlCell::Hex32(v))
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn str(&mut self, s: &str) -> &mut Self {
        self.cell(IdlCell::from_str_trunc(s))
    }

    /// Write a display-sanitized UTF-8 text cell and OR any alteration/truncation into `truncated`.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn str_sanitized(&mut self, s: &str, truncated: &mut bool) -> &mut Self {
        let (cell, altered) = IdlCell::from_display_sanitized(s);
        *truncated |= altered;
        self.cell(cell)
    }
}
