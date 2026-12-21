//! Zero-heap read-only pluggable localization (`LOCALE.PACK`) & font atlas ports
//! (`LocaleCatalogPort`, `FontAtlasPort`, `LocalePackStagingPort`, `#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! The GateOS base OS ships exclusively with standardized neutral English defaults (`EnglishDefaultLocale`).
//! Optional language packs (`\EFI\OS\CONFIG\LOCALE.PACK`) and future wide-glyph overlays (`FONT.PACK`)
//! are staged by the installer/Ring 1 into Domain D (`R1:RW, R2:RO`) and validated fail-closed on parse.

use crate::codec::Crc32cHasher;
use crate::codec_bytes::{read_u16_le, read_u32_le};
use crate::constants::KERN_CONSOLE_SHM_LOCALE_BYTES;
use crate::error::KernelErrorCode;
use crate::glyph_font::glyph_8x16;

/// Magic identifying a GateOS read-only binary locale pack (`"GLOC"`).
pub const ABI_LOCALE_PACK_MAGIC: u32 = 0x474C_4F43;
/// Binary locale pack schema version 1.
pub const LOCALE_PACK_VERSION: u16 = 1;
/// Fixed header size in bytes.
pub const LOCALE_HEADER_BYTES: usize = 32;
/// Fixed directory entry size in bytes (`msg_id: u32, utf8_offset: u32, utf8_len: u16, flags: u16`).
pub const LOCALE_ENTRY_BYTES: usize = 12;
/// Bounded entry cap keeping validation O(N) strictly sub-millisecond in zero-heap Ring 1/2.
pub const LOCALE_MAX_ENTRIES: usize = 256;

/// Strongly-typed UI message identifier resolved via [`LocaleCatalogPort`].
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocaleMessageId(pub u32);

pub const MSG_HELP_TITLE: LocaleMessageId = LocaleMessageId(1);
pub const MSG_STATUS_HINTS: LocaleMessageId = LocaleMessageId(2);
pub const MSG_ERR_SHELL_META: LocaleMessageId = LocaleMessageId(10);
pub const MSG_ERR_UNKNOWN_VERB: LocaleMessageId = LocaleMessageId(11);
pub const MSG_ERR_UNKNOWN_FLAG: LocaleMessageId = LocaleMessageId(12);
pub const MSG_ERR_MISSING_FLAG: LocaleMessageId = LocaleMessageId(13);
pub const MSG_ERR_INVALID_SYNTAX: LocaleMessageId = LocaleMessageId(14);
pub const MSG_F1_DEFAULT_HELP: LocaleMessageId = LocaleMessageId(20);
pub const MSG_OVERFLOW_WARN: LocaleMessageId = LocaleMessageId(21);
pub const MSG_WATCHDOG_RERENDER: LocaleMessageId = LocaleMessageId(22);

/// Canonical standardized neutral English strings compiled into the base OS.
#[must_use]
pub const fn english_default_message(id: LocaleMessageId) -> &'static str {
    match id.0 {
        1 => "CAPABILITY-SCOPED NATIVE IDL COMMANDS",
        2 => "Tab:complete  Up/Dn:select  F1:help  Ctrl+P:preview ",
        10 => "ERR: shell metacharacters forbidden (Zero-PTY typed IDL only)",
        11 => "ERR: unknown IDL verb (run console.help or press Tab)",
        12 => "ERR: unknown --flag for verb",
        13 => "ERR: missing required --flag",
        14 => "ERR: invalid typed IDL syntax (zero kernel dispatch)",
        20 => "[F1 HELP] Type verb + Tab/F2/Ctrl+P; F1 toggles parameter help",
        21 => "[OVERFLOW >256B: line invalidated, press Backspace/Ctrl+C]",
        22 => "[WATCHDOG] FORCED FULL VIEWPORT RERENDER",
        _ => "",
    }
}

/// Decoded 32-byte header of a read-only `LOCALE.PACK` image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalePackHeaderV1 {
    pub magic: u32,
    pub version: u16,
    pub entry_count: u16,
    pub lang_tag: [u8; 8],
    pub total_bytes: u32,
    pub flags: u32,
    pub reserved0: u32,
    pub crc32c: u32,
}

/// Decoded 12-byte directory entry inside a read-only `LOCALE.PACK` image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocaleEntryV1 {
    pub msg_id: u32,
    pub utf8_offset: u32,
    pub utf8_len: u16,
    pub flags: u16,
}

/// Zero-copy validated read-only view over a staged `LOCALE.PACK` byte buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BinaryLocalePackView<'a> {
    raw: &'a [u8],
    header: LocalePackHeaderV1,
    str_pool_start: usize,
}

/// Reject ASCII C0/DEL/ESC and UTF-8 Bidi overrides (`U+202A..U+202E`, `U+2066..U+2069`)
/// in one pure-byte O(N) pass.
#[must_use]
pub const fn contains_forbidden_locale_bytes(bytes: &[u8]) -> bool {
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x20 || b == 0x7F {
            return true;
        }
        // UTF-8 encoding of U+202A..U+202E = E2 80 AA..AE; U+2066..U+2069 = E2 81 A6..A9.
        if b == 0xE2 && i + 2 < bytes.len() {
            let b1 = bytes[i + 1];
            let b2 = bytes[i + 2];
            if (b1 == 0x80 && b2 >= 0xAA && b2 <= 0xAE) || (b1 == 0x81 && b2 >= 0xA6 && b2 <= 0xA9)
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn validate_safe_locale_utf8(bytes: &[u8]) -> Result<(), KernelErrorCode> {
    if contains_forbidden_locale_bytes(bytes) {
        return Err(KernelErrorCode::InvalidField);
    }
    // Check UTF-8 structural validity byte-by-byte without SWAR pointer casts (fast in Kani & bare-metal).
    let mut i = 0usize;
    while i < bytes.len() {
        let b0 = bytes[i];
        if b0 < 0x80 {
            i += 1;
        } else if (0xC2..=0xDF).contains(&b0) {
            if i + 1 >= bytes.len() || (bytes[i + 1] & 0xC0) != 0x80 {
                return Err(KernelErrorCode::InvalidField);
            }
            i += 2;
        } else if (0xE0..=0xEF).contains(&b0) {
            if i + 2 >= bytes.len()
                || (bytes[i + 1] & 0xC0) != 0x80
                || (bytes[i + 2] & 0xC0) != 0x80
                || (b0 == 0xE0 && bytes[i + 1] < 0xA0)
                || (b0 == 0xED && bytes[i + 1] >= 0xA0)
            {
                return Err(KernelErrorCode::InvalidField);
            }
            i += 3;
        } else if (0xF0..=0xF4).contains(&b0) {
            if i + 3 >= bytes.len()
                || (bytes[i + 1] & 0xC0) != 0x80
                || (bytes[i + 2] & 0xC0) != 0x80
                || (bytes[i + 3] & 0xC0) != 0x80
                || (b0 == 0xF0 && bytes[i + 1] < 0x90)
                || (b0 == 0xF4 && bytes[i + 1] >= 0x90)
            {
                return Err(KernelErrorCode::InvalidField);
            }
            i += 4;
        } else {
            return Err(KernelErrorCode::InvalidField);
        }
    }
    Ok(())
}

fn compute_locale_pack_crc(raw: &[u8], total_bytes: usize) -> u32 {
    let mut h = Crc32cHasher::new();
    h.write_bytes(&raw[..28]);
    if total_bytes > LOCALE_HEADER_BYTES {
        h.write_bytes(&raw[LOCALE_HEADER_BYTES..total_bytes]);
    }
    h.finish()
}

impl<'a> BinaryLocalePackView<'a> {
    /// Validate a read-only `LOCALE.PACK` buffer fail-closed (magic, version, CRC32C,
    /// strictly ascending IDs, UTF-8 validity, and zero ESC/control/Bidi overrides).
    pub fn parse(raw: &'a [u8]) -> Result<Self, KernelErrorCode> {
        if raw.len() < LOCALE_HEADER_BYTES {
            return Err(KernelErrorCode::InvalidField);
        }
        let magic = read_u32_le(raw, 0);
        if magic != ABI_LOCALE_PACK_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        let version = read_u16_le(raw, 4);
        if version != LOCALE_PACK_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        let entry_count = read_u16_le(raw, 6);
        let mut lang_tag = [0u8; 8];
        lang_tag.copy_from_slice(&raw[8..16]);
        let total_bytes = read_u32_le(raw, 16);
        let flags = read_u32_le(raw, 20);
        let reserved0 = read_u32_le(raw, 24);
        let crc32c = read_u32_le(raw, 28);
        if reserved0 != 0 || flags != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let count = usize::from(entry_count);
        let total = total_bytes as usize;
        if count > LOCALE_MAX_ENTRIES || total < LOCALE_HEADER_BYTES || total > raw.len() {
            return Err(KernelErrorCode::Overrun);
        }
        let dir_bytes = count.saturating_mul(LOCALE_ENTRY_BYTES);
        let Some(str_pool_start) = LOCALE_HEADER_BYTES.checked_add(dir_bytes) else {
            return Err(KernelErrorCode::Overrun);
        };
        if str_pool_start > total {
            return Err(KernelErrorCode::Overrun);
        }
        if compute_locale_pack_crc(raw, total) != crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        let mut prev_id: Option<u32> = None;
        for i in 0..count {
            let base = LOCALE_HEADER_BYTES + i * LOCALE_ENTRY_BYTES;
            let msg_id = read_u32_le(raw, base);
            let off = read_u32_le(raw, base + 4) as usize;
            let len = usize::from(read_u16_le(raw, base + 8));
            let eflags = read_u16_le(raw, base + 10);
            if eflags != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            if let Some(prev) = prev_id
                && msg_id <= prev
            {
                return Err(KernelErrorCode::InvalidField);
            }
            prev_id = Some(msg_id);
            let Some(end) = off.checked_add(len) else {
                return Err(KernelErrorCode::Overrun);
            };
            if off < str_pool_start || end > total {
                return Err(KernelErrorCode::Overrun);
            }
            let _ = validate_safe_locale_utf8(&raw[off..end])?;
        }
        Ok(Self {
            raw: &raw[..total],
            header: LocalePackHeaderV1 {
                magic,
                version,
                entry_count,
                lang_tag,
                total_bytes,
                flags,
                reserved0,
                crc32c,
            },
            str_pool_start,
        })
    }

    #[must_use]
    pub const fn header(&self) -> LocalePackHeaderV1 {
        self.header
    }

    #[must_use]
    pub fn lang_tag_str(&self) -> &str {
        let len = self
            .header
            .lang_tag
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.header.lang_tag.len());
        core::str::from_utf8(&self.header.lang_tag[..len]).unwrap_or("en-US")
    }

    /// O(log N) binary search over validated ascending message IDs.
    #[must_use]
    pub fn lookup(&self, id: LocaleMessageId) -> Option<&'a str> {
        let mut lo = 0usize;
        let mut hi = usize::from(self.header.entry_count);
        while lo < hi {
            let mid = lo + ((hi - lo) >> 1);
            let base = LOCALE_HEADER_BYTES + mid * LOCALE_ENTRY_BYTES;
            let mid_id = read_u32_le(self.raw, base);
            if mid_id == id.0 {
                let off = read_u32_le(self.raw, base + 4) as usize;
                let len = usize::from(read_u16_le(self.raw, base + 8));
                let end = off.checked_add(len)?;
                if off < self.str_pool_start || end > self.raw.len() {
                    return None;
                }
                return core::str::from_utf8(&self.raw[off..end]).ok();
            }
            if mid_id < id.0 {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        None
    }
}

/// Zero-heap deterministic `LOCALE.PACK` encoder (used by installer/pack tools and tests).
pub fn encode_locale_pack_v1(
    lang_tag: &str,
    entries: &[(LocaleMessageId, &str)],
    out: &mut [u8],
) -> Result<usize, KernelErrorCode> {
    if entries.len() > LOCALE_MAX_ENTRIES {
        return Err(KernelErrorCode::QuotaExceeded);
    }
    let dir_bytes = entries.len().saturating_mul(LOCALE_ENTRY_BYTES);
    let str_pool_start = LOCALE_HEADER_BYTES
        .checked_add(dir_bytes)
        .ok_or(KernelErrorCode::Overrun)?;
    if out.len() < str_pool_start {
        return Err(KernelErrorCode::Overrun);
    }
    out[..LOCALE_HEADER_BYTES].fill(0);
    let mut prev_id: Option<u32> = None;
    let mut cursor = str_pool_start;
    for (i, &(id, text)) in entries.iter().enumerate() {
        if let Some(prev) = prev_id
            && id.0 <= prev
        {
            return Err(KernelErrorCode::InvalidField);
        }
        prev_id = Some(id.0);
        let _ = validate_safe_locale_utf8(text.as_bytes())?;
        let tbytes = text.as_bytes();
        if tbytes.len() > usize::from(u16::MAX) {
            return Err(KernelErrorCode::Overrun);
        }
        let end = cursor
            .checked_add(tbytes.len())
            .ok_or(KernelErrorCode::Overrun)?;
        if end > out.len() {
            return Err(KernelErrorCode::Overrun);
        }
        out[cursor..end].copy_from_slice(tbytes);
        let ebase = LOCALE_HEADER_BYTES + i * LOCALE_ENTRY_BYTES;
        out[ebase..ebase + 4].copy_from_slice(&id.0.to_le_bytes());
        out[ebase + 4..ebase + 8].copy_from_slice(&(cursor as u32).to_le_bytes());
        out[ebase + 8..ebase + 10].copy_from_slice(&(tbytes.len() as u16).to_le_bytes());
        out[ebase + 10..ebase + 12].copy_from_slice(&0u16.to_le_bytes());
        cursor = end;
    }
    let tag_bytes = lang_tag.as_bytes();
    let tag_len = tag_bytes.len().min(8);
    out[0..4].copy_from_slice(&ABI_LOCALE_PACK_MAGIC.to_le_bytes());
    out[4..6].copy_from_slice(&LOCALE_PACK_VERSION.to_le_bytes());
    out[6..8].copy_from_slice(&(entries.len() as u16).to_le_bytes());
    out[8..8 + tag_len].copy_from_slice(&tag_bytes[..tag_len]);
    out[16..20].copy_from_slice(&(cursor as u32).to_le_bytes());
    let crc = compute_locale_pack_crc(out, cursor);
    out[28..32].copy_from_slice(&crc.to_le_bytes());
    Ok(cursor)
}

/// Pluggable localization catalog port (base OS uses [`EnglishDefaultLocale`]).
pub trait LocaleCatalogPort {
    fn lang_tag(&self) -> &str;
    fn resolve<'a>(&'a self, id: LocaleMessageId, fallback: &'a str) -> &'a str;
}

/// Standardized neutral English compiled default (zero non-English literals in base OS).
#[derive(Debug, Clone, Copy, Default)]
pub struct EnglishDefaultLocale;

impl LocaleCatalogPort for EnglishDefaultLocale {
    #[inline]
    fn lang_tag(&self) -> &str {
        "en-US"
    }

    #[inline]
    fn resolve<'a>(&'a self, _id: LocaleMessageId, fallback: &'a str) -> &'a str {
        fallback
    }
}

/// Optional read-only overlay backed by a verified Domain D `LOCALE.PACK` image.
#[derive(Debug, Clone, Copy, Default)]
pub struct OverlayLocaleCatalog<'a>(pub Option<BinaryLocalePackView<'a>>);

impl<'a> OverlayLocaleCatalog<'a> {
    #[must_use]
    pub fn from_staged_bytes(raw: &'a [u8]) -> Self {
        Self(BinaryLocalePackView::parse(raw).ok())
    }
}

impl LocaleCatalogPort for OverlayLocaleCatalog<'_> {
    fn lang_tag(&self) -> &str {
        self.0.as_ref().map_or("en-US", |v| v.lang_tag_str())
    }

    fn resolve<'b>(&'b self, id: LocaleMessageId, fallback: &'b str) -> &'b str {
        self.0
            .as_ref()
            .and_then(|v| v.lookup(id))
            .unwrap_or(fallback)
    }
}

/// Pluggable monospace/wide glyph atlas port ready for future installer-staged `FONT.PACK`.
pub trait FontAtlasPort {
    fn glyph_cell_width(&self) -> u8;
    fn glyph_cell_height(&self) -> u8;
    fn lookup_glyph_8x16(&self, cp: u32) -> Option<[u8; 16]>;
    fn lookup_glyph_16x16(&self, _cp: u32) -> Option<[u8; 32]> {
        None
    }
}

/// Compiled ASCII + box-drawing 8x16 glyph atlas default.
#[derive(Debug, Clone, Copy, Default)]
pub struct Ascii8x16FontAtlas;

impl FontAtlasPort for Ascii8x16FontAtlas {
    #[inline]
    fn glyph_cell_width(&self) -> u8 {
        8
    }

    #[inline]
    fn glyph_cell_height(&self) -> u8 {
        16
    }

    #[inline]
    fn lookup_glyph_8x16(&self, cp: u32) -> Option<[u8; 16]> {
        u16::try_from(cp).ok().map(glyph_8x16)
    }
}

/// Ring 1 staging port validating & publishing an optional read-only `LOCALE.PACK` into Domain D.
pub trait LocalePackStagingPort {
    fn stage_verified_pack(&mut self, raw: &[u8]) -> Result<usize, KernelErrorCode>;
    fn clear_staged_pack(&mut self);
}

/// Zero-copy Ring 1 staging wrapper targeting Domain D `locale_staging` (`8 KiB`, `R1:RW, R2:RO`).
pub struct ShmLocaleStagingBuffer<'a>(pub &'a mut [u8; KERN_CONSOLE_SHM_LOCALE_BYTES]);

impl LocalePackStagingPort for ShmLocaleStagingBuffer<'_> {
    fn stage_verified_pack(&mut self, raw: &[u8]) -> Result<usize, KernelErrorCode> {
        let view = BinaryLocalePackView::parse(raw)?;
        let len = view.header().total_bytes as usize;
        if len > self.0.len() {
            return Err(KernelErrorCode::Overrun);
        }
        self.0[..len].copy_from_slice(&raw[..len]);
        self.0[len..].fill(0);
        Ok(len)
    }

    fn clear_staged_pack(&mut self) {
        self.0.fill(0);
    }
}
