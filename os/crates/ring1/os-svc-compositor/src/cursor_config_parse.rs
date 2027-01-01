//! Virtual Mouse Cursor Presets, Patch Representation, and Strict KV / Binary `CUR1` Codec
//! (`os-svc-compositor`, `#![no_std]`, `#![forbid(unsafe_code)]`, `0` heap, `0 B` `.data`).

use crate::cursor_config_lib::CursorThemePresetId;
use os_abi::ascii_fmt::{copy_ascii_at, write_hex_byte_upper};
use os_abi::config_dag::{ConfigLayerMeta, ConfigLayerTier};
use os_abi::cursor_config::{
    CURSOR_CFG_FLAG_HIGH_CONTRAST, CURSOR_COMP_ACCENT_RING, CURSOR_COMP_ALL, CURSOR_COMP_BODY,
    CURSOR_COMP_DEFAULT, CURSOR_COMP_HOTSPOT_PIP, CURSOR_COMP_OUTLINE, CURSOR_COMP_SHADOW,
    CURSOR_IDLE_HIDE_MAX_MS, CURSOR_IDLE_HIDE_MIN_MS, CURSOR_SIZE_PCT_MAX, CURSOR_SIZE_PCT_MIN,
    CURSOR_WAKE_THRESHOLD_MAX_PX, CursorConfigSpec,
};
use os_abi::error::KernelErrorCode;

/// Granular per-field bitmask inside [`CursorConfigPatch::field_mask`] for DAG conflict isolation.
pub const CUR_FLD_SIZE_PCT: u32 = 1 << 0;
pub const CUR_FLD_SHAPE: u32 = 1 << 1;
pub const CUR_FLD_COMPONENTS: u32 = 1 << 2;
pub const CUR_FLD_FILL: u32 = 1 << 3;
pub const CUR_FLD_OUTLINE: u32 = 1 << 4;
pub const CUR_FLD_SHADOW: u32 = 1 << 5;
pub const CUR_FLD_ACCENT: u32 = 1 << 6;
pub const CUR_FLD_SHADOW_ALPHA: u32 = 1 << 7;
pub const CUR_FLD_OPACITY: u32 = 1 << 8;
pub const CUR_FLD_HOTSPOT_X: u32 = 1 << 9;
pub const CUR_FLD_HOTSPOT_Y: u32 = 1 << 10;
pub const CUR_FLD_IDLE_HIDE_MS: u32 = 1 << 11;
pub const CUR_FLD_WAKE_PX: u32 = 1 << 12;
pub const CUR_FLD_HIGH_CONTRAST: u32 = 1 << 13;
pub const CUR_FLD_ALL: u32 = (1 << 14) - 1;

/// Reserved layer IDs for standard cursor config layers.
pub const CURSOR_LAYER_ID_NATIVE: u32 = 1;
pub const CURSOR_LAYER_ID_THEME: u32 = 20;
pub const CURSOR_LAYER_ID_SITE: u32 = 30;
pub const CURSOR_LAYER_ID_USER: u32 = 40;
pub const CURSOR_LAYER_ID_RUNTIME: u32 = 50;
pub const CURSOR_LAYER_ID_POLICY: u32 = 60;

/// One typed virtual-cursor configuration layer participating in multi-config DAG arbitration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorConfigPatch {
    pub active: bool,
    pub from_external_file: bool,
    pub layer_id: u32,
    pub tier: ConfigLayerTier,
    pub name: [u8; 24],
    pub name_len: u8,
    pub field_mask: u32,
    pub lock_mask: u32,
    pub depends_on: [u32; 4],
    pub after_optional: [u32; 4],
    pub conflicts_with: [u32; 4],
    pub size_pct: u16,
    pub shape: u8,
    pub component_mask: u16,
    pub fill_bgrx: u32,
    pub outline_bgrx: u32,
    pub shadow_bgrx: u32,
    pub accent_bgrx: u32,
    pub shadow_alpha: u8,
    pub opacity: u8,
    pub hotspot_x_16: u8,
    pub hotspot_y_16: u8,
    pub idle_hide_ms: u32,
    pub wake_threshold_px: u8,
    pub high_contrast: bool,
    pub preset_id: u8,
}

impl CursorConfigPatch {
    pub const ZERO: Self = Self {
        active: false,
        from_external_file: false,
        layer_id: 0,
        tier: ConfigLayerTier::SystemNative,
        name: [0; 24],
        name_len: 0,
        field_mask: 0,
        lock_mask: 0,
        depends_on: [0; 4],
        after_optional: [0; 4],
        conflicts_with: [0; 4],
        size_pct: 0,
        shape: 0,
        component_mask: 0,
        fill_bgrx: 0,
        outline_bgrx: 0,
        shadow_bgrx: 0,
        accent_bgrx: 0,
        shadow_alpha: 0,
        opacity: 0,
        hotspot_x_16: 0,
        hotspot_y_16: 0,
        idle_hide_ms: 0,
        wake_threshold_px: 0,
        high_contrast: false,
        preset_id: 0,
    };

    #[must_use]
    pub fn from_spec(
        spec: &CursorConfigSpec,
        layer_id: u32,
        tier: ConfigLayerTier,
        name: &str,
        from_file: bool,
    ) -> Self {
        let mut p = Self::ZERO;
        p.active = true;
        p.from_external_file = from_file;
        p.layer_id = layer_id;
        p.tier = tier;
        p.set_name(name);
        p.field_mask = CUR_FLD_ALL;
        (p.size_pct, p.shape, p.component_mask) = (spec.size_pct, spec.shape, spec.component_mask);
        (p.fill_bgrx, p.outline_bgrx, p.shadow_bgrx, p.accent_bgrx) = (
            spec.fill_bgrx,
            spec.outline_bgrx,
            spec.shadow_bgrx,
            spec.accent_bgrx,
        );
        (p.shadow_alpha, p.opacity, p.hotspot_x_16, p.hotspot_y_16) = (
            spec.shadow_alpha,
            spec.opacity,
            spec.hotspot_x_16,
            spec.hotspot_y_16,
        );
        p.idle_hide_ms = if spec.idle_hide_enabled() {
            spec.idle_hide_ms
        } else {
            0
        };
        p.wake_threshold_px = spec.wake_threshold_px;
        p.high_contrast = (spec.flags & CURSOR_CFG_FLAG_HIGH_CONTRAST) != 0;
        p.preset_id = spec.preset_id;
        p
    }

    pub fn set_name(&mut self, s: &str) {
        let b = s.as_bytes();
        let n = b.len().min(self.name.len());
        self.name = [0; 24];
        self.name[..n].copy_from_slice(&b[..n]);
        self.name_len = n as u8;
    }

    #[must_use]
    pub fn name_str(&self) -> &str {
        let n = usize::from(self.name_len).min(self.name.len());
        core::str::from_utf8(&self.name[..n]).unwrap_or("")
    }

    #[must_use]
    pub fn meta(&self) -> ConfigLayerMeta {
        ConfigLayerMeta {
            layer_id: self.layer_id,
            tier: self.tier,
            field_mask: self.field_mask,
            lock_mask: self.lock_mask,
            name: self.name,
            name_len: self.name_len,
        }
    }
}

fn trim_ascii_bytes(mut b: &[u8]) -> &[u8] {
    while let Some(&first) = b.first() {
        if first.is_ascii_whitespace() {
            b = &b[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = b.last() {
        if last.is_ascii_whitespace() {
            b = &b[..b.len() - 1];
        } else {
            break;
        }
    }
    b
}

#[inline(never)]
pub fn parse_u32_range(raw: &str, min: u32, max: u32) -> Result<u32, KernelErrorCode> {
    let b = raw.as_bytes();
    if b.is_empty() || b.len() > 10 {
        return Err(KernelErrorCode::InvalidField);
    }
    let mut acc = 0u32;
    for &ch in b {
        let d = ch.wrapping_sub(b'0');
        if d > 9 {
            return Err(KernelErrorCode::InvalidField);
        }
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(u32::from(d)))
            .ok_or(KernelErrorCode::InvalidField)?;
    }
    if acc < min || acc > max {
        return Err(KernelErrorCode::InvalidField);
    }
    Ok(acc)
}

/// Single shared pipe-delimited key table for KV parsing, lock tokens, and text encoding.
/// Indices:
/// 0..4: fill, outline, shadow, accent | 4..11: size_pct, shadow_alpha, opacity, hotspot_x,
/// hotspot_y, idle_hide_ms, wake_px | 11: high_contrast | 12: shape | 13: components |
/// 14..17: size, idle, all | 17..29: layer_id, id, name, tier, depends_on, depends, after,
/// after_optional, conflicts_with, conflicts, lock, preset.
pub(crate) const CUR_KV_KEYS: &str = "fill|outline|shadow|accent|size_pct|shadow_alpha|opacity|hotspot_x|hotspot_y|idle_hide_ms|wake_px|high_contrast|shape|components|size|idle|all|layer_id|id|name|tier|depends_on|depends|after|after_optional|conflicts_with|conflicts|lock|preset";

#[inline(never)]
fn next_pipe_bounds(tb: &[u8], cursor: &mut usize) -> Option<(usize, usize)> {
    let start = *cursor;
    if start > tb.len() {
        return None;
    }
    let mut end = start;
    while end < tb.len() && tb[end] != b'|' {
        end += 1;
    }
    *cursor = end + 1;
    Some((start, end))
}

#[inline(never)]
pub(crate) fn nth_pipe_str(table: &str, target: usize) -> &str {
    let tb = table.as_bytes();
    let (mut cur, mut idx) = (0usize, 0usize);
    while let Some((s, e)) = next_pipe_bounds(tb, &mut cur) {
        if idx == target {
            return table.get(s..e).unwrap_or("");
        }
        idx += 1;
    }
    ""
}

#[inline(never)]
pub(crate) fn match_pipe_idx(table: &str, needle: &str) -> Option<u8> {
    let tb = table.as_bytes();
    let nb = needle.as_bytes();
    let (mut cur, mut idx) = (0usize, 0u8);
    while let Some((s, e)) = next_pipe_bounds(tb, &mut cur) {
        if e - s == nb.len() && &tb[s..e] == nb {
            return Some(idx);
        }
        idx = idx.wrapping_add(1);
    }
    None
}

pub(crate) const COMP_KEYS: &str =
    "body|outline|shadow|accent-ring|hotspot-pip|default|all|ring|pip";
pub(crate) const SHAPE_KEYS: &str = "arrow|ibeam|hand|crosshair|wait";

#[inline(never)]
fn parse_comp_token(tok: &str) -> Result<u16, KernelErrorCode> {
    const LUT: [u8; 9] = [
        CURSOR_COMP_BODY as u8,
        CURSOR_COMP_OUTLINE as u8,
        CURSOR_COMP_SHADOW as u8,
        CURSOR_COMP_ACCENT_RING as u8,
        CURSOR_COMP_HOTSPOT_PIP as u8,
        CURSOR_COMP_DEFAULT as u8,
        CURSOR_COMP_ALL as u8,
        CURSOR_COMP_ACCENT_RING as u8,
        CURSOR_COMP_HOTSPOT_PIP as u8,
    ];
    let idx = match_pipe_idx(COMP_KEYS, tok).ok_or(KernelErrorCode::InvalidField)?;
    Ok(u16::from(LUT[usize::from(idx)]))
}

#[inline(never)]
fn parse_lock_token(tok: &str) -> Result<u32, KernelErrorCode> {
    // Bit index in `CUR_FLD_*` for `CUR_KV_KEYS[0..17]` (`0xFE` = unsupported, `0xFF` = ALL).
    const BIT_LUT: [u8; 17] = [
        3, 4, 5, 6, 0, 0xFE, 0xFE, 0xFE, 0xFE, 11, 12, 13, 1, 2, 0, 11, 0xFF,
    ];
    let idx = match_pipe_idx(CUR_KV_KEYS, tok).ok_or(KernelErrorCode::InvalidField)?;
    let b = *BIT_LUT
        .get(usize::from(idx))
        .ok_or(KernelErrorCode::InvalidField)?;
    if b == 0xFF {
        Ok(CUR_FLD_ALL)
    } else if b < 32 {
        Ok(1u32 << b)
    } else {
        Err(KernelErrorCode::InvalidField)
    }
}

#[inline(never)]
fn for_each_csv_tok(
    raw: &str,
    allow_empty: bool,
    mut f: impl FnMut(&str) -> Result<(), KernelErrorCode>,
) -> Result<(), KernelErrorCode> {
    let bytes = raw.as_bytes();
    let mut start = 0usize;
    while start <= bytes.len() {
        let mut end = start;
        while end < bytes.len() && bytes[end] != b',' {
            end += 1;
        }
        let tok = trim_ascii_bytes(&bytes[start..end]);
        start = end + 1;
        if tok.is_empty() {
            if allow_empty {
                continue;
            }
            return Err(KernelErrorCode::InvalidField);
        }
        let s = core::str::from_utf8(tok).map_err(|_| KernelErrorCode::InvalidField)?;
        f(s)?;
    }
    Ok(())
}

#[inline(never)]
fn parse_csv_mask(
    raw: &str,
    allow_empty: bool,
    f: fn(&str) -> Result<u32, KernelErrorCode>,
) -> Result<u32, KernelErrorCode> {
    let mut mask = 0u32;
    for_each_csv_tok(raw, allow_empty, |s| {
        mask |= f(s)?;
        Ok(())
    })?;
    Ok(mask)
}

/// Parse a comma-separated virtual cursor component list (`default|all|body,outline,shadow,accent-ring,hotspot-pip`).
#[inline(never)]
pub fn parse_component_mask(raw: &str) -> Result<u16, KernelErrorCode> {
    let mask = parse_csv_mask(raw, false, |t| parse_comp_token(t).map(u32::from))? as u16;
    if (mask & (CURSOR_COMP_BODY | CURSOR_COMP_OUTLINE)) == 0 {
        return Err(KernelErrorCode::InvalidField);
    }
    Ok(mask)
}

/// Parse a 24-bit `#RRGGBB` or `0xRRGGBB` hex color into `0x00BB_GGRR` (`BGRX`).
#[inline(never)]
pub fn parse_rgb_hex_to_bgrx(raw: &str) -> Result<u32, KernelErrorCode> {
    let t = raw.trim_ascii();
    let s = t
        .strip_prefix('#')
        .or_else(|| t.strip_prefix("0x"))
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t);
    let b = s.as_bytes();
    if b.len() != 6 {
        return Err(KernelErrorCode::InvalidField);
    }
    let mut rgb = 0u32;
    for &ch in b {
        let d = match ch {
            b'0'..=b'9' => ch - b'0',
            b'a'..=b'f' => ch - b'a' + 10,
            b'A'..=b'F' => ch - b'A' + 10,
            _ => return Err(KernelErrorCode::InvalidField),
        };
        rgb = (rgb << 4) | u32::from(d);
    }
    Ok(((rgb & 0xFF) << 16) | (rgb & 0xFF00) | ((rgb >> 16) & 0xFF))
}

/// Convert `0x00BB_GGRR` (`BGRX`) back to `0x00RR_GGBB` for text display.
#[inline]
#[must_use]
pub const fn bgrx_to_rgb24(bgrx: u32) -> u32 {
    ((bgrx & 0xFF) << 16) | (bgrx & 0xFF00) | ((bgrx >> 16) & 0xFF)
}

#[inline(never)]
pub fn write_rgb24_hex(dst: &mut [u8], mut pos: usize, rgb24: u32) -> usize {
    pos = write_hex_byte_upper(dst, pos, ((rgb24 >> 16) & 0xFF) as u8);
    pos = write_hex_byte_upper(dst, pos, ((rgb24 >> 8) & 0xFF) as u8);
    write_hex_byte_upper(dst, pos, (rgb24 & 0xFF) as u8)
}

#[inline(never)]
fn parse_id_list(val: &str, dst: &mut [u32; 4]) -> Result<(), KernelErrorCode> {
    *dst = [0; 4];
    let mut i = 0usize;
    for_each_csv_tok(val, true, |s| {
        if i >= dst.len() {
            return Err(KernelErrorCode::Overrun);
        }
        dst[i] = parse_u32_range(s, 1, u32::MAX)?;
        i += 1;
        Ok(())
    })
}

fn split_kv_eq(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            return Some((line.get(..i)?, line.get(i + 1..)?));
        }
        i += 1;
    }
    None
}

#[inline(never)]
fn apply_cfg_meta_kv(
    p: &mut CursorConfigPatch,
    kidx: u8,
    val: &str,
) -> Result<(), KernelErrorCode> {
    if kidx == 17 || kidx == 18 {
        p.layer_id = parse_u32_range(val, CURSOR_LAYER_ID_NATIVE + 1, u32::MAX)?;
    } else if kidx == 19 {
        p.set_name(val);
    } else if kidx == 20 {
        let t = ConfigLayerTier::parse_label(val).ok_or(KernelErrorCode::InvalidField)?;
        if t == ConfigLayerTier::SystemNative {
            return Err(KernelErrorCode::InvalidField);
        }
        p.tier = t;
    } else if kidx <= 26 {
        let dst = if kidx <= 22 {
            &mut p.depends_on
        } else if kidx <= 24 {
            &mut p.after_optional
        } else {
            &mut p.conflicts_with
        };
        parse_id_list(val, dst)?;
    } else if kidx == 27 {
        p.lock_mask |= parse_csv_mask(val, true, parse_lock_token)?;
    } else if kidx == 28 {
        CursorThemePresetId::parse_label(val)
            .ok_or(KernelErrorCode::InvalidField)?
            .apply_to_patch(p);
    } else {
        return Err(KernelErrorCode::InvalidField);
    }
    Ok(())
}

#[inline(never)]
fn apply_cfg_kv(p: &mut CursorConfigPatch, key: &str, val: &str) -> Result<(), KernelErrorCode> {
    let kidx = match_pipe_idx(CUR_KV_KEYS, key).ok_or(KernelErrorCode::InvalidField)?;
    if kidx >= 17 {
        return apply_cfg_meta_kv(p, kidx, val);
    }
    if kidx <= 3 {
        let c = parse_rgb_hex_to_bgrx(val)?;
        let dst = if kidx == 0 {
            &mut p.fill_bgrx
        } else if kidx == 1 {
            &mut p.outline_bgrx
        } else if kidx == 2 {
            &mut p.shadow_bgrx
        } else {
            &mut p.accent_bgrx
        };
        *dst = c;
        p.field_mask |= CUR_FLD_FILL << kidx;
    } else if kidx == 4 || kidx == 14 {
        p.size_pct = parse_u32_range(
            val,
            u32::from(CURSOR_SIZE_PCT_MIN),
            u32::from(CURSOR_SIZE_PCT_MAX),
        )? as u16;
        p.field_mask |= CUR_FLD_SIZE_PCT;
    } else if kidx <= 8 {
        let (min, max) = if kidx == 5 {
            (0, 255)
        } else if kidx == 6 {
            (64, 255)
        } else {
            (0, 15)
        };
        let v = parse_u32_range(val, min, max)? as u8;
        let dst = if kidx == 5 {
            &mut p.shadow_alpha
        } else if kidx == 6 {
            &mut p.opacity
        } else if kidx == 7 {
            &mut p.hotspot_x_16
        } else {
            &mut p.hotspot_y_16
        };
        *dst = v;
        p.field_mask |= CUR_FLD_SHADOW_ALPHA << (kidx - 5);
    } else if kidx == 9 || kidx == 15 {
        let v = parse_u32_range(val, 0, CURSOR_IDLE_HIDE_MAX_MS)?;
        if v != 0 && v < CURSOR_IDLE_HIDE_MIN_MS {
            return Err(KernelErrorCode::InvalidField);
        }
        p.idle_hide_ms = v;
        p.field_mask |= CUR_FLD_IDLE_HIDE_MS;
    } else if kidx == 10 {
        p.wake_threshold_px =
            parse_u32_range(val, 1, u32::from(CURSOR_WAKE_THRESHOLD_MAX_PX))? as u8;
        p.field_mask |= CUR_FLD_WAKE_PX;
    } else if kidx == 11 {
        let bi =
            match_pipe_idx("true|on|1|false|off|0", val).ok_or(KernelErrorCode::InvalidField)?;
        p.high_contrast = bi < 3;
        p.field_mask |= CUR_FLD_HIGH_CONTRAST;
    } else if kidx == 12 {
        let si = match_pipe_idx(SHAPE_KEYS, val).ok_or(KernelErrorCode::InvalidField)?;
        p.shape = si;
        p.field_mask |= CUR_FLD_SHAPE;
    } else if kidx == 13 {
        p.component_mask = parse_component_mask(val)?;
        p.field_mask |= CUR_FLD_COMPONENTS;
    } else {
        return Err(KernelErrorCode::InvalidField);
    }
    Ok(())
}

/// Strictly parse ASCII KV `CURSOR.CFG` text (newline, `;`, or `/` separated) into a [`CursorConfigPatch`].
/// Rejects unknown keys, malformed hex/numbers, and out-of-range fields fail-closed.
#[inline(never)]
pub fn parse_cursor_cfg_text(
    raw: &[u8],
    default_layer_id: u32,
    default_tier: ConfigLayerTier,
) -> Result<CursorConfigPatch, KernelErrorCode> {
    if raw.is_empty() || raw.len() > 2048 {
        return Err(KernelErrorCode::InvalidField);
    }
    let _ = core::str::from_utf8(raw).map_err(|_| KernelErrorCode::InvalidField)?;
    let mut p = CursorConfigPatch::ZERO;
    (p.active, p.from_external_file, p.layer_id, p.tier) =
        (true, true, default_layer_id, default_tier);

    let mut line_start = 0usize;
    while line_start < raw.len() {
        let mut line_end = line_start;
        while line_end < raw.len() && raw[line_end] != b'\n' {
            line_end += 1;
        }
        let line_b = trim_ascii_bytes(&raw[line_start..line_end]);
        line_start = line_end + 1;
        if line_b.is_empty() || line_b[0] == b'#' {
            continue;
        }
        let mut seg_start = 0usize;
        while seg_start < line_b.len() {
            let mut seg_end = seg_start;
            while seg_end < line_b.len() && line_b[seg_end] != b';' && line_b[seg_end] != b'/' {
                seg_end += 1;
            }
            let seg_b = trim_ascii_bytes(&line_b[seg_start..seg_end]);
            seg_start = seg_end + 1;
            if seg_b.is_empty() {
                continue;
            }
            let seg_s = core::str::from_utf8(seg_b).map_err(|_| KernelErrorCode::InvalidField)?;
            let (k, v) = split_kv_eq(seg_s).ok_or(KernelErrorCode::InvalidField)?;
            apply_cfg_kv(&mut p, k.trim_ascii(), v.trim_ascii())?;
        }
    }
    if p.field_mask == 0 {
        return Err(KernelErrorCode::InvalidField);
    }
    if p.tier == ConfigLayerTier::PolicyLock && p.lock_mask == 0 {
        p.lock_mask = p.field_mask;
    }
    Ok(p)
}

/// Write comma-separated virtual cursor component names into `dst`.
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub fn write_cursor_components(mask: u16, dst: &mut [u8], mut pos: usize) -> usize {
    let mut first = true;
    for i in 0usize..5 {
        if (mask & (1u16 << i)) != 0 {
            if !first {
                pos = copy_ascii_at(dst, pos, ",");
            }
            pos = copy_ascii_at(dst, pos, nth_pipe_str(COMP_KEYS, i));
            first = false;
        }
    }
    pos
}

/// Canonical ASCII label for a virtual mouse cursor shape ID.
#[must_use]
pub fn cursor_shape_label(s: u8) -> &'static str {
    let idx = if (1..=4).contains(&s) {
        usize::from(s)
    } else {
        0
    };
    nth_pipe_str(SHAPE_KEYS, idx)
}
