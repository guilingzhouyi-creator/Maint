//! Multi-Layer Virtual Mouse Cursor Configuration Library with DAG Conflict Arbitration &
//! Fail-Closed System-Native Fallback (`os-svc-compositor`, `#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::config_dag::{
    ConfigConflictLedger, ConfigDagEdgeKind, ConfigDagResolveReport, ConfigDagResolver,
    ConfigLayerTier,
};
use os_abi::cursor_config::{
    ABI_CURSOR_CONFIG_MAGIC, CURSOR_CFG_FLAG_HIGH_CONTRAST, CURSOR_CFG_FLAG_IDLE_HIDE_VIRTUAL,
    CURSOR_COMP_ACCENT_RING, CURSOR_COMP_ALL, CURSOR_COMP_BODY, CURSOR_COMP_DEFAULT,
    CURSOR_COMP_HOTSPOT_PIP, CURSOR_COMP_OUTLINE, CursorConfigProvenance, CursorConfigSpec,
};
use os_abi::error::KernelErrorCode;

pub use crate::cursor_config_parse::{
    CUR_FLD_ACCENT, CUR_FLD_ALL, CUR_FLD_COMPONENTS, CUR_FLD_FILL, CUR_FLD_HIGH_CONTRAST,
    CUR_FLD_HOTSPOT_X, CUR_FLD_HOTSPOT_Y, CUR_FLD_IDLE_HIDE_MS, CUR_FLD_OPACITY, CUR_FLD_OUTLINE,
    CUR_FLD_SHADOW, CUR_FLD_SHADOW_ALPHA, CUR_FLD_SHAPE, CUR_FLD_SIZE_PCT, CUR_FLD_WAKE_PX,
    CURSOR_LAYER_ID_NATIVE, CURSOR_LAYER_ID_POLICY, CURSOR_LAYER_ID_RUNTIME, CURSOR_LAYER_ID_SITE,
    CURSOR_LAYER_ID_THEME, CURSOR_LAYER_ID_USER, CursorConfigPatch, bgrx_to_rgb24,
    cursor_shape_label, parse_component_mask, parse_cursor_cfg_text, parse_rgb_hex_to_bgrx,
    parse_u32_range, write_cursor_components, write_rgb24_hex,
};
use crate::cursor_config_parse::{CUR_KV_KEYS, match_pipe_idx, nth_pipe_str};

/// Built-in component & appearance presets for the virtual mouse cursor.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CursorThemePresetId {
    #[default]
    Native = 0,
    HighContrast = 1,
    AccentRing = 2,
    Minimal = 3,
    LargeAccess = 4,
}

const PRESET_KEYS: &str =
    "native|high-contrast|accent-ring|minimal|large-access|default|hc|ring|clean|large|a11y";

impl CursorThemePresetId {
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::HighContrast,
            2 => Self::AccentRing,
            3 => Self::Minimal,
            4 => Self::LargeAccess,
            _ => Self::Native,
        }
    }

    #[must_use]
    pub fn label(self) -> &'static str {
        nth_pipe_str(PRESET_KEYS, usize::from(self as u8))
    }

    #[must_use]
    pub fn parse_label(s: &str) -> Option<Self> {
        const LUT: [u8; 11] = [0, 1, 2, 3, 4, 0, 1, 2, 3, 4, 4];
        let idx = match_pipe_idx(PRESET_KEYS, s)?;
        Some(Self::from_u8(LUT[usize::from(idx)]))
    }

    #[inline(never)]
    pub fn apply_to_patch(self, p: &mut CursorConfigPatch) {
        const D: CursorConfigSpec = CursorConfigSpec::SYSTEM_NATIVE_DEFAULT;
        const BASE_M: u16 = (CUR_FLD_SIZE_PCT
            | CUR_FLD_COMPONENTS
            | CUR_FLD_FILL
            | CUR_FLD_OUTLINE
            | CUR_FLD_HIGH_CONTRAST) as u16;
        // Compact 16-byte row: (size_pct, comp_mask, hc_bit, extra_mask_lo, fill, outline, accent)
        const ROWS: [(u8, u8, u16, u32, u32, u32); 5] = [
            (
                D.size_pct as u8,
                D.component_mask as u8,
                BASE_M | (CUR_FLD_SHADOW | CUR_FLD_ACCENT | CUR_FLD_IDLE_HIDE_MS) as u16,
                D.fill_bgrx,
                D.outline_bgrx,
                D.accent_bgrx,
            ),
            (
                85,
                (CURSOR_COMP_BODY | CURSOR_COMP_OUTLINE | CURSOR_COMP_HOTSPOT_PIP) as u8,
                0x8000 | BASE_M | (CUR_FLD_ACCENT as u16),
                0x00FF_FFFF,
                0x0000_0000,
                0x0000_E5FF,
            ),
            (
                70,
                (CURSOR_COMP_DEFAULT | CURSOR_COMP_ACCENT_RING) as u8,
                BASE_M | (CUR_FLD_ACCENT as u16),
                os_abi::color_abi::CURSOR_DEFAULT_FILL_RGB,
                os_abi::color_abi::CURSOR_DEFAULT_OUTLINE_RGB,
                0x00F0_C038,
            ),
            (
                65,
                (CURSOR_COMP_BODY | CURSOR_COMP_OUTLINE) as u8,
                BASE_M,
                0x00EE_F2F8,
                0x0010_141C,
                0,
            ),
            (
                130,
                CURSOR_COMP_ALL as u8,
                0x8000 | BASE_M | (CUR_FLD_ACCENT | CUR_FLD_IDLE_HIDE_MS) as u16,
                0x00FF_FFFF,
                0x0000_0000,
                0x0038_C8FF,
            ),
        ];
        let (sz, cm, fm_hc, fi, ou, ac) = ROWS[usize::from(self as u8)];
        let fm = u32::from(fm_hc & 0x7FFF);
        p.preset_id = self as u8;
        p.size_pct = u16::from(sz);
        p.component_mask = u16::from(cm);
        (p.fill_bgrx, p.outline_bgrx, p.high_contrast) = (fi, ou, (fm_hc & 0x8000) != 0);
        if (fm & CUR_FLD_SHADOW) != 0 {
            p.shadow_bgrx = D.shadow_bgrx;
        }
        if (fm & CUR_FLD_ACCENT) != 0 {
            p.accent_bgrx = ac;
        }
        if (fm & CUR_FLD_IDLE_HIDE_MS) != 0 {
            p.idle_hide_ms = if self == Self::Native {
                D.idle_hide_ms
            } else {
                0
            };
        }
        p.field_mask |= fm;
    }
}

/// Multi-layer virtual mouse configuration library with DAG conflict arbitration & native fallback.
pub struct CursorConfigLibrary<const LAYERS: usize = 8> {
    pub layers: [CursorConfigPatch; LAYERS],
    pub active_spec: CursorConfigSpec,
    pub last_report: ConfigDagResolveReport<LAYERS, 16>,
    pub epoch: u16,
    pub had_parse_fallback: bool,
}

impl<const LAYERS: usize> CursorConfigLibrary<LAYERS> {
    /// All-zero `.bss` sentinel (`0 B` ELF `.data`).
    pub const ZERO: Self = Self {
        layers: [CursorConfigPatch::ZERO; LAYERS],
        active_spec: CursorConfigSpec::ZERO,
        last_report: ConfigDagResolveReport::ZERO,
        epoch: 0,
        had_parse_fallback: false,
    };

    /// Initialize with Layer 0 = `SystemNative` (`-30%`, `4000 ms` idle hide, body+outline+shadow).
    pub fn init_native(&mut self) {
        self.layers = [CursorConfigPatch::ZERO; LAYERS];
        if LAYERS > 0 {
            self.layers[0] = CursorConfigPatch::from_spec(
                &CursorConfigSpec::SYSTEM_NATIVE_DEFAULT,
                CURSOR_LAYER_ID_NATIVE,
                ConfigLayerTier::SystemNative,
                "system-native",
                false,
            );
        }
        self.epoch = 0;
        self.had_parse_fallback = false;
        let _ = self.resolve();
    }

    pub fn upsert_layer(&mut self, mut patch: CursorConfigPatch) -> Result<usize, KernelErrorCode> {
        if patch.layer_id <= CURSOR_LAYER_ID_NATIVE || patch.tier == ConfigLayerTier::SystemNative {
            return Err(KernelErrorCode::InvalidField);
        }
        patch.active = true;
        let mut free_slot = None;
        let mut i = 1usize;
        while i < LAYERS {
            if self.layers[i].active && self.layers[i].layer_id == patch.layer_id {
                self.layers[i] = patch;
                return Ok(i);
            }
            if !self.layers[i].active && free_slot.is_none() {
                free_slot = Some(i);
            }
            i += 1;
        }
        let slot = free_slot.ok_or(KernelErrorCode::Overrun)?;
        self.layers[slot] = patch;
        Ok(slot)
    }

    pub fn remove_layer(&mut self, layer_id: u32) -> bool {
        if layer_id <= CURSOR_LAYER_ID_NATIVE {
            return false;
        }
        let mut i = 1usize;
        while i < LAYERS {
            if self.layers[i].active && self.layers[i].layer_id == layer_id {
                self.layers[i] = CursorConfigPatch::ZERO;
                return true;
            }
            i += 1;
        }
        false
    }

    pub fn clear_non_native(&mut self) {
        let mut i = 1usize;
        while i < LAYERS {
            self.layers[i] = CursorConfigPatch::ZERO;
            i += 1;
        }
        self.had_parse_fallback = false;
    }

    /// Load an optional config file (`CUR1` binary or ASCII KV text). If corrupt, records fallback
    /// cleanly and keeps native/valid layers intact.
    pub fn ingest_config_bytes(
        &mut self,
        raw: &[u8],
        default_layer_id: u32,
        default_tier: ConfigLayerTier,
        name: &str,
    ) -> Result<usize, KernelErrorCode> {
        let parsed = if raw.len() >= 4
            && u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) == ABI_CURSOR_CONFIG_MAGIC
        {
            decode_cursor_cfg_binary(raw).map(|spec| {
                CursorConfigPatch::from_spec(&spec, default_layer_id, default_tier, name, true)
            })
        } else {
            parse_cursor_cfg_text(raw, default_layer_id, default_tier)
        };
        match parsed {
            Ok(mut p) => {
                if p.name_len == 0 {
                    p.set_name(name);
                }
                self.upsert_layer(p)
            }
            Err(e) => {
                self.had_parse_fallback = true;
                Err(e)
            }
        }
    }

    #[must_use]
    pub fn layer_by_slot(&self, slot: usize) -> Option<&CursorConfigPatch> {
        self.layers.get(slot).filter(|l| l.active)
    }

    #[must_use]
    pub fn find_layer(&self, layer_id: u32) -> Option<&CursorConfigPatch> {
        self.layers
            .iter()
            .find(|l| l.active && l.layer_id == layer_id)
    }

    #[must_use]
    pub fn conflicts(&self) -> &ConfigConflictLedger<16> {
        &self.last_report.conflicts
    }

    /// Resolve all registered layers via `ConfigDagResolver`, materialize sealed `CursorConfigSpec`,
    /// and guarantee fail-closed native fallback for every missing or conflicting field.
    #[inline(never)]
    pub fn resolve(&mut self) -> CursorConfigSpec {
        let mut resolver = ConfigDagResolver::<LAYERS, 24>::ZERO;
        let mut slot_for_idx = [0usize; LAYERS];
        let mut count = 0usize;
        let mut i = 0usize;
        while i < LAYERS {
            if self.layers[i].active && resolver.add_layer(self.layers[i].meta()).is_ok() {
                slot_for_idx[count] = i;
                count += 1;
            }
            i += 1;
        }
        #[cfg_attr(target_os = "none", inline(never))]
        fn add_edges<const L: usize>(
            r: &mut ConfigDagResolver<L, 24>,
            from: u32,
            ids: &[u32; 4],
            kind: ConfigDagEdgeKind,
        ) {
            for &target in ids {
                if target != 0 {
                    let _ = r.add_edge(from, target, kind);
                }
            }
        }
        let mut ci = 0usize;
        while ci < count {
            let p = &self.layers[slot_for_idx[ci]];
            add_edges(
                &mut resolver,
                p.layer_id,
                &p.depends_on,
                ConfigDagEdgeKind::DependsOn,
            );
            add_edges(
                &mut resolver,
                p.layer_id,
                &p.after_optional,
                ConfigDagEdgeKind::AfterOptional,
            );
            add_edges(
                &mut resolver,
                p.layer_id,
                &p.conflicts_with,
                ConfigDagEdgeKind::ConflictsWith,
            );
            ci += 1;
        }
        let rep = resolver.resolve::<16>();
        let mut out = CursorConfigSpec::SYSTEM_NATIVE_DEFAULT;
        let mut non_native_writers = 0u8;
        let mut any_file = false;
        let mut any_policy = false;
        let mut bit = 0usize;
        while bit < 14 {
            let owner = rep.effective_field_owner[bit];
            if usize::from(owner) < count {
                let p = &self.layers[slot_for_idx[usize::from(owner)]];
                if p.tier != ConfigLayerTier::SystemNative {
                    non_native_writers = non_native_writers.saturating_add(1);
                }
                if p.from_external_file {
                    any_file = true;
                }
                if p.tier == ConfigLayerTier::PolicyLock {
                    any_policy = true;
                }
                match bit {
                    0 => out.size_pct = p.size_pct,
                    1 => out.shape = p.shape,
                    2 => out.component_mask = p.component_mask,
                    3 => out.fill_bgrx = p.fill_bgrx,
                    4 => out.outline_bgrx = p.outline_bgrx,
                    5 => out.shadow_bgrx = p.shadow_bgrx,
                    6 => out.accent_bgrx = p.accent_bgrx,
                    7 => out.shadow_alpha = p.shadow_alpha,
                    8 => out.opacity = p.opacity,
                    9 => out.hotspot_x_16 = p.hotspot_x_16,
                    10 => out.hotspot_y_16 = p.hotspot_y_16,
                    11 => {
                        out.idle_hide_ms = p.idle_hide_ms;
                        if p.idle_hide_ms == 0 {
                            out.flags &= !CURSOR_CFG_FLAG_IDLE_HIDE_VIRTUAL;
                        } else {
                            out.flags |= CURSOR_CFG_FLAG_IDLE_HIDE_VIRTUAL;
                        }
                    }
                    12 => out.wake_threshold_px = p.wake_threshold_px,
                    13 => {
                        if p.high_contrast {
                            out.flags |= CURSOR_CFG_FLAG_HIGH_CONTRAST;
                        } else {
                            out.flags &= !CURSOR_CFG_FLAG_HIGH_CONTRAST;
                        }
                    }
                    _ => {}
                }
                if p.preset_id != 0 {
                    out.preset_id = p.preset_id;
                }
            }
            bit += 1;
        }
        self.epoch = self.epoch.wrapping_add(1).max(1);
        out.config_epoch = self.epoch;
        out.active_layers = rep.apply_len;
        out.conflict_count = rep.conflicts.total_conflicts();
        out.provenance = if any_policy {
            CursorConfigProvenance::PolicyLocked as u8
        } else if self.had_parse_fallback && non_native_writers == 0 {
            CursorConfigProvenance::NativeFallbackOnError as u8
        } else if rep.apply_len > 2 {
            CursorConfigProvenance::DagMerged as u8
        } else if non_native_writers > 0 && any_file {
            CursorConfigProvenance::ConfigFileApplied as u8
        } else if non_native_writers > 0 {
            CursorConfigProvenance::DagMerged as u8
        } else {
            CursorConfigProvenance::SystemNative as u8
        };
        out.seal_in_place();
        self.active_spec = out;
        self.last_report = rep;
        out
    }
}

#[cfg_attr(target_os = "none", inline(never))]
fn write_kv_prefix(dst: &mut [u8], mut pos: usize, key: &str, hash: bool) -> usize {
    pos = copy_ascii_at(dst, pos, key);
    copy_ascii_at(dst, pos, if hash { "=#" } else { "=" })
}

#[cfg_attr(target_os = "none", inline(never))]
fn write_kv_str_line(dst: &mut [u8], mut pos: usize, key: &str, val: &str) -> usize {
    pos = write_kv_prefix(dst, pos, key, false);
    pos = copy_ascii_at(dst, pos, val);
    copy_ascii_at(dst, pos, "\n")
}

/// Serialize a single [`CursorConfigPatch`] (only fields set in `field_mask`, all 14 fields supported)
/// so persisting `UserConfig` never leaks merged `ThemePack`/`SiteOverlay`/`PolicyLock` values.
#[inline(never)]
#[must_use]
pub fn encode_cursor_patch_text(p: &CursorConfigPatch, dst: &mut [u8]) -> usize {
    let m = p.field_mask;
    if m == 0 {
        return copy_ascii_at(dst, 0, "#\n");
    }
    let mut pos = 0usize;
    if (m & CUR_FLD_SHAPE) != 0 {
        pos = write_kv_str_line(
            dst,
            pos,
            nth_pipe_str(CUR_KV_KEYS, 12),
            cursor_shape_label(p.shape),
        );
    }
    if (m & CUR_FLD_COMPONENTS) != 0 {
        pos = write_kv_prefix(dst, pos, nth_pipe_str(CUR_KV_KEYS, 13), false);
        pos = write_cursor_components(p.component_mask, dst, pos);
        pos = copy_ascii_at(dst, pos, "\n");
    }
    // Indices 0..11 of `CUR_KV_KEYS`: 4 colors + 7 unsigned decimal fields.
    const BITS: [u8; 11] = [3, 4, 5, 6, 0, 7, 8, 9, 10, 11, 12];
    let vals: [u32; 11] = [
        p.fill_bgrx,
        p.outline_bgrx,
        p.shadow_bgrx,
        p.accent_bgrx,
        u32::from(p.size_pct),
        u32::from(p.shadow_alpha),
        u32::from(p.opacity),
        u32::from(p.hotspot_x_16),
        u32::from(p.hotspot_y_16),
        p.idle_hide_ms,
        u32::from(p.wake_threshold_px),
    ];
    for (i, &b) in BITS.iter().enumerate() {
        if (m & (1u32 << b)) != 0 {
            let is_col = i < 4;
            pos = write_kv_prefix(dst, pos, nth_pipe_str(CUR_KV_KEYS, i), is_col);
            pos = if is_col {
                write_rgb24_hex(dst, pos, bgrx_to_rgb24(vals[i]))
            } else {
                write_u64_dec(dst, pos, u64::from(vals[i]))
            };
            pos = copy_ascii_at(dst, pos, "\n");
        }
    }
    if (m & CUR_FLD_HIGH_CONTRAST) != 0 {
        let b = if p.high_contrast { "true" } else { "false" };
        pos = write_kv_str_line(dst, pos, nth_pipe_str(CUR_KV_KEYS, 11), b);
    }
    pos
}

/// Serialize a [`CursorConfigSpec`] to canonical deterministic ASCII KV `CURSOR.CFG` bytes.
#[must_use]
pub fn encode_cursor_cfg_text(spec: &CursorConfigSpec, dst: &mut [u8]) -> usize {
    let p = CursorConfigPatch::from_spec(
        spec,
        CURSOR_LAYER_ID_USER,
        ConfigLayerTier::UserConfig,
        "user",
        false,
    );
    encode_cursor_patch_text(&p, dst)
}

/// Decode a binary `CUR1` 64-byte sealed blob fail-closed.
pub fn decode_cursor_cfg_binary(raw: &[u8]) -> Result<CursorConfigSpec, KernelErrorCode> {
    if raw.len() < 64 {
        return Err(KernelErrorCode::InvalidField);
    }
    let u16_at = |o: usize| u16::from_le_bytes([raw[o], raw[o + 1]]);
    let u32_at = |o: usize| u32::from_le_bytes([raw[o], raw[o + 1], raw[o + 2], raw[o + 3]]);
    if u32_at(0) != ABI_CURSOR_CONFIG_MAGIC {
        return Err(KernelErrorCode::InvalidMagic);
    }
    let spec = CursorConfigSpec {
        magic: u32_at(0),
        abi_version: u16_at(4),
        config_epoch: u16_at(6),
        size_pct: u16_at(8),
        component_mask: u16_at(10),
        flags: u16_at(12),
        shape: raw[14],
        wake_threshold_px: raw[15],
        fill_bgrx: u32_at(16),
        outline_bgrx: u32_at(20),
        shadow_bgrx: u32_at(24),
        accent_bgrx: u32_at(28),
        idle_hide_ms: u32_at(32),
        shadow_alpha: raw[36],
        opacity: raw[37],
        hotspot_x_16: raw[38],
        hotspot_y_16: raw[39],
        provenance: raw[40],
        preset_id: raw[41],
        conflict_count: u16_at(42),
        active_layers: raw[44],
        reserved0: [0; 15],
        crc32c: u32_at(60),
    };
    spec.validate()?;
    Ok(spec)
}

// ── Consolidated Submodule: `color_pipeline` ─────────────────────────────────────
/// Ring 1 exclusive color isolation pipeline, Layer 2 L0 half-dim veil, and watchdog banner
/// rasterizer (`TrustedColorPipeline`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
pub mod color_pipeline {
    use os_abi::color_abi::{
        ClientColorResolver, ClientPalette, ColorIsolationContract, ConsoleThemePreset,
        TrustedColorSlot, TrustedPalette,
    };
    use os_abi::constants::UI_GLYPH_HEIGHT_PX;
    use os_abi::display_abi::DirtyRect;
    use os_abi::display_geom::encode_pixel;
    use os_abi::stream_abi::RenderWatchdogState;
    use os_gfx_raster::{
        client_palette_by_preset, dim_scanline_50pct_swar, draw_ascii_clipped,
        trusted_palette_by_preset,
    };

    /// Ring 1 color-isolation & trusted surface pipeline.
    ///
    /// Enforces physical separation between Ring 2 [`ClientPalette`] (`0..=20`) and Ring 1
    /// [`TrustedPalette`] (`240..=246`), dims Layer 0 backdrop by 50% when Layer 2 opens,
    /// and renders governance watchdog recovery banners strictly in trusted slots.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TrustedColorPipeline {
        preset: ConsoleThemePreset,
        client: ClientPalette,
        trusted: TrustedPalette,
        veil_applications: u64,
        watchdog_banners_drawn: u64,
    }

    impl Default for TrustedColorPipeline {
        fn default() -> Self {
            Self::from_preset(ConsoleThemePreset::SlateDark)
        }
    }

    impl TrustedColorPipeline {
        /// All-zero sentinel for `SHT_NOBITS` `.bss` placement; call [`Self::set_preset`] before use.
        pub const ZERO: Self = Self {
            preset: ConsoleThemePreset::SlateDark,
            client: ClientPalette::ZERO,
            trusted: TrustedPalette::ZERO,
            veil_applications: 0,
            watchdog_banners_drawn: 0,
        };

        #[must_use]
        pub const fn from_preset(preset: ConsoleThemePreset) -> Self {
            let client = client_palette_by_preset(preset);
            let trusted = trusted_palette_by_preset(preset);
            assert!(ColorIsolationContract::verify_palettes(client, trusted));
            Self {
                preset,
                client,
                trusted,
                veil_applications: 0,
                watchdog_banners_drawn: 0,
            }
        }

        #[inline(never)]
        pub fn set_preset(&mut self, preset: ConsoleThemePreset) {
            self.preset = preset;
            self.trusted = trusted_palette_by_preset(preset);
        }

        #[must_use]
        pub const fn preset(&self) -> ConsoleThemePreset {
            self.preset
        }

        #[must_use]
        pub const fn client_palette(&self) -> ClientPalette {
            client_palette_by_preset(self.preset)
        }

        #[must_use]
        pub const fn trusted_palette(&self) -> TrustedPalette {
            self.trusted
        }

        #[must_use]
        pub const fn veil_applications(&self) -> u64 {
            self.veil_applications
        }

        #[must_use]
        pub const fn watchdog_banners_drawn(&self) -> u64 {
            self.watchdog_banners_drawn
        }

        /// Resolve a Ring 2 client slot pair safely (clamps trusted/invalid indices & blocks `fg == bg`).
        #[inline(always)]
        #[must_use]
        pub const fn resolve_client_pair(&self, fg_slot: u8, bg_slot: u8) -> (u32, u32) {
            ClientColorResolver::resolve_pair(self.client, fg_slot, bg_slot)
        }

        /// Dim Layer 0 pixels by 50% (`(px >> 1) & 0x007F_7F7F`) everywhere outside `exclude_card`
        /// while a Layer 2 Trusted Approval card is open, neutralizing visual L0 spoofing.
        pub fn apply_l0_half_dim_veil(
            &mut self,
            pixels: &mut [u32],
            fb_stride: usize,
            fb_w: u16,
            fb_h: u16,
            exclude_card: DirtyRect,
        ) -> u64 {
            let w = usize::from(fb_w);
            let h = usize::from(fb_h);
            if w == 0 || h == 0 || fb_stride < w {
                return 0;
            }
            let mut dimmed = 0u64;
            if exclude_card.is_empty()
                || usize::from(exclude_card.y) >= h
                || exclude_card.height == 0
            {
                dimmed = dim_full_band(pixels, fb_stride, w, 0, h);
            } else {
                let ex_x0 = usize::from(exclude_card.x);
                let ex_y0 = usize::from(exclude_card.y);
                let ex_x1 = ex_x0.saturating_add(usize::from(exclude_card.width));
                let ex_y1 = ex_y0.saturating_add(usize::from(exclude_card.height));
                let top_end = ex_y0.min(h);
                let mid_end = ex_y1.min(h);
                let left_end = ex_x0.min(w);
                let right_start = ex_x1.min(w);

                dimmed = dimmed.saturating_add(dim_full_band(pixels, fb_stride, w, 0, top_end));
                if top_end < mid_end {
                    let mid_off = top_end.saturating_mul(fb_stride);
                    let mid_bytes_end = mid_end.saturating_mul(fb_stride).min(pixels.len());
                    if let Some(mid_band) = pixels.get_mut(mid_off..mid_bytes_end) {
                        let row_dimmed = (left_end + (w - right_start)) as u64;
                        for stride_row in mid_band.chunks_exact_mut(fb_stride) {
                            let row = &mut stride_row[..w];
                            if left_end > 0 {
                                dim_row_slice(&mut row[..left_end]);
                            }
                            if right_start < w {
                                dim_row_slice(&mut row[right_start..]);
                            }
                            dimmed = dimmed.saturating_add(row_dimmed);
                        }
                    }
                }
                dimmed = dimmed.saturating_add(dim_full_band(pixels, fb_stride, w, mid_end, h));
            }
            self.veil_applications = self.veil_applications.saturating_add(1);
            dimmed
        }

        /// Paint a Ring 1-only Layer 2 governance render-watchdog status banner using [`TrustedPalette`].
        pub fn rasterize_watchdog_banner(
            &mut self,
            pixels: &mut [u32],
            fb_stride: usize,
            fb_w: u16,
            pixel_format: u16,
            state: RenderWatchdogState,
        ) -> DirtyRect {
            let w = usize::from(fb_w);
            let banner_h = usize::from(UI_GLYPH_HEIGHT_PX) + 4;
            if w < 16 || fb_stride < w {
                return DirtyRect::default();
            }
            let (bg_slot, text) = match state {
                RenderWatchdogState::Healthy => return DirtyRect::default(),
                RenderWatchdogState::L1Throttled => (
                    TrustedColorSlot::WatchdogBannerBg,
                    "[RING1 WATCHDOG L1] STREAM THROTTLED + RESYNC",
                ),
                RenderWatchdogState::L2RerenderForced => (
                    TrustedColorSlot::WatchdogBannerBg,
                    "[RING1 WATCHDOG L2] RENDER STALL DETECTED -> FULL RERENDER",
                ),
                RenderWatchdogState::L3RestartRequired => (
                    TrustedColorSlot::RecoveryBackdropBg,
                    "[RING1 WATCHDOG L3] TERMINAL RESTARTED -> SESSION PRESERVED",
                ),
            };
            let bg = encode_pixel(self.trusted.color(bg_slot), pixel_format);
            let fg = encode_pixel(
                self.trusted.color(TrustedColorSlot::WatchdogBannerFg),
                pixel_format,
            );
            for y in 0..banner_h {
                let off = y * fb_stride;
                if let Some(dst) = pixels.get_mut(off..off + w) {
                    dst.fill(bg);
                }
            }
            draw_ascii_clipped(pixels, fb_stride, 8, 2, w.saturating_sub(8), text, fg, bg);
            self.watchdog_banners_drawn = self.watchdog_banners_drawn.saturating_add(1);
            DirtyRect {
                x: 0,
                y: 0,
                width: fb_w,
                height: banner_h as u16,
            }
        }
    }

    #[inline(always)]
    fn dim_row_slice(row: &mut [u32]) {
        dim_scanline_50pct_swar(row);
    }

    #[inline]
    fn dim_full_band(
        pixels: &mut [u32],
        fb_stride: usize,
        w: usize,
        y_start: usize,
        y_end: usize,
    ) -> u64 {
        if y_start >= y_end {
            return 0;
        }
        if fb_stride == w {
            let off = y_start * w;
            let end = y_end * w;
            if let Some(span) = pixels.get_mut(off..end) {
                dim_row_slice(span);
                return span.len() as u64;
            }
        }
        let mut dimmed = 0u64;
        for y in y_start..y_end {
            let row_off = y * fb_stride;
            let Some(row) = pixels.get_mut(row_off..row_off + w) else {
                break;
            };
            dim_row_slice(row);
            dimmed = dimmed.saturating_add(w as u64);
        }
        dimmed
    }
}
