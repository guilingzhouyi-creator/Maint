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

use crate::cursor_config_parse::write_rgb24_hex;
pub use crate::cursor_config_parse::{
    CUR_FLD_ACCENT, CUR_FLD_ALL, CUR_FLD_COMPONENTS, CUR_FLD_FILL, CUR_FLD_HIGH_CONTRAST,
    CUR_FLD_HOTSPOT_X, CUR_FLD_HOTSPOT_Y, CUR_FLD_IDLE_HIDE_MS, CUR_FLD_OPACITY, CUR_FLD_OUTLINE,
    CUR_FLD_SHADOW, CUR_FLD_SHADOW_ALPHA, CUR_FLD_SHAPE, CUR_FLD_SIZE_PCT, CUR_FLD_WAKE_PX,
    CURSOR_LAYER_ID_NATIVE, CURSOR_LAYER_ID_POLICY, CURSOR_LAYER_ID_RUNTIME, CURSOR_LAYER_ID_SITE,
    CURSOR_LAYER_ID_THEME, CURSOR_LAYER_ID_USER, CursorConfigPatch, bgrx_to_rgb24,
    cursor_shape_label, parse_component_mask, parse_cursor_cfg_text, parse_rgb_hex_to_bgrx,
    write_cursor_components,
};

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
    pub const fn label(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::HighContrast => "high-contrast",
            Self::AccentRing => "accent-ring",
            Self::Minimal => "minimal",
            Self::LargeAccess => "large-access",
        }
    }

    #[must_use]
    pub fn parse_label(s: &str) -> Option<Self> {
        match s {
            "native" | "default" => Some(Self::Native),
            "high-contrast" | "hc" => Some(Self::HighContrast),
            "accent-ring" | "ring" => Some(Self::AccentRing),
            "minimal" | "clean" => Some(Self::Minimal),
            "large-access" | "large" | "a11y" => Some(Self::LargeAccess),
            _ => None,
        }
    }

    #[inline(never)]
    pub fn apply_to_patch(self, p: &mut CursorConfigPatch) {
        p.preset_id = self as u8;
        match self {
            Self::Native => {
                let d = CursorConfigSpec::SYSTEM_NATIVE_DEFAULT;
                (p.size_pct, p.component_mask) = (d.size_pct, d.component_mask);
                (p.fill_bgrx, p.outline_bgrx, p.shadow_bgrx, p.accent_bgrx) =
                    (d.fill_bgrx, d.outline_bgrx, d.shadow_bgrx, d.accent_bgrx);
                (p.idle_hide_ms, p.high_contrast) = (d.idle_hide_ms, false);
                p.field_mask |= CUR_FLD_SIZE_PCT
                    | CUR_FLD_COMPONENTS
                    | CUR_FLD_FILL
                    | CUR_FLD_OUTLINE
                    | CUR_FLD_SHADOW
                    | CUR_FLD_ACCENT
                    | CUR_FLD_IDLE_HIDE_MS
                    | CUR_FLD_HIGH_CONTRAST;
            }
            Self::HighContrast => {
                p.size_pct = 85;
                p.component_mask = CURSOR_COMP_BODY | CURSOR_COMP_OUTLINE | CURSOR_COMP_HOTSPOT_PIP;
                (p.fill_bgrx, p.outline_bgrx, p.accent_bgrx) =
                    (0x00FF_FFFF, 0x0000_0000, 0x0000_E5FF);
                p.high_contrast = true;
                p.field_mask |= CUR_FLD_SIZE_PCT
                    | CUR_FLD_COMPONENTS
                    | CUR_FLD_FILL
                    | CUR_FLD_OUTLINE
                    | CUR_FLD_ACCENT
                    | CUR_FLD_HIGH_CONTRAST;
            }
            Self::AccentRing => {
                p.size_pct = 70;
                p.component_mask = CURSOR_COMP_DEFAULT | CURSOR_COMP_ACCENT_RING;
                (p.fill_bgrx, p.outline_bgrx, p.accent_bgrx) =
                    (0x00F4_F6FA, 0x0005_0810, 0x00F0_C038);
                p.high_contrast = false;
                p.field_mask |= CUR_FLD_SIZE_PCT
                    | CUR_FLD_COMPONENTS
                    | CUR_FLD_FILL
                    | CUR_FLD_OUTLINE
                    | CUR_FLD_ACCENT
                    | CUR_FLD_HIGH_CONTRAST;
            }
            Self::Minimal => {
                p.size_pct = 65;
                p.component_mask = CURSOR_COMP_BODY | CURSOR_COMP_OUTLINE;
                (p.fill_bgrx, p.outline_bgrx) = (0x00EE_F2F8, 0x0010_141C);
                p.high_contrast = false;
                p.field_mask |= CUR_FLD_SIZE_PCT
                    | CUR_FLD_COMPONENTS
                    | CUR_FLD_FILL
                    | CUR_FLD_OUTLINE
                    | CUR_FLD_HIGH_CONTRAST;
            }
            Self::LargeAccess => {
                p.size_pct = 130;
                p.component_mask = CURSOR_COMP_ALL;
                (p.fill_bgrx, p.outline_bgrx, p.accent_bgrx) =
                    (0x00FF_FFFF, 0x0000_0000, 0x0038_C8FF);
                (p.idle_hide_ms, p.high_contrast) = (0, true);
                p.field_mask |= CUR_FLD_SIZE_PCT
                    | CUR_FLD_COMPONENTS
                    | CUR_FLD_FILL
                    | CUR_FLD_OUTLINE
                    | CUR_FLD_ACCENT
                    | CUR_FLD_IDLE_HIDE_MS
                    | CUR_FLD_HIGH_CONTRAST;
            }
        }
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
        let mut ci = 0usize;
        while ci < count {
            let p = &self.layers[slot_for_idx[ci]];
            for &dep in &p.depends_on {
                if dep != 0 {
                    let _ = resolver.add_edge(p.layer_id, dep, ConfigDagEdgeKind::DependsOn);
                }
            }
            for &aft in &p.after_optional {
                if aft != 0 {
                    let _ = resolver.add_edge(p.layer_id, aft, ConfigDagEdgeKind::AfterOptional);
                }
            }
            for &con in &p.conflicts_with {
                if con != 0 {
                    let _ = resolver.add_edge(p.layer_id, con, ConfigDagEdgeKind::ConflictsWith);
                }
            }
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
                match 1u32 << bit {
                    CUR_FLD_SIZE_PCT => out.size_pct = p.size_pct,
                    CUR_FLD_SHAPE => out.shape = p.shape,
                    CUR_FLD_COMPONENTS => out.component_mask = p.component_mask,
                    CUR_FLD_FILL => out.fill_bgrx = p.fill_bgrx,
                    CUR_FLD_OUTLINE => out.outline_bgrx = p.outline_bgrx,
                    CUR_FLD_SHADOW => out.shadow_bgrx = p.shadow_bgrx,
                    CUR_FLD_ACCENT => out.accent_bgrx = p.accent_bgrx,
                    CUR_FLD_SHADOW_ALPHA => out.shadow_alpha = p.shadow_alpha,
                    CUR_FLD_OPACITY => out.opacity = p.opacity,
                    CUR_FLD_HOTSPOT_X => out.hotspot_x_16 = p.hotspot_x_16,
                    CUR_FLD_HOTSPOT_Y => out.hotspot_y_16 = p.hotspot_y_16,
                    CUR_FLD_IDLE_HIDE_MS => {
                        out.idle_hide_ms = p.idle_hide_ms;
                        if p.idle_hide_ms == 0 {
                            out.flags &= !CURSOR_CFG_FLAG_IDLE_HIDE_VIRTUAL;
                        } else {
                            out.flags |= CURSOR_CFG_FLAG_IDLE_HIDE_VIRTUAL;
                        }
                    }
                    CUR_FLD_WAKE_PX => out.wake_threshold_px = p.wake_threshold_px,
                    CUR_FLD_HIGH_CONTRAST => {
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
        pos = write_kv_prefix(dst, pos, "shape", false);
        pos = copy_ascii_at(dst, pos, cursor_shape_label(p.shape));
        pos = copy_ascii_at(dst, pos, "\n");
    }
    if (m & CUR_FLD_COMPONENTS) != 0 {
        pos = write_kv_prefix(dst, pos, "components", false);
        pos = write_cursor_components(p.component_mask, dst, pos);
        pos = copy_ascii_at(dst, pos, "\n");
    }
    for i in 0u8..4 {
        let (bit, key, c) = match i {
            0 => (CUR_FLD_FILL, "fill", p.fill_bgrx),
            1 => (CUR_FLD_OUTLINE, "outline", p.outline_bgrx),
            2 => (CUR_FLD_SHADOW, "shadow", p.shadow_bgrx),
            _ => (CUR_FLD_ACCENT, "accent", p.accent_bgrx),
        };
        if (m & bit) != 0 {
            pos = write_kv_prefix(dst, pos, key, true);
            pos = write_rgb24_hex(dst, pos, bgrx_to_rgb24(c));
            pos = copy_ascii_at(dst, pos, "\n");
        }
    }
    for i in 0u8..7 {
        let (bit, key, v) = match i {
            0 => (CUR_FLD_SIZE_PCT, "size_pct", u64::from(p.size_pct)),
            1 => (
                CUR_FLD_SHADOW_ALPHA,
                "shadow_alpha",
                u64::from(p.shadow_alpha),
            ),
            2 => (CUR_FLD_OPACITY, "opacity", u64::from(p.opacity)),
            3 => (CUR_FLD_HOTSPOT_X, "hotspot_x", u64::from(p.hotspot_x_16)),
            4 => (CUR_FLD_HOTSPOT_Y, "hotspot_y", u64::from(p.hotspot_y_16)),
            5 => (
                CUR_FLD_IDLE_HIDE_MS,
                "idle_hide_ms",
                u64::from(p.idle_hide_ms),
            ),
            _ => (CUR_FLD_WAKE_PX, "wake_px", u64::from(p.wake_threshold_px)),
        };
        if (m & bit) != 0 {
            pos = write_kv_prefix(dst, pos, key, false);
            pos = write_u64_dec(dst, pos, v);
            pos = copy_ascii_at(dst, pos, "\n");
        }
    }
    if (m & CUR_FLD_HIGH_CONTRAST) != 0 {
        pos = write_kv_prefix(dst, pos, "high_contrast", false);
        pos = copy_ascii_at(dst, pos, if p.high_contrast { "true" } else { "false" });
        pos = copy_ascii_at(dst, pos, "\n");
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
