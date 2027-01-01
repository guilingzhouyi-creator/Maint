//! Virtual Mouse Cursor Component & Appearance Configuration ABI (`os-abi::cursor_config`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, `0` heap, `0 B` `.data` all-zero `.bss` compatible).
//!
//! Defines:
//! - [`CursorConfigSpec`] (`64 B`, CRC32C-sealed): default `-30%` size (`size_pct = 70`),
//!   component visibility mask (body/outline/shadow/accent ring/hotspot pip), theme palette,
//!   and virtual-mouse-only idle auto-hide policy (`idle_hide_ms = 4000`, `wake_threshold_px = 2`).
//! - [`CursorRuntimeSyncSlot`] (`64 B`, Domain B `7488..7552`, `+0 B` RAM): lock-free Seqlock
//!   syncing GUI pointer gating, HSM packed states, and active cursor geometry/colors to Ring 0
//!   and isolated `GPUDRV.ELF` / `INPUTDRV.ELF`.

use core::sync::atomic::{AtomicU32, Ordering, fence};

use crate::codec::crc32c_abi;
use crate::constants::{ABI_VERSION, KERN_CONSOLE_SHM_CURSOR_SYNC_OFF};
use crate::error::KernelErrorCode;

/// Magic identifying a CRC32C-sealed [`CursorConfigSpec`] (`"CUR1"`).
pub const ABI_CURSOR_CONFIG_MAGIC: u32 = u32::from_le_bytes(*b"CUR1");

/// Persistent storage object IDs for cursor config layers (`user`, `theme`, `site`, `policy`).
pub const CURSOR_CONFIG_USER_OBJ_ID: u64 = 0x0001_0020;
pub const CURSOR_CONFIG_THEME_OBJ_ID: u64 = 0x0001_0021;
pub const CURSOR_CONFIG_SITE_OBJ_ID: u64 = 0x0001_0022;
pub const CURSOR_CONFIG_POLICY_OBJ_ID: u64 = 0x0001_0023;

/// Default virtual mouse size percentage (`70%` = exact `-30%` reduction from legacy `100%`).
pub const CURSOR_SIZE_PCT_DEFAULT: u16 = 70;
pub const CURSOR_SIZE_PCT_MIN: u16 = 40;
pub const CURSOR_SIZE_PCT_MAX: u16 = 200;

/// Default virtual-mouse-only idle auto-hide timeout (`4000 ms`, `0` = disabled).
pub const CURSOR_IDLE_HIDE_DEFAULT_MS: u32 = 4_000;
pub const CURSOR_IDLE_HIDE_MIN_MS: u32 = 500;
pub const CURSOR_IDLE_HIDE_MAX_MS: u32 = 60_000;
pub const CURSOR_WAKE_THRESHOLD_DEFAULT_PX: u8 = 2;
pub const CURSOR_WAKE_THRESHOLD_MAX_PX: u8 = 16;

/// Virtual cursor shape selector.
pub const CURSOR_SHAPE_ARROW: u8 = 0;
pub const CURSOR_SHAPE_IBEAM: u8 = 1;
pub const CURSOR_SHAPE_HAND: u8 = 2;
pub const CURSOR_SHAPE_CROSSHAIR: u8 = 3;
pub const CURSOR_SHAPE_WAIT: u8 = 4;
pub const CURSOR_SHAPE_MAX: u8 = 4;

/// Composable visual component mask bits (`CursorConfigSpec::component_mask`).
pub const CURSOR_COMP_BODY: u16 = 1 << 0;
pub const CURSOR_COMP_OUTLINE: u16 = 1 << 1;
pub const CURSOR_COMP_SHADOW: u16 = 1 << 2;
pub const CURSOR_COMP_ACCENT_RING: u16 = 1 << 3;
pub const CURSOR_COMP_HOTSPOT_PIP: u16 = 1 << 4;
pub const CURSOR_COMP_DEFAULT: u16 = CURSOR_COMP_BODY | CURSOR_COMP_OUTLINE | CURSOR_COMP_SHADOW;
pub const CURSOR_COMP_ALL: u16 = CURSOR_COMP_BODY
    | CURSOR_COMP_OUTLINE
    | CURSOR_COMP_SHADOW
    | CURSOR_COMP_ACCENT_RING
    | CURSOR_COMP_HOTSPOT_PIP;

/// Behavior flags inside `CursorConfigSpec::flags`.
pub const CURSOR_CFG_FLAG_IDLE_HIDE_VIRTUAL: u16 = 1 << 0;
pub const CURSOR_CFG_FLAG_HIGH_CONTRAST: u16 = 1 << 1;
pub const CURSOR_CFG_FLAG_DEFAULT: u16 = CURSOR_CFG_FLAG_IDLE_HIDE_VIRTUAL;

/// Runtime gate bits inside `CursorRuntimeSyncSlot::gate_flags`.
/// Strictly `1` ONLY while `SessionPresentationHsm` is inside `GuiRing2` (and not `TrustedTcbOverlay`).
pub const CURSOR_GATE_GUI_POINTER_ACTIVE: u32 = 1 << 0;
/// `1` when virtual-mouse-only idle auto-hide is enabled.
pub const CURSOR_GATE_VIRTUAL_IDLE_HIDE: u32 = 1 << 1;
/// `1` when high-contrast outline emphasis is active.
pub const CURSOR_GATE_HIGH_CONTRAST: u32 = 1 << 2;
/// `1` when interactive viewport scroll-wheel forwarding is permitted (`GuiRing2 | FullscreenConsole`
/// and no Layer 2 TCB modal); strictly decoupled from `CURSOR_GATE_GUI_POINTER_ACTIVE`.
pub const CURSOR_GATE_VIEWPORT_SCROLL_ACTIVE: u32 = 1 << 3;
/// `1` when Domain 4 `CursorLifecycleHsm` allows Tier 6 cursor visibility (strictly `0` in fullscreen console).
pub const CURSOR_GATE_CURSOR_PLANE_VISIBLE: u32 = 1 << 4;

/// Ring 0 live cursor telemetry status bits (`CursorRuntimeSyncSlot::r0_cursor_status`).
pub const CURSOR_R0_STATUS_VISIBLE: u32 = 1 << 0;
pub const CURSOR_R0_STATUS_IDLE_HIDDEN: u32 = 1 << 1;
pub const CURSOR_R0_STATUS_HW_CURSOR: u32 = 1 << 2;
pub const CURSOR_R0_STATUS_GUI_GATE: u32 = 1 << 3;

/// Provenance of the active cursor configuration.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CursorConfigProvenance {
    #[default]
    SystemNative = 0,
    ConfigFileApplied = 1,
    DagMerged = 2,
    NativeFallbackOnError = 3,
    PolicyLocked = 4,
}

impl CursorConfigProvenance {
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::ConfigFileApplied,
            2 => Self::DagMerged,
            3 => Self::NativeFallbackOnError,
            4 => Self::PolicyLocked,
            _ => Self::SystemNative,
        }
    }

    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::SystemNative => "native-default",
            Self::ConfigFileApplied => "config-file",
            Self::DagMerged => "dag-merged",
            Self::NativeFallbackOnError => "native-fallback",
            Self::PolicyLocked => "policy-locked",
        }
    }
}

/// Exact 64-byte CRC32C-sealed Virtual Mouse Cursor Configuration (`0` heap, `.bss`-safe).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorConfigSpec {
    pub magic: u32,
    pub abi_version: u16,
    pub config_epoch: u16,
    pub size_pct: u16,
    pub component_mask: u16,
    pub flags: u16,
    pub shape: u8,
    pub wake_threshold_px: u8,
    pub fill_bgrx: u32,
    pub outline_bgrx: u32,
    pub shadow_bgrx: u32,
    pub accent_bgrx: u32,
    pub idle_hide_ms: u32,
    pub shadow_alpha: u8,
    pub opacity: u8,
    pub hotspot_x_16: u8,
    pub hotspot_y_16: u8,
    pub provenance: u8,
    pub preset_id: u8,
    pub conflict_count: u16,
    pub active_layers: u8,
    pub reserved0: [u8; 15],
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<CursorConfigSpec>() == 64);
    assert!(core::mem::align_of::<CursorConfigSpec>() == 8);
    assert!(core::mem::offset_of!(CursorConfigSpec, crc32c) == 60);
};

impl Default for CursorConfigSpec {
    fn default() -> Self {
        Self::SYSTEM_NATIVE_DEFAULT
    }
}

const fn put_u16(b: &mut [u8; 60], off: usize, v: u16) {
    let x = v.to_le_bytes();
    b[off] = x[0];
    b[off + 1] = x[1];
}

const fn put_u32(b: &mut [u8; 60], off: usize, v: u32) {
    let x = v.to_le_bytes();
    b[off] = x[0];
    b[off + 1] = x[1];
    b[off + 2] = x[2];
    b[off + 3] = x[3];
}

impl CursorConfigSpec {
    /// All-zero `.bss` sentinel (`0 B` ELF `.data`).
    pub const ZERO: Self = Self {
        magic: 0,
        abi_version: 0,
        config_epoch: 0,
        size_pct: 0,
        component_mask: 0,
        flags: 0,
        shape: 0,
        wake_threshold_px: 0,
        fill_bgrx: 0,
        outline_bgrx: 0,
        shadow_bgrx: 0,
        accent_bgrx: 0,
        idle_hide_ms: 0,
        shadow_alpha: 0,
        opacity: 0,
        hotspot_x_16: 0,
        hotspot_y_16: 0,
        provenance: 0,
        preset_id: 0,
        conflict_count: 0,
        active_layers: 0,
        reserved0: [0; 15],
        crc32c: 0,
    };

    /// Native system default (`size_pct = 70` = `-30%`, `idle_hide_ms = 4000`, body+outline+shadow).
    pub const SYSTEM_NATIVE_UNSEALED: Self = Self {
        magic: ABI_CURSOR_CONFIG_MAGIC,
        abi_version: ABI_VERSION,
        config_epoch: 1,
        size_pct: CURSOR_SIZE_PCT_DEFAULT,
        component_mask: CURSOR_COMP_DEFAULT,
        flags: CURSOR_CFG_FLAG_DEFAULT,
        shape: CURSOR_SHAPE_ARROW,
        wake_threshold_px: CURSOR_WAKE_THRESHOLD_DEFAULT_PX,
        fill_bgrx: crate::color_abi::CURSOR_DEFAULT_FILL_RGB,
        outline_bgrx: crate::color_abi::CURSOR_DEFAULT_OUTLINE_RGB,
        shadow_bgrx: crate::color_abi::CURSOR_DEFAULT_SHADOW_RGB,
        accent_bgrx: crate::color_abi::CURSOR_DEFAULT_ACCENT_RGB,
        idle_hide_ms: CURSOR_IDLE_HIDE_DEFAULT_MS,
        shadow_alpha: 108,
        opacity: 255,
        hotspot_x_16: 1,
        hotspot_y_16: 1,
        provenance: CursorConfigProvenance::SystemNative as u8,
        preset_id: 0,
        conflict_count: 0,
        active_layers: 1,
        reserved0: [0; 15],
        crc32c: 0,
    };

    pub const SYSTEM_NATIVE_DEFAULT: Self = {
        let mut s = Self::SYSTEM_NATIVE_UNSEALED;
        let bytes = s.encode_prefix_const();
        s.crc32c = crate::codec::crc32c_const(&bytes);
        s
    };

    #[inline]
    #[must_use]
    pub const fn idle_hide_enabled(&self) -> bool {
        (self.flags & CURSOR_CFG_FLAG_IDLE_HIDE_VIRTUAL) != 0
            && self.idle_hide_ms >= CURSOR_IDLE_HIDE_MIN_MS
    }

    /// Normalize out-of-range fields safely and ensure body or outline stays visible.
    #[must_use]
    pub const fn normalized(mut self) -> Self {
        self.magic = ABI_CURSOR_CONFIG_MAGIC;
        self.abi_version = ABI_VERSION;
        if self.config_epoch == 0 {
            self.config_epoch = 1;
        }
        if self.size_pct == 0 {
            self.size_pct = CURSOR_SIZE_PCT_DEFAULT;
        } else if self.size_pct < CURSOR_SIZE_PCT_MIN {
            self.size_pct = CURSOR_SIZE_PCT_MIN;
        } else if self.size_pct > CURSOR_SIZE_PCT_MAX {
            self.size_pct = CURSOR_SIZE_PCT_MAX;
        }
        self.component_mask &= CURSOR_COMP_ALL;
        if (self.component_mask & (CURSOR_COMP_BODY | CURSOR_COMP_OUTLINE)) == 0 {
            self.component_mask |= CURSOR_COMP_BODY | CURSOR_COMP_OUTLINE;
        }
        self.flags &= CURSOR_CFG_FLAG_IDLE_HIDE_VIRTUAL | CURSOR_CFG_FLAG_HIGH_CONTRAST;
        if self.shape > CURSOR_SHAPE_MAX {
            self.shape = CURSOR_SHAPE_ARROW;
        }
        if self.wake_threshold_px == 0 {
            self.wake_threshold_px = CURSOR_WAKE_THRESHOLD_DEFAULT_PX;
        } else if self.wake_threshold_px > CURSOR_WAKE_THRESHOLD_MAX_PX {
            self.wake_threshold_px = CURSOR_WAKE_THRESHOLD_MAX_PX;
        }
        self.fill_bgrx &= 0x00FF_FFFF;
        self.outline_bgrx &= 0x00FF_FFFF;
        self.shadow_bgrx &= 0x00FF_FFFF;
        self.accent_bgrx &= 0x00FF_FFFF;
        if self.idle_hide_ms > 0 && self.idle_hide_ms < CURSOR_IDLE_HIDE_MIN_MS {
            self.idle_hide_ms = CURSOR_IDLE_HIDE_MIN_MS;
        } else if self.idle_hide_ms > CURSOR_IDLE_HIDE_MAX_MS {
            self.idle_hide_ms = CURSOR_IDLE_HIDE_MAX_MS;
        }
        if self.idle_hide_ms == 0 {
            self.flags &= !CURSOR_CFG_FLAG_IDLE_HIDE_VIRTUAL;
        }
        if self.opacity < 64 {
            self.opacity = 64;
        }
        if self.hotspot_x_16 > 15 {
            self.hotspot_x_16 = 1;
        }
        if self.hotspot_y_16 > 15 {
            self.hotspot_y_16 = 1;
        }
        self.reserved0 = [0; 15];
        self
    }

    #[must_use]
    pub const fn encode_prefix_const(&self) -> [u8; 60] {
        let mut b = [0u8; 60];
        put_u32(&mut b, 0, self.magic);
        put_u16(&mut b, 4, self.abi_version);
        put_u16(&mut b, 6, self.config_epoch);
        put_u16(&mut b, 8, self.size_pct);
        put_u16(&mut b, 10, self.component_mask);
        put_u16(&mut b, 12, self.flags);
        b[14] = self.shape;
        b[15] = self.wake_threshold_px;
        put_u32(&mut b, 16, self.fill_bgrx);
        put_u32(&mut b, 20, self.outline_bgrx);
        put_u32(&mut b, 24, self.shadow_bgrx);
        put_u32(&mut b, 28, self.accent_bgrx);
        put_u32(&mut b, 32, self.idle_hide_ms);
        b[36] = self.shadow_alpha;
        b[37] = self.opacity;
        b[38] = self.hotspot_x_16;
        b[39] = self.hotspot_y_16;
        b[40] = self.provenance;
        b[41] = self.preset_id;
        put_u16(&mut b, 42, self.conflict_count);
        b[44] = self.active_layers;
        b
    }

    pub fn seal_in_place(&mut self) {
        *self = self.normalized();
        let prefix = self.encode_prefix_const();
        self.crc32c = crc32c_abi(&prefix);
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_CURSOR_CONFIG_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if !(CURSOR_SIZE_PCT_MIN..=CURSOR_SIZE_PCT_MAX).contains(&self.size_pct) {
            return Err(KernelErrorCode::InvalidField);
        }
        let prefix = self.encode_prefix_const();
        if crc32c_abi(&prefix) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// Snapshot decoded tear-free from [`CursorRuntimeSyncSlot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorRuntimeSnapshot {
    pub config_epoch: u32,
    pub gate_flags: u32,
    pub eff_w: u8,
    pub eff_h: u8,
    pub eff_hot_x: u8,
    pub eff_hot_y: u8,
    pub size_pct: u16,
    pub component_mask: u16,
    pub shape: u8,
    pub wake_threshold_px: u8,
    pub shadow_alpha: u8,
    pub opacity: u8,
    pub hotspot_x_16: u8,
    pub hotspot_y_16: u8,
    pub idle_hide_ms: u32,
    pub fill_bgrx: u32,
    pub outline_bgrx: u32,
    pub accent_bgrx: u32,
    pub hsm_packed_states: u32,
    pub r0_cursor_status: u32,
    pub r0_idle_hides: u32,
    pub r0_pointer_quiesced_drops: u32,
}

impl CursorRuntimeSnapshot {
    pub const NATIVE_NON_GUI: Self = Self {
        config_epoch: 1,
        gate_flags: CURSOR_GATE_VIRTUAL_IDLE_HIDE,
        eff_w: 22,
        eff_h: 28,
        eff_hot_x: 1,
        eff_hot_y: 1,
        size_pct: CURSOR_SIZE_PCT_DEFAULT,
        component_mask: CURSOR_COMP_DEFAULT,
        shape: CURSOR_SHAPE_ARROW,
        wake_threshold_px: CURSOR_WAKE_THRESHOLD_DEFAULT_PX,
        shadow_alpha: 108,
        opacity: 255,
        hotspot_x_16: 1,
        hotspot_y_16: 1,
        idle_hide_ms: CURSOR_IDLE_HIDE_DEFAULT_MS,
        fill_bgrx: crate::color_abi::CURSOR_DEFAULT_FILL_RGB,
        outline_bgrx: crate::color_abi::CURSOR_DEFAULT_OUTLINE_RGB,
        accent_bgrx: crate::color_abi::CURSOR_DEFAULT_ACCENT_RGB,
        hsm_packed_states: 0,
        r0_cursor_status: 0,
        r0_idle_hides: 0,
        r0_pointer_quiesced_drops: 0,
    };

    #[inline(always)]
    #[must_use]
    pub const fn gui_pointer_active(&self) -> bool {
        (self.gate_flags & CURSOR_GATE_GUI_POINTER_ACTIVE) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn virtual_idle_hide_enabled(&self) -> bool {
        (self.gate_flags & CURSOR_GATE_VIRTUAL_IDLE_HIDE) != 0
            && self.idle_hide_ms >= CURSOR_IDLE_HIDE_MIN_MS
    }
}

/// Lock-free 64-byte Ring 1 -> Ring 0 Domain B sync slot (`offset 7488..7552`, `+0 B` RAM).
///
/// Words `+16..+40` (`config_epoch..=accent_bgrx`) match `GPUPORTAL_OFF_CURSOR_SPEC` 1:1 so
/// Ring 0 mirrors cursor appearance to `GPUDRV.ELF` via a direct 6-word copy.
#[repr(C, align(64))]
pub struct CursorRuntimeSyncSlot {
    pub seq: AtomicU32,
    pub gate_flags: AtomicU32,
    pub eff_dims_pack: AtomicU32,
    pub idle_wake_pack: AtomicU32,
    pub config_epoch: AtomicU32,
    pub geom_pack: AtomicU32,
    pub style_pack: AtomicU32,
    pub fill_bgrx: AtomicU32,
    pub outline_bgrx: AtomicU32,
    pub accent_bgrx: AtomicU32,
    pub hsm_packed_states: AtomicU32,
    pub r0_cursor_status: AtomicU32,
    pub r0_idle_hides: AtomicU32,
    pub r0_pointer_quiesced_drops: AtomicU32,
    pub reserved: [AtomicU32; 2],
}

const _: () = {
    assert!(core::mem::size_of::<CursorRuntimeSyncSlot>() == 64);
    assert!(core::mem::align_of::<CursorRuntimeSyncSlot>() == 64);
    assert!(core::mem::offset_of!(CursorRuntimeSyncSlot, config_epoch) == 16);
    assert!(core::mem::offset_of!(CursorRuntimeSyncSlot, accent_bgrx) == 36);
    assert!(KERN_CONSOLE_SHM_CURSOR_SYNC_OFF == 7_488);
    assert!(KERN_CONSOLE_SHM_CURSOR_SYNC_OFF + 64 <= 7_552);
};

impl CursorRuntimeSyncSlot {
    /// Byte offset of the 6 contiguous `u32` GPU cursor spec words matching `GPUPORTAL_OFF_CURSOR_SPEC`.
    pub const GPU_SPEC_WORDS_OFF: usize = 16;

    #[inline(always)]
    #[must_use]
    pub fn gui_pointer_active_fast(&self) -> bool {
        (self.gate_flags.load(Ordering::Acquire) & CURSOR_GATE_GUI_POINTER_ACTIVE) != 0
    }

    #[inline(always)]
    #[must_use]
    pub fn viewport_scroll_active_fast(&self) -> bool {
        (self.gate_flags.load(Ordering::Acquire) & CURSOR_GATE_VIEWPORT_SCROLL_ACTIVE) != 0
    }

    pub fn publish_from_spec(
        &self,
        spec: &CursorConfigSpec,
        base_scale: u16,
        gui_pointer_active: bool,
        hsm_packed_states: u32,
    ) {
        self.publish_from_spec_with_scroll(
            spec,
            base_scale,
            gui_pointer_active,
            gui_pointer_active,
            gui_pointer_active,
            hsm_packed_states,
        );
    }

    pub fn publish_from_spec_with_scroll(
        &self,
        spec: &CursorConfigSpec,
        base_scale: u16,
        gui_pointer_active: bool,
        viewport_scroll_active: bool,
        cursor_plane_visible: bool,
        hsm_packed_states: u32,
    ) {
        let cur = self.seq.load(Ordering::Relaxed);
        let odd = (cur & !1u32).wrapping_add(1);
        self.seq.store(odd, Ordering::Release);
        let mut gate = 0u32;
        if gui_pointer_active {
            gate |= CURSOR_GATE_GUI_POINTER_ACTIVE;
        }
        if viewport_scroll_active {
            gate |= CURSOR_GATE_VIEWPORT_SCROLL_ACTIVE;
        }
        if cursor_plane_visible && gui_pointer_active {
            gate |= CURSOR_GATE_CURSOR_PLANE_VISIBLE;
        }
        if spec.idle_hide_enabled() {
            gate |= CURSOR_GATE_VIRTUAL_IDLE_HIDE;
        }
        if (spec.flags & CURSOR_CFG_FLAG_HIGH_CONTRAST) != 0 {
            gate |= CURSOR_GATE_HIGH_CONTRAST;
        }
        let (ew, eh, ehx, ehy) = super::cursor_plane::cursor_effective_dims(
            base_scale,
            spec.size_pct,
            spec.hotspot_x_16,
            spec.hotspot_y_16,
        );
        let eff_pack = u32::from(ew as u8)
            | (u32::from(eh as u8) << 8)
            | (u32::from(ehx as u8) << 16)
            | (u32::from(ehy as u8) << 24);
        let idle_ms_u16 = spec.idle_hide_ms.min(CURSOR_IDLE_HIDE_MAX_MS) as u16;
        let idle_wake = u32::from(idle_ms_u16)
            | (u32::from(
                spec.wake_threshold_px
                    .clamp(1, CURSOR_WAKE_THRESHOLD_MAX_PX),
            ) << 16);
        let hot_xy = (spec.hotspot_x_16 & 0x0F) | ((spec.hotspot_y_16 & 0x0F) << 4);
        self.gate_flags.store(gate, Ordering::Relaxed);
        self.eff_dims_pack.store(eff_pack, Ordering::Relaxed);
        self.idle_wake_pack.store(idle_wake, Ordering::Relaxed);
        self.config_epoch
            .store(u32::from(spec.config_epoch.max(1)), Ordering::Relaxed);
        self.geom_pack.store(
            u32::from(spec.size_pct) | (u32::from(spec.component_mask) << 16),
            Ordering::Relaxed,
        );
        self.style_pack.store(
            u32::from(spec.shape)
                | (u32::from(spec.shadow_alpha) << 8)
                | (u32::from(spec.opacity) << 16)
                | (u32::from(hot_xy) << 24),
            Ordering::Relaxed,
        );
        self.fill_bgrx.store(spec.fill_bgrx, Ordering::Relaxed);
        self.outline_bgrx
            .store(spec.outline_bgrx, Ordering::Relaxed);
        self.accent_bgrx.store(spec.accent_bgrx, Ordering::Relaxed);
        self.hsm_packed_states
            .store(hsm_packed_states, Ordering::Relaxed);
        fence(Ordering::Release);
        self.seq.store(odd.wrapping_add(1), Ordering::Release);
    }

    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub fn read_consistent(&self) -> CursorRuntimeSnapshot {
        let s1 = self.seq.load(Ordering::Acquire);
        if s1 == 0 || (s1 & 1) != 0 {
            return CursorRuntimeSnapshot::NATIVE_NON_GUI;
        }
        let eff = self.eff_dims_pack.load(Ordering::Relaxed);
        let iw = self.idle_wake_pack.load(Ordering::Relaxed);
        let gp = self.geom_pack.load(Ordering::Relaxed);
        let sp = self.style_pack.load(Ordering::Relaxed);
        let hot_xy = (sp >> 24) as u8;
        let snap = CursorRuntimeSnapshot {
            config_epoch: self.config_epoch.load(Ordering::Relaxed),
            gate_flags: self.gate_flags.load(Ordering::Relaxed),
            eff_w: eff as u8,
            eff_h: (eff >> 8) as u8,
            eff_hot_x: (eff >> 16) as u8,
            eff_hot_y: (eff >> 24) as u8,
            size_pct: gp as u16,
            component_mask: (gp >> 16) as u16,
            shape: sp as u8,
            wake_threshold_px: ((iw >> 16) as u8).max(1),
            shadow_alpha: (sp >> 8) as u8,
            opacity: (sp >> 16) as u8,
            hotspot_x_16: hot_xy & 0x0F,
            hotspot_y_16: (hot_xy >> 4) & 0x0F,
            idle_hide_ms: iw & 0xFFFF,
            fill_bgrx: self.fill_bgrx.load(Ordering::Relaxed),
            outline_bgrx: self.outline_bgrx.load(Ordering::Relaxed),
            accent_bgrx: self.accent_bgrx.load(Ordering::Relaxed),
            hsm_packed_states: self.hsm_packed_states.load(Ordering::Relaxed),
            r0_cursor_status: self.r0_cursor_status.load(Ordering::Relaxed),
            r0_idle_hides: self.r0_idle_hides.load(Ordering::Relaxed),
            r0_pointer_quiesced_drops: self.r0_pointer_quiesced_drops.load(Ordering::Relaxed),
        };
        fence(Ordering::Acquire);
        if s1 == self.seq.load(Ordering::Acquire) {
            snap
        } else {
            CursorRuntimeSnapshot::NATIVE_NON_GUI
        }
    }
}

// ── Consolidated Submodule: `display_scale_spec` ─────────────────────────────────────
/// Unified Wayland-style fractional DPR (`dpr_x120`) and aspect-ratio geometry specification
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero FPU).
///
/// Coordinates desktop chrome, taskbar, quick menu, window borders, pointer sprites, and
/// terminal glyph cells under ONE consistent scale across 720p, 1080p, 1200p, 1440p, 1600p,
/// 21:9 ultrawide, and 4K displays.
pub mod display_scale_spec {
    /// Standard display aspect-ratio bucket derived strictly from physical `(width, height)`.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum AspectClass {
        Standard4x3 = 0,
        TallWide16x10 = 1,
        #[default]
        Widescreen16x9 = 2,
        UltraWide21x9 = 3,
    }

    impl AspectClass {
        /// Classify physical `(width, height)` with pure integer cross-multiplication (0 FPU).
        #[inline]
        #[must_use]
        pub const fn from_dims(width: u16, height: u16) -> Self {
            let w = (width as u32) * 10;
            let h = if height == 0 { 1 } else { height as u32 };
            if w >= h * 20 {
                Self::UltraWide21x9
            } else if w >= h * 17 {
                Self::Widescreen16x9
            } else if w >= h * 15 {
                Self::TallWide16x10
            } else {
                Self::Standard4x3
            }
        }
    }

    /// Canonical fractional scale factors in 1/120 units (Wayland `wp_fractional_scale_v1` units).
    pub const DPR_X120_100: u16 = 120;
    pub const DPR_X120_125: u16 = 150;
    pub const DPR_X120_150: u16 = 180;
    pub const DPR_X120_200: u16 = 240;
    pub const DPR_X120_300: u16 = 360;

    /// Unified display scaling specification shared by Ring 1 compositor and Ring 2 clients.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DisplayScaleSpec {
        pub phys_w: u16,
        pub phys_h: u16,
        /// Fractional scale factor in 1/120 units (`120` = 1.0x, `150` = 1.25x, `180` = 1.5x, `240` = 2.0x).
        pub dpr_x120: u16,
        pub aspect_class: AspectClass,
    }

    impl Default for DisplayScaleSpec {
        fn default() -> Self {
            Self::from_resolution(1280, 720, 0)
        }
    }

    impl DisplayScaleSpec {
        pub const ZERO: Self = Self {
            phys_w: 0,
            phys_h: 0,
            dpr_x120: DPR_X120_100,
            aspect_class: AspectClass::Widescreen16x9,
        };

        /// Derive unified `DisplayScaleSpec` from physical resolution and optional explicit percent (`ui_scale_x100`).
        #[inline]
        #[must_use]
        pub const fn from_resolution(phys_w: u16, phys_h: u16, ui_scale_x100: u16) -> Self {
            let w = if phys_w < 320 { 320 } else { phys_w };
            let h = if phys_h < 240 { 240 } else { phys_h };
            let dpr_x120 = if ui_scale_x100 != 0 {
                let clamped = if ui_scale_x100 < 75 {
                    75
                } else if ui_scale_x100 > 300 {
                    300
                } else {
                    ui_scale_x100
                };
                (((clamped as u32) * 120 + 50) / 100) as u16
            } else if w >= 3400 || h >= 1900 {
                DPR_X120_200
            } else if w >= 2400 || h >= 1350 {
                DPR_X120_150
            } else if w >= 1600 || h >= 960 {
                DPR_X120_125
            } else {
                DPR_X120_100
            };
            Self {
                phys_w: w,
                phys_h: h,
                dpr_x120,
                aspect_class: AspectClass::from_dims(w, h),
            }
        }

        /// Scale a logical pixel metric by `dpr_x120` with nearest-pixel rounding (`0` FPU).
        #[inline]
        #[must_use]
        pub const fn scale_px(self, logical_px: u16) -> u16 {
            scale_px_120(logical_px, self.dpr_x120)
        }

        /// Effective discrete glyph scale (`2`=1.0x `8x16`, `3`=1.5x `12x24`, `4`=2.0x `16x32`, `6`=3.0x `24x48`).
        #[inline]
        #[must_use]
        pub const fn console_scale_x2(self) -> u8 {
            if self.dpr_x120 >= 300 {
                6
            } else if self.dpr_x120 >= 210 {
                4
            } else if self.dpr_x120 >= 145 {
                3
            } else {
                2
            }
        }

        /// Aspect-aware upper bound on default windowed app width so 21:9 ultrawides keep readable column proportions.
        #[inline]
        #[must_use]
        pub const fn clamp_window_width(self, proposed_w: u16, work_h: u16) -> u16 {
            if matches!(self.aspect_class, AspectClass::UltraWide21x9) {
                let max_w = (((work_h as u32) * 18) / 10) as u16;
                if proposed_w > max_w && max_w >= 640 {
                    return max_w;
                }
            }
            proposed_w
        }
    }

    /// Convert a logical pixel dimension to physical pixels using `dpr_x120` (`120` = 1.0x).
    #[inline]
    #[must_use]
    pub const fn scale_px_120(logical_px: u16, dpr_x120: u16) -> u16 {
        let dpr = if dpr_x120 < 60 { 120 } else { dpr_x120 };
        let v = ((logical_px as u32) * (dpr as u32) + 60) / 120;
        if v > u16::MAX as u32 {
            u16::MAX
        } else {
            v as u16
        }
    }
}

#[doc(hidden)]
pub(crate) mod root_exports {
    pub use super::super::color_abi::{
        CLIENT_COLOR_COUNT, ClientColorResolver, ClientColorSlot, ClientPalette,
        ColorIsolationContract, ConsoleThemePreset, MIN_FG_BG_CONTRAST, PAL_BG, PAL_CONTEXT_FG,
        PAL_CURSOR, PAL_ELAPSED_FG, PAL_FG, PAL_GHOST_PREDICT, PAL_LIST_FG, PAL_LIST_SEL_BG,
        PAL_OS_BADGE, PAL_PATH_FG, PAL_PROMPT_ERR, PAL_PROMPT_OK, PAL_SELECTION_BG,
        PAL_TOK_COMMAND, PAL_TOK_DURATION, PAL_TOK_ERROR, PAL_TOK_MUTED, PAL_TOK_NUMBER,
        PAL_TOK_PARAM, PAL_TOK_STRING, PAL_TOK_TYPE, TRUSTED_COLOR_BASE, TRUSTED_COLOR_COUNT,
        TRUSTED_COLOR_MIN_DELTA, TrustedColorSlot, TrustedPalette, dim_pixel_half,
        rgb_manhattan_distance, sanitize_display_byte,
    };
    pub use super::super::compositor_abi::{
        CONSOLE_PORTAL_FLAG_ALL, CONSOLE_PORTAL_FLAG_BAND_STAGING,
        CONSOLE_PORTAL_FLAG_DESKTOP_SHELL, CONSOLE_PORTAL_FLAG_DEV_MODE,
        CONSOLE_PORTAL_FLAG_FONT_ATLAS_RO, CONSOLE_PORTAL_FLAG_HAS_GOP,
        CONSOLE_PORTAL_FLAG_INTERACTIVE, CONSOLE_PORTAL_FLAG_SELFCHECK,
        CONSOLE_PORTAL_FLAG_WINDOWED, CompositorZTier, ConsoleShmPortalHeader, INIT_USER_FLAG_ALL,
        INIT_USER_FLAG_INTERACTIVE, INIT_USER_FLAG_SELFCHECK, InitUserProcessDesc,
        SURFACE_CAP_TRUSTED_OVERLAY, SURFACE_LAYER_FLAG_ALL,
        SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE, SURFACE_LAYER_FLAG_TRUSTED_OVERLAY,
        SurfaceLayerDesc,
    };
    pub use super::super::display_abi::{
        BootFramebufferDesc, DirtyRect, DisplaySurfaceGrant, PackedCell, PackedGridBandParams,
        RasterGridParams, ScrollbarMetrics, SurfaceCommitReq, encode_pixel,
    };
    pub use super::super::display_scale::{
        AspectClass, CANVAS_RATIO_DEFAULT_PERMILLE, CANVAS_RATIO_MIN_PERMILLE, ConsoleCellMetrics,
        DPR_X120_100, DPR_X120_125, DPR_X120_150, DPR_X120_200, DPR_X120_300,
        DesktopBottomBarZones, DesktopViewportLayout, DisplayScaleMetrics, DisplayScaleSpec,
        QUICK_MENU_ITEM_COUNT_SSOT, WINDOW_HEIGHT_DEFAULT_PERMILLE, WINDOW_RATIO_MIN_PERMILLE,
        WINDOW_WIDTH_DEFAULT_PERMILLE, safe_band_height_px, scale_px_120,
    };
    pub use super::super::focus_lease::FocusLeaseTable;
    pub use super::super::stream_abi::{
        RenderFrameBudget, RenderWatchdogAction, RenderWatchdogState, STREAM_CHUNK_MAX_BYTES,
        STREAM_FLAG_ALL, STREAM_FLAG_BACKPRESSURE_DROPPED, STREAM_FLAG_EOF, STREAM_FLAG_FIRST,
        STREAM_FLAG_PAGE_SCOPED, STREAM_FLAG_RECOVERED, STREAM_FLAG_RERENDER_EPOCH,
        STREAM_RING_DEFAULT_SLOTS, StreamBackpressureMode, StreamChunkHeader, StreamOriginBadge,
        StreamRenderHeartbeat,
    };
    pub use super::super::swapchain_abi::{
        FONT_SHARED_ATLAS_BYTES, FONT_SHARED_ATLAS_MAGIC, FONT_SHARED_DESC_BYTES,
        FONT_SHARED_GLYPH_COUNT, FONT_SHARED_HEADER_BYTES, FONT_SHARED_MASKS_OFF,
        FONT_SHARED_MAX_MASK_BYTES, SWAPCHAIN_MAX_SINGLE_BUF_BYTES, SWAPCHAIN_MIN_RESERVE_PAGES,
        ShadowAllocDecision, ShadowRebalanceAction, ShadowSwapchainPolicy, SharedGlyphAtlasHeader,
        SharedGlyphAtlasRef, SharedGlyphSlotDesc, write_shared_glyph_atlas,
    };
    pub use super::super::ui_contract::{
        UiActionIntent, UiActionSource, UiComponentState, UiFreshnessState, UiLayoutEpoch, UiNodeId,
    };
}
