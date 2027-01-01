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
        fill_bgrx: 0x00F4_F6FA,
        outline_bgrx: 0x0005_0810,
        shadow_bgrx: 0x0000_0000,
        accent_bgrx: 0x00E8_9A3C,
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
        fill_bgrx: 0x00F4_F6FA,
        outline_bgrx: 0x0005_0810,
        accent_bgrx: 0x00E8_9A3C,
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
