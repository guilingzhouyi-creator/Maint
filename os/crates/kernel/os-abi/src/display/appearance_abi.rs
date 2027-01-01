//! Zero-heap, zero-padding data-driven Surface Appearance, Compositor Capability &
//! Provenance ABI (`#![no_std]`, `#![forbid(unsafe_code)]`, `.bss`-safe).

use crate::error::KernelErrorCode;

/// Compositor capability bits advertised by Ring 1 (`OSCFG1` & Domain C2 `ClientControlMailbox`).
pub const COMP_CAP_BAND_STAGING: u32 = 1 << 0;
pub const COMP_CAP_INTRA_WINDOW_ALPHA: u32 = 1 << 1;
pub const COMP_CAP_CROSS_WINDOW_BACKDROP: u32 = 1 << 2;
pub const COMP_CAP_ROUNDED_CORNERS: u32 = 1 << 3;
pub const COMP_CAP_SMOOTH_CURSOR: u32 = 1 << 4;
pub const COMP_CAP_SPECULAR_RIM: u32 = 1 << 5;
pub const COMP_CAP_ALL: u32 = 0x003F;
pub const COMP_CAP_DEFAULT_BAND: u32 = COMP_CAP_BAND_STAGING
    | COMP_CAP_INTRA_WINDOW_ALPHA
    | COMP_CAP_ROUNDED_CORNERS
    | COMP_CAP_SMOOTH_CURSOR
    | COMP_CAP_SPECULAR_RIM;

pub const APPEARANCE_OPACITY_MIN_PERMILLE: u16 = 500;
pub const APPEARANCE_OPACITY_OPAQUE_PERMILLE: u16 = 1000;
pub const APPEARANCE_DEFAULT_PAD_TB_PX: u8 = 10;
pub const APPEARANCE_DEFAULT_PAD_LR_PX: u8 = 12;
pub const APPEARANCE_MAX_PAD_PX: u8 = 32;
pub const APPEARANCE_DEFAULT_LINE_HEIGHT_PERMILLE: u16 = 1000;
pub const APPEARANCE_MAX_LINE_HEIGHT_PERMILLE: u16 = 1500;
pub const APPEARANCE_DEFAULT_ELAPSED_MS: u16 = 1500;
pub const APPEARANCE_MAX_ELAPSED_MS: u16 = 60_000;

macro_rules! u8_enum_codec {
    ($ty:ident, $n:expr, [$($var:ident),+], [$($lbl:literal),+]) => {
        impl $ty {
            pub const fn from_u8(r: u8) -> Option<Self> {
                const A: [$ty; $n] = [$($ty::$var),+];
                if (r as usize) < $n { Some(A[r as usize]) } else { None }
            }
            pub const fn label(self) -> &'static str {
                [$($lbl),+][self as usize]
            }
        }
    };
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BackdropMaterial {
    #[default]
    Solid = 0,
    Tinted = 1,
    Acrylic = 2,
    LiquidGlass = 3,
}
u8_enum_codec!(
    BackdropMaterial,
    4,
    [Solid, Tinted, Acrylic, LiquidGlass],
    ["solid", "tinted", "acrylic", "liquid-glass"]
);

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CursorShapeKind {
    #[default]
    Bar = 0,
    Block = 1,
    Underline = 2,
}
u8_enum_codec!(
    CursorShapeKind,
    3,
    [Bar, Block, Underline],
    ["bar", "block", "underline"]
);

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScrollbarMode {
    #[default]
    Auto = 0,
    Visible = 1,
    Hidden = 2,
}
u8_enum_codec!(
    ScrollbarMode,
    3,
    [Auto, Visible, Hidden],
    ["auto", "visible", "hidden"]
);

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UnitFormatMode {
    #[default]
    Dual = 0,
    Compact = 1,
    Raw = 2,
}
u8_enum_codec!(
    UnitFormatMode,
    3,
    [Dual, Compact, Raw],
    ["dual", "compact", "raw"]
);

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MotionProfile {
    #[default]
    Reduced = 0,
    Snappy = 1,
    Gentle = 2,
    Bouncy = 3,
}
u8_enum_codec!(
    MotionProfile,
    4,
    [Reduced, Snappy, Gentle, Bouncy],
    ["reduced", "snappy", "gentle", "bouncy"]
);

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConfigProvenance {
    #[default]
    CompiledDefault = 0,
    Persisted = 1,
    EphemeralPreview = 2,
    PolicyLocked = 3,
}
impl ConfigProvenance {
    pub const fn from_u8(r: u8) -> Self {
        match r {
            1 => Self::Persisted,
            2 => Self::EphemeralPreview,
            3 => Self::PolicyLocked,
            _ => Self::CompiledDefault,
        }
    }
    pub const fn label(self) -> &'static str {
        ["default", "persisted", "ephemeral", "policy-locked"][self as usize]
    }
}

/// Complete data-driven Ring 2 surface appearance specification (`0` hardcoded opacity/glass).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurfaceAppearanceSpec {
    pub opacity_permille: u16,
    pub line_height_permille: u16,
    pub elapsed_threshold_ms: u16,
    pub padding_tb_px: u8,
    pub padding_lr_px: u8,
    pub backdrop_material: u8,
    pub blur_radius_step: u8,
    pub corner_radius_px: u8,
    pub cursor_shape: u8,
    pub cursor_smooth: u8,
    pub scrollbar_mode: u8,
    pub unit_format_mode: u8,
    pub motion_profile: u8,
    pub font_scale_step: u8,
    pub reserved0: [u8; 3],
}
const _: () = assert!(core::mem::size_of::<SurfaceAppearanceSpec>() == 20);
impl Default for SurfaceAppearanceSpec {
    fn default() -> Self {
        Self::DEFAULT_NEUTRAL
    }
}

impl SurfaceAppearanceSpec {
    pub const DEFAULT_NEUTRAL: Self = Self {
        opacity_permille: APPEARANCE_OPACITY_OPAQUE_PERMILLE,
        line_height_permille: APPEARANCE_DEFAULT_LINE_HEIGHT_PERMILLE,
        elapsed_threshold_ms: APPEARANCE_DEFAULT_ELAPSED_MS,
        padding_tb_px: APPEARANCE_DEFAULT_PAD_TB_PX,
        padding_lr_px: APPEARANCE_DEFAULT_PAD_LR_PX,
        backdrop_material: 0,
        blur_radius_step: 0,
        corner_radius_px: 0,
        cursor_shape: 0,
        cursor_smooth: 0,
        scrollbar_mode: 0,
        unit_format_mode: 0,
        motion_profile: 0,
        font_scale_step: 0,
        reserved0: [0; 3],
    };

    #[inline]
    pub const fn material(self) -> BackdropMaterial {
        if let Some(m) = BackdropMaterial::from_u8(self.backdrop_material) {
            m
        } else {
            BackdropMaterial::Solid
        }
    }
    #[inline]
    pub const fn cursor_shape_kind(self) -> CursorShapeKind {
        if let Some(c) = CursorShapeKind::from_u8(self.cursor_shape) {
            c
        } else {
            CursorShapeKind::Bar
        }
    }
    #[inline]
    pub const fn scrollbar_mode_kind(self) -> ScrollbarMode {
        if let Some(s) = ScrollbarMode::from_u8(self.scrollbar_mode) {
            s
        } else {
            ScrollbarMode::Auto
        }
    }
    #[inline]
    pub const fn unit_format_kind(self) -> UnitFormatMode {
        if let Some(u) = UnitFormatMode::from_u8(self.unit_format_mode) {
            u
        } else {
            UnitFormatMode::Dual
        }
    }
    #[inline]
    pub const fn motion_profile_kind(self) -> MotionProfile {
        if let Some(m) = MotionProfile::from_u8(self.motion_profile) {
            m
        } else {
            MotionProfile::Reduced
        }
    }

    /// Normalize every field into its valid operational envelope.
    #[must_use]
    pub const fn normalized(mut self) -> Self {
        self.opacity_permille = clamp_nz_u16(self.opacity_permille, 500, 1000, 1000);
        self.line_height_permille = clamp_nz_u16(self.line_height_permille, 1000, 1500, 1000);
        self.elapsed_threshold_ms = clamp_nz_u16(self.elapsed_threshold_ms, 1, 60_000, 1500);
        self.padding_tb_px = clamp_nz_u16(self.padding_tb_px as u16, 1, 32, 10) as u8;
        self.padding_lr_px = clamp_nz_u16(self.padding_lr_px as u16, 1, 32, 12) as u8;
        if self.backdrop_material > 3 {
            self.backdrop_material = 0;
        }
        if self.blur_radius_step > 4 {
            self.blur_radius_step = 4;
        }
        let rad = self.corner_radius_px >> 2;
        self.corner_radius_px = (if rad > 3 { 3 } else { rad }) << 2;
        if self.cursor_shape > 2 {
            self.cursor_shape = 0;
        }
        self.cursor_smooth &= 1;
        if self.scrollbar_mode > 2 {
            self.scrollbar_mode = 0;
        }
        if self.unit_format_mode > 2 {
            self.unit_format_mode = 0;
        }
        if self.motion_profile > 3 {
            self.motion_profile = 0;
        }
        if self.font_scale_step > 6 || (((1u8 << self.font_scale_step) & 0x5D) == 0) {
            self.font_scale_step = 0;
        }
        self.reserved0 = [0; 3];
        self
    }

    /// Pre-packed neutral 64-bit mailbox word (compile-time constant, zero runtime pack cost).
    pub const DEFAULT_MAILBOX_WORD: u64 = Self::DEFAULT_NEUTRAL.pack_mailbox_word();

    #[must_use]
    pub const fn is_default_neutral(self) -> bool {
        self.pack_mailbox_word() == Self::DEFAULT_MAILBOX_WORD
    }

    /// Unified single 64-bit wire word used by BOTH `SET1.reserved1[0]` (`0` = default neutral)
    /// and Domain C2 `ClientControlMailbox` (zero duplicate codec across Ring 1 / Ring 2).
    #[must_use]
    pub const fn pack_set1_words(self) -> [u64; 2] {
        let w = self.pack_mailbox_word();
        if w == Self::DEFAULT_MAILBOX_WORD {
            [0, 0]
        } else {
            [w, 0]
        }
    }

    /// Unpack `SET1` words; fails closed if `words[1] != 0` or unknown bits `54..63` in `words[0]` are set.
    pub const fn unpack_set1_words(words: [u64; 2]) -> Result<Self, KernelErrorCode> {
        if words[1] != 0 || ((words[0] >> 54) & 0x1FF) != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if words[0] == 0 {
            return Ok(Self::DEFAULT_NEUTRAL);
        }
        if (words[0] & (1u64 << 63)) == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self::unpack_mailbox_word(words[0]))
    }

    /// Compact 64-bit wire packing shared by `SET1` and Domain C2 `ClientControlMailbox`.
    #[must_use]
    pub const fn pack_mailbox_word(self) -> u64 {
        let s = self.normalized();
        let op = s.opacity_permille.saturating_sub(500);
        let lh_raw = s.line_height_permille.saturating_sub(1000) / 25;
        let lh = if lh_raw > 31 { 31 } else { lh_raw };
        let el_raw = s.elapsed_threshold_ms.saturating_add(99) / 100;
        let el = if el_raw == 0 {
            1
        } else if el_raw > 255 {
            255
        } else {
            el_raw
        };
        (op as u64 & 0x3FF)
            | ((s.backdrop_material as u64 & 0x03) << 10)
            | ((s.blur_radius_step as u64 & 0x07) << 12)
            | (((s.corner_radius_px / 4) as u64 & 0x03) << 15)
            | ((s.padding_tb_px as u64 & 0x3F) << 17)
            | ((s.padding_lr_px as u64 & 0x3F) << 23)
            | ((lh as u64 & 0x1F) << 29)
            | ((s.cursor_shape as u64 & 0x03) << 34)
            | ((s.cursor_smooth as u64 & 0x01) << 36)
            | ((s.scrollbar_mode as u64 & 0x03) << 37)
            | ((s.unit_format_mode as u64 & 0x03) << 39)
            | ((s.motion_profile as u64 & 0x03) << 41)
            | ((el as u64 & 0xFF) << 43)
            | ((s.font_scale_step as u64 & 0x07) << 51)
            | (1u64 << 63)
    }

    /// Decode compact 64-bit Domain C2 `ClientControlMailbox` word.
    #[must_use]
    pub const fn unpack_mailbox_word(raw: u64) -> Self {
        if (raw & (1u64 << 63)) == 0 {
            return Self::DEFAULT_NEUTRAL;
        }
        Self {
            opacity_permille: 500u16.saturating_add((raw & 0x3FF) as u16),
            line_height_permille: 1000u16.saturating_add((((raw >> 29) & 0x1F) as u16) * 25),
            elapsed_threshold_ms: (((raw >> 43) & 0xFF) as u16) * 100,
            padding_tb_px: ((raw >> 17) & 0x3F) as u8,
            padding_lr_px: ((raw >> 23) & 0x3F) as u8,
            backdrop_material: ((raw >> 10) & 0x03) as u8,
            blur_radius_step: ((raw >> 12) & 0x07) as u8,
            corner_radius_px: (((raw >> 15) & 0x03) as u8) * 4,
            cursor_shape: ((raw >> 34) & 0x03) as u8,
            cursor_smooth: ((raw >> 36) & 0x01) as u8,
            scrollbar_mode: ((raw >> 37) & 0x03) as u8,
            unit_format_mode: ((raw >> 39) & 0x03) as u8,
            motion_profile: ((raw >> 41) & 0x03) as u8,
            font_scale_step: ((raw >> 51) & 0x07) as u8,
            reserved0: [0; 3],
        }
    }
}

/// Live effective appearance snapshot read lock-free by Ring 2 clients from Domain C2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveAppearanceSnapshot {
    pub spec: SurfaceAppearanceSpec,
    pub compositor_caps: u32,
    pub settings_epoch: u16,
    pub theme_preset_id: u8,
    pub provenance: ConfigProvenance,
}
impl Default for EffectiveAppearanceSnapshot {
    fn default() -> Self {
        Self::DEFAULT_NEUTRAL
    }
}
impl EffectiveAppearanceSnapshot {
    pub const DEFAULT_NEUTRAL: Self = Self {
        spec: SurfaceAppearanceSpec::DEFAULT_NEUTRAL,
        compositor_caps: COMP_CAP_BAND_STAGING,
        settings_epoch: 0,
        theme_preset_id: 0,
        provenance: ConfigProvenance::CompiledDefault,
    };

    /// Resolve effective backdrop material with anti-fake-transparency & T2 PolicyLocked guard.
    #[inline]
    #[must_use]
    pub const fn effective_material(
        &self,
        has_real_backdrop: bool,
        cross_window: bool,
    ) -> BackdropMaterial {
        if matches!(self.provenance, ConfigProvenance::PolicyLocked)
            || !has_real_backdrop
            || self.spec.opacity_permille >= APPEARANCE_OPACITY_OPAQUE_PERMILLE
        {
            return BackdropMaterial::Solid;
        }
        let req = if cross_window {
            COMP_CAP_CROSS_WINDOW_BACKDROP
        } else {
            COMP_CAP_INTRA_WINDOW_ALPHA
        };
        if (self.compositor_caps & req) == 0 {
            return BackdropMaterial::Solid;
        }
        self.spec.material()
    }

    /// Reconciled bottom-bar policy: windowed Desktop child terminals ALWAYS omit the bottom bar.
    #[inline]
    #[must_use]
    pub const fn show_console_bottom_bar(
        is_windowed: bool,
        settings_bottom_bar_visible: bool,
    ) -> bool {
        !is_windowed && settings_bottom_bar_visible
    }
}

const fn clamp_nz_u16(v: u16, lo: u16, hi: u16, def: u16) -> u16 {
    if v == 0 {
        def
    } else if v < lo {
        lo
    } else if v > hi {
        hi
    } else {
        v
    }
}

// ── Consolidated Submodule: `compositor_abi` ─────────────────────────────────────
/// Zero-copy compositor layer descriptors, shared-memory console portal, and initial CPL3
/// user process handoff ABI (`#![no_std]`, `#![forbid(unsafe_code)]`, CRC32C-sealed).
pub mod compositor_abi {
    use crate::codec::Crc32cHasher;
    use crate::constants::{
        ABI_COMPOSITOR_LAYER_MAGIC, ABI_CONSOLE_PORTAL_MAGIC, ABI_PAGE_BYTES_U64, ABI_VERSION,
        KERN_FB_MAX_BYTES, UI_PIXEL_FMT_BGRX8888, UI_PIXEL_FMT_RGBX8888,
    };
    use crate::display_abi::DirtyRect;
    use crate::error::KernelErrorCode;
    pub use crate::init_proc_abi::{
        INIT_USER_FLAG_ALL, INIT_USER_FLAG_INTERACTIVE, INIT_USER_FLAG_SELFCHECK,
        InitUserProcessDesc,
    };
    use crate::operation_abi::ProcessRealm;
    pub use crate::surface_lease::{
        SURFACE_LEASE_FLAG_ACTIVE, SURFACE_LEASE_FLAG_FOCUSED, SURFACE_LEASE_FLAG_WINDOW_LOCAL,
        SURFACE_LEASE_MAX_OCCLUDERS, SURFACE_LEASE_SYNC_MAX_SLOTS, SurfaceLease,
        SurfaceLeaseSyncSlot, SurfaceLeaseTable, clip_rect_against_lease,
    };

    /// Strict 9-level monotonic compositor Z-order tier hierarchy (`0..=8`).
    /// System tiers (`3..=5`) strictly outrank all ordinary Ring 2 GUI apps (`1..=2`);
    /// `TrustedApprovalModal (7)` and `TrustedLockRescue (8)` are exclusive to `GovernanceControl`.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub enum CompositorZTier {
        DesktopBackdrop = 0,
        AppNormalWindow = 1,
        AppTransientPopover = 2,
        SystemBarDock = 3,
        SystemOverlayNotification = 4,
        SystemPopup = 5,
        SystemCursorPlane = 6,
        TrustedApprovalModal = 7,
        TrustedLockRescue = 8,
    }

    impl CompositorZTier {
        #[must_use]
        pub const fn from_u8(raw: u8) -> Option<Self> {
            match raw {
                0 => Some(Self::DesktopBackdrop),
                1 => Some(Self::AppNormalWindow),
                2 => Some(Self::AppTransientPopover),
                3 => Some(Self::SystemBarDock),
                4 => Some(Self::SystemOverlayNotification),
                5 => Some(Self::SystemPopup),
                6 => Some(Self::SystemCursorPlane),
                7 => Some(Self::TrustedApprovalModal),
                8 => Some(Self::TrustedLockRescue),
                _ => None,
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn is_app_tier(self) -> bool {
            matches!(self, Self::AppNormalWindow | Self::AppTransientPopover)
        }

        #[inline(always)]
        #[must_use]
        pub const fn is_system_shell_tier(self) -> bool {
            matches!(
                self,
                Self::SystemBarDock | Self::SystemOverlayNotification | Self::SystemPopup
            )
        }

        #[inline(always)]
        #[must_use]
        pub const fn is_system_or_higher(self) -> bool {
            (self as u8) >= (Self::SystemBarDock as u8)
        }

        #[inline(always)]
        #[must_use]
        pub const fn is_trusted_tcb_tier(self) -> bool {
            matches!(self, Self::TrustedApprovalModal | Self::TrustedLockRescue)
        }

        /// Strict least-privilege realm ownership check for compositor layer admission.
        #[inline]
        #[must_use]
        pub const fn can_realm_own(self, realm: ProcessRealm, has_trusted_cap: bool) -> bool {
            let rbit = 1u8 << (realm as u8);
            const GOV: u64 = 1 << (ProcessRealm::GovernanceControl as u8);
            const DAEMON: u64 = 1 << (ProcessRealm::SystemDaemon as u8);
            const SESSION: u64 = 1 << (ProcessRealm::UserSession as u8);
            const APP: u64 = 1 << (ProcessRealm::UserApplication as u8);
            // 7-bit realm mask per tier packed into one u64 (9 * 7 = 63 bits, zero .rodata/bounds).
            const PACKED_MASKS: u64 = (GOV | DAEMON | SESSION)
                | ((GOV | DAEMON | SESSION | APP) << 7)
                | ((GOV | DAEMON | SESSION | APP) << 14)
                | ((GOV | DAEMON | SESSION) << 21)
                | ((GOV | DAEMON | SESSION) << 28)
                | ((GOV | DAEMON | SESSION) << 35)
                | ((GOV | DAEMON) << 42)
                | (GOV << 49)
                | (GOV << 56);
            let mask = ((PACKED_MASKS >> ((self as u8) * 7)) & 0x7F) as u8;
            let allowed = (mask & rbit) != 0;
            if self.is_trusted_tcb_tier() {
                allowed && has_trusted_cap
            } else {
                allowed
            }
        }
    }

    /// Flags for `ConsoleShmPortalHeader::boot_mode_flags`.
    pub const CONSOLE_PORTAL_FLAG_INTERACTIVE: u32 = 1 << 0;
    pub const CONSOLE_PORTAL_FLAG_SELFCHECK: u32 = 1 << 1;
    pub const CONSOLE_PORTAL_FLAG_HAS_GOP: u32 = 1 << 2;
    /// Domain E holds a compact L2-cache-hot streaming band buffer (`>= 64 px` tall) rather than a full framebuffer.
    pub const CONSOLE_PORTAL_FLAG_BAND_STAGING: u32 = 1 << 3;
    /// Client renders inside a windowed Layer 1 viewport rather than full-screen.
    pub const CONSOLE_PORTAL_FLAG_WINDOWED: u32 = 1 << 4;
    /// Portal belongs to the resident Ring 2 Desktop Shell (`DESKTOP.ELF`, `UserSession`).
    pub const CONSOLE_PORTAL_FLAG_DESKTOP_SHELL: u32 = 1 << 5;
    /// Boot entered Developer Mode (read-only Domain A hardware flag; `0` locks Production Mode).
    pub const CONSOLE_PORTAL_FLAG_DEV_MODE: u32 = 1 << 6;
    /// Ring 0 allocated & mapped the unified 96 KiB `GFA1` shared font atlas at `KERN_ASSET_FONT_RO_VA`.
    pub const CONSOLE_PORTAL_FLAG_FONT_ATLAS_RO: u32 = 1 << 7;
    pub const CONSOLE_PORTAL_FLAG_ALL: u32 = 0x00FF;

    /// Flags for `SurfaceLayerDesc::flags`.
    pub const SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE: u16 = 1 << 0;
    pub const SURFACE_LAYER_FLAG_TRUSTED_OVERLAY: u16 = 1 << 1;
    pub const SURFACE_CAP_TRUSTED_OVERLAY: u16 = 1 << 2;
    pub const SURFACE_LAYER_FLAG_ALL: u16 = 0x0007;

    /// 64-byte cache-line-aligned surface layer descriptor for DOD Ring 1 compositor.
    #[repr(C, align(64))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SurfaceLayerDesc {
        pub magic: u32,
        pub abi_version: u16,
        pub z_layer: u8,
        pub visible: u8,
        pub surface_id: u32,
        pub owner_domain_id: u32,
        pub clip_rect: DirtyRect,
        pub shm_va_or_phys: u64,
        pub width: u32,
        pub height: u32,
        pub stride_pixels: u32,
        pub pixel_format: u16,
        pub flags: u16,
        pub generation: u64,
        pub sub_order: u8,
        pub owner_realm: u8,
        pub reserved0: u16,
        pub crc32c: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<SurfaceLayerDesc>() == 64);
        assert!(core::mem::align_of::<SurfaceLayerDesc>() == 64);
        assert!(core::mem::offset_of!(SurfaceLayerDesc, crc32c) == 60);
    };

    impl SurfaceLayerDesc {
        #[cfg_attr(target_os = "none", inline(never))]
        const fn compute_crc(&self) -> u32 {
            let mut h = Crc32cHasher::new();
            let w = [
                self.magic,
                (self.abi_version as u32)
                    | ((self.z_layer as u32) << 16)
                    | ((self.visible as u32) << 24),
                self.surface_id,
                self.owner_domain_id,
                (self.clip_rect.x as u32) | ((self.clip_rect.y as u32) << 16),
                (self.clip_rect.width as u32) | ((self.clip_rect.height as u32) << 16),
                self.shm_va_or_phys as u32,
                (self.shm_va_or_phys >> 32) as u32,
                self.width,
                self.height,
                self.stride_pixels,
                (self.pixel_format as u32) | ((self.flags as u32) << 16),
                self.generation as u32,
                (self.generation >> 32) as u32,
                (self.sub_order as u32)
                    | ((self.owner_realm as u32) << 8)
                    | ((self.reserved0 as u32) << 16),
            ];
            h.write_u32_words(&w);
            h.finish()
        }

        #[must_use]
        pub const fn seal(mut self) -> Self {
            self.magic = ABI_COMPOSITOR_LAYER_MAGIC;
            self.abi_version = ABI_VERSION;
            self.crc32c = self.compute_crc();
            self
        }

        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_COMPOSITOR_LAYER_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if (self.flags & !SURFACE_LAYER_FLAG_ALL) != 0 {
                return Err(KernelErrorCode::UnknownFlag);
            }
            if self.reserved0 != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            if !matches!(
                self.pixel_format,
                UI_PIXEL_FMT_BGRX8888 | UI_PIXEL_FMT_RGBX8888
            ) {
                return Err(KernelErrorCode::Unsupported);
            }
            if self.z_layer > CompositorZTier::TrustedLockRescue as u8
                || self.visible > 1
                || self.surface_id == 0
                || self.owner_domain_id == 0
                || self.width == 0
                || self.height == 0
                || self.stride_pixels < self.width
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.compute_crc() != self.crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }

    /// 128-byte immutable CRC32C-sealed header placed at offset 0 of the shared-memory console portal
    /// mapped into Ring 2 CPL3 (`KERN_USER_CONSOLE_SHM_VA`) and Ring 0 direct map.
    #[repr(C, align(64))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ConsoleShmPortalHeader {
        pub magic: u32,
        pub abi_version: u16,
        pub pixel_format: u16,
        pub fb_width: u32,
        pub fb_height: u32,
        pub fb_stride_pixels: u32,
        pub boot_mode_flags: u32,
        pub input_ring_offset: u32,
        pub input_ring_slots: u16,
        pub theme_preset_id: u16,
        pub idl_req_offset: u32,
        pub idl_rep_offset: u32,
        pub idl_buf_bytes: u32,
        pub surface_offset: u32,
        pub surface_bytes: u32,
        pub total_shm_bytes: u32,
        pub surface_cap_slot: u32,
        pub surface_cap_gen: u32,
        pub input_cap_slot: u32,
        pub input_cap_gen: u32,
        pub idl_cap_slot: u32,
        pub idl_cap_gen: u32,
        pub portal_user_va: u64,
        pub portal_phys_base: u64,
        pub boot_tick: u64,
        /// Kernel/Ring 1-sealed session identity and delegated scope (eliminates Ring 2 demo identities).
        pub session_id: u32,
        pub session_rights_mask: u32,
        pub session_entropy_lo: u32,
        pub session_entropy_hi: u32,
        pub principal_kind: u8,
        pub session_max_tier: u8,
        pub session_realm: u8,
        pub reserved0: u8,
        pub crc32c: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<ConsoleShmPortalHeader>() == 128);
        assert!(core::mem::align_of::<ConsoleShmPortalHeader>() == 64);
        assert!(core::mem::offset_of!(ConsoleShmPortalHeader, crc32c) == 124);
    };

    impl ConsoleShmPortalHeader {
        #[cfg_attr(target_os = "none", inline(never))]
        const fn compute_crc(&self) -> u32 {
            let mut h = Crc32cHasher::new();
            let w = [
                self.magic,
                (self.abi_version as u32) | ((self.pixel_format as u32) << 16),
                self.fb_width,
                self.fb_height,
                self.fb_stride_pixels,
                self.boot_mode_flags,
                self.input_ring_offset,
                (self.input_ring_slots as u32) | ((self.theme_preset_id as u32) << 16),
                self.idl_req_offset,
                self.idl_rep_offset,
                self.idl_buf_bytes,
                self.surface_offset,
                self.surface_bytes,
                self.total_shm_bytes,
                self.surface_cap_slot,
                self.surface_cap_gen,
                self.input_cap_slot,
                self.input_cap_gen,
                self.idl_cap_slot,
                self.idl_cap_gen,
                self.portal_user_va as u32,
                (self.portal_user_va >> 32) as u32,
                self.portal_phys_base as u32,
                (self.portal_phys_base >> 32) as u32,
                self.boot_tick as u32,
                (self.boot_tick >> 32) as u32,
                self.session_id,
                self.session_rights_mask,
                self.session_entropy_lo,
                self.session_entropy_hi,
                u32::from_le_bytes([
                    self.principal_kind,
                    self.session_max_tier,
                    self.session_realm,
                    self.reserved0,
                ]),
            ];
            h.write_u32_words(&w);
            h.finish()
        }

        #[must_use]
        pub const fn seal(mut self) -> Self {
            self.magic = ABI_CONSOLE_PORTAL_MAGIC;
            self.abi_version = ABI_VERSION;
            self.crc32c = self.compute_crc();
            self
        }

        /// Effective scanline height of the Domain E WB-RAM staging surface (`fb_height` in full mode,
        /// or `surface_bytes / (fb_stride_pixels * 4)` in band-staged mode).
        #[inline]
        #[must_use]
        pub const fn surface_band_height_px(&self) -> u16 {
            if self.fb_stride_pixels == 0 {
                return 0;
            }
            let row_bytes = (self.fb_stride_pixels as u64) * 4;
            let rows = (self.surface_bytes as u64) / row_bytes;
            let capped = if rows > self.fb_height as u64 {
                self.fb_height as u64
            } else {
                rows
            };
            if capped > u16::MAX as u64 {
                u16::MAX
            } else {
                capped as u16
            }
        }

        #[cold]
        #[inline(never)]
        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_CONSOLE_PORTAL_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if (self.boot_mode_flags & !CONSOLE_PORTAL_FLAG_ALL) != 0 {
                return Err(KernelErrorCode::UnknownFlag);
            }
            if self.reserved0 != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            if !matches!(
                self.pixel_format,
                UI_PIXEL_FMT_BGRX8888 | UI_PIXEL_FMT_RGBX8888
            ) {
                return Err(KernelErrorCode::Unsupported);
            }
            let align_bad =
                ((self.portal_user_va | self.portal_phys_base) & (ABI_PAGE_BYTES_U64 - 1)) != 0;
            if self.portal_user_va == 0
                || self.portal_phys_base == 0
                || align_bad
                || !self.input_ring_slots.is_power_of_two()
                || self.idl_buf_bytes < 512
                || self.total_shm_bytes < 65_536
                || u64::from(self.total_shm_bytes) > KERN_FB_MAX_BYTES + 1_048_576
            {
                return Err(KernelErrorCode::InvalidField);
            }
            let idl_req_end = u64::from(self.idl_req_offset) + u64::from(self.idl_buf_bytes);
            let idl_rep_end = u64::from(self.idl_rep_offset) + u64::from(self.idl_buf_bytes);
            let surf_end = u64::from(self.surface_offset) + u64::from(self.surface_bytes);
            if self.input_ring_offset < 128
                || self.input_ring_offset >= self.idl_req_offset
                || idl_req_end > u64::from(self.idl_rep_offset)
                || idl_rep_end > u64::from(self.surface_offset)
                || surf_end > u64::from(self.total_shm_bytes)
            {
                return Err(KernelErrorCode::InvalidLength);
            }
            if (self.boot_mode_flags & CONSOLE_PORTAL_FLAG_HAS_GOP) != 0 {
                if self.fb_width == 0
                    || self.fb_height == 0
                    || self.fb_stride_pixels < self.fb_width
                {
                    return Err(KernelErrorCode::InvalidField);
                }
                let row_bytes = u64::from(self.fb_stride_pixels) * 4;
                let req_rows = if (self.boot_mode_flags & CONSOLE_PORTAL_FLAG_BAND_STAGING) != 0 {
                    u64::from(self.fb_height.min(64))
                } else {
                    u64::from(self.fb_height)
                };
                let min_surf = row_bytes
                    .checked_mul(req_rows)
                    .ok_or(KernelErrorCode::InvalidLength)?;
                if u64::from(self.surface_bytes) < min_surf
                    || !u64::from(self.surface_bytes).is_multiple_of(row_bytes)
                {
                    return Err(KernelErrorCode::InvalidLength);
                }
            }
            if self.compute_crc() != self.crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }
}
