//! Pure `#![no_std]`, zero-unsafe Tier 0 emergency PS/2 Set-1 & AUX IntelliMouse decoder.
//!
//! Shared between bare-metal `os-kernel` emergency recovery input and host contract tests so
//! scancode/wheel state machines are never duplicated inside Ring 0.

use crate::constants::{
    KEY_BACKSPACE, KEY_DELETE, KEY_DOWN, KEY_END, KEY_ENTER, KEY_ESC, KEY_F1, KEY_F2, KEY_HOME,
    KEY_LCTRL, KEY_LEFT, KEY_LSUPER, KEY_MENU, KEY_MOD_ALT, KEY_MOD_CTRL, KEY_MOD_SHIFT,
    KEY_MOD_SUPER, KEY_PGDN, KEY_PGUP, KEY_RALT, KEY_RIGHT, KEY_RSUPER, KEY_TAB, KEY_UP,
};
use crate::input_abi::ps2_set1_to_ascii;
use crate::pointer_abi::{PTR_BTN_SIDE4, PTR_BTN_SIDE5, PointerEventKind};

/// Compact 13-entry LUT for PS/2 Set-1 `0xE0` navigation scancodes `0x47..=0x53`.
const EXT_NAV_LUT: [u16; 13] = [
    KEY_HOME, KEY_UP, KEY_PGUP, 0, KEY_LEFT, 0, KEY_RIGHT, 0, KEY_END, KEY_DOWN, KEY_PGDN, 0,
    KEY_DELETE,
];

#[inline(never)]
pub(crate) const fn lookup_packed_key(table: &[u32], tag: u8) -> u32 {
    let mut i = 0usize;
    while i < table.len() {
        let e = table[i];
        if (e as u8) == tag {
            return e >> 8;
        }
        i += 1;
    }
    0
}

/// Canonical PS/2 Set-1 `0xE0` extended make-code -> logical keycode mapping (SSOT shared by
/// Ring 0 emergency recovery and Tier 1 `os-drv-input`).
#[inline]
#[must_use]
pub const fn ps2_e0_scancode_to_keycode(make: u8) -> u16 {
    if make >= 0x47 && make <= 0x53 {
        return EXT_NAV_LUT[(make - 0x47) as usize];
    }
    static E0_EXTRA: [u32; 6] = [
        0x1C | ((KEY_ENTER as u32) << 8),
        0x1D | ((KEY_LCTRL as u32) << 8),
        0x38 | ((KEY_RALT as u32) << 8),
        0x5B | ((KEY_LSUPER as u32) << 8),
        0x5C | ((KEY_RSUPER as u32) << 8),
        0x5D | ((KEY_MENU as u32) << 8),
    ];
    lookup_packed_key(&E0_EXTRA, make) as u16
}

/// Validate PS/2 AUX packet byte 0 framing (sync bit 3 set, X/Y overflow bits 6..7 clear).
#[inline(always)]
#[must_use]
pub const fn ps2_aux_packet_valid_header(byte0: u8) -> bool {
    (byte0 & 0xC8) == 0x08
}

/// Decode PS/2 IntelliMouse byte 3 into `(wheel_v, wheel_h, side_btn_mask)` (SSOT shared by
/// Ring 0 emergency recovery and Tier 1 `os-drv-input`).
#[inline]
#[must_use]
pub const fn ps2_aux_decode_wheel(byte3: u8, has_5btn_ext: bool) -> (i16, i16, u8) {
    if has_5btn_ext {
        let mut side_btns = 0u8;
        if (byte3 & 0x10) != 0 {
            side_btns |= PTR_BTN_SIDE4;
        }
        if (byte3 & 0x20) != 0 {
            side_btns |= PTR_BTN_SIDE5;
        }
        let (wv, wh) = match byte3 & 0x0F {
            0x01 => (-1, 0),
            0x0F => (1, 0),
            0x02 => (0, 1),
            0x0E => (0, -1),
            _ => (0, 0),
        };
        (wv, wh, side_btns)
    } else {
        let z = (byte3 as i8) as i16;
        (-z, 0, 0)
    }
}

/// Compact Set-1 non-printable / control keys (`scan | keycode<<8 | ascii<<24`).
static SPECIAL_KEYS: [u32; 6] = [
    0x01 | ((KEY_ESC as u32) << 8),
    0x0E | ((KEY_BACKSPACE as u32) << 8),
    0x0F | ((KEY_TAB as u32) << 8) | ((b'\t' as u32) << 24),
    0x1C | ((KEY_ENTER as u32) << 8) | ((b'\n' as u32) << 24),
    0x3B | ((KEY_F1 as u32) << 8),
    0x3C | ((KEY_F2 as u32) << 8),
];

/// All-zero `.bss`-compatible stateful PS/2 Set-1 + AUX IntelliMouse decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ps2EmergencyDecoder {
    e0_prefix: bool,
    mods: u8,
    aux_buf: [u8; 4],
    aux_idx: u8,
    aux_has_wheel: bool,
    aux_prev_buttons: u8,
}

impl Ps2EmergencyDecoder {
    /// All-zero `.bss` constructor.
    #[must_use]
    pub const fn new_zero() -> Self {
        Self {
            e0_prefix: false,
            mods: 0,
            aux_buf: [0; 4],
            aux_idx: 0,
            aux_has_wheel: false,
            aux_prev_buttons: 0,
        }
    }

    /// Reset AUX packet framing and record whether 4-byte IntelliMouse scroll wheel is active.
    pub fn configure_aux_wheel(&mut self, has_wheel: bool) {
        self.aux_idx = 0;
        self.aux_has_wheel = has_wheel;
    }

    /// Decode one PS/2 AUX byte into `(kind, buttons, dx, dy, wheel_vertical)` on motion, scroll, or button edge.
    pub fn decode_aux_byte(&mut self, byte: u8) -> Option<(PointerEventKind, u8, i16, i16, i16)> {
        let packet_len = 3 + u8::from(self.aux_has_wheel);
        if self.aux_idx == 0 && !ps2_aux_packet_valid_header(byte) {
            return None;
        }
        self.aux_buf[usize::from(self.aux_idx & 3)] = byte;
        self.aux_idx += 1;
        if self.aux_idx < packet_len {
            return None;
        }
        self.aux_idx = 0;
        let b0 = self.aux_buf[0];
        let buttons = b0 & 0x07;
        let dx = i16::from(self.aux_buf[1]) - ((i16::from(b0) & 0x10) << 4);
        let raw_dy = i16::from(self.aux_buf[2]) - ((i16::from(b0) & 0x20) << 3);
        let dy = -raw_dy;
        let wheel_vertical = if self.aux_has_wheel {
            -(self.aux_buf[3] as i8 as i16)
        } else {
            0
        };
        let buttons_changed = buttons != self.aux_prev_buttons;
        self.aux_prev_buttons = buttons;
        if wheel_vertical == 0 && !buttons_changed && dx == 0 && dy == 0 {
            return None;
        }
        let kind = if wheel_vertical != 0 {
            PointerEventKind::Wheel
        } else if buttons_changed && dx == 0 && dy == 0 {
            PointerEventKind::Button
        } else {
            PointerEventKind::Move
        };
        Some((kind, buttons, dx, dy, wheel_vertical))
    }

    /// Reset stuck modifier latch and extended scancode prefix (e.g. after focus change or host-swallowed break code).
    #[inline]
    pub fn reset_modifiers(&mut self) {
        self.e0_prefix = false;
        self.mods = 0;
    }

    /// Decode one PS/2 Set-1 scancode into `(keycode, modifiers, ascii)`.
    pub fn decode_set1_scancode(&mut self, scancode: u8) -> Option<(u16, u8, u8)> {
        if scancode == 0xE0 {
            self.e0_prefix = true;
            return None;
        }
        if scancode == 0xE1 || scancode == 0xFA || scancode == 0xFE {
            self.e0_prefix = false;
            return None;
        }
        let extended = self.e0_prefix;
        self.e0_prefix = false;
        let released = (scancode & 0x80) != 0;
        let code = scancode & 0x7F;
        static MOD_KEYS: [u32; 8] = [
            0x2A | ((KEY_MOD_SHIFT as u32) << 8),
            0x36 | ((KEY_MOD_SHIFT as u32) << 8),
            0x1D | ((KEY_MOD_CTRL as u32) << 8),
            0x9D | ((KEY_MOD_CTRL as u32) << 8),
            0x38 | ((KEY_MOD_ALT as u32) << 8),
            0xB8 | ((KEY_MOD_ALT as u32) << 8),
            0xDB | ((KEY_MOD_SUPER as u32) << 8),
            0xDC | ((KEY_MOD_SUPER as u32) << 8),
        ];
        let mod_bit = lookup_packed_key(&MOD_KEYS, code | (u8::from(extended) << 7)) as u8;
        if mod_bit != 0 {
            if released {
                self.mods &= !mod_bit;
            } else {
                self.mods |= mod_bit;
            }
            return None;
        }
        if released {
            return None;
        }
        let modifiers = self.mods;
        let (keycode, ascii) = if extended {
            let mapped = ps2_e0_scancode_to_keycode(code);
            if mapped == KEY_ENTER {
                (KEY_ENTER, b'\n')
            } else if mapped == 0 {
                return None;
            } else {
                (mapped, 0u8)
            }
        } else {
            let v = lookup_packed_key(&SPECIAL_KEYS, code);
            if v != 0 {
                (v as u16, (v >> 16) as u8)
            } else {
                (
                    u16::from(code),
                    ps2_set1_to_ascii(code, (modifiers & KEY_MOD_SHIFT) != 0)?,
                )
            }
        };
        Some((keycode, modifiers, ascii))
    }
}

// ── Consolidated Submodule: `pointer_abi` ─────────────────────────────────────
/// Hardware-neutral strongly-typed pointer, scroll-wheel, and dual-mouse arbitration ABI
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, 32-byte `PointerEvent`, zero heap).
pub mod pointer_abi {
    use crate::constants::{ABI_POINTER_EVENT_MAGIC, ABI_VERSION};
    use crate::error::KernelErrorCode;

    /// Default device UID assigned to boot-time PS/2 AUX mouse before Ring 1 bus enumeration binds.
    pub const PS2_MOUSE_DEFAULT_DEVICE_UID: u32 = 0x0000_0201;

    /// Pointer event flags (`PointerEvent::flags`).
    pub const PTR_FLAG_RELATIVE: u8 = 1 << 0;
    pub const PTR_FLAG_HIGH_RES_WHEEL: u8 = 1 << 1;
    pub const PTR_FLAG_COALESCED: u8 = 1 << 2;
    pub const PTR_FLAG_ALL: u8 = PTR_FLAG_RELATIVE | PTR_FLAG_HIGH_RES_WHEEL | PTR_FLAG_COALESCED;

    /// Pointer button state bitmask (`PointerEvent::buttons`).
    pub const PTR_BTN_LEFT: u8 = 1 << 0;
    pub const PTR_BTN_RIGHT: u8 = 1 << 1;
    pub const PTR_BTN_MIDDLE: u8 = 1 << 2;
    pub const PTR_BTN_SIDE4: u8 = 1 << 3;
    pub const PTR_BTN_SIDE5: u8 = 1 << 4;
    pub const PTR_BTN_ALL: u8 = 0x1F;

    /// Declarative input device capability flags (zero hardcoded device names in DevMgr/console).
    pub const INPUT_CAP_KEYBOARD: u32 = 1 << 0;
    pub const INPUT_CAP_POINTER_REL: u32 = 1 << 1;
    pub const INPUT_CAP_POINTER_ABS: u32 = 1 << 2;
    pub const INPUT_CAP_WHEEL_V: u32 = 1 << 3;
    pub const INPUT_CAP_WHEEL_H: u32 = 1 << 4;
    pub const INPUT_CAP_MULTI_TOUCH: u32 = 1 << 5;
    pub const INPUT_CAP_ALL: u32 = 0x3F;

    /// Strongly-typed pointer event discriminator.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub enum PointerEventKind {
        #[default]
        Move = 1,
        Wheel = 2,
        Button = 3,
        DeviceAttach = 4,
        DeviceDetach = 5,
    }

    impl PointerEventKind {
        #[inline]
        #[must_use]
        pub const fn from_u8(raw: u8) -> Option<Self> {
            match raw {
                1 => Some(Self::Move),
                2 => Some(Self::Wheel),
                3 => Some(Self::Button),
                4 => Some(Self::DeviceAttach),
                5 => Some(Self::DeviceDetach),
                _ => None,
            }
        }
    }

    /// Multi-mouse logical seat assignment (supports simultaneous dual physical mice).
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub enum PointerSeatRole {
        #[default]
        Primary = 0,
        Secondary = 1,
        Aux = 2,
    }

    impl PointerSeatRole {
        #[inline]
        #[must_use]
        pub const fn from_u8(raw: u8) -> Option<Self> {
            match raw {
                0 => Some(Self::Primary),
                1 => Some(Self::Secondary),
                2 => Some(Self::Aux),
                _ => None,
            }
        }
    }

    /// Multi-pointer arbitration policy selectable at runtime without recompilation.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub enum MultiPointerMode {
        /// Console default: all attached mice scroll the active viewport while keeping hardware `device_uid`.
        #[default]
        MergedAggregate = 0,
        /// Dual-cursor mode: Mouse #0 (`Primary`) and Mouse #1 (`Secondary`) maintain independent slots/state.
        IndependentDual = 1,
    }

    /// 32-byte hardware-neutral pointer/wheel event stamped with `device_uid` & `focus_generation`.
    #[repr(C, align(8))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PointerEvent {
        pub magic: u32,
        pub abi_version: u16,
        pub event_kind: u8,
        pub flags: u8,
        pub device_uid: u32,
        pub buttons: u8,
        pub pointer_slot: u8,
        pub dx: i16,
        pub dy: i16,
        pub wheel_v: i16,
        pub wheel_h: i16,
        pub seat_role: u8,
        pub reserved0: u8,
        pub focus_generation: u64,
    }

    const _: () = {
        assert!(core::mem::size_of::<PointerEvent>() == 32);
        assert!(core::mem::align_of::<PointerEvent>() == 8);
    };

    impl Default for PointerEvent {
        fn default() -> Self {
            Self::empty()
        }
    }

    impl PointerEvent {
        #[must_use]
        pub const fn empty() -> Self {
            Self {
                magic: 0,
                abi_version: 0,
                event_kind: 0,
                flags: 0,
                device_uid: 0,
                buttons: 0,
                pointer_slot: 0,
                dx: 0,
                dy: 0,
                wheel_v: 0,
                wheel_h: 0,
                seat_role: 0,
                reserved0: 0,
                focus_generation: 0,
            }
        }

        // ALLOW_REASON: const bare-metal ABI event constructor avoids intermediate builder copies.
        #[allow(clippy::too_many_arguments)]
        #[must_use]
        pub const fn new(
            kind: PointerEventKind,
            flags: u8,
            device_uid: u32,
            buttons: u8,
            pointer_slot: u8,
            dx: i16,
            dy: i16,
            wheel_v: i16,
            wheel_h: i16,
            seat_role: PointerSeatRole,
            focus_generation: u64,
        ) -> Self {
            Self {
                magic: ABI_POINTER_EVENT_MAGIC,
                abi_version: ABI_VERSION,
                event_kind: kind as u8,
                flags,
                device_uid,
                buttons,
                pointer_slot,
                dx,
                dy,
                wheel_v,
                wheel_h,
                seat_role: seat_role as u8,
                reserved0: 0,
                focus_generation,
            }
        }

        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_POINTER_EVENT_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if PointerEventKind::from_u8(self.event_kind).is_none()
                || PointerSeatRole::from_u8(self.seat_role).is_none()
                || self.device_uid == 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if (self.flags & !PTR_FLAG_ALL) != 0 || (self.buttons & !PTR_BTN_ALL) != 0 {
                return Err(KernelErrorCode::UnknownFlag);
            }
            if self.reserved0 != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            Ok(())
        }
    }
}

// ── Consolidated Submodule: `inputdrv_shm` ───────────────────────────────────
/// Dedicated 4 KiB SHM portal between Ring 0/1 and isolated CPL3 `INPUTDRV.ELF` (`CR3 #5 / ASID=5`).
///
/// Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, and completely unmapped from
/// Ring 2 `CONSOLE.ELF` / `EXPLORER.ELF`. Tier 0 emergency COM1 + PS/2 fallback stays in Ring 0
/// so an `INPUTDRV.ELF` crash never locks out the operator.
pub mod inputdrv_shm {
    use crate::constants::ABI_VERSION;
    use crate::input_abi::KeyEvent;
    use crate::pointer_abi::PointerEvent;

    /// 4-byte portal magic (`0x494E_5054`) for [`InputDrvPortal`].
    pub const INPUTDRV_PORTAL_MAGIC: u32 = 0x494E_5054;
    /// Total mapped SHM portal size (single 4 KiB page).
    pub const INPUTDRV_SHM_BYTES: usize = 4096;

    /// Lifecycle state constants for `InputDrvPortal::state`.
    pub const INPUTDRV_STATE_UNBOUND: u16 = 0;
    pub const INPUTDRV_STATE_READY: u16 = 1;
    pub const INPUTDRV_STATE_FAULTED: u16 = 2;
    pub const INPUTDRV_STATE_QUARANTINED: u16 = 3;

    /// Input transport protocol selector for raw 8-byte packets or PCIe Modern VirtIO-Input grants.
    pub const INPUTDRV_TRANSPORT_VIRTIO_INPUT: u16 = 1;
    pub const INPUTDRV_TRANSPORT_XHCI_HID_KBD: u16 = 2;
    pub const INPUTDRV_TRANSPORT_XHCI_HID_MOUSE: u16 = 3;
    /// Modern VirtIO 1.2 `EV_ABS` absolute tablet (`virtio-tablet-pci`) active inside `drv.input`.
    pub const INPUTDRV_TRANSPORT_VIRTIO_TABLET: u16 = 4;

    /// High bit of `InputDeviceGrant::device_uid` indicating mandatory VT-d `VIRTIO_F_ACCESS_PLATFORM`.
    pub const INPUT_DEV_UID_FLAG_IOMMU: u32 = 1 << 31;

    /// Fixed bounded ring capacities inside the single 4 KiB portal page.
    pub const INPUTDRV_RAW_RING_SLOTS: usize = 64;
    pub const INPUTDRV_KEY_RING_SLOTS: usize = 32;
    pub const INPUTDRV_PTR_RING_SLOTS: usize = 32;
    /// Maximum simultaneous PCIe Modern VirtIO-Input devices granted into `INPUTDRV.ELF` (kbd + mouse + tablet).
    pub const INPUTDRV_MAX_DEVICES: usize = 3;
    /// Stride in bytes of one [`InputDeviceGrant`] inside `InputDrvPortal::device_grants`.
    pub const INPUTPORTAL_DEV_GRANT_STRIDE: usize = 48;

    /// Canonical byte offsets for zero-unsafe `CheckedMmioWindow` access in `os-inputdrv-bin`.
    pub const INPUTPORTAL_OFF_MAGIC: usize = 0;
    pub const INPUTPORTAL_OFF_ABI_VER: usize = 4;
    pub const INPUTPORTAL_OFF_STATE: usize = 6;
    pub const INPUTPORTAL_OFF_GRANT_EPOCH: usize = 8;
    pub const INPUTPORTAL_OFF_TRANSPORT_KIND: usize = 12;
    pub const INPUTPORTAL_OFF_DRIVER_READY: usize = 14;
    pub const INPUTPORTAL_OFF_DEVICE_COUNT: usize = 15;
    pub const INPUTPORTAL_OFF_RAW_PROD_HEAD: usize = 16;
    pub const INPUTPORTAL_OFF_RAW_CONS_TAIL: usize = 20;
    pub const INPUTPORTAL_OFF_KEY_PROD_HEAD: usize = 24;
    pub const INPUTPORTAL_OFF_KEY_CONS_TAIL: usize = 28;
    pub const INPUTPORTAL_OFF_PTR_PROD_HEAD: usize = 32;
    pub const INPUTPORTAL_OFF_PTR_CONS_TAIL: usize = 36;
    pub const INPUTPORTAL_OFF_PROCESSED_EVENTS: usize = 40;
    pub const INPUTPORTAL_OFF_MALFORMED_DROPS: usize = 48;
    pub const INPUTPORTAL_OFF_FOCUS_GEN: usize = 56;
    pub const INPUTPORTAL_OFF_RAW_RING: usize = 64;
    pub const INPUTPORTAL_OFF_KEY_RING: usize = 576;
    pub const INPUTPORTAL_OFF_PTR_RING: usize = 1600;
    pub const INPUTPORTAL_OFF_DEV_GRANTS: usize = 2624;
    /// GUI peripheral gate word (`bit 0 = GuiPointer active`; `0` quiesces all `GuiPointer` hardware).
    pub const INPUTPORTAL_OFF_PERIPHERAL_GATE: usize = 2768;
    /// Counter of hardware pointer polls skipped while `GuiPointer` is quiesced outside Ring 2 GUI.
    pub const INPUTPORTAL_OFF_GUI_QUIESCED_SKIPS: usize = 2772;
    /// Bitmask of `PeripheralClass` active transports (`bit 0..3`: per-slot `PeripheralClass` byte).
    pub const INPUTPORTAL_OFF_DEV_CLASSES: usize = 2776;
    /// Active hardware transport capability bits (`INPUT_TRANSPORT_FLAG_*`) reported truthfully by `INPUTDRV`.
    pub const INPUTPORTAL_OFF_HW_TRANSPORT_MASK: usize = 2780;
    /// Symmetric 16-slot control SQ/CQ header & ring offsets inside existing 4 KiB page (`2784..3840`, +0 pages).
    pub const INPUTDRV_CTRL_RING_SLOTS: usize = 16;
    pub const INPUTPORTAL_OFF_CTRL_SQ_HEAD: usize = 2784;
    pub const INPUTPORTAL_OFF_CTRL_SQ_TAIL: usize = 2788;
    pub const INPUTPORTAL_OFF_CTRL_CQ_HEAD: usize = 2792;
    pub const INPUTPORTAL_OFF_CTRL_CQ_TAIL: usize = 2796;
    pub const INPUTPORTAL_OFF_CTRL_ACK_EPOCH: usize = 2800;
    pub const INPUTPORTAL_OFF_HOST_STATE: usize = 2804;
    pub const INPUTPORTAL_OFF_CTRL_SQ_RING: usize = 2816;
    pub const INPUTPORTAL_OFF_CTRL_CQ_RING: usize = 3328;

    /// Symmetric `InputCtrlSqeDesc::opcode` values (`Ring 0/1 -> INPUTDRV`).
    pub const INPUT_CTRL_OP_NOP: u16 = 0;
    pub const INPUT_CTRL_OP_GATE_SYNC: u16 = 1;
    pub const INPUT_CTRL_OP_RESET_TRANSIENT: u16 = 2;
    pub const INPUT_CTRL_OP_QUERY_HEALTH: u16 = 3;

    /// 32-byte symmetric control SQE submitted to `INPUTDRV.ELF` (`16 x 32 B = 512 B`).
    #[repr(C, align(8))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct InputCtrlSqeDesc {
        pub req_seq: u32,
        pub opcode: u16,
        pub flags: u16,
        pub arg0: u64,
        pub arg1: u64,
        pub gate_epoch: u32,
        pub reserved: u32,
    }

    /// 32-byte symmetric control CQE completed by `INPUTDRV.ELF` (`16 x 32 B = 512 B`).
    #[repr(C, align(8))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct InputCtrlCqeDesc {
        pub req_seq: u32,
        pub ack_epoch: u32,
        pub dev_mask: u32,
        pub status: u16,
        pub host_state: u16,
        pub err_code: u32,
        pub processed_lo: u32,
        pub reserved: [u32; 2],
    }

    const _: () = {
        assert!(core::mem::size_of::<InputCtrlSqeDesc>() == 32);
        assert!(core::mem::size_of::<InputCtrlCqeDesc>() == 32);
        assert!(
            INPUTPORTAL_OFF_CTRL_SQ_RING + INPUTDRV_CTRL_RING_SLOTS * 32
                == INPUTPORTAL_OFF_CTRL_CQ_RING
        );
        assert!(INPUTPORTAL_OFF_CTRL_CQ_RING + INPUTDRV_CTRL_RING_SLOTS * 32 <= INPUTDRV_SHM_BYTES);
    };

    /// Bit inside `INPUTPORTAL_OFF_PERIPHERAL_GATE` permitting `GuiPointer` motion/click polling.
    pub const INPUT_GATE_BIT_GUI_POINTER_ACTIVE: u32 = 1 << 0;
    /// Bit inside `INPUTPORTAL_OFF_PERIPHERAL_GATE` permitting wheel-only viewport scrolling
    /// (enabled in both Ring 2 GUI and `SESS_FULLSCREEN_CONSOLE` while Tier 6 cursor stays hidden).
    pub const INPUT_GATE_BIT_VIEWPORT_SCROLL: u32 = 1 << 1;
    /// Diagnostic mirror bit indicating Domain 4 `CursorLifecycleHsm` permits Tier 6 cursor plane visibility.
    pub const INPUT_GATE_BIT_CURSOR_PLANE_VISIBLE: u32 = 1 << 2;

    /// 48-byte PCIe Modern VirtIO-Input BAR/DMA grant descriptor written by Ring 0 into `InputDrvPortal`.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct InputDeviceGrant {
        pub bar_user_va: u64,
        pub dma_user_va: u64,
        pub dma_iova_base: u64,
        pub bar_len_bytes: u32,
        pub common_off: u32,
        pub notify_off: u32,
        pub notify_mult: u32,
        pub device_off: u32,
        pub device_uid: u32,
    }

    impl InputDeviceGrant {
        pub const EMPTY: Self = Self {
            bar_user_va: 0,
            dma_user_va: 0,
            dma_iova_base: 0,
            bar_len_bytes: 0,
            common_off: 0,
            notify_off: 0,
            notify_mult: 0,
            device_off: 0,
            device_uid: 0,
        };
    }

    /// Single-page (4 KiB) portal for isolated Tier 1 `INPUTDRV.ELF` (VirtIO-Input / xHCI HID).
    #[repr(C, align(64))]
    #[derive(Debug, Clone, Copy)]
    pub struct InputDrvPortal {
        pub magic: u32,
        pub abi_version: u16,
        pub state: u16,
        pub grant_epoch: u32,
        pub transport_kind: u16,
        pub driver_ready: u8,
        pub device_count: u8,
        pub raw_prod_head: u32,
        pub raw_cons_tail: u32,
        pub key_prod_head: u32,
        pub key_cons_tail: u32,
        pub ptr_prod_head: u32,
        pub ptr_cons_tail: u32,
        pub processed_events: u64,
        pub malformed_drops: u64,
        pub focus_generation: u64,
        pub raw_packets: [[u8; 8]; INPUTDRV_RAW_RING_SLOTS],
        pub key_events: [KeyEvent; INPUTDRV_KEY_RING_SLOTS],
        pub ptr_events: [PointerEvent; INPUTDRV_PTR_RING_SLOTS],
        pub device_grants: [InputDeviceGrant; INPUTDRV_MAX_DEVICES],
        pub peripheral_gate: u32,
        pub gui_quiesced_skips: u32,
        pub dev_classes_packed: u32,
        pub hw_transport_mask: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<KeyEvent>() == 32);
        assert!(core::mem::size_of::<PointerEvent>() == 32);
        assert!(core::mem::size_of::<InputDeviceGrant>() == 48);
        assert!(core::mem::offset_of!(InputDrvPortal, raw_packets) == INPUTPORTAL_OFF_RAW_RING);
        assert!(core::mem::offset_of!(InputDrvPortal, key_events) == INPUTPORTAL_OFF_KEY_RING);
        assert!(core::mem::offset_of!(InputDrvPortal, ptr_events) == INPUTPORTAL_OFF_PTR_RING);
        assert!(core::mem::offset_of!(InputDrvPortal, device_grants) == INPUTPORTAL_OFF_DEV_GRANTS);
        assert!(
            core::mem::offset_of!(InputDrvPortal, peripheral_gate)
                == INPUTPORTAL_OFF_PERIPHERAL_GATE
        );
        assert!(
            core::mem::offset_of!(InputDrvPortal, gui_quiesced_skips)
                == INPUTPORTAL_OFF_GUI_QUIESCED_SKIPS
        );
        assert!(
            core::mem::offset_of!(InputDrvPortal, dev_classes_packed)
                == INPUTPORTAL_OFF_DEV_CLASSES
        );
        assert!(
            core::mem::offset_of!(InputDrvPortal, hw_transport_mask)
                == INPUTPORTAL_OFF_HW_TRANSPORT_MASK
        );
        assert!(core::mem::size_of::<InputDrvPortal>() <= INPUTDRV_SHM_BYTES);
    };

    impl InputDrvPortal {
        #[must_use]
        pub const fn new_empty(transport_kind: u16, grant_epoch: u32) -> Self {
            Self {
                magic: INPUTDRV_PORTAL_MAGIC,
                abi_version: ABI_VERSION,
                state: INPUTDRV_STATE_UNBOUND,
                grant_epoch,
                transport_kind,
                driver_ready: 0,
                device_count: 0,
                raw_prod_head: 0,
                raw_cons_tail: 0,
                key_prod_head: 0,
                key_cons_tail: 0,
                ptr_prod_head: 0,
                ptr_cons_tail: 0,
                processed_events: 0,
                malformed_drops: 0,
                focus_generation: 1,
                raw_packets: [[0u8; 8]; INPUTDRV_RAW_RING_SLOTS],
                key_events: [KeyEvent::empty(); INPUTDRV_KEY_RING_SLOTS],
                ptr_events: [PointerEvent::empty(); INPUTDRV_PTR_RING_SLOTS],
                device_grants: [InputDeviceGrant::EMPTY; INPUTDRV_MAX_DEVICES],
                peripheral_gate: 0,
                gui_quiesced_skips: 0,
                dev_classes_packed: 0,
                hw_transport_mask: 0,
            }
        }
    }
}
