//! Hardware-neutral strongly-typed pointer, scroll-wheel, and dual-mouse arbitration ABI
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, 32-byte `PointerEventV2`, zero heap).

use crate::constants::{ABI_POINTER_EVENT_MAGIC, ABI_VERSION};
use crate::error::KernelErrorCode;

/// Default device UID assigned to boot-time PS/2 AUX mouse before Ring 1 bus enumeration binds.
pub const PS2_MOUSE_DEFAULT_DEVICE_UID: u32 = 0x0000_0201;

/// Pointer event flags (`PointerEventV2::flags`).
pub const PTR_FLAG_RELATIVE: u8 = 1 << 0;
pub const PTR_FLAG_HIGH_RES_WHEEL: u8 = 1 << 1;
pub const PTR_FLAG_COALESCED: u8 = 1 << 2;
pub const PTR_FLAG_ALL: u8 = PTR_FLAG_RELATIVE | PTR_FLAG_HIGH_RES_WHEEL | PTR_FLAG_COALESCED;

/// Pointer button state bitmask (`PointerEventV2::buttons`).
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
pub struct PointerEventV2 {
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
    assert!(core::mem::size_of::<PointerEventV2>() == 32);
    assert!(core::mem::align_of::<PointerEventV2>() == 8);
};

impl Default for PointerEventV2 {
    fn default() -> Self {
        Self::empty()
    }
}

impl PointerEventV2 {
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
