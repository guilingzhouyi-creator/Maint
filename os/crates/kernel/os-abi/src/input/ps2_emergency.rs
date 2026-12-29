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
