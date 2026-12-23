//! Pure `#![no_std]`, zero-unsafe Tier 0 emergency PS/2 Set-1 & AUX IntelliMouse decoder.
//!
//! Shared between bare-metal `os-kernel` emergency recovery input and host contract tests so
//! scancode/wheel state machines are never duplicated inside Ring 0.

use crate::constants::{
    KEY_BACKSPACE, KEY_DELETE, KEY_DOWN, KEY_END, KEY_ENTER, KEY_ESC, KEY_F1, KEY_F2, KEY_HOME,
    KEY_LEFT, KEY_MOD_CTRL, KEY_MOD_SHIFT, KEY_PGDN, KEY_PGUP, KEY_RIGHT, KEY_TAB, KEY_UP,
};
use crate::input_abi::ps2_set1_to_ascii;
use crate::pointer_abi::PointerEventKind;

/// Compact 13-entry LUT for PS/2 Set-1 `0xE0` navigation scancodes `0x47..=0x53`.
const EXT_NAV_LUT: [u16; 13] = [
    KEY_HOME, KEY_UP, KEY_PGUP, 0, KEY_LEFT, 0, KEY_RIGHT, 0, KEY_END, KEY_DOWN, KEY_PGDN, 0,
    KEY_DELETE,
];

/// Compact Set-1 non-printable / control keys (`(scancode, keycode, ascii)`).
const SPECIAL_KEYS: [(u8, u16, u8); 6] = [
    (0x01, KEY_ESC, 0),
    (0x0E, KEY_BACKSPACE, 0),
    (0x0F, KEY_TAB, b'\t'),
    (0x1C, KEY_ENTER, b'\n'),
    (0x3B, KEY_F1, 0),
    (0x3C, KEY_F2, 0),
];

/// All-zero `.bss`-compatible stateful PS/2 Set-1 + AUX IntelliMouse decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ps2EmergencyDecoder {
    e0_prefix: bool,
    shift_held: bool,
    ctrl_held: bool,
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
            shift_held: false,
            ctrl_held: false,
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

    /// Decode one PS/2 AUX byte into `(kind, buttons, wheel_vertical)` when scroll or buttons change.
    pub fn decode_aux_byte(&mut self, byte: u8) -> Option<(PointerEventKind, u8, i16)> {
        let packet_len = 3 + u8::from(self.aux_has_wheel);
        if self.aux_idx == 0 && (byte & 0xC8) != 0x08 {
            return None;
        }
        self.aux_buf[usize::from(self.aux_idx & 3)] = byte;
        self.aux_idx += 1;
        if self.aux_idx < packet_len {
            return None;
        }
        self.aux_idx = 0;
        let buttons = self.aux_buf[0] & 0x07;
        let wheel_vertical = if self.aux_has_wheel {
            -i16::from(self.aux_buf[3] as i8)
        } else {
            0
        };
        let buttons_changed = buttons != self.aux_prev_buttons;
        self.aux_prev_buttons = buttons;
        if wheel_vertical == 0 && !buttons_changed {
            return None;
        }
        let kind = if wheel_vertical != 0 {
            PointerEventKind::Wheel
        } else {
            PointerEventKind::Button
        };
        Some((kind, buttons, wheel_vertical))
    }

    /// Decode one PS/2 Set-1 scancode into `(keycode, modifiers, ascii)`.
    pub fn decode_set1_scancode(&mut self, scancode: u8) -> Option<(u16, u8, u8)> {
        if scancode == 0xE0 {
            self.e0_prefix = true;
            return None;
        }
        let extended = self.e0_prefix;
        self.e0_prefix = false;
        let released = (scancode & 0x80) != 0;
        let code = scancode & 0x7F;
        if !extended && (code == 0x2A || code == 0x36) {
            self.shift_held = !released;
            return None;
        }
        if code == 0x1D {
            self.ctrl_held = !released;
            return None;
        }
        if released {
            return None;
        }
        let modifiers = (if self.shift_held { KEY_MOD_SHIFT } else { 0 })
            | (if self.ctrl_held { KEY_MOD_CTRL } else { 0 });
        let (keycode, ascii) = if extended {
            let &mapped = EXT_NAV_LUT.get(usize::from(code.wrapping_sub(0x47)))?;
            if mapped == 0 {
                return None;
            }
            (mapped, 0u8)
        } else {
            let mut special_match = None;
            for &(scan_key, keycode_val, ascii_val) in &SPECIAL_KEYS {
                if code == scan_key {
                    special_match = Some((keycode_val, ascii_val));
                    break;
                }
            }
            match special_match {
                Some(pair) => pair,
                None => (u16::from(code), ps2_set1_to_ascii(code, self.shift_held)?),
            }
        };
        Some((keycode, modifiers, ascii))
    }
}
