//! Bounded zero-alloc PS/2 Set 1 & `virtio-input` scancode state machine (`0` unsafe, `0` alloc).
//!
//! Decodes multi-byte `0xE0` / `0xE1` extended sequences, maintains modifier bitmasks
//! (`Shift/Ctrl/Alt/CapsLock`), and emits focus-generation-stamped [`KeyEventV2`] frames.

use os_abi::constants::{
    KEY_CAPSLOCK, KEY_DELETE, KEY_DOWN, KEY_END, KEY_ENTER, KEY_HOME, KEY_LALT, KEY_LCTRL,
    KEY_LEFT, KEY_LSHIFT, KEY_MOD_ALT, KEY_MOD_CAPS, KEY_MOD_CTRL, KEY_MOD_SHIFT, KEY_PGDN,
    KEY_PGUP, KEY_RIGHT, KEY_RSHIFT, KEY_TAB, KEY_UP,
};
use os_abi::input_abi::{KeyActionV2, KeyCodeV2, KeyEventV2, KeyModifiersV2, ps2_set1_to_ascii};

/// Raw VirtIO 1.2 `virtio_input_event` wire record (8 B, `EV_KEY = 1`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioInputEventRaw {
    pub ev_type: u16,
    pub code: u16,
    pub value: u32,
}

const VIRTIO_EV_KEY: u16 = 1;

const fn build_e0_keycode_lut() -> [u16; 128] {
    let mut lut = [0u16; 128];
    lut[0x47] = KEY_HOME;
    lut[0x48] = KEY_UP;
    lut[0x49] = KEY_PGUP;
    lut[0x4B] = KEY_LEFT;
    lut[0x4D] = KEY_RIGHT;
    lut[0x4F] = KEY_END;
    lut[0x50] = KEY_DOWN;
    lut[0x51] = KEY_PGDN;
    lut[0x53] = KEY_DELETE;
    lut[0x1C] = KEY_ENTER;
    lut[0x1D] = KEY_LCTRL;
    lut[0x38] = KEY_LALT;
    lut
}

const fn build_mod_bit_lut() -> [u8; 64] {
    let mut lut = [0u8; 64];
    lut[KEY_LSHIFT as usize] = KEY_MOD_SHIFT;
    lut[KEY_RSHIFT as usize] = KEY_MOD_SHIFT;
    lut[KEY_LCTRL as usize] = KEY_MOD_CTRL;
    lut[KEY_LALT as usize] = KEY_MOD_ALT;
    lut[KEY_CAPSLOCK as usize] = KEY_MOD_CAPS;
    lut
}

static E0_KEYCODE_LUT: [u16; 128] = build_e0_keycode_lut();
static MOD_BIT_LUT: [u8; 64] = build_mod_bit_lut();

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ExtState {
    #[default]
    Base,
    E0,
    E1Skip(u8),
}

/// Pure safe PS/2 Set 1 scancode decoder (default x86/QEMU translated scancode stream).
#[derive(Debug, Clone, Copy, Default)]
pub struct ScancodeSet1Fsm {
    state: ExtState,
    modifiers: u8,
    malformed_bytes: u64,
}

impl ScancodeSet1Fsm {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: ExtState::Base,
            modifiers: 0,
            malformed_bytes: 0,
        }
    }

    #[must_use]
    pub const fn modifiers(&self) -> KeyModifiersV2 {
        KeyModifiersV2(self.modifiers)
    }

    #[must_use]
    pub const fn malformed_bytes(&self) -> u64 {
        self.malformed_bytes
    }

    /// Feed one raw PS/2 Set 1 byte; self-heals cleanly on truncated/malformed sequences.
    #[inline]
    pub fn feed_byte(
        &mut self,
        byte: u8,
        focus_generation: u64,
        now_tick: u64,
    ) -> Option<KeyEventV2> {
        match self.state {
            ExtState::E1Skip(rem) => {
                self.state = if rem <= 1 {
                    ExtState::Base
                } else {
                    ExtState::E1Skip(rem - 1)
                };
                return None;
            }
            ExtState::Base => {
                if byte == 0xE0 {
                    self.state = ExtState::E0;
                    return None;
                }
                if byte == 0xE1 {
                    self.state = ExtState::E1Skip(2);
                    return None;
                }
                if byte == 0x00 || byte == 0xFF {
                    self.malformed_bytes = self.malformed_bytes.saturating_add(1);
                    return None;
                }
            }
            ExtState::E0 => {}
        }

        let is_ext = self.state == ExtState::E0;
        self.state = ExtState::Base;
        let released = (byte & 0x80) != 0;
        let make = byte & 0x7F;
        let action = if released {
            KeyActionV2::Release
        } else {
            KeyActionV2::Press
        };

        let keycode = if is_ext {
            let mapped = E0_KEYCODE_LUT[usize::from(make)];
            if mapped == 0 {
                self.malformed_bytes = self.malformed_bytes.saturating_add(1);
                return None;
            }
            mapped
        } else {
            u16::from(make)
        };

        self.update_modifiers(keycode, released);
        let ascii = if released {
            0
        } else {
            keycode_to_ascii(keycode, self.modifiers)
        };
        Some(KeyEventV2::new(
            KeyCodeV2(keycode),
            action,
            KeyModifiersV2(self.modifiers),
            u32::from(ascii),
            focus_generation,
            now_tick,
        ))
    }

    /// Translate a raw `virtio-input` `EV_KEY` record into the exact same [`KeyEventV2`].
    pub fn feed_virtio_event(
        &mut self,
        raw: VirtioInputEventRaw,
        focus_generation: u64,
        now_tick: u64,
    ) -> Option<KeyEventV2> {
        if raw.ev_type != VIRTIO_EV_KEY {
            return None;
        }
        let action = match raw.value {
            0 => KeyActionV2::Release,
            1 => KeyActionV2::Press,
            2 => KeyActionV2::Repeat,
            _ => return None,
        };
        self.update_modifiers(raw.code, action == KeyActionV2::Release);
        let ascii = if action == KeyActionV2::Release {
            0
        } else {
            keycode_to_ascii(raw.code, self.modifiers)
        };
        Some(KeyEventV2::new(
            KeyCodeV2(raw.code),
            action,
            KeyModifiersV2(self.modifiers),
            u32::from(ascii),
            focus_generation,
            now_tick,
        ))
    }

    #[inline(always)]
    fn update_modifiers(&mut self, keycode: u16, released: bool) {
        if keycode >= 64 {
            return;
        }
        let bit = MOD_BIT_LUT[usize::from(keycode)];
        if bit == 0 {
            return;
        }
        if bit == KEY_MOD_CAPS {
            if !released {
                self.modifiers ^= KEY_MOD_CAPS;
            }
            return;
        }
        if released {
            self.modifiers &= !bit;
        } else {
            self.modifiers |= bit;
        }
    }
}

const fn build_keycode_ascii_lut() -> [[u8; 58]; 4] {
    let mut lut = [[0u8; 58]; 4];
    let mut mode = 0usize;
    while mode < 4 {
        let shift = (mode & 1) != 0;
        let caps = (mode & 2) != 0;
        let mut kc = 0usize;
        while kc < 58 {
            let b = if kc == KEY_TAB as usize {
                b'\t'
            } else if kc == KEY_ENTER as usize {
                b'\n'
            } else if let Some(ch) = ps2_set1_to_ascii(kc as u8, shift) {
                if caps && ch >= b'a' && ch <= b'z' {
                    ch - 32
                } else if caps && ch >= b'A' && ch <= b'Z' {
                    ch + 32
                } else {
                    ch
                }
            } else {
                0
            };
            lut[mode][kc] = b;
            kc += 1;
        }
        mode += 1;
    }
    lut
}

static KEYCODE_ASCII_LUT: [[u8; 58]; 4] = build_keycode_ascii_lut();

/// Map standard US QWERTY logical keycode + modifier mask to printable ASCII via `os_abi::ps2_set1_to_ascii` SSOT.
#[inline(always)]
#[must_use]
pub const fn keycode_to_ascii(keycode: u16, modifiers: u8) -> u8 {
    if keycode >= 58 {
        return 0;
    }
    let mode = (((modifiers & KEY_MOD_SHIFT) != 0) as usize)
        | ((((modifiers & KEY_MOD_CAPS) != 0) as usize) << 1);
    KEYCODE_ASCII_LUT[mode][keycode as usize]
}
