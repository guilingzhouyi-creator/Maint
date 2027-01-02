//! OASIS VirtIO 1.2 Input (`0x1AF4:0x1052`) zero-alloc event stream decoder (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap).
//!
//! Decodes raw 8-byte `virtio_input_event` packets (`EV_SYN`, `EV_KEY`, `EV_REL`, `EV_ABS`) into
//! typed `KeyEvent` and `PointerEvent` frames with modifier tracking, button bitmask state,
//! relative/wheel delta coalescing, and tablet absolute coordinate clamping (`0..=32767`).

use os_abi::constants::{
    KEY_CAPSLOCK, KEY_DELETE, KEY_DOWN, KEY_END, KEY_ENTER, KEY_HOME, KEY_LALT, KEY_LCTRL,
    KEY_LEFT, KEY_LSHIFT, KEY_LSUPER, KEY_MENU, KEY_MOD_ALT, KEY_MOD_CAPS, KEY_MOD_CTRL,
    KEY_MOD_SHIFT, KEY_MOD_SUPER, KEY_PGDN, KEY_PGUP, KEY_RALT, KEY_RIGHT, KEY_RSHIFT, KEY_RSUPER,
    KEY_UP,
};
use os_abi::input_abi::{KeyAction, KeyCode, KeyEvent, KeyModifiers};
use os_abi::pointer_abi::{
    PTR_BTN_LEFT, PTR_BTN_MIDDLE, PTR_BTN_RIGHT, PTR_BTN_SIDE4, PTR_BTN_SIDE5,
    PTR_FLAG_HIGH_RES_WHEEL, PTR_FLAG_RELATIVE, PointerEvent, PointerEventKind, PointerSeatRole,
};

use crate::scancode_fsm::{VirtioInputEventRaw, keycode_to_ascii};

pub const VIRTIO_EV_SYN: u16 = 0x00;
pub const VIRTIO_EV_KEY: u16 = 0x01;
pub const VIRTIO_EV_REL: u16 = 0x02;
pub const VIRTIO_EV_ABS: u16 = 0x03;

pub const VIRTIO_SYN_REPORT: u16 = 0;
pub const VIRTIO_SYN_DROPPED: u16 = 3;

pub const VIRTIO_REL_X: u16 = 0x00;
pub const VIRTIO_REL_Y: u16 = 0x01;
pub const VIRTIO_REL_HWHEEL: u16 = 0x06;
pub const VIRTIO_REL_WHEEL: u16 = 0x08;
pub const VIRTIO_REL_WHEEL_HI_RES: u16 = 0x0B;

pub const VIRTIO_ABS_X: u16 = 0x00;
pub const VIRTIO_ABS_Y: u16 = 0x01;

pub const VIRTIO_BTN_LEFT: u16 = 0x110;
pub const VIRTIO_BTN_RIGHT: u16 = 0x111;
pub const VIRTIO_BTN_MIDDLE: u16 = 0x112;
pub const VIRTIO_BTN_SIDE: u16 = 0x113;
pub const VIRTIO_BTN_EXTRA: u16 = 0x114;

/// Decoded output frame emitted by [`VirtioInputDecoder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodedInputEvent {
    Key(KeyEvent),
    Pointer(PointerEvent),
}

/// Pure safe VirtIO-Input (`EV_KEY` / `EV_REL` / `EV_ABS` / `EV_SYN`) stateful frame decoder.
#[derive(Debug, Clone, Copy)]
pub struct VirtioInputDecoder {
    device_uid: u32,
    pointer_slot: u8,
    modifiers: u8,
    buttons: u8,
    acc_dx: i16,
    acc_dy: i16,
    acc_wheel_v: i16,
    acc_wheel_hi_v: i16,
    acc_wheel_h: i16,
    abs_x: i16,
    abs_y: i16,
    abs_x_min: u32,
    abs_x_max: u32,
    abs_y_min: u32,
    abs_y_max: u32,
    has_abs_device: bool,
    has_rel_pending: bool,
    has_abs_pending: bool,
    has_btn_pending: bool,
    has_hi_res_wheel: bool,
    malformed_drops: u64,
}

impl Default for VirtioInputDecoder {
    fn default() -> Self {
        Self::new(0x0105_2001, 0)
    }
}

impl VirtioInputDecoder {
    #[must_use]
    pub const fn new(device_uid: u32, pointer_slot: u8) -> Self {
        Self {
            device_uid,
            pointer_slot,
            modifiers: 0,
            buttons: 0,
            acc_dx: 0,
            acc_dy: 0,
            acc_wheel_v: 0,
            acc_wheel_hi_v: 0,
            acc_wheel_h: 0,
            abs_x: 0,
            abs_y: 0,
            abs_x_min: 0,
            abs_x_max: 32_767,
            abs_y_min: 0,
            abs_y_max: 32_767,
            has_abs_device: false,
            has_rel_pending: false,
            has_abs_pending: false,
            has_btn_pending: false,
            has_hi_res_wheel: false,
            malformed_drops: 0,
        }
    }

    /// Configure hardware `VIRTIO_INPUT_CFG_ABS_INFO` axis bounds for lossless normalization to `0..=32767`.
    pub fn configure_abs_bounds(&mut self, x_min: u32, x_max: u32, y_min: u32, y_max: u32) {
        if x_max > x_min {
            self.abs_x_min = x_min;
            self.abs_x_max = x_max;
            self.has_abs_device = true;
        }
        if y_max > y_min {
            self.abs_y_min = y_min;
            self.abs_y_max = y_max;
            self.has_abs_device = true;
        }
    }

    /// Normalize a raw `EV_ABS` axis value `[min..=max]` to canonical `0..=32767` with half-step rounding.
    #[inline]
    #[must_use]
    pub const fn normalize_abs_axis(raw: u32, min: u32, max: u32) -> i16 {
        if max <= min || (min == 0 && max == 32_767) {
            return if raw > 32_767 { 32_767 } else { raw as i16 };
        }
        let clamped = if raw < min {
            0
        } else if raw > max {
            max - min
        } else {
            raw - min
        };
        let span = (max - min) as u64;
        let scaled = (((clamped as u64) * 32_767u64) + (span >> 1)) / span;
        if scaled > 32_767 {
            32_767
        } else {
            scaled as i16
        }
    }

    /// Returns `true` iff `ev` is a pure absolute coordinate move with zero wheel deltas (safe to coalesce).
    #[inline]
    #[must_use]
    pub const fn is_pure_abs_move(ev: &PointerEvent) -> bool {
        ev.event_kind == PointerEventKind::Move as u8
            && (ev.flags & PTR_FLAG_RELATIVE) == 0
            && ev.wheel_v == 0
            && ev.wheel_h == 0
    }

    #[must_use]
    pub const fn modifiers(&self) -> KeyModifiers {
        KeyModifiers(self.modifiers)
    }

    #[must_use]
    pub const fn buttons(&self) -> u8 {
        self.buttons
    }

    #[must_use]
    pub const fn malformed_drops(&self) -> u64 {
        self.malformed_drops
    }

    /// Clear transient held buttons/modifiers/accumulators after `SYN_DROPPED` or focus resync.
    pub fn reset_transient_state(&mut self) {
        self.modifiers = 0;
        self.buttons = 0;
        self.acc_dx = 0;
        self.acc_dy = 0;
        self.acc_wheel_v = 0;
        self.acc_wheel_hi_v = 0;
        self.acc_wheel_h = 0;
        self.has_rel_pending = false;
        self.has_abs_pending = false;
        self.has_btn_pending = false;
        self.has_hi_res_wheel = false;
    }

    /// Parse raw 8-byte little-endian `virtio_input_event` bytes into a typed struct.
    #[inline]
    #[must_use]
    pub const fn parse_raw_bytes(bytes: [u8; 8]) -> VirtioInputEventRaw {
        VirtioInputEventRaw {
            ev_type: u16::from_le_bytes([bytes[0], bytes[1]]),
            code: u16::from_le_bytes([bytes[2], bytes[3]]),
            value: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        }
    }

    /// Feed one raw 8-byte `virtio_input_event` packet.
    pub fn feed_raw(
        &mut self,
        raw: VirtioInputEventRaw,
        focus_generation: u64,
        now_tick: u64,
    ) -> Option<DecodedInputEvent> {
        match raw.ev_type {
            VIRTIO_EV_KEY => {
                self.handle_key_or_btn(raw.code, raw.value, focus_generation, now_tick)
            }
            VIRTIO_EV_REL => {
                let v = (raw.value as i32).clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
                match raw.code {
                    VIRTIO_REL_X => {
                        self.acc_dx = self.acc_dx.saturating_add(v);
                        self.has_rel_pending = true;
                    }
                    VIRTIO_REL_Y => {
                        self.acc_dy = self.acc_dy.saturating_add(v);
                        self.has_rel_pending = true;
                    }
                    VIRTIO_REL_WHEEL => {
                        self.acc_wheel_v = self.acc_wheel_v.saturating_add(v);
                        self.has_rel_pending = true;
                    }
                    VIRTIO_REL_WHEEL_HI_RES => {
                        // Keep HI_RES (1/120 detent) separate from legacy REL_WHEEL (1 detent)
                        // so Linux/QEMU dual-event EV_SYN bursts never double-count 1 + 120 = 121.
                        self.acc_wheel_hi_v = self.acc_wheel_hi_v.saturating_add(v);
                        self.has_rel_pending = true;
                        self.has_hi_res_wheel = true;
                    }
                    VIRTIO_REL_HWHEEL => {
                        self.acc_wheel_h = self.acc_wheel_h.saturating_add(v);
                        self.has_rel_pending = true;
                    }
                    _ => {
                        self.malformed_drops = self.malformed_drops.saturating_add(1);
                    }
                }
                None
            }
            VIRTIO_EV_ABS => {
                match raw.code {
                    VIRTIO_ABS_X => {
                        self.abs_x =
                            Self::normalize_abs_axis(raw.value, self.abs_x_min, self.abs_x_max);
                        self.has_abs_device = true;
                        self.has_abs_pending = true;
                    }
                    VIRTIO_ABS_Y => {
                        self.abs_y =
                            Self::normalize_abs_axis(raw.value, self.abs_y_min, self.abs_y_max);
                        self.has_abs_device = true;
                        self.has_abs_pending = true;
                    }
                    _ => {
                        self.malformed_drops = self.malformed_drops.saturating_add(1);
                    }
                }
                None
            }
            VIRTIO_EV_SYN if raw.code == VIRTIO_SYN_REPORT => {
                self.flush_pointer_syn(focus_generation)
            }
            VIRTIO_EV_SYN if raw.code == VIRTIO_SYN_DROPPED => {
                self.reset_transient_state();
                None
            }
            VIRTIO_EV_SYN => None,
            _ => {
                self.malformed_drops = self.malformed_drops.saturating_add(1);
                None
            }
        }
    }

    fn handle_key_or_btn(
        &mut self,
        code: u16,
        value: u32,
        focus_generation: u64,
        now_tick: u64,
    ) -> Option<DecodedInputEvent> {
        let btn_bit = match code {
            VIRTIO_BTN_LEFT => PTR_BTN_LEFT,
            VIRTIO_BTN_RIGHT => PTR_BTN_RIGHT,
            VIRTIO_BTN_MIDDLE => PTR_BTN_MIDDLE,
            VIRTIO_BTN_SIDE => PTR_BTN_SIDE4,
            VIRTIO_BTN_EXTRA => PTR_BTN_SIDE5,
            _ => 0,
        };
        if btn_bit != 0 {
            if value == 0 {
                self.buttons &= !btn_bit;
            } else {
                self.buttons |= btn_bit;
            }
            self.has_btn_pending = true;
            return None;
        }
        let action = match value {
            0 => KeyAction::Release,
            1 => KeyAction::Press,
            2 => KeyAction::Repeat,
            _ => {
                self.malformed_drops = self.malformed_drops.saturating_add(1);
                return None;
            }
        };
        let kc = map_evdev_to_keycode(code);
        if kc == 0 {
            self.malformed_drops = self.malformed_drops.saturating_add(1);
            return None;
        }
        self.update_modifiers(kc, action == KeyAction::Release);
        let scalar = if action == KeyAction::Release {
            0
        } else {
            u32::from(keycode_to_ascii(kc, self.modifiers))
        };
        Some(DecodedInputEvent::Key(KeyEvent::new(
            KeyCode(kc),
            action,
            KeyModifiers(self.modifiers),
            scalar,
            focus_generation,
            now_tick,
        )))
    }

    fn flush_pointer_syn(&mut self, focus_generation: u64) -> Option<DecodedInputEvent> {
        if !self.has_rel_pending && !self.has_abs_pending && !self.has_btn_pending {
            return None;
        }
        let wheel_v = if self.has_hi_res_wheel {
            self.acc_wheel_hi_v
        } else {
            self.acc_wheel_v
        };
        let is_abs = (self.has_abs_pending || (self.has_abs_device && self.has_btn_pending))
            && !self.has_rel_pending;
        let kind = if wheel_v != 0 || self.acc_wheel_h != 0 {
            PointerEventKind::Wheel
        } else if self.has_btn_pending {
            PointerEventKind::Button
        } else {
            PointerEventKind::Move
        };
        let mut flags = if is_abs { 0 } else { PTR_FLAG_RELATIVE };
        if self.has_hi_res_wheel {
            flags |= PTR_FLAG_HIGH_RES_WHEEL;
        }
        let (dx, dy) = if is_abs {
            (self.abs_x, self.abs_y)
        } else {
            (self.acc_dx, self.acc_dy)
        };
        let ev = PointerEvent::new(
            kind,
            flags,
            self.device_uid,
            self.buttons,
            self.pointer_slot,
            dx,
            dy,
            wheel_v,
            self.acc_wheel_h,
            PointerSeatRole::Primary,
            focus_generation,
        );
        self.acc_dx = 0;
        self.acc_dy = 0;
        self.acc_wheel_v = 0;
        self.acc_wheel_hi_v = 0;
        self.acc_wheel_h = 0;
        self.has_rel_pending = false;
        self.has_abs_pending = false;
        self.has_btn_pending = false;
        self.has_hi_res_wheel = false;
        Some(DecodedInputEvent::Pointer(ev))
    }

    fn update_modifiers(&mut self, kc: u16, released: bool) {
        let bit = match kc {
            KEY_LSHIFT | KEY_RSHIFT => KEY_MOD_SHIFT,
            KEY_LCTRL => KEY_MOD_CTRL,
            KEY_LALT | KEY_RALT => KEY_MOD_ALT,
            KEY_LSUPER | KEY_RSUPER => KEY_MOD_SUPER,
            KEY_CAPSLOCK => {
                if !released {
                    self.modifiers ^= KEY_MOD_CAPS;
                }
                return;
            }
            _ => return,
        };
        if released {
            self.modifiers &= !bit;
        } else {
            self.modifiers |= bit;
        }
    }
}

/// Translate Linux evdev / VirtIO-Input key codes to GateOS logical keycodes.
#[inline]
#[must_use]
pub const fn map_evdev_to_keycode(code: u16) -> u16 {
    match code {
        1..=88 => code,
        96 => KEY_ENTER,
        97 => KEY_LCTRL,
        100 => KEY_LALT,
        102 => KEY_HOME,
        103 => KEY_UP,
        104 => KEY_PGUP,
        105 => KEY_LEFT,
        106 => KEY_RIGHT,
        107 => KEY_END,
        108 => KEY_DOWN,
        109 => KEY_PGDN,
        111 => KEY_DELETE,
        125 => KEY_LSUPER,
        126 => KEY_RSUPER,
        127 => KEY_MENU,
        _ => 0,
    }
}

// ── Consolidated Submodule: `scancode_fsm` ─────────────────────────────────────
/// Bounded zero-alloc PS/2 Set 1 & `virtio-input` scancode state machine (`0` unsafe, `0` alloc).
///
/// Decodes multi-byte `0xE0` / `0xE1` extended sequences, maintains modifier bitmasks
/// (`Shift/Ctrl/Alt/CapsLock`), and emits focus-generation-stamped [`KeyEvent`] frames.
pub mod scancode_fsm {
    use os_abi::constants::{
        KEY_CAPSLOCK, KEY_ENTER, KEY_LALT, KEY_LCTRL, KEY_LSHIFT, KEY_LSUPER, KEY_MOD_ALT,
        KEY_MOD_CAPS, KEY_MOD_CTRL, KEY_MOD_SHIFT, KEY_MOD_SUPER, KEY_RALT, KEY_RSHIFT, KEY_RSUPER,
        KEY_TAB,
    };
    use os_abi::input::ps2_emergency::ps2_e0_scancode_to_keycode;
    use os_abi::input_abi::{KeyAction, KeyCode, KeyEvent, KeyModifiers, ps2_set1_to_ascii};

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
        let mut code = 0usize;
        while code < 128 {
            lut[code] = ps2_e0_scancode_to_keycode(code as u8);
            code += 1;
        }
        lut
    }

    const fn build_mod_bit_lut() -> [u8; 128] {
        let mut lut = [0u8; 128];
        lut[KEY_LSHIFT as usize] = KEY_MOD_SHIFT;
        lut[KEY_RSHIFT as usize] = KEY_MOD_SHIFT;
        lut[KEY_LCTRL as usize] = KEY_MOD_CTRL;
        lut[KEY_LALT as usize] = KEY_MOD_ALT;
        lut[KEY_RALT as usize] = KEY_MOD_ALT;
        lut[KEY_LSUPER as usize] = KEY_MOD_SUPER;
        lut[KEY_RSUPER as usize] = KEY_MOD_SUPER;
        lut[KEY_CAPSLOCK as usize] = KEY_MOD_CAPS;
        lut
    }

    static E0_KEYCODE_LUT: [u16; 128] = build_e0_keycode_lut();
    static MOD_BIT_LUT: [u8; 128] = build_mod_bit_lut();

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
        pub const fn modifiers(&self) -> KeyModifiers {
            KeyModifiers(self.modifiers)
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
        ) -> Option<KeyEvent> {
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
                KeyAction::Release
            } else {
                KeyAction::Press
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
            Some(KeyEvent::new(
                KeyCode(keycode),
                action,
                KeyModifiers(self.modifiers),
                u32::from(ascii),
                focus_generation,
                now_tick,
            ))
        }

        /// Translate a raw `virtio-input` `EV_KEY` record into the exact same [`KeyEvent`].
        pub fn feed_virtio_event(
            &mut self,
            raw: VirtioInputEventRaw,
            focus_generation: u64,
            now_tick: u64,
        ) -> Option<KeyEvent> {
            if raw.ev_type != VIRTIO_EV_KEY {
                return None;
            }
            let action = match raw.value {
                0 => KeyAction::Release,
                1 => KeyAction::Press,
                2 => KeyAction::Repeat,
                _ => return None,
            };
            self.update_modifiers(raw.code, action == KeyAction::Release);
            let ascii = if action == KeyAction::Release {
                0
            } else {
                keycode_to_ascii(raw.code, self.modifiers)
            };
            Some(KeyEvent::new(
                KeyCode(raw.code),
                action,
                KeyModifiers(self.modifiers),
                u32::from(ascii),
                focus_generation,
                now_tick,
            ))
        }

        #[inline(always)]
        fn update_modifiers(&mut self, keycode: u16, released: bool) {
            if keycode >= 128 {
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
}
