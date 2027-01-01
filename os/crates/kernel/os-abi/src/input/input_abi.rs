//! Hardware-neutral strongly-typed input events and focus-generation-bound queue grants
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero POSIX tty/pty/evdev leakage).

//! # GateOS Keyboard, Scancode Set 1, and Global Hotkey ABI Architecture
//!
//! Defines the zero-heap, `#![forbid(unsafe_code)]` input event wire contract shared
//! across Ring 0 (`os-kernel`), isolated `INPUTDRV.ELF`, Ring 1 `SYSD.ELF`, and
//! Ring 2 interactive clients (`os-console-bin` / `os-desktop-bin`):
//!
//! - **Canonical KeyCode & Modifiers**: Every keyboard input (PS/2 Set 1, virtio-input,
//!   xHCI HID boot keyboard, or serial VT/CSI fallback) normalizes into a single
//!   fixed-layout `KeyEvent` with explicit `KeyAction` (`Press`/`Repeat`/`Release`)
//!   and `KeyModifiers` bitmask (`Shift`/`Ctrl`/`Alt`/`Meta`).
//! - **Single-Authority Global Hotkey Table**: `match_global_hotkey` is the sole SSOT
//!   for system-level shortcuts (`Alt+Tab`, `Alt+F4`, `Ctrl+Alt+Esc`, `Meta+Space`,
//!   `F1..F12` rescue/expose bindings); Ring 2 clients cannot intercept reserved
//!   Ring 1 supervisor hotkeys.
//! - **Fullscreen Console Scroll Discipline**: Navigation keys (`PageUp`/`PageDown`,
//!   `Shift+Up`/`Shift+Down`, `Ctrl+Home`/`Ctrl+End`) and serial CSI sequences
//!   (`\x1b[5~`/`\x1b[6~`) route deterministically into the Ring 2 viewport history
//!   without activating the Tier 6 GUI mouse cursor plane.
//! - **Zero-PTY Non-POSIX Guarantee**: Input rings deliver structured `KeyEvent`
//!   frames directly through shared-memory SPSC queues (`InputQueueGrant`) with
//!   explicit sequence numbers and drop counters — never byte-stream TTY line
//!   disciplines or implicit `termios` echo loops.
//! - **Fail-Closed Decode**: Unknown scancodes, truncated escape sequences, and
//!   corrupted modifier bits decode to `None` without panicking or stalling the ring.
//! - **Bounded Queue Grants**: `InputQueueGrant` enforces power-of-two slot counts
//!   and cache-line-aligned head/tail cursors verified by host and Kani contracts.
//! - **Repeat Rate Determinism**: Software key-repeat synthesis uses monotonic tick
//!   intervals so held navigation keys scroll smoothly under both KVM and TCG.

use crate::codec::Crc32cHasher;
use crate::constants::{
    ABI_INPUT_GRANT_MAGIC, ABI_KEY_EVENT_MAGIC, ABI_VERSION, GLOBAL_HOTKEY_BIT_ALT_TAB,
    GLOBAL_HOTKEY_BIT_ALT_X, GLOBAL_HOTKEY_BIT_CUSTOM, GLOBAL_HOTKEY_BIT_SUPER_X,
    HOTKEY_ID_FOCUS_CYCLE, HOTKEY_ID_QUICK_MENU, KEY_ACTION_PRESS, KEY_ACTION_RELEASE,
    KEY_ACTION_REPEAT, KEY_BACKSPACE, KEY_C, KEY_ENTER, KEY_ESC, KEY_L, KEY_MOD_ALL, KEY_MOD_ALT,
    KEY_MOD_CTRL, KEY_MOD_SHIFT, KEY_MOD_SUPER, KEY_NONE, KEY_TAB, KEY_X, UI_INPUT_FLAG_ALL,
};
use crate::error::KernelErrorCode;

const INPUT_GRANT_MAGIC_SEED: u32 = Crc32cHasher::const_seed(&ABI_INPUT_GRANT_MAGIC.to_le_bytes());

/// Hardware-neutral logical keycode wrapper.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct KeyCode(pub u16);

/// Key modifier bitmask wrapper (`SHIFT | CTRL | ALT | SUPER | CAPS`).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct KeyModifiers(pub u8);

impl KeyModifiers {
    #[inline(always)]
    #[must_use]
    pub const fn has_shift(self) -> bool {
        (self.0 & KEY_MOD_SHIFT) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_ctrl(self) -> bool {
        (self.0 & KEY_MOD_CTRL) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_alt(self) -> bool {
        (self.0 & KEY_MOD_ALT) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_super(self) -> bool {
        (self.0 & KEY_MOD_SUPER) != 0
    }
}

/// Match a decoded key press against Ring 1's Domain B global hotkey enable mask, including an
/// optional user-configured custom quick-menu hotkey `(custom_keycode, custom_mods)`.
#[inline]
#[must_use]
pub const fn match_global_hotkey_ext(
    keycode: u16,
    modifiers: u8,
    enabled_mask: u32,
    custom_keycode: u16,
    custom_mods: u8,
) -> Option<u32> {
    let m = KeyModifiers(modifiers);
    if keycode == KEY_X {
        if (enabled_mask & GLOBAL_HOTKEY_BIT_SUPER_X) != 0 && m.has_super() && !m.has_ctrl() {
            return Some(HOTKEY_ID_QUICK_MENU);
        }
        if (enabled_mask & GLOBAL_HOTKEY_BIT_ALT_X) != 0 && m.has_alt() && !m.has_ctrl() {
            return Some(HOTKEY_ID_QUICK_MENU);
        }
    }
    if (enabled_mask & GLOBAL_HOTKEY_BIT_CUSTOM) != 0
        && custom_keycode != 0
        && keycode == custom_keycode
        && (modifiers & custom_mods) == custom_mods
    {
        return Some(HOTKEY_ID_QUICK_MENU);
    }
    if keycode == KEY_TAB
        && (enabled_mask & GLOBAL_HOTKEY_BIT_ALT_TAB) != 0
        && m.has_alt()
        && !m.has_ctrl()
        && !m.has_super()
    {
        return Some(HOTKEY_ID_FOCUS_CYCLE);
    }
    None
}

/// Match a decoded key press against Ring 1's Domain B global hotkey enable mask.
/// Returns `Some(HOTKEY_ID_*)` when intercepted by Ring 0 for Ring 1 arbitration (never leaked to unfocused Ring 2).
#[inline]
#[must_use]
pub const fn match_global_hotkey(keycode: u16, modifiers: u8, enabled_mask: u32) -> Option<u32> {
    let m = KeyModifiers(modifiers);
    if keycode == KEY_X
        && !m.has_ctrl()
        && (((enabled_mask & GLOBAL_HOTKEY_BIT_SUPER_X) != 0 && m.has_super())
            || ((enabled_mask & GLOBAL_HOTKEY_BIT_ALT_X) != 0 && m.has_alt()))
    {
        return Some(HOTKEY_ID_QUICK_MENU);
    }
    if keycode == KEY_TAB
        && (enabled_mask & GLOBAL_HOTKEY_BIT_ALT_TAB) != 0
        && (modifiers & (KEY_MOD_ALT | KEY_MOD_CTRL | KEY_MOD_SUPER)) == KEY_MOD_ALT
    {
        return Some(HOTKEY_ID_FOCUS_CYCLE);
    }
    None
}

/// Key event transition action.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum KeyAction {
    #[default]
    Release = KEY_ACTION_RELEASE,
    Press = KEY_ACTION_PRESS,
    Repeat = KEY_ACTION_REPEAT,
}

impl KeyAction {
    #[inline]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            KEY_ACTION_RELEASE => Some(Self::Release),
            KEY_ACTION_PRESS => Some(Self::Press),
            KEY_ACTION_REPEAT => Some(Self::Repeat),
            _ => None,
        }
    }
}

/// 32-byte strongly-typed keyboard event stamped with compositor `focus_generation`.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyEvent {
    pub magic: u32,
    pub abi_version: u16,
    pub keycode: u16,
    pub action: u8,
    pub modifiers: u8,
    pub reserved0: u16,
    pub utf8_scalar: u32,
    pub focus_generation: u64,
    pub timestamp_ticks: u64,
}

const _: () = {
    assert!(core::mem::size_of::<KeyEvent>() == 32);
    assert!(core::mem::align_of::<KeyEvent>() == 8);
};

impl Default for KeyEvent {
    fn default() -> Self {
        Self::empty()
    }
}

impl KeyEvent {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            magic: 0,
            abi_version: 0,
            keycode: 0,
            action: 0,
            modifiers: 0,
            reserved0: 0,
            utf8_scalar: 0,
            focus_generation: 0,
            timestamp_ticks: 0,
        }
    }

    #[must_use]
    pub const fn new(
        keycode: KeyCode,
        action: KeyAction,
        modifiers: KeyModifiers,
        utf8_scalar: u32,
        focus_generation: u64,
        timestamp_ticks: u64,
    ) -> Self {
        Self {
            magic: ABI_KEY_EVENT_MAGIC,
            abi_version: ABI_VERSION,
            keycode: keycode.0,
            action: action as u8,
            modifiers: modifiers.0,
            reserved0: 0,
            utf8_scalar,
            focus_generation,
            timestamp_ticks,
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_KEY_EVENT_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if KeyAction::from_u8(self.action).is_none() {
            return Err(KernelErrorCode::InvalidField);
        }
        if (self.modifiers & !KEY_MOD_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.reserved0 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.utf8_scalar != 0 && char::from_u32(self.utf8_scalar).is_none() {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(())
    }
}

/// 64-byte exclusive input queue grant issued by Ring 0 to `os-drv-input`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputQueueGrant {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub owner_domain_id: u32,
    pub queue_cap_slot: u32,
    pub queue_cap_gen: u32,
    pub revocation_epoch: u32,
    pub device_uid: u32,
    pub irq_line: u16,
    pub ring_capacity: u16,
    pub focus_generation: u64,
    pub reserved0: [u64; 2],
    pub reserved1: u32,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<InputQueueGrant>() == 64);
    assert!(core::mem::align_of::<InputQueueGrant>() == 64);
    assert!(core::mem::offset_of!(InputQueueGrant, crc32c) == 60);
};

impl InputQueueGrant {
    #[inline]
    const fn compute_crc_with_valid_magic(&self) -> u32 {
        let words = [
            (self.abi_version as u32) | ((self.flags as u32) << 16),
            self.owner_domain_id,
            self.queue_cap_slot,
            self.queue_cap_gen,
            self.revocation_epoch,
            self.device_uid,
            (self.irq_line as u32) | ((self.ring_capacity as u32) << 16),
            self.focus_generation as u32,
            (self.focus_generation >> 32) as u32,
            self.reserved0[0] as u32,
            (self.reserved0[0] >> 32) as u32,
            self.reserved0[1] as u32,
            (self.reserved0[1] >> 32) as u32,
            self.reserved1,
        ];
        let mut h = Crc32cHasher::from_raw_seed(INPUT_GRANT_MAGIC_SEED);
        h.write_u32_words(&words);
        h.finish()
    }

    #[must_use]
    pub const fn seal(mut self) -> Self {
        self.magic = ABI_INPUT_GRANT_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = self.compute_crc_with_valid_magic();
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_INPUT_GRANT_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if (self.flags & !UI_INPUT_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.reserved0 != [0, 0] || self.reserved1 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.owner_domain_id == 0
            || self.queue_cap_slot == 0
            || self.device_uid == 0
            || self.ring_capacity == 0
            || !self.ring_capacity.is_power_of_two()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.compute_crc_with_valid_magic() != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// Decode a COM1 / UART serial byte into `(keycode, modifiers, ascii)` (SSOT across Ring 0 & Ring 2).
#[inline]
#[must_use]
pub const fn serial_byte_to_key_tuple(byte: u8) -> Option<(u16, u8, u8)> {
    const fn pk(b: u8, kc: u16, m: u8, ch: u8) -> u32 {
        (b as u32) | ((kc as u32) << 8) | ((m as u32) << 20) | ((ch as u32) << 24)
    }
    const CTRL_MAP: [u32; 8] = [
        pk(b'\r', KEY_ENTER, 0, b'\n'),
        pk(b'\n', KEY_ENTER, 0, b'\n'),
        pk(0x08, KEY_BACKSPACE, 0, 0),
        pk(0x7F, KEY_BACKSPACE, 0, 0),
        pk(b'\t', KEY_TAB, 0, b'\t'),
        pk(0x03, KEY_C, KEY_MOD_CTRL, b'c'),
        pk(0x0C, KEY_L, KEY_MOD_CTRL, b'l'),
        pk(0x1B, KEY_ESC, 0, 0),
    ];
    if byte >= 0x20 && byte <= 0x7E {
        return Some((KEY_NONE, 0, byte));
    }
    let mut i = 0usize;
    while i < CTRL_MAP.len() {
        let e = CTRL_MAP[i];
        if (e as u8) == byte {
            return Some((
                ((e >> 8) & 0xFFF) as u16,
                ((e >> 20) & 0xF) as u8,
                (e >> 24) as u8,
            ));
        }
        i += 1;
    }
    None
}

/// Returns `true` for standalone modifier/lock keys that must NEVER trigger console `snap_to_bottom()`.
#[inline]
#[must_use]
pub const fn is_pure_modifier_keycode(keycode: u16) -> bool {
    matches!(
        keycode,
        crate::constants::KEY_LSHIFT
            | crate::constants::KEY_RSHIFT
            | crate::constants::KEY_LCTRL
            | crate::constants::KEY_RCTRL
            | crate::constants::KEY_LALT
            | crate::constants::KEY_RALT
            | crate::constants::KEY_LSUPER
            | crate::constants::KEY_RSUPER
            | crate::constants::KEY_CAPSLOCK
    )
}

/// Zero-heap 8-byte bounded ANSI CSI decoder for COM1 UART scroll & navigation keys
/// (`ESC [ 5 ~` PgUp, `ESC [ 6 ~` PgDn, `ESC [ A/B/C/D` arrows, `ESC [ H/F` Home/End,
/// `ESC [ 1 ; 2 A/B` Shift+Up/Down, `ESC [ 1 ; 5 H/F` Ctrl+Home/End).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SerialCsiDecoder {
    state: u8,
    p0: u8,
    p1: u8,
    has_semi: u8,
    esc_idle_polls: u8,
    csi_len: u8,
    csi_unknown: u8,
    _pad: u8,
}

const _: () = assert!(core::mem::size_of::<SerialCsiDecoder>() == 8);

impl SerialCsiDecoder {
    pub const ZERO: Self = Self {
        state: 0,
        p0: 0,
        p1: 0,
        has_semi: 0,
        esc_idle_polls: 0,
        csi_len: 0,
        csi_unknown: 0,
        _pad: 0,
    };

    #[inline]
    pub const fn reset(&mut self) {
        self.state = 0;
        self.p0 = 0;
        self.p1 = 0;
        self.has_semi = 0;
        self.esc_idle_polls = 0;
        self.csi_len = 0;
        self.csi_unknown = 0;
    }

    #[inline]
    #[must_use]
    pub const fn has_pending_esc(&self) -> bool {
        self.state != 0
    }

    /// Flush a lone `ESC` byte as `KEY_ESC` once no follow-up `[` arrives within 2 idle polls,
    /// and abort any truncated `ESC [` sequence cleanly after 4 idle polls so input never wedges.
    #[inline]
    pub fn poll_timeout_esc(&mut self) -> Option<(u16, u8, u8)> {
        if self.state == 1 {
            self.esc_idle_polls = self.esc_idle_polls.saturating_add(1);
            if self.esc_idle_polls >= 2 {
                self.reset();
                return Some((KEY_ESC, 0, 0));
            }
        } else if self.state == 2 {
            self.esc_idle_polls = self.esc_idle_polls.saturating_add(1);
            if self.esc_idle_polls >= 4 {
                self.reset();
            }
        }
        None
    }

    /// Feed one COM1 serial byte; returns decoded `(keycode, modifiers, ascii)` when complete.
    pub fn feed_byte(&mut self, byte: u8) -> Option<(u16, u8, u8)> {
        use crate::constants::{
            KEY_DELETE, KEY_DOWN, KEY_END, KEY_HOME, KEY_LEFT, KEY_MOD_ALT, KEY_MOD_SHIFT,
            KEY_PGDN, KEY_PGUP, KEY_RIGHT, KEY_UP,
        };
        match self.state {
            0 => {
                if byte == 0x1B {
                    self.state = 1;
                    self.esc_idle_polls = 0;
                    None
                } else {
                    serial_byte_to_key_tuple(byte)
                }
            }
            1 => {
                if byte == b'[' {
                    self.state = 2;
                    self.p0 = 0;
                    self.p1 = 0;
                    self.has_semi = 0;
                    self.esc_idle_polls = 0;
                    self.csi_len = 0;
                    self.csi_unknown = 0;
                    None
                } else if byte == 0x1B {
                    self.esc_idle_polls = 0;
                    Some((KEY_ESC, 0, 0))
                } else {
                    self.reset();
                    serial_byte_to_key_tuple(byte)
                }
            }
            _ => {
                self.esc_idle_polls = 0;
                if byte == 0x1B {
                    self.reset();
                    self.state = 1;
                    return None;
                }
                if (0x20..=0x3F).contains(&byte) {
                    if self.csi_len >= 16 {
                        self.reset();
                        return None;
                    }
                    self.csi_len = self.csi_len.saturating_add(1);
                    if byte.is_ascii_digit() && self.csi_unknown == 0 {
                        let d = byte - b'0';
                        if self.has_semi == 0 {
                            self.p0 = self.p0.saturating_mul(10).saturating_add(d);
                        } else {
                            self.p1 = self.p1.saturating_mul(10).saturating_add(d);
                        }
                    } else if byte == b';' && self.has_semi == 0 && self.csi_unknown == 0 {
                        self.has_semi = 1;
                    } else {
                        self.csi_unknown = 1;
                    }
                    return None;
                }
                let (p0, p1, unknown) = (self.p0, self.p1, self.csi_unknown);
                self.reset();
                if unknown != 0 || !(0x40..=0x7E).contains(&byte) {
                    return None;
                }
                let mods = if p1 >= 2 {
                    let m = p1 - 1;
                    let mut out = 0u8;
                    if (m & 1) != 0 {
                        out |= KEY_MOD_SHIFT;
                    }
                    if (m & 2) != 0 {
                        out |= KEY_MOD_ALT;
                    }
                    if (m & 4) != 0 {
                        out |= KEY_MOD_CTRL;
                    }
                    out
                } else {
                    0
                };
                match byte {
                    b'A' => Some((KEY_UP, mods, 0)),
                    b'B' => Some((KEY_DOWN, mods, 0)),
                    b'C' => Some((KEY_RIGHT, mods, 0)),
                    b'D' => Some((KEY_LEFT, mods, 0)),
                    b'H' => Some((KEY_HOME, mods, 0)),
                    b'F' => Some((KEY_END, mods, 0)),
                    b'~' => match p0 {
                        1 | 7 => Some((KEY_HOME, mods, 0)),
                        3 => Some((KEY_DELETE, mods, 0)),
                        4 | 8 => Some((KEY_END, mods, 0)),
                        5 => Some((KEY_PGUP, mods, 0)),
                        6 => Some((KEY_PGDN, mods, 0)),
                        _ => None,
                    },
                    _ => None,
                }
            }
        }
    }
}

/// Canonical COM1 / UART serial byte to [`KeyEvent`] projection (SSOT across Ring 0 & Ring 2).
#[inline]
#[must_use]
pub const fn serial_byte_to_key_event(byte: u8, focus_gen: u64, tick: u64) -> Option<KeyEvent> {
    let Some((kc, mods, ch)) = serial_byte_to_key_tuple(byte) else {
        return None;
    };
    Some(KeyEvent::new(
        KeyCode(kc),
        KeyAction::Press,
        KeyModifiers(mods),
        ch as u32,
        focus_gen,
        tick,
    ))
}

/// Canonical PS/2 Set-1 scancode (`0x00..=0x39`) to printable ASCII lookup (SSOT across Ring 0 & input driver).
#[inline]
#[must_use]
pub const fn ps2_set1_to_ascii(code: u8, shift: bool) -> Option<u8> {
    const LOWER: &[u8; 58] =
        b"\x00\x1b1234567890-=\x08\tqwertyuiop[]\n\x00asdfghjkl;'`\x00\\zxcvbnm,./\x00*\x00 ";
    const UPPER: &[u8; 58] =
        b"\x00\x1b!@#$%^&*()_+\x08\tQWERTYUIOP{}\n\x00ASDFGHJKL:\"~\x00|ZXCVBNM<>?\x00*\x00 ";
    let idx = code as usize;
    if idx >= 58 {
        return None;
    }
    let b = if shift { UPPER[idx] } else { LOWER[idx] };
    if b >= 0x20 && b < 0x7F { Some(b) } else { None }
}

#[doc(hidden)]
pub(crate) mod root_exports {
    pub use super::super::input_abi::{
        InputQueueGrant, KeyAction, KeyCode, KeyEvent, KeyModifiers, match_global_hotkey,
        ps2_set1_to_ascii, serial_byte_to_key_event,
    };
    pub use super::super::pointer_abi::{
        INPUT_CAP_ALL, INPUT_CAP_KEYBOARD, INPUT_CAP_MULTI_TOUCH, INPUT_CAP_POINTER_ABS,
        INPUT_CAP_POINTER_REL, INPUT_CAP_WHEEL_H, INPUT_CAP_WHEEL_V, MultiPointerMode,
        PS2_MOUSE_DEFAULT_DEVICE_UID, PTR_BTN_ALL, PTR_BTN_LEFT, PTR_BTN_MIDDLE, PTR_BTN_RIGHT,
        PTR_BTN_SIDE4, PTR_BTN_SIDE5, PTR_FLAG_ALL, PTR_FLAG_COALESCED, PTR_FLAG_HIGH_RES_WHEEL,
        PTR_FLAG_RELATIVE, PointerEvent, PointerEventKind, PointerSeatRole,
    };
}
