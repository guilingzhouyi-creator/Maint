//! Bare-metal COM1 & PS/2 Set 1 scancode-to-`KeyEventV2` decoder (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use core::sync::atomic::{AtomicU32, Ordering};

use os_abi::console_shm::{SHM_INPUT_RING_PROD_HEAD_OFF, SHM_INPUT_RING_SLOTS_OFF};
use os_abi::constants::{
    KERN_CONSOLE_SHM_INPUT_CONS_OFF, KERN_CONSOLE_SHM_INPUT_RING_OFF,
    KERN_CONSOLE_SHM_POINTER_CONS_OFF, KERN_CONSOLE_SHM_POINTER_RING_OFF,
    KERN_CONSOLE_SHM_POINTER_SLOTS, KEY_BACKSPACE, KEY_DELETE, KEY_DOWN, KEY_END, KEY_ENTER,
    KEY_ESC, KEY_F1, KEY_F2, KEY_HOME, KEY_LEFT, KEY_MOD_CTRL, KEY_MOD_SHIFT, KEY_PGDN, KEY_PGUP,
    KEY_RIGHT, KEY_TAB, KEY_UP,
};
use os_abi::input_abi::{
    KeyActionV2, KeyCodeV2, KeyEventV2, KeyModifiersV2, ps2_set1_to_ascii, serial_byte_to_key_event,
};
use os_abi::pointer_abi::{
    PS2_MOUSE_DEFAULT_DEVICE_UID, PTR_FLAG_RELATIVE, PointerEventKind, PointerEventV2,
    PointerSeatRole,
};
use os_arch_x86_64::Uart16550;
use os_arch_x86_64::ps2_port::{Ps2PortByte, ps2_io_port, try_read_ps2_byte};

const PS2_STS_OBF: u8 = 1 << 0;
const PS2_STS_IBF: u8 = 1 << 1;
const PS2_STS_AUX: u8 = 1 << 5;

const PTR_RING_REL_OFF: usize =
    KERN_CONSOLE_SHM_POINTER_RING_OFF - KERN_CONSOLE_SHM_INPUT_RING_OFF as usize;
const PTR_CONS_REL_OFF: usize = KERN_CONSOLE_SHM_POINTER_CONS_OFF - KERN_CONSOLE_SHM_INPUT_CONS_OFF;

/// Compact 13-entry LUT for PS/2 Set-1 `0xE0` navigation scancodes `0x47..=0x53` (smaller `.text` than match).
const EXT_NAV_LUT: [u16; 13] = [
    KEY_HOME, KEY_UP, KEY_PGUP, 0, KEY_LEFT, 0, KEY_RIGHT, 0, KEY_END, KEY_DOWN, KEY_PGDN, 0,
    KEY_DELETE,
];

const SPECIAL_KEYS: [(u8, u16, u8); 6] = [
    (0x01, KEY_ESC, 0),
    (0x0E, KEY_BACKSPACE, 0),
    (0x0F, KEY_TAB, b'\t'),
    (0x1C, KEY_ENTER, b'\n'),
    (0x3B, KEY_F1, 0),
    (0x3C, KEY_F2, 0),
];

/// Stateful modifier/prefix + PS/2 AUX IntelliMouse tracker.
pub struct InputDecoderState {
    e0_prefix: bool,
    shift_held: bool,
    ctrl_held: bool,
    aux_buf: [u8; 4],
    aux_idx: u8,
    aux_has_wheel: bool,
    aux_prev_buttons: u8,
}

#[cold]
#[inline(never)]
fn ps2_io_wait(is_cmd: bool, write_val: Option<u8>) -> u8 {
    let (mask, want) = if write_val.is_some() {
        (PS2_STS_IBF, 0)
    } else {
        (PS2_STS_OBF | PS2_STS_AUX, PS2_STS_OBF | PS2_STS_AUX)
    };
    for _ in 0..256u16 {
        if (ps2_io_port(true, None) & mask) == want {
            let r = ps2_io_port(is_cmd, write_val);
            return if write_val.is_some() { 1 } else { r };
        }
    }
    0
}

#[cold]
#[inline(never)]
fn ps2_send_aux(val: u8) -> u8 {
    if ps2_io_wait(true, Some(0xD4)) == 0 || ps2_io_wait(false, Some(val)) == 0 {
        return 0;
    }
    ps2_io_wait(false, None)
}

impl InputDecoderState {
    /// Probe PS/2 AUX IntelliMouse (4-byte wheel vs 3-byte fallback) once at boot (`opt-level="z"`).
    #[cold]
    pub fn init_ps2_mouse(&mut self) {
        static SEQ: [u8; 7] = [0xF3, 200, 0xF3, 100, 0xF3, 80, 0xF2];
        self.aux_idx = 0;
        let mut wheel = false;
        if ps2_io_wait(true, Some(0xA8)) != 0 {
            let mut last = 0u8;
            for &b in &SEQ {
                last = ps2_send_aux(b);
            }
            if last == 0xFA {
                let id = ps2_io_wait(false, None);
                wheel = id == 3 || id == 4;
            }
            let _ = ps2_send_aux(0xF4);
        }
        self.aux_has_wheel = wheel;
    }

    /// Decode one PS/2 AUX byte into `(kind, buttons, wheel_v)` when scroll-wheel or buttons change
    /// (suppresses silent cursor jitter so moving the mouse across console burns zero wakeups).
    pub fn decode_ps2_aux_tuple(&mut self, b: u8) -> Option<(PointerEventKind, u8, i16)> {
        let pkt_len = 3 + u8::from(self.aux_has_wheel);
        if self.aux_idx == 0 && (b & 0xC8) != 0x08 {
            return None;
        }
        self.aux_buf[usize::from(self.aux_idx & 3)] = b;
        self.aux_idx += 1;
        if self.aux_idx < pkt_len {
            return None;
        }
        self.aux_idx = 0;
        let buttons = self.aux_buf[0] & 0x07;
        let wheel_v = if self.aux_has_wheel {
            -i16::from(self.aux_buf[3] as i8)
        } else {
            0
        };
        let btn_changed = buttons != self.aux_prev_buttons;
        self.aux_prev_buttons = buttons;
        if wheel_v == 0 && !btn_changed {
            return None;
        }
        let kind = if wheel_v != 0 {
            PointerEventKind::Wheel
        } else {
            PointerEventKind::Button
        };
        Some((kind, buttons, wheel_v))
    }

    /// Decode one PS/2 Set-1 scancode into `(keycode, mods, ascii)`.
    pub fn decode_ps2_set1_tuple(&mut self, sc: u8) -> Option<(u16, u8, u8)> {
        if sc == 0xE0 {
            self.e0_prefix = true;
            return None;
        }
        let ext = self.e0_prefix;
        self.e0_prefix = false;
        let released = (sc & 0x80) != 0;
        let code = sc & 0x7F;
        if !ext && (code == 0x2A || code == 0x36) {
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
        let mods = (if self.shift_held { KEY_MOD_SHIFT } else { 0 })
            | (if self.ctrl_held { KEY_MOD_CTRL } else { 0 });
        let (kc, ch) = if ext {
            let &k = EXT_NAV_LUT.get(usize::from(code.wrapping_sub(0x47)))?;
            if k == 0 {
                return None;
            }
            (k, 0u8)
        } else {
            let mut found = None;
            for &(sc_code, k, c) in &SPECIAL_KEYS {
                if code == sc_code {
                    found = Some((k, c));
                    break;
                }
            }
            match found {
                Some(pair) => pair,
                None => (u16::from(code), ps2_set1_to_ascii(code, self.shift_held)?),
            }
        };
        Some((kc, mods, ch))
    }
}

// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
#[inline(never)]
// SAFETY: Caller guarantees `ring_va` (Page 2), `cons_va` (Page 3) are valid SPSC endpoints and `src` points to 32 aligned bytes.
unsafe fn push_spsc_event32(ring_va: usize, cons_va: usize, slots: u32, src: *const u64) -> bool {
    let mask = slots - 1;
    // SAFETY: Caller guarantees `ring_va` (Page 2) and `cons_va` (Page 3) are validated HHDM SPSC ring regions.
    unsafe {
        let prod = &*((ring_va + SHM_INPUT_RING_PROD_HEAD_OFF) as *const AtomicU32);
        let cons = &*(cons_va as *const AtomicU32);
        let head = prod.load(Ordering::Relaxed);
        let tail = cons.load(Ordering::Acquire);
        if head.wrapping_sub(tail) >= slots {
            return false;
        }
        let idx = (head & mask) as usize;
        let dst = ((ring_va + SHM_INPUT_RING_SLOTS_OFF) as *mut [u64; 4]).add(idx);
        core::ptr::write_volatile(dst, *(src as *const [u64; 4]));
        prod.store(head.wrapping_add(1), Ordering::Release);
        true
    }
}

/// Pump COM1 + PS/2 keyboard & AUX mouse wheel events into Domain C1 `InputRing`/`PointerRing`.
///
/// # Safety
/// `ring_va` and `cons_va` must point to validated HHDM-mapped Page 2/3 SHM bases with power-of-two `slots`.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: Caller guarantees `ring_va` and `cons_va` point to validated HHDM-mapped Page 2/3 SHM bases.
pub unsafe fn pump_shm_input_events(
    ring_va: usize,
    cons_va: usize,
    slots: u32,
    focus_generation: u64,
    tick_seq: u64,
    decoder: &mut InputDecoderState,
) -> u64 {
    let mut pushed = 0u64;
    let serial = Uart16550::com1();
    for _ in 0..8 {
        let Some(b) = serial.try_read_byte() else {
            break;
        };
        if let Some(ev) = serial_byte_to_key_event(b, focus_generation, tick_seq) {
            // SAFETY: `KeyEventV2` is `#[repr(C, align(8))]` exact 32 bytes (`[u64; 4]`).
            pushed += u64::from(unsafe {
                push_spsc_event32(ring_va, cons_va, slots, (&raw const ev).cast())
            });
        }
    }
    for _ in 0..16 {
        let Some(pb) = try_read_ps2_byte() else {
            break;
        };
        match pb {
            Ps2PortByte::Keyboard(sc) => {
                if let Some((kc, mods, ch)) = decoder.decode_ps2_set1_tuple(sc) {
                    let ev = KeyEventV2::new(
                        KeyCodeV2(kc),
                        KeyActionV2::Press,
                        KeyModifiersV2(mods),
                        u32::from(ch),
                        focus_generation,
                        tick_seq,
                    );
                    // SAFETY: `KeyEventV2` is `#[repr(C, align(8))]` exact 32 bytes (`[u64; 4]`).
                    pushed += u64::from(unsafe {
                        push_spsc_event32(ring_va, cons_va, slots, (&raw const ev).cast())
                    });
                }
            }
            Ps2PortByte::AuxMouse(b) => {
                if let Some((kind, buttons, wheel_v)) = decoder.decode_ps2_aux_tuple(b) {
                    let pev = PointerEventV2::new(
                        kind,
                        PTR_FLAG_RELATIVE,
                        PS2_MOUSE_DEFAULT_DEVICE_UID,
                        buttons,
                        0,
                        0,
                        0,
                        wheel_v,
                        0,
                        PointerSeatRole::Primary,
                        focus_generation,
                    );
                    // SAFETY: `PointerEventV2` is `#[repr(C, align(8))]` exact 32 bytes; offsets compile-time verified.
                    pushed += u64::from(unsafe {
                        push_spsc_event32(
                            ring_va + PTR_RING_REL_OFF,
                            cons_va + PTR_CONS_REL_OFF,
                            KERN_CONSOLE_SHM_POINTER_SLOTS as u32,
                            (&raw const pev).cast(),
                        )
                    });
                }
            }
        }
    }
    if pushed == 0 && !crate::arch_bringup::is_timer_armed() {
        core::hint::spin_loop();
    }
    pushed
}
