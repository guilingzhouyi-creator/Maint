//! Bare-metal COM1 & PS/2 Set 1 scancode-to-`KeyEventV2` decoder (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use core::sync::atomic::{AtomicU32, Ordering};

use os_abi::console_shm::{SHM_INPUT_RING_PROD_HEAD_OFF, SHM_INPUT_RING_SLOTS_OFF};
use os_abi::constants::{
    KEY_BACKSPACE, KEY_DELETE, KEY_DOWN, KEY_END, KEY_ENTER, KEY_ESC, KEY_F1, KEY_F2, KEY_HOME,
    KEY_LEFT, KEY_MOD_CTRL, KEY_MOD_SHIFT, KEY_PGDN, KEY_PGUP, KEY_RIGHT, KEY_TAB, KEY_UP,
};
use os_abi::input_abi::{
    KeyActionV2, KeyCodeV2, KeyEventV2, KeyModifiersV2, ps2_set1_to_ascii, serial_byte_to_key_event,
};
use os_arch_x86_64::Uart16550;
use os_arch_x86_64::cpu::adaptive_spin_wait;
use os_arch_x86_64::ps2_port::try_read_ps2_scancode;

/// Compact 13-entry LUT for PS/2 Set-1 `0xE0` navigation scancodes `0x47..=0x53` (smaller `.text` than match).
const EXT_NAV_LUT: [u16; 13] = [
    KEY_HOME, KEY_UP, KEY_PGUP, 0, KEY_LEFT, 0, KEY_RIGHT, 0, KEY_END, KEY_DOWN, KEY_PGDN, 0,
    KEY_DELETE,
];

/// Stateful modifier/prefix tracker for PS/2 Set 1 keyboard streams.
pub struct InputDecoderState {
    e0_prefix: bool,
    shift_held: bool,
    ctrl_held: bool,
}

impl InputDecoderState {
    /// Clear `InputDecoderState` helper not needed when `.bss` is zero-initialized.
    pub fn decode_ps2_set1(
        &mut self,
        sc: u8,
        focus_generation: u64,
        tick_seq: u64,
    ) -> Option<KeyEventV2> {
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
            let idx = code.wrapping_sub(0x47) as usize;
            let k = if idx < EXT_NAV_LUT.len() {
                EXT_NAV_LUT[idx]
            } else {
                0
            };
            if k == 0 {
                return None;
            }
            (k, 0u8)
        } else {
            match code {
                0x01 => (KEY_ESC, 0),
                0x0E => (KEY_BACKSPACE, 0),
                0x0F => (KEY_TAB, b'\t'),
                0x1C => (KEY_ENTER, b'\n'),
                0x3B => (KEY_F1, 0),
                0x3C => (KEY_F2, 0),
                _ => {
                    let ascii = ps2_set1_to_ascii(code, self.shift_held)?;
                    (u16::from(code), ascii)
                }
            }
        };
        Some(KeyEventV2::new(
            KeyCodeV2(kc),
            KeyActionV2::Press,
            KeyModifiersV2(mods),
            u32::from(ch),
            focus_generation,
            tick_seq,
        ))
    }
}

/// Decode one COM1 UART byte into a strongly-typed [`KeyEventV2`] via `os_abi` SSOT.
#[inline]
pub fn serial_byte_to_key(b: u8, focus_gen: u64, tick: u64) -> Option<KeyEventV2> {
    serial_byte_to_key_event(b, focus_gen, tick)
}

// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
#[inline(never)]
// SAFETY: Caller guarantees `ring_va` (Page 2) and `cons_va` (Page 3) point to validated HHDM SPSC `InputRing` endpoints.
unsafe fn push_key_event_ring(ring_va: usize, cons_va: usize, slots: u32, ev: KeyEventV2) -> bool {
    let mask = slots - 1;
    // SAFETY: Caller guarantees `ring_va` (Page 2) and `cons_va` (Page 3) are validated HHDM `InputRing` regions.
    unsafe {
        let prod = &*((ring_va + SHM_INPUT_RING_PROD_HEAD_OFF) as *const AtomicU32);
        let cons = &*(cons_va as *const AtomicU32);
        let head = prod.load(Ordering::Relaxed);
        let tail = cons.load(Ordering::Acquire);
        if head.wrapping_sub(tail) >= slots {
            return false;
        }
        let idx = (head & mask) as usize;
        let slot_ptr = ((ring_va + SHM_INPUT_RING_SLOTS_OFF) as *mut KeyEventV2).add(idx);
        core::ptr::write_volatile(slot_ptr, ev);
        prod.store(head.wrapping_add(1), Ordering::Release);
        true
    }
}

/// Pump COM1 + PS/2 Set 1 keys into the validated HHDM SPSC `InputRing`.
///
/// # Safety
/// `ring_va` and `cons_va` must point to validated HHDM-mapped `InputRing` pages with power-of-two `slots`.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: Caller guarantees `ring_va` and `cons_va` point to validated HHDM-mapped `InputRing` pages.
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
        if let Some(ev) = serial_byte_to_key(b, focus_generation, tick_seq) {
            // SAFETY: `ring_va`, `cons_va`, and `slots` guaranteed valid by caller.
            if unsafe { push_key_event_ring(ring_va, cons_va, slots, ev) } {
                pushed += 1;
            }
        }
    }
    for _ in 0..8 {
        let Some(sc) = try_read_ps2_scancode() else {
            break;
        };
        if let Some(ev) = decoder.decode_ps2_set1(sc, focus_generation, tick_seq) {
            // SAFETY: `ring_va`, `cons_va`, and `slots` guaranteed valid by caller.
            if unsafe { push_key_event_ring(ring_va, cons_va, slots, ev) } {
                pushed += 1;
            }
        }
    }
    if pushed == 0 && !crate::arch_bringup::is_timer_armed() {
        adaptive_spin_wait(8, 0);
    }
    pushed
}
