//! Bare-metal COM1 & Tier 0 emergency PS/2 input pump (`#![cfg(target_os = "none")]`).
//!
//! Pure Set-1 scancode and AUX IntelliMouse decoding live in `os_abi::ps2_emergency`; this
//! thin module handles only hardware port I/O and Domain C1 SPSC ring publication.

#![cfg(target_os = "none")]

use core::sync::atomic::{AtomicU32, Ordering};

use os_abi::console_shm::{SHM_INPUT_RING_PROD_HEAD_OFF, SHM_INPUT_RING_SLOTS_OFF};
use os_abi::constants::{
    INPUT_TRANSPORT_FLAG_COM1_SERIAL, INPUT_TRANSPORT_FLAG_PS2_TIER0,
    KERN_CONSOLE_SHM_INPUT_CONS_OFF, KERN_CONSOLE_SHM_INPUT_RING_OFF,
    KERN_CONSOLE_SHM_POINTER_CONS_OFF, KERN_CONSOLE_SHM_POINTER_RING_OFF,
    KERN_CONSOLE_SHM_POINTER_SLOTS,
};
use os_abi::input_abi::{
    KeyAction, KeyCode, KeyEvent, KeyModifiers, match_global_hotkey, serial_byte_to_key_tuple,
};
use os_abi::pointer_abi::{
    PS2_MOUSE_DEFAULT_DEVICE_UID, PTR_FLAG_RELATIVE, PointerEvent, PointerSeatRole,
};
use os_abi::ps2_emergency::Ps2EmergencyDecoder;
use os_arch_x86_64::Uart16550;
use os_arch_x86_64::ps2_port::{Ps2PortByte, init_ps2_intellimouse_nonblocking, try_read_ps2_byte};

const PTR_RING_REL_OFF: usize =
    KERN_CONSOLE_SHM_POINTER_RING_OFF - KERN_CONSOLE_SHM_INPUT_RING_OFF as usize;
const PTR_CONS_REL_OFF: usize = KERN_CONSOLE_SHM_POINTER_CONS_OFF - KERN_CONSOLE_SHM_INPUT_CONS_OFF;

/// Bare-metal wrapper around `os_abi::ps2_emergency::Ps2EmergencyDecoder`.
pub struct InputDecoderState {
    decoder: Ps2EmergencyDecoder,
}

impl InputDecoderState {
    /// Probe PS/2 AUX IntelliMouse (4-byte wheel vs 3-byte fallback) once at boot.
    #[cold]
    pub fn init_ps2_mouse(&mut self) {
        self.decoder
            .configure_aux_wheel(init_ps2_intellimouse_nonblocking());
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

// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
#[inline(never)]
// SAFETY: Caller guarantees `ring_va` (Page 2) and `cons_va` (Page 3) are validated HHDM SPSC ring regions.
unsafe fn push_key_event(
    ring_va: usize,
    cons_va: usize,
    slots: u32,
    packed_kma: u32,
    focus_generation: u64,
    tick_seq: u64,
) -> u64 {
    let event = KeyEvent::new(
        KeyCode((packed_kma & 0xFFFF) as u16),
        KeyAction::Press,
        KeyModifiers(((packed_kma >> 16) & 0xFF) as u8),
        (packed_kma >> 24) & 0xFF,
        focus_generation,
        tick_seq,
    );
    // SAFETY: `KeyEvent` is `#[repr(C, align(8))]` exact 32 bytes matching `[u64; 4]`.
    u64::from(unsafe {
        push_spsc_event32(
            ring_va,
            cons_va,
            slots,
            core::ptr::from_ref(&event).cast::<u64>(),
        )
    })
}

/// Pump COM1 + PS/2 keyboard & AUX mouse wheel events into Domain C1 `InputRing`/`PointerRing`.
/// Returns `(pushed_events, intercepted_global_hotkey_id)`.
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
    hotkey_mask: u32,
    state: &mut InputDecoderState,
) -> (u64, u32, u16) {
    let mut pushed = 0u64;
    let mut hotkey_hit = 0u32;
    let mut seen_transports = 0u16;
    let serial = Uart16550::com1();
    for _ in 0..8 {
        let Some(byte) = serial.try_read_byte() else {
            break;
        };
        seen_transports |= INPUT_TRANSPORT_FLAG_COM1_SERIAL;
        if let Some((keycode, modifiers, ascii)) = serial_byte_to_key_tuple(byte) {
            let kma = u32::from(keycode) | (u32::from(modifiers) << 16) | (u32::from(ascii) << 24);
            // SAFETY: Validated HHDM SPSC input ring endpoints passed by caller.
            pushed +=
                unsafe { push_key_event(ring_va, cons_va, slots, kma, focus_generation, tick_seq) };
        }
    }
    for _ in 0..16 {
        let Some(port_byte) = try_read_ps2_byte() else {
            break;
        };
        seen_transports |= INPUT_TRANSPORT_FLAG_PS2_TIER0;
        match port_byte {
            Ps2PortByte::Keyboard(scancode) => {
                if let Some((keycode, modifiers, ascii)) =
                    state.decoder.decode_set1_scancode(scancode)
                {
                    if let Some(hk) = match_global_hotkey(keycode, modifiers, hotkey_mask) {
                        hotkey_hit = hk;
                        break;
                    }
                    let kma = u32::from(keycode)
                        | (u32::from(modifiers) << 16)
                        | (u32::from(ascii) << 24);
                    // SAFETY: Validated HHDM SPSC input ring endpoints passed by caller.
                    pushed += unsafe {
                        push_key_event(ring_va, cons_va, slots, kma, focus_generation, tick_seq)
                    };
                }
            }
            Ps2PortByte::AuxMouse(aux_byte) => {
                if let Some((kind, buttons, dx, dy, wheel_vertical)) =
                    state.decoder.decode_aux_byte(aux_byte)
                {
                    let ptr_ev = PointerEvent::new(
                        kind,
                        PTR_FLAG_RELATIVE,
                        PS2_MOUSE_DEFAULT_DEVICE_UID,
                        buttons,
                        0,
                        dx,
                        dy,
                        wheel_vertical,
                        0,
                        PointerSeatRole::Primary,
                        focus_generation,
                    );
                    // SAFETY: `PointerEvent` is `#[repr(C, align(8))]` exact 32 bytes matching `[u64; 4]`.
                    pushed += u64::from(unsafe {
                        push_spsc_event32(
                            ring_va + PTR_RING_REL_OFF,
                            cons_va + PTR_CONS_REL_OFF,
                            KERN_CONSOLE_SHM_POINTER_SLOTS as u32,
                            core::ptr::from_ref(&ptr_ev).cast::<u64>(),
                        )
                    });
                }
            }
        }
    }
    if pushed == 0 && hotkey_hit == 0 && !crate::boot::arch_bringup::is_timer_armed() {
        core::hint::spin_loop();
    }
    (pushed, hotkey_hit, seen_transports)
}
