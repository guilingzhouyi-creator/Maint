//! Bare-metal COM1 & Tier 0 emergency PS/2 input pump (`#![cfg(target_os = "none")]`).
//!
//! Pure Set-1 scancode and AUX IntelliMouse decoding live in `os_abi::ps2_emergency`; this
//! thin module handles only hardware port I/O and Domain C1 SPSC ring publication.

#![cfg(target_os = "none")]

use core::sync::atomic::{AtomicU32, Ordering};

use os_abi::console_shm::{SHM_INPUT_RING_PROD_HEAD_OFF, SHM_INPUT_RING_SLOTS_OFF};
use os_abi::constants::{
    INPUT_TRANSPORT_FLAG_COM1_SERIAL, INPUT_TRANSPORT_FLAG_PS2_TIER0,
    INPUT_TRANSPORT_FLAG_VIRTIO_KBD, KERN_CONSOLE_SHM_INPUT_CONS_OFF,
    KERN_CONSOLE_SHM_INPUT_RING_OFF, KERN_CONSOLE_SHM_INPUT_SLOTS,
    KERN_CONSOLE_SHM_POINTER_CONS_OFF, KERN_CONSOLE_SHM_POINTER_RING_OFF,
    KERN_CONSOLE_SHM_POINTER_SLOTS,
};
use os_abi::input_abi::{
    KeyAction, KeyCode, KeyEvent, KeyModifiers, SerialCsiDecoder, match_global_hotkey,
};
use os_abi::inputdrv_shm::{
    INPUT_GATE_BIT_GUI_POINTER_ACTIVE, INPUT_GATE_BIT_VIEWPORT_SCROLL, INPUTDRV_KEY_RING_SLOTS,
    INPUTDRV_PTR_RING_SLOTS, INPUTPORTAL_OFF_DRIVER_READY, INPUTPORTAL_OFF_FOCUS_GEN,
    INPUTPORTAL_OFF_HW_TRANSPORT_MASK, INPUTPORTAL_OFF_KEY_CONS_TAIL,
    INPUTPORTAL_OFF_KEY_PROD_HEAD, INPUTPORTAL_OFF_KEY_RING, INPUTPORTAL_OFF_PERIPHERAL_GATE,
    INPUTPORTAL_OFF_PTR_CONS_TAIL, INPUTPORTAL_OFF_PTR_PROD_HEAD, INPUTPORTAL_OFF_PTR_RING,
};
use os_abi::pointer_abi::{
    PS2_MOUSE_DEFAULT_DEVICE_UID, PTR_BTN_LEFT, PTR_FLAG_RELATIVE, PointerEvent, PointerEventKind,
    PointerSeatRole,
};
use os_abi::ps2_emergency::Ps2EmergencyDecoder;
use os_arch_x86_64::Uart16550;
use os_arch_x86_64::ps2_port::{Ps2PortByte, init_ps2_intellimouse_nonblocking, try_read_ps2_byte};

use crate::ipc::portal_bridge::ConsoleBridgeState;

#[cold]
#[inline(never)]
fn record_quiesced_ptr_drop(portal_hhdm_va: u64) {
    crate::ipc::portal_bridge::cursor_sync_slot(portal_hhdm_va)
        .r0_pointer_quiesced_drops
        .fetch_add(1, Ordering::Relaxed);
}

/// Bare-metal wrapper around `os_abi::ps2_emergency::Ps2EmergencyDecoder` + COM1 CSI decoder.
pub struct InputDecoderState {
    decoder: Ps2EmergencyDecoder,
    csi: SerialCsiDecoder,
}

// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
#[inline(never)]
// SAFETY: Caller guarantees `key_base_va` is a validated HHDM portal base for the focused viewport.
unsafe fn dispatch_wheel_only_event(
    ptr_ev: &PointerEvent,
    st: &ConsoleBridgeState,
    key_base_va: u64,
) -> u64 {
    if ptr_ev.event_kind != PointerEventKind::Wheel as u8
        || (ptr_ev.wheel_v == 0 && ptr_ev.wheel_h == 0)
        || (ptr_ev.focus_generation != 0 && ptr_ev.focus_generation < st.focus_generation)
    {
        record_quiesced_ptr_drop(st.facts.portal_hhdm_va);
        return 0;
    }
    // Sanitize motion/buttons to zero and NEVER invoke `apply_tier6_pointer_event` so the
    // Tier 6 virtual mouse cursor stays strictly hidden in `SESS_FULLSCREEN_CONSOLE`.
    let mut wheel_ev = *ptr_ev;
    wheel_ev.buttons = 0;
    wheel_ev.dx = 0;
    wheel_ev.dy = 0;
    wheel_ev.focus_generation = st.focus_generation;
    // SAFETY: `key_base_va` is validated HHDM portal base; `PointerEvent` is 32 B aligned.
    u64::from(unsafe {
        push_portal_event(
            key_base_va,
            true,
            core::ptr::from_ref(&wheel_ev).cast::<u64>(),
        )
    })
}

// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
#[inline(never)]
// SAFETY: Caller guarantees `key_base_va` and `desk_base_va` are validated HHDM portal bases.
unsafe fn dispatch_ptr_event(
    ptr_ev: &PointerEvent,
    st: &mut ConsoleBridgeState,
    key_base_va: u64,
    desk_base_va: u64,
) -> u64 {
    crate::ipc::shadow_scanout::apply_tier6_pointer_event(&mut st.shadow, ptr_ev);
    let src = core::ptr::from_ref(ptr_ev).cast::<u64>();
    // SAFETY: `desk_base_va`/`key_base_va` are validated HHDM portal bases; `PointerEvent` is 32 B.
    let pushed = u64::from(unsafe { push_portal_event(desk_base_va, true, src) });
    if key_base_va != desk_base_va {
        crate::ipc::portal_bridge::set_desktop_pointer_pending(true);
        // SAFETY: `key_base_va` is validated HHDM portal base for focused client.
        let _ = unsafe { push_portal_event(key_base_va, true, src) };
    }
    let left_now = (ptr_ev.buttons & PTR_BTN_LEFT) != 0;
    let left_prev = core::mem::replace(&mut st.ptr_left_down, left_now);
    if left_now && !left_prev && (ptr_ev.flags & PTR_FLAG_RELATIVE) == 0 {
        let ax = ptr_ev.dx.max(0) as u32;
        let ay = ptr_ev.dy.max(0) as u32;
        st.pending_click_xy = ax | (ay << 16) | 0x8000_0000;
    }
    pushed
}

// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: Caller guarantees `key_base_va` and `desk_base_va` are validated HHDM portal bases (or `key_base_va == 0` for focus-bump sync+flush).
#[inline(never)]
pub(crate) unsafe fn drain_inputdrv_shm(
    st: &mut ConsoleBridgeState,
    key_base_va: u64,
    desk_base_va: u64,
    hk_mask: u32,
    ptr_gate: u8,
) -> (u64, u32, u16) {
    let shm = crate::drivers::vtd_blk::inputdrv_shm_hhdm();
    if shm == 0 {
        return (0, 0, 0);
    }
    let gui_ptr_on = (ptr_gate & 1) != 0;
    let scroll_on = (ptr_gate & 2) != 0;
    // SAFETY: `shm` is the Ring 0-validated 4 KiB HHDM alias of `InputDrvPortal`.
    unsafe {
        if core::ptr::read_volatile((shm + INPUTPORTAL_OFF_DRIVER_READY as u64) as *const u8) == 0 {
            return (0, 0, 0);
        }
        core::ptr::write_volatile(
            (shm + INPUTPORTAL_OFF_FOCUS_GEN as u64) as *mut u64,
            st.focus_generation,
        );
        let k_head = (*((shm + INPUTPORTAL_OFF_KEY_PROD_HEAD as u64) as *const AtomicU32))
            .load(Ordering::Acquire);
        let k_cons = &*((shm + INPUTPORTAL_OFF_KEY_CONS_TAIL as u64) as *const AtomicU32);
        let p_head = (*((shm + INPUTPORTAL_OFF_PTR_PROD_HEAD as u64) as *const AtomicU32))
            .load(Ordering::Acquire);
        let p_cons = &*((shm + INPUTPORTAL_OFF_PTR_CONS_TAIL as u64) as *const AtomicU32);
        let mut k_tail = if key_base_va == 0 {
            k_cons.store(k_head, Ordering::Release);
            p_cons.store(p_head, Ordering::Release);
            return (0, 0, 0);
        } else {
            k_cons.load(Ordering::Relaxed)
        };
        if k_head.wrapping_sub(k_tail) > INPUTDRV_KEY_RING_SLOTS as u32 {
            k_tail = k_head;
        }
        let gate_word = (u32::from(gui_ptr_on) * INPUT_GATE_BIT_GUI_POINTER_ACTIVE)
            | (u32::from(scroll_on) * INPUT_GATE_BIT_VIEWPORT_SCROLL);
        core::ptr::write_volatile(
            (shm + INPUTPORTAL_OFF_PERIPHERAL_GATE as u64) as *mut u32,
            gate_word,
        );
        let mut flags = core::ptr::read_volatile(
            (shm + INPUTPORTAL_OFF_HW_TRANSPORT_MASK as u64) as *const u32,
        ) as u16;
        let (mut pushed, mut hk_hit) = (0u64, 0u32);
        let mut k_budget = INPUTDRV_KEY_RING_SLOTS;
        while k_tail != k_head && k_budget > 0 {
            k_budget -= 1;
            let off =
                INPUTPORTAL_OFF_KEY_RING + ((k_tail as usize) & (INPUTDRV_KEY_RING_SLOTS - 1)) * 32;
            let ev = &*((shm + off as u64) as *const KeyEvent);
            k_tail = k_tail.wrapping_add(1);
            flags |= INPUT_TRANSPORT_FLAG_VIRTIO_KBD;
            if ev.action == KeyAction::Press as u8
                && let Some(hk) = match_global_hotkey(ev.keycode, ev.modifiers, hk_mask)
            {
                hk_hit = hk;
                break;
            }
            pushed += u64::from(push_portal_event(
                key_base_va,
                false,
                core::ptr::from_ref(ev).cast::<u64>(),
            ));
        }
        k_cons.store(k_tail, Ordering::Release);

        let mut p_tail = p_cons.load(Ordering::Relaxed);
        if p_head.wrapping_sub(p_tail) > INPUTDRV_PTR_RING_SLOTS as u32 {
            p_tail = p_head;
        }
        let mut p_budget = INPUTDRV_PTR_RING_SLOTS;
        while p_tail != p_head && p_budget > 0 {
            p_budget -= 1;
            let off =
                INPUTPORTAL_OFF_PTR_RING + ((p_tail as usize) & (INPUTDRV_PTR_RING_SLOTS - 1)) * 32;
            let ev = &*((shm + off as u64) as *const PointerEvent);
            p_tail = p_tail.wrapping_add(1);
            if gui_ptr_on {
                pushed += dispatch_ptr_event(ev, st, key_base_va, desk_base_va);
            } else if scroll_on {
                pushed += dispatch_wheel_only_event(ev, st, key_base_va);
            } else {
                record_quiesced_ptr_drop(st.facts.portal_hhdm_va);
            }
        }
        p_cons.store(p_tail, Ordering::Release);
        (pushed, hk_hit, flags)
    }
}

impl InputDecoderState {
    /// Probe PS/2 AUX IntelliMouse (4-byte wheel vs 3-byte fallback) once at boot.
    #[inline]
    pub fn init_ps2_mouse(&mut self) {
        self.decoder
            .configure_aux_wheel(init_ps2_intellimouse_nonblocking());
    }
}

// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
#[inline(never)]
// SAFETY: Caller guarantees `base_va` is a validated HHDM portal base and `src` points to 32 aligned bytes.
unsafe fn push_portal_event(base_va: u64, is_ptr: bool, src: *const u64) -> bool {
    static RING_SPEC: [(u32, u32, u32); 2] = [
        (
            KERN_CONSOLE_SHM_INPUT_RING_OFF,
            KERN_CONSOLE_SHM_INPUT_CONS_OFF as u32,
            KERN_CONSOLE_SHM_INPUT_SLOTS as u32,
        ),
        (
            KERN_CONSOLE_SHM_POINTER_RING_OFF as u32,
            KERN_CONSOLE_SHM_POINTER_CONS_OFF as u32,
            KERN_CONSOLE_SHM_POINTER_SLOTS as u32,
        ),
    ];
    let (ring_off, cons_off, slots) = RING_SPEC[usize::from(is_ptr)];
    let ring_va = base_va.wrapping_add(u64::from(ring_off)) as usize;
    let cons_va = base_va.wrapping_add(u64::from(cons_off)) as usize;
    // SAFETY: Caller guarantees `base_va` is a validated HHDM portal base with canonical key/pointer SPSC rings.
    unsafe {
        let prod = &*((ring_va + SHM_INPUT_RING_PROD_HEAD_OFF) as *const AtomicU32);
        let cons = &*(cons_va as *const AtomicU32);
        let head = prod.load(Ordering::Relaxed);
        let tail = cons.load(Ordering::Acquire);
        if head.wrapping_sub(tail) >= slots {
            crate::boot::arch_bringup::KERNEL_TELEM_ATOMICS[3].fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let idx = (head & (slots - 1)) as usize;
        let dst = ((ring_va + SHM_INPUT_RING_SLOTS_OFF) as *mut [u64; 4]).add(idx);
        core::ptr::write_volatile(dst, *(src as *const [u64; 4]));
        prod.store(head.wrapping_add(1), Ordering::Release);
        true
    }
}

#[cold]
#[inline(never)]
fn push_key_tuple(
    st: &ConsoleBridgeState,
    key_base_va: u64,
    keycode: u16,
    modifiers: u8,
    ascii: u8,
) -> u64 {
    let event = KeyEvent::new(
        KeyCode(keycode),
        KeyAction::Press,
        KeyModifiers(modifiers),
        u32::from(ascii),
        st.focus_generation,
        st.stats.tick_seq,
    );
    // SAFETY: `KeyEvent` is `#[repr(C, align(8))]` exact 32 bytes matching `[u64; 4]`.
    u64::from(unsafe {
        push_portal_event(
            key_base_va,
            false,
            core::ptr::from_ref(&event).cast::<u64>(),
        )
    })
}

/// Pump `drv.input` + COM1 + PS/2 keyboard & AUX mouse events into Domain C1 rings.
/// Returns `(pushed_events, intercepted_global_hotkey_id, seen_transport_flags)`.
///
/// # Safety
/// `key_base_va` and `desk_base_va` must point to validated HHDM-mapped client portal bases.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check.
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: Caller guarantees `key_base_va` and `desk_base_va` point to validated HHDM portal bases.
#[inline(never)]
pub(crate) unsafe fn pump_all_inputs(
    st: &mut ConsoleBridgeState,
    key_base_va: u64,
    desk_base_va: u64,
    hotkey_mask: u32,
    ptr_gate: u8,
) -> (u64, u32, u16) {
    let gui_ptr_on = (ptr_gate & 1) != 0;
    let scroll_on = (ptr_gate & 2) != 0;
    // SAFETY: Caller validated `key_base_va` and `desk_base_va` under HHDM.
    let (mut pushed, mut hotkey_hit, mut seen_transports) =
        unsafe { drain_inputdrv_shm(st, key_base_va, desk_base_va, hotkey_mask, ptr_gate) };
    let serial = Uart16550::com1();
    let mut serial_got_byte = false;
    for _ in 0..8 {
        let Some(byte) = serial.try_read_byte() else {
            break;
        };
        serial_got_byte = true;
        seen_transports |= INPUT_TRANSPORT_FLAG_COM1_SERIAL;
        if let Some((keycode, modifiers, ascii)) = st.decoder.csi.feed_byte(byte) {
            pushed += push_key_tuple(st, key_base_va, keycode, modifiers, ascii);
        }
    }
    if !serial_got_byte && let Some((keycode, modifiers, ascii)) = st.decoder.csi.poll_timeout_esc()
    {
        pushed += push_key_tuple(st, key_base_va, keycode, modifiers, ascii);
    }
    if hotkey_hit == 0 {
        for _ in 0..64 {
            let Some(port_byte) = try_read_ps2_byte() else {
                break;
            };
            seen_transports |= INPUT_TRANSPORT_FLAG_PS2_TIER0;
            match port_byte {
                Ps2PortByte::Keyboard(scancode) => {
                    if let Some((keycode, modifiers, ascii)) =
                        st.decoder.decoder.decode_set1_scancode(scancode)
                    {
                        if let Some(hk) = match_global_hotkey(keycode, modifiers, hotkey_mask) {
                            hotkey_hit = hk;
                            break;
                        }
                        pushed += push_key_tuple(st, key_base_va, keycode, modifiers, ascii);
                    }
                }
                Ps2PortByte::AuxMouse(aux_byte) => {
                    if !gui_ptr_on && !scroll_on {
                        record_quiesced_ptr_drop(st.facts.portal_hhdm_va);
                        continue;
                    }
                    if let Some((kind, buttons, dx, dy, wheel_vertical)) =
                        st.decoder.decoder.decode_aux_byte(aux_byte)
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
                            st.focus_generation,
                        );
                        // SAFETY: `key_base_va`/`desk_base_va` are validated HHDM portal bases.
                        pushed += unsafe {
                            if gui_ptr_on {
                                dispatch_ptr_event(&ptr_ev, st, key_base_va, desk_base_va)
                            } else {
                                dispatch_wheel_only_event(&ptr_ev, st, key_base_va)
                            }
                        };
                    }
                }
            }
        }
    }
    if pushed == 0 && hotkey_hit == 0 && !crate::boot::arch_bringup::is_timer_armed() {
        core::hint::spin_loop();
    }
    (pushed, hotkey_hit, seen_transports)
}
