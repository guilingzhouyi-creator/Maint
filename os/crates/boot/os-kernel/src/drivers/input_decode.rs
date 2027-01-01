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

// ── Consolidated Submodule: `driver_slots` ─────────────────────────────────────
/// Isolated CPL3 `DriverHost` (`BLKDRV.ELF`) grant binding, physical ownership transfer,
/// stepping, revocation, and fault containment (`#![cfg(target_os = "none")]`).
pub mod driver_slots {
    #![cfg(target_os = "none")]

    use os_abi::blkdrv_shm::{
        BLKDRV_MARKER_DRIVER_RESTART, BLKDRV_MARKER_PERSIST_RECOVER, BLKDRV_MARKER_PERSIST_WRITE,
        DRV_GRANT_CMD_BIND, DRV_GRANT_CMD_LOG_MARKER, DRV_GRANT_CMD_QUERY, DRV_GRANT_CMD_REVOKE,
        DRV_GRANT_CMD_STEP, DRV_GRANT_CMD_TRANSFER_OWNER,
    };
    use os_abi::constants::{
        DOMAIN_STORAGE, KERN_TAG_BLK_PERSIST_RECOVER_OK, KERN_TAG_BLK_PERSIST_WRITE_OK,
        KERN_TAG_SYSD_DRIVER_RESTART_OK,
    };
    use os_abi::operation_abi::ProcessRealm;
    use os_arch_x86_64::cpu::PerCpuArea;
    use os_arch_x86_64::trap::TrapFrame;
    use os_tcb::sched::ProcessSlotState;

    use crate::drivers::{vtd_blk, vtd_gpu};
    use crate::proc::cpl3_table::{
        Cpl3ProcessTable, MAX_CPL3_SLOTS, SLOT_BLKDRV, SLOT_GPUDRV, SLOT_INPUTDRV, SLOT_SYSD,
        WAKE_KEEP_RAX,
    };

    /// Record boot-installed isolated `BLKDRV.ELF` driver slot registration.
    #[cold]
    pub fn register_boot_drivers(table: &Cpl3ProcessTable<MAX_CPL3_SLOTS>) {
        let s = table.hot[SLOT_BLKDRV];
        vtd_blk::set_blkdrv_registered(
            s.root_table_phys != 0 && s.realm == ProcessRealm::DriverHost as u8,
        );
    }

    /// Revoke all active hardware grants during orderly Ring 0 teardown.
    #[cold]
    pub fn revoke_all_drivers() {
        vtd_blk::quiesce_driver_grant(false, false);
        vtd_blk::quiesce_driver_grant(true, false);
        vtd_gpu::quiesce_gpudrv_grant(false);
        vtd_blk::set_blkdrv_registered(false);
    }

    #[cold]
    #[inline(never)]
    pub fn crash_driver_slot(
        st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>,
        slot: usize,
        _fault_vector: u32,
    ) {
        let next_cpl3_state = if slot == SLOT_BLKDRV {
            let owner = vtd_blk::blk_owner_slot();
            if owner != SLOT_SYSD && owner < MAX_CPL3_SLOTS {
                st.saved_frames[owner].rax = u64::MAX;
            }
            if vtd_blk::record_blkdrv_fault() {
                ProcessSlotState::Quarantined
            } else {
                ProcessSlotState::Crashed
            }
        } else {
            if slot == SLOT_INPUTDRV {
                vtd_blk::quiesce_driver_grant(true, true);
            } else if slot == SLOT_GPUDRV {
                vtd_gpu::quiesce_gpudrv_grant(true);
            }
            ProcessSlotState::Quarantined
        };
        st.reset_slot_frame(slot, next_cpl3_state);
    }

    #[cold]
    #[inline(never)]
    pub fn handle_driver_grant_bind(
        st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>,
        frame: &mut TrapFrame,
        percpu: &mut PerCpuArea,
    ) {
        let slot_idx = frame.rdi as usize;
        let cmd = frame.rsi;
        frame.rax = u64::MAX;
        if slot_idx != SLOT_BLKDRV && slot_idx != SLOT_INPUTDRV && slot_idx != SLOT_GPUDRV {
            return;
        }
        let slot = st.hot[slot_idx & (MAX_CPL3_SLOTS - 1)];
        if slot.root_table_phys == 0 || slot.realm != ProcessRealm::DriverHost as u8 {
            return;
        }
        let is_gov = percpu.active_realm == ProcessRealm::GovernanceControl as u8;
        let is_aux_drv = slot_idx == SLOT_INPUTDRV || slot_idx == SLOT_GPUDRV;
        if is_aux_drv && (!is_gov || cmd != DRV_GRANT_CMD_STEP) {
            return;
        }
        let caller_slot = st.active_slot;
        let caller_gen = if caller_slot == SLOT_SYSD {
            0
        } else {
            st.exit_latch.slot_generation(caller_slot)
        };
        let owned = is_aux_drv || vtd_blk::is_blk_owner(caller_slot, caller_gen);
        if !owned && cmd != DRV_GRANT_CMD_QUERY && cmd != DRV_GRANT_CMD_TRANSFER_OWNER {
            crate::ipc::portal_bridge::record_security_violation(
                percpu.active_domain_id,
                percpu.active_pid,
                os_abi::syscall_abi::KERN_SYS_DRIVER_GRANT_BIND as u32,
            );
            return;
        }
        match cmd {
            DRV_GRANT_CMD_QUERY => {
                frame.rax = u64::from(owned && vtd_blk::is_blkdrv_available());
            }
            DRV_GRANT_CMD_BIND => {
                let epoch = vtd_blk::bind_driver_grant();
                if epoch != 0 {
                    st.reset_slot_frame(SLOT_BLKDRV, ProcessSlotState::Runnable);
                    frame.rax = u64::from(epoch);
                } else {
                    let _ = vtd_blk::record_blkdrv_fault();
                    st.hot[SLOT_BLKDRV].state = ProcessSlotState::Quarantined;
                }
            }
            DRV_GRANT_CMD_STEP if slot.state == ProcessSlotState::Runnable => {
                if slot_idx == SLOT_GPUDRV {
                    st.gpu_return_slot = caller_slot;
                    st.gpu_return_rax = 0;
                }
                frame.rax = 0;
                st.switch_to_slot(frame, slot_idx, WAKE_KEEP_RAX, percpu);
            }
            DRV_GRANT_CMD_REVOKE | DRV_GRANT_CMD_TRANSFER_OWNER => {
                if cmd == DRV_GRANT_CMD_TRANSFER_OWNER {
                    let target_slot = (frame.rdx & 0xFFFF) as usize;
                    let target_gen = (frame.rdx >> 16) as u32;
                    let sysd_pml4 = st.hot[SLOT_SYSD].root_table_phys;
                    let t_masked = target_slot & (MAX_CPL3_SLOTS - 1);
                    if !is_gov
                        || !st.is_system_daemon_slot(target_slot)
                        || st.hot[t_masked].domain_id != u32::from(DOMAIN_STORAGE)
                        || st.hot[t_masked].state != ProcessSlotState::Runnable
                        || st.exit_latch.slot_generation(target_slot) != target_gen
                        || !vtd_blk::transfer_blk_owner(
                            sysd_pml4,
                            target_slot,
                            target_gen,
                            st.hot[t_masked].root_table_phys,
                        )
                    {
                        return;
                    }
                    st.flush_slot_mask |=
                        (1u64 << (SLOT_SYSD as u32)) | (1u64 << (target_slot as u32));
                    crate::proc::proc_lifecycle::flush_sysd_tlb_now(
                        sysd_pml4,
                        st.hot[SLOT_SYSD].asid,
                        st.pcid_enabled,
                    );
                } else {
                    vtd_blk::quiesce_driver_grant(false, false);
                }
                st.reset_slot_frame(SLOT_BLKDRV, ProcessSlotState::Empty);
                frame.rax = 0;
            }
            DRV_GRANT_CMD_LOG_MARKER => {
                let tag = match frame.rdx {
                    BLKDRV_MARKER_PERSIST_WRITE => Some(KERN_TAG_BLK_PERSIST_WRITE_OK),
                    BLKDRV_MARKER_PERSIST_RECOVER => Some(KERN_TAG_BLK_PERSIST_RECOVER_OK),
                    BLKDRV_MARKER_DRIVER_RESTART => Some(KERN_TAG_SYSD_DRIVER_RESTART_OK),
                    _ => None,
                };
                if let Some(t) = tag {
                    crate::boot::arch_bringup::log_com1(t);
                    frame.rax = 0;
                }
            }
            _ => {}
        }
    }
}

// ── Consolidated Submodule: `vtd_common` ─────────────────────────────────────
/// Shared Ring 0 VT-d SLPT range mapping, PCIe BAR/Command control, and Zero-on-Free frame
/// helpers reused across `vtd_blk` (`BLKDRV`/`INPUTDRV`) and `vtd_gpu` (`GPUDRV`).
pub mod vtd_common {
    #![cfg(target_os = "none")]

    use os_abi::arch_port::FrameId;
    use os_abi::constants::{
        DOMAIN_STORAGE, KERN_PAGE_PERM_DEVICE, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE,
        PCI_SPEC_CMD_BUS_MASTER, PCI_SPEC_CMD_INTX_DISABLE, PCI_SPEC_CMD_MEM_SPACE,
    };
    use os_abi::error::KernelErrorCode;
    use os_arch_x86_64::iommu::VtdHwController;
    use os_arch_x86_64::paging::unmap_page_4k;

    use crate::mm::mem_domain::{alloc_zeroed_frame_for, free_and_scrub_frame_for};

    #[inline(never)]
    pub fn alloc_kernel_frame() -> Result<FrameId, KernelErrorCode> {
        alloc_zeroed_frame_for(DOMAIN_STORAGE)
    }

    #[cold]
    pub(crate) fn vtd_attach(vtd: &mut VtdHwController, bdf: u16, dom: u16) -> bool {
        vtd.attach_bdf_domain_fn(bdf, dom, alloc_kernel_frame)
            .is_ok()
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn vtd_map_range(
        vtd: &mut VtdHwController,
        dom: u16,
        iova: u64,
        pa: u64,
        pages: usize,
        rw: bool,
    ) -> bool {
        vtd.map_domain_range_4k_fn(dom, iova, pa, pages, rw, alloc_kernel_frame)
            .is_ok()
    }

    #[cold]
    pub(crate) fn vtd_unmap_range(
        vtd: &mut VtdHwController,
        dom: u16,
        iova: u64,
        pages: usize,
    ) -> bool {
        vtd.unmap_domain_range_4k(dom, iova, pages).is_ok()
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn free_scrub_frames(mem_dom: u16, base_phys: u64, pages: usize) {
        if base_phys == 0 {
            return;
        }
        let mut i = 0usize;
        while i < pages {
            let _ = free_and_scrub_frame_for(mem_dom, FrameId(base_phys + ((i as u64) << 12)));
            i += 1;
        }
    }

    /// Map a contiguous physical page run into `pml4` using `alloc_kernel_frame`.
    #[cold]
    #[inline(never)]
    pub fn map_run_kernel(pml4: u64, va: u64, phys: u64, pages_and_perms: u32) -> bool {
        os_arch_x86_64::user_vspace::map_run_fn(
            &[crate::mm::mem_domain::hhdm_offset(), pml4],
            va,
            phys,
            pages_and_perms,
            alloc_kernel_frame,
        )
    }

    #[cold]
    #[inline(never)]
    pub fn unmap_pages_kernel(pml4: u64, va: u64, pages: usize) {
        let hhdm = crate::mm::mem_domain::hhdm_offset();
        if hhdm == 0 || pml4 == 0 || va == 0 {
            return;
        }
        let mut pg = 0usize;
        while pg < pages {
            let _ = unmap_page_4k(hhdm, pml4, va + ((pg as u64) << 12));
            pg += 1;
        }
    }

    #[cold]
    pub fn unmap_4k_page(hhdm: u64, pml4: u64, va: u64) -> bool {
        unmap_page_4k(hhdm, pml4, va).is_ok()
    }

    #[cold]
    pub(crate) fn set_pci_cmd_va(pci_cmd_va: u64, set: u16, clear: u16) -> bool {
        if pci_cmd_va == 0 {
            return false;
        }
        let ptr = pci_cmd_va as *mut u16;
        // SAFETY: `pci_cmd_va` points to the validated PCI Command register (offset +4) in HHDM ECAM.
        let next = unsafe { (core::ptr::read_volatile(ptr) & !clear) | set };
        // SAFETY: Writing validated PCI Command register (`MEM_SPACE`/`BUS_MASTER`/`INTX_DISABLE`).
        unsafe { core::ptr::write_volatile(ptr, next) };
        true
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn map_bar_and_enable_pci(
        pml4: u64,
        bar_va: u64,
        bar_phys: u64,
        bar_pgs: u32,
        cfg_va: u64,
    ) -> bool {
        let perm =
            u32::from(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE | KERN_PAGE_PERM_DEVICE) << 16;
        let cmd = PCI_SPEC_CMD_MEM_SPACE | PCI_SPEC_CMD_BUS_MASTER | PCI_SPEC_CMD_INTX_DISABLE;
        if !map_run_kernel(pml4, bar_va, bar_phys, bar_pgs | perm) {
            return false;
        }
        if !set_pci_cmd_va(cfg_va | 4, cmd, 0) {
            unmap_pages_kernel(pml4, bar_va, bar_pgs as usize);
            return false;
        }
        true
    }
}
