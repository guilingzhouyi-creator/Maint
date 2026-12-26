//! Ring 0 COM1 + PS/2 input pumping & global hotkey upcall routing (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use core::sync::atomic::Ordering;

use os_abi::constants::KERN_CONSOLE_SHM_INPUT_CONS_OFF;
use os_abi::upcall_abi::KernelUpcallKind;

use crate::drivers::input_decode::pump_shm_input_events;
use crate::ipc::portal_bridge::{lease_sync_slot, push_domain_upcall, resolve_client_va};

/// Bump the monotonic Ring 0 input focus generation counter.
pub fn handle_input_focus_bump(new_gen: u64) -> u64 {
    crate::ipc::portal_bridge::bridge_mut().map_or(u64::MAX, |st| {
        st.focus_generation = st.focus_generation.max(new_gen);
        st.focus_generation
    })
}

/// Pump COM1 + PS/2 Set 1 keys into focused client's `InputRing`, intercepting global hotkeys.
#[inline(never)]
pub fn pump_input_events() -> u64 {
    let Some(st) = crate::ipc::portal_bridge::bridge_mut() else {
        return u64::MAX;
    };
    st.stats.tick_seq = st.stats.tick_seq.saturating_add(1);
    let sync = lease_sync_slot(st.facts.portal_hhdm_va);
    let hk_mask = sync.global_hotkey_mask.load(Ordering::Acquire);
    let focused_pid = (sync.session_pids.load(Ordering::Acquire) & 0xFFFF) as u16;
    let base_va = if sync.is_trusted_modal_active() {
        st.facts.portal_hhdm_va
    } else {
        resolve_client_va(st, st.facts.portal_hhdm_va, focused_pid)
    };
    let ring_va = base_va.wrapping_add(u64::from(st.portal_hdr.input_ring_offset)) as usize;
    let cons_va = base_va.wrapping_add(KERN_CONSOLE_SHM_INPUT_CONS_OFF as u64) as usize;
    let slots = u32::from(st.portal_hdr.input_ring_slots);
    // SAFETY: `ring_va`, `cons_va`, and `input_ring_slots` were validated by `hdr.validate()` under HHDM.
    let (pushed, hotkey_hit, seen_transports) = unsafe {
        pump_shm_input_events(
            ring_va,
            cons_va,
            slots,
            st.focus_generation,
            st.stats.tick_seq,
            hk_mask,
            &mut st.decoder,
        )
    };
    st.stats.input_transport_flags |= seen_transports;
    st.stats.input_events_total = st.stats.input_events_total.saturating_add(pushed as u32);
    if hotkey_hit != 0 {
        st.stats.hotkey_hits = st.stats.hotkey_hits.saturating_add(1);
        push_domain_upcall(
            KernelUpcallKind::GlobalHotkey,
            u32::from(os_abi::constants::DOMAIN_INPUT),
            focused_pid,
            hotkey_hit,
        );
        return pushed.saturating_add(1);
    }
    pushed
}
