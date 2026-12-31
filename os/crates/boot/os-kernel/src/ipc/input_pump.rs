//! Ring 0 COM1 + PS/2 input pumping & global hotkey upcall routing (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use core::sync::atomic::Ordering;

use os_abi::upcall_abi::KernelUpcallKind;

use crate::drivers::input_decode::pump_all_inputs;
use crate::ipc::portal_bridge::{
    cursor_gui_pointer_active, lease_sync_slot, push_domain_upcall, resolve_client_va,
};

/// Bump the monotonic Ring 0 input focus generation counter.
pub fn handle_input_focus_bump(new_gen: u64) -> u64 {
    crate::ipc::portal_bridge::bridge_mut().map_or(u64::MAX, |st| {
        st.focus_generation = st.focus_generation.max(new_gen);
        st.ptr_left_down = false;
        st.pending_click_xy = 0;
        st.focus_generation
    })
}

/// Pump `drv.input` (`INPUTDRV.ELF`) + COM1 + PS/2 keys & global pointer events.
#[inline(never)]
pub fn pump_input_events() -> u64 {
    let Some(st) = crate::ipc::portal_bridge::bridge_mut() else {
        return u64::MAX;
    };
    st.stats.tick_seq = st.stats.tick_seq.wrapping_add(1);
    let sync = lease_sync_slot(st.facts.portal_hhdm_va);
    let hk_mask = sync.global_hotkey_mask.load(Ordering::Acquire);
    let pids = sync.session_pids.load(Ordering::Acquire);
    let focused_pid = (pids & 0xFFFF) as u16;
    let desktop_pid = (pids >> 16) as u16;
    let modal_active = sync.is_trusted_modal_active();
    let gui_ptr_on = !modal_active && cursor_gui_pointer_active(st.facts.portal_hhdm_va);
    let key_base_va = resolve_client_va(
        st,
        st.facts.portal_hhdm_va,
        if modal_active { 0 } else { focused_pid },
    );
    let desk_base_va = if !modal_active && desktop_pid != 0 && desktop_pid != focused_pid {
        resolve_client_va(st, st.facts.portal_hhdm_va, desktop_pid)
    } else {
        key_base_va
    };
    st.pending_click_xy = 0;
    // SAFETY: `key_base_va` and `desk_base_va` are validated HHDM portal bases owned by Ring 0.
    let (pushed, hotkey_hit, seen_transports) =
        unsafe { pump_all_inputs(st, key_base_va, desk_base_va, hk_mask, gui_ptr_on) };
    if let Some(fb) = st.facts.fb_desc {
        crate::ipc::shadow_scanout::sync_tier6_cursor(
            st.facts.portal_hhdm_va,
            &mut st.shadow,
            fb,
            modal_active,
        );
    }
    st.stats.input_transport_flags |= seen_transports;
    st.stats.input_events_total = st.stats.input_events_total.wrapping_add(pushed as u32);
    let click_xy = core::mem::take(&mut st.pending_click_xy);
    let mut ret = pushed;
    let (up_kind, up_detail) = if hotkey_hit != 0 {
        st.stats.hotkey_hits = st.stats.hotkey_hits.wrapping_add(1);
        ret = pushed.wrapping_add(1);
        (Some(KernelUpcallKind::GlobalHotkey), hotkey_hit)
    } else if click_xy != 0 && desktop_pid != 0 && !modal_active {
        (Some(KernelUpcallKind::PointerClick), click_xy)
    } else {
        (None, 0)
    };
    if let Some(kind) = up_kind {
        push_domain_upcall(
            kind,
            u32::from(os_abi::constants::DOMAIN_INPUT),
            focused_pid,
            up_detail,
        );
    }
    ret
}
