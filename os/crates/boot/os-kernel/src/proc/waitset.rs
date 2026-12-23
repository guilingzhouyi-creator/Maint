//! Ring 0 unified waitset bridge backed by `os_tcb::waitset::KernelWaitsetTable<MAX_CPL3_SLOTS>`
//! (`#![cfg(target_os = "none")]`).
//!
//! Eliminates fixed 16-spin busy loops and modulo polling counters: sleeps with a single `HLT`
//! cycle per armed wait and exits immediately when any interested event (`INPUT`/`IPC`/`UPCALL`/
//! `TIMER`/`DRIVER_IRQ`/`STORAGE_WATCH`) fires.

#![cfg(target_os = "none")]

use os_abi::async_abi::{WaitInterestMask, WaitWakeOutcome, WaitWakeReason};
use os_arch_x86_64::trap::halt_until_irq;
use os_tcb::waitset::KernelWaitsetTable;

use crate::boot::arch_bringup;
use crate::ipc::portal_bridge as console_bridge;
use crate::proc::cpl3_table::MAX_CPL3_SLOTS;

/// Default idle watchdog deadline span (in LAPIC timer ticks) before waking Ring 1 watchdog.
pub const IDLE_WATCHDOG_DEADLINE_TICKS: u64 = 4;

static mut WAITSET: KernelWaitsetTable<MAX_CPL3_SLOTS> = KernelWaitsetTable::new();
static mut WAITSET_TICK: u64 = 0;

/// Reset waitset state on single-BSP boot or teardown.
#[cold]
pub fn reset_all() {
    let ptr = &raw mut WAITSET;
    let tptr = &raw mut WAITSET_TICK;
    // SAFETY: Single-BSP Ring 0 initialization/teardown with interrupts masked.
    unsafe {
        *ptr = KernelWaitsetTable::new();
        *tptr = 0;
    }
}

/// Signal `events` to a single CPL3 slot.
#[inline]
pub fn signal_slot(slot: usize, events: WaitInterestMask) -> bool {
    let ptr = &raw mut WAITSET;
    // SAFETY: Single-BSP Ring 0 syscall/IRQ context (`IF=0`).
    unsafe { (*ptr).signal_interest(slot, events) }
}

/// Current waitset waiting-slot bitmask for truthful Domain A `Blocked` telemetry.
#[inline]
pub fn waiting_bitmap() -> u64 {
    let ptr = &raw const WAITSET;
    // SAFETY: Single-BSP Ring 0 read of `.bss` waitset bitmap (`IF=0`).
    unsafe { (*ptr).waiting_bitmap() }
}

/// Clear armed/pending wait state when a CPL3 slot is torn down or reset.
#[inline]
pub fn clear_slot(slot: usize) {
    let ptr = &raw mut WAITSET;
    // SAFETY: Single-BSP Ring 0 syscall/IRQ context (`IF=0`).
    unsafe { (*ptr).clear_slot(slot) }
}

/// Advance monotonic waitset tick on LAPIC Vector `0x20` IRQ and expire due wait deadlines.
#[inline]
pub fn on_timer_tick(pushed_input: u64) -> u64 {
    let ptr = &raw mut WAITSET;
    let tptr = &raw mut WAITSET_TICK;
    // SAFETY: Single-BSP Ring 0 IDT interrupt gate (`IF=0`).
    unsafe {
        let now = (*tptr).saturating_add(1);
        *tptr = now;
        let mut woken = (*ptr).expire_deadlines(now);
        if pushed_input > 0 {
            woken |= (*ptr).broadcast_interest(WaitInterestMask::INPUT);
        }
        woken
    }
}

/// Event-driven idle wait for `slot`: drains live input immediately, or arms the kernel waitset
/// with `deadline_delta_ticks` and enters low-power `HLT` until any interested event arrives.
#[inline(never)]
pub fn wait_until_event_or_deadline(
    slot: usize,
    interest: WaitInterestMask,
    deadline_delta_ticks: u64,
) -> (u64, WaitWakeOutcome) {
    let mut pushed = console_bridge::pump_input_events();
    if pushed > 0 {
        let _ = signal_slot(slot, WaitInterestMask::INPUT);
    }
    if console_bridge::has_pending_ring1_upcalls() || console_bridge::is_trusted_modal_active() {
        let _ = signal_slot(slot, WaitInterestMask::UPCALL);
    }

    let ptr = &raw mut WAITSET;
    let tptr = &raw mut WAITSET_TICK;
    // SAFETY: Single-BSP Ring 0 syscall handler (`IF=0`, IDT armed).
    let now = unsafe { *tptr };
    let deadline = if deadline_delta_ticks > 0 {
        now.saturating_add(deadline_delta_ticks)
    } else {
        0
    };
    // SAFETY: Single-BSP Ring 0 syscall handler (`IF=0`).
    if let Some(outcome) = unsafe { (*ptr).arm_wait(slot, interest, deadline) } {
        return (pushed, outcome);
    }

    if !arch_bringup::is_timer_armed() {
        // SAFETY: Single-BSP Ring 0 syscall handler (`IF=0`).
        let outcome = unsafe { (*ptr).take_ready(slot) };
        return (pushed, outcome);
    }

    arch_bringup::set_timer_idle_backoff(true);
    // Sleep on hardware `HLT` until waitset transitions this slot out of `waiting_bitmap`
    // (woken immediately by input, IPC, Ring 1 upcall, driver IRQ, or timer deadline).
    loop {
        // SAFETY: Single-BSP Ring 0 syscall handler (`IF=0`, IDT & LAPIC timer armed).
        unsafe { halt_until_irq() };
        let delta = console_bridge::pump_input_events();
        if delta > 0 {
            pushed = pushed.saturating_add(delta);
            let _ = signal_slot(slot, WaitInterestMask::INPUT);
        }
        if console_bridge::has_pending_ring1_upcalls() || console_bridge::is_trusted_modal_active()
        {
            let _ = signal_slot(slot, WaitInterestMask::UPCALL);
        }
        // SAFETY: Single-BSP Ring 0 syscall handler (`IF=0`).
        if !unsafe { (*ptr).is_waiting(slot) } {
            break;
        }
    }
    arch_bringup::set_timer_idle_backoff(false);

    // SAFETY: Single-BSP Ring 0 syscall handler (`IF=0`).
    let mut outcome = unsafe { (*ptr).take_ready(slot) };
    if outcome.reason == WaitWakeReason::None && pushed > 0 {
        outcome = WaitWakeOutcome {
            reason: WaitWakeReason::InputReady,
            ready_mask: WaitInterestMask::INPUT,
        };
    }
    (pushed, outcome)
}
