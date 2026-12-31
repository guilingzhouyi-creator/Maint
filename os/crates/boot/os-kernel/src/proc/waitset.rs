//! Ring 0 unified waitset bridge backed by `os_tcb::waitset::KernelWaitsetTable<MAX_CPL3_SLOTS>`
//! (`#![cfg(target_os = "none")]`).
//!
//! Eliminates fixed 16-spin busy loops and modulo polling counters: sleeps with a single `HLT`
//! cycle per armed wait and exits immediately when any interested event (`INPUT`/`IPC`/`UPCALL`/
//! `TIMER`/`DRIVER_IRQ`/`STORAGE_WATCH`) fires.

#![cfg(target_os = "none")]

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use os_abi::async_abi::{WaitInterestMask, WaitWakeOutcome, WaitWakeReason};
use os_arch_x86_64::trap::halt_until_irq;
use os_tcb::waitset::KernelWaitsetTable;

use crate::boot::arch_bringup;
use crate::ipc::portal_bridge as console_bridge;
use crate::proc::cpl3_table::{MAX_CPL3_SLOTS, SLOT_SYSD};

/// Default idle watchdog deadline span (in LAPIC timer ticks) before waking Ring 1 watchdog.
pub const IDLE_WATCHDOG_DEADLINE_TICKS: u64 = 4;

/// Bitmask of input-producing hardware IRQ/MSI vectors (`0x21` PS/2, `0x24` COM1, `0x30` VirtIO-Input).
const INPUT_IRQ_PENDING_MASK: u32 =
    (1u32 << (0x21 - 0x20)) | (1u32 << (0x24 - 0x20)) | (1u32 << (0x30 - 0x20));

static mut WAITSET: KernelWaitsetTable<MAX_CPL3_SLOTS> = KernelWaitsetTable::new();
static WAITSET_TICK: AtomicU64 = AtomicU64::new(0);
static HLT_IRQ_TICKS: AtomicU64 = AtomicU64::new(0);
static HW_IRQ_PENDING: AtomicU32 = AtomicU32::new(0);
static INPUT_MSI_ARMED: AtomicBool = AtomicBool::new(false);

/// Lock-free LAPIC timer IRQ counter bumped when a timer IRQ wakes Ring 0 `halt_until_irq()`
/// (`!frame.from_user_mode()`), avoiding any mutable aliasing of `PROC_TABLE`/`WAITSET`.
#[inline]
pub fn record_kernel_timer_irq() {
    HLT_IRQ_TICKS.fetch_add(1, Ordering::Release);
}

/// Lock-free edge-triggered hardware IRQ / PCIe MSI-X latch (`0x21`/`0x24`/`0x30..=0x32`).
#[inline]
pub fn record_hw_irq(vector: u8) {
    let bit = 1u32 << (vector.wrapping_sub(0x20) & 31);
    HW_IRQ_PENDING.fetch_or(bit, Ordering::Release);
}

#[inline]
pub fn set_input_msi_armed(armed: bool) {
    INPUT_MSI_ARMED.store(armed, Ordering::Release);
}

#[inline]
pub fn is_input_msi_armed() -> bool {
    INPUT_MSI_ARMED.load(Ordering::Acquire)
}

/// Reset waitset state on single-BSP boot or teardown.
#[cold]
pub fn reset_all() {
    let ptr = &raw mut WAITSET;
    WAITSET_TICK.store(0, Ordering::Release);
    HLT_IRQ_TICKS.store(0, Ordering::Release);
    HW_IRQ_PENDING.store(0, Ordering::Release);
    INPUT_MSI_ARMED.store(false, Ordering::Release);
    // SAFETY: Single-BSP Ring 0 initialization/teardown with interrupts masked (`WAITSET` is zero-init).
    unsafe { core::ptr::write_bytes(ptr, 0, 1) };
}

/// Signal `events` to a single CPL3 slot.
#[inline(never)]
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
#[inline(never)]
pub fn clear_slot(slot: usize) {
    let ptr = &raw mut WAITSET;
    // SAFETY: Single-BSP Ring 0 syscall/IRQ context (`IF=0`).
    unsafe { (*ptr).clear_slot(slot) }
}

/// Advance monotonic waitset tick on LAPIC Vector `0x20` IRQ and expire due wait deadlines.
#[inline]
pub fn on_timer_tick() {
    let ptr = &raw mut WAITSET;
    let now = WAITSET_TICK.load(Ordering::Relaxed).wrapping_add(1);
    WAITSET_TICK.store(now, Ordering::Release);
    // SAFETY: Single-BSP Ring 0 IDT interrupt gate (`IF=0`).
    unsafe {
        let _ = (*ptr).expire_deadlines(now);
    }
}

/// Wake all slots waiting on `WaitInterestMask::INPUT`.
#[inline]
pub fn broadcast_input() {
    let ptr = &raw mut WAITSET;
    // SAFETY: Single-BSP Ring 0 IDT interrupt gate (`IF=0`).
    unsafe {
        let _ = (*ptr).broadcast_interest(WaitInterestMask::INPUT);
    }
}

#[inline(never)]
fn poll_and_signal(slot: usize, focused_slot: usize, pushed: &mut u64) {
    let delta = console_bridge::pump_input_events();
    if delta > 0 {
        *pushed = pushed.wrapping_add(delta);
        let _ = signal_slot(slot, WaitInterestMask::INPUT);
        if focused_slot != slot {
            let _ = signal_slot(focused_slot, WaitInterestMask::INPUT);
        }
    }
    if console_bridge::has_pending_ring1_work(slot != SLOT_SYSD) {
        let _ = signal_slot(slot, WaitInterestMask::UPCALL);
    }
}

/// Event-driven idle wait for `slot`: drains live input immediately, or arms the kernel waitset
/// with `deadline_delta_ticks` and enters low-power `HLT` until any interested event arrives.
/// Returns `(pushed_input, wake_outcome, hlt_timer_ticks_elapsed)`.
pub fn wait_until_event_or_deadline(
    slot: usize,
    focused_slot: usize,
    interest: WaitInterestMask,
    deadline_delta_ticks: u64,
) -> (u64, WaitWakeOutcome, u64) {
    let mut pushed = 0u64;
    let mut hlt_ticks = 0u64;
    poll_and_signal(slot, focused_slot, &mut pushed);

    let ptr = &raw mut WAITSET;
    let now = WAITSET_TICK.load(Ordering::Acquire);
    let inp_active = crate::drivers::vtd_blk::is_inputdrv_bound();
    let msi_driven = inp_active && is_input_msi_armed();
    // When VirtIO-Input has PCIe MSI-X armed, restore full idle backoff and avoid 200 Hz polling;
    // any hardware key/pointer event wakes HLT immediately via MSI-X vector `0x30`.
    let eff_delta = if inp_active && !msi_driven && deadline_delta_ticks > 1 {
        1
    } else {
        deadline_delta_ticks
    };
    let deadline = if eff_delta > 0 {
        now.wrapping_add(eff_delta)
    } else {
        0
    };
    let mut woke_by_input_irq =
        (HW_IRQ_PENDING.swap(0, Ordering::Acquire) & INPUT_IRQ_PENDING_MASK) != 0;
    if woke_by_input_irq {
        let _ = signal_slot(slot, WaitInterestMask::INPUT);
    }
    // SAFETY: Single-BSP Ring 0 syscall handler (`IF=0`).
    if let Some(mut outcome) = unsafe { (*ptr).arm_wait(slot, interest, deadline) } {
        if woke_by_input_irq && outcome.reason != WaitWakeReason::UpcallReady {
            outcome = WaitWakeOutcome {
                reason: WaitWakeReason::DriverIrq,
                ready_mask: WaitInterestMask(outcome.ready_mask.0 | WaitInterestMask::DRIVER_IRQ.0),
            };
        }
        return (pushed, outcome, 0);
    }

    if !arch_bringup::is_timer_armed() {
        // SAFETY: Single-BSP Ring 0 syscall handler (`IF=0`).
        let outcome = unsafe { (*ptr).take_ready(slot) };
        return (pushed, outcome, 0);
    }

    if !inp_active || msi_driven {
        arch_bringup::set_timer_idle_backoff(true);
    }
    // Sleep on hardware `HLT` until waitset transitions this slot out of `waiting_bitmap`
    // (woken immediately by input, IPC, Ring 1 upcall, driver IRQ/MSI-X, or timer deadline).
    loop {
        // SAFETY: Single-BSP Ring 0 syscall handler (`IF=0`, IDT & LAPIC timer armed).
        unsafe { halt_until_irq() };
        let irq_delta = HLT_IRQ_TICKS.swap(0, Ordering::Acquire);
        if irq_delta > 0 {
            hlt_ticks = hlt_ticks.wrapping_add(irq_delta);
            let next_tick = WAITSET_TICK.load(Ordering::Relaxed).wrapping_add(irq_delta);
            WAITSET_TICK.store(next_tick, Ordering::Release);
            // SAFETY: Single-BSP Ring 0 (`IF=0` immediately after `halt_until_irq()`).
            unsafe {
                let _ = (*ptr).expire_deadlines(next_tick);
            }
        }
        if (HW_IRQ_PENDING.swap(0, Ordering::Acquire) & INPUT_IRQ_PENDING_MASK) != 0 {
            woke_by_input_irq = true;
            let _ = signal_slot(slot, WaitInterestMask::INPUT);
        }
        poll_and_signal(slot, focused_slot, &mut pushed);
        // SAFETY: Single-BSP Ring 0 syscall handler (`IF=0`).
        if !unsafe { (*ptr).is_waiting(slot) } {
            break;
        }
    }
    arch_bringup::set_timer_idle_backoff(false);

    // SAFETY: Single-BSP Ring 0 syscall handler (`IF=0`).
    let mut outcome = unsafe { (*ptr).take_ready(slot) };
    if woke_by_input_irq && outcome.reason != WaitWakeReason::UpcallReady {
        outcome = WaitWakeOutcome {
            reason: WaitWakeReason::DriverIrq,
            ready_mask: WaitInterestMask(outcome.ready_mask.0 | WaitInterestMask::DRIVER_IRQ.0),
        };
    } else if outcome.reason == WaitWakeReason::None && pushed > 0 {
        outcome = WaitWakeOutcome {
            reason: WaitWakeReason::InputReady,
            ready_mask: WaitInterestMask::INPUT,
        };
    }
    (pushed, outcome, hlt_ticks)
}
