//! Architecture-neutral deterministic 7-stage Ring 0 Kernel Tick Coordinator
//! (`KernelTickCoordinator`, `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
//!
//! Coordinates per-tick hardware IRQ capture, `FaultFrameV2` routing to Ring 1 `procmgr`,
//! `BatchPumpV2` quanta, dual monotonic clock & MCS refill, hybrid P/E-core scheduling,
//! QSBR reaping, E-core frame scrubbing, and `procmgr` watchdog / energy-aware idle parking.

use os_abi::arch_port::ArchPort;
use os_abi::constants::{
    KERN_MAX_TICK_IRQ, KERN_MAX_TICK_REAP, KERN_MAX_TICK_SCRUB, KERN_MAX_TICK_SQE,
    SVC_PROCMGR_WATCHDOG_MISS_LIMIT,
};
use os_abi::error::KernelErrorCode;
use os_abi::procmgr_abi::KernelLoopTelemetryV2;
use os_abi::topology::CpuCoreClass;

use crate::ipc::notification::Notification;
use crate::objects::DriverAuthorityTable;
use crate::sched::thread_arena::ThreadArena;
use os_abi::shared_epoch::SharedEpochTracker;

/// Energy-aware idle action chosen at Stage 6 when runqueues and batch rings are empty.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdleAction {
    Continue = 0,
    SpinWait = 1,
    Umwait = 2,
    Halt = 3,
    RescueAlert = 4,
}

/// Bounded inputs observed at the start of one Ring 0 main loop tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelTickInput<'a> {
    pub cpu_id: u16,
    pub online_cpu_mask: u64,
    pub core_class: CpuCoreClass,
    pub has_waitpkg: bool,
    pub active_tick: u64,
    pub sleep_tick: u64,
    pub pending_irqs: &'a [u16],
    pub faults_pending: u32,
    pub sqes_pumped: u32,
    pub runnable_threads: u32,
    pub active_procs: u16,
    pub inventory_devs: u16,
    pub procmgr_heartbeat_seen: bool,
    pub rescue_frame_pending: bool,
}

/// Structured result emitted after executing one deterministic 7-stage Ring 0 tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelTickOutcome {
    pub irqs_captured: usize,
    pub faults_routed: u32,
    pub sqes_accounted: u32,
    pub threads_reaped: usize,
    pub scrub_budget_pages: usize,
    pub idle_action: IdleAction,
    pub rescue_alert_triggered: bool,
}

/// Zero-heap stateful coordinator driving Ring 0 `KernelMainLoop` across BSP and AP cores.
#[derive(Debug, Clone, Copy)]
pub struct KernelTickCoordinator {
    ticks_executed: u64,
    irqs_captured: u64,
    sqes_pumped: u64,
    faults_routed: u32,
    threads_reaped: u32,
    frames_scrubbed: u32,
    idle_parks: u32,
    watchdog_misses: u32,
    consecutive_empty_ticks: u32,
    rescue_alerts: u16,
    procmgr_deadline_ticks: u64,
    last_procmgr_heartbeat_tick: u64,
    last_active_procs: u16,
    last_inventory_devs: u16,
}

impl Default for KernelTickCoordinator {
    fn default() -> Self {
        Self::new(16)
    }
}

impl KernelTickCoordinator {
    #[must_use]
    pub const fn new(procmgr_deadline_ticks: u64) -> Self {
        Self {
            ticks_executed: 0,
            irqs_captured: 0,
            sqes_pumped: 0,
            faults_routed: 0,
            threads_reaped: 0,
            frames_scrubbed: 0,
            idle_parks: 0,
            watchdog_misses: 0,
            consecutive_empty_ticks: 0,
            rescue_alerts: 0,
            procmgr_deadline_ticks: if procmgr_deadline_ticks == 0 {
                16
            } else {
                procmgr_deadline_ticks
            },
            last_procmgr_heartbeat_tick: 0,
            last_active_procs: 0,
            last_inventory_devs: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn ticks_executed(&self) -> u64 {
        self.ticks_executed
    }

    #[inline(always)]
    #[must_use]
    pub const fn watchdog_misses(&self) -> u32 {
        self.watchdog_misses
    }

    /// Record completed E-core/idle frame scrubbing so telemetry reflects physical scrub progress.
    pub fn record_scrubbed_frames(&mut self, pages: u32) {
        self.frames_scrubbed = self.frames_scrubbed.saturating_add(pages);
    }

    /// Execute Stages S0..=S6 deterministically with bounded per-tick quanta (0 heap, 0 unsafe).
    // ALLOW_REASON: zero-copy kernel tick borrows independent Ring 0 tables without heap wrapper.
    #[allow(clippy::too_many_arguments)]
    pub fn step_tick<P: ArchPort, const DRIVERS: usize, const THREADS: usize>(
        &mut self,
        input: &KernelTickInput<'_>,
        drivers: &mut DriverAuthorityTable<DRIVERS>,
        notifications: &mut [Notification],
        arch: &mut P,
        qsbr: &SharedEpochTracker,
        threads: &mut ThreadArena<THREADS>,
    ) -> Result<KernelTickOutcome, KernelErrorCode> {
        // S0: Bounded O(1) IRQ capture -> masks hardware IRQ & notifies CPL3 driver domain.
        let irq_limit = input.pending_irqs.len().min(KERN_MAX_TICK_IRQ);
        let mut irqs_captured = 0usize;
        let mut i = 0usize;
        while i < irq_limit {
            if drivers
                .on_hardware_irq(input.pending_irqs[i], arch, notifications)
                .is_ok()
            {
                irqs_captured += 1;
            }
            i += 1;
        }

        // S1 & S2: Account routed faults & bounded BatchPumpV2 SQE volume.
        let faults_routed = input.faults_pending;
        let sqes_accounted = input.sqes_pumped.min(KERN_MAX_TICK_SQE as u32);

        // S3 & S4: Advance tick counters & observe procmgr watchdog heartbeat on ActiveOnly clock.
        self.ticks_executed = self.ticks_executed.saturating_add(1);
        self.irqs_captured = self.irqs_captured.saturating_add(irqs_captured as u64);
        self.sqes_pumped = self.sqes_pumped.saturating_add(u64::from(sqes_accounted));
        self.faults_routed = self.faults_routed.saturating_add(faults_routed);
        self.last_active_procs = input.active_procs;
        self.last_inventory_devs = input.inventory_devs;

        let mut rescue_alert_triggered = input.rescue_frame_pending;
        if input.procmgr_heartbeat_seen {
            self.last_procmgr_heartbeat_tick = input.active_tick;
            self.watchdog_misses = 0;
        } else if input.active_tick > self.last_procmgr_heartbeat_tick
            && input
                .active_tick
                .saturating_sub(self.last_procmgr_heartbeat_tick)
                >= self.procmgr_deadline_ticks
        {
            self.last_procmgr_heartbeat_tick = input.active_tick;
            self.watchdog_misses = self.watchdog_misses.saturating_add(1);
            if self.watchdog_misses >= SVC_PROCMGR_WATCHDOG_MISS_LIMIT {
                rescue_alert_triggered = true;
            }
        }
        if rescue_alert_triggered {
            self.rescue_alerts = self.rescue_alerts.saturating_add(1);
        }

        // S5: O(1) QSBR quiescent state + bounded thread reap; offload page scrub strictly to E/LPE or idle.
        let _ = qsbr.enter_quiescent(input.cpu_id);
        let min_epoch = qsbr.min_active_epoch(input.online_cpu_mask);
        let reaped = threads.reap_ready(min_epoch).min(KERN_MAX_TICK_REAP);
        self.threads_reaped = self.threads_reaped.saturating_add(reaped as u32);

        let is_idle = irqs_captured == 0
            && faults_routed == 0
            && sqes_accounted == 0
            && input.runnable_threads == 0;
        let scrub_budget_pages = match input.core_class {
            CpuCoreClass::Efficiency | CpuCoreClass::LowPowerEfficiency => KERN_MAX_TICK_SCRUB,
            CpuCoreClass::Performance | CpuCoreClass::Unknown => {
                if is_idle && self.consecutive_empty_ticks >= 4 {
                    2
                } else {
                    0
                }
            }
        };

        // S6: Rescue alert or energy-aware idle park progression (SpinWait -> UMWAIT -> HLT).
        let idle_action = if rescue_alert_triggered {
            self.consecutive_empty_ticks = 0;
            IdleAction::RescueAlert
        } else if !is_idle {
            self.consecutive_empty_ticks = 0;
            IdleAction::Continue
        } else {
            self.consecutive_empty_ticks = self.consecutive_empty_ticks.saturating_add(1);
            self.idle_parks = self.idle_parks.saturating_add(1);
            if self.consecutive_empty_ticks <= 2 {
                IdleAction::SpinWait
            } else if input.has_waitpkg && self.consecutive_empty_ticks <= 6 {
                IdleAction::Umwait
            } else {
                IdleAction::Halt
            }
        };

        Ok(KernelTickOutcome {
            irqs_captured,
            faults_routed,
            sqes_accounted,
            threads_reaped: reaped,
            scrub_budget_pages,
            idle_action,
            rescue_alert_triggered,
        })
    }

    /// Export a CRC32C-sealed 64-byte telemetry snapshot (`KernelLoopTelemetryV2`).
    #[cold]
    #[must_use]
    pub fn snapshot_telemetry(&self, flags: u16) -> KernelLoopTelemetryV2 {
        KernelLoopTelemetryV2 {
            flags,
            ticks_executed: self.ticks_executed,
            irqs_captured: self.irqs_captured,
            sqes_pumped: self.sqes_pumped,
            faults_routed: self.faults_routed,
            threads_reaped: self.threads_reaped,
            frames_scrubbed: self.frames_scrubbed,
            idle_parks: self.idle_parks,
            active_procs: self.last_active_procs,
            inventory_devs: self.last_inventory_devs,
            watchdog_misses: self.watchdog_misses.min(u32::from(u16::MAX)) as u16,
            rescue_alerts: self.rescue_alerts,
            ..KernelLoopTelemetryV2::default()
        }
        .seal()
    }
}
