//! Unified Ring 0 fault circuit-breaker & quarantine coordinator (`FaultCircuitController`).
//!
//! Connects `os_abi::circuit_breaker::CircuitBreakerCell` with structured `RescueDiagnosticRecord`
//! emission and `EventLogSinkPort` (`DualTierSystemLog`) so driver crashes, GPU TDR hangs,
//! SHM poisoning, and Ring 1 service faults share one deterministic zero-heap policy engine.

use os_abi::circuit_breaker::{
    CircuitBreakerCell, CircuitBreakerPolicy, CircuitFaultOutcome, CircuitState,
};
use os_abi::error::KernelErrorCode;
use os_abi::ports::{EventLogSinkPort, LogSeverity};
use os_abi::rescue_diag::{
    RESCUE_FLAG_QUARANTINED, RESCUE_FLAG_RECOVERABLE, RESCUE_FLAG_RESTARTED, RescueDiagClass,
    RescueDiagnosticRecord, RescueHintCode, RescueLayer,
};

/// Action returned by `FaultCircuitController::on_subsystem_fault`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultDisposition {
    /// Subsystem fault remained below trip threshold; caller may retry inline.
    ContinueInline { consecutive_failures: u8 },
    /// Circuit opened; restart is deferred until `retry_at_tick` after `backoff_ticks`.
    DeferRestart {
        trip_count: u8,
        backoff_ticks: u64,
        retry_at_tick: u64,
    },
    /// Circuit permanently quarantined; DMA/IRQ/slots must remain revoked until operator reset.
    PermanentQuarantine { trip_count: u8 },
}

/// Complete report emitted on each subsystem fault event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaultCircuitReport {
    pub slot: usize,
    pub disposition: FaultDisposition,
    pub diagnostic: RescueDiagnosticRecord,
}

/// Zero-heap, all-zero `.bss`-safe multi-slot Ring 0 fault circuit coordinator.
#[derive(Debug, Clone)]
pub struct FaultCircuitController<const SLOTS: usize = 8> {
    cells: [CircuitBreakerCell; SLOTS],
    policies: [Option<CircuitBreakerPolicy>; SLOTS],
    total_quarantines: u32,
}

impl<const SLOTS: usize> Default for FaultCircuitController<SLOTS> {
    fn default() -> Self {
        Self::new_zero()
    }
}

impl<const SLOTS: usize> FaultCircuitController<SLOTS> {
    /// All-zero constructor safe for `SHT_NOBITS` `.bss`.
    #[must_use]
    pub const fn new_zero() -> Self {
        Self {
            cells: [CircuitBreakerCell::new(); SLOTS],
            policies: [None; SLOTS],
            total_quarantines: 0,
        }
    }

    #[inline]
    fn effective_policy(&self, slot: usize) -> CircuitBreakerPolicy {
        self.policies[slot].unwrap_or(CircuitBreakerPolicy::STRICT_DRIVER)
    }

    /// Install a validated custom `CircuitBreakerPolicy` for `slot`.
    pub fn set_slot_policy(
        &mut self,
        slot: usize,
        policy: CircuitBreakerPolicy,
    ) -> Result<(), KernelErrorCode> {
        if slot >= SLOTS {
            return Err(KernelErrorCode::SlotNotFound);
        }
        policy.validate()?;
        self.policies[slot] = Some(policy);
        Ok(())
    }

    #[must_use]
    pub fn cell(&self, slot: usize) -> Option<&CircuitBreakerCell> {
        self.cells.get(slot)
    }

    #[must_use]
    pub const fn total_quarantines(&self) -> u32 {
        self.total_quarantines
    }

    /// Check if `slot` is permitted to execute or restart at `now_tick`.
    pub fn allow_dispatch(&mut self, slot: usize, now_tick: u64) -> bool {
        if slot >= SLOTS {
            return false;
        }
        let policy = self.effective_policy(slot);
        self.cells[slot].allow_dispatch(now_tick, &policy)
    }

    /// Record a healthy completion / heartbeat on `slot`, closing `HalfOpen -> Closed` on threshold.
    pub fn record_healthy(
        &mut self,
        slot: usize,
        now_tick: u64,
    ) -> Result<CircuitState, KernelErrorCode> {
        if slot >= SLOTS {
            return Err(KernelErrorCode::SlotNotFound);
        }
        let policy = self.effective_policy(slot);
        Ok(self.cells[slot].record_success(now_tick, &policy))
    }

    /// Explicit operator rescue reset for a quarantined `slot`.
    pub fn operator_reset_slot(
        &mut self,
        slot: usize,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        if slot >= SLOTS {
            return Err(KernelErrorCode::SlotNotFound);
        }
        self.cells[slot].operator_reset(now_tick)
    }

    /// Process a subsystem fault, advance its `CircuitBreakerCell`, log a sticky anomaly to
    /// `log_sink`, and construct a structured `RescueDiagnosticRecord` for Ring 0/COM1 triage.
    // ALLOW_REASON: zero-heap Ring 0 fault coordinator passes scalar context registers directly.
    #[allow(clippy::too_many_arguments)]
    pub fn on_subsystem_fault<L: EventLogSinkPort>(
        &mut self,
        slot: usize,
        layer: RescueLayer,
        diag_class: RescueDiagClass,
        domain_id: u16,
        pid: u16,
        fault_code: u16,
        fault_addr: u64,
        now_tick: u64,
        entropy_seed: u64,
        log_sink: &mut L,
    ) -> Result<FaultCircuitReport, KernelErrorCode> {
        if slot >= SLOTS {
            return Err(KernelErrorCode::SlotNotFound);
        }
        let policy = self.effective_policy(slot);
        let outcome = self.cells[slot].record_fault(now_tick, fault_code, entropy_seed, &policy);
        let (disposition, flags, hint, severity) = match outcome {
            CircuitFaultOutcome::RemainedClosed {
                consecutive_failures,
            } => (
                FaultDisposition::ContinueInline {
                    consecutive_failures,
                },
                RESCUE_FLAG_RECOVERABLE,
                RescueHintCode::InspectFaultAddr,
                LogSeverity::Warn,
            ),
            CircuitFaultOutcome::TrippedOpen {
                trip_count,
                backoff_ticks,
                retry_at_tick,
            } => (
                FaultDisposition::DeferRestart {
                    trip_count,
                    backoff_ticks,
                    retry_at_tick,
                },
                RESCUE_FLAG_RECOVERABLE | RESCUE_FLAG_RESTARTED,
                RescueHintCode::RestartDriverSlot,
                LogSeverity::Error,
            ),
            CircuitFaultOutcome::EnteredQuarantine { trip_count } => {
                self.total_quarantines = self.total_quarantines.saturating_add(1);
                (
                    FaultDisposition::PermanentQuarantine { trip_count },
                    RESCUE_FLAG_QUARANTINED,
                    RescueHintCode::InspectHealth,
                    LogSeverity::Critical,
                )
            }
        };

        let site_hash = ((layer as u32) << 24)
            | ((diag_class as u32) << 16)
            | ((slot as u32) << 8)
            | u32::from(fault_code & 0xFF);
        log_sink.record_event(
            severity,
            domain_id,
            fault_code,
            site_hash,
            u64::from(pid),
            fault_addr,
            now_tick,
        );

        let diagnostic = RescueDiagnosticRecord {
            layer: layer as u8,
            diag_class: diag_class as u8,
            domain_id,
            pid,
            err_code: fault_code,
            flags,
            subject_id: slot as u64,
            fault_addr,
            hint_code: hint as u16,
            ..RescueDiagnosticRecord::EMPTY
        }
        .seal();

        Ok(FaultCircuitReport {
            slot,
            disposition,
            diagnostic,
        })
    }
}
