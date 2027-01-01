//! Unified 3-sink Ring 1 lifecycle & failure logger (`os-sysd-bin`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, 0 heap):
//! 1. `DualTierSystemLog` sticky `AnomalyLogRecord` (forwarded to `svc.logd` post-cutover),
//! 2. `OpDagRing<32>` causal span node (persisted to `svc.storaged` vault `0x1003`),
//! 3. Native Castagnoli-CRC32C binary `GOS1` stream strictly on COM2.

use os_abi::constants::DOMAIN_PROCMGR;
use os_abi::diag_site::{DiagSiteId, TelemetryOriginId};
use os_abi::op_dag::{LifecycleFailureReason, OpDagEdge, OpDagKind};
use os_abi::ports::{EventLogSinkPort, LogSeverity};
use os_abi::trace_log::TraceEventKind;

use crate::SysdRuntimeState;
use crate::storage::trace_sink::{trace_meta, trace_pid_code, trace_u64_pair};

/// Pack `(dag_kind, dag_edge, severity, reason_code)` into one `u64` register arg for `emit_lifecycle_event`.
#[inline(always)]
pub(crate) const fn pack_lifecycle_evt(
    dag_kind: OpDagKind,
    dag_edge: OpDagEdge,
    severity: LogSeverity,
    reason_code: u16,
) -> u64 {
    (dag_kind as u64)
        | ((dag_edge as u64) << 8)
        | ((severity as u64) << 16)
        | ((reason_code as u64) << 24)
}

const fn map_lifecycle_trace_and_site(
    dag_kind: OpDagKind,
    reason_code: u16,
) -> (TraceEventKind, DiagSiteId) {
    match dag_kind {
        OpDagKind::ProcReap => (
            TraceEventKind::ProcReap,
            DiagSiteId::R1SessionReapQuarantine,
        ),
        OpDagKind::MemLeakQuarantine => (
            TraceEventKind::LeakVerdictChanged,
            DiagSiteId::R1MemPressureQuarantine,
        ),
        OpDagKind::WatchdogAlert => {
            if reason_code == LifecycleFailureReason::WatchdogL1Throttle as u16 {
                (TraceEventKind::WatchdogL1, DiagSiteId::R1WatchdogL1)
            } else if reason_code == LifecycleFailureReason::WatchdogL2Rerender as u16 {
                (TraceEventKind::WatchdogL2, DiagSiteId::R1WatchdogL2)
            } else if reason_code == LifecycleFailureReason::WatchdogL3HungKill as u16 {
                (TraceEventKind::WatchdogL3Kill, DiagSiteId::R1WatchdogL3Kill)
            } else {
                (
                    TraceEventKind::WatchdogL3Kill,
                    DiagSiteId::R1WatchdogCircuitTrip,
                )
            }
        }
        _ => (TraceEventKind::Ring2Fault, DiagSiteId::Unspecified),
    }
}

impl SysdRuntimeState {
    /// Record one correlated lifecycle/failure record across all 3 structured sinks for AI-Agent triage
    /// strictly via native binary `GOS1` framing (forwarding dual-tier logs to `svc.logd` post-cutover).
    #[cold]
    #[inline(never)]
    pub(crate) fn emit_lifecycle_event(
        &mut self,
        evt_meta: u64,
        slot_and_pid: u32,
        detail_a: u64,
        now_tick: u64,
    ) {
        let dag_kind = OpDagKind::from_u8(evt_meta as u8);
        let dag_edge = OpDagEdge::from_u8((evt_meta >> 8) as u8);
        let severity = match (evt_meta >> 16) as u8 {
            1 => LogSeverity::Info,
            2 => LogSeverity::Warn,
            3 => LogSeverity::Error,
            4 => LogSeverity::Critical,
            _ => LogSeverity::Debug,
        };
        let reason_code = ((evt_meta >> 24) & 0xFFFF) as u16;
        let slot_idx = (slot_and_pid >> 16) as u16;
        let pid = (slot_and_pid & 0xFFFF) as u16;
        let parent_pid = self.session.parent_pid_of(pid);
        self.record_r1_dag(
            dag_kind,
            dag_edge,
            pid,
            u32::from(reason_code) | (u32::from(slot_idx) << 16),
            detail_a as u16,
            now_tick,
        );
        let subj = u64::from(pid) | (u64::from(parent_pid) << 16) | (1u64 << 24);
        let site_hash = ((dag_kind as u32) << 16) | u32::from(reason_code);
        if self.logd_cutover.is_active_new_writer() {
            let g = self.logd_cutover.new_write_gen;
            let a0 = u64::from(severity as u8)
                | (u64::from(DOMAIN_PROCMGR) << 16)
                | (u64::from(reason_code) << 32);
            let _ = self.rpc_daemon_simple(
                os_abi::daemon_portal::DAEMON_SERVICE_LOGD,
                os_abi::daemon_portal::LOGD_OP_RECORD_DUAL_TIER,
                g,
                &[a0, u64::from(site_hash), subj, detail_a],
            );
        } else if self.logd_cutover.can_old_writer_commit() {
            EventLogSinkPort::record_event(
                &mut self.sys_log,
                severity,
                DOMAIN_PROCMGR,
                reason_code,
                site_hash,
                subj,
                detail_a,
                now_tick,
            );
        } else {
            self.logd_forward_failures = self.logd_forward_failures.saturating_add(1);
            self.logd_cutover.record_dropped();
        }
        let (tk, diag_site) = map_lifecycle_trace_and_site(dag_kind, reason_code);
        let _ = self.emit_trace_with_site(
            trace_meta(tk, severity, slot_idx as u8),
            trace_pid_code(pid, reason_code),
            trace_u64_pair(detail_a as u32, u32::from(parent_pid)),
            u64::from(self.op_dag.total_recorded()),
            crate::storage::trace_sink::trace_origin_site(
                TelemetryOriginId::SysGovernance,
                diag_site,
            ),
        );
    }
}
