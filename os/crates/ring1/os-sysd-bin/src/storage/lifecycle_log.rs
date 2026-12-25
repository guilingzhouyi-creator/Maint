//! Unified 3-sink Ring 1 lifecycle & failure logger (`os-sysd-bin`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, 0 heap):
//! 1. `DualTierSystemLog` sticky `AnomalyLogRecord` (persisted to `BLKDRV.ELF` vault `0x1002`),
//! 2. `OpDagRing<32>` causal span node (persisted to `BLKDRV.ELF` vault `0x1003`),
//! 3. Structured single-line COM1 `LIFECYCLE_EVT` (persisted to host `GUI_SERIAL_LOG`).

use os_abi::constants::DOMAIN_PROCMGR;
use os_abi::op_dag::{OpDagEdge, OpDagKind};
use os_abi::ports::{EventLogSinkPort, LogSeverity};

use crate::SysdRuntimeState;

impl SysdRuntimeState {
    /// Emit one correlated lifecycle/failure record across all 3 structured sinks for AI-Agent triage.
    // ALLOW_REASON: bare-metal logger takes flat scalar diagnostic fields without heap allocation.
    #[allow(clippy::too_many_arguments)]
    #[cold]
    #[inline(never)]
    pub(crate) fn emit_lifecycle_event(
        &mut self,
        dag_kind: OpDagKind,
        dag_edge: OpDagEdge,
        severity: LogSeverity,
        reason_code: u16,
        slot_and_pid: u32,
        detail_a: u64,
        now_tick: u64,
    ) {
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
        let site = ((dag_kind as u32) << 16) | u32::from(reason_code);
        EventLogSinkPort::record_event(
            &mut self.sys_log,
            severity,
            DOMAIN_PROCMGR,
            reason_code,
            site,
            subj,
            detail_a,
            now_tick,
        );
        let meta = u64::from(reason_code)
            | (1u64 << 16)
            | (u64::from(slot_idx as u8) << 24)
            | (u64::from(pid) << 32)
            | (u64::from(parent_pid) << 48);
        let dag_seq = u64::from(self.op_dag.total_recorded());
        let _ = os_user_rt::sys_proc_emit_lifecycle_log(meta, detail_a, dag_seq);
    }
}
