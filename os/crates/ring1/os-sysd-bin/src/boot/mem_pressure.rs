//! Ring 1 3-tier memory pressure & Ring 2 orphan/leak quarantine orchestrator (`os-sysd-bin`).

use os_abi::client_mailbox::MAILBOX_EVENT_MEM_TRIM;
use os_abi::compositor_abi::ConsoleShmPortalHeader;
use os_abi::op_dag::{LifecycleFailureReason, OpDagEdge, OpDagKind};
use os_abi::ports::LogSeverity;
use os_user_rt::{Ring1PortalView, sys_proc_compact_mem, sys_proc_terminate_slot_gen};

use crate::SysdRuntimeState;

/// Free-page watermarks for 3-tier shedding (`64 MiB`, `32 MiB`, `16 MiB` at 4 KiB pages).
pub const MEM_PRESSURE_L1_FREE_PAGES: u32 = 16_384;
pub const MEM_PRESSURE_L2_FREE_PAGES: u32 = 8_192;
pub const MEM_PRESSURE_L3_FREE_PAGES: u32 = 4_096;

/// Classify active memory pressure tier (`0..=3`) from observed free pages & Ring 0 escalation.
#[inline]
#[must_use]
pub const fn classify_pressure_tier(free_pages: u32, kernel_lvl: u8) -> u8 {
    let by_pages = if free_pages > 0 && free_pages < MEM_PRESSURE_L3_FREE_PAGES {
        3
    } else if free_pages > 0 && free_pages < MEM_PRESSURE_L2_FREE_PAGES {
        2
    } else if free_pages > 0 && free_pages < MEM_PRESSURE_L1_FREE_PAGES {
        1
    } else {
        0
    };
    if kernel_lvl > by_pages {
        if kernel_lvl > 3 { 3 } else { kernel_lvl }
    } else {
        by_pages
    }
}

impl SysdRuntimeState {
    /// Closed-loop Ring 1 3-tier memory pressure response (`L1 < 64 MiB`, `L2 < 32 MiB`, `L3 < 16 MiB`):
    /// - Tier 1 (`lvl == 1`): bounded zero-page folding compaction (DMA/in-flight/rescue frames stay pinned).
    /// - Tier 2 (`lvl == 2`): compaction + advisory `MAILBOX_EVENT_MEM_TRIM` (trims Ring 2 cold history).
    /// - Tier 3 (`lvl >= 3`): critical compaction + blocks non-rescue dynamic spawns + sweeps orphans/leaks.
    #[cold]
    pub fn handle_memory_pressure(
        &mut self,
        portal: &mut Ring1PortalView,
        hdr: &ConsoleShmPortalHeader,
        lvl: u8,
        now_tick: u64,
    ) {
        self.mem_pressure_tier = lvl.min(3);
        let budget = if lvl >= 3 {
            os_abi::constants::MEM_COMPACT_CRITICAL_BUDGET_PAGES
        } else {
            os_abi::constants::MEM_COMPACT_ELEVATED_BUDGET_PAGES
        };
        let folded = sys_proc_compact_mem(budget);
        self.record_r1_dag(
            OpDagKind::MemCompact,
            OpDagEdge::Completed,
            0,
            u32::from(lvl),
            folded as u16,
            now_tick,
        );
        let pseq = self.emit_trace_with_site(
            crate::storage::trace_sink::trace_meta(
                os_abi::trace_log::TraceEventKind::MemPressureTier,
                if lvl >= 3 {
                    LogSeverity::Error
                } else {
                    LogSeverity::Warn
                },
                lvl,
            ),
            crate::storage::trace_sink::trace_pid_code(0, u16::from(lvl)),
            crate::storage::trace_sink::trace_u64_pair(budget, folded as u32),
            0,
            crate::storage::trace_sink::trace_origin_site(
                os_abi::diag_site::TelemetryOriginId::SysGovernance,
                os_abi::diag_site::DiagSiteId::R1MemPressureCompact,
            ),
        );
        if folded > 0 {
            let _ = self.emit_trace_with_site(
                crate::storage::trace_sink::trace_meta(
                    os_abi::trace_log::TraceEventKind::MemCompactPages,
                    LogSeverity::Info,
                    lvl,
                ),
                crate::storage::trace_sink::trace_pid_code(0, folded as u16),
                u64::from(folded as u32),
                crate::storage::trace_sink::trace_u64_pair(pseq, 0),
                crate::storage::trace_sink::trace_origin_site(
                    os_abi::diag_site::TelemetryOriginId::SysGovernance,
                    os_abi::diag_site::DiagSiteId::R1MemPressureCompact,
                ),
            );
        }
        if lvl >= 2 {
            self.broadcast_clients_mailbox(portal, false, false, MAILBOX_EVENT_MEM_TRIM, None);
        }
        if lvl < 3 {
            return;
        }
        // Sweep any orphan windowed Ring 2 child or crashed/quarantined Ring 2 slot.
        let target = if let Some((oslot, opid)) = self.session.find_orphan_console() {
            let ogen = self
                .session
                .find_client_by_pid(opid)
                .map_or(0, |c| c.generation);
            let _ = sys_proc_terminate_slot_gen(
                oslot,
                LifecycleFailureReason::OrphanReaped as u16,
                ogen,
            );
            Some((
                oslot,
                opid,
                LogSeverity::Warn,
                LifecycleFailureReason::OrphanReaped as u16,
                0u64,
            ))
        } else {
            self.proc_snapshot.active_entries().iter().find_map(|p| {
                (p.ring == 2
                    && matches!(
                        p.state_enum(),
                        os_abi::proc_snapshot::ProcessSnapshotState::Crashed
                            | os_abi::proc_snapshot::ProcessSnapshotState::Quarantined
                    ))
                .then_some((
                    u16::from(p.slot_idx),
                    p.pid,
                    LogSeverity::Error,
                    LifecycleFailureReason::MemoryQuotaLeak as u16,
                    u64::from(p.committed_pages),
                ))
            })
        };
        if let Some((slot_idx, pid, sev, reason, detail)) = target {
            self.emit_lifecycle_event(
                crate::storage::lifecycle_log::pack_lifecycle_evt(
                    OpDagKind::MemLeakQuarantine,
                    OpDagEdge::Completed,
                    sev,
                    reason,
                ),
                (u32::from(slot_idx) << 16) | u32::from(pid),
                detail,
                now_tick,
            );
            self.reap_exited_client(portal, hdr, pid);
        }
    }
}
