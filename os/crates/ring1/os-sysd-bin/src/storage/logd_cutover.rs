//! Ring 1 `SYSD.ELF` -> isolated `LOGD.ELF` 5-step single-writer runtime cutover & unified
//! `DaemonServicePortal` (`GDM1`) RPC client shared by `LOGD` / `STORAGED` / `COMPD`.

//! # Consolidated Domain Module (`logd_cutover`)
//!
//! Co-locates tightly coupled zero-heap subsystem logic inside a single
//! governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `lifecycle_log`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - All public and crate-internal paths preserved via parent module re-exports.

//! # Consolidated Ring 1 Domain Module (`logd_cutover`)
//!
//! Consolidates tightly coupled zero-heap Ring 1 state, handlers, and
//! protocol codecs inside one governed compilation unit (`P ∈ [600, 1200]`,
//! `E_eff ∈ [300, 800]`, line density `∈ [45%, 92%]`):
//! - Inline submodules: `lifecycle_log`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - Single-writer authority invariants preserved across all re-exported paths.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

use os_abi::boot_image_catalog::BOOT_IMAGE_ID_LOGD;
use os_abi::codec::{read_u32_le, write_bytes};
use os_abi::console_shm::SYSD_WAKE_DAEMON_REPLY;
use os_abi::constants::DOMAIN_GOV;
use os_abi::daemon_portal::{
    DAEMON_OP_ACTIVATE_GEN, DAEMON_OP_PING, DAEMON_SERVICE_COMPD, DAEMON_SERVICE_DEVMGRD,
    DAEMON_SERVICE_FONTD, DAEMON_SERVICE_LOGD, DAEMON_SERVICE_STORAGED, LOGD_FLAG_AUDIT_CRITICAL,
    LOGD_FLAG_CAP_READ, LOGD_OP_QUERY_DIGEST_AND_TAIL, LOGD_OP_RECORD_DUAL_TIER,
    LOGD_OP_RECORD_GOS1, LOGD_OP_SET_DURABILITY_STATE,
};
use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::gos1::GOS1_PLANE_EXEC;
use os_abi::operation_abi::ProcessRealm;
use os_abi::ports::LogSeverity;
use os_abi::trace_log::{TraceEventKind, TraceRing};
use os_svc_procmgr::{CutoverServiceKind, REVOKE_MASK_LOGD, SingleWriterCutoverFsm};
use os_user_rt::{
    DaemonPortalClientView, sys_proc_reap_slot, sys_proc_spawn_image, sys_proc_step_daemon,
    sys_proc_terminate_slot_gen,
};

use crate::SysdRuntimeState;

/// Canonical `GOS1` trace code emitted upon verified 5-step `LOGD.ELF` single-writer cutover.
pub(crate) const TRACE_CODE_LOGD_CUTOVER_OK: u16 = 0xD006;

/// Shared clean teardown helper for failed daemon preflight/cutover.
#[cold]
#[inline(never)]
pub(crate) fn reap_daemon_slot(slot: u16, dgen: u32) {
    let _ = sys_proc_terminate_slot_gen(slot, 0, dgen);
    let _ = sys_proc_reap_slot(slot, dgen);
}

impl SysdRuntimeState {
    #[cold]
    #[inline(never)]
    pub(crate) fn daemon_ctrl_mut(
        &mut self,
        svc: u8,
    ) -> (&mut SingleWriterCutoverFsm, &mut u32, &mut [u32; 4]) {
        match svc {
            DAEMON_SERVICE_STORAGED => (
                &mut self.storaged_cutover,
                &mut self.storaged_req_seq,
                &mut self.storaged_digest,
            ),
            DAEMON_SERVICE_COMPD => (
                &mut self.compd_cutover,
                &mut self.compd_req_seq,
                &mut self.compd_digest,
            ),
            DAEMON_SERVICE_DEVMGRD => (
                &mut self.devmgrd_cutover,
                &mut self.devmgrd_req_seq,
                &mut self.devmgrd_digest,
            ),
            DAEMON_SERVICE_FONTD => (
                &mut self.fontd_cutover,
                &mut self.fontd_req_seq,
                &mut self.fontd_digest,
            ),
            _ => (
                &mut self.logd_cutover,
                &mut self.logd_req_seq,
                &mut self.logd_digest,
            ),
        }
    }

    /// Unified zero-heap `DaemonServicePortal` (`GDM1`) RPC client for `LOGD`/`STORAGED`/`COMPD`.
    #[cold]
    #[inline(never)]
    pub(crate) fn rpc_daemon(
        &mut self,
        svc: u8,
        op_code: u16,
        write_gen: u32,
        args: &[u64],
        payload_in: &[u8],
        payload_out: Option<&mut [u8]>,
    ) -> Result<([u64; 4], usize), u16> {
        self.rpc_daemon_flags(svc, op_code, 0, write_gen, args, payload_in, payload_out)
    }

    /// Unified `DaemonServicePortal` (`GDM1`) RPC client with explicit per-call `flags`.
    // ALLOW_REASON: bare-metal zero-heap portal RPC forwards scalar header fields directly.
    #[allow(clippy::too_many_arguments)]
    #[cold]
    #[inline(never)]
    pub(crate) fn rpc_daemon_flags(
        &mut self,
        svc: u8,
        op_code: u16,
        flags: u8,
        write_gen: u32,
        args: &[u64],
        payload_in: &[u8],
        payload_out: Option<&mut [u8]>,
    ) -> Result<([u64; 4], usize), u16> {
        let (fsm, req_seq, digest_out) = self.daemon_ctrl_mut(svc);
        if fsm.state == os_svc_procmgr::CutoverState::ForwardRecovery {
            return Err(u16::MAX);
        }
        let (slot, dgen) = (fsm.daemon_slot, fsm.daemon_gen);
        let mut digest = [0u32; 4];
        let mut res = Err(u16::MAX);
        if let Ok(mut view) = DaemonPortalClientView::from_slot_idx(usize::from(slot)) {
            let seq = (*req_seq).wrapping_add(1).max(1);
            *req_seq = seq;
            view.with_regions(|r| {
                let plen = payload_in.len().min(r.payload.len());
                if plen > 0 {
                    let _ = write_bytes(r.payload, 0, &payload_in[..plen]);
                }
                r.call.service_kind = svc;
                r.call.flags = flags;
                r.call.req_seq = seq;
                r.call.write_gen = write_gen;
                r.call.op_code = op_code;
                r.call.caller_domain = DOMAIN_GOV;
                r.call.payload_len = plen as u32;
                r.call.args = [0; 8];
                let mut i = 0usize;
                while i < args.len().min(8) {
                    r.call.args[i] = args[i];
                    i += 1;
                }
                r.call.seal_in_place();
            });
            if sys_proc_step_daemon(slot, dgen) == SYSD_WAKE_DAEMON_REPLY {
                view.with_regions(|r| {
                    if r.reply.validate(svc).is_err() || r.reply.resp_seq != seq {
                        return;
                    }
                    if r.reply.status != 0 {
                        res = Err(r.reply.status);
                        return;
                    }
                    if write_gen != 0 && r.reply.write_gen != write_gen {
                        return;
                    }
                    let b = &r.reply.digest;
                    let mut k = 0usize;
                    while k < 3 {
                        digest[k] = read_u32_le(b, k * 4);
                        k += 1;
                    }
                    digest[3] = r.reply.results[3] as u32;
                    let out_n = (r.reply.payload_len as usize).min(r.payload.len());
                    let ret_n = if let Some(dst) = payload_out {
                        let copy_n = out_n.min(dst.len());
                        if copy_n > 0 {
                            let _ = write_bytes(dst, 0, &r.payload[..copy_n]);
                        }
                        copy_n
                    } else {
                        out_n
                    };
                    res = Ok((r.reply.results, ret_n));
                });
            }
        }
        let mut storaged_faulted = false;
        if res.is_ok() {
            *digest_out = digest;
        } else if res.err() == Some(u16::MAX) && fsm.old_writer_revoked {
            let _ = fsm.record_fault();
            reap_daemon_slot(slot, dgen);
            storaged_faulted = svc == DAEMON_SERVICE_STORAGED;
        }
        if storaged_faulted {
            self.sync_logd_durability_state(false, 0);
        }
        res
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn rpc_daemon_simple(
        &mut self,
        svc: u8,
        op_code: u16,
        write_gen: u32,
        args: &[u64],
    ) -> Result<[u64; 4], u16> {
        self.rpc_daemon(svc, op_code, write_gen, args, &[], None)
            .map(|(r, _)| r)
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn finish_daemon_publish(&mut self, svc: u8, new_gen: u32) -> Option<u32> {
        let (fsm, req_seq, _) = self.daemon_ctrl_mut(svc);
        let live_seq = *req_seq;
        fsm.complete_publish(new_gen, live_seq).ok()
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn fail_daemon_cutover(&mut self, svc: u8, slot: u16, dgen: u32) -> bool {
        let _ = self.daemon_ctrl_mut(svc).0.record_fault();
        reap_daemon_slot(slot, dgen);
        false
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn run_daemon_cutover_steps(
        &mut self,
        svc: u8,
        local_n: u32,
        revoke_mask: u8,
        stale_probe_op: u16,
        stale_args: &[u64],
    ) -> Option<u32> {
        let new_gen = self
            .daemon_ctrl_mut(svc)
            .0
            .advance_freeze_revoke_publish(local_n, revoke_mask)
            .ok()?;
        let ok = self
            .rpc_daemon_simple(svc, DAEMON_OP_ACTIVATE_GEN, new_gen, &[])
            .is_ok()
            && self
                .rpc_daemon_simple(svc, stale_probe_op, 1, stale_args)
                .err()
                == Some(KernelErrorCode::InvalidGeneration.as_u16());
        ok.then_some(new_gen)
    }

    /// Shared Step 1 (`Spawn + Preflight + DAEMON_OP_PING`) for `LOGD`, `STORAGED`, and `COMPD`.
    #[cold]
    #[inline(never)]
    pub(crate) fn spawn_and_preflight_daemon(
        &mut self,
        image_id: u16,
        kind: CutoverServiceKind,
        svc: u8,
    ) -> Option<(u16, u16, u32)> {
        let raw = sys_proc_spawn_image(
            image_id,
            ProcessRealm::SystemDaemon as u8,
            0,
            DirtyRect::ZERO,
        );
        if raw == u64::MAX {
            return None;
        }
        let (pid, slot, dgen) = (raw as u16, (raw >> 16) as u16, (raw >> 32) as u32);
        if self
            .daemon_ctrl_mut(svc)
            .0
            .begin_preflight(kind, slot, pid, dgen, 1, 2)
            .is_err()
        {
            reap_daemon_slot(slot, dgen);
            return None;
        }
        if self.rpc_daemon_simple(svc, DAEMON_OP_PING, 0, &[]).is_err() {
            let _ = self.daemon_ctrl_mut(svc).0.abort_before_revoke();
            reap_daemon_slot(slot, dgen);
            return None;
        }
        Some((pid, slot, dgen))
    }

    // ALLOW_REASON: compact packed daemon cutover trace helper avoids duplicating bit-shifts across 5 daemons.
    #[allow(clippy::too_many_arguments)]
    #[cold]
    #[inline(never)]
    pub(crate) fn emit_daemon_trace_packed(
        &mut self,
        pid: u16,
        slot: u16,
        dgen: u32,
        code: u16,
        new_gen: u32,
        lo_a: u32,
        lo_b: u32,
    ) {
        const DAEMON_META: [(u8, u16); 5] = [
            (
                os_abi::diag_site::TelemetryOriginId::SvcLogd as u8,
                os_abi::diag_site::DiagSiteId::R1LogdCutover as u16,
            ),
            (
                os_abi::diag_site::TelemetryOriginId::SvcStoraged as u8,
                os_abi::diag_site::DiagSiteId::R1StoragedCutover as u16,
            ),
            (
                os_abi::diag_site::TelemetryOriginId::SvcCompd as u8,
                os_abi::diag_site::DiagSiteId::R1CompdCutover as u16,
            ),
            (
                os_abi::diag_site::TelemetryOriginId::SvcDevmgr as u8,
                os_abi::diag_site::DiagSiteId::R1DevmgrCutover as u16,
            ),
            (
                os_abi::diag_site::TelemetryOriginId::SvcFont as u8,
                os_abi::diag_site::DiagSiteId::R1FontdCutover as u16,
            ),
        ];
        let (origin_u8, site_u16) = match code {
            0xD006 => DAEMON_META[0],
            0xD007..=0xD009 => DAEMON_META[1],
            0xD00A..=0xD00C => DAEMON_META[2],
            0xD00D => DAEMON_META[3],
            0xD00E => DAEMON_META[4],
            _ => (os_abi::diag_site::TelemetryOriginId::SysGovernance as u8, 0),
        };
        let _ = self.emit_trace_with_site(
            crate::storage::trace_sink::trace_meta(
                TraceEventKind::ProcSpawn,
                LogSeverity::Info,
                slot as u8,
            ),
            crate::storage::trace_sink::trace_pid_code(pid, code),
            crate::storage::trace_sink::trace_u64_pair(
                (new_gen << 16) | (lo_a & 0xFFFF),
                (u32::from(slot) << 16) | (lo_b & 0xFFFF),
            ),
            crate::storage::trace_sink::trace_u64_pair(0, dgen),
            (u32::from(origin_u8) << 16) | u32::from(site_u16),
        );
    }

    /// Attempt 5-step single-writer runtime cutover to isolated `LOGD.ELF` if staged in `GEX2`.
    #[cold]
    #[inline(never)]
    pub(crate) fn try_cutover_logd_boot(&mut self) -> bool {
        let Some((pid, slot, dgen)) = self.spawn_and_preflight_daemon(
            BOOT_IMAGE_ID_LOGD,
            CutoverServiceKind::Logd,
            DAEMON_SERVICE_LOGD,
        ) else {
            return false;
        };
        let local_n = self.trace_ring.total_recorded();
        self.local_trace_writer_locked = true;
        self.trace_stream_gen = self.trace_stream_gen.wrapping_add(1).max(1);
        let boot_gen = (self.runtime_telem.boot_gen_full as u16) | 1;
        let sg = self.trace_stream_gen;
        let hdr_pack = u64::from(os_abi::diag_site::TelemetryOriginId::SysGovernance as u8)
            | (u64::from(GOS1_PLANE_EXEC) << 8)
            | (u64::from(boot_gen) << 16)
            | (u64::from(sg) << 32);
        let w2 = u64::from(os_abi::diag_site::DiagSiteId::R1LogdCutover as u16)
            | (u64::from(pid) << 16)
            | (u64::from(TRACE_CODE_LOGD_CUTOVER_OK) << 32)
            | (u64::from(TraceEventKind::ProcSpawn as u8) << 48)
            | (u64::from(slot as u8) << 56);
        let w3 = u64::from(TraceRing::Ring1 as u8) | (u64::from(LogSeverity::Info as u8) << 8);
        let probe = [
            hdr_pack,
            1,
            1,
            1 | (u64::from(dgen) << 32),
            u64::from(slot),
            w2,
            w3,
        ];
        let finished = self
            .run_daemon_cutover_steps(
                DAEMON_SERVICE_LOGD,
                local_n,
                REVOKE_MASK_LOGD,
                LOGD_OP_RECORD_GOS1,
                &probe,
            )
            .and_then(|new_gen| {
                if !self.local_trace_writer_locked
                    || self.logd_cutover.can_old_writer_commit()
                    || !self
                        .rpc_daemon_simple(
                            DAEMON_SERVICE_LOGD,
                            LOGD_OP_RECORD_GOS1,
                            new_gen,
                            &probe,
                        )
                        .is_ok_and(|r| r[0] >= 1)
                {
                    return None;
                }
                let qr = self
                    .rpc_daemon_flags(
                        DAEMON_SERVICE_LOGD,
                        LOGD_OP_QUERY_DIGEST_AND_TAIL,
                        LOGD_FLAG_CAP_READ,
                        new_gen,
                        &[4],
                        &[],
                        None,
                    )
                    .ok()
                    .map(|(r, _)| r)
                    .filter(|r| r[1] >= 1 && r[3] >= 1)?;
                self.finish_daemon_publish(DAEMON_SERVICE_LOGD, new_gen)
                    .map(|g| (g, qr[1] as u32, qr[3] as u32))
            });
        let Some((new_gen, r1, r3)) = finished else {
            return self.fail_daemon_cutover(DAEMON_SERVICE_LOGD, slot, dgen);
        };
        self.emit_daemon_trace_packed(pid, slot, dgen, TRACE_CODE_LOGD_CUTOVER_OK, new_gen, r1, r3);
        true
    }

    /// Forward one native `GOS1` execution event to isolated `LOGD.ELF` with real provenance.
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn forward_gos1_to_logd(
        &mut self,
        origin_id: u8,
        flags: u8,
        boot_gen: u16,
        stream_gen: u16,
        tick_lo: u32,
        w: &[u64; 5],
    ) -> u32 {
        if self.logd_cutover.is_active_new_writer() {
            let g = self.logd_cutover.new_write_gen;
            let hdr_pack = u64::from(origin_id)
                | (u64::from(flags) << 8)
                | (u64::from(boot_gen) << 16)
                | (u64::from(stream_gen) << 32);
            if let Ok(r) = self.rpc_daemon_simple(
                DAEMON_SERVICE_LOGD,
                LOGD_OP_RECORD_GOS1,
                g,
                &[hdr_pack, u64::from(tick_lo), w[0], w[1], w[2], w[3], w[4]],
            ) {
                self.logd_unresolved_edges = r[2] as u32;
                return r[0] as u32;
            }
        }
        self.logd_forward_failures = self.logd_forward_failures.saturating_add(1);
        self.logd_cutover.record_dropped();
        0
    }

    /// Inform isolated `LOGD.ELF` of durable storage readiness and flushed ACK watermark.
    #[cold]
    #[inline(never)]
    pub(crate) fn sync_logd_durability_state(&mut self, ready: bool, flushed_seq: u32) {
        if self.logd_cutover.is_active_new_writer() {
            let g = self.logd_cutover.new_write_gen;
            let _ = self.rpc_daemon_simple(
                DAEMON_SERVICE_LOGD,
                LOGD_OP_SET_DURABILITY_STATE,
                g,
                &[u64::from(ready), u64::from(flushed_seq)],
            );
        }
    }

    /// Record an audit-critical event with fail-closed `LOGD` ACK semantics: once `LOGD` cutover
    /// revoked the legacy writer, a faulted/frozen `LOGD` (`ForwardRecovery`) MUST fail closed
    /// with `Err(Suspended)` instead of falling back to local co-located logs.
    // ALLOW_REASON: bare-metal audit-critical RPC mirrors `EventLogSinkPort::record_event` fields.
    #[allow(clippy::too_many_arguments)]
    #[cold]
    #[inline(never)]
    pub(crate) fn record_audit_critical_to_logd(
        &mut self,
        sev: LogSeverity,
        subsystem: u16,
        err_code: u16,
        site_hash: u32,
        subject_id: u64,
        sample_addr: u64,
        now_tick: u64,
    ) -> Result<u32, KernelErrorCode> {
        if self.logd_cutover.is_active_new_writer() {
            let g = self.logd_cutover.new_write_gen;
            let a0 =
                u64::from(sev as u8) | (u64::from(subsystem) << 16) | (u64::from(err_code) << 32);
            let ack = self
                .rpc_daemon_flags(
                    DAEMON_SERVICE_LOGD,
                    LOGD_OP_RECORD_DUAL_TIER,
                    LOGD_FLAG_AUDIT_CRITICAL,
                    g,
                    &[a0, u64::from(site_hash), subject_id, sample_addr],
                    &[],
                    None,
                )
                .ok()
                .and_then(|(r, _)| (r[1] >= 1).then_some(r[1] as u32))
                .ok_or(KernelErrorCode::Suspended)?;
            self.logd_last_audit_ack_seq = ack;
            return Ok(ack);
        }
        if self.logd_cutover.old_writer_revoked {
            return Err(KernelErrorCode::Suspended);
        }
        os_abi::ports::EventLogSinkPort::record_event(
            &mut self.sys_log,
            sev,
            subsystem,
            err_code,
            site_hash,
            subject_id,
            sample_addr,
            now_tick,
        );
        Ok(1)
    }
}

// ── Consolidated Submodule: `lifecycle_log` ─────────────────────────────────────
/// Unified 3-sink Ring 1 lifecycle & failure logger (`os-sysd-bin`, `#![no_std]`,
/// `#![forbid(unsafe_code)]`, 0 heap):
/// 1. `DualTierSystemLog` sticky `AnomalyLogRecord` (forwarded to `svc.logd` post-cutover),
/// 2. `OpDagRing<32>` causal span node (persisted to `svc.storaged` vault `0x1003`),
/// 3. Native Castagnoli-CRC32C binary `GOS1` stream strictly on COM2.
pub mod lifecycle_log {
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
}
