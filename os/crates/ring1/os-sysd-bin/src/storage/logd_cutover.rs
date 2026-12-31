//! Ring 1 `SYSD.ELF` -> isolated `LOGD.ELF` 5-step single-writer runtime cutover & unified
//! `DaemonServicePortal` (`GDM1`) RPC client shared by `LOGD` / `STORAGED` / `COMPD`.

use os_abi::boot_image_catalog::BOOT_IMAGE_ID_LOGD;
use os_abi::codec::{read_u32_le, write_bytes};
use os_abi::console_shm::SYSD_WAKE_DAEMON_REPLY;
use os_abi::constants::DOMAIN_GOV;
use os_abi::daemon_portal::{
    DAEMON_OP_ACTIVATE_GEN, DAEMON_OP_PING, DAEMON_SERVICE_COMPD, DAEMON_SERVICE_DEVMGRD,
    DAEMON_SERVICE_FONTD, DAEMON_SERVICE_LOGD, DAEMON_SERVICE_STORAGED, LOGD_FLAG_AUDIT_CRITICAL,
    LOGD_OP_QUERY_DIGEST_AND_TAIL, LOGD_OP_RECORD_DUAL_TIER, LOGD_OP_RECORD_TRACE_V2,
};
use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::ProcessRealm;
use os_abi::ports::LogSeverity;
use os_abi::trace_log::{TRACE_V2_MARKER_BIT, TraceEventKind};
use os_svc_procmgr::{CutoverServiceKind, REVOKE_MASK_LOGD, SingleWriterCutoverFsm};
use os_user_rt::{
    DaemonPortalClientView, sys_proc_reap_slot, sys_proc_spawn_image, sys_proc_step_daemon,
    sys_proc_terminate_slot_gen,
};

use crate::SysdRuntimeState;

/// Canonical `TRACE_V2` code emitted upon verified 5-step `LOGD.ELF` single-writer cutover.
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
    fn daemon_ctrl_mut(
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
                    digest = [
                        read_u32_le(b, 0),
                        read_u32_le(b, 4),
                        read_u32_le(b, 8),
                        r.reply.results[3] as u32,
                    ];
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
        if res.is_ok() {
            *digest_out = digest;
        } else if res.err() == Some(u16::MAX) && fsm.old_writer_revoked {
            let _ = fsm.record_fault();
            reap_daemon_slot(slot, dgen);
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

    #[cold]
    #[inline(never)]
    pub(crate) fn emit_daemon_trace(
        &mut self,
        pid: u16,
        slot: u16,
        dgen: u32,
        code: u16,
        arg0_arg1: u64,
    ) {
        let (origin, site) = match code {
            0xD006 => (
                os_abi::diag_site::TelemetryOriginId::SvcLogd,
                os_abi::diag_site::DiagSiteId::R1LogdCutover,
            ),
            0xD007..=0xD009 => (
                os_abi::diag_site::TelemetryOriginId::SvcStoraged,
                os_abi::diag_site::DiagSiteId::R1StoragedCutover,
            ),
            0xD00A..=0xD00C => (
                os_abi::diag_site::TelemetryOriginId::SvcCompd,
                os_abi::diag_site::DiagSiteId::R1CompdCutover,
            ),
            0xD00D => (
                os_abi::diag_site::TelemetryOriginId::SvcDevmgr,
                os_abi::diag_site::DiagSiteId::R1DevmgrCutover,
            ),
            0xD00E => (
                os_abi::diag_site::TelemetryOriginId::SvcFont,
                os_abi::diag_site::DiagSiteId::R1FontdCutover,
            ),
            _ => (
                os_abi::diag_site::TelemetryOriginId::SysGovernance,
                os_abi::diag_site::DiagSiteId::Unspecified,
            ),
        };
        let _ = self.emit_trace_with_site(
            crate::storage::trace_sink::trace_meta(
                TraceEventKind::ProcSpawn,
                LogSeverity::Info,
                slot as u8,
            ),
            crate::storage::trace_sink::trace_pid_code(pid, code),
            arg0_arg1,
            crate::storage::trace_sink::trace_u64_pair(0, dgen),
            crate::storage::trace_sink::trace_origin_site(origin, site),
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
        let probe = [
            1u64 | (1u64 << 32),
            TRACE_V2_MARKER_BIT | (1u64 << 20),
            u64::from(dgen),
            2u64 << 32,
        ];
        let finished = self
            .run_daemon_cutover_steps(
                DAEMON_SERVICE_LOGD,
                local_n,
                REVOKE_MASK_LOGD,
                LOGD_OP_RECORD_TRACE_V2,
                &probe,
            )
            .and_then(|new_gen| {
                if !self.local_trace_writer_locked
                    || self.logd_cutover.can_old_writer_commit()
                    || !self
                        .rpc_daemon_simple(
                            DAEMON_SERVICE_LOGD,
                            LOGD_OP_RECORD_TRACE_V2,
                            new_gen,
                            &probe,
                        )
                        .is_ok_and(|r| r[0] >= 1)
                {
                    return None;
                }
                let qr = self
                    .rpc_daemon_simple(
                        DAEMON_SERVICE_LOGD,
                        LOGD_OP_QUERY_DIGEST_AND_TAIL,
                        new_gen,
                        &[4],
                    )
                    .ok()
                    .filter(|r| r[1] >= 1 && r[3] >= 1)?;
                self.finish_daemon_publish(DAEMON_SERVICE_LOGD, new_gen)
                    .map(|g| (g, qr[1] as u32, qr[3] as u32))
            });
        let Some((new_gen, r1, r3)) = finished else {
            return self.fail_daemon_cutover(DAEMON_SERVICE_LOGD, slot, dgen);
        };
        self.emit_daemon_trace(
            pid,
            slot,
            dgen,
            TRACE_CODE_LOGD_CUTOVER_OK,
            crate::storage::trace_sink::trace_u64_pair(
                (new_gen << 16) | (r1 & 0xFFFF),
                (u32::from(slot) << 16) | (r3 & 0xFFFF),
            ),
        );
        true
    }

    /// Forward one `TRACE_V2` wire triple to isolated `LOGD.ELF` without blocking on faults.
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn forward_trace_v2_to_logd(&mut self, words: [u64; 3]) -> u32 {
        if self.logd_cutover.is_active_new_writer() {
            let g = self.logd_cutover.new_write_gen;
            if let Ok(r) = self.rpc_daemon_simple(
                DAEMON_SERVICE_LOGD,
                LOGD_OP_RECORD_TRACE_V2,
                g,
                &[1u64 | (1u64 << 32), words[0], words[1], words[2]],
            ) {
                return r[0] as u32;
            }
        }
        self.logd_forward_failures = self.logd_forward_failures.saturating_add(1);
        self.logd_cutover.record_dropped();
        0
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
            return self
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
                .ok_or(KernelErrorCode::Suspended);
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
