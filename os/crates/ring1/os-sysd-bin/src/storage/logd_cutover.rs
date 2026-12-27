//! Ring 1 `SYSD.ELF` -> isolated `LOGD.ELF` 5-step single-writer runtime cutover & shared
//! `DaemonServicePortal` (`GDM1`) RPC helper (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::boot_image_catalog::BOOT_IMAGE_ID_LOGD;
use os_abi::codec::{read_u32_le, write_bytes};
use os_abi::console_shm::SYSD_WAKE_DAEMON_REPLY;
use os_abi::constants::DOMAIN_GOV;
use os_abi::daemon_portal::{
    DAEMON_OP_ACTIVATE_GEN, DAEMON_OP_PING, DAEMON_SERVICE_LOGD, LOGD_OP_QUERY_DIGEST_AND_TAIL,
    LOGD_OP_RECORD_TRACE_V2,
};
use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::ProcessRealm;
use os_abi::ports::LogSeverity;
use os_abi::trace_log::{TRACE_V2_MARKER_BIT, TraceEventKind, TraceRecord, TraceRing};
use os_svc_procmgr::{CutoverServiceKind, REVOKE_MASK_LOGD, SingleWriterCutoverFsm};
use os_user_rt::{
    DaemonPortalClientView, sys_proc_emit_lifecycle_log, sys_proc_reap_slot, sys_proc_spawn_image,
    sys_proc_step_daemon, sys_proc_terminate_slot,
};

use crate::SysdRuntimeState;

/// Canonical `TRACE_V2` code emitted upon verified 5-step `LOGD.ELF` single-writer cutover.
pub(crate) const TRACE_CODE_LOGD_CUTOVER_OK: u16 = 0xD006;

/// Shared zero-heap `DaemonServicePortal` (`GDM1`) synchronous RPC client used by `LOGD`,
/// `STORAGED`, and `COMPD` cutover modules to avoid duplicated portal framing in `SYSD.ELF`.
#[cold]
#[inline(never)]
// ALLOW_REASON: shared bare-metal daemon RPC helper avoids stack struct construction across 3 daemons.
#[allow(clippy::too_many_arguments)]
pub(crate) fn rpc_daemon_raw(
    fsm: &mut SingleWriterCutoverFsm,
    req_seq: &mut u32,
    digest_out: &mut [u32; 4],
    service_kind: u8,
    op_code: u16,
    write_gen: u32,
    args: &[u64; 5],
    payload_in: &[u8],
    payload_out: Option<&mut [u8]>,
) -> Result<([u64; 4], usize), u16> {
    let slot = fsm.daemon_slot;
    let dgen = fsm.daemon_gen;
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
            r.call.service_kind = service_kind;
            r.call.flags = 0;
            r.call.req_seq = seq;
            r.call.write_gen = write_gen;
            r.call.op_code = op_code;
            r.call.caller_domain = DOMAIN_GOV;
            r.call.payload_len = plen as u32;
            r.call.args = [args[0], args[1], args[2], args[3], args[4], 0, 0, 0];
            r.call.seal_in_place();
        });
        if sys_proc_step_daemon(slot, dgen) == SYSD_WAKE_DAEMON_REPLY {
            view.with_regions(|r| {
                if r.reply.validate(service_kind).is_err() || r.reply.resp_seq != seq {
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
                if let Some(dst) = payload_out {
                    let copy_n = out_n.min(dst.len());
                    if copy_n > 0 {
                        let _ = write_bytes(dst, 0, &r.payload[..copy_n]);
                    }
                }
                res = Ok((r.reply.results, out_n));
            });
        }
    }
    if res.is_ok() {
        *digest_out = digest;
    } else if res == Err(u16::MAX) && fsm.old_writer_revoked {
        let _ = fsm.record_fault();
        reap_daemon_slot(slot, dgen);
    }
    res
}

/// Shared clean teardown helper for failed daemon preflight/cutover.
#[cold]
#[inline(never)]
pub(crate) fn reap_daemon_slot(slot: u16, dgen: u32) {
    let _ = sys_proc_terminate_slot(slot, 0);
    let _ = sys_proc_reap_slot(slot, dgen);
}

/// Shared Step 1 (`Spawn + Preflight + DAEMON_OP_PING`) helper for `LOGD`, `STORAGED`, and `COMPD`.
#[cold]
#[inline(never)]
pub(crate) fn spawn_and_preflight_daemon(
    image_id: u16,
    kind: CutoverServiceKind,
    service_kind: u8,
    fsm: &mut SingleWriterCutoverFsm,
    req_seq: &mut u32,
    digest_out: &mut [u32; 4],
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
    if fsm.begin_preflight(kind, slot, pid, dgen, 1, 2).is_err() {
        reap_daemon_slot(slot, dgen);
        return None;
    }
    if rpc_daemon_raw(
        fsm,
        req_seq,
        digest_out,
        service_kind,
        DAEMON_OP_PING,
        0,
        &[0; 5],
        &[],
        None,
    )
    .is_err()
    {
        let _ = fsm.abort_before_revoke();
        reap_daemon_slot(slot, dgen);
        return None;
    }
    Some((pid, slot, dgen))
}

impl SysdRuntimeState {
    #[cold]
    #[inline(never)]
    fn rpc_logd(&mut self, op_code: u16, write_gen: u32, a: [u64; 5]) -> Result<[u64; 4], u16> {
        rpc_daemon_raw(
            &mut self.logd_cutover,
            &mut self.logd_req_seq,
            &mut self.logd_digest,
            DAEMON_SERVICE_LOGD,
            op_code,
            write_gen,
            &a,
            &[],
            None,
        )
        .map(|(r, _)| r)
    }

    /// Attempt 5-step single-writer runtime cutover to isolated `LOGD.ELF` if staged in `GEX2`.
    #[cold]
    #[inline(never)]
    pub(crate) fn try_cutover_logd_boot(&mut self) -> bool {
        let Some((pid, slot, dgen)) = spawn_and_preflight_daemon(
            BOOT_IMAGE_ID_LOGD,
            CutoverServiceKind::Logd,
            DAEMON_SERVICE_LOGD,
            &mut self.logd_cutover,
            &mut self.logd_req_seq,
            &mut self.logd_digest,
        ) else {
            return false;
        };
        let local_n = self.trace_ring.total_recorded();
        let meta = TraceRecord::pack_meta(
            TraceRing::Ring1,
            TraceEventKind::ProcSpawn,
            LogSeverity::Info,
            slot as u8,
        );
        let base_w0 = TRACE_V2_MARKER_BIT | (((meta & 0x007F_FFFF) as u64) << 40);
        let base_w1 = (u64::from(u32::from(TRACE_CODE_LOGD_CUTOVER_OK) | (u32::from(pid) << 16))
            << 32)
            | u64::from(dgen);
        self.local_trace_writer_locked = true;
        let finished = self
            .logd_cutover
            .advance_freeze_revoke_publish(local_n, REVOKE_MASK_LOGD)
            .ok()
            .and_then(|new_gen| {
                if !self.local_trace_writer_locked || self.logd_cutover.can_old_writer_commit() {
                    return None;
                }
                let probe_seq = local_n.wrapping_add(1).max(1);
                let probe = [
                    1u64 | (1u64 << 32),
                    base_w0 | ((u64::from(probe_seq) & 0xF_FFFF) << 20),
                    base_w1,
                    u64::from(new_gen) << 32,
                    0,
                ];
                let ok = self
                    .rpc_logd(DAEMON_OP_ACTIVATE_GEN, new_gen, [0; 5])
                    .is_ok()
                    && self.rpc_logd(LOGD_OP_RECORD_TRACE_V2, 1, probe)
                        == Err(KernelErrorCode::InvalidGeneration.as_u16())
                    && self
                        .rpc_logd(LOGD_OP_RECORD_TRACE_V2, new_gen, probe)
                        .is_ok_and(|r| r[0] >= 1);
                if !ok {
                    return None;
                }
                let live_seq = self.logd_req_seq;
                let qr = self
                    .rpc_logd(LOGD_OP_QUERY_DIGEST_AND_TAIL, new_gen, [4, 0, 0, 0, 0])
                    .ok()
                    .filter(|r| r[1] >= 1 && r[3] >= 1)?;
                self.logd_cutover
                    .complete_publish(new_gen, live_seq)
                    .ok()
                    .map(|g| (g, qr[1] as u32, qr[3] as u32))
            });
        let Some((new_gen, r1, r3)) = finished else {
            let _ = self.logd_cutover.record_fault();
            reap_daemon_slot(slot, dgen);
            return false;
        };
        self.logd_req_seq = self
            .logd_req_seq
            .max(local_n.wrapping_add(1))
            .wrapping_add(1);
        let done_w2 = (u64::from((new_gen << 16) | (r1 & 0xFFFF)) << 32)
            | u64::from((u32::from(slot) << 16) | (r3 & 0xFFFF));
        let done_seq = u64::from(self.logd_req_seq) & 0xF_FFFF;
        let _ = sys_proc_emit_lifecycle_log(base_w0 | (done_seq << 20), base_w1, done_w2);
        true
    }

    /// Forward one `TRACE_V2` wire triple to isolated `LOGD.ELF` without blocking on faults.
    #[cold]
    #[inline(never)]
    pub(crate) fn forward_trace_v2_to_logd(&mut self, words: [u64; 3]) -> u32 {
        if self.logd_cutover.is_active_new_writer() {
            let g = self.logd_cutover.new_write_gen;
            if let Ok(r) = self.rpc_logd(
                LOGD_OP_RECORD_TRACE_V2,
                g,
                [1u64 | (1u64 << 32), words[0], words[1], words[2], 0],
            ) {
                return r[0] as u32;
            }
        }
        self.logd_forward_failures = self.logd_forward_failures.saturating_add(1);
        self.logd_cutover.record_dropped();
        0
    }
}
