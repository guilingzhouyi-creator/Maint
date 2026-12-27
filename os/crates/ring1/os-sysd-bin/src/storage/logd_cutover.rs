//! Ring 1 `SYSD.ELF` -> isolated `LOGD.ELF` 5-step single-writer runtime cutover & RPC client
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero `.data`, zero `.rodata` string bloat).

use os_abi::boot_image_catalog::BOOT_IMAGE_ID_LOGD;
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
use os_svc_procmgr::{CutoverServiceKind, REVOKE_MASK_LOGD};
use os_user_rt::{
    DaemonPortalClientView, sys_proc_emit_lifecycle_log, sys_proc_reap_slot, sys_proc_spawn_image,
    sys_proc_step_daemon, sys_proc_terminate_slot,
};

use crate::SysdRuntimeState;

/// Canonical `TRACE_V2` code emitted upon verified 5-step `LOGD.ELF` single-writer cutover.
pub(crate) const TRACE_CODE_LOGD_CUTOVER_OK: u16 = 0xD006;

impl SysdRuntimeState {
    #[cold]
    #[inline(never)]
    fn rpc_logd(
        &mut self,
        op_code: u16,
        write_gen: u32,
        a0: u64,
        w: &[u64; 3],
    ) -> Result<(u32, u32), u16> {
        let slot = self.logd_cutover.daemon_slot;
        let dgen = self.logd_cutover.daemon_gen;
        let mut digest = [0u32; 4];
        let mut res = Err(u16::MAX);
        if let Ok(mut view) = DaemonPortalClientView::from_slot_idx(usize::from(slot)) {
            let seq = self.logd_req_seq.wrapping_add(1).max(1);
            self.logd_req_seq = seq;
            view.with_regions(|r| {
                r.call.service_kind = DAEMON_SERVICE_LOGD;
                r.call.flags = 0;
                r.call.req_seq = seq;
                r.call.write_gen = write_gen;
                r.call.op_code = op_code;
                r.call.caller_domain = DOMAIN_GOV;
                r.call.payload_len = 0;
                r.call.args = [a0, w[0], w[1], w[2], 0, 0, 0, 0];
                r.call.seal_in_place();
            });
            if sys_proc_step_daemon(slot, dgen) == SYSD_WAKE_DAEMON_REPLY {
                view.with_regions(|r| {
                    if r.reply.validate(DAEMON_SERVICE_LOGD).is_err() || r.reply.resp_seq != seq {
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
                        os_abi::codec::read_u32_le(b, 0),
                        os_abi::codec::read_u32_le(b, 4),
                        os_abi::codec::read_u32_le(b, 8),
                        r.reply.results[3] as u32,
                    ];
                    let primary = if op_code == LOGD_OP_QUERY_DIGEST_AND_TAIL {
                        r.reply.results[1] as u32
                    } else {
                        r.reply.results[0] as u32
                    };
                    res = Ok((primary, r.reply.results[3] as u32));
                });
            }
        }
        if res.is_ok() {
            self.logd_digest = digest;
        } else if res == Err(u16::MAX) && self.logd_cutover.old_writer_revoked {
            let _ = self.logd_cutover.record_fault();
            let _ = sys_proc_terminate_slot(slot, 0);
            let _ = sys_proc_reap_slot(slot, dgen);
        }
        res
    }

    /// Attempt 5-step single-writer runtime cutover to isolated `LOGD.ELF` if staged in `GEX2`.
    #[cold]
    #[inline(never)]
    pub(crate) fn try_cutover_logd_boot(&mut self) -> bool {
        let raw = sys_proc_spawn_image(
            BOOT_IMAGE_ID_LOGD,
            ProcessRealm::SystemDaemon as u8,
            0,
            DirtyRect::ZERO,
        );
        if raw == u64::MAX {
            return false;
        }
        let (pid, slot, dgen) = (raw as u16, (raw >> 16) as u16, (raw >> 32) as u32);
        if self
            .logd_cutover
            .begin_preflight(CutoverServiceKind::Logd, slot, pid, dgen, 1, 2)
            .is_err()
        {
            let _ = sys_proc_terminate_slot(slot, 0);
            let _ = sys_proc_reap_slot(slot, dgen);
            return false;
        }
        let z = [0u64; 3];
        if self.rpc_logd(DAEMON_OP_PING, 0, 0, &z).is_err() {
            let _ = self.logd_cutover.abort_before_revoke();
            let _ = sys_proc_terminate_slot(slot, 0);
            let _ = sys_proc_reap_slot(slot, dgen);
            return false;
        }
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
        let finished = self
            .logd_cutover
            .advance_freeze_revoke_publish(local_n, REVOKE_MASK_LOGD)
            .ok()
            .and_then(|new_gen| {
                let probe_seq = local_n.wrapping_add(1).max(1);
                let probe_w = [
                    base_w0 | ((u64::from(probe_seq) & 0xF_FFFF) << 20),
                    base_w1,
                    u64::from(new_gen) << 32,
                ];
                let hdr = 1u64 | (1u64 << 32);
                let ok = self
                    .rpc_logd(DAEMON_OP_ACTIVATE_GEN, new_gen, 0, &z)
                    .is_ok()
                    && self.rpc_logd(LOGD_OP_RECORD_TRACE_V2, 1, hdr, &probe_w)
                        == Err(KernelErrorCode::InvalidGeneration.as_u16())
                    && self
                        .rpc_logd(LOGD_OP_RECORD_TRACE_V2, new_gen, hdr, &probe_w)
                        .is_ok_and(|(r0, _)| r0 >= 1);
                if !ok {
                    return None;
                }
                let live_seq = self.logd_req_seq;
                let (r1, r3) = self
                    .rpc_logd(LOGD_OP_QUERY_DIGEST_AND_TAIL, new_gen, 4, &z)
                    .ok()
                    .filter(|&(r1, r3)| r1 >= 1 && r3 >= 1)?;
                self.logd_cutover
                    .complete_publish(new_gen, live_seq)
                    .ok()
                    .map(|g| (g, r1, r3))
            });
        let Some((new_gen, r1, r3)) = finished else {
            let _ = self.logd_cutover.record_fault();
            let _ = sys_proc_terminate_slot(slot, 0);
            let _ = sys_proc_reap_slot(slot, dgen);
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
            if let Ok((r0, _)) =
                self.rpc_logd(LOGD_OP_RECORD_TRACE_V2, g, 1u64 | (1u64 << 32), &words)
            {
                return r0;
            }
        }
        self.logd_cutover.record_dropped();
        0
    }
}
