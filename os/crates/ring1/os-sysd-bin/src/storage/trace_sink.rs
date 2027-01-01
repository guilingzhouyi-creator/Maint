//! High-precision 4-ring native `GOS1` binary telemetry sink for `os-sysd-bin`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero legacy `TRACE_V2` text framing).

use os_abi::compositor_abi::ConsoleShmPortalHeader;
use os_abi::constants::ABI_VERSION;
use os_abi::diag_site::{DiagSiteId, TelemetryOriginId};
use os_abi::gos1::{
    GOS1_FLAG_RING_OVERWRITTEN, GOS1_FLAG_TRUSTED_TIME, GOS1_FLAG_TX_DROP_SEEN, GOS1_PLANE_AUDIT,
    GOS1_PLANE_DATA, GOS1_PLANE_EXEC, Gos1DataChannel, Gos1ExecEvent, Gos1Kind,
};
use os_abi::ports::LogSeverity;
use os_abi::trace_log::{Gos1ExecRecord, TraceEventKind, TraceRing};
use os_user_rt::{sys_proc_emit_gos1, user_monotonic_ticks};

use crate::SysdRuntimeState;

#[inline(always)]
pub(crate) const fn trace_meta_ring(
    ring: TraceRing,
    kind: TraceEventKind,
    sev: LogSeverity,
    slot: u8,
) -> u32 {
    (ring as u32) | ((kind as u32) << 8) | ((sev as u32) << 16) | ((slot as u32) << 24)
}

#[inline(always)]
pub(crate) const fn trace_meta(kind: TraceEventKind, sev: LogSeverity, slot: u8) -> u32 {
    trace_meta_ring(TraceRing::Ring1, kind, sev, slot)
}

#[inline(always)]
pub(crate) const fn trace_pid_code(pid: u16, code: u16) -> u32 {
    (code as u32) | ((pid as u32) << 16)
}

#[inline(always)]
pub(crate) const fn trace_u64_pair(hi: u32, lo: u32) -> u64 {
    ((hi as u64) << 32) | (lo as u64)
}

#[inline(always)]
pub(crate) const fn trace_origin_site(origin: TelemetryOriginId, site: DiagSiteId) -> u32 {
    ((origin as u32) << 16) | (site as u32)
}

#[cold]
#[inline(never)]
fn pack4_sat16(vals: [u32; 4]) -> u64 {
    let mut out = 0u64;
    let mut i = 0usize;
    while i < 4 {
        out |= u64::from(vals[i].min(u32::from(u16::MAX)) as u16) << (i * 16);
        i += 1;
    }
    out
}

impl SysdRuntimeState {
    #[cold]
    #[inline(never)]
    fn emit_gos1_plane(&mut self, kind: Gos1Kind, plane: u8, origin: u8, words: [u64; 5]) -> u8 {
        let mut flags = plane & 0x03;
        if self.trace_ring.overwritten_count() > 0 {
            flags |= GOS1_FLAG_RING_OVERWRITTEN;
        }
        if (self.trace_com2_drops | self.logd_forward_failures | self.runtime_telem.com2_tx_drops)
            != 0
        {
            flags |= GOS1_FLAG_TX_DROP_SEEN;
        }
        if self.clock_snapshot.source_kind != os_abi::clock_abi::ClockSourceKind::Unseeded {
            flags |= GOS1_FLAG_TRUSTED_TIME;
        }
        let sg = self.trace_stream_gen.max(1);
        if sys_proc_emit_gos1(kind, flags, origin, sg, words) != 0 {
            self.trace_com2_drops = self.trace_com2_drops.saturating_add(1);
        }
        flags
    }

    /// Record one structured 4-ring `GOS1` execution event into `trace_ring` (or `svc.logd`
    /// post-cutover) and emit a Castagnoli-CRC32C binary `GOS1` frame strictly on COM2.
    #[cold]
    #[inline(never)]
    pub(crate) fn emit_trace_with_site(
        &mut self,
        meta: u32,
        pid_code: u32,
        arg0_arg1: u64,
        pseq_gen: u64,
        origin_site: u32,
    ) -> u32 {
        let now = user_monotonic_ticks();
        let seq = self.trace_seq_monotonic.wrapping_add(1).max(1);
        self.trace_seq_monotonic = seq;
        let parent_seq = (pseq_gen >> 32) as u32;
        let mut corr_id = 0u32;
        if parent_seq != 0 {
            for &(s, c) in &self.recent_corr_ring {
                if s == parent_seq {
                    corr_id = c;
                    break;
                }
            }
        }
        if corr_id == 0 {
            corr_id = self.next_corr_id.wrapping_add(1).max(1);
            self.next_corr_id = corr_id;
        }
        let h = usize::from(self.recent_corr_head) & 7;
        self.recent_corr_ring[h] = (seq, corr_id);
        self.recent_corr_head = self.recent_corr_head.wrapping_add(1);

        let origin_id = (origin_site >> 16) as u8;
        let boot_gen = (self.runtime_telem.boot_gen_full as u16) | 1;
        let stream_gen = self.trace_stream_gen.max(1);
        let drops = self
            .logd_forward_failures
            .saturating_add(self.trace_com2_drops)
            .min(u32::from(u16::MAX)) as u16;
        let words = [
            u64::from(seq) | (u64::from(parent_seq) << 32),
            u64::from(corr_id) | (u64::from(pseq_gen as u32) << 32),
            arg0_arg1.rotate_left(32),
            u64::from(origin_site as u16)
                | (u64::from((pid_code >> 16) as u16) << 16)
                | (u64::from(pid_code as u16) << 32)
                | (u64::from(((meta >> 8) & 0xFF) as u8) << 48)
                | (u64::from(((meta >> 24) & 0xFF) as u8) << 56),
            u64::from((meta & 0xFF) as u8)
                | (u64::from(((meta >> 16) & 0xFF) as u8) << 8)
                | (u64::from(drops) << 16)
                | (u64::from(self.frame_seq as u32) << 32),
        ];
        let flags = self.emit_gos1_plane(Gos1Kind::ExecEvent, GOS1_PLANE_EXEC, origin_id, words);
        if !self.local_trace_writer_locked && self.logd_cutover.can_old_writer_commit() {
            let _ = self.trace_ring.push_record(
                Gos1ExecRecord {
                    tick_lo: now as u32,
                    origin_id,
                    flags,
                    boot_gen,
                    stream_gen,
                    reserved: 0,
                    event: Gos1ExecEvent::from_words(words),
                },
                false,
            );
        } else {
            let _ = self
                .forward_gos1_to_logd(origin_id, flags, boot_gen, stream_gen, now as u32, &words);
        }
        seq
    }

    /// Emit the authoritative `Gos1BootEpoch` (Kind 1) COM2 boot-boundary anchor once per boot.
    #[cold]
    #[inline(never)]
    pub(crate) fn emit_gos1_boot_epoch(&mut self, hdr: &ConsoleShmPortalHeader) {
        if self.boot_epoch_emitted {
            return;
        }
        self.boot_epoch_emitted = true;
        let online_cpus = self.runtime_telem.online_cpu_mask.count_ones().max(1) as u8;
        let d_lo = u8::from(self.logd_cutover.is_active_new_writer())
            | (u8::from(self.storaged_cutover.is_active_new_writer()) << 1)
            | (u8::from(self.compd_cutover.is_active_new_writer()) << 2)
            | (u8::from(self.devmgrd_cutover.is_active_new_writer()) << 3)
            | (u8::from(self.fontd_cutover.is_active_new_writer()) << 4)
            | (u8::from(self.hot.inputdrv_pid != 0) << 5)
            | (u8::from(self.hot.gpudrv_pid != 0) << 6);
        let bw = [
            u64::from(self.runtime_telem.boot_gen_full | 1)
                | (u64::from(ABI_VERSION) << 32)
                | (u64::from(hdr.boot_mode_flags as u16) << 48),
            self.clock_snapshot.utc_anchor_secs,
            u64::from(hdr.fb_width as u16)
                | (u64::from(hdr.fb_height as u16) << 16)
                | (u64::from(online_cpus) << 32)
                | (u64::from(d_lo) << 40)
                | (u64::from(self.boot_dev_mode) << 56),
            u64::from(self.runtime_telem.pool_total_pages)
                | (u64::from(hdr.session_entropy_lo) << 32),
            u64::from(os_abi::GATEOS_OS_VERSION.to_u32())
                | (u64::from(os_abi::GATEOS_DEFAULT_TERMINAL_VERSION.to_u32()) << 32),
        ];
        let _ = self.emit_gos1_plane(
            Gos1Kind::BootEpoch,
            GOS1_PLANE_EXEC,
            TelemetryOriginId::SysGovernance as u8,
            bw,
        );
    }

    /// Emit one `Gos1DataFlow` (Kind 3) channel metric sample on COM2 (6 active metrics, 0-padded).
    #[cold]
    #[inline(never)]
    pub(crate) fn emit_gos1_data_flow(
        &mut self,
        channel: Gos1DataChannel,
        sub_kind: u8,
        valid_mask: u16,
        m6: [u32; 6],
    ) {
        self.dataflow_sample_seq = self.dataflow_sample_seq.wrapping_add(1).max(1);
        let dw = [
            u64::from(channel as u8)
                | (u64::from(sub_kind) << 8)
                | (u64::from(valid_mask) << 16)
                | (u64::from(self.dataflow_sample_seq) << 32),
            u64::from(m6[0]) | (u64::from(m6[1]) << 32),
            u64::from(m6[2]) | (u64::from(m6[3]) << 32),
            u64::from(m6[4]) | (u64::from(m6[5]) << 32),
            0,
        ];
        let _ = self.emit_gos1_plane(
            Gos1Kind::DataFlow,
            GOS1_PLANE_DATA,
            TelemetryOriginId::SysGovernance as u8,
            dw,
        );
    }

    /// Emit one `Gos1AuditReceipt` (Kind 6, `subtype=0` Audit) record directly from packed words.
    #[cold]
    #[inline(never)]
    pub(crate) fn emit_gos1_audit_words(&mut self, w: [u64; 5]) {
        let _ = self.emit_gos1_plane(
            Gos1Kind::AuditReceipt,
            GOS1_PLANE_AUDIT,
            TelemetryOriginId::SysGovernance as u8,
            w,
        );
    }

    /// Periodic anti-silent-hang `Gos1SysHealth` + rotating `Gos1DataFlow` + `MemLedgerSnapshot`
    /// pulse invoked from Ring 1 watchdog ticks (rate-limited by watchdog wake count).
    #[cold]
    #[inline(never)]
    pub(crate) fn emit_periodic_observability_pulse(&mut self) {
        let wtick = self.hot.watchdog_ticks_total;
        if self.last_health_pulse_tick != 0
            && wtick.saturating_sub(self.last_health_pulse_tick) < 32
        {
            return;
        }
        self.last_health_pulse_tick = wtick.max(1);
        let mut proc_mask = 0u16;
        for p in self.proc_snapshot.active_entries() {
            if p.slot_idx < 16 {
                proc_mask |= 1u16 << p.slot_idx;
            }
        }
        let rt = &self.runtime_telem;
        let hw = [
            u64::from(rt.timer_irq_count as u32) | (u64::from(rt.idle_hlt_cycles) << 32),
            u64::from(rt.pool_used_pages) | (u64::from(rt.pool_free_pages) << 32),
            u64::from(self.hsm.packed_states_u32()) | (u64::from(rt.frame_seq_committed) << 32),
            pack4_sat16([
                u32::from(proc_mask),
                rt.pool_quarantined_pages,
                rt.upcalls_dropped,
                rt.gpu_ring_drops,
            ]),
            pack4_sat16([
                rt.input_ring_drops,
                rt.com2_tx_drops.max(self.trace_com2_drops),
                self.trace_ring
                    .overwritten_count()
                    .saturating_add(rt.diag_ring_overwrites),
                self.logd_unresolved_edges,
            ]),
        ];
        let _ = self.emit_gos1_plane(
            Gos1Kind::SysHealth,
            GOS1_PLANE_DATA,
            TelemetryOriginId::SysGovernance as u8,
            hw,
        );
        let phase = self.dataflow_sample_seq & 3;
        let rt = &self.runtime_telem;
        const CHANS: [Gos1DataChannel; 4] = [
            Gos1DataChannel::GpuScanout,
            Gos1DataChannel::InputCursor,
            Gos1DataChannel::IpcSched,
            Gos1DataChannel::LogdAccounting,
        ];
        let m = match phase {
            0 => [
                rt.shadow_presents,
                rt.dirty_area_kpx,
                rt.gpu_ring_drops,
                self.frame_seq as u32,
                self.compd_digest[0],
                self.compd_digest[1],
            ],
            1 => [
                rt.input_events_total,
                rt.input_ring_drops,
                u32::from(rt.hotkey_hits),
                self.cursor_r0_status,
                self.cursor_r0_idle_hides,
                self.cursor_r0_quiesced_drops,
            ],
            2 => [
                rt.preempt_switches as u32,
                rt.voluntary_yields as u32,
                rt.sched_wakeup_boosts,
                rt.upcalls_published,
                rt.upcalls_dropped,
                self.hot.wakes_total as u32,
            ],
            _ => [
                self.trace_seq_monotonic,
                self.logd_digest[0],
                self.logd_unresolved_edges,
                self.logd_forward_failures,
                self.trace_com2_drops,
                self.trace_ring.overwritten_count(),
            ],
        };
        self.emit_gos1_data_flow(CHANS[phase as usize], 0, 0x003F, m);
        if phase == 3 {
            let _ = self.emit_trace_with_site(
                trace_meta(TraceEventKind::MemLedgerSnapshot, LogSeverity::Info, 0),
                trace_pid_code(0, u16::from(self.runtime_telem.pressure_level)),
                trace_u64_pair(
                    self.runtime_telem.pool_used_pages,
                    self.runtime_telem.pool_free_pages,
                ),
                u64::from(self.runtime_telem.pool_peak_pages),
                trace_origin_site(
                    TelemetryOriginId::SysGovernance,
                    DiagSiteId::R0MemLedgerPeriodic,
                ),
            );
        }
    }
}
