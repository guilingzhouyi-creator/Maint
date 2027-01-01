//! High-precision 4-ring native `GOS1` binary telemetry sink for `os-sysd-bin`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero legacy `TRACE_V2` text framing).

//! # Consolidated Domain Module (`trace_sink`)
//!
//! Co-locates tightly coupled zero-heap subsystem logic inside a single
//! governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `blk_transport`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - All public and crate-internal paths preserved via parent module re-exports.

//! # Consolidated Ring 1 Domain Module (`trace_sink`)
//!
//! Consolidates tightly coupled zero-heap Ring 1 state, handlers, and
//! protocol codecs inside one governed compilation unit (`P ∈ [600, 1200]`,
//! `E_eff ∈ [300, 800]`, line density `∈ [45%, 92%]`):
//! - Inline submodules: `blk_transport`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - Single-writer authority invariants preserved across all re-exported paths.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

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

// ── Consolidated Submodule: `blk_transport` ─────────────────────────────────────
/// Zero-unsafe Ring 1 `SYSD.ELF` supervision & crash-durable block persistence probe over
/// isolated CPL3 `BLKDRV.ELF` (`CR3 #3 / ASID=3`), driven via `BlkDrvPortal` + `DriverGrantBind`.
pub mod blk_transport {
    use core::sync::atomic::{Ordering, fence};

    use os_abi::blkdrv_shm::{
        BLKDRV_REQ_FLUSH, BLKDRV_REQ_READ, BLKDRV_REQ_WRITE, DRV_GRANT_CMD_STEP,
    };
    #[cfg(feature = "dev-mode")]
    use os_abi::blkdrv_shm::{DRV_GRANT_CMD_BIND, DRV_GRANT_CMD_QUERY};
    use os_abi::block_abi::{BlockGeometry, BlockTransportPort};
    #[cfg(feature = "dev-mode")]
    use os_abi::constants::KERN_DRV_BLK_SHM_VA;
    use os_abi::constants::{ABI_PAGE_BYTES, BLK_SECTOR_BYTES, BLK_SECTOR_BYTES_U64};
    use os_abi::error::KernelErrorCode;
    use os_user_rt::{Ring1PortalView, sys_driver_grant_bind};

    use crate::storage::state::SysdStorageState;

    const SLOT_BLKDRV: u64 = 2;

    pub const BOOT_PERSIST_POOL_UUID: u64 = 0x4741_5445_4F53_5132;

    const SECTORS_PER_4K_BLOCK: u64 = (ABI_PAGE_BYTES as u64) / BLK_SECTOR_BYTES_U64;

    pub use os_abi::blkdrv_shm::DiskMediaState;

    /// Persistent zero-`.data` value handle to the live CPL3 `BLKDRV.ELF` transport (`0` heap).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct BlkDrvHandle {
        pub attached: bool,
        pub media_state: DiskMediaState,
        pub grant_epoch: u32,
        pub next_seq: u32,
        pub total_sectors: u64,
        pub supports_flush: bool,
    }

    impl BlkDrvHandle {
        pub const ZERO: Self = Self {
            attached: false,
            media_state: DiskMediaState::Detached,
            grant_epoch: 0,
            next_seq: 0,
            total_sectors: 0,
            supports_flush: false,
        };

        #[inline]
        #[must_use]
        pub const fn total_4k_blocks(&self) -> u64 {
            self.total_sectors / SECTORS_PER_4K_BLOCK
        }

        /// Borrow `portal` transiently to issue live VT-d-enforced sector I/O or `FLUSH`.
        pub fn with_port<R>(
            &mut self,
            portal: &mut Ring1PortalView,
            f: impl FnOnce(&mut IsolatedBlkDrvPort<'_>) -> R,
        ) -> Option<R> {
            if !self.attached || self.grant_epoch == 0 || self.total_sectors == 0 {
                return None;
            }
            let mut port = IsolatedBlkDrvPort {
                portal,
                grant_epoch: self.grant_epoch,
                next_seq: self.next_seq.max(1),
                total_sectors: self.total_sectors,
                supports_flush: self.supports_flush,
                #[cfg(feature = "dev-mode")]
                restart_count: 0,
            };
            let out = f(&mut port);
            self.next_seq = port.next_seq;
            Some(out)
        }
    }

    pub struct IsolatedBlkDrvPort<'a> {
        portal: &'a mut Ring1PortalView,
        pub(crate) grant_epoch: u32,
        next_seq: u32,
        total_sectors: u64,
        supports_flush: bool,
        #[cfg(feature = "dev-mode")]
        pub(crate) restart_count: u32,
    }

    impl<'a> IsolatedBlkDrvPort<'a> {
        #[cfg(feature = "dev-mode")]
        #[cfg_attr(target_os = "none", inline(never))]
        pub(crate) fn bind_and_start(
            portal: &'a mut Ring1PortalView,
        ) -> Result<Self, KernelErrorCode> {
            if sys_driver_grant_bind(SLOT_BLKDRV, DRV_GRANT_CMD_QUERY, 0, 0) != 1
                || portal.attach_blkdrv_shm(KERN_DRV_BLK_SHM_VA).is_err()
            {
                return Err(KernelErrorCode::ResourceNotFound);
            }
            let epoch = sys_driver_grant_bind(SLOT_BLKDRV, DRV_GRANT_CMD_BIND, 0, 0);
            if epoch == 0 || epoch == u64::MAX {
                return Err(KernelErrorCode::PermissionDenied);
            }
            // Step into isolated `BLKDRV.ELF` (`CR3 #3`) so it initializes VirtIO 1.2 & reports geometry.
            let rc = sys_driver_grant_bind(SLOT_BLKDRV, DRV_GRANT_CMD_STEP, 0, 0);
            if rc != 0 {
                return Err(KernelErrorCode::InternalCorruption);
            }
            fence(Ordering::Acquire);
            let (ready, sectors, supports_flush, _restart_count) = portal.with_regions(|r| {
                let Some((hdr, _)) = r.blkdrv_shm else {
                    return (false, 0, false, u32::MAX);
                };
                (
                    hdr.driver_ready != 0,
                    hdr.total_sectors,
                    hdr.supports_flush != 0,
                    hdr.restart_count,
                )
            });
            if !ready || sectors == 0 {
                return Err(KernelErrorCode::InternalCorruption);
            }
            Ok(Self {
                portal,
                grant_epoch: epoch as u32,
                next_seq: 1,
                total_sectors: sectors,
                supports_flush,
                #[cfg(feature = "dev-mode")]
                restart_count: _restart_count,
            })
        }

        #[cfg_attr(target_os = "none", inline(never))]
        pub(crate) fn submit_cmd(
            &mut self,
            op: u32,
            lba: u64,
            len: usize,
            write_src: Option<&[u8]>,
            read_dst: Option<&mut [u8]>,
        ) -> Result<u64, KernelErrorCode> {
            if (op == BLKDRV_REQ_READ || op == BLKDRV_REQ_WRITE)
                && (len == 0 || !len.is_multiple_of(BLK_SECTOR_BYTES) || len > ABI_PAGE_BYTES)
            {
                return Err(KernelErrorCode::InvalidLength);
            }
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            let epoch = self.grant_epoch;
            self.portal.with_regions(|r| {
                let Some((hdr, data)) = r.blkdrv_shm else {
                    return Err(KernelErrorCode::ResourceNotFound);
                };
                if let Some(src) = write_src {
                    if src.len() > data.len() {
                        return Err(KernelErrorCode::InvalidLength);
                    }
                    os_abi::codec::write_bytes(data, 0, src);
                }
                hdr.req_op = op;
                hdr.req_lba = lba;
                hdr.req_len = len as u32;
                hdr.req_grant_epoch = epoch;
                fence(Ordering::Release);
                hdr.req_seq = seq;
                Ok(())
            })?;

            let wake = sys_driver_grant_bind(SLOT_BLKDRV, DRV_GRANT_CMD_STEP, 0, 0);
            if wake != 0 {
                #[cfg(feature = "dev-mode")]
                if op == os_abi::blkdrv_shm::BLKDRV_REQ_FAULT_INJECT {
                    return Ok(wake);
                }
                return Err(KernelErrorCode::InternalCorruption);
            }
            fence(Ordering::Acquire);
            self.portal.with_regions(|r| {
                let Some((hdr, data)) = r.blkdrv_shm else {
                    return Err(KernelErrorCode::ResourceNotFound);
                };
                if hdr.resp_seq != seq || hdr.resp_grant_epoch != epoch || hdr.resp_status != 0 {
                    return Err(KernelErrorCode::InternalCorruption);
                }
                if let Some(dst) = read_dst {
                    if dst.len() > data.len() {
                        return Err(KernelErrorCode::InvalidLength);
                    }
                    if let Some(src_slice) = data.get(..dst.len()) {
                        os_abi::codec::write_bytes(dst, 0, src_slice);
                    }
                }
                Ok(0)
            })
        }
    }

    impl BlockTransportPort for IsolatedBlkDrvPort<'_> {
        fn geometry(&self) -> BlockGeometry {
            BlockGeometry {
                sector_bytes: BLK_SECTOR_BYTES as u32,
                total_sectors: self.total_sectors,
                supports_flush: self.supports_flush,
                read_only: false,
            }
        }

        fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), KernelErrorCode> {
            self.submit_cmd(BLKDRV_REQ_READ, lba, dst.len(), None, Some(dst))
                .map(|_| ())
        }

        fn write_sectors(
            &mut self,
            lba: u64,
            src: &[u8],
            flush_fua: bool,
        ) -> Result<(), KernelErrorCode> {
            self.submit_cmd(BLKDRV_REQ_WRITE, lba, src.len(), Some(src), None)?;
            if flush_fua {
                self.flush()?;
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), KernelErrorCode> {
            if !self.supports_flush {
                return Ok(());
            }
            self.submit_cmd(BLKDRV_REQ_FLUSH, 0, 0, None, None)
                .map(|_| ())
        }

        fn quiesce_and_reset(&mut self) -> Result<(), KernelErrorCode> {
            Ok(())
        }
    }

    /// Durable CoW write to `BLKDRV.ELF` + `FLUSH`. Forbids implicit `format_fresh` (`SUBSYSTEM_CONTRACTS.md §2.7`).
    #[inline(never)]
    pub fn put_blk_object(
        portal: &mut Ring1PortalView,
        storage: &mut SysdStorageState,
        obj_id: u64,
        src: &[u8],
    ) -> bool {
        if storage.blk_handle.media_state != DiskMediaState::Recovered
            || storage.blk_store.gen_epoch() == 0
        {
            return false;
        }
        let ok = storage
            .blk_handle
            .with_port(portal, |b| {
                storage.blk_store.put_durable_object(b, obj_id, src).is_ok()
            })
            .unwrap_or(false);
        if ok {
            let purpose = match obj_id {
                os_abi::system_settings::SYSTEM_SETTINGS_OBJ_ID => {
                    os_svc_storage::GrowthPurposeKind::SettingsPersist
                }
                os_abi::process::kernel_diag::DIAG_LOG_VAULT_OBJ_ID
                | os_abi::process::op_dag::DIAG_DAG_VAULT_OBJ_ID => {
                    os_svc_storage::GrowthPurposeKind::DiagVault
                }
                _ => os_svc_storage::GrowthPurposeKind::StateCow,
            };
            storage.growth_ledger.record_io(
                u32::from(os_abi::constants::DOMAIN_STORAGE),
                purpose,
                src.len() as u64,
                0,
                0,
            );
        }
        ok
    }

    /// Compact zero-heap Ring 1 `SYSD.ELF` block persistence probe.
    #[cfg(feature = "dev-mode")]
    pub(crate) use crate::storage::diag_persist::run_boot_block_persistence_probe;
}
