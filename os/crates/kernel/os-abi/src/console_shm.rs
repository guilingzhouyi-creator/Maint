//! Zero-copy shared-memory console telemetry & SPSC input ring layout (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, 128 B CRC32C-sealed `ConsoleLiveTelemetryV2`).

use crate::codec::Crc32cHasher;
use crate::constants::{ABI_CONSOLE_PORTAL_MAGIC, ABI_VERSION};
use crate::error::KernelErrorCode;

const TELEM_MAGIC_CRC_SEED: u32 = Crc32cHasher::const_seed(&ABI_CONSOLE_PORTAL_MAGIC.to_le_bytes());

/// Request flag: callee consumes fresh Ring 0 `ConsoleLiveTelemetryV2`.
pub const CONSOLE_IPC_FLAG_NEEDS_TELEMETRY: u16 = 1 << 0;
/// Request flag: zero-side-effect `Preview` mode (`IDL_MSG_FLAG_PREVIEW`, 0 writes).
pub const CONSOLE_IPC_FLAG_PREVIEW: u16 = 1 << 1;
/// Request flag: scoped `CancelRequested` on an explicit same-principal job/receipt (`Ctrl+C`).
pub const CONSOLE_IPC_FLAG_CANCEL_JOB: u16 = 1 << 2;
/// Bit 63 flag on `UserWaitNotify`: atomically commit staged dirty rects before waiting.
pub const KERN_WAIT_FLAG_COMMIT_DIRTY: u64 = 1u64 << 63;

pub use crate::typed_table_reply::{
    ABI_TYPED_TABLE_REPLY_MAGIC, ConsoleTypedTableReplyV2, REPLY_KIND_STREAM_CHUNKS,
    REPLY_KIND_TYPED_TABLE,
};

/// Syscall completion op code returned by CPL3 console to exit back to Ring 0 cleanly.
pub const KERN_USER_EXIT_SYSCALL_OP: u64 = 0x5E1F_0001;
/// Reason codes passed in `rdi` to `KERN_USER_EXIT_SYSCALL_OP`.
pub const KERN_USER_EXIT_SELFCHECK_OK: u64 = 1;
pub const KERN_USER_EXIT_POWER_HALT: u64 = 2;
pub const KERN_USER_EXIT_PORTAL_ERR: u64 = 3;
pub const KERN_USER_EXIT_RING2_TERMINATED: u64 = 4;

/// Wakeup reason returned to Ring 1 `SYSD.ELF` from `UserWaitNotify` on Dual-CPL3 IPC handoff.
pub const SYSD_WAKE_IDLE_TICK: u64 = 0;
pub const SYSD_WAKE_IDL_REQUEST: u64 = 1;
pub const SYSD_WAKE_RING2_EXITED: u64 = 2;
pub const SYSD_WAKE_RING2_FAULTED: u64 = 3;
pub const SYSD_WAKE_WATCHDOG_TICK: u64 = 4;
pub const SYSD_WAKE_DRIVER_FAULT: u64 = 5;

/// Compact inline stream chunk (`64 B` header + `128 B` sanitized UTF-8 row line = `192 B`).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleStreamChunkInlineV2 {
    pub header: crate::stream_abi::StreamChunkHeaderV2,
    pub payload: [u8; 128],
}

impl ConsoleStreamChunkInlineV2 {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            header: crate::stream_abi::StreamChunkHeaderV2 {
                magic: 0,
                abi_version: 0,
                flags: 0,
                stream_id: 0,
                job_id: 0,
                req_seq: 0,
                chunk_seq: 0,
                origin_domain_id: 0,
                origin_realm: 0,
                freshness: 0,
                backpressure_mode: 0,
                payload_len: 0,
                row_offset: 0,
                row_count: 0,
                reserved0: 0,
                dropped_chunks_total: 0,
                render_epoch: 1,
                reserved1: 0,
                produced_tick: 0,
                reserved2: 0,
                crc32c: 0,
            },
            payload: [0; 128],
        }
    }
}

/// Strongly-typed Ring 2 -> Ring 1 request frame written at `KERN_CONSOLE_SHM_IDL_REQ_OFF`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleIpcRequestV2 {
    pub req_seq: u32,
    pub domain_id: u16,
    pub wire_len: u16,
    pub operation_id: u32,
    pub request_flags: u16,
    pub reserved0: u16,
    pub schema_fingerprint: u64,
    pub pipe_stages: crate::pipe_stage_abi::PipeStageList,
    pub wire_args: [u8; 256],
}

impl Default for ConsoleIpcRequestV2 {
    fn default() -> Self {
        Self::empty()
    }
}

impl ConsoleIpcRequestV2 {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            req_seq: 0,
            domain_id: 0,
            wire_len: 0,
            operation_id: 0,
            request_flags: 0,
            reserved0: 0,
            schema_fingerprint: 0,
            pipe_stages: crate::pipe_stage_abi::PipeStageList::new(),
            wire_args: [0; 256],
        }
    }
}

/// Strongly-typed Ring 1 -> Ring 2 streaming reply batch written at `KERN_CONSOLE_SHM_IPC_REPLY_OFF`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleIpcReplyV2 {
    pub req_seq: u32,
    pub status: u16,
    pub chunk_count: u16,
    pub freshness: u8,
    pub stream_complete: u8,
    pub approval_applied: u8,
    pub reply_kind: u8,
    pub render_epoch: u32,
    pub origin_badge: crate::stream_abi::StreamOriginBadge,
    pub chunks: [ConsoleStreamChunkInlineV2; 16],
}

impl Default for ConsoleIpcReplyV2 {
    fn default() -> Self {
        Self::empty()
    }
}

impl ConsoleIpcReplyV2 {
    /// Reset only the 64 B reply header in-place (skips zeroing 3,072 B of `chunks` on every IPC).
    #[inline]
    pub fn reset_header(&mut self) {
        self.req_seq = 0;
        self.status = 0;
        self.chunk_count = 0;
        self.freshness = crate::operation_abi::DataFreshness::Unavailable as u8;
        self.stream_complete = 1;
        self.approval_applied = 0;
        self.reply_kind = REPLY_KIND_STREAM_CHUNKS;
        self.render_epoch = 1;
        self.origin_badge = ZERO_BADGE;
    }

    #[must_use]
    pub const fn empty() -> Self {
        Self {
            req_seq: 0,
            status: 0,
            chunk_count: 0,
            freshness: crate::operation_abi::DataFreshness::Unavailable as u8,
            stream_complete: 1,
            approval_applied: 0,
            reply_kind: REPLY_KIND_STREAM_CHUNKS,
            render_epoch: 1,
            origin_badge: ZERO_BADGE,
            chunks: [const { ConsoleStreamChunkInlineV2::empty() }; 16],
        }
    }
}

const ZERO_BADGE: crate::stream_abi::StreamOriginBadge = crate::stream_abi::StreamOriginBadge {
    origin_domain_id: 0,
    origin_realm: 0,
    freshness: 0,
    job_id: 0,
};

/// Batched dirty-rectangle commit descriptor at `KERN_CONSOLE_SHM_DIRTY_BATCH_OFF` (1 trap/frame).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleDirtyBatchV2 {
    pub count: u16,
    /// Screen Y pixel coordinate represented by scanline `0` of Domain E (`0` for full-frame mode).
    pub band_y_origin: u16,
    pub frame_seq: u32,
    pub rects:
        [crate::display_abi::DirtyRectV2; crate::constants::KERN_CONSOLE_SHM_MAX_DIRTY_RECTS],
}

impl Default for ConsoleDirtyBatchV2 {
    fn default() -> Self {
        Self::empty()
    }
}

impl ConsoleDirtyBatchV2 {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            count: 0,
            band_y_origin: 0,
            frame_seq: 0,
            rects: [crate::display_abi::DirtyRectV2 {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            }; crate::constants::KERN_CONSOLE_SHM_MAX_DIRTY_RECTS],
        }
    }

    /// Stage up to `KERN_CONSOLE_SHM_MAX_DIRTY_RECTS` dirty rects for single-trap full-frame commit.
    pub fn stage_rects(
        &mut self,
        rects: &[crate::display_abi::DirtyRectV2],
        frame_seq: u64,
    ) -> u16 {
        self.stage_band_rects(rects, 0, frame_seq)
    }

    /// Stage up to `KERN_CONSOLE_SHM_MAX_DIRTY_RECTS` dirty rects relative to `band_y_origin`.
    pub fn stage_band_rects(
        &mut self,
        rects: &[crate::display_abi::DirtyRectV2],
        band_y_origin: u16,
        frame_seq: u64,
    ) -> u16 {
        let n = rects
            .len()
            .min(crate::constants::KERN_CONSOLE_SHM_MAX_DIRTY_RECTS);
        self.rects[..n].copy_from_slice(&rects[..n]);
        self.count = n as u16;
        self.band_y_origin = band_y_origin;
        self.frame_seq = frame_seq as u32;
        self.count
    }
}

/// Byte offsets within the lock-free SPSC `UpcallRing` at `KERN_CONSOLE_SHM_UPCALL_RING_OFF`.
pub const SHM_UPCALL_RING_PROD_HEAD_OFF: usize = 0;
pub const SHM_UPCALL_RING_CONS_TAIL_OFF: usize = 64;
pub const SHM_UPCALL_RING_DROPPED_OFF: usize = 68;
pub const SHM_UPCALL_RING_SLOTS_OFF: usize = 128;
pub const SHM_UPCALL_RING_BYTES: usize = SHM_UPCALL_RING_SLOTS_OFF
    + crate::constants::KERN_CONSOLE_SHM_UPCALL_SLOTS
        * core::mem::size_of::<crate::upcall_abi::KernelUpcallEventV2>();

const _: () = {
    use crate::constants::{
        KERN_CONSOLE_SHM_CATALOG_OFF, KERN_CONSOLE_SHM_DIRTY_BATCH_OFF,
        KERN_CONSOLE_SHM_FAST_STATUS_OFF, KERN_CONSOLE_SHM_HEARTBEAT_OFF,
        KERN_CONSOLE_SHM_IDL_REQ_OFF, KERN_CONSOLE_SHM_INPUT_CONS_OFF,
        KERN_CONSOLE_SHM_INPUT_RING_OFF, KERN_CONSOLE_SHM_INPUT_SLOTS,
        KERN_CONSOLE_SHM_IPC_REPLY_OFF, KERN_CONSOLE_SHM_LIVE_TELEM_OFF,
        KERN_CONSOLE_SHM_LOCALE_BYTES, KERN_CONSOLE_SHM_LOCALE_OFF, KERN_CONSOLE_SHM_PEER_OFF,
        KERN_CONSOLE_SHM_POINTER_CONS_OFF, KERN_CONSOLE_SHM_POINTER_RING_OFF,
        KERN_CONSOLE_SHM_POINTER_SLOTS, KERN_CONSOLE_SHM_SURFACE_OFF,
        KERN_CONSOLE_SHM_TYPED_TABLE_OFF, KERN_CONSOLE_SHM_UPCALL_RING_OFF,
    };
    // Page 0 (0..4096): Domain A (Ring 0 RW | Ring 1 RO | Ring 2 RO)
    assert!(
        KERN_CONSOLE_SHM_FAST_STATUS_OFF
            + core::mem::size_of::<crate::fast_status::KernelFastStatusV2>()
            <= KERN_CONSOLE_SHM_LIVE_TELEM_OFF
    );
    assert!(
        KERN_CONSOLE_SHM_LIVE_TELEM_OFF + core::mem::size_of::<ConsoleLiveTelemetryV2>() <= 4_096
    );
    // Page 1 (4096..8192): Domain B (Ring 0 RW | Ring 1 RW | Ring 2 UNMAPPED)
    assert!(KERN_CONSOLE_SHM_PEER_OFF == 4_096);
    assert!(
        KERN_CONSOLE_SHM_PEER_OFF + core::mem::size_of::<crate::operation_abi::AuthenticatedPeer>()
            <= KERN_CONSOLE_SHM_UPCALL_RING_OFF
    );
    assert!(KERN_CONSOLE_SHM_UPCALL_RING_OFF + SHM_UPCALL_RING_BYTES <= 8_192);
    // Page 2 (8192..12288): Domain C1 (Ring 0 RW | Ring 1 RO | Ring 2 RO)
    assert!(KERN_CONSOLE_SHM_INPUT_RING_OFF as usize == 8_192);
    assert!(
        (KERN_CONSOLE_SHM_INPUT_RING_OFF as usize)
            + SHM_INPUT_RING_SLOTS_OFF
            + (KERN_CONSOLE_SHM_INPUT_SLOTS as usize)
                * core::mem::size_of::<crate::input_abi::KeyEventV2>()
            <= KERN_CONSOLE_SHM_POINTER_RING_OFF
    );
    assert!(
        KERN_CONSOLE_SHM_POINTER_RING_OFF
            + SHM_INPUT_RING_SLOTS_OFF
            + KERN_CONSOLE_SHM_POINTER_SLOTS
                * core::mem::size_of::<crate::pointer_abi::PointerEventV2>()
            <= 12_288
    );
    // Page 3 (12288..16384): Domain C2 (Ring 0 RW | Ring 1 RW | Ring 2 RW)
    assert!(KERN_CONSOLE_SHM_INPUT_CONS_OFF == 12_288);
    assert!(KERN_CONSOLE_SHM_POINTER_CONS_OFF == 12_292);
    assert!(KERN_CONSOLE_SHM_POINTER_CONS_OFF + 4 <= KERN_CONSOLE_SHM_HEARTBEAT_OFF);
    assert!(
        KERN_CONSOLE_SHM_HEARTBEAT_OFF
            + core::mem::size_of::<crate::stream_abi::StreamRenderHeartbeatV2>()
            <= KERN_CONSOLE_SHM_DIRTY_BATCH_OFF
    );
    assert!(
        KERN_CONSOLE_SHM_DIRTY_BATCH_OFF + core::mem::size_of::<ConsoleDirtyBatchV2>() <= 16_384
    );
    // Page 4 (16384..20480): Domain C3 (Ring 0 RW | Ring 1 RO | Ring 2 RW)
    assert!(KERN_CONSOLE_SHM_IDL_REQ_OFF as usize == 16_384);
    assert!(core::mem::size_of::<ConsoleIpcRequestV2>() <= 4_096);
    // Pages 5..15 (20480..65536): Domain D (Ring 0 RW | Ring 1 RW | Ring 2 RO)
    assert!(KERN_CONSOLE_SHM_IPC_REPLY_OFF == 20_480);
    assert!(
        KERN_CONSOLE_SHM_IPC_REPLY_OFF + core::mem::size_of::<ConsoleIpcReplyV2>()
            <= KERN_CONSOLE_SHM_TYPED_TABLE_OFF
    );
    assert!(
        KERN_CONSOLE_SHM_TYPED_TABLE_OFF + core::mem::size_of::<ConsoleTypedTableReplyV2>()
            <= KERN_CONSOLE_SHM_CATALOG_OFF
    );
    assert!(
        KERN_CONSOLE_SHM_CATALOG_OFF
            + core::mem::size_of::<crate::catalog_view::CatalogProjectionView<32>>()
            <= KERN_CONSOLE_SHM_LOCALE_OFF
    );
    assert!(
        KERN_CONSOLE_SHM_LOCALE_OFF + KERN_CONSOLE_SHM_LOCALE_BYTES
            == KERN_CONSOLE_SHM_SURFACE_OFF as usize
    );
};

/// Byte offsets within the SPSC `InputRing` region at `portal.input_ring_offset`.
pub const SHM_INPUT_RING_PROD_HEAD_OFF: usize = 0;
pub const SHM_INPUT_RING_CONS_TAIL_OFF: usize = 64;
pub const SHM_INPUT_RING_SLOTS_OFF: usize = 128;

/// 128-byte CRC32C-sealed live Ring 0 + Ring 1 telemetry snapshot written by Ring 0 into
/// `portal.idl_rep_offset` on `IdlChannelCall` (zero hardcoded numbers in Ring 2).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ConsoleLiveTelemetryV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub active_procs: u16,
    pub ticks_executed: u64,
    pub runnable_rt: u16,
    pub runnable_fair: u16,
    pub active_timers: u16,
    pub async_pending: u16,
    pub direct_ipc_switches: u64,
    pub async_completed: u64,
    pub devices_discovered: u16,
    pub devices_online: u16,
    pub fw_nodes_verified: u16,
    pub disks_online: u16,
    pub mem_committed_pages: u64,
    pub mem_total_pages: u64,
    pub fb_width: u32,
    pub fb_height: u32,
    pub policy_epoch: u64,
    pub pool_used_blocks: u64,
    pub pool_total_blocks: u64,
    pub last_op_id: u32,
    pub last_status: u16,
    pub theme_preset_id: u16,
    /// Echoed caller request correlation sequence (rejects out-of-order/stale replies).
    pub req_seq: u32,
    /// Responding service domain ID (validated against caller request domain).
    pub response_domain_id: u16,
    /// Explicit provenance (`DataFreshness`: Live / BootSnapshot / Stale / Unavailable).
    pub freshness: u8,
    /// Bitmask of provider readiness flags for this snapshot.
    pub provider_ready_flags: u8,
    /// Monotonic kernel fact snapshot sequence (read-only replays never inflate activity).
    pub snapshot_seq: u32,
    /// Bitmask of domains actually attached and live in Ring 0/Ring 1.
    pub attached_domains_mask: u32,
    pub reserved0: u32,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<ConsoleLiveTelemetryV2>() == 128);
    assert!(core::mem::align_of::<ConsoleLiveTelemetryV2>() == 64);
    assert!(core::mem::offset_of!(ConsoleLiveTelemetryV2, crc32c) == 124);
};

impl ConsoleLiveTelemetryV2 {
    #[inline]
    fn compute_crc_with_valid_magic(&self) -> u32 {
        let words = [
            u32::from(self.abi_version) | (u32::from(self.active_procs) << 16),
            self.ticks_executed as u32,
            (self.ticks_executed >> 32) as u32,
            u32::from(self.runnable_rt) | (u32::from(self.runnable_fair) << 16),
            u32::from(self.active_timers) | (u32::from(self.async_pending) << 16),
            self.direct_ipc_switches as u32,
            (self.direct_ipc_switches >> 32) as u32,
            self.async_completed as u32,
            (self.async_completed >> 32) as u32,
            u32::from(self.devices_discovered) | (u32::from(self.devices_online) << 16),
            u32::from(self.fw_nodes_verified) | (u32::from(self.disks_online) << 16),
            self.mem_committed_pages as u32,
            (self.mem_committed_pages >> 32) as u32,
            self.mem_total_pages as u32,
            (self.mem_total_pages >> 32) as u32,
            self.fb_width,
            self.fb_height,
            self.policy_epoch as u32,
            (self.policy_epoch >> 32) as u32,
            self.pool_used_blocks as u32,
            (self.pool_used_blocks >> 32) as u32,
            self.pool_total_blocks as u32,
            (self.pool_total_blocks >> 32) as u32,
            self.last_op_id,
            u32::from(self.last_status) | (u32::from(self.theme_preset_id) << 16),
            self.req_seq,
            u32::from(self.response_domain_id)
                | (u32::from(self.freshness) << 16)
                | (u32::from(self.provider_ready_flags) << 24),
            self.snapshot_seq,
            self.attached_domains_mask,
            self.reserved0,
        ];
        let mut h = Crc32cHasher::from_raw_seed(TELEM_MAGIC_CRC_SEED);
        h.write_u32_words(&words);
        h.finish()
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = ABI_CONSOLE_PORTAL_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = self.compute_crc_with_valid_magic();
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_CONSOLE_PORTAL_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.reserved0 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.compute_crc_with_valid_magic() != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}
