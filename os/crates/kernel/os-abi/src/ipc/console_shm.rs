//! Zero-copy shared-memory console IPC, dirty-batch, and SPSC input ring layout
//! (`#![no_std]`, `#![forbid(unsafe_code)]`).

/// Request flag: zero-side-effect `Preview` mode (`IDL_MSG_FLAG_PREVIEW`, 0 writes).
pub const CONSOLE_IPC_FLAG_PREVIEW: u16 = 1 << 1;
/// Request flag: scoped `CancelRequested` on an explicit same-principal job/receipt (`Ctrl+C`).
pub const CONSOLE_IPC_FLAG_CANCEL_JOB: u16 = 1 << 2;
/// Bit 63 flag on `UserWaitNotify`: atomically commit staged dirty rects before waiting.
pub const KERN_WAIT_FLAG_COMMIT_DIRTY: u64 = 1u64 << 63;

pub use crate::typed_table_reply::{
    ABI_TYPED_TABLE_REPLY_MAGIC, ConsoleTypedTableReply, REPLY_FLAG_ACTION_COMMITTED,
    REPLY_FLAG_HAS_MORE_PAGES, REPLY_FLAG_TRUNCATED, TYPED_TABLE_NOTICE_MAX_BYTES,
};

/// Syscall completion op code returned by CPL3 console to exit back to Ring 0 cleanly.
pub const KERN_USER_EXIT_SYSCALL_OP: u64 = 0x5E1F_0001;
/// Reason codes passed in `rdi` to `KERN_USER_EXIT_SYSCALL_OP`.
pub const KERN_USER_EXIT_SELFCHECK_OK: u64 = 1;
pub const KERN_USER_EXIT_POWER_HALT: u64 = 2;
pub const KERN_USER_EXIT_PORTAL_ERR: u64 = 3;
pub const KERN_USER_EXIT_RING2_TERMINATED: u64 = 4;

/// Wakeup reason returned to Ring 1 `SYSD.ELF` from `UserWaitNotify` on Multi-CPL3 IPC handoff.
pub const SYSD_WAKE_IDLE_TICK: u64 = 0;
pub const SYSD_WAKE_IDL_REQUEST: u64 = 1;
pub const SYSD_WAKE_RING2_EXITED: u64 = 2;
pub const SYSD_WAKE_RING2_FAULTED: u64 = 3;
pub const SYSD_WAKE_WATCHDOG_TICK: u64 = 4;
pub const SYSD_WAKE_DRIVER_FAULT: u64 = 5;
pub const SYSD_WAKE_DAEMON_FAULT: u64 = 6;
pub const SYSD_WAKE_DAEMON_REPLY: u64 = 7;

/// Strongly-typed Ring 2 -> Ring 1 request frame written at `KERN_CONSOLE_SHM_IDL_REQ_OFF`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleIpcRequest {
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

impl Default for ConsoleIpcRequest {
    fn default() -> Self {
        Self::empty()
    }
}

impl ConsoleIpcRequest {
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

/// Compact 64 B Ring 1 -> Ring 2 reply completion header at `KERN_CONSOLE_SHM_IPC_REPLY_OFF`.
///
/// All structured table payloads and single-line notices/errors are carried exclusively in the
/// single-CRC32C Domain D [`ConsoleTypedTableReply`] at `KERN_CONSOLE_SHM_TYPED_TABLE_OFF`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleIpcReply {
    pub req_seq: u32,
    pub status: u16,
    pub reserved0: u16,
    pub freshness: u8,
    pub stream_complete: u8,
    pub approval_applied: u8,
    pub reserved1: u8,
    pub render_epoch: u32,
    pub origin_badge: crate::stream_abi::StreamOriginBadge,
    /// Optional Ring 1 `OperationReceiptLedger` receipt ID correlated to the active Ring 2 job.
    pub receipt_id: u64,
}

impl Default for ConsoleIpcReply {
    fn default() -> Self {
        Self::empty()
    }
}

impl ConsoleIpcReply {
    /// Reset the 64 B reply header in-place.
    #[inline]
    pub fn reset_header(&mut self) {
        self.req_seq = 0;
        self.status = 0;
        self.reserved0 = 0;
        self.freshness = crate::operation_abi::DataFreshness::Unavailable as u8;
        self.stream_complete = 1;
        self.approval_applied = 0;
        self.reserved1 = 0;
        self.render_epoch = 1;
        self.origin_badge = ZERO_BADGE;
        self.receipt_id = 0;
    }

    #[must_use]
    pub const fn empty() -> Self {
        Self {
            req_seq: 0,
            status: 0,
            reserved0: 0,
            freshness: crate::operation_abi::DataFreshness::Unavailable as u8,
            stream_complete: 1,
            approval_applied: 0,
            reserved1: 0,
            render_epoch: 1,
            origin_badge: ZERO_BADGE,
            receipt_id: 0,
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
pub struct ConsoleDirtyBatch {
    pub count: u16,
    /// Screen Y pixel coordinate represented by scanline `0` of Domain E (`0` for full-frame mode).
    pub band_y_origin: u16,
    pub frame_seq: u32,
    pub rects: [crate::display_abi::DirtyRect; crate::constants::KERN_CONSOLE_SHM_MAX_DIRTY_RECTS],
}

impl Default for ConsoleDirtyBatch {
    fn default() -> Self {
        Self::empty()
    }
}

impl ConsoleDirtyBatch {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            count: 0,
            band_y_origin: 0,
            frame_seq: 0,
            rects: [crate::display_abi::DirtyRect {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            }; crate::constants::KERN_CONSOLE_SHM_MAX_DIRTY_RECTS],
        }
    }

    /// Stage up to `KERN_CONSOLE_SHM_MAX_DIRTY_RECTS` dirty rects for single-trap full-frame commit.
    pub fn stage_rects(&mut self, rects: &[crate::display_abi::DirtyRect], frame_seq: u64) -> u16 {
        self.stage_band_rects(rects, 0, frame_seq)
    }

    /// Stage up to `KERN_CONSOLE_SHM_MAX_DIRTY_RECTS` dirty rects relative to `band_y_origin`.
    pub fn stage_band_rects(
        &mut self,
        rects: &[crate::display_abi::DirtyRect],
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
        * core::mem::size_of::<crate::upcall_abi::KernelUpcallEvent>();

const _: () = {
    use crate::constants::{
        CONSOLE_CATALOG_CAP, KERN_CONSOLE_SHM_CATALOG_OFF, KERN_CONSOLE_SHM_CLOCK_STATE_OFF,
        KERN_CONSOLE_SHM_DIRTY_BATCH_OFF, KERN_CONSOLE_SHM_FAST_STATUS_OFF,
        KERN_CONSOLE_SHM_FW_SNAPSHOT_MAX_NODES, KERN_CONSOLE_SHM_FW_SNAPSHOT_OFF,
        KERN_CONSOLE_SHM_HEARTBEAT_OFF, KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS,
        KERN_CONSOLE_SHM_HW_INVENTORY_OFF, KERN_CONSOLE_SHM_IDL_REQ_OFF,
        KERN_CONSOLE_SHM_INPUT_CONS_OFF, KERN_CONSOLE_SHM_INPUT_RING_OFF,
        KERN_CONSOLE_SHM_INPUT_SLOTS, KERN_CONSOLE_SHM_IPC_REPLY_OFF,
        KERN_CONSOLE_SHM_LOCALE_BYTES, KERN_CONSOLE_SHM_LOCALE_OFF,
        KERN_CONSOLE_SHM_MEM_MONITOR_OFF, KERN_CONSOLE_SHM_PEER_OFF,
        KERN_CONSOLE_SHM_POINTER_CONS_OFF, KERN_CONSOLE_SHM_POINTER_RING_OFF,
        KERN_CONSOLE_SHM_POINTER_SLOTS, KERN_CONSOLE_SHM_PROC_TABLE_EXT_OFF,
        KERN_CONSOLE_SHM_PROC_TABLE_OFF, KERN_CONSOLE_SHM_RESCUE_DIAG_OFF,
        KERN_CONSOLE_SHM_RUNTIME_TELEM_OFF, KERN_CONSOLE_SHM_STORAGE_WATCH_OFF,
        KERN_CONSOLE_SHM_SURFACE_OFF, KERN_CONSOLE_SHM_TYPED_TABLE_OFF,
        KERN_CONSOLE_SHM_UPCALL_RING_OFF,
    };
    assert!(
        KERN_CONSOLE_SHM_FAST_STATUS_OFF
            + core::mem::size_of::<crate::fast_status::KernelFastStatus>()
            <= KERN_CONSOLE_SHM_RUNTIME_TELEM_OFF
    );
    assert!(
        KERN_CONSOLE_SHM_RUNTIME_TELEM_OFF
            + core::mem::size_of::<crate::runtime_telemetry::KernelRuntimeTelemetry>()
            <= KERN_CONSOLE_SHM_PROC_TABLE_OFF
    );
    assert!(
        KERN_CONSOLE_SHM_PROC_TABLE_OFF
            + core::mem::size_of::<crate::proc_snapshot::KernelProcessTableSnapshot>()
            <= KERN_CONSOLE_SHM_RESCUE_DIAG_OFF
    );
    assert!(
        KERN_CONSOLE_SHM_RESCUE_DIAG_OFF
            + core::mem::size_of::<crate::rescue_diag::RescueDiagnosticRing>()
            <= KERN_CONSOLE_SHM_HW_INVENTORY_OFF
    );
    assert!(
        KERN_CONSOLE_SHM_HW_INVENTORY_OFF
            + core::mem::size_of::<
                crate::hw_inventory_snapshot::HardwareInventorySnapshot<
                    KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS,
                >,
            >()
            <= KERN_CONSOLE_SHM_FW_SNAPSHOT_OFF
    );
    assert!(
        KERN_CONSOLE_SHM_FW_SNAPSHOT_OFF
            + core::mem::size_of::<
                crate::firmware_abi::KernelFirmwareSnapshot<KERN_CONSOLE_SHM_FW_SNAPSHOT_MAX_NODES>,
            >()
            <= KERN_CONSOLE_SHM_CLOCK_STATE_OFF
    );
    assert!(
        KERN_CONSOLE_SHM_CLOCK_STATE_OFF
            + core::mem::size_of::<crate::clock_abi::AuthoritativeClockState>()
            <= 4_096
    );
    assert!(
        KERN_CONSOLE_SHM_PEER_OFF == 4_096
            && KERN_CONSOLE_SHM_PEER_OFF + 32 <= KERN_CONSOLE_SHM_UPCALL_RING_OFF
    );
    assert!(
        KERN_CONSOLE_SHM_UPCALL_RING_OFF + SHM_UPCALL_RING_BYTES
            <= KERN_CONSOLE_SHM_PROC_TABLE_EXT_OFF
    );
    assert!(
        KERN_CONSOLE_SHM_PROC_TABLE_EXT_OFF
            + core::mem::size_of::<crate::proc_snapshot_ext::KernelProcessTableExtSlots>()
            <= crate::constants::KERN_CONSOLE_SHM_SURFACE_LEASES_OFF
    );
    assert!(
        crate::constants::KERN_CONSOLE_SHM_SURFACE_LEASES_OFF
            + core::mem::size_of::<crate::surface_lease::SurfaceLeaseSyncSlot>()
            <= KERN_CONSOLE_SHM_MEM_MONITOR_OFF
    );
    assert!(
        KERN_CONSOLE_SHM_MEM_MONITOR_OFF
            + core::mem::size_of::<crate::mem_monitor::KernelMemMonitorRing>()
            <= 8_192
    );
    assert!(KERN_CONSOLE_SHM_INPUT_RING_OFF as usize == 8_192);
    assert!(
        (KERN_CONSOLE_SHM_INPUT_RING_OFF as usize)
            + SHM_INPUT_RING_SLOTS_OFF
            + (KERN_CONSOLE_SHM_INPUT_SLOTS as usize) * 32
            <= KERN_CONSOLE_SHM_POINTER_RING_OFF
    );
    assert!(
        KERN_CONSOLE_SHM_POINTER_RING_OFF
            + SHM_INPUT_RING_SLOTS_OFF
            + KERN_CONSOLE_SHM_POINTER_SLOTS * 32
            <= 12_288
    );
    assert!(
        KERN_CONSOLE_SHM_INPUT_CONS_OFF == 12_288 && KERN_CONSOLE_SHM_POINTER_CONS_OFF == 12_292
    );
    assert!(KERN_CONSOLE_SHM_HEARTBEAT_OFF + 64 <= KERN_CONSOLE_SHM_DIRTY_BATCH_OFF);
    assert!(KERN_CONSOLE_SHM_DIRTY_BATCH_OFF + core::mem::size_of::<ConsoleDirtyBatch>() <= 16_384);
    assert!(
        KERN_CONSOLE_SHM_IDL_REQ_OFF as usize == 16_384
            && core::mem::size_of::<ConsoleIpcRequest>() <= 4_096
    );
    assert!(core::mem::size_of::<ConsoleIpcReply>() == 64);
    assert!(KERN_CONSOLE_SHM_IPC_REPLY_OFF == 20_480);
    assert!(
        KERN_CONSOLE_SHM_IPC_REPLY_OFF + core::mem::size_of::<ConsoleIpcReply>()
            <= KERN_CONSOLE_SHM_STORAGE_WATCH_OFF
    );
    assert!(
        KERN_CONSOLE_SHM_STORAGE_WATCH_OFF
            + core::mem::size_of::<crate::storage_fs_abi::StorageWatchRing>()
            <= KERN_CONSOLE_SHM_TYPED_TABLE_OFF
    );
    assert!(
        KERN_CONSOLE_SHM_TYPED_TABLE_OFF + core::mem::size_of::<ConsoleTypedTableReply>()
            <= KERN_CONSOLE_SHM_CATALOG_OFF
    );
    assert!(
        KERN_CONSOLE_SHM_CATALOG_OFF
            + core::mem::size_of::<crate::catalog_view::CatalogProjectionView<CONSOLE_CATALOG_CAP>>(
            )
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
