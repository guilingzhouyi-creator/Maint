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

// ── Consolidated Submodule: `async_abi` ─────────────────────────────────────
/// Zero-syscall cross-ring asynchronous submission/completion primitives (`#![no_std]`,
/// `#![forbid(unsafe_code)]`, zero heap, cache-line aligned 64 B SQE / 32 B CQE).
pub mod async_abi {
    use crate::codec::{Crc32cHasher, crc32c_words10_seeded, crc32c_words14_seeded};
    use crate::constants::{ABI_ASYNC_CQE_MAGIC, ABI_ASYNC_SQE_MAGIC, ABI_VERSION};
    use crate::error::KernelErrorCode;

    const SQE_MAGIC_CRC_SEED: u32 = Crc32cHasher::const_seed(&ABI_ASYNC_SQE_MAGIC.to_le_bytes());
    const CQE_MAGIC_CRC_SEED: u32 = Crc32cHasher::const_seed(&ABI_ASYNC_CQE_MAGIC.to_le_bytes());

    /// 4-level hierarchical bitmap timer wheel parameters (`64^4 = 2^24` ticks O(1) span).
    pub const KERN_TIMER_WHEEL_LEVELS: usize = 4;
    pub const KERN_TIMER_WHEEL_SLOTS_PER_LEVEL: usize = 64;
    pub const KERN_TIMER_WHEEL_SHIFT_PER_LEVEL: u32 = 6;
    pub const KERN_TIMER_WHEEL_MAX_SPAN_TICKS: u64 = 1u64 << 24;

    /// Unified Ring 0 waitset interest bitmask (eliminates busy-spin polling across rings).
    #[repr(transparent)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct WaitInterestMask(pub u32);

    impl WaitInterestMask {
        pub const NONE: Self = Self(0);
        pub const INPUT: Self = Self(1 << 0);
        pub const IPC: Self = Self(1 << 1);
        pub const UPCALL: Self = Self(1 << 2);
        pub const TIMER: Self = Self(1 << 3);
        pub const DRIVER_IRQ: Self = Self(1 << 4);
        pub const STORAGE_WATCH: Self = Self(1 << 5);
        pub const ALL: Self = Self(0x003F);

        #[inline(always)]
        #[must_use]
        pub const fn union(self, other: Self) -> Self {
            Self(self.0 | other.0)
        }

        #[inline(always)]
        #[must_use]
        pub const fn intersects(self, other: Self) -> bool {
            (self.0 & other.0) != 0
        }

        #[inline(always)]
        #[must_use]
        pub const fn is_empty(self) -> bool {
            self.0 == 0
        }

        #[inline(always)]
        #[must_use]
        pub const fn sanitized(self) -> Self {
            Self(self.0 & Self::ALL.0)
        }
    }

    /// Priority-ordered wakeup cause reported by `KernelWaitsetTable`.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum WaitWakeReason {
        #[default]
        None = 0,
        InputReady = 1,
        IpcReady = 2,
        UpcallReady = 3,
        TimerExpired = 4,
        DriverIrq = 5,
        StorageWatch = 6,
        Preempted = 7,
    }

    impl WaitWakeReason {
        /// Resolve highest-priority wake reason from a ready interest bitmask.
        #[inline(always)]
        #[must_use]
        pub const fn from_ready_mask(mask: WaitInterestMask) -> Self {
            if mask.intersects(WaitInterestMask::UPCALL) {
                Self::UpcallReady
            } else if mask.intersects(WaitInterestMask::IPC) {
                Self::IpcReady
            } else if mask.intersects(WaitInterestMask::INPUT) {
                Self::InputReady
            } else if mask.intersects(WaitInterestMask::DRIVER_IRQ) {
                Self::DriverIrq
            } else if mask.intersects(WaitInterestMask::STORAGE_WATCH) {
                Self::StorageWatch
            } else if mask.intersects(WaitInterestMask::TIMER) {
                Self::TimerExpired
            } else {
                Self::None
            }
        }
    }

    /// Wake outcome returned when an armed waitset slot becomes ready.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct WaitWakeOutcome {
        pub reason: WaitWakeReason,
        pub ready_mask: WaitInterestMask,
    }

    /// Cooperative priority classes for Ring 1 `AsyncTaskScheduler` and Ring 0 `KernelAsyncPort`.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub enum AsyncPriorityClass {
        InteractiveForeground = 0,
        ControlPlane = 1,
        BackgroundBatch = 2,
    }

    impl AsyncPriorityClass {
        #[must_use]
        pub const fn from_u8(raw: u8) -> Option<Self> {
            match raw {
                0 => Some(Self::InteractiveForeground),
                1 => Some(Self::ControlPlane),
                2 => Some(Self::BackgroundBatch),
                _ => None,
            }
        }
    }

    /// Open asynchronous event kind identifier (`1..=5` core kernel events; `>= 0x8000` extensions).
    #[repr(transparent)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct AsyncEventKind(pub u16);

    impl AsyncEventKind {
        pub const TIMER_ARM: Self = Self(1);
        pub const NOTIFY_WAIT: Self = Self(2);
        pub const DRIVER_IO_SUBMIT: Self = Self(3);
        pub const IDL_BATCH_SUBMIT: Self = Self(4);
        pub const SURFACE_COMMIT: Self = Self(5);
        pub const EXT_BASE: u16 = 0x8000;

        #[inline(always)]
        #[must_use]
        pub const fn is_valid(self) -> bool {
            (self.0 >= 1 && self.0 <= 5) || self.0 >= Self::EXT_BASE
        }

        #[inline(always)]
        #[must_use]
        pub const fn is_extension(self) -> bool {
            self.0 >= Self::EXT_BASE
        }
    }

    /// Valid flag bits for `AsyncSqe::flags`.
    pub const ASYNC_SQE_FLAG_DOORBELL_COALESCE: u16 = 1 << 0;
    pub const ASYNC_SQE_FLAG_CANCEL_ON_EPOCH: u16 = 1 << 1;
    pub const ASYNC_SQE_FLAG_ALL: u16 = 0x0003;

    /// Valid flag bits for `AsyncCqe::flags`.
    pub const ASYNC_CQE_FLAG_CANCELLED: u16 = 1 << 0;
    pub const ASYNC_CQE_FLAG_ALL: u16 = 0x0001;

    /// Sentinel indicating no scheduler slot hint was attached to an `AsyncCqe`.
    pub const ASYNC_SLOT_HINT_NONE: u32 = u32::MAX;

    /// 64-byte cache-line-aligned asynchronous submission queue entry (Ring 1/2 -> Ring 0).
    #[repr(C, align(64))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AsyncSqe {
        pub magic: u32,
        pub abi_version: u16,
        pub event_kind: u16,
        pub domain_id: u32,
        pub cancel_epoch: u32,
        pub task_token: u64,
        pub target_cap_slot: u32,
        pub target_cap_gen: u32,
        pub deadline_or_arg0: u64,
        pub arg1: u64,
        pub arg2: u64,
        pub flags: u16,
        pub priority_class: u8,
        pub reserved0: u8,
        pub crc32c: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<AsyncSqe>() == 64);
        assert!(core::mem::align_of::<AsyncSqe>() == 64);
        assert!(core::mem::offset_of!(AsyncSqe, crc32c) == 60);
    };

    impl AsyncSqe {
        pub const EMPTY: Self = Self {
            magic: 0,
            abi_version: 0,
            event_kind: AsyncEventKind::TIMER_ARM.0,
            domain_id: 0,
            cancel_epoch: 0,
            task_token: 0,
            target_cap_slot: 0,
            target_cap_gen: 0,
            deadline_or_arg0: 0,
            arg1: 0,
            arg2: 0,
            flags: 0,
            priority_class: 0,
            reserved0: 0,
            crc32c: 0,
        };

        #[inline(always)]
        fn compute_crc_with_valid_magic(&self) -> u32 {
            crc32c_words14_seeded(
                SQE_MAGIC_CRC_SEED,
                [
                    u32::from(self.abi_version) | (u32::from(self.event_kind) << 16),
                    self.domain_id,
                    self.cancel_epoch,
                    self.task_token as u32,
                    (self.task_token >> 32) as u32,
                    self.target_cap_slot,
                    self.target_cap_gen,
                    self.deadline_or_arg0 as u32,
                    (self.deadline_or_arg0 >> 32) as u32,
                    self.arg1 as u32,
                    (self.arg1 >> 32) as u32,
                    self.arg2 as u32,
                    (self.arg2 >> 32) as u32,
                    u32::from(self.flags)
                        | (u32::from(self.priority_class) << 16)
                        | (u32::from(self.reserved0) << 24),
                ],
            )
        }

        #[inline]
        pub fn seal_in_place(&mut self) {
            self.magic = ABI_ASYNC_SQE_MAGIC;
            self.abi_version = ABI_VERSION;
            self.crc32c = self.compute_crc_with_valid_magic();
        }

        #[inline]
        #[must_use]
        pub fn seal(mut self) -> Self {
            self.seal_in_place();
            self
        }

        #[inline]
        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_ASYNC_SQE_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if !AsyncEventKind(self.event_kind).is_valid()
                || AsyncPriorityClass::from_u8(self.priority_class).is_none()
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if (self.flags & !ASYNC_SQE_FLAG_ALL) != 0 {
                return Err(KernelErrorCode::UnknownFlag);
            }
            if self.reserved0 != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            if self.domain_id == 0 || self.task_token == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.compute_crc_with_valid_magic() != self.crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }

    /// 48-byte canonical asynchronous completion queue entry (Ring 0 -> Ring 1/2, zero padding).
    #[repr(C, align(8))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AsyncCqe {
        pub magic: u32,
        pub abi_version: u16,
        pub event_kind: u16,
        pub status_code: u16,
        pub flags: u16,
        pub domain_id: u32,
        pub cancel_epoch: u32,
        pub completed_tick_low: u32,
        pub task_token: u64,
        pub result_value: u64,
        pub user_slot_hint: u32,
        pub crc32c: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<AsyncCqe>() == 48);
        assert!(core::mem::align_of::<AsyncCqe>() == 8);
        assert!(core::mem::offset_of!(AsyncCqe, crc32c) == 44);
    };

    impl AsyncCqe {
        pub const EMPTY: Self = Self {
            magic: ABI_ASYNC_CQE_MAGIC,
            abi_version: ABI_VERSION,
            event_kind: AsyncEventKind::TIMER_ARM.0,
            status_code: 0,
            flags: 0,
            domain_id: 0,
            cancel_epoch: 0,
            completed_tick_low: 0,
            task_token: 0,
            result_value: 0,
            user_slot_hint: ASYNC_SLOT_HINT_NONE,
            crc32c: 0,
        };

        #[inline(always)]
        fn compute_crc_with_valid_magic(&self) -> u32 {
            crc32c_words10_seeded(
                CQE_MAGIC_CRC_SEED,
                [
                    u32::from(self.abi_version) | (u32::from(self.event_kind) << 16),
                    u32::from(self.status_code) | (u32::from(self.flags) << 16),
                    self.domain_id,
                    self.cancel_epoch,
                    self.completed_tick_low,
                    self.task_token as u32,
                    (self.task_token >> 32) as u32,
                    self.result_value as u32,
                    (self.result_value >> 32) as u32,
                    self.user_slot_hint,
                ],
            )
        }

        #[inline]
        pub fn seal_in_place(&mut self) {
            self.magic = ABI_ASYNC_CQE_MAGIC;
            self.abi_version = ABI_VERSION;
            self.crc32c = self.compute_crc_with_valid_magic();
        }

        #[inline]
        #[must_use]
        pub fn seal(mut self) -> Self {
            self.seal_in_place();
            self
        }

        #[inline]
        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_ASYNC_CQE_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if !AsyncEventKind(self.event_kind).is_valid()
                || self.domain_id == 0
                || self.task_token == 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if (self.flags & !ASYNC_CQE_FLAG_ALL) != 0 {
                return Err(KernelErrorCode::UnknownFlag);
            }
            if self.compute_crc_with_valid_magic() != self.crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }
}

// ── Consolidated Submodule: `lease` ─────────────────────────────────────
/// Call-scoped memory lease descriptor (`CallScopedLease`) inspired by Hubris IPC leases.
///
/// Leases bind a caller's bounded virtual buffer strictly to `(caller_domain_id, caller_generation,
/// revocation_epoch)` so a server can borrow caller memory during a single synchronous IPC call
/// without holding persistent pointers or leaking memory across caller crashes/restarts.
pub mod lease {
    use crate::error::KernelErrorCode;

    pub const LEASE_FLAG_READ: u16 = 1 << 0;
    pub const LEASE_FLAG_WRITE: u16 = 1 << 1;
    pub const LEASE_FLAG_ALL: u16 = LEASE_FLAG_READ | LEASE_FLAG_WRITE;

    /// Maximum single synchronous lease length (16 MiB) preventing overflow or unbounded mapping.
    pub const LEASE_MAX_BYTES: u32 = 16 * 1024 * 1024;

    /// Fixed 40-byte call-scoped memory lease descriptor.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct CallScopedLease {
        pub caller_domain_id: u32,
        pub caller_generation: u32,
        pub revocation_epoch: u64,
        pub base_vaddr: u64,
        pub len: u32,
        pub flags: u16,
        pub reserved: u16,
        pub cap_slot: u32,
        pub cap_generation: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<CallScopedLease>() == 40);
        assert!(core::mem::align_of::<CallScopedLease>() == 8);
    };

    impl CallScopedLease {
        #[inline]
        pub const fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.caller_domain_id == 0
                || self.caller_generation == 0
                || self.base_vaddr == 0
                || self.len == 0
                || self.len > LEASE_MAX_BYTES
                || self.cap_slot == 0
                || self.cap_generation == 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.reserved != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            if self.flags == 0 || (self.flags & !LEASE_FLAG_ALL) != 0 {
                return Err(KernelErrorCode::UnknownFlag);
            }
            if self.base_vaddr.checked_add(self.len as u64).is_none() {
                return Err(KernelErrorCode::InvalidLength);
            }
            Ok(())
        }

        #[inline]
        #[must_use]
        pub const fn is_readable(&self) -> bool {
            (self.flags & LEASE_FLAG_READ) != 0
        }

        #[inline]
        #[must_use]
        pub const fn is_writable(&self) -> bool {
            (self.flags & LEASE_FLAG_WRITE) != 0
        }

        /// True iff caller generation matches and revocation epoch has not advanced.
        #[inline]
        #[must_use]
        pub const fn is_live(
            &self,
            current_caller_gen: u32,
            current_revocation_epoch: u64,
        ) -> bool {
            self.caller_generation == current_caller_gen
                && self.revocation_epoch == current_revocation_epoch
        }

        /// Bounds-checked sub-window translation `(offset, sub_len) -> vaddr` inside the lease.
        #[inline]
        pub const fn checked_window(
            &self,
            offset: u32,
            sub_len: u32,
            write: bool,
        ) -> Result<u64, KernelErrorCode> {
            if write && !self.is_writable() {
                return Err(KernelErrorCode::PermissionDenied);
            }
            if !write && !self.is_readable() {
                return Err(KernelErrorCode::PermissionDenied);
            }
            let Some(end) = offset.checked_add(sub_len) else {
                return Err(KernelErrorCode::InvalidLength);
            };
            if end > self.len {
                return Err(KernelErrorCode::InvalidLength);
            }
            match self.base_vaddr.checked_add(offset as u64) {
                Some(addr) => Ok(addr),
                None => Err(KernelErrorCode::InvalidLength),
            }
        }
    }
}
