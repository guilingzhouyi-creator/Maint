//! Fixed-size zero-heap ABI contracts for GateOS visual disk & file storage management
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero `.data`).

use core::sync::atomic::{AtomicU32, Ordering};

use crate::constants::{
    KERN_CONSOLE_SHM_STORAGE_WATCH_OFF, KERN_CONSOLE_SHM_STORAGE_WATCH_SLOTS,
    KERN_CONSOLE_SHM_TYPED_TABLE_OFF,
};
use crate::error::KernelErrorCode;
use crate::path_name::validate_entry_name_strict;
use crate::utf8::{floor_char_boundary, str_from_fixed, try_str_from_fixed};

/// Hierarchical storage catalog entry classification (`StorageDirEntry::entry_kind`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StorageEntryKind {
    #[default]
    Collection = 0,
    Object = 1,
    Snapshot = 2,
    MountPoint = 3,
    Quarantined = 4,
}

impl StorageEntryKind {
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Collection),
            1 => Some(Self::Object),
            2 => Some(Self::Snapshot),
            3 => Some(Self::MountPoint),
            4 => Some(Self::Quarantined),
            _ => None,
        }
    }

    #[must_use]
    pub const fn from_str_token(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        if b.eq_ignore_ascii_case(b"dir") || b.eq_ignore_ascii_case(b"collection") {
            Some(Self::Collection)
        } else if b.eq_ignore_ascii_case(b"file") || b.eq_ignore_ascii_case(b"object") {
            Some(Self::Object)
        } else if b.eq_ignore_ascii_case(b"snapshot") {
            Some(Self::Snapshot)
        } else {
            None
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Collection => "collection",
            Self::Object => "object",
            Self::Snapshot => "snapshot",
            Self::MountPoint => "mount",
            Self::Quarantined => "quarantined",
        }
    }
}

/// Entry flags (`StorageDirEntry::flags`).
pub const STORAGE_ENTRY_FLAG_READ_ONLY: u8 = 1 << 0;
pub const STORAGE_ENTRY_FLAG_PINNED_SNAPSHOT: u8 = 1 << 1;
pub const STORAGE_ENTRY_FLAG_MULTI_EXTENT: u8 = 1 << 2;
pub const STORAGE_ENTRY_FLAG_RECLAIMABLE: u8 = 1 << 3;

/// Fixed 96-byte catalog directory/object descriptor projected to Ring 2 visual file browsers.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageDirEntry {
    pub entry_id: u64,
    pub parent_id: u64,
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    pub version: u64,
    pub modified_tick: u64,
    pub purpose_id: u16,
    pub entry_kind: u8,
    pub flags: u8,
    pub name_len: u8,
    pub name: [u8; 43],
}

const _: () = {
    assert!(core::mem::size_of::<StorageDirEntry>() == 96);
    assert!(core::mem::align_of::<StorageDirEntry>() == 8);
    assert!(core::mem::size_of::<PartitionDesc>() == 64);
    assert!(core::mem::size_of::<StorageWatchEvent>() == 32);
    assert!(core::mem::size_of::<StorageWatchRing>() == 576);
    assert!(core::mem::align_of::<StorageWatchRing>() == 64);
    assert!(KERN_CONSOLE_SHM_STORAGE_WATCH_SLOTS.is_power_of_two());
    assert!(KERN_CONSOLE_SHM_STORAGE_WATCH_OFF + 576 <= KERN_CONSOLE_SHM_TYPED_TABLE_OFF);
    assert!(core::mem::size_of::<StorageDataWindowDesc>() == 48);
};

impl Default for StorageDirEntry {
    fn default() -> Self {
        Self::ZERO
    }
}

impl StorageDirEntry {
    /// All-zero sentinel ensuring `SHT_NOBITS` `.bss` placement (`0 B` `.data`).
    pub const ZERO: Self = Self {
        entry_id: 0,
        parent_id: 0,
        logical_bytes: 0,
        physical_bytes: 0,
        version: 0,
        modified_tick: 0,
        purpose_id: 0,
        entry_kind: 0,
        flags: 0,
        name_len: 0,
        name: [0; 43],
    };

    #[inline(always)]
    #[must_use]
    pub const fn kind(&self) -> StorageEntryKind {
        match StorageEntryKind::from_u8(self.entry_kind) {
            Some(k) => k,
            None => StorageEntryKind::Object,
        }
    }

    /// Strictly decode `entry_kind`, rejecting unknown discriminants instead of falling back.
    #[inline(always)]
    pub const fn try_kind(&self) -> Result<StorageEntryKind, KernelErrorCode> {
        match StorageEntryKind::from_u8(self.entry_kind) {
            Some(k) => Ok(k),
            None => Err(KernelErrorCode::InvalidObjectKind),
        }
    }

    #[inline]
    #[must_use]
    pub fn name_str(&self) -> &str {
        str_from_fixed(&self.name, usize::from(self.name_len))
    }

    /// Strictly borrow the entry name, rejecting out-of-bounds `name_len` or invalid UTF-8.
    #[inline]
    pub fn try_name_str(&self) -> Result<&str, KernelErrorCode> {
        try_str_from_fixed(&self.name, usize::from(self.name_len))
    }

    /// Copy UTF-8 `label` into the bounded 43-byte display name slot on a valid char boundary.
    pub fn set_name(&mut self, label: &str) {
        self.name = [0; 43];
        let n = floor_char_boundary(label.as_bytes(), self.name.len());
        self.name[..n].copy_from_slice(&label.as_bytes()[..n]);
        self.name_len = n as u8;
    }

    /// Strictly validate and store an authoritative single-component UTF-8 entry name (`1..=43 B`).
    pub fn try_set_name(&mut self, label: &str) -> Result<(), KernelErrorCode> {
        validate_entry_name_strict(label)?;
        let bytes = label.as_bytes();
        self.name = [0; 43];
        self.name[..bytes.len()].copy_from_slice(bytes);
        self.name_len = bytes.len() as u8;
        Ok(())
    }

    /// Set the internal catalog root name (`"/"`); only for catalog root initialization/recovery.
    #[inline]
    pub fn set_root_name(&mut self) {
        self.name = [0; 43];
        self.name[0] = b'/';
        self.name_len = 1;
    }
}

/// Cursor flag indicating `include_self = true` was requested on the projection.
pub const STORAGE_CURSOR_FLAG_INCLUDE_SELF: u8 = 1 << 0;
/// Cursor flag indicating row 0 of this page contains the parent entry itself (`self`).
pub const STORAGE_CURSOR_FLAG_SELF_DELIVERED: u8 = 1 << 1;

/// Snapshot-bound cursor metadata returned alongside cursor-paginated `storage.list` responses.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StoragePageCursor {
    pub parent_id: u64,
    pub snapshot_epoch: u32,
    pub offset: u32,
    pub total_rows: u32,
    pub next_cursor: u32,
    pub limit: u16,
    pub has_more: u8,
    pub flags: u8,
}

const _: () = assert!(core::mem::size_of::<StoragePageCursor>() == 32);

/// Detected block-device partition table scheme (`PartitionDesc::scheme`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PartitionScheme {
    #[default]
    Raw = 0,
    Mbr = 1,
    Gpt = 2,
}

impl PartitionScheme {
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Raw),
            1 => Some(Self::Mbr),
            2 => Some(Self::Gpt),
            _ => None,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Raw => "raw-s0",
            Self::Mbr => "mbr",
            Self::Gpt => "gpt",
        }
    }
}

/// Fixed 64-byte read-only GPT/MBR partition descriptor for Disk Manager visualization.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartitionDesc {
    pub start_lba: u64,
    pub sector_count: u64,
    pub type_guid_crc32: u32,
    pub part_guid_crc32: u32,
    pub index: u16,
    pub scheme: u8,
    pub flags: u8,
    pub name_len: u8,
    pub reserved0: [u8; 3],
    pub name: [u8; 32],
}

impl Default for PartitionDesc {
    fn default() -> Self {
        Self::ZERO
    }
}

impl PartitionDesc {
    pub const ZERO: Self = Self {
        start_lba: 0,
        sector_count: 0,
        type_guid_crc32: 0,
        part_guid_crc32: 0,
        index: 0,
        scheme: 0,
        flags: 0,
        name_len: 0,
        reserved0: [0; 3],
        name: [0; 32],
    };

    #[inline(always)]
    #[must_use]
    pub const fn byte_len(&self, sector_bytes: u64) -> u64 {
        self.sector_count.saturating_mul(sector_bytes)
    }

    #[inline]
    #[must_use]
    pub fn name_str(&self) -> &str {
        str_from_fixed(&self.name, usize::from(self.name_len))
    }

    #[inline(always)]
    #[must_use]
    pub const fn scheme_kind(&self) -> PartitionScheme {
        match PartitionScheme::from_u8(self.scheme) {
            Some(s) => s,
            None => PartitionScheme::Raw,
        }
    }
}

/// Event classification emitted into [`StorageWatchRing`] on Ring 1 storage state transitions.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageWatchKind {
    Mounted = 1,
    Unmounted = 2,
    EntryCreated = 3,
    EntryUpdated = 4,
    EntryRenamed = 5,
    EntryQuarantined = 6,
    EntryRestored = 7,
    SnapshotCreated = 8,
    PoolFormatted = 9,
}

impl StorageWatchKind {
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Mounted),
            2 => Some(Self::Unmounted),
            3 => Some(Self::EntryCreated),
            4 => Some(Self::EntryUpdated),
            5 => Some(Self::EntryRenamed),
            6 => Some(Self::EntryQuarantined),
            7 => Some(Self::EntryRestored),
            8 => Some(Self::SnapshotCreated),
            9 => Some(Self::PoolFormatted),
            _ => None,
        }
    }
}

/// Fixed 32-byte real-time storage change notification event.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StorageWatchEvent {
    pub seq: u32,
    pub kind: u8,
    pub reserved0: u8,
    pub volume_id: u16,
    pub parent_id: u64,
    pub entry_id: u64,
    pub gen_epoch: u64,
}

impl StorageWatchEvent {
    pub const ZERO: Self = Self {
        seq: 0,
        kind: 0,
        reserved0: 0,
        volume_id: 0,
        parent_id: 0,
        entry_id: 0,
        gen_epoch: 0,
    };
}

/// Lock-free Ring 1 -> Ring 2 broadcast storage change ring in Domain D Page 5 free tail
/// (`R0:RW | R1:RW | R2:RO`, `576 B` at `KERN_CONSOLE_SHM_STORAGE_WATCH_OFF`, `+0 B` extra RAM).
#[repr(C, align(64))]
pub struct StorageWatchRing {
    pub prod_head: AtomicU32,
    pub storage_epoch: AtomicU32,
    pub reserved0: [u32; 14],
    pub slots: [StorageWatchEvent; KERN_CONSOLE_SHM_STORAGE_WATCH_SLOTS],
}

impl StorageWatchRing {
    #[must_use]
    pub const fn new_zeroed() -> Self {
        Self {
            prod_head: AtomicU32::new(0),
            storage_epoch: AtomicU32::new(0),
            reserved0: [0; 14],
            slots: [StorageWatchEvent::ZERO; KERN_CONSOLE_SHM_STORAGE_WATCH_SLOTS],
        }
    }

    /// Ring 1 sole-writer publish: writes next slot, bumps `storage_epoch`, advances `prod_head`.
    pub fn publish(
        &mut self,
        kind: StorageWatchKind,
        volume_id: u16,
        parent_id: u64,
        entry_id: u64,
        gen_epoch: u64,
    ) -> u32 {
        let head = self.prod_head.load(Ordering::Relaxed);
        let next_seq = head.wrapping_add(1);
        let idx = (head as usize) & (KERN_CONSOLE_SHM_STORAGE_WATCH_SLOTS - 1);
        self.slots[idx] = StorageWatchEvent {
            seq: next_seq,
            kind: kind as u8,
            reserved0: 0,
            volume_id,
            parent_id,
            entry_id,
            gen_epoch,
        };
        let ep = self.storage_epoch.load(Ordering::Relaxed).wrapping_add(1);
        self.storage_epoch.store(ep, Ordering::Release);
        self.prod_head.store(next_seq, Ordering::Release);
        next_seq
    }

    /// Current monotonic storage epoch (`O(1)` zero-syscall change check for Ring 2 apps).
    #[inline(always)]
    #[must_use]
    pub fn current_epoch(&self) -> u32 {
        self.storage_epoch.load(Ordering::Acquire)
    }

    /// Multi-reader lock-free drain from hardware-RO Domain D; updates `last_seq` and returns
    /// `(events_written, dropped_gap)` without mutating shared memory.
    pub fn drain_since(&self, last_seq: &mut u32, out: &mut [StorageWatchEvent]) -> (usize, u32) {
        let head = self.prod_head.load(Ordering::Acquire);
        let pending = head.wrapping_sub(*last_seq);
        if pending == 0 || out.is_empty() {
            return (0, 0);
        }
        let cap = KERN_CONSOLE_SHM_STORAGE_WATCH_SLOTS as u32;
        let mut gap = 0u32;
        let mut cursor = *last_seq;
        if pending > cap {
            gap = pending - cap;
            cursor = head.wrapping_sub(cap);
        }
        let mut written = 0usize;
        while cursor != head && written < out.len() {
            let idx = (cursor as usize) & (KERN_CONSOLE_SHM_STORAGE_WATCH_SLOTS - 1);
            let ev = self.slots[idx];
            cursor = cursor.wrapping_add(1);
            if ev.seq == cursor {
                out[written] = ev;
                written += 1;
            }
        }
        *last_seq = cursor;
        (written, gap)
    }
}

/// Controlled 16-64 KiB shared data window descriptor backed by `PageGrantDesc` for
/// streaming multi-extent object `open`/`read`/`write`/`commit`/`close` (zero 256 B wire bloat).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StorageDataWindowDesc {
    pub handle_id: u64,
    pub object_id: u64,
    pub window_va: u64,
    pub offset_bytes: u64,
    pub window_bytes: u32,
    pub valid_bytes: u32,
    pub page_grant_cap_slot: u32,
    pub access_caps: u32,
}

/// Maximum controlled streaming data window size (`64 KiB`).
pub const STORAGE_DATA_WINDOW_MAX_BYTES: u32 = 65_536;
/// Minimum controlled streaming data window size (`4 KiB`).
pub const STORAGE_DATA_WINDOW_MIN_BYTES: u32 = 4_096;

impl StorageDataWindowDesc {
    pub const fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.handle_id == 0 || self.object_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.window_bytes < STORAGE_DATA_WINDOW_MIN_BYTES
            || self.window_bytes > STORAGE_DATA_WINDOW_MAX_BYTES
            || !self.window_bytes.is_multiple_of(4_096)
        {
            return Err(KernelErrorCode::InvalidLength);
        }
        if self.valid_bytes > self.window_bytes {
            return Err(KernelErrorCode::InvalidLength);
        }
        Ok(())
    }
}

// ── Consolidated Submodule: `block_abi` ──────────────────────────────────────
/// Arch-neutral `#![no_std]`, `#![forbid(unsafe_code)]` MMIO window, single-completer
/// `IoRequest` FSM (`SYSTEM_ARCHITECTURE.md §6.2`), DMA buffer access, and block transport ports.
pub mod block_abi {
    use core::sync::atomic::{Ordering, fence};

    use crate::error::KernelErrorCode;
    use crate::state_machine::ConstFsm;

    /// Explicit MMIO register access width (checked for natural alignment and bounds).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum MmioWidth {
        U8,
        U16,
        U32,
        U64,
    }

    impl MmioWidth {
        #[must_use]
        pub const fn bytes(self) -> usize {
            match self {
                Self::U8 => 1,
                Self::U16 => 2,
                Self::U32 => 4,
                Self::U64 => 8,
            }
        }
    }

    /// Narrow, bounds-checked register-window abstraction isolating all volatile MMIO inside arch/rt.
    pub trait MmioWindowPort {
        fn len(&self) -> usize;

        #[must_use]
        fn is_empty(&self) -> bool {
            self.len() == 0
        }

        fn read(&self, offset: usize, width: MmioWidth) -> Result<u64, KernelErrorCode>;

        fn write(&self, offset: usize, width: MmioWidth, value: u64)
        -> Result<(), KernelErrorCode>;
    }

    /// Safe bounded DMA memory region view (backing VirtIO queues / I/O buffers with 0 unsafe in drivers).
    pub trait DmaRegionPort {
        /// Device-visible IOMMU-translated IOVA base address of this DMA region.
        fn iova_base(&self) -> u64;

        /// Total byte capacity of this authorized DMA region.
        fn len(&self) -> usize;

        #[must_use]
        fn is_empty(&self) -> bool {
            self.len() == 0
        }

        fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<(), KernelErrorCode>;

        fn write_bytes(&mut self, offset: usize, src: &[u8]) -> Result<(), KernelErrorCode>;

        fn fence_release(&self);

        fn fence_acquire(&self);
    }

    /// Zero-unsafe slice-backed [`DmaRegionPort`] usable across host tests, Ring 0, and CPL3 drivers.
    pub struct SliceDmaRegion<'a> {
        iova_base: u64,
        buf: &'a mut [u8],
    }

    impl<'a> SliceDmaRegion<'a> {
        pub fn new(iova_base: u64, buf: &'a mut [u8]) -> Result<Self, KernelErrorCode> {
            if iova_base == 0 || !iova_base.is_multiple_of(4096) || buf.is_empty() {
                return Err(KernelErrorCode::InvalidField);
            }
            let _ = iova_base
                .checked_add(buf.len() as u64)
                .ok_or(KernelErrorCode::InvalidField)?;
            Ok(Self { iova_base, buf })
        }
    }

    impl DmaRegionPort for SliceDmaRegion<'_> {
        #[inline]
        fn iova_base(&self) -> u64 {
            self.iova_base
        }

        #[inline]
        fn len(&self) -> usize {
            self.buf.len()
        }

        fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<(), KernelErrorCode> {
            let end = offset
                .checked_add(dst.len())
                .ok_or(KernelErrorCode::InvalidField)?;
            if end > self.buf.len() {
                return Err(KernelErrorCode::BufferTooSmall);
            }
            dst.copy_from_slice(&self.buf[offset..end]);
            Ok(())
        }

        fn write_bytes(&mut self, offset: usize, src: &[u8]) -> Result<(), KernelErrorCode> {
            let end = offset
                .checked_add(src.len())
                .ok_or(KernelErrorCode::InvalidField)?;
            if end > self.buf.len() {
                return Err(KernelErrorCode::BufferTooSmall);
            }
            self.buf[offset..end].copy_from_slice(src);
            Ok(())
        }

        #[inline]
        fn fence_release(&self) {
            fence(Ordering::Release);
        }

        #[inline]
        fn fence_acquire(&self) {
            fence(Ordering::Acquire);
        }
    }

    /// Fixed 12-state single-completer `IoRequest` lifecycle (`SYSTEM_ARCHITECTURE.md §6.2`).
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum IoRequestPhase {
        #[default]
        Created = 0,
        Validated = 1,
        Queued = 2,
        Prepared = 3,
        InFlight = 4,
        Completed = 5,
        CancelRequested = 6,
        Cancelled = 7,
        TimedOut = 8,
        Failed = 9,
        Quiescing = 10,
        Recovered = 11,
    }

    impl IoRequestPhase {
        #[must_use]
        pub const fn from_u8(raw: u8) -> Option<Self> {
            match raw {
                0 => Some(Self::Created),
                1 => Some(Self::Validated),
                2 => Some(Self::Queued),
                3 => Some(Self::Prepared),
                4 => Some(Self::InFlight),
                5 => Some(Self::Completed),
                6 => Some(Self::CancelRequested),
                7 => Some(Self::Cancelled),
                8 => Some(Self::TimedOut),
                9 => Some(Self::Failed),
                10 => Some(Self::Quiescing),
                11 => Some(Self::Recovered),
                _ => None,
            }
        }
    }

    const fn ibit(p: IoRequestPhase) -> u32 {
        1u32 << (p as u8)
    }

    /// Compile-time single-completer `IoRequest` transition matrix (`SYSTEM_ARCHITECTURE.md §6.2`).
    ///
    /// Terminal outcomes (`Completed`, `Cancelled`, `Recovered`) are strictly absorbing.
    /// A late cancel arriving after hardware completion MUST resolve to `Completed`, never `Cancelled`.
    pub const IO_REQUEST_FSM: ConstFsm<12> = ConstFsm::new(
        [
            // 0: Created -> Validated | Failed
            ibit(IoRequestPhase::Validated) | ibit(IoRequestPhase::Failed),
            // 1: Validated -> Queued | Failed
            ibit(IoRequestPhase::Queued) | ibit(IoRequestPhase::Failed),
            // 2: Queued -> Prepared | CancelRequested | Failed
            ibit(IoRequestPhase::Prepared)
                | ibit(IoRequestPhase::CancelRequested)
                | ibit(IoRequestPhase::Failed),
            // 3: Prepared -> InFlight | CancelRequested | Quiescing
            ibit(IoRequestPhase::InFlight)
                | ibit(IoRequestPhase::CancelRequested)
                | ibit(IoRequestPhase::Quiescing),
            // 4: InFlight -> Completed | CancelRequested | TimedOut | Failed
            ibit(IoRequestPhase::Completed)
                | ibit(IoRequestPhase::CancelRequested)
                | ibit(IoRequestPhase::TimedOut)
                | ibit(IoRequestPhase::Failed),
            0, // 5: Completed (absorbing)
            // 6: CancelRequested -> Cancelled | Completed | Quiescing
            ibit(IoRequestPhase::Cancelled)
                | ibit(IoRequestPhase::Completed)
                | ibit(IoRequestPhase::Quiescing),
            0, // 7: Cancelled (absorbing)
            // 8: TimedOut -> Quiescing
            ibit(IoRequestPhase::Quiescing),
            // 9: Failed -> Quiescing | Recovered
            ibit(IoRequestPhase::Quiescing) | ibit(IoRequestPhase::Recovered),
            // 10: Quiescing -> Recovered
            ibit(IoRequestPhase::Recovered),
            0, // 11: Recovered (absorbing)
        ],
        ibit(IoRequestPhase::Completed)
            | ibit(IoRequestPhase::Cancelled)
            | ibit(IoRequestPhase::Recovered),
    );

    /// Read-only hardware geometry reported by a [`BlockTransportPort`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct BlockGeometry {
        pub sector_bytes: u32,
        pub total_sectors: u64,
        pub supports_flush: bool,
        pub read_only: bool,
    }

    impl BlockGeometry {
        pub const fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.sector_bytes < 512
                || !self.sector_bytes.is_power_of_two()
                || self.total_sectors == 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(())
        }
    }

    /// Ring 1 `ClosedSyscallOp::DriverDmaControl` block-transport sub-opcodes (`Q2` VT-d bridge).
    pub const BLK_DMA_SUBOP_QUERY_SECTORS: u64 = 1;
    pub const BLK_DMA_SUBOP_READ_SECTORS: u64 = 2;
    pub const BLK_DMA_SUBOP_WRITE_SECTORS: u64 = 3;
    pub const BLK_DMA_SUBOP_FLUSH: u64 = 4;
    pub const BLK_DMA_SUBOP_LOG_PERSIST_MARKER: u64 = 5;

    /// Device-independent block transport contract shared by `os-drv-block` (VirtIO-blk/NVMe)
    /// and `os-svc-storage` (`BlockPoolStore`, `SuperblockRecord`, `CommitLog`).
    pub trait BlockTransportPort {
        fn geometry(&self) -> BlockGeometry;

        fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), KernelErrorCode>;

        fn write_sectors(
            &mut self,
            lba: u64,
            src: &[u8],
            flush_fua: bool,
        ) -> Result<(), KernelErrorCode>;

        fn flush(&mut self) -> Result<(), KernelErrorCode>;

        /// Quiesce in-flight queues, reconcile visible completions, and reset device per §8.2.
        fn quiesce_and_reset(&mut self) -> Result<(), KernelErrorCode>;
    }
}
