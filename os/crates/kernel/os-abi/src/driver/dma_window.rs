//! Zero-heap SoA IOMMU DMA window authorization table (`DmaWindowTable`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, O(live) bitset scan).

use crate::bitset_pool::valid_mask_u64;
use crate::codec::ranges_overlap_u64;
use crate::constants::ABI_PAGE_BYTES_U64;
use crate::error::KernelErrorCode;

/// Zero-heap SoA IOMMU DMA window authorization table (`1 <= N <= 32`, O(live) bitset scan).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy)]
pub struct DmaWindowTable<const N: usize = 16> {
    live_mask: u32,
    writable_mask: u32,
    iovas: [u64; N],
    ends: [u64; N],
    epochs: [u32; N],
    granted_bytes: u64,
}

impl<const N: usize> Default for DmaWindowTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> DmaWindowTable<N> {
    const VALID_MASK: u32 = {
        assert!(N > 0 && N <= 32);
        valid_mask_u64(N) as u32
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            live_mask: 0,
            writable_mask: 0,
            iovas: [0u64; N],
            ends: [0u64; N],
            epochs: [0u32; N],
            granted_bytes: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_mask.count_ones() as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn granted_bytes(&self) -> u64 {
        self.granted_bytes
    }

    pub fn grant(
        &mut self,
        iova: u64,
        len_bytes: u64,
        writable: bool,
    ) -> Result<usize, KernelErrorCode> {
        self.grant_with_epoch(iova, len_bytes, writable, 0)
    }

    /// Grant a page-aligned non-overlapping IOVA window tagged with `revocation_epoch`.
    pub fn grant_with_epoch(
        &mut self,
        iova: u64,
        len_bytes: u64,
        writable: bool,
        revocation_epoch: u32,
    ) -> Result<usize, KernelErrorCode> {
        if iova == 0
            || len_bytes == 0
            || !iova.is_multiple_of(ABI_PAGE_BYTES_U64)
            || !len_bytes.is_multiple_of(ABI_PAGE_BYTES_U64)
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let end = iova
            .checked_add(len_bytes)
            .ok_or(KernelErrorCode::InvalidField)?;
        let mut scan = self.live_mask & Self::VALID_MASK;
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            let w_len = self.ends[idx].saturating_sub(self.iovas[idx]);
            if ranges_overlap_u64(iova, len_bytes, self.iovas[idx], w_len) {
                return Err(KernelErrorCode::ProviderConflict);
            }
        }
        let free = (!self.live_mask) & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = free.trailing_zeros() as usize;
        let bit = 1u32 << slot;
        self.live_mask |= bit;
        if writable {
            self.writable_mask |= bit;
        } else {
            self.writable_mask &= !bit;
        }
        self.iovas[slot] = iova;
        self.ends[slot] = end;
        self.epochs[slot] = revocation_epoch;
        self.granted_bytes = self.granted_bytes.saturating_add(len_bytes);
        Ok(slot)
    }

    #[inline]
    fn clear_slot(&mut self, idx: usize) {
        let bit = 1u32 << idx;
        let w_len = self.ends[idx].saturating_sub(self.iovas[idx]);
        self.live_mask &= !bit;
        self.writable_mask &= !bit;
        self.iovas[idx] = 0;
        self.ends[idx] = 0;
        self.epochs[idx] = 0;
        self.granted_bytes = self.granted_bytes.saturating_sub(w_len);
    }

    pub fn revoke(&mut self, iova: u64) -> Result<(), KernelErrorCode> {
        let mut scan = self.live_mask & Self::VALID_MASK;
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if self.iovas[idx] == iova {
                self.clear_slot(idx);
                return Ok(());
            }
        }
        Err(KernelErrorCode::ResourceNotFound)
    }

    /// Revoke every active window tagged with `revocation_epoch`; returns count revoked.
    pub fn revoke_epoch(&mut self, revocation_epoch: u32) -> usize {
        let mut revoked = 0usize;
        let mut scan = self.live_mask & Self::VALID_MASK;
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if self.epochs[idx] == revocation_epoch {
                self.clear_slot(idx);
                revoked += 1;
            }
        }
        revoked
    }

    #[inline(always)]
    pub fn revoke_all(&mut self) {
        self.live_mask = 0;
        self.writable_mask = 0;
        self.granted_bytes = 0;
    }

    /// Hot-path zero-alloc DMA authorization check (`require_writable`: device writes RAM on read).
    #[inline]
    #[must_use]
    pub fn is_authorized(&self, dma_iova: u64, len_bytes: u64, require_writable: bool) -> bool {
        if len_bytes == 0 {
            return false;
        }
        let Some(dma_end) = dma_iova.checked_add(len_bytes) else {
            return false;
        };
        let mut scan = self.live_mask & Self::VALID_MASK;
        if require_writable {
            scan &= self.writable_mask;
        }
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if dma_iova >= self.iovas[idx] && dma_end <= self.ends[idx] {
                return true;
            }
        }
        false
    }
}

// ── Consolidated Submodule: `passthrough_abi` ─────────────────────────────────────
/// Ring 0 <-> Ring 1 3-tier driver passthrough grant ABI (`DriverPassthroughGrant`, 64 B)
/// and zero-heap SoA `DmaWindowTable` (`#![no_std]`, `#![forbid(unsafe_code)]`).
pub mod passthrough_abi {
    use crate::codec::{Crc32cHasher, crc32c_words14_seeded};
    use crate::constants::{
        ABI_BIND_PLAN_MAGIC, ABI_MAX_PASID, ABI_PASSTHROUGH_GRANT_MAGIC, ABI_VERSION,
        KERN_MAX_DMA_XFER_BYTES, SVC_PASSTHROUGH_FLAG_ALL, SVC_PASSTHROUGH_MODE_KERNEL_MEDIATED,
        SVC_PASSTHROUGH_MODE_PREAUTH_BATCH, SVC_PASSTHROUGH_MODE_ZERO_SYSCALL_DOORBELL,
    };
    use crate::device_abi::DriverClassId;
    pub use crate::driver::dma_window::DmaWindowTable;
    use crate::error::KernelErrorCode;
    use crate::thread_abi::TaskPlacementClass;

    const PAGE_BYTES: u64 = 4096;
    const PASSTHROUGH_GRANT_MAGIC_SEED: u32 =
        Crc32cHasher::const_seed(&ABI_PASSTHROUGH_GRANT_MAGIC.to_le_bytes());
    const BIND_PLAN_MAGIC_SEED: u32 = Crc32cHasher::const_seed(&ABI_BIND_PLAN_MAGIC.to_le_bytes());

    /// 3-tier Ring 0 <-> Ring 1 driver data-plane passthrough modes.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum PassthroughMode {
        /// Mode P0: zero-syscall CPL3 single-page doorbell + pre-pinned IOMMU IOVA + TimelineFence.
        ZeroSyscallDoorbell = SVC_PASSTHROUGH_MODE_ZERO_SYSCALL_DOORBELL,
        /// Mode P1: PreAuthLane + FixedBuf zero-copy 64-op batch channel across Ring 1 domains.
        PreAuthBatch = SVC_PASSTHROUGH_MODE_PREAUTH_BATCH,
        /// Mode P2: Ring 0 mediated `DriverDmaControl` + `IrqAckWait` fallback (legacy/sensitive HW).
        #[default]
        KernelMediated = SVC_PASSTHROUGH_MODE_KERNEL_MEDIATED,
    }

    impl PassthroughMode {
        #[inline(always)]
        #[must_use]
        pub const fn from_u8(raw: u8) -> Option<Self> {
            match raw {
                SVC_PASSTHROUGH_MODE_ZERO_SYSCALL_DOORBELL => Some(Self::ZeroSyscallDoorbell),
                SVC_PASSTHROUGH_MODE_PREAUTH_BATCH => Some(Self::PreAuthBatch),
                SVC_PASSTHROUGH_MODE_KERNEL_MEDIATED => Some(Self::KernelMediated),
                _ => None,
            }
        }
    }

    /// 64-byte cache-line-aligned sealed passthrough grant minted by Ring 0 for an admitted driver.
    #[repr(C, align(64))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct DriverPassthroughGrant {
        pub magic: u32,
        pub abi_version: u16,
        pub flags: u16,
        pub device_uid: u32,
        pub domain_id: u32,
        pub class_id: u16,
        pub mode: u8,
        pub reserved0: u8,
        pub grant_gen: u32,
        pub revocation_epoch: u32,
        pub pasid: u32,
        pub doorbell_page_phys: u64,
        pub fence_page_phys: u64,
        pub dma_budget_bytes: u64,
        pub irq_notif_slot: u16,
        pub reserved1: u16,
        pub crc32c: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<DriverPassthroughGrant>() == 64);
        assert!(core::mem::align_of::<DriverPassthroughGrant>() == 64);
        assert!(core::mem::offset_of!(DriverPassthroughGrant, crc32c) == 60);
    };

    impl DriverPassthroughGrant {
        #[must_use]
        pub const fn empty() -> Self {
            Self {
                magic: 0,
                abi_version: 0,
                flags: 0,
                device_uid: 0,
                domain_id: 0,
                class_id: 0,
                mode: 0,
                reserved0: 0,
                grant_gen: 0,
                revocation_epoch: 0,
                pasid: 0,
                doorbell_page_phys: 0,
                fence_page_phys: 0,
                dma_budget_bytes: 0,
                irq_notif_slot: 0,
                reserved1: 0,
                crc32c: 0,
            }
        }

        #[inline(always)]
        fn compute_crc_with_valid_magic(&self) -> u32 {
            crc32c_words14_seeded(
                PASSTHROUGH_GRANT_MAGIC_SEED,
                [
                    u32::from(self.abi_version) | (u32::from(self.flags) << 16),
                    self.device_uid,
                    self.domain_id,
                    u32::from(self.class_id)
                        | (u32::from(self.mode) << 16)
                        | (u32::from(self.reserved0) << 24),
                    self.grant_gen,
                    self.revocation_epoch,
                    self.pasid,
                    self.doorbell_page_phys as u32,
                    (self.doorbell_page_phys >> 32) as u32,
                    self.fence_page_phys as u32,
                    (self.fence_page_phys >> 32) as u32,
                    self.dma_budget_bytes as u32,
                    (self.dma_budget_bytes >> 32) as u32,
                    u32::from(self.irq_notif_slot) | (u32::from(self.reserved1) << 16),
                ],
            )
        }

        #[must_use]
        pub fn seal(mut self) -> Self {
            self.magic = ABI_PASSTHROUGH_GRANT_MAGIC;
            self.abi_version = ABI_VERSION;
            self.crc32c = self.compute_crc_with_valid_magic();
            self
        }

        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_PASSTHROUGH_GRANT_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if (self.flags & !SVC_PASSTHROUGH_FLAG_ALL) != 0 {
                return Err(KernelErrorCode::UnknownFlag);
            }
            if self.reserved0 != 0 || self.reserved1 != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            let Some(mode) = PassthroughMode::from_u8(self.mode) else {
                return Err(KernelErrorCode::InvalidField);
            };
            if self.device_uid == 0
                || self.domain_id == 0
                || !DriverClassId(self.class_id).is_valid()
                || self.grant_gen == 0
                || self.revocation_epoch == 0
                || self.pasid > ABI_MAX_PASID
                || self.dma_budget_bytes > KERN_MAX_DMA_XFER_BYTES
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if mode == PassthroughMode::ZeroSyscallDoorbell {
                if self.doorbell_page_phys < PAGE_BYTES
                    || !self.doorbell_page_phys.is_multiple_of(PAGE_BYTES)
                {
                    return Err(KernelErrorCode::InvalidField);
                }
                if self.fence_page_phys != 0
                    && (self.fence_page_phys < PAGE_BYTES
                        || !self.fence_page_phys.is_multiple_of(PAGE_BYTES)
                        || self.fence_page_phys == self.doorbell_page_phys)
                {
                    return Err(KernelErrorCode::InvalidField);
                }
            }
            if self.compute_crc_with_valid_magic() != self.crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }

    /// 64-byte cache-line-aligned typed binding plan emitted by a `DriverClassManagerPort`.
    #[repr(C, align(64))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct DriverBindPlan {
        pub magic: u32,
        pub abi_version: u16,
        pub flags: u16,
        pub device_uid: u32,
        pub rule_id: u32,
        pub class_id: u16,
        pub placement_class: u8,
        pub requested_pasid_flag: u8,
        pub domain_id: u32,
        pub service_id: u32,
        pub irq_line: u16,
        pub reserved0: u16,
        pub requested_dma_bytes: u64,
        pub bar0_phys: u64,
        pub bar0_len: u64,
        pub requested_pasid: u32,
        pub crc32c: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<DriverBindPlan>() == 64);
        assert!(core::mem::align_of::<DriverBindPlan>() == 64);
        assert!(core::mem::offset_of!(DriverBindPlan, crc32c) == 60);
    };

    impl DriverBindPlan {
        #[must_use]
        pub const fn empty() -> Self {
            Self {
                magic: 0,
                abi_version: 0,
                flags: 0,
                device_uid: 0,
                rule_id: 0,
                class_id: 0,
                placement_class: 0,
                requested_pasid_flag: 0,
                domain_id: 0,
                service_id: 0,
                irq_line: 0,
                reserved0: 0,
                requested_dma_bytes: 0,
                bar0_phys: 0,
                bar0_len: 0,
                requested_pasid: 0,
                crc32c: 0,
            }
        }

        #[inline(always)]
        fn compute_crc_with_valid_magic(&self) -> u32 {
            crc32c_words14_seeded(
                BIND_PLAN_MAGIC_SEED,
                [
                    u32::from(self.abi_version) | (u32::from(self.flags) << 16),
                    self.device_uid,
                    self.rule_id,
                    u32::from(self.class_id)
                        | (u32::from(self.placement_class) << 16)
                        | (u32::from(self.requested_pasid_flag) << 24),
                    self.domain_id,
                    self.service_id,
                    u32::from(self.irq_line) | (u32::from(self.reserved0) << 16),
                    self.requested_dma_bytes as u32,
                    (self.requested_dma_bytes >> 32) as u32,
                    self.bar0_phys as u32,
                    (self.bar0_phys >> 32) as u32,
                    self.bar0_len as u32,
                    (self.bar0_len >> 32) as u32,
                    self.requested_pasid,
                ],
            )
        }

        #[must_use]
        pub fn seal(mut self) -> Self {
            self.magic = ABI_BIND_PLAN_MAGIC;
            self.abi_version = ABI_VERSION;
            self.crc32c = self.compute_crc_with_valid_magic();
            self
        }

        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_BIND_PLAN_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if self.device_uid == 0
                || self.rule_id == 0
                || !DriverClassId(self.class_id).is_valid()
                || self.domain_id == 0
                || self.service_id == 0
                || TaskPlacementClass::from_u8(self.placement_class).is_none()
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.requested_pasid_flag != 0
                && (self.requested_pasid == 0 || self.requested_pasid > ABI_MAX_PASID)
            {
                return Err(KernelErrorCode::InvalidField);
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
}

// ── Consolidated Submodule: `blkdrv_shm` ─────────────────────────────────────
/// Isolated Ring 1 (`SYSD.ELF`, CR3 #1) <-> Ring 1.5 (`BLKDRV.ELF`, CR3 #3) block driver
/// shared-memory mailbox ABI (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
///
/// Mapped strictly into `SYSD.ELF` and `BLKDRV.ELF` at `KERN_DRV_BLK_SHM_VA` (8 KiB = 2 pages),
/// and STRICTLY UNMAPPED in Ring 2 `CONSOLE.ELF` (`CR3 #2`).
pub mod blkdrv_shm {
    use crate::constants::ABI_VERSION;
    use crate::error::KernelErrorCode;

    /// Magic identifying an initialized `BlkDrvPortal` (`"BLKP"`).
    pub const BLKDRV_PORTAL_MAGIC: u32 = 0x424C_4B50;
    /// Total shared memory size between `SYSD.ELF` and `BLKDRV.ELF` (`2 * 4096 B`).
    pub const BLKDRV_SHM_BYTES: usize = 8192;
    /// Byte offset of the 4 KiB I/O bounce payload page within `KERN_DRV_BLK_SHM_VA`.
    pub const BLKDRV_SHM_DATA_OFF: usize = 4096;
    /// Maximum restarts permitted by Ring 1 supervision before quarantining a faulty driver slot.
    pub const MAX_DRIVER_RESTARTS: u32 = 3;

    /// `BlkDrvPortal::state` lifecycle states.
    pub const BLKDRV_STATE_UNBOUND: u16 = 0;
    pub const BLKDRV_STATE_READY: u16 = 1;
    pub const BLKDRV_STATE_FAULTED: u16 = 2;
    pub const BLKDRV_STATE_QUARANTINED: u16 = 3;

    /// Canonical verified block media ownership & recovery state shared by `SYSD` and `STORAGED`.
    /// Cold start is strictly `Detached`; regular writes are permitted ONLY in `Recovered`.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum DiskMediaState {
        #[default]
        Detached = 0,
        Recovered = 1,
        BlankUninitialized = 2,
        ForeignPool = 3,
        CorruptOrIoError = 4,
    }

    /// `BlkDrvPortal::req_op` block driver request opcodes.
    pub const BLKDRV_REQ_NOP: u32 = 0;
    pub const BLKDRV_REQ_READ: u32 = 1;
    pub const BLKDRV_REQ_WRITE: u32 = 2;
    pub const BLKDRV_REQ_FLUSH: u32 = 3;
    pub const BLKDRV_REQ_FAULT_INJECT: u32 = 4;
    pub const BLKDRV_REQ_QUIESCE: u32 = 5;

    /// `ClosedSyscallOp::DriverGrantBind` Ring 1 control commands (`a0 = slot, a1 = cmd`).
    pub const DRV_GRANT_CMD_QUERY: u64 = 0;
    pub const DRV_GRANT_CMD_BIND: u64 = 1;
    pub const DRV_GRANT_CMD_STEP: u64 = 2;
    pub const DRV_GRANT_CMD_REVOKE: u64 = 3;
    pub const DRV_GRANT_CMD_LOG_MARKER: u64 = 4;
    /// Atomically quiesce `SLOT_BLKDRV`, unmap `KERN_DRV_BLK_SHM_VA` from `SYSD`, map it into
    /// an isolated `STORAGED.ELF` (`SystemDaemon`, `DOMAIN_STORAGE`) slot, and transfer exclusive
    /// `DriverGrantBind` ownership (`a2 = (target_gen << 16) | target_slot`).
    pub const DRV_GRANT_CMD_TRANSFER_OWNER: u64 = 5;

    /// Structured serial markers emitted via `DRV_GRANT_CMD_LOG_MARKER`.
    pub const BLKDRV_MARKER_PERSIST_WRITE: u64 = 1;
    pub const BLKDRV_MARKER_PERSIST_RECOVER: u64 = 2;
    pub const BLKDRV_MARKER_DRIVER_RESTART: u64 = 3;

    /// `BlkDrvPortal::transport_kind` PCIe block transport selector.
    pub const BLKDRV_TRANSPORT_VIRTIO_MODERN: u32 = 0;
    pub const BLKDRV_TRANSPORT_NVME_PCIE: u32 = 1;

    /// Fixed byte offsets inside `BlkDrvPortal` (enabling zero-unsafe volatile window I/O in `BLKDRV.ELF`).
    pub const BLKPORTAL_OFF_MAGIC: usize = 0;
    pub const BLKPORTAL_OFF_ABI_VER: usize = 4;
    pub const BLKPORTAL_OFF_STATE: usize = 6;
    pub const BLKPORTAL_OFF_GRANT_EPOCH: usize = 8;
    pub const BLKPORTAL_OFF_RESTART_COUNT: usize = 12;
    pub const BLKPORTAL_OFF_BAR_VA: usize = 16;
    pub const BLKPORTAL_OFF_BAR_LEN: usize = 24;
    pub const BLKPORTAL_OFF_COMMON_OFF: usize = 28;
    pub const BLKPORTAL_OFF_NOTIFY_OFF: usize = 32;
    pub const BLKPORTAL_OFF_NOTIFY_MULT: usize = 36;
    pub const BLKPORTAL_OFF_DEVICE_OFF: usize = 40;
    pub const BLKPORTAL_OFF_TRANSPORT_KIND: usize = 44;
    pub const BLKPORTAL_OFF_DMA_VA: usize = 48;
    pub const BLKPORTAL_OFF_DMA_IOVA: usize = 56;
    pub const BLKPORTAL_OFF_TOTAL_SECTORS: usize = 64;
    pub const BLKPORTAL_OFF_SECTOR_BYTES: usize = 72;
    pub const BLKPORTAL_OFF_SUPPORTS_FLUSH: usize = 76;
    pub const BLKPORTAL_OFF_DRIVER_READY: usize = 77;
    pub const BLKPORTAL_OFF_REQ_SEQ: usize = 80;
    pub const BLKPORTAL_OFF_REQ_OP: usize = 84;
    pub const BLKPORTAL_OFF_REQ_LBA: usize = 88;
    pub const BLKPORTAL_OFF_REQ_LEN: usize = 96;
    pub const BLKPORTAL_OFF_REQ_EPOCH: usize = 100;
    pub const BLKPORTAL_OFF_RESP_SEQ: usize = 104;
    pub const BLKPORTAL_OFF_RESP_STATUS: usize = 108;
    pub const BLKPORTAL_OFF_RESP_EPOCH: usize = 112;
    pub const BLKPORTAL_OFF_RESERVED2: usize = 116;
    pub const BLKPORTAL_OFF_COMPLETED_OPS: usize = 120;

    /// Symmetric QD=16 async SQ/CQ ring offsets inside existing `BlkDrvPortal` Page 0 (`128..1792`, +0 pages).
    pub const BLKDRV_SQ_RING_SLOTS: usize = 16;
    pub const BLKDRV_CQ_RING_SLOTS: usize = 16;
    pub const BLKPORTAL_OFF_SQ_HEAD: usize = 128;
    pub const BLKPORTAL_OFF_CQ_TAIL: usize = 132;
    /// Consumer tail placed on a separate 64 B cache line (`+192`) to prevent cross-core false sharing.
    pub const BLKPORTAL_OFF_SQ_TAIL: usize = 192;
    pub const BLKPORTAL_OFF_CQ_HEAD: usize = 196;
    pub const BLKPORTAL_OFF_SQ_RING: usize = 256;
    pub const BLKPORTAL_OFF_CQ_RING: usize = 1280;

    /// `BlkSqeDesc::flags` durability bits.
    pub const BLK_SQE_FLAG_FUA: u16 = 1 << 0;
    pub const BLK_SQE_FLAG_FLUSH: u16 = 1 << 1;
    pub const BLK_SQE_FLAG_BARRIER: u16 = 1 << 2;

    /// 64-byte cache-line-aligned async block submission descriptor (`16 x 64 B = 1,024 B`).
    #[repr(C, align(64))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct BlkSqeDesc {
        pub req_seq: u32,
        pub op: u16,
        pub flags: u16,
        pub grant_epoch: u32,
        pub buf_slot: u16,
        pub sector_cnt: u16,
        pub lba: u64,
        pub byte_len: u32,
        pub submit_tsc_lo: u32,
        pub reserved: [u64; 4],
    }

    /// 32-byte async block completion descriptor (`16 x 32 B = 512 B`).
    #[repr(C, align(32))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct BlkCqeDesc {
        pub req_seq: u32,
        pub grant_epoch: u32,
        pub status: u32,
        pub io_us: u32,
        pub media_gen: u32,
        pub err_detail: u32,
        pub completed_bytes: u32,
        pub flags: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<BlkSqeDesc>() == 64);
        assert!(core::mem::size_of::<BlkCqeDesc>() == 32);
        assert!(BLKPORTAL_OFF_SQ_RING + BLKDRV_SQ_RING_SLOTS * 64 == BLKPORTAL_OFF_CQ_RING);
        assert!(BLKPORTAL_OFF_CQ_RING + BLKDRV_CQ_RING_SLOTS * 32 <= 4096);
    };

    /// 128-byte aligned shared mailbox header between `SYSD.ELF` (`CR3 #1`) and `BLKDRV.ELF` (`CR3 #3`).
    #[repr(C, align(64))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct BlkDrvPortal {
        pub magic: u32,
        pub abi_version: u16,
        pub state: u16,
        pub grant_epoch: u32,
        pub restart_count: u32,
        pub bar_user_va: u64,
        pub bar_len_bytes: u32,
        pub common_off: u32,
        pub notify_off: u32,
        pub notify_mult: u32,
        pub device_off: u32,
        pub transport_kind: u32,
        pub dma_user_va: u64,
        pub dma_iova_base: u64,
        pub total_sectors: u64,
        pub sector_bytes: u32,
        pub supports_flush: u8,
        pub driver_ready: u8,
        pub reserved1: u16,
        pub req_seq: u32,
        pub req_op: u32,
        pub req_lba: u64,
        pub req_len: u32,
        pub req_grant_epoch: u32,
        pub resp_seq: u32,
        pub resp_status: u32,
        pub resp_grant_epoch: u32,
        pub reserved2: u32,
        pub completed_ops: u64,
    }

    const _: () = {
        assert!(core::mem::size_of::<BlkDrvPortal>() == 128);
        assert!(core::mem::align_of::<BlkDrvPortal>() == 64);
        assert!(core::mem::offset_of!(BlkDrvPortal, bar_user_va) == BLKPORTAL_OFF_BAR_VA);
        assert!(core::mem::offset_of!(BlkDrvPortal, dma_user_va) == BLKPORTAL_OFF_DMA_VA);
        assert!(core::mem::offset_of!(BlkDrvPortal, dma_iova_base) == BLKPORTAL_OFF_DMA_IOVA);
        assert!(core::mem::offset_of!(BlkDrvPortal, total_sectors) == BLKPORTAL_OFF_TOTAL_SECTORS);
        assert!(core::mem::offset_of!(BlkDrvPortal, req_seq) == BLKPORTAL_OFF_REQ_SEQ);
        assert!(core::mem::offset_of!(BlkDrvPortal, req_lba) == BLKPORTAL_OFF_REQ_LBA);
        assert!(core::mem::offset_of!(BlkDrvPortal, resp_seq) == BLKPORTAL_OFF_RESP_SEQ);
        assert!(core::mem::offset_of!(BlkDrvPortal, completed_ops) == BLKPORTAL_OFF_COMPLETED_OPS);
    };

    impl BlkDrvPortal {
        #[must_use]
        pub const fn empty() -> Self {
            Self {
                magic: BLKDRV_PORTAL_MAGIC,
                abi_version: ABI_VERSION,
                state: BLKDRV_STATE_UNBOUND,
                grant_epoch: 0,
                restart_count: 0,
                bar_user_va: 0,
                bar_len_bytes: 0,
                common_off: 0,
                notify_off: 0,
                notify_mult: 0,
                device_off: 0,
                transport_kind: BLKDRV_TRANSPORT_VIRTIO_MODERN,
                dma_user_va: 0,
                dma_iova_base: 0,
                total_sectors: 0,
                sector_bytes: 0,
                supports_flush: 0,
                driver_ready: 0,
                reserved1: 0,
                req_seq: 0,
                req_op: BLKDRV_REQ_NOP,
                req_lba: 0,
                req_len: 0,
                req_grant_epoch: 0,
                resp_seq: 0,
                resp_status: 0,
                resp_grant_epoch: 0,
                reserved2: 0,
                completed_ops: 0,
            }
        }

        pub const fn validate_header(&self) -> Result<(), KernelErrorCode> {
            if self.magic != BLKDRV_PORTAL_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            Ok(())
        }
    }
}
