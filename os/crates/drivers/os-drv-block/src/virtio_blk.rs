//! OASIS VirtIO 1.2 Modern PCI MMIO Block Driver (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Strictly enforces:
//! - Modern VirtIO 1.2 (`VIRTIO_F_VERSION_1`) + IOMMU DMA translation (`VIRTIO_F_ACCESS_PLATFORM`).
//! - Every DMA I/O passes `IsolatedBlockDomain` (`DmaWindowTable`) IOVA/LBA authorization first.
//! - Single-completer 12-state `IoRequestTable` lifecycle (`SYSTEM_ARCHITECTURE.md §6.2`).
//! - Strict `§8.2` quiesce-and-reset sequence on timeout or non-zero VirtIO completion status.

use os_abi::block_abi::{
    BlockGeometry, BlockTransportPort, DmaRegionPort, IoRequestPhase, MmioWidth, MmioWindowPort,
};
use os_abi::codec::read_u16_le;
use os_abi::error::KernelErrorCode;

use crate::block_domain::{DriverBlockIoReq, IsolatedBlockDomain};
use crate::io_request::IoRequestTable;
use crate::virtio_spec::*;

/// Zero-unsafe Modern VirtIO 1.2 PCI block transport enforcing IOMMU IOVA + `IoRequestTable`.
pub struct VirtioBlkModernTransport<M: MmioWindowPort, D: DmaRegionPort, const MAX_WINS: usize = 16>
{
    mmio: M,
    dma: D,
    layout: VirtioBlkBarLayout,
    domain: IsolatedBlockDomain<MAX_WINS>,
    requests: IoRequestTable<8>,
    geometry: BlockGeometry,
    notify_reg_off: usize,
    avail_idx: u16,
    last_used_idx: u16,
    poll_spins: u32,
    require_access_platform: bool,
    ready: bool,
}

impl<M: MmioWindowPort, D: DmaRegionPort, const MAX_WINS: usize>
    VirtioBlkModernTransport<M, D, MAX_WINS>
{
    /// Initialize Modern VirtIO 1.2 PCI block hardware, negotiate `VIRTIO_F_VERSION_1` +
    /// `VIRTIO_F_ACCESS_PLATFORM`, bind Queue 0 using VT-d IOVAs, and reach `DRIVER_OK`.
    pub fn init(
        mmio: M,
        mut dma: D,
        layout: VirtioBlkBarLayout,
        domain: IsolatedBlockDomain<MAX_WINS>,
        require_access_platform: bool,
    ) -> Result<Self, KernelErrorCode> {
        if dma.len() < VIRTQ_MIN_DMA_BYTES || !os_abi::constants::is_page_aligned(dma.iova_base()) {
            return Err(KernelErrorCode::InvalidField);
        }

        // 1. Reset device (`status = 0`) and wait until device acknowledges reset.
        mmio.write(layout.common_off + COMMON_DEV_STATUS, MmioWidth::U8, 0)?;
        let mut reset_ok = false;
        for _ in 0..10_000 {
            if mmio.read(layout.common_off + COMMON_DEV_STATUS, MmioWidth::U8)? == 0 {
                reset_ok = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !reset_ok {
            return Err(KernelErrorCode::Overrun);
        }

        // 2. ACKNOWLEDGE | DRIVER.
        let mut st = STATUS_ACKNOWLEDGE;
        let status_reg = layout.common_off + COMMON_DEV_STATUS;
        mmio.write(status_reg, MmioWidth::U8, u64::from(st))?;
        st |= STATUS_DRIVER;
        mmio.write(status_reg, MmioWidth::U8, u64::from(st))?;

        // 3. Negotiate device features (mandatory VERSION_1, mandatory ACCESS_PLATFORM when IOMMU active).
        let feat_sel = layout.common_off + COMMON_DEV_FEATURE_SELECT;
        let feat_val = layout.common_off + COMMON_DEV_FEATURE;
        mmio.write(feat_sel, MmioWidth::U32, 0)?;
        let feat_lo = mmio.read(feat_val, MmioWidth::U32)? as u32;
        mmio.write(feat_sel, MmioWidth::U32, 1)?;
        let feat_hi = mmio.read(feat_val, MmioWidth::U32)? as u32;

        if (feat_hi & VIRTIO_F_VERSION_1_HI) == 0 {
            return Err(KernelErrorCode::Unsupported);
        }
        if require_access_platform && (feat_hi & VIRTIO_F_ACCESS_PLATFORM_HI) == 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }

        let supports_flush = (feat_lo & VIRTIO_BLK_F_FLUSH) != 0;
        let read_only = (feat_lo & VIRTIO_BLK_F_RO) != 0;
        let drv_lo = feat_lo & (VIRTIO_BLK_F_FLUSH | VIRTIO_BLK_F_RO);
        let drv_hi = VIRTIO_F_VERSION_1_HI
            | if require_access_platform {
                VIRTIO_F_ACCESS_PLATFORM_HI
            } else {
                0
            };

        mmio.write(
            layout.common_off + COMMON_DRV_FEATURE_SELECT,
            MmioWidth::U32,
            0,
        )?;
        mmio.write(
            layout.common_off + COMMON_DRV_FEATURE,
            MmioWidth::U32,
            u64::from(drv_lo),
        )?;
        mmio.write(
            layout.common_off + COMMON_DRV_FEATURE_SELECT,
            MmioWidth::U32,
            1,
        )?;
        mmio.write(
            layout.common_off + COMMON_DRV_FEATURE,
            MmioWidth::U32,
            u64::from(drv_hi),
        )?;

        // 4. FEATURES_OK and verify hardware accepted negotiated feature set.
        st |= STATUS_FEATURES_OK;
        mmio.write(
            layout.common_off + COMMON_DEV_STATUS,
            MmioWidth::U8,
            u64::from(st),
        )?;
        let confirmed = mmio.read(layout.common_off + COMMON_DEV_STATUS, MmioWidth::U8)? as u8;
        if (confirmed & STATUS_FEATURES_OK) == 0 {
            return Err(KernelErrorCode::Unsupported);
        }

        // 5. Read device capacity (VirtIO-blk config offset 0x00: 64-bit sectors in 512 B units).
        let cap_lo = mmio.read(layout.device_off, MmioWidth::U32)?;
        let cap_hi = mmio.read(layout.device_off + 4, MmioWidth::U32)?;
        let total_sectors = cap_lo | (cap_hi << 32);
        let geometry = BlockGeometry {
            sector_bytes: 512,
            total_sectors,
            supports_flush,
            read_only,
        };
        geometry.validate()?;

        // 6. Zero DMA rings and program Queue 0 with VT-d IOVAs.
        let zeros = [0u8; 512];
        for page_off in (0..VIRTQ_MIN_DMA_BYTES).step_by(512) {
            dma.write_bytes(page_off, &zeros)?;
        }
        dma.fence_release();

        mmio.write(layout.common_off + COMMON_QUEUE_SELECT, MmioWidth::U16, 0)?;
        let hw_qsz = mmio.read(layout.common_off + COMMON_QUEUE_SIZE, MmioWidth::U16)? as u16;
        if hw_qsz < VIRTQ_QUEUE_SIZE {
            return Err(KernelErrorCode::Unsupported);
        }
        mmio.write(
            layout.common_off + COMMON_QUEUE_SIZE,
            MmioWidth::U16,
            u64::from(VIRTQ_QUEUE_SIZE),
        )?;
        let q_notify_off =
            mmio.read(layout.common_off + COMMON_QUEUE_NOTIFY_OFF, MmioWidth::U16)? as u32;
        let notify_reg_off = layout
            .notify_off
            .checked_add(
                q_notify_off
                    .checked_mul(layout.notify_off_multiplier)
                    .ok_or(KernelErrorCode::InvalidField)? as usize,
            )
            .ok_or(KernelErrorCode::InvalidField)?;

        let iova = dma.iova_base();
        for (lo_reg, hi_reg, addr) in [
            (
                COMMON_QUEUE_DESC_LO,
                COMMON_QUEUE_DESC_HI,
                iova + (DESC_TABLE_OFF as u64),
            ),
            (
                COMMON_QUEUE_DRIVER_LO,
                COMMON_QUEUE_DRIVER_HI,
                iova + (AVAIL_RING_OFF as u64),
            ),
            (
                COMMON_QUEUE_DEVICE_LO,
                COMMON_QUEUE_DEVICE_HI,
                iova + (USED_RING_OFF as u64),
            ),
        ] {
            mmio.write(
                layout.common_off + lo_reg,
                MmioWidth::U32,
                addr & 0xFFFF_FFFF,
            )?;
            mmio.write(layout.common_off + hi_reg, MmioWidth::U32, addr >> 32)?;
        }
        mmio.write(layout.common_off + COMMON_QUEUE_ENABLE, MmioWidth::U16, 1)?;

        // 7. DRIVER_OK: queue is live.
        st |= STATUS_DRIVER_OK;
        mmio.write(
            layout.common_off + COMMON_DEV_STATUS,
            MmioWidth::U8,
            u64::from(st),
        )?;

        Ok(Self {
            mmio,
            dma,
            layout,
            domain,
            requests: IoRequestTable::new(),
            geometry,
            notify_reg_off,
            avail_idx: 0,
            last_used_idx: 0,
            poll_spins: DEFAULT_POLL_SPINS,
            require_access_platform,
            ready: true,
        })
    }

    pub fn set_poll_spins(&mut self, spins: u32) {
        self.poll_spins = spins.max(1);
    }

    #[must_use]
    pub const fn request_stats(&self) -> (u64, u64, u64) {
        self.requests.stats()
    }

    #[must_use]
    pub const fn domain(&self) -> &IsolatedBlockDomain<MAX_WINS> {
        &self.domain
    }

    #[must_use]
    pub const fn is_ready(&self) -> bool {
        self.ready
    }

    fn write_desc(
        &mut self,
        idx: u16,
        addr: u64,
        len: u32,
        flags: u16,
        next: u16,
    ) -> Result<(), KernelErrorCode> {
        let mut raw = [0u8; 16];
        raw[0..8].copy_from_slice(&addr.to_le_bytes());
        raw[8..12].copy_from_slice(&len.to_le_bytes());
        raw[12..14].copy_from_slice(&flags.to_le_bytes());
        raw[14..16].copy_from_slice(&next.to_le_bytes());
        self.dma
            .write_bytes(DESC_TABLE_OFF + usize::from(idx) * 16, &raw)
    }

    fn execute_virtio_cmd(
        &mut self,
        cmd_type: u32,
        lba: u64,
        data_len: usize,
        is_write: bool,
        flush_fua: bool,
    ) -> Result<(), KernelErrorCode> {
        if !self.ready {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let sector_count = if data_len == 0 {
            1u32
        } else {
            (data_len / usize::from(self.geometry.sector_bytes as u16)) as u32
        };
        let iova = self.dma.iova_base();
        let data_iova = iova + (DATA_BUF_OFF as u64);

        // Enforce IsolatedBlockDomain DMA window & LBA bounds BEFORE touching hardware!
        if cmd_type != VIRTIO_BLK_T_FLUSH {
            let domain_req = DriverBlockIoReq {
                lba,
                block_count: sector_count,
                dma_iova: data_iova,
                len_bytes: data_len as u64,
                is_write,
                fua_flush: flush_fua,
            };
            let _ = self.domain.submit_block_io(&domain_req)?;
        }

        let slot = self
            .requests
            .create(lba, sector_count, data_iova, is_write, flush_fua)?;
        let _ = self.requests.transition(slot, IoRequestPhase::Validated)?;
        let _ = self.requests.transition(slot, IoRequestPhase::Queued)?;

        // Write 16-byte VirtioBlkReqHdr + sentinel status byte into authorized DMA page 0.
        let mut hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(&cmd_type.to_le_bytes());
        hdr[8..16].copy_from_slice(&lba.to_le_bytes());
        self.dma.write_bytes(REQ_HDR_OFF, &hdr)?;
        self.dma
            .write_bytes(REQ_STATUS_OFF, &[VIRTIO_BLK_S_SENTINEL])?;

        // Build descriptor chain using VT-d IOVAs.
        let hdr_iova = iova + (REQ_HDR_OFF as u64);
        let status_iova = iova + (REQ_STATUS_OFF as u64);
        if data_len > 0 {
            self.write_desc(0, hdr_iova, 16, VRING_DESC_F_NEXT, 1)?;
            let data_flags = VRING_DESC_F_NEXT | if is_write { 0 } else { VRING_DESC_F_WRITE };
            self.write_desc(1, data_iova, data_len as u32, data_flags, 2)?;
            self.write_desc(2, status_iova, 1, VRING_DESC_F_WRITE, 0)?;
        } else {
            self.write_desc(0, hdr_iova, 16, VRING_DESC_F_NEXT, 1)?;
            self.write_desc(1, status_iova, 1, VRING_DESC_F_WRITE, 0)?;
        }

        let ring_slot = usize::from(self.avail_idx & (VIRTQ_QUEUE_SIZE - 1));
        self.dma
            .write_bytes(AVAIL_RING_OFF + 4 + ring_slot * 2, &0u16.to_le_bytes())?;
        self.dma.fence_release();
        self.avail_idx = self.avail_idx.wrapping_add(1);
        self.dma
            .write_bytes(AVAIL_RING_OFF + 2, &self.avail_idx.to_le_bytes())?;
        self.dma.fence_release();

        let _ = self.requests.transition(slot, IoRequestPhase::Prepared)?;
        let _ = self.requests.transition(slot, IoRequestPhase::InFlight)?;
        self.mmio.write(self.notify_reg_off, MmioWidth::U16, 0)?;

        // Poll UsedRing with Acquire ordering & bounded timeout.
        let mut used_hdr = [0u8; 4];
        let mut completed = false;
        for _ in 0..self.poll_spins {
            self.dma.fence_acquire();
            self.dma.read_bytes(USED_RING_OFF, &mut used_hdr)?;
            let used_idx = read_u16_le(&used_hdr, 2);
            if used_idx != self.last_used_idx {
                self.last_used_idx = used_idx;
                completed = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !completed {
            let _ = self.requests.transition(slot, IoRequestPhase::TimedOut);
            let _ = self.quiesce_and_reset();
            return Err(KernelErrorCode::Overrun);
        }

        let mut st_byte = [VIRTIO_BLK_S_SENTINEL; 1];
        self.dma.read_bytes(REQ_STATUS_OFF, &mut st_byte)?;
        if st_byte[0] != VIRTIO_BLK_S_OK {
            let _ = self.requests.transition(slot, IoRequestPhase::Failed);
            let _ = self.quiesce_and_reset();
            return Err(KernelErrorCode::InternalCorruption);
        }
        self.requests.complete_hardware(slot)?;
        let _ = self.requests.reclaim_terminal(slot)?;
        Ok(())
    }

    /// Inspect `require_access_platform` policy flag (always true under active VT-d).
    #[must_use]
    pub const fn requires_access_platform(&self) -> bool {
        self.require_access_platform
    }

    /// Read ISR status register (clears legacy interrupt latch if asserted).
    pub fn read_isr_status(&self) -> Result<u8, KernelErrorCode> {
        Ok(self.mmio.read(self.layout.isr_off, MmioWidth::U8)? as u8)
    }
}

impl<M: MmioWindowPort, D: DmaRegionPort, const MAX_WINS: usize> BlockTransportPort
    for VirtioBlkModernTransport<M, D, MAX_WINS>
{
    fn geometry(&self) -> BlockGeometry {
        self.geometry
    }

    fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), KernelErrorCode> {
        let sec = self.geometry.sector_bytes as usize;
        if dst.is_empty() || !dst.len().is_multiple_of(sec) || dst.len() > MAX_XFER_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        self.execute_virtio_cmd(VIRTIO_BLK_T_IN, lba, dst.len(), false, false)?;
        self.dma.fence_acquire();
        self.dma.read_bytes(DATA_BUF_OFF, dst)
    }

    fn write_sectors(
        &mut self,
        lba: u64,
        src: &[u8],
        flush_fua: bool,
    ) -> Result<(), KernelErrorCode> {
        if self.geometry.read_only {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let sec = self.geometry.sector_bytes as usize;
        if src.is_empty() || !src.len().is_multiple_of(sec) || src.len() > MAX_XFER_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        self.dma.write_bytes(DATA_BUF_OFF, src)?;
        self.dma.fence_release();
        self.execute_virtio_cmd(VIRTIO_BLK_T_OUT, lba, src.len(), true, flush_fua)?;
        if flush_fua && self.geometry.supports_flush {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), KernelErrorCode> {
        if !self.geometry.supports_flush {
            return Ok(());
        }
        self.execute_virtio_cmd(VIRTIO_BLK_T_FLUSH, 0, 0, true, true)
    }

    fn quiesce_and_reset(&mut self) -> Result<(), KernelErrorCode> {
        // Strict §8.2 recovery: stop new requests -> reset hardware -> drain/recover request table.
        self.ready = false;
        let _ = self
            .mmio
            .write(self.layout.common_off + COMMON_DEV_STATUS, MmioWidth::U8, 0);
        for _ in 0..10_000 {
            if let Ok(0) = self
                .mmio
                .read(self.layout.common_off + COMMON_DEV_STATUS, MmioWidth::U8)
            {
                break;
            }
            core::hint::spin_loop();
        }
        let _ = self.requests.quiesce_and_recover_all();
        Ok(())
    }
}

// ── Consolidated Submodule: `block_domain` ─────────────────────────────────────
/// Zero-heap isolated CPL3 block driver domain enforcing IOMMU `DmaWindowTable<16>` bounds
/// and optional Ring 0 `DriverPassthroughGrant` epoch checks (`#![no_std]`, `#![forbid(unsafe_code)]`).
pub mod block_domain {
    use os_abi::arch_port::IommuDomainId;
    use os_abi::device_abi::DriverClassId;
    use os_abi::error::KernelErrorCode;
    use os_abi::passthrough_abi::{DmaWindowTable, DriverPassthroughGrant};

    /// Bounded block I/O submission request validated against IOMMU DMA grants.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct DriverBlockIoReq {
        pub lba: u64,
        pub block_count: u32,
        pub dma_iova: u64,
        pub len_bytes: u64,
        pub is_write: bool,
        pub fua_flush: bool,
    }

    impl DriverBlockIoReq {
        #[must_use]
        pub const fn empty() -> Self {
            Self {
                lba: 0,
                block_count: 0,
                dma_iova: 0,
                len_bytes: 0,
                is_write: false,
                fua_flush: false,
            }
        }
    }

    /// Zero-heap isolated CPL3 block driver domain backed by SoA `DmaWindowTable<MAX_WINS>`.
    #[derive(Debug, Clone)]
    pub struct IsolatedBlockDomain<const MAX_WINS: usize = 16> {
        class_id: DriverClassId,
        device_uid: u32,
        iommu_domain: IommuDomainId,
        block_size: u32,
        total_blocks: u64,
        dma_windows: DmaWindowTable<MAX_WINS>,
        passthrough_grant: Option<DriverPassthroughGrant>,
        submitted_ops: u64,
        flushed_ops: u64,
    }

    impl<const MAX_WINS: usize> IsolatedBlockDomain<MAX_WINS> {
        pub fn new(
            class_id: DriverClassId,
            device_uid: u32,
            iommu_domain: IommuDomainId,
            block_size: u32,
            total_blocks: u64,
        ) -> Result<Self, KernelErrorCode> {
            if !class_id.is_valid()
                || device_uid == 0
                || block_size < 512
                || !block_size.is_power_of_two()
                || total_blocks == 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(Self {
                class_id,
                device_uid,
                iommu_domain,
                block_size,
                total_blocks,
                dma_windows: DmaWindowTable::new(),
                passthrough_grant: None,
                submitted_ops: 0,
                flushed_ops: 0,
            })
        }

        #[inline(always)]
        #[must_use]
        pub const fn class_id(&self) -> DriverClassId {
            self.class_id
        }

        #[inline(always)]
        #[must_use]
        pub const fn device_uid(&self) -> u32 {
            self.device_uid
        }

        /// Update hardware block geometry once controller probe (e.g. NVMe Identify Namespace) completes.
        pub fn update_geometry(
            &mut self,
            block_size: u32,
            total_blocks: u64,
        ) -> Result<(), KernelErrorCode> {
            if block_size < 512 || !block_size.is_power_of_two() || total_blocks == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            self.block_size = block_size;
            self.total_blocks = total_blocks;
            Ok(())
        }

        #[inline(always)]
        #[must_use]
        pub const fn iommu_domain(&self) -> IommuDomainId {
            self.iommu_domain
        }

        #[inline(always)]
        #[must_use]
        pub const fn dma_window_count(&self) -> usize {
            self.dma_windows.live_count()
        }

        #[inline(always)]
        #[must_use]
        pub const fn stats(&self) -> (u64, u64) {
            (self.submitted_ops, self.flushed_ops)
        }

        #[inline(always)]
        #[must_use]
        pub const fn passthrough_grant(&self) -> Option<&DriverPassthroughGrant> {
            self.passthrough_grant.as_ref()
        }

        /// Attach a Ring 0 sealed `DriverPassthroughGrant` matching this block device & class.
        pub fn attach_passthrough_grant(
            &mut self,
            grant: DriverPassthroughGrant,
        ) -> Result<(), KernelErrorCode> {
            grant.validate()?;
            if grant.device_uid != self.device_uid || grant.class_id != self.class_id.0 {
                return Err(KernelErrorCode::OwnerMismatch);
            }
            self.passthrough_grant = Some(grant);
            Ok(())
        }

        /// Revoke any attached passthrough grant (fail-closed on fault/quarantine).
        pub fn revoke_passthrough(&mut self) {
            self.passthrough_grant = None;
        }

        pub fn grant_dma_window(
            &mut self,
            iova: u64,
            len_bytes: u64,
            writable: bool,
        ) -> Result<(), KernelErrorCode> {
            let _ = self.dma_windows.grant(iova, len_bytes, writable)?;
            Ok(())
        }

        pub fn revoke_dma_window(&mut self, iova: u64) -> Result<(), KernelErrorCode> {
            self.dma_windows.revoke(iova)
        }

        pub fn revoke_all_dma_windows(&mut self) {
            self.dma_windows.revoke_all();
        }

        /// Submit one block I/O strictly inside an authorized IOMMU DMA window; unmapped targets fail closed.
        #[inline]
        pub fn submit_block_io(&mut self, req: &DriverBlockIoReq) -> Result<u64, KernelErrorCode> {
            if req.block_count == 0 || req.len_bytes == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            let needed = u64::from(req.block_count)
                .checked_mul(u64::from(self.block_size))
                .ok_or(KernelErrorCode::InvalidField)?;
            if req.len_bytes < needed {
                return Err(KernelErrorCode::BufferTooSmall);
            }
            let end_lba = req
                .lba
                .checked_add(u64::from(req.block_count))
                .ok_or(KernelErrorCode::InvalidField)?;
            if end_lba > self.total_blocks {
                return Err(KernelErrorCode::InvalidField);
            }
            // Device writes into host RAM on a host READ (`!req.is_write`), requiring a writable DMA window.
            if !self
                .dma_windows
                .is_authorized(req.dma_iova, req.len_bytes, !req.is_write)
            {
                return Err(KernelErrorCode::PermissionDenied);
            }
            self.submitted_ops = self.submitted_ops.saturating_add(1);
            if req.fua_flush {
                self.flushed_ops = self.flushed_ops.saturating_add(1);
            }
            Ok(self.submitted_ops)
        }
    }
}

// ── Consolidated Submodule: `nvme_spec` ─────────────────────────────────────
/// NVM Express 1.4 / 2.0 PCIe Controller MMIO Register, Queue, and Command Constants
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
pub mod nvme_spec {
    /// PCIe Class/Subclass/Prog-IF identifying a standard NVMe controller (`0x01_08_02`).
    pub const NVME_PCI_CLASS_CODE: u32 = 0x0001_0802;

    /// Controller MMIO register offsets (BAR0).
    pub const NVME_REG_CAP: usize = 0x0000;
    pub const NVME_REG_VS: usize = 0x0008;
    pub const NVME_REG_INTMS: usize = 0x000C;
    pub const NVME_REG_INTMC: usize = 0x0010;
    pub const NVME_REG_CC: usize = 0x0014;
    pub const NVME_REG_CSTS: usize = 0x001C;
    pub const NVME_REG_AQA: usize = 0x0024;
    pub const NVME_REG_ASQ: usize = 0x0028;
    pub const NVME_REG_ACQ: usize = 0x0030;
    pub const NVME_REG_DBL_BASE: usize = 0x1000;

    /// Minimum BAR0 MMIO mapping length covering Admin + QID=1 doorbells (`16 KiB`).
    pub const NVME_MIN_BAR_BYTES: usize = 0x4000;

    /// Controller Configuration (`CC`) bits.
    pub const NVME_CC_EN: u32 = 1 << 0;
    pub const NVME_CC_CSS_NVM: u32 = 0 << 4;
    pub const NVME_CC_MPS_4K: u32 = 0 << 7;
    pub const NVME_CC_AMS_RR: u32 = 0 << 11;
    pub const NVME_CC_SHN_NONE: u32 = 0 << 14;
    /// I/O Submission Queue Entry Size = `2^6 = 64 B`.
    pub const NVME_CC_IOSQES_64B: u32 = 6 << 16;
    /// I/O Completion Queue Entry Size = `2^4 = 16 B`.
    pub const NVME_CC_IOCQES_16B: u32 = 4 << 20;

    /// Controller Status (`CSTS`) bits.
    pub const NVME_CSTS_RDY: u32 = 1 << 0;
    pub const NVME_CSTS_CFS: u32 = 1 << 1;

    /// Admin Command Opcodes.
    pub const NVME_ADMIN_CREATE_IOSQ: u8 = 0x01;
    pub const NVME_ADMIN_CREATE_IOCQ: u8 = 0x05;
    pub const NVME_ADMIN_IDENTIFY: u8 = 0x06;

    /// Identify `CNS` values.
    pub const NVME_IDENTIFY_CNS_NS: u32 = 0x00;

    /// NVM Command Set Opcodes.
    pub const NVME_NVM_FLUSH: u8 = 0x00;
    pub const NVME_NVM_WRITE: u8 = 0x01;
    pub const NVME_NVM_READ: u8 = 0x02;

    /// NVM Write `CDW12` Force Unit Access (`FUA`) bit.
    pub const NVME_NVM_CDW12_FUA: u32 = 1 << 30;

    /// Bounded Admin / I/O queue depth (16 entries each; fits inside one 4 KiB page per queue).
    pub const NVME_QUEUE_DEPTH: u16 = 16;
    pub const NVME_SQE_BYTES: usize = 64;
    pub const NVME_CQE_BYTES: usize = 16;

    /// Contiguous 5-page (20 KiB) VT-d IOVA-aligned DMA layout (`ASQ`, `ACQ`, `IOSQ`, `IOCQ`, `DATA`).
    pub const NVME_ASQ_OFF: usize = 0x0000;
    pub const NVME_ACQ_OFF: usize = 0x1000;
    pub const NVME_IOSQ_OFF: usize = 0x2000;
    pub const NVME_IOCQ_OFF: usize = 0x3000;
    pub const NVME_DATA_OFF: usize = 0x4000;
    pub const NVME_MIN_DMA_BYTES: usize = 5 * 4096;

    /// Default bounded poll spin budget for controller ready & command completion.
    pub const NVME_DEFAULT_POLL_SPINS: u32 = 5_000_000;

    /// Compute doorbell byte offset for queue `qid` (`is_cq = false` -> SQ tail, `true` -> CQ head).
    #[inline]
    #[must_use]
    pub const fn nvme_doorbell_off(qid: u16, is_cq: bool, dstrd: u8) -> usize {
        let stride = 4usize << (dstrd & 0xF);
        let idx = (qid as usize) * 2 + if is_cq { 1 } else { 0 };
        NVME_REG_DBL_BASE + idx * stride
    }

    /// Encode a 64-byte NVMe Submission Queue Entry (`SQE`) into little-endian bytes.
    #[inline]
    #[must_use]
    pub const fn encode_nvme_sqe(
        opcode: u8,
        cid: u16,
        nsid: u32,
        prp1: u64,
        cdw10: u32,
        cdw11: u32,
        cdw12: u32,
    ) -> [u8; NVME_SQE_BYTES] {
        let mut raw = [0u8; NVME_SQE_BYTES];
        let cdw0 = (opcode as u32) | ((cid as u32) << 16);
        let b0 = cdw0.to_le_bytes();
        let b1 = nsid.to_le_bytes();
        let b6 = prp1.to_le_bytes();
        let b10 = cdw10.to_le_bytes();
        let b11 = cdw11.to_le_bytes();
        let b12 = cdw12.to_le_bytes();
        raw[0] = b0[0];
        raw[1] = b0[1];
        raw[2] = b0[2];
        raw[3] = b0[3];
        raw[4] = b1[0];
        raw[5] = b1[1];
        raw[6] = b1[2];
        raw[7] = b1[3];
        raw[24] = b6[0];
        raw[25] = b6[1];
        raw[26] = b6[2];
        raw[27] = b6[3];
        raw[28] = b6[4];
        raw[29] = b6[5];
        raw[30] = b6[6];
        raw[31] = b6[7];
        raw[40] = b10[0];
        raw[41] = b10[1];
        raw[42] = b10[2];
        raw[43] = b10[3];
        raw[44] = b11[0];
        raw[45] = b11[1];
        raw[46] = b11[2];
        raw[47] = b11[3];
        raw[48] = b12[0];
        raw[49] = b12[1];
        raw[50] = b12[2];
        raw[51] = b12[3];
        raw
    }
}
