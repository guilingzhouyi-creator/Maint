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
