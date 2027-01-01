//! NVM Express 1.4 / 2.0 PCIe MMIO Block Driver (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Strictly enforces:
//! - Contiguous 5-page (`20 KiB`) 4 KiB-aligned VT-d IOVA DMA allocation (`ASQ`, `ACQ`, `IOSQ`,
//!   `IOCQ`, `DATA`) validated through `IsolatedBlockDomain` (`DmaWindowTable`).
//! - Single-completer 12-state `IoRequestTable` lifecycle (`SYSTEM_ARCHITECTURE.md §6.2`).
//! - Bounded polling on controller readiness (`CSTS.RDY`) and CQE phase-tag inversion, with
//!   fail-closed `quiesce_and_reset()` (`CC.EN = 0`) on timeout, `CSTS.CFS`, or non-zero status.

use os_abi::block_abi::{
    BlockGeometry, BlockTransportPort, DmaRegionPort, IoRequestPhase, MmioWidth, MmioWindowPort,
};
use os_abi::codec::{read_u16_le, read_u32_le, read_u64_le};
use os_abi::error::KernelErrorCode;

use crate::block_domain::{DriverBlockIoReq, IsolatedBlockDomain};
use crate::io_request::IoRequestTable;
use crate::nvme_spec::*;

/// Compact ring cursor for one NVMe submission/completion queue pair (`depth = 16`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct NvmeQueueState {
    pub(crate) qid: u16,
    pub(crate) sq_off: usize,
    pub(crate) cq_off: usize,
    pub(crate) sq_tail: u16,
    pub(crate) cq_head: u16,
    pub(crate) cq_phase: bool,
    pub(crate) next_cid: u16,
}

impl NvmeQueueState {
    const fn new(qid: u16, sq_off: usize, cq_off: usize) -> Self {
        Self {
            qid,
            sq_off,
            cq_off,
            sq_tail: 0,
            cq_head: 0,
            cq_phase: true,
            next_cid: 1,
        }
    }
}

/// Compact parameter bundle for one NVMe Admin/NVM SQE submission.
#[derive(Clone, Copy)]
struct NvmeCmdSpec {
    opcode: u8,
    nsid: u32,
    prp1: u64,
    cdw10: u32,
    cdw11: u32,
    cdw12: u32,
}

impl NvmeCmdSpec {
    const fn new(opcode: u8, nsid: u32, prp1: u64, cdw10: u32, cdw11: u32, cdw12: u32) -> Self {
        Self {
            opcode,
            nsid,
            prp1,
            cdw10,
            cdw11,
            cdw12,
        }
    }
}

/// Zero-unsafe PCIe NVMe 1.4 / 2.0 block transport enforcing IOMMU IOVA + `IoRequestTable`.
pub struct NvmePciTransport<M: MmioWindowPort, D: DmaRegionPort, const MAX_WINS: usize = 16> {
    pub(crate) mmio: M,
    pub(crate) dma: D,
    pub(crate) domain: IsolatedBlockDomain<MAX_WINS>,
    pub(crate) requests: IoRequestTable<8>,
    pub(crate) async_inflight: [(u16, u8); 8],
    pub(crate) async_inflight_count: u8,
    pub(crate) geometry: BlockGeometry,
    pub(crate) dstrd: u8,
    admin_q: NvmeQueueState,
    pub(crate) io_q: NvmeQueueState,
    pub(crate) poll_spins: u32,
    pub(crate) ready: bool,
}

impl<M: MmioWindowPort, D: DmaRegionPort, const MAX_WINS: usize> NvmePciTransport<M, D, MAX_WINS> {
    /// Bring up an NVMe PCIe controller using VT-d IOVAs:
    /// 1. Disable controller (`CC.EN = 0`) and wait `CSTS.RDY == 0`.
    /// 2. Configure Admin SQ/CQ (`AQA`, `ASQ`, `ACQ`) and enable (`CC.EN = 1`, 64B SQE / 16B CQE).
    /// 3. Issue Admin `Identify Namespace 1` (`CNS = 0`, `NSID = 1`) to discover exact geometry.
    /// 4. Issue Admin `Create I/O CQ` (`QID = 1`) + `Create I/O SQ` (`QID = 1`).
    #[inline(never)]
    pub fn init(
        mmio: M,
        mut dma: D,
        mut domain: IsolatedBlockDomain<MAX_WINS>,
    ) -> Result<Self, KernelErrorCode> {
        if mmio.len() < NVME_MIN_BAR_BYTES
            || dma.len() < NVME_MIN_DMA_BYTES
            || !os_abi::constants::is_page_aligned(dma.iova_base())
        {
            return Err(KernelErrorCode::InvalidField);
        }

        let cap = mmio.read(NVME_REG_CAP, MmioWidth::U64)?;
        if cap == 0 || cap == u64::MAX {
            return Err(KernelErrorCode::Unsupported);
        }
        let dstrd = ((cap >> 32) & 0xF) as u8;
        let mqes = (cap & 0xFFFF) as u16;
        if usize::from(mqes) + 1 < usize::from(NVME_QUEUE_DEPTH) {
            return Err(KernelErrorCode::Unsupported);
        }

        // Verify doorbells for QID=0 and QID=1 fit inside the mapped BAR0 MMIO window.
        if nvme_doorbell_off(1, true, dstrd) + 4 > mmio.len() {
            return Err(KernelErrorCode::InvalidLength);
        }

        // 1. Disable controller and wait for CSTS.RDY == 0.
        mmio.write(NVME_REG_CC, MmioWidth::U32, 0)?;
        wait_csts_ready(&mmio, false, NVME_DEFAULT_POLL_SPINS)?;

        // Zero all 5 DMA pages (ASQ, ACQ, IOSQ, IOCQ, DATA) before exposing them to controller DMA.
        let zeros = [0u8; 256];
        let mut off = 0usize;
        while off < NVME_MIN_DMA_BYTES {
            dma.write_bytes(off, &zeros)?;
            off += zeros.len();
        }
        dma.fence_release();

        // 2. Program AQA (16-entry ASQ & ACQ -> 0-based count 15), ASQ, ACQ, and enable CC.
        let iova = dma.iova_base();
        let aqa = (u64::from(NVME_QUEUE_DEPTH - 1) << 16) | u64::from(NVME_QUEUE_DEPTH - 1);
        mmio.write(NVME_REG_AQA, MmioWidth::U32, aqa)?;
        mmio.write(NVME_REG_ASQ, MmioWidth::U64, iova + NVME_ASQ_OFF as u64)?;
        mmio.write(NVME_REG_ACQ, MmioWidth::U64, iova + NVME_ACQ_OFF as u64)?;
        mmio.write(NVME_REG_INTMS, MmioWidth::U32, u64::from(u32::MAX))?;

        let cc = NVME_CC_EN
            | NVME_CC_CSS_NVM
            | NVME_CC_MPS_4K
            | NVME_CC_AMS_RR
            | NVME_CC_SHN_NONE
            | NVME_CC_IOSQES_64B
            | NVME_CC_IOCQES_16B;
        mmio.write(NVME_REG_CC, MmioWidth::U32, u64::from(cc))?;
        wait_csts_ready(&mmio, true, NVME_DEFAULT_POLL_SPINS)?;

        let mut admin_q = NvmeQueueState::new(0, NVME_ASQ_OFF, NVME_ACQ_OFF);
        let io_q = NvmeQueueState::new(1, NVME_IOSQ_OFF, NVME_IOCQ_OFF);

        // 3. Identify Namespace 1 (CNS=0, NSID=1) -> exact NSZE + LBA sector size.
        let data_iova = iova + NVME_DATA_OFF as u64;
        submit_and_poll(
            &mmio,
            &mut dma,
            &mut admin_q,
            dstrd,
            NVME_DEFAULT_POLL_SPINS,
            NvmeCmdSpec::new(
                NVME_ADMIN_IDENTIFY,
                1,
                data_iova,
                NVME_IDENTIFY_CNS_NS,
                0,
                0,
            ),
        )?;
        let mut id_hdr = [0u8; 256];
        dma.read_bytes(NVME_DATA_OFF, &mut id_hdr)?;
        let nsze = read_u64_le(&id_hdr, 0);
        let lbaf_off = 128 + usize::from(id_hdr[26] & 0x0F) * 4;
        let lbaf = if lbaf_off + 4 <= id_hdr.len() {
            read_u32_le(&id_hdr, lbaf_off)
        } else {
            0
        };
        let lbads = ((lbaf >> 16) & 0xFF) as u32;
        let sector_bytes = if (9..=12).contains(&lbads) {
            1u32 << lbads
        } else {
            512
        };
        let total_sectors = nsze.max(1);
        domain.update_geometry(sector_bytes, total_sectors)?;

        // 4. Create I/O CQ (QID=1) + I/O SQ (QID=1, CQID=1), both PC=1.
        let q_cdw10 = (u32::from(NVME_QUEUE_DEPTH - 1) << 16) | 1;
        submit_and_poll(
            &mmio,
            &mut dma,
            &mut admin_q,
            dstrd,
            NVME_DEFAULT_POLL_SPINS,
            NvmeCmdSpec::new(
                NVME_ADMIN_CREATE_IOCQ,
                0,
                iova + NVME_IOCQ_OFF as u64,
                q_cdw10,
                1,
                0,
            ),
        )?;
        submit_and_poll(
            &mmio,
            &mut dma,
            &mut admin_q,
            dstrd,
            NVME_DEFAULT_POLL_SPINS,
            NvmeCmdSpec::new(
                NVME_ADMIN_CREATE_IOSQ,
                0,
                iova + NVME_IOSQ_OFF as u64,
                q_cdw10,
                (1 << 16) | 1,
                0,
            ),
        )?;

        let geometry = BlockGeometry {
            sector_bytes,
            total_sectors,
            read_only: false,
            supports_flush: true,
        };

        Ok(Self {
            mmio,
            dma,
            domain,
            requests: IoRequestTable::new(),
            async_inflight: [(0, 0); 8],
            async_inflight_count: 0,
            geometry,
            dstrd,
            admin_q,
            io_q,
            poll_spins: NVME_DEFAULT_POLL_SPINS,
            ready: true,
        })
    }

    pub fn set_poll_spins(&mut self, spins: u32) {
        self.poll_spins = spins.max(1);
    }

    #[must_use]
    pub const fn dstrd(&self) -> u8 {
        self.dstrd
    }

    #[must_use]
    pub const fn in_flight_async(&self) -> u8 {
        self.async_inflight_count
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

    #[inline(never)]
    fn execute_nvm_io(
        &mut self,
        opcode: u8,
        lba: u64,
        data_len: usize,
        is_write: bool,
        fua: bool,
    ) -> Result<(), KernelErrorCode> {
        if !self.ready {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if self.async_inflight_count > 0 {
            return Err(KernelErrorCode::Busy);
        }
        let sec_sz = usize::from(self.geometry.sector_bytes as u16);
        let sector_count = if data_len == 0 {
            1u32
        } else {
            (data_len / sec_sz) as u32
        };
        let data_iova = self.dma.iova_base() + NVME_DATA_OFF as u64;

        if opcode != NVME_NVM_FLUSH {
            let domain_req = DriverBlockIoReq {
                lba,
                block_count: sector_count,
                dma_iova: data_iova,
                len_bytes: data_len as u64,
                is_write,
                fua_flush: fua,
            };
            let _ = self.domain.submit_block_io(&domain_req)?;
        }

        let slot = self
            .requests
            .create(lba, sector_count, data_iova, is_write, fua)?;
        let _ = self.requests.transition(slot, IoRequestPhase::Validated)?;
        let _ = self.requests.transition(slot, IoRequestPhase::Queued)?;
        let _ = self.requests.transition(slot, IoRequestPhase::Prepared)?;
        let _ = self.requests.transition(slot, IoRequestPhase::InFlight)?;

        let (prp1, cdw10, cdw11, cdw12) = if opcode == NVME_NVM_FLUSH {
            (0u64, 0u32, 0u32, 0u32)
        } else {
            let nlb = sector_count.saturating_sub(1);
            let fua_bit = if is_write && fua {
                NVME_NVM_CDW12_FUA
            } else {
                0
            };
            (data_iova, lba as u32, (lba >> 32) as u32, nlb | fua_bit)
        };

        let res = submit_and_poll(
            &self.mmio,
            &mut self.dma,
            &mut self.io_q,
            self.dstrd,
            self.poll_spins,
            NvmeCmdSpec::new(opcode, 1, prp1, cdw10, cdw11, cdw12),
        );
        match res {
            Ok(()) => {
                self.requests.complete_hardware(slot)?;
                let _ = self.requests.reclaim_terminal(slot)?;
                Ok(())
            }
            Err(e) => {
                let next_phase = if e == KernelErrorCode::Overrun {
                    IoRequestPhase::TimedOut
                } else {
                    IoRequestPhase::Failed
                };
                let _ = self.requests.transition(slot, next_phase);
                let _ = self.quiesce_and_reset();
                Err(e)
            }
        }
    }
}

#[inline(never)]
fn wait_csts_ready<M: MmioWindowPort>(
    mmio: &M,
    expect_ready: bool,
    poll_spins: u32,
) -> Result<(), KernelErrorCode> {
    for _ in 0..poll_spins {
        let csts = mmio.read(NVME_REG_CSTS, MmioWidth::U32)? as u32;
        if (csts & NVME_CSTS_CFS) != 0 {
            return Err(KernelErrorCode::InternalCorruption);
        }
        if ((csts & NVME_CSTS_RDY) != 0) == expect_ready {
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err(KernelErrorCode::Overrun)
}

#[inline(never)]
fn submit_and_poll<M: MmioWindowPort, D: DmaRegionPort>(
    mmio: &M,
    dma: &mut D,
    q: &mut NvmeQueueState,
    dstrd: u8,
    poll_spins: u32,
    cmd: NvmeCmdSpec,
) -> Result<(), KernelErrorCode> {
    let cid = q.next_cid;
    q.next_cid = q.next_cid.wrapping_add(1).max(1);
    let sqe = encode_nvme_sqe(
        cmd.opcode, cid, cmd.nsid, cmd.prp1, cmd.cdw10, cmd.cdw11, cmd.cdw12,
    );
    let sq_entry_off = q.sq_off + usize::from(q.sq_tail) * NVME_SQE_BYTES;
    dma.write_bytes(sq_entry_off, &sqe)?;
    dma.fence_release();

    q.sq_tail = (q.sq_tail + 1) & (NVME_QUEUE_DEPTH - 1);
    mmio.write(
        nvme_doorbell_off(q.qid, false, dstrd),
        MmioWidth::U32,
        u64::from(q.sq_tail),
    )?;

    let cq_entry_off = q.cq_off + usize::from(q.cq_head) * NVME_CQE_BYTES;
    let mut cqe = [0u8; NVME_CQE_BYTES];
    let mut completed = false;
    for _ in 0..poll_spins {
        dma.fence_acquire();
        dma.read_bytes(cq_entry_off, &mut cqe)?;
        let status_word = read_u16_le(&cqe, 14);
        let phase = (status_word & 1) != 0;
        if phase == q.cq_phase {
            completed = true;
            break;
        }
        core::hint::spin_loop();
    }
    if !completed {
        return Err(KernelErrorCode::Overrun);
    }

    let cqe_cid = read_u16_le(&cqe, 12);
    let status_code = read_u16_le(&cqe, 14) >> 1;

    q.cq_head += 1;
    if q.cq_head >= NVME_QUEUE_DEPTH {
        q.cq_head = 0;
        q.cq_phase = !q.cq_phase;
    }
    mmio.write(
        nvme_doorbell_off(q.qid, true, dstrd),
        MmioWidth::U32,
        u64::from(q.cq_head),
    )?;

    if cqe_cid != cid || status_code != 0 {
        return Err(KernelErrorCode::InternalCorruption);
    }
    Ok(())
}

impl<M: MmioWindowPort, D: DmaRegionPort, const MAX_WINS: usize> BlockTransportPort
    for NvmePciTransport<M, D, MAX_WINS>
{
    fn geometry(&self) -> BlockGeometry {
        self.geometry
    }

    fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), KernelErrorCode> {
        let sec_sz = usize::from(self.geometry.sector_bytes as u16);
        if dst.is_empty() || dst.len() > 4096 || !dst.len().is_multiple_of(sec_sz) {
            return Err(KernelErrorCode::InvalidLength);
        }
        self.execute_nvm_io(NVME_NVM_READ, lba, dst.len(), false, false)?;
        self.dma.read_bytes(NVME_DATA_OFF, dst)
    }

    fn write_sectors(&mut self, lba: u64, src: &[u8], fua: bool) -> Result<(), KernelErrorCode> {
        if !self.ready {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if self.async_inflight_count > 0 {
            return Err(KernelErrorCode::Busy);
        }
        let sec_sz = usize::from(self.geometry.sector_bytes as u16);
        if src.is_empty() || src.len() > 4096 || !src.len().is_multiple_of(sec_sz) {
            return Err(KernelErrorCode::InvalidLength);
        }
        self.dma.write_bytes(NVME_DATA_OFF, src)?;
        self.dma.fence_release();
        self.execute_nvm_io(NVME_NVM_WRITE, lba, src.len(), true, fua)
    }

    fn flush(&mut self) -> Result<(), KernelErrorCode> {
        self.execute_nvm_io(NVME_NVM_FLUSH, 0, 0, false, true)
    }

    fn quiesce_and_reset(&mut self) -> Result<(), KernelErrorCode> {
        self.ready = false;
        self.async_inflight = [(0, 0); 8];
        self.async_inflight_count = 0;
        let _ = self.requests.quiesce_and_recover_all();
        let _ = self.mmio.write(NVME_REG_CC, MmioWidth::U32, 0);
        let _ = wait_csts_ready(&self.mmio, false, self.poll_spins.min(100_000));
        self.admin_q = NvmeQueueState::new(0, NVME_ASQ_OFF, NVME_ACQ_OFF);
        self.io_q = NvmeQueueState::new(1, NVME_IOSQ_OFF, NVME_IOCQ_OFF);
        let zeros = [0u8; 256];
        let mut off = 0usize;
        while off < NVME_MIN_DMA_BYTES {
            let _ = self.dma.write_bytes(off, &zeros);
            off += zeros.len();
        }
        self.dma.fence_release();
        Ok(())
    }
}
