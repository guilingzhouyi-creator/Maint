//! Multi-QD asynchronous NVMe submission & batched out-of-order completion pipeline
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use os_abi::block_abi::{
    BlockTransportPort, DmaRegionPort, IoRequestPhase, MmioWidth, MmioWindowPort,
};
use os_abi::codec::read_u16_le;
use os_abi::error::KernelErrorCode;

use crate::block_domain::DriverBlockIoReq;
use crate::nvme::NvmePciTransport;
use crate::nvme_spec::*;

impl<M: MmioWindowPort, D: DmaRegionPort, const MAX_WINS: usize> NvmePciTransport<M, D, MAX_WINS> {
    /// Submit an asynchronous NVM Read/Write/Flush SQE into the 8-deep I/O pipeline using
    /// hardware `CAP.DSTRD` doorbell stride, returning its `IoRequestTable` slot handle.
    #[inline(never)]
    pub fn submit_async_io(
        &mut self,
        opcode: u8,
        lba: u64,
        sector_count: u32,
        dma_data_off: usize,
        is_write: bool,
        fua: bool,
    ) -> Result<u8, KernelErrorCode> {
        if !self.ready {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if !matches!(
            (opcode, is_write),
            (NVME_NVM_READ, false) | (NVME_NVM_WRITE, true) | (NVME_NVM_FLUSH, _)
        ) {
            return Err(KernelErrorCode::InvalidField);
        }
        if usize::from(self.async_inflight_count) >= self.async_inflight.len() {
            return Err(KernelErrorCode::BackpressureFull);
        }
        let sec_sz = usize::from(self.geometry.sector_bytes as u16);
        let data_len = if opcode == NVME_NVM_FLUSH {
            0usize
        } else {
            let len = (sector_count as usize)
                .checked_mul(sec_sz)
                .ok_or(KernelErrorCode::InvalidLength)?;
            // NVMe §4.4 PRP1 must be DWORD-aligned and fit in one 4 KiB page (`PRP2 == 0`).
            if len == 0
                || len > 4096
                || (dma_data_off & 3) != 0
                || (dma_data_off & 0xFFF) + len > 4096
                || dma_data_off < NVME_DATA_OFF
                || dma_data_off
                    .checked_add(len)
                    .is_none_or(|e| e > self.dma.len())
            {
                return Err(KernelErrorCode::InvalidLength);
            }
            len
        };
        let data_iova = if opcode == NVME_NVM_FLUSH {
            self.dma.iova_base() + NVME_DATA_OFF as u64
        } else {
            self.dma.iova_base() + dma_data_off as u64
        };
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

        // Allocate an NVMe §4.6 unique in-flight Command Identifier (skipping any live CID).
        let mut cid = self.io_q.next_cid.max(1);
        let mut unique = false;
        for _ in 0..=self.async_inflight.len() {
            if !self.async_inflight.iter().any(|e| e.0 == cid) {
                unique = true;
                break;
            }
            cid = cid.wrapping_add(1).max(1);
        }
        if !unique {
            return Err(KernelErrorCode::BackpressureFull);
        }

        let slot = self
            .requests
            .create(lba, sector_count.max(1), data_iova, is_write, fua)?;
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
        let sqe = encode_nvme_sqe(opcode, cid, 1, prp1, cdw10, cdw11, cdw12);
        let sq_entry_off = self.io_q.sq_off + usize::from(self.io_q.sq_tail) * NVME_SQE_BYTES;
        if let Err(e) = self.dma.write_bytes(sq_entry_off, &sqe) {
            let _ = self.requests.transition(slot, IoRequestPhase::Failed);
            let _ = self.quiesce_and_reset();
            return Err(e);
        }
        self.dma.fence_release();
        let next_tail = (self.io_q.sq_tail + 1) & (NVME_QUEUE_DEPTH - 1);
        if let Err(e) = self.mmio.write(
            nvme_doorbell_off(self.io_q.qid, false, self.dstrd),
            MmioWidth::U32,
            u64::from(next_tail),
        ) {
            let _ = self.requests.transition(slot, IoRequestPhase::Failed);
            let _ = self.quiesce_and_reset();
            return Err(e);
        }
        self.io_q.sq_tail = next_tail;
        self.io_q.next_cid = cid.wrapping_add(1).max(1);
        for entry in &mut self.async_inflight {
            if entry.0 == 0 {
                let slot_u8 = slot as u8;
                *entry = (cid, slot_u8);
                self.async_inflight_count = self.async_inflight_count.saturating_add(1);
                return Ok(slot_u8);
            }
        }
        let _ = self.quiesce_and_reset();
        Err(KernelErrorCode::BackpressureFull)
    }

    /// Drain all ready NVMe I/O completion entries (supporting out-of-order CID completion) with
    /// a single batched CQ head doorbell write; fails closed with `quiesce_and_reset` on error.
    #[inline(never)]
    pub fn poll_async_completions(
        &mut self,
        out: &mut [(u8, Result<(), KernelErrorCode>)],
    ) -> Result<usize, KernelErrorCode> {
        if !self.ready {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let mut drained = 0usize;
        let mut cqe = [0u8; NVME_CQE_BYTES];
        while drained < out.len() && self.async_inflight_count > 0 {
            self.dma.fence_acquire();
            let cq_entry_off = self.io_q.cq_off + usize::from(self.io_q.cq_head) * NVME_CQE_BYTES;
            if let Err(e) = self.dma.read_bytes(cq_entry_off, &mut cqe) {
                let _ = self.quiesce_and_reset();
                return Err(e);
            }
            let status_word = read_u16_le(&cqe, 14);
            if ((status_word & 1) != 0) != self.io_q.cq_phase {
                break;
            }
            let cqe_cid = read_u16_le(&cqe, 12);
            let status_code = status_word >> 1;
            self.io_q.cq_head += 1;
            if self.io_q.cq_head >= NVME_QUEUE_DEPTH {
                self.io_q.cq_head = 0;
                self.io_q.cq_phase = !self.io_q.cq_phase;
            }
            let Some(found) = self
                .async_inflight
                .iter_mut()
                .find(|e| e.0 != 0 && e.0 == cqe_cid)
            else {
                let _ = self.quiesce_and_reset();
                return Err(KernelErrorCode::InternalCorruption);
            };
            let slot = found.1;
            *found = (0, 0);
            self.async_inflight_count = self.async_inflight_count.saturating_sub(1);
            let slot_idx = usize::from(slot);
            let res = if status_code == 0 {
                if let Err(e) = self
                    .requests
                    .complete_hardware(slot_idx)
                    .and_then(|()| self.requests.reclaim_terminal(slot_idx).map(|_| ()))
                {
                    let _ = self.quiesce_and_reset();
                    return Err(e);
                }
                Ok(())
            } else {
                let _ = self.requests.transition(slot_idx, IoRequestPhase::Failed);
                Err(KernelErrorCode::InternalCorruption)
            };
            out[drained] = (slot, res);
            drained += 1;
        }
        if drained > 0 {
            let db_res = self.mmio.write(
                nvme_doorbell_off(self.io_q.qid, true, self.dstrd),
                MmioWidth::U32,
                u64::from(self.io_q.cq_head),
            );
            let had_err = out[..drained].iter().any(|(_, r)| r.is_err());
            if db_res.is_err() || had_err {
                let _ = self.quiesce_and_reset();
            }
            db_res?;
        }
        Ok(drained)
    }

    /// Execute a multi-sector (`1..=8` sectors, `<= 4096 B`) NVMe read or write by pipelining
    /// concurrent async sector SQEs across `NVME_DATA_OFF` and draining out-of-order completions
    /// with bounded spin timeout; fails closed via `quiesce_and_reset` on any timeout or error.
    #[inline(never)]
    pub fn transfer_sectors_pipelined(
        &mut self,
        lba: u64,
        buf: &mut [u8],
        is_write: bool,
        fua: bool,
    ) -> Result<(), KernelErrorCode> {
        if !self.ready || (is_write && self.geometry.read_only) {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if self.async_inflight_count > 0 {
            return Err(KernelErrorCode::Busy);
        }
        let sec_sz = usize::from(self.geometry.sector_bytes as u16).max(512);
        if buf.is_empty() || buf.len() > 4096 || !buf.len().is_multiple_of(sec_sz) {
            return Err(KernelErrorCode::InvalidLength);
        }
        let n_sec = buf.len() / sec_sz;
        if n_sec > self.async_inflight.len() {
            return Err(KernelErrorCode::InvalidLength);
        }
        let end_lba = lba
            .checked_add(n_sec as u64)
            .ok_or(KernelErrorCode::Overrun)?;
        if end_lba > self.geometry.total_sectors {
            return Err(KernelErrorCode::Overrun);
        }
        if is_write {
            self.dma.write_bytes(NVME_DATA_OFF, buf)?;
        }
        let opcode = if is_write {
            NVME_NVM_WRITE
        } else {
            NVME_NVM_READ
        };
        let mut submitted = 0usize;
        for s in 0..n_sec {
            let Some(sec_lba) = lba.checked_add(s as u64) else {
                let _ = self.quiesce_and_reset();
                return Err(KernelErrorCode::Overrun);
            };
            if let Err(e) = self.submit_async_io(
                opcode,
                sec_lba,
                1,
                NVME_DATA_OFF + s * sec_sz,
                is_write,
                fua,
            ) {
                if submitted > 0 {
                    let _ = self.quiesce_and_reset();
                }
                return Err(e);
            }
            submitted += 1;
        }
        let mut done = 0usize;
        let mut cqe_buf = [(0u8, Ok(())); 8];
        let mut spins = self.poll_spins.max(1);
        while done < submitted {
            let n = self.poll_async_completions(&mut cqe_buf[..(submitted - done)])?;
            if n > 0 {
                for &(_, r) in cqe_buf.iter().take(n) {
                    if let Err(e) = r {
                        let _ = self.quiesce_and_reset();
                        return Err(e);
                    }
                }
                done += n;
            } else {
                spins -= 1;
                if spins == 0 {
                    let _ = self.quiesce_and_reset();
                    return Err(KernelErrorCode::Overrun);
                }
                core::hint::spin_loop();
            }
        }
        if !is_write {
            self.dma.read_bytes(NVME_DATA_OFF, buf)?;
        }
        Ok(())
    }
}
