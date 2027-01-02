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

// ── Consolidated Submodule: `io_request` ─────────────────────────────────────
/// Fixed-capacity single-completer `IoRequest` table (`SYSTEM_ARCHITECTURE.md §6.2`).
/// `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, driven strictly by `os_abi::IO_REQUEST_FSM`.
pub mod io_request {
    use os_abi::bitset_pool::valid_mask_u64;
    use os_abi::block_abi::{IO_REQUEST_FSM, IoRequestPhase};
    use os_abi::error::KernelErrorCode;

    /// One bounded block I/O request lifecycle slot with single-completer accounting.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct IoRequestSlot {
        pub active: bool,
        pub req_id: u32,
        pub lba: u64,
        pub sector_count: u32,
        pub dma_iova: u64,
        pub is_write: bool,
        pub flush_fua: bool,
        pub phase: IoRequestPhase,
        pub completed_once: bool,
    }

    impl IoRequestSlot {
        const fn empty() -> Self {
            Self {
                active: false,
                req_id: 0,
                lba: 0,
                sector_count: 0,
                dma_iova: 0,
                is_write: false,
                flush_fua: false,
                phase: IoRequestPhase::Created,
                completed_once: false,
            }
        }
    }

    /// Fixed-capacity `IoRequest` state-machine table (`1 <= Q <= 64`, O(1) bitmask alloc, 0 heap).
    #[derive(Debug, Clone)]
    pub struct IoRequestTable<const Q: usize = 32> {
        active_mask: u64,
        slots: [IoRequestSlot; Q],
        next_req_id: u32,
        completed_total: u64,
        cancelled_total: u64,
        recovered_total: u64,
    }

    impl<const Q: usize> Default for IoRequestTable<Q> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const Q: usize> IoRequestTable<Q> {
        #[must_use]
        pub const fn new() -> Self {
            assert!(Q > 0 && Q <= 64);
            Self {
                active_mask: 0,
                slots: [const { IoRequestSlot::empty() }; Q],
                next_req_id: 1,
                completed_total: 0,
                cancelled_total: 0,
                recovered_total: 0,
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn active_count(&self) -> usize {
            self.active_mask.count_ones() as usize
        }

        #[must_use]
        pub const fn stats(&self) -> (u64, u64, u64) {
            (
                self.completed_total,
                self.cancelled_total,
                self.recovered_total,
            )
        }

        #[must_use]
        pub fn slot(&self, idx: usize) -> Option<&IoRequestSlot> {
            self.slots.get(idx).filter(|s| s.active)
        }

        /// Allocate a new request slot in `IoRequestPhase::Created` (`O(1)` `tzcnt` alloc).
        pub fn create(
            &mut self,
            lba: u64,
            sector_count: u32,
            dma_iova: u64,
            is_write: bool,
            flush_fua: bool,
        ) -> Result<usize, KernelErrorCode> {
            let free = (!self.active_mask) & valid_mask_u64(Q);
            if free == 0 {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let idx = free.trailing_zeros() as usize;
            let req_id = self.next_req_id;
            self.next_req_id = self.next_req_id.wrapping_add(1).max(1);
            self.active_mask |= 1u64 << idx;
            self.slots[idx] = IoRequestSlot {
                active: true,
                req_id,
                lba,
                sector_count,
                dma_iova,
                is_write,
                flush_fua,
                phase: IoRequestPhase::Created,
                completed_once: false,
            };
            Ok(idx)
        }

        /// Advance a slot strictly along `IO_REQUEST_FSM` (rejects illegal jumps and double completion).
        pub fn transition(
            &mut self,
            idx: usize,
            next: IoRequestPhase,
        ) -> Result<IoRequestPhase, KernelErrorCode> {
            let Some(slot) = self.slots.get_mut(idx) else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            if !slot.active {
                return Err(KernelErrorCode::ResourceNotFound);
            }
            let _ = IO_REQUEST_FSM.transition(slot.phase as u8, next as u8)?;
            if matches!(
                next,
                IoRequestPhase::Completed | IoRequestPhase::Cancelled | IoRequestPhase::Recovered
            ) {
                if slot.completed_once {
                    return Err(KernelErrorCode::InvalidRequest);
                }
                slot.completed_once = true;
                match next {
                    IoRequestPhase::Completed => {
                        self.completed_total = self.completed_total.saturating_add(1);
                    }
                    IoRequestPhase::Cancelled => {
                        self.cancelled_total = self.cancelled_total.saturating_add(1);
                    }
                    IoRequestPhase::Recovered => {
                        self.recovered_total = self.recovered_total.saturating_add(1);
                    }
                    _ => {}
                }
            }
            slot.phase = next;
            Ok(next)
        }

        /// Record hardware completion as single completer (wins even if `CancelRequested` raced).
        pub fn complete_hardware(&mut self, idx: usize) -> Result<(), KernelErrorCode> {
            let _ = self.transition(idx, IoRequestPhase::Completed)?;
            Ok(())
        }

        /// Request cancellation (fails closed if already `Completed` — never rewrites committed effect).
        pub fn request_cancel(&mut self, idx: usize) -> Result<IoRequestPhase, KernelErrorCode> {
            self.transition(idx, IoRequestPhase::CancelRequested)
        }

        /// Reclaim a slot ONLY after it reaches an absorbing terminal state (`Completed/Cancelled/Recovered`).
        /// Prevents reclaiming DMA buffers while `InFlight`, `TimedOut`, `Failed`, or `Quiescing`.
        pub fn reclaim_terminal(&mut self, idx: usize) -> Result<IoRequestPhase, KernelErrorCode> {
            let Some(slot) = self.slots.get_mut(idx) else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            if !slot.active {
                return Err(KernelErrorCode::ResourceNotFound);
            }
            if !IO_REQUEST_FSM.is_terminal(slot.phase as u8) {
                return Err(KernelErrorCode::InvalidRequest);
            }
            let terminal = slot.phase;
            *slot = IoRequestSlot::empty();
            self.active_mask &= !(1u64 << idx);
            Ok(terminal)
        }

        /// Force every non-terminal active request through `Quiescing -> Recovered` during device reset.
        pub fn quiesce_and_recover_all(&mut self) -> usize {
            let mut recovered = 0usize;
            let mut m = self.active_mask;
            while m != 0 {
                let idx = m.trailing_zeros() as usize;
                m &= m - 1;
                let slot = &mut self.slots[idx];
                if !IO_REQUEST_FSM.is_terminal(slot.phase as u8) {
                    if slot.phase != IoRequestPhase::Quiescing
                        && IO_REQUEST_FSM
                            .transition(slot.phase as u8, IoRequestPhase::Quiescing as u8)
                            .is_ok()
                    {
                        slot.phase = IoRequestPhase::Quiescing;
                    }
                    slot.phase = IoRequestPhase::Recovered;
                    slot.completed_once = true;
                    self.recovered_total = self.recovered_total.saturating_add(1);
                    recovered += 1;
                }
                *slot = IoRequestSlot::empty();
            }
            self.active_mask = 0;
            recovered
        }
    }
}

// ── Consolidated Submodule: `class_mgr` ─────────────────────────────────────
/// Open Block Storage Driver Class Manager (`BlockClassManager`, `DriverClassId::BLOCK`)
/// backed by `os_abi::BoundDeviceTable` and declarative PCI-SIG / VirtIO match rules.
pub mod class_mgr {
    use os_abi::bitset_pool::GenHandle;
    use os_abi::constants::{
        BUS_KIND_PCIE_ECAM, BUS_KIND_VIRTIO_MMIO, DOMAIN_STORAGE, DRV_CLASS_BLOCK,
        PCI_SPEC_CLASS_MASS_STORAGE, PCI_SPEC_PROGIF_NVME, PCI_SPEC_SUBCLASS_NVME,
        SVC_COMPAT_VIRTIO_BLK, SVC_MATCH_BUS, SVC_MATCH_CLASS, SVC_MATCH_COMPAT_HASH,
        SVC_MATCH_PROGIF, SVC_MATCH_REQUIRE_ACS, SVC_MATCH_SUBCLASS,
    };
    use os_abi::device_abi::{
        DeviceDesc, DriverBindPlan, DriverClassId, DriverClassManagerPort, DriverMatchRule,
    };
    use os_abi::driver_ports::{BoundDeviceTable, ClassBindProfile, DriverIdAllocator};
    use os_abi::error::KernelErrorCode;
    use os_abi::service_channel::ServiceChannelDesc;
    use os_abi::thread_abi::TaskPlacementClass;

    /// Declarative match rules registered by `BlockClassManager` into `os-svc-devmgr::DriverMatchTable`.
    #[must_use]
    pub const fn default_block_match_rules(image_hash_prefix: u64) -> [DriverMatchRule; 2] {
        [
            DriverMatchRule {
                rule_id: 1001,
                class_id: DRV_CLASS_BLOCK,
                bus_kind: BUS_KIND_PCIE_ECAM,
                match_mask: SVC_MATCH_BUS
                    | SVC_MATCH_CLASS
                    | SVC_MATCH_SUBCLASS
                    | SVC_MATCH_PROGIF
                    | SVC_MATCH_REQUIRE_ACS,
                class_code: PCI_SPEC_CLASS_MASS_STORAGE,
                subclass: PCI_SPEC_SUBCLASS_NVME,
                prog_if: PCI_SPEC_PROGIF_NVME,
                driver_image_hash_prefix: image_hash_prefix,
                priority: 120,
                max_dma_budget_mb: 64,
                service_id_hint: 500,
                ..DriverMatchRule::empty()
            }
            .seal(),
            DriverMatchRule {
                rule_id: 1002,
                class_id: DRV_CLASS_BLOCK,
                bus_kind: BUS_KIND_VIRTIO_MMIO,
                match_mask: SVC_MATCH_BUS | SVC_MATCH_COMPAT_HASH,
                compat_hash: SVC_COMPAT_VIRTIO_BLK,
                driver_image_hash_prefix: image_hash_prefix,
                priority: 100,
                max_dma_budget_mb: 32,
                service_id_hint: 501,
                ..DriverMatchRule::empty()
            }
            .seal(),
        ]
    }

    /// Reference Open Driver Class Manager #1: Block Storage (`DriverClassId::BLOCK`).
    #[derive(Debug, Clone)]
    pub struct BlockClassManager<const MAX_DEVS: usize = 8> {
        id_alloc: DriverIdAllocator,
        bound: BoundDeviceTable<(), MAX_DEVS>,
    }

    impl<const MAX_DEVS: usize> Default for BlockClassManager<MAX_DEVS> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const MAX_DEVS: usize> BlockClassManager<MAX_DEVS> {
        #[must_use]
        pub const fn new() -> Self {
            Self::with_id_allocator(DriverIdAllocator::new(
                1001,
                (DOMAIN_STORAGE as u32) * 100,
                500,
            ))
        }

        #[must_use]
        pub const fn with_id_allocator(id_alloc: DriverIdAllocator) -> Self {
            Self {
                id_alloc,
                bound: BoundDeviceTable::new(()),
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn bound_count(&self) -> usize {
            self.bound.bound_count()
        }

        #[inline(always)]
        #[must_use]
        pub const fn fault_events(&self) -> u32 {
            self.bound.fault_events()
        }

        #[must_use]
        pub fn channel_for(&self, device_uid: u32) -> Option<(GenHandle, ServiceChannelDesc)> {
            let (_, handle, ch) = self.bound.get(device_uid)?;
            Some((handle, ch))
        }
    }

    const BLOCK_BIND_PROFILE: ClassBindProfile = ClassBindProfile {
        class_id: DriverClassId::BLOCK,
        placement: TaskPlacementClass::RtLatencyPinned,
        min_dma_mb: 4,
        min_bar0_len: 4096,
        forbid_dma: false,
        require_pasid: false,
    };

    impl<const MAX_DEVS: usize> DriverClassManagerPort for BlockClassManager<MAX_DEVS> {
        fn class_id(&self) -> DriverClassId {
            DriverClassId::BLOCK
        }

        fn display_name(&self) -> &'static str {
            "BLOCK"
        }

        fn build_bind_plan(
            &mut self,
            dev: &DeviceDesc,
            rule: &DriverMatchRule,
        ) -> Result<DriverBindPlan, KernelErrorCode> {
            self.id_alloc
                .build_standard_bind_plan(&BLOCK_BIND_PROFILE, dev, rule, 0)
        }

        fn on_bound(
            &mut self,
            device_uid: u32,
            proc_handle: GenHandle,
            channel: ServiceChannelDesc,
        ) -> Result<(), KernelErrorCode> {
            let _ = self.bound.bind(device_uid, proc_handle, channel, ())?;
            Ok(())
        }

        fn on_fault_or_unplug(
            &mut self,
            device_uid: u32,
            _reason: u16,
        ) -> Result<(), KernelErrorCode> {
            self.bound.unbind_on_fault(device_uid);
            Ok(())
        }
    }
}
