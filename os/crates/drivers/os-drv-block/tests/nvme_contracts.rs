//! Contract tests for NVMe 1.4/2.0 PCIe driver (`NvmePciTransport`) over simulated
//! VT-d IOVA DMA memory and MMIO controller hardware.

use std::cell::RefCell;
use std::rc::Rc;

use os_abi::arch_port::IommuDomainId;
use os_abi::block_abi::{BlockTransportPort, DmaRegionPort, MmioWidth, MmioWindowPort};
use os_abi::codec::{read_u16_le, read_u32_le, read_u64_le};
use os_abi::device_abi::DriverClassId;
use os_abi::error::KernelErrorCode;
use os_drv_block::nvme_spec::*;
use os_drv_block::{IsolatedBlockDomain, NvmePciTransport};

struct SimNvmeState {
    dma_iova_base: u64,
    dma: Vec<u8>,
    disk: Vec<u8>,
    cc: u32,
    csts: u32,
    asq: u64,
    acq: u64,
    iosq: u64,
    iocq: u64,
    admin_sq_head: u16,
    admin_cq_tail: u16,
    admin_cq_phase: bool,
    io_sq_head: u16,
    io_cq_tail: u16,
    io_cq_phase: bool,
    flushes: u32,
    fua_writes: u32,
    inject_timeout: bool,
    inject_status: u16,
    dstrd: u8,
    defer_io_completions: bool,
    deferred_io: Vec<(u16, u16, u16)>,
    cq_doorbell_writes: u32,
}

impl SimNvmeState {
    fn new(dma_iova_base: u64, sectors: usize) -> Self {
        Self {
            dma_iova_base,
            dma: vec![0u8; NVME_MIN_DMA_BYTES],
            disk: vec![0u8; sectors * 512],
            cc: 0,
            csts: 0,
            asq: 0,
            acq: 0,
            iosq: 0,
            iocq: 0,
            admin_sq_head: 0,
            admin_cq_tail: 0,
            admin_cq_phase: true,
            io_sq_head: 0,
            io_cq_tail: 0,
            io_cq_phase: true,
            flushes: 0,
            fua_writes: 0,
            inject_timeout: false,
            inject_status: 0,
            dstrd: 0,
            defer_io_completions: false,
            deferred_io: Vec::new(),
            cq_doorbell_writes: 0,
        }
    }

    fn iova_off(&self, iova: u64, len: usize) -> usize {
        assert!(iova >= self.dma_iova_base);
        let off = (iova - self.dma_iova_base) as usize;
        assert!(off + len <= self.dma.len());
        off
    }

    fn post_cqe(
        &mut self,
        cq_iova: u64,
        sq_id: u16,
        sq_head: u16,
        cid: u16,
        status: u16,
        is_admin: bool,
    ) {
        let cq_base = self.iova_off(cq_iova, 4096);
        let (tail, phase) = if is_admin {
            (&mut self.admin_cq_tail, &mut self.admin_cq_phase)
        } else {
            (&mut self.io_cq_tail, &mut self.io_cq_phase)
        };
        let off = cq_base + usize::from(*tail) * NVME_CQE_BYTES;
        let mut cqe = [0u8; NVME_CQE_BYTES];
        cqe[8..10].copy_from_slice(&sq_head.to_le_bytes());
        cqe[10..12].copy_from_slice(&sq_id.to_le_bytes());
        cqe[12..14].copy_from_slice(&cid.to_le_bytes());
        let st_word = (status << 1) | u16::from(*phase);
        cqe[14..16].copy_from_slice(&st_word.to_le_bytes());
        self.dma[off..off + NVME_CQE_BYTES].copy_from_slice(&cqe);
        *tail += 1;
        if *tail >= NVME_QUEUE_DEPTH {
            *tail = 0;
            *phase = !*phase;
        }
    }

    fn process_admin_sq(&mut self, new_tail: u16) {
        while self.admin_sq_head != new_tail {
            let off =
                self.iova_off(self.asq, 4096) + usize::from(self.admin_sq_head) * NVME_SQE_BYTES;
            let sqe = self.dma[off..off + NVME_SQE_BYTES].to_vec();
            let opcode = sqe[0];
            let cid = read_u16_le(&sqe, 2);
            let prp1 = read_u64_le(&sqe, 24);
            let cdw10 = read_u32_le(&sqe, 40);
            self.admin_sq_head = (self.admin_sq_head + 1) % NVME_QUEUE_DEPTH;
            match opcode {
                NVME_ADMIN_IDENTIFY => {
                    assert_eq!(cdw10, NVME_IDENTIFY_CNS_NS);
                    let d_off = self.iova_off(prp1, 4096);
                    let nsze = (self.disk.len() / 512) as u64;
                    self.dma[d_off..d_off + 8].copy_from_slice(&nsze.to_le_bytes());
                    self.dma[d_off + 26] = 0; // FLBAS = LBAF[0]
                    // LBAF[0]: LBADS = 9 (512 B)
                    self.dma[d_off + 128..d_off + 132].copy_from_slice(&(9u32 << 16).to_le_bytes());
                }
                NVME_ADMIN_CREATE_IOCQ => {
                    self.iocq = prp1;
                }
                NVME_ADMIN_CREATE_IOSQ => {
                    self.iosq = prp1;
                }
                other => unreachable!("unexpected admin opcode {other:#x}"),
            }
            let acq = self.acq;
            let head = self.admin_sq_head;
            self.post_cqe(acq, 0, head, cid, 0, true);
        }
    }

    fn process_io_sq(&mut self, new_tail: u16) {
        while self.io_sq_head != new_tail {
            let off =
                self.iova_off(self.iosq, 4096) + usize::from(self.io_sq_head) * NVME_SQE_BYTES;
            let sqe = self.dma[off..off + NVME_SQE_BYTES].to_vec();
            let opcode = sqe[0];
            let cid = read_u16_le(&sqe, 2);
            let prp1 = read_u64_le(&sqe, 24);
            let lba = u64::from(read_u32_le(&sqe, 40)) | (u64::from(read_u32_le(&sqe, 44)) << 32);
            let cdw12 = read_u32_le(&sqe, 48);
            self.io_sq_head = (self.io_sq_head + 1) % NVME_QUEUE_DEPTH;
            if self.inject_timeout {
                continue;
            }
            let status = self.inject_status;
            if status == 0 {
                let nlb = usize::from((cdw12 & 0xFFFF) as u16) + 1;
                let byte_len = nlb * 512;
                let disk_off = (lba as usize) * 512;
                match opcode {
                    NVME_NVM_READ => {
                        let d_off = self.iova_off(prp1, byte_len);
                        self.dma[d_off..d_off + byte_len]
                            .copy_from_slice(&self.disk[disk_off..disk_off + byte_len]);
                    }
                    NVME_NVM_WRITE => {
                        let d_off = self.iova_off(prp1, byte_len);
                        if (cdw12 & NVME_NVM_CDW12_FUA) != 0 {
                            self.fua_writes += 1;
                        }
                        self.disk[disk_off..disk_off + byte_len]
                            .copy_from_slice(&self.dma[d_off..d_off + byte_len]);
                    }
                    NVME_NVM_FLUSH => {
                        self.flushes += 1;
                    }
                    other => unreachable!("unexpected NVM opcode {other:#x}"),
                }
            }
            let iocq = self.iocq;
            let head = self.io_sq_head;
            if self.defer_io_completions {
                self.deferred_io.push((head, cid, status));
            } else {
                self.post_cqe(iocq, 1, head, cid, status, false);
            }
        }
    }

    fn flush_deferred_out_of_order(&mut self) {
        let iocq = self.iocq;
        let items: Vec<_> = self.deferred_io.drain(..).rev().collect();
        for (head, cid, status) in items {
            self.post_cqe(iocq, 1, head, cid, status, false);
        }
    }
}

struct SimMmio(Rc<RefCell<SimNvmeState>>);
struct SimDma(Rc<RefCell<SimNvmeState>>);

impl MmioWindowPort for SimMmio {
    fn len(&self) -> usize {
        NVME_MIN_BAR_BYTES
    }
    fn read(&self, off: usize, _w: MmioWidth) -> Result<u64, KernelErrorCode> {
        let s = self.0.borrow();
        Ok(match off {
            NVME_REG_CAP => 0x0000_0000_0000_003F | (u64::from(s.dstrd) << 32),
            NVME_REG_CC => u64::from(s.cc),
            NVME_REG_CSTS => u64::from(s.csts),
            _ => 0,
        })
    }
    fn write(&self, off: usize, _w: MmioWidth, val: u64) -> Result<(), KernelErrorCode> {
        let mut s = self.0.borrow_mut();
        let dstrd = s.dstrd;
        match off {
            NVME_REG_CC => {
                s.cc = val as u32;
                if (s.cc & NVME_CC_EN) != 0 {
                    s.csts = NVME_CSTS_RDY;
                } else {
                    s.csts = 0;
                    s.admin_sq_head = 0;
                    s.admin_cq_tail = 0;
                    s.admin_cq_phase = true;
                    s.io_sq_head = 0;
                    s.io_cq_tail = 0;
                    s.io_cq_phase = true;
                }
            }
            NVME_REG_ASQ => s.asq = val,
            NVME_REG_ACQ => s.acq = val,
            x if x == nvme_doorbell_off(0, false, dstrd) => s.process_admin_sq(val as u16),
            x if x == nvme_doorbell_off(1, false, dstrd) => s.process_io_sq(val as u16),
            x if x == nvme_doorbell_off(1, true, dstrd) => s.cq_doorbell_writes += 1,
            _ => {}
        }
        Ok(())
    }
}

impl DmaRegionPort for SimDma {
    fn iova_base(&self) -> u64 {
        self.0.borrow().dma_iova_base
    }
    fn len(&self) -> usize {
        self.0.borrow().dma.len()
    }
    fn write_bytes(&mut self, off: usize, src: &[u8]) -> Result<(), KernelErrorCode> {
        let mut s = self.0.borrow_mut();
        s.dma[off..off + src.len()].copy_from_slice(src);
        Ok(())
    }
    fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), KernelErrorCode> {
        let s = self.0.borrow();
        dst.copy_from_slice(&s.dma[off..off + dst.len()]);
        Ok(())
    }
    fn fence_release(&self) {}
    fn fence_acquire(&self) {}
}

#[test]
fn nvme_driver_init_wrapped_io_fua_flush_and_fail_closed_recovery() {
    let iova = 0x1000_0000;
    let sim = Rc::new(RefCell::new(SimNvmeState::new(iova, 128)));
    let Ok(mut dom) =
        IsolatedBlockDomain::<4>::new(DriverClassId::BLOCK, 1, IommuDomainId(1), 512, 1)
    else {
        unreachable!("valid block domain");
    };
    assert_eq!(
        dom.grant_dma_window(iova, NVME_MIN_DMA_BYTES as u64, true),
        Ok(())
    );

    let Ok(mut drv) = NvmePciTransport::init(SimMmio(sim.clone()), SimDma(sim.clone()), dom) else {
        unreachable!("nvme init must succeed");
    };
    drv.set_poll_spins(64);
    assert_eq!(drv.geometry().sector_bytes, 512);
    assert_eq!(drv.geometry().total_sectors, 128);
    assert!(drv.geometry().supports_flush);

    // Execute 24 wrapped read/write/flush cycles (> NVME_QUEUE_DEPTH=16 to exercise CQ phase flip!).
    for cycle in 0..24u64 {
        let mut wr = [0u8; 512];
        for (i, b) in wr.iter_mut().enumerate() {
            *b = ((cycle as usize + i * 7) & 0xFF) as u8;
        }
        let lba = (cycle * 3) % 120;
        let fua = (cycle & 1) == 1;
        assert_eq!(drv.write_sectors(lba, &wr, fua), Ok(()));
        if cycle % 4 == 0 {
            assert_eq!(drv.flush(), Ok(()));
        }
        let mut rd = [0u8; 512];
        assert_eq!(drv.read_sectors(lba, &mut rd), Ok(()));
        assert_eq!(rd, wr, "NVMe readback mismatch on cycle {cycle}");
    }
    assert_eq!(sim.borrow().fua_writes, 12);
    assert_eq!(sim.borrow().flushes, 6);

    // Non-zero NVMe CQE status MUST trigger fail-closed quiesce_and_reset!
    sim.borrow_mut().inject_status = 0x0081;
    let mut buf = [0u8; 512];
    assert_eq!(
        drv.read_sectors(0, &mut buf),
        Err(KernelErrorCode::InternalCorruption)
    );
    assert!(!drv.is_ready());
    assert_eq!(sim.borrow().cc & NVME_CC_EN, 0);
    assert_eq!(
        drv.read_sectors(0, &mut buf),
        Err(KernelErrorCode::PermissionDenied)
    );
}

#[test]
fn nvme_driver_timeout_triggers_fail_closed_quiesce_and_reset() {
    let iova = 0x1000_0000;
    let sim = Rc::new(RefCell::new(SimNvmeState::new(iova, 64)));
    let Ok(mut dom) =
        IsolatedBlockDomain::<4>::new(DriverClassId::BLOCK, 1, IommuDomainId(1), 512, 1)
    else {
        unreachable!("valid block domain");
    };
    assert_eq!(
        dom.grant_dma_window(iova, NVME_MIN_DMA_BYTES as u64, true),
        Ok(())
    );

    let Ok(mut drv) = NvmePciTransport::init(SimMmio(sim.clone()), SimDma(sim.clone()), dom) else {
        unreachable!("nvme init must succeed");
    };
    drv.set_poll_spins(32);

    sim.borrow_mut().inject_timeout = true;
    let mut buf = [0u8; 512];
    assert_eq!(drv.read_sectors(1, &mut buf), Err(KernelErrorCode::Overrun));
    assert!(!drv.is_ready());
    assert_eq!(sim.borrow().cc & NVME_CC_EN, 0);
}

#[test]
fn m14_nvme_nonzero_dstrd_and_multi_qd_async_out_of_order_batch_completions() {
    let iova = 0x2000_0000;
    let mut state = SimNvmeState::new(iova, 128);
    // Non-zero CAP.DSTRD = 2 -> 16-byte doorbell stride!
    state.dstrd = 2;
    state.defer_io_completions = true;
    let sim = Rc::new(RefCell::new(state));
    let Ok(mut dom) =
        IsolatedBlockDomain::<4>::new(DriverClassId::BLOCK, 1, IommuDomainId(1), 512, 1)
    else {
        unreachable!("valid block domain");
    };
    assert_eq!(
        dom.grant_dma_window(iova, NVME_MIN_DMA_BYTES as u64, true),
        Ok(())
    );
    let Ok(mut drv) = NvmePciTransport::init(SimMmio(sim.clone()), SimDma(sim.clone()), dom) else {
        unreachable!("nvme init with DSTRD=2 must succeed");
    };
    assert_eq!(drv.dstrd(), 2);

    // Stage 8 distinct 512 B sectors inside the 4 KiB DATA page & submit 8 concurrent async writes.
    let mut slots = [0u8; 8];
    for (i, slot_out) in slots.iter_mut().enumerate() {
        let off = NVME_DATA_OFF + i * 512;
        sim.borrow_mut().dma[off..off + 512].fill((0x30 + i) as u8);
        let Ok(slot) = drv.submit_async_io(NVME_NVM_WRITE, i as u64, 1, off, true, true) else {
            unreachable!("submit async write {i}");
        };
        *slot_out = slot;
    }
    assert_eq!(drv.in_flight_async(), 8);
    // 9th concurrent submission fails closed with BackpressureFull; sync I/O fails with Busy
    // WITHOUT clobbering the live async DMA buffer at NVME_DATA_OFF.
    assert_eq!(
        drv.submit_async_io(NVME_NVM_FLUSH, 0, 0, NVME_DATA_OFF, false, true),
        Err(KernelErrorCode::BackpressureFull)
    );
    assert_eq!(
        drv.submit_async_io(NVME_NVM_WRITE, 0, 1, NVME_DATA_OFF, false, false),
        Err(KernelErrorCode::InvalidField)
    );
    let mut tmp = [0xEEu8; 512];
    let mut pipe_buf = [0xDDu8; 1024];
    assert_eq!(drv.read_sectors(0, &mut tmp), Err(KernelErrorCode::Busy));
    assert_eq!(
        drv.write_sectors(0, &tmp, false),
        Err(KernelErrorCode::Busy)
    );
    assert_eq!(
        drv.transfer_sectors_pipelined(0, &mut pipe_buf, true, false),
        Err(KernelErrorCode::Busy)
    );
    assert!(
        sim.borrow().dma[NVME_DATA_OFF..NVME_DATA_OFF + 512]
            .iter()
            .all(|&b| b == 0x30)
    );

    // Complete all 8 requests OUT OF ORDER (reverse CID order) and drain in ONE CQ doorbell write!
    sim.borrow_mut().flush_deferred_out_of_order();
    let mut done = [(0u8, Ok(())); 8];
    assert_eq!(drv.poll_async_completions(&mut done), Ok(8));
    assert_eq!(drv.in_flight_async(), 0);
    assert_eq!(sim.borrow().cq_doorbell_writes, 1);
    for (idx, (slot, res)) in done.iter().enumerate() {
        assert_eq!(*res, Ok(()));
        assert_eq!(*slot, slots[7 - idx]);
    }
    // Verify all 8 sectors landed accurately on disk via synchronous readback.
    sim.borrow_mut().defer_io_completions = false;
    for i in 0..8usize {
        let mut rd = [0u8; 512];
        assert_eq!(drv.read_sectors(i as u64, &mut rd), Ok(()));
        assert!(rd.iter().all(|&b| b == (0x30 + i) as u8));
    }
    // OOB multi-sector pipelined write must fail BEFORE submitting any partial SQE and leave drv ready.
    let mut oob = [0x5Au8; 1024];
    assert_eq!(
        drv.transfer_sectors_pipelined(127, &mut oob, true, false),
        Err(KernelErrorCode::Overrun)
    );
    assert!(drv.is_ready());
    let mut rd_last = [0u8; 512];
    assert_eq!(drv.read_sectors(127, &mut rd_last), Ok(()));
    assert!(rd_last.iter().all(|&b| b == 0));
}
