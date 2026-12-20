//! Contract & fault-injection tests for `IoRequestTable` (12-state single-completer FSM)
//! and `VirtioBlkModernTransport` (OASIS VirtIO 1.2 Modern PCI MMIO + IOMMU IOVA enforcement).

use std::cell::RefCell;
use std::rc::Rc;

use os_abi::arch_port::IommuDomainId;
use os_abi::block_abi::{
    BlockTransportPort, DmaRegionPort, IoRequestPhase, MmioWidth, MmioWindowPort,
};
use os_abi::codec::{read_u16_le, read_u32_le, read_u64_le};
use os_abi::device_abi::DriverClassId;
use os_abi::error::KernelErrorCode;
use os_drv_block::{
    IoRequestTable, IsolatedBlockDomain, VIRTQ_MIN_DMA_BYTES, VirtioBlkBarLayout,
    VirtioBlkModernTransport,
};

macro_rules! must_ok {
    ($expr:expr) => {{
        let res = $expr;
        assert!(res.is_ok(), "unexpected error: {:?}", res.err());
        let Ok(val) = res else {
            return;
        };
        val
    }};
}

const TEST_IOVA_BASE: u64 = 0x0010_0000;

struct SharedFakeVirtioState {
    dev_feat_sel: u32,
    drv_feat_sel: u32,
    drv_feat_lo: u32,
    drv_feat_hi: u32,
    offer_access_platform: bool,
    status: u8,
    queue_size: u16,
    queue_enable: u16,
    desc_iova: u64,
    avail_iova: u64,
    used_iova: u64,
    used_idx: u16,
    dma_mem: Vec<u8>,
    disk: Vec<u8>,
    flushes: u32,
    resets: u32,
    inject_timeout: bool,
    inject_io_error: bool,
}

impl SharedFakeVirtioState {
    fn new(sectors: usize, offer_access_platform: bool) -> Rc<RefCell<Self>> {
        Rc::new(RefCell::new(Self {
            dev_feat_sel: 0,
            drv_feat_sel: 0,
            drv_feat_lo: 0,
            drv_feat_hi: 0,
            offer_access_platform,
            status: 0,
            queue_size: 16,
            queue_enable: 0,
            desc_iova: 0,
            avail_iova: 0,
            used_iova: 0,
            used_idx: 0,
            dma_mem: vec![0u8; VIRTQ_MIN_DMA_BYTES],
            disk: vec![0u8; sectors * 512],
            flushes: 0,
            resets: 0,
            inject_timeout: false,
            inject_io_error: false,
        }))
    }

    fn iova_to_off(&self, iova: u64) -> Option<usize> {
        let rel = iova.checked_sub(TEST_IOVA_BASE)? as usize;
        (rel < self.dma_mem.len()).then_some(rel)
    }

    fn process_notify(&mut self) {
        if self.inject_timeout || self.queue_enable == 0 {
            return;
        }
        let Some(avail_off) = self.iova_to_off(self.avail_iova) else {
            return;
        };
        let Some(desc_off) = self.iova_to_off(self.desc_iova) else {
            return;
        };
        let Some(used_off) = self.iova_to_off(self.used_iova) else {
            return;
        };
        let avail_idx = read_u16_le(&self.dma_mem, avail_off + 2);
        while self.used_idx != avail_idx {
            let slot = usize::from(self.used_idx % self.queue_size);
            let head = read_u16_le(&self.dma_mem, avail_off + 4 + slot * 2);
            let d0 = desc_off + usize::from(head) * 16;
            let hdr_iova = read_u64_le(&self.dma_mem, d0);
            let d0_next = read_u16_le(&self.dma_mem, d0 + 14);
            let Some(hdr_off) = self.iova_to_off(hdr_iova) else {
                return;
            };
            let req_type = read_u32_le(&self.dma_mem, hdr_off);
            let sector = read_u64_le(&self.dma_mem, hdr_off + 8);

            let mut status_code = if self.inject_io_error { 1u8 } else { 0u8 };
            let status_desc = if req_type == 4 {
                self.flushes += 1;
                d0_next
            } else {
                let d1 = desc_off + usize::from(d0_next) * 16;
                let data_iova = read_u64_le(&self.dma_mem, d1);
                let data_len = read_u32_le(&self.dma_mem, d1 + 8) as usize;
                let d1_next = read_u16_le(&self.dma_mem, d1 + 14);
                let disk_off = (sector as usize) * 512;
                if let Some(dma_off) = self.iova_to_off(data_iova)
                    && disk_off + data_len <= self.disk.len()
                    && dma_off + data_len <= self.dma_mem.len()
                    && status_code == 0
                {
                    if req_type == 0 {
                        self.dma_mem[dma_off..dma_off + data_len]
                            .copy_from_slice(&self.disk[disk_off..disk_off + data_len]);
                    } else if req_type == 1 {
                        self.disk[disk_off..disk_off + data_len]
                            .copy_from_slice(&self.dma_mem[dma_off..dma_off + data_len]);
                    }
                } else {
                    status_code = 1;
                }
                d1_next
            };

            let ds = desc_off + usize::from(status_desc) * 16;
            let st_iova = read_u64_le(&self.dma_mem, ds);
            if let Some(st_off) = self.iova_to_off(st_iova) {
                self.dma_mem[st_off] = status_code;
            }
            let u_slot = usize::from(self.used_idx % self.queue_size);
            let used_elem_off = used_off + 4 + u_slot * 8;
            self.dma_mem[used_elem_off..used_elem_off + 4]
                .copy_from_slice(&u32::from(head).to_le_bytes());
            self.dma_mem[used_elem_off + 4..used_elem_off + 8].copy_from_slice(&1u32.to_le_bytes());
            self.used_idx = self.used_idx.wrapping_add(1);
            self.dma_mem[used_off + 2..used_off + 4].copy_from_slice(&self.used_idx.to_le_bytes());
        }
    }
}

struct FakeMmio(Rc<RefCell<SharedFakeVirtioState>>);
struct FakeDma(Rc<RefCell<SharedFakeVirtioState>>);

impl MmioWindowPort for FakeMmio {
    fn len(&self) -> usize {
        0x4000
    }
    fn read(&self, offset: usize, _width: MmioWidth) -> Result<u64, KernelErrorCode> {
        let s = self.0.borrow();
        let val = match offset {
            0x0004 => {
                if s.dev_feat_sel == 0 {
                    1u64 << 9 // VIRTIO_BLK_F_FLUSH
                } else {
                    1u64 | if s.offer_access_platform { 2 } else { 0 }
                }
            }
            0x0014 => u64::from(s.status),
            0x0018 => u64::from(s.queue_size),
            0x3000 => (s.disk.len() / 512) as u64 & 0xFFFF_FFFF,
            0x3004 => ((s.disk.len() / 512) as u64) >> 32,
            _ => 0,
        };
        Ok(val)
    }
    fn write(&self, offset: usize, _width: MmioWidth, value: u64) -> Result<(), KernelErrorCode> {
        let mut s = self.0.borrow_mut();
        match offset {
            0x0000 => s.dev_feat_sel = value as u32,
            0x0008 => s.drv_feat_sel = value as u32,
            0x000C => {
                if s.drv_feat_sel == 0 {
                    s.drv_feat_lo = value as u32;
                } else {
                    s.drv_feat_hi = value as u32;
                }
            }
            0x0014 => {
                s.status = value as u8;
                if s.status == 0 {
                    s.resets += 1;
                    s.queue_enable = 0;
                    s.used_idx = 0;
                }
            }
            0x0018 => s.queue_size = value as u16,
            0x001C => s.queue_enable = value as u16,
            0x0020 => s.desc_iova = (s.desc_iova & !0xFFFF_FFFF) | (value & 0xFFFF_FFFF),
            0x0024 => s.desc_iova = (s.desc_iova & 0xFFFF_FFFF) | (value << 32),
            0x0028 => s.avail_iova = (s.avail_iova & !0xFFFF_FFFF) | (value & 0xFFFF_FFFF),
            0x002C => s.avail_iova = (s.avail_iova & 0xFFFF_FFFF) | (value << 32),
            0x0030 => s.used_iova = (s.used_iova & !0xFFFF_FFFF) | (value & 0xFFFF_FFFF),
            0x0034 => s.used_iova = (s.used_iova & 0xFFFF_FFFF) | (value << 32),
            0x1000 => s.process_notify(),
            _ => {}
        }
        Ok(())
    }
}

impl DmaRegionPort for FakeDma {
    fn iova_base(&self) -> u64 {
        TEST_IOVA_BASE
    }
    fn len(&self) -> usize {
        self.0.borrow().dma_mem.len()
    }
    fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<(), KernelErrorCode> {
        let s = self.0.borrow();
        dst.copy_from_slice(&s.dma_mem[offset..offset + dst.len()]);
        Ok(())
    }
    fn write_bytes(&mut self, offset: usize, src: &[u8]) -> Result<(), KernelErrorCode> {
        let mut s = self.0.borrow_mut();
        s.dma_mem[offset..offset + src.len()].copy_from_slice(src);
        Ok(())
    }
    fn fence_release(&self) {}
    fn fence_acquire(&self) {}
}

fn test_layout() -> VirtioBlkBarLayout {
    VirtioBlkBarLayout {
        common_off: 0x0000,
        notify_off: 0x1000,
        notify_off_multiplier: 4,
        isr_off: 0x2000,
        device_off: 0x3000,
    }
}

#[test]
fn io_request_fsm_enforces_single_completer_and_quiesce_before_reclaim() {
    let mut tbl = IoRequestTable::<8>::new();
    let s0 = must_ok!(tbl.create(0, 1, TEST_IOVA_BASE, true, false));
    assert_eq!(
        tbl.reclaim_terminal(s0),
        Err(KernelErrorCode::InvalidRequest)
    );
    must_ok!(tbl.transition(s0, IoRequestPhase::Validated));
    must_ok!(tbl.transition(s0, IoRequestPhase::Queued));
    must_ok!(tbl.transition(s0, IoRequestPhase::Prepared));
    must_ok!(tbl.transition(s0, IoRequestPhase::InFlight));
    // Hardware races with cancel: CancelRequested -> Completed wins and stays Completed.
    must_ok!(tbl.request_cancel(s0));
    must_ok!(tbl.complete_hardware(s0));
    assert_eq!(
        tbl.complete_hardware(s0),
        Err(KernelErrorCode::InvalidRequest)
    );
    assert_eq!(tbl.request_cancel(s0), Err(KernelErrorCode::InvalidRequest));
    assert_eq!(
        must_ok!(tbl.reclaim_terminal(s0)),
        IoRequestPhase::Completed
    );

    // Timeout path cannot reclaim before Quiescing -> Recovered.
    let s1 = must_ok!(tbl.create(4, 2, TEST_IOVA_BASE, false, false));
    must_ok!(tbl.transition(s1, IoRequestPhase::Validated));
    must_ok!(tbl.transition(s1, IoRequestPhase::Queued));
    must_ok!(tbl.transition(s1, IoRequestPhase::Prepared));
    must_ok!(tbl.transition(s1, IoRequestPhase::InFlight));
    must_ok!(tbl.transition(s1, IoRequestPhase::TimedOut));
    assert_eq!(
        tbl.reclaim_terminal(s1),
        Err(KernelErrorCode::InvalidRequest)
    );
    must_ok!(tbl.transition(s1, IoRequestPhase::Quiescing));
    must_ok!(tbl.transition(s1, IoRequestPhase::Recovered));
    assert_eq!(
        must_ok!(tbl.reclaim_terminal(s1)),
        IoRequestPhase::Recovered
    );
    assert_eq!(tbl.active_count(), 0);
}

#[test]
fn virtio_blk_modern_enforces_access_platform_dma_window_rw_flush_and_quiesce() {
    // 1. Reject device lacking VIRTIO_F_ACCESS_PLATFORM when IOMMU is required.
    let st_no_iommu = SharedFakeVirtioState::new(128, false);
    let dom0 = must_ok!(IsolatedBlockDomain::<16>::new(
        DriverClassId::BLOCK,
        1,
        IommuDomainId(1),
        512,
        128
    ));
    let res = VirtioBlkModernTransport::init(
        FakeMmio(Rc::clone(&st_no_iommu)),
        FakeDma(Rc::clone(&st_no_iommu)),
        test_layout(),
        dom0,
        true,
    );
    assert_eq!(res.err(), Some(KernelErrorCode::PermissionDenied));

    // 2. Reject I/O when IsolatedBlockDomain has NOT granted the DMA window.
    let st = SharedFakeVirtioState::new(128, true);
    let dom_unmapped = must_ok!(IsolatedBlockDomain::<16>::new(
        DriverClassId::BLOCK,
        1,
        IommuDomainId(1),
        512,
        128
    ));
    let mut drv_unmapped = must_ok!(VirtioBlkModernTransport::init(
        FakeMmio(Rc::clone(&st)),
        FakeDma(Rc::clone(&st)),
        test_layout(),
        dom_unmapped,
        true,
    ));
    let mut sec = [0u8; 512];
    assert_eq!(
        drv_unmapped.read_sectors(0, &mut sec),
        Err(KernelErrorCode::PermissionDenied)
    );

    // 3. Full authorized write + FUA flush + read roundtrip via VT-d IOVA window.
    let mut dom = must_ok!(IsolatedBlockDomain::<16>::new(
        DriverClassId::BLOCK,
        1,
        IommuDomainId(1),
        512,
        128
    ));
    must_ok!(dom.grant_dma_window(TEST_IOVA_BASE, VIRTQ_MIN_DMA_BYTES as u64, true));
    let mut drv = must_ok!(VirtioBlkModernTransport::init(
        FakeMmio(Rc::clone(&st)),
        FakeDma(Rc::clone(&st)),
        test_layout(),
        dom,
        true,
    ));
    let mut payload = [0u8; 512];
    payload[0..12].copy_from_slice(b"GATEOS_Q2_OK");
    must_ok!(drv.write_sectors(4, &payload, true));
    assert_eq!(st.borrow().flushes, 1);

    let mut readback = [0u8; 512];
    must_ok!(drv.read_sectors(4, &mut readback));
    assert_eq!(readback, payload);
    assert_eq!(drv.request_stats(), (3, 0, 0));

    // 4. Timeout fault triggers §8.2 quiesce_and_reset and blocks subsequent I/O until reinit.
    st.borrow_mut().inject_timeout = true;
    drv.set_poll_spins(32);
    assert_eq!(
        drv.read_sectors(4, &mut readback),
        Err(KernelErrorCode::Overrun)
    );
    assert!(!drv.is_ready());
    assert_eq!(drv.request_stats().2, 1);
    assert_eq!(
        drv.read_sectors(4, &mut readback),
        Err(KernelErrorCode::PermissionDenied)
    );
}
