//! Offline NVMe MMIO/DMA simulator and audited `STORAGED` test harness for M17 storage tests.

use std::cell::RefCell;
use std::rc::Rc;

use os_abi::arch_port::IommuDomainId;
use os_abi::block_abi::{
    BlockGeometry, BlockTransportPort, DmaRegionPort, MmioWidth, MmioWindowPort,
};
use os_abi::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use os_abi::constants::{DOMAIN_STORAGE, KERN_DAEMON_PORTAL_PAYLOAD_BYTES};
use os_abi::daemon_portal::{
    DAEMON_OP_ACTIVATE_GEN, DAEMON_SERVICE_STORAGED, DaemonCallFrame, DaemonReplyFrame,
    STORAGED_OP_ATTACH_RECOVER, STORAGED_OP_FORMAT_EXPLICIT, STORAGED_OP_PERSIST_JOURNAL,
    STORAGED_OP_STAT_MEDIA, STORAGED_OP_UNMOUNT,
};
use os_abi::device_abi::DriverClassId;
use os_abi::error::KernelErrorCode as E;
use os_abi::idl::catalog_view::CatalogProjectionEntry;
use os_abi::operation_abi::{MountAccessMode, MountLifetime};
use os_abi::path_name::MountTargetPath;
use os_abi::text_ref::{GenStringHandle, TextRef};
use os_drv_block::nvme_spec::*;
use os_drv_block::{IsolatedBlockDomain, NvmePciTransport};
use os_storaged_bin::{DiskMediaState, STORAGED_DEFAULT_POOL_UUID, StorageDaemonService};
use os_svc_storage::MemoryVolumeTable;

pub fn tref(region_id: u32, generation: u32, offset: u32, length: u32) -> TextRef {
    TextRef {
        region_id,
        generation,
        offset,
        length,
    }
}

pub fn ghandle(pool_id: u16, generation: u16, offset: u16, len: u16) -> GenStringHandle {
    GenStringHandle {
        pool_id,
        generation,
        offset,
        len,
    }
}

pub fn make_entry(domain_id: u16, op_id: u32, name: &str) -> CatalogProjectionEntry {
    let mut e = CatalogProjectionEntry::empty();
    e.domain_id = domain_id;
    e.operation_id = op_id;
    let b = name.as_bytes();
    let len = b.len().min(e.name.len());
    e.name[..len].copy_from_slice(&b[..len]);
    e.name_len = len as u8;
    e
}

pub fn commit_mount(
    tbl: &mut MemoryVolumeTable<8, 16>,
    alias: &str,
    ns: u64,
    path: &str,
    rw: bool,
    sess_life: (u32, bool),
) {
    let parsed = MountTargetPath::parse_strict(path);
    assert!(parsed.is_ok(), "invalid mount path {path}");
    let Ok(p) = parsed else {
        return;
    };
    let mode = if rw {
        MountAccessMode::ReadWrite
    } else {
        MountAccessMode::ReadOnly
    };
    let life = if sess_life.1 {
        MountLifetime::Session
    } else {
        MountLifetime::Task
    };
    let plan = tbl.preview_mount_path(alias, ns, &p, mode, life, sess_life.0, DOMAIN_STORAGE);
    assert!(plan.is_ok(), "preview failed: {:?}", plan.err());
    if let Ok(pl) = plan {
        assert!(tbl.commit_mount(&pl, rw).is_ok());
    }
}

pub fn new_seeded_catalog() -> Box<os_svc_storage::CatalogTreeIndex<64>> {
    let mut cat = Box::new(os_svc_storage::CatalogTreeIndex::<64>::ZERO);
    cat.init_zeroed();
    cat.seed_default_hierarchy(1);
    cat
}

pub const NVME_IOVA: u64 = 0x3000_0000;

/// Minimal queue cursor pair for simulated Admin/IO NVMe rings.
struct SimQueue {
    sq_iova: u64,
    cq_iova: u64,
    sq_head: u16,
    cq_tail: u16,
    cq_phase: bool,
}

impl SimQueue {
    const fn new() -> Self {
        Self {
            sq_iova: 0,
            cq_iova: 0,
            sq_head: 0,
            cq_tail: 0,
            cq_phase: true,
        }
    }

    fn reset_cursors(&mut self) {
        self.sq_head = 0;
        self.cq_tail = 0;
        self.cq_phase = true;
    }
}

/// Offline NVMe 1.4/2.0 controller mock supporting out-of-order CID completions & fault injection.
pub struct PipelinedNvmeMock {
    pub dma: Vec<u8>,
    pub disk: Vec<u8>,
    pub cc: u32,
    pub csts: u32,
    admin: SimQueue,
    io: SimQueue,
    dstrd: u8,
    pub ooo_batch_size: usize,
    pending_io: Vec<(u16, u16, u16)>,
    pub emitted_cids: Vec<u16>,
    pub sq_doorbells: u32,
    pub cq_doorbells: u32,
    pub fua_writes: u32,
    pub inject_timeout: bool,
    pub inject_err_at_idx: Option<usize>,
    io_seen: usize,
}

impl PipelinedNvmeMock {
    pub fn new(sectors: usize, dstrd: u8, ooo_batch_size: usize) -> Rc<RefCell<Self>> {
        Rc::new(RefCell::new(Self {
            dma: vec![0u8; NVME_MIN_DMA_BYTES],
            disk: vec![0u8; sectors * 512],
            cc: 0,
            csts: 0,
            admin: SimQueue::new(),
            io: SimQueue::new(),
            dstrd,
            ooo_batch_size,
            pending_io: Vec::new(),
            emitted_cids: Vec::new(),
            sq_doorbells: 0,
            cq_doorbells: 0,
            fua_writes: 0,
            inject_timeout: false,
            inject_err_at_idx: None,
            io_seen: 0,
        }))
    }

    fn dma_off(&self, iova: u64, len: usize) -> Option<usize> {
        let rel = iova.checked_sub(NVME_IOVA)? as usize;
        rel.checked_add(len)
            .is_some_and(|e| e <= self.dma.len())
            .then_some(rel)
    }

    fn post_cqe(&mut self, admin: bool, sq_head: u16, cid: u16, status: u16) {
        let cq_iova = if admin {
            self.admin.cq_iova
        } else {
            self.io.cq_iova
        };
        let Some(base) = self.dma_off(cq_iova, 4096) else {
            return;
        };
        let q = if admin { &mut self.admin } else { &mut self.io };
        let off = base + usize::from(q.cq_tail) * NVME_CQE_BYTES;
        let mut cqe = [0u8; NVME_CQE_BYTES];
        cqe[8..10].copy_from_slice(&sq_head.to_le_bytes());
        cqe[10..12].copy_from_slice(&(u16::from(!admin)).to_le_bytes());
        cqe[12..14].copy_from_slice(&cid.to_le_bytes());
        cqe[14..16].copy_from_slice(&((status << 1) | u16::from(q.cq_phase)).to_le_bytes());
        self.dma[off..off + NVME_CQE_BYTES].copy_from_slice(&cqe);
        q.cq_tail += 1;
        if q.cq_tail >= NVME_QUEUE_DEPTH {
            q.cq_tail = 0;
            q.cq_phase = !q.cq_phase;
        }
        if !admin {
            self.emitted_cids.push(cid);
        }
    }

    fn step_admin(&mut self, new_tail: u16) {
        while self.admin.sq_head != new_tail {
            let Some(base) = self.dma_off(self.admin.sq_iova, 4096) else {
                return;
            };
            let off = base + usize::from(self.admin.sq_head) * NVME_SQE_BYTES;
            let sqe: [u8; 64] = self.dma[off..off + 64].try_into().unwrap_or([0; 64]);
            let (op, cid, prp1) = (sqe[0], read_u16_le(&sqe, 2), read_u64_le(&sqe, 24));
            self.admin.sq_head = (self.admin.sq_head + 1) % NVME_QUEUE_DEPTH;
            match op {
                NVME_ADMIN_IDENTIFY => {
                    if let Some(d) = self.dma_off(prp1, 256) {
                        let nsze = (self.disk.len() / 512) as u64;
                        self.dma[d..d + 8].copy_from_slice(&nsze.to_le_bytes());
                        self.dma[d + 26] = 0;
                        self.dma[d + 128..d + 132].copy_from_slice(&(9u32 << 16).to_le_bytes());
                    }
                }
                NVME_ADMIN_CREATE_IOCQ => self.io.cq_iova = prp1,
                NVME_ADMIN_CREATE_IOSQ => self.io.sq_iova = prp1,
                _ => {}
            }
            self.post_cqe(true, self.admin.sq_head, cid, 0);
        }
    }

    fn step_io(&mut self, new_tail: u16) {
        self.sq_doorbells += 1;
        while self.io.sq_head != new_tail {
            let Some(base) = self.dma_off(self.io.sq_iova, 4096) else {
                return;
            };
            let off = base + usize::from(self.io.sq_head) * NVME_SQE_BYTES;
            let sqe: [u8; 64] = self.dma[off..off + 64].try_into().unwrap_or([0; 64]);
            let (op, cid, nsid) = (sqe[0], read_u16_le(&sqe, 2), read_u32_le(&sqe, 4));
            let prp1 = read_u64_le(&sqe, 24);
            let lba = u64::from(read_u32_le(&sqe, 40)) | (u64::from(read_u32_le(&sqe, 44)) << 32);
            let cdw12 = read_u32_le(&sqe, 48);
            assert_eq!(nsid, 1, "NVMe IO SQE must target NSID 1");
            self.io.sq_head = (self.io.sq_head + 1) % NVME_QUEUE_DEPTH;
            if self.inject_timeout {
                continue;
            }
            let st = if self.inject_err_at_idx == Some(self.io_seen) {
                0x0081
            } else {
                0
            };
            self.io_seen += 1;
            if st == 0 {
                let len = (usize::from((cdw12 & 0xFFFF) as u16) + 1) * 512;
                let disk_off = (lba as usize) * 512;
                if let Some(d) = self.dma_off(prp1, len) {
                    match op {
                        NVME_NVM_READ => self.dma[d..d + len]
                            .copy_from_slice(&self.disk[disk_off..disk_off + len]),
                        NVME_NVM_WRITE => {
                            if (cdw12 & NVME_NVM_CDW12_FUA) != 0 {
                                self.fua_writes += 1;
                            }
                            self.disk[disk_off..disk_off + len]
                                .copy_from_slice(&self.dma[d..d + len]);
                        }
                        _ => {}
                    }
                }
            }
            self.pending_io.push((self.io.sq_head, cid, st));
            if self.pending_io.len() >= self.ooo_batch_size.max(1) {
                let batch: Vec<_> = self.pending_io.drain(..).rev().collect();
                for (head, c, status) in batch {
                    self.post_cqe(false, head, c, status);
                }
            }
        }
    }
}

pub struct MockNvmeMmio(Rc<RefCell<PipelinedNvmeMock>>);
pub struct MockNvmeDma(Rc<RefCell<PipelinedNvmeMock>>);

impl MmioWindowPort for MockNvmeMmio {
    fn len(&self) -> usize {
        NVME_MIN_BAR_BYTES
    }

    fn read(&self, off: usize, _w: MmioWidth) -> Result<u64, E> {
        let s = self.0.borrow();
        Ok(match off {
            NVME_REG_CAP => 0x003F | (u64::from(s.dstrd) << 32),
            NVME_REG_CC => u64::from(s.cc),
            NVME_REG_CSTS => u64::from(s.csts),
            _ => 0,
        })
    }

    fn write(&self, off: usize, _w: MmioWidth, val: u64) -> Result<(), E> {
        let mut s = self.0.borrow_mut();
        let dstrd = s.dstrd;
        match off {
            NVME_REG_CC => {
                s.cc = val as u32;
                if (s.cc & NVME_CC_EN) != 0 {
                    s.csts = NVME_CSTS_RDY;
                } else {
                    s.csts = 0;
                    s.admin.reset_cursors();
                    s.io.reset_cursors();
                    s.pending_io.clear();
                }
            }
            NVME_REG_ASQ => s.admin.sq_iova = val,
            NVME_REG_ACQ => s.admin.cq_iova = val,
            x if x == nvme_doorbell_off(0, false, dstrd) => s.step_admin(val as u16),
            x if x == nvme_doorbell_off(1, false, dstrd) => s.step_io(val as u16),
            x if x == nvme_doorbell_off(1, true, dstrd) => s.cq_doorbells += 1,
            _ => {}
        }
        Ok(())
    }
}

impl DmaRegionPort for MockNvmeDma {
    fn iova_base(&self) -> u64 {
        NVME_IOVA
    }

    fn len(&self) -> usize {
        self.0.borrow().dma.len()
    }

    fn write_bytes(&mut self, off: usize, src: &[u8]) -> Result<(), E> {
        let mut s = self.0.borrow_mut();
        let dst = s.dma.get_mut(off..off + src.len()).ok_or(E::Overrun)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), E> {
        let s = self.0.borrow();
        let src = s.dma.get(off..off + dst.len()).ok_or(E::Overrun)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    fn fence_release(&self) {}
    fn fence_acquire(&self) {}
}

pub fn init_nvme_driver(
    mock: &Rc<RefCell<PipelinedNvmeMock>>,
) -> Option<NvmePciTransport<MockNvmeMmio, MockNvmeDma, 4>> {
    let dom_res = IsolatedBlockDomain::<4>::new(DriverClassId::BLOCK, 1, IommuDomainId(1), 512, 1);
    assert!(dom_res.is_ok());
    let Ok(mut dom) = dom_res else {
        return None;
    };
    assert_eq!(
        dom.grant_dma_window(NVME_IOVA, NVME_MIN_DMA_BYTES as u64, true),
        Ok(())
    );
    let drv = NvmePciTransport::init(
        MockNvmeMmio(Rc::clone(mock)),
        MockNvmeDma(Rc::clone(mock)),
        dom,
    );
    assert!(drv.is_ok(), "NVMe init failed: {:?}", drv.err());
    drv.ok()
}

/// In-memory block transport tracking exact write/flush counts and read-only enforcement.
pub struct AuditedMockDisk {
    pub sectors: Vec<[u8; 512]>,
    pub read_only: bool,
    pub write_count: u32,
    pub flush_count: u32,
}

impl AuditedMockDisk {
    pub fn new(num_sectors: usize, read_only: bool) -> Self {
        Self {
            sectors: vec![[0u8; 512]; num_sectors],
            read_only,
            write_count: 0,
            flush_count: 0,
        }
    }
}

impl BlockTransportPort for AuditedMockDisk {
    fn geometry(&self) -> BlockGeometry {
        BlockGeometry {
            sector_bytes: 512,
            total_sectors: self.sectors.len() as u64,
            supports_flush: true,
            read_only: self.read_only,
        }
    }

    fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), E> {
        for i in 0..(dst.len() / 512) {
            let src = self.sectors.get(lba as usize + i).ok_or(E::Overrun)?;
            dst[i * 512..(i + 1) * 512].copy_from_slice(src);
        }
        Ok(())
    }

    fn write_sectors(&mut self, lba: u64, src: &[u8], fua: bool) -> Result<(), E> {
        self.write_count += 1;
        if self.read_only {
            return Err(E::PermissionDenied);
        }
        for i in 0..(src.len() / 512) {
            let dst = self.sectors.get_mut(lba as usize + i).ok_or(E::Overrun)?;
            dst.copy_from_slice(&src[i * 512..(i + 1) * 512]);
        }
        if fua {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), E> {
        self.flush_count += 1;
        Ok(())
    }

    fn quiesce_and_reset(&mut self) -> Result<(), E> {
        Ok(())
    }
}

/// Compact portal-call harness around `StorageDaemonService` (`0` large stack frames).
pub struct StoragedHarness {
    pub svc: Box<StorageDaemonService>,
    pub page3: Box<[u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]>,
    pub seq: u32,
}

impl StoragedHarness {
    pub fn new_activated(blk: &mut AuditedMockDisk) -> Self {
        let mut h = Self {
            svc: Box::new(StorageDaemonService::ZERO),
            page3: Box::new([0u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]),
            seq: 0,
        };
        assert_eq!(
            h.call(blk, DAEMON_OP_ACTIVATE_GEN, 0, [0; 8], &[]).status,
            0
        );
        h
    }

    pub fn new_formatted(blk: &mut AuditedMockDisk) -> Self {
        let mut h = Self::new_activated(blk);
        let rep = h.attach(blk, true);
        assert_eq!(
            (rep.status, rep.results[0]),
            (0, DiskMediaState::Recovered as u64)
        );
        h
    }

    pub fn call(
        &mut self,
        blk: &mut AuditedMockDisk,
        op: u16,
        flags: u8,
        args: [u64; 8],
        payload: &[u8],
    ) -> DaemonReplyFrame {
        self.seq = self.seq.wrapping_add(1);
        if !payload.is_empty() {
            let _ = write_bytes(&mut *self.page3, 0, payload);
        }
        let frame = DaemonCallFrame {
            service_kind: DAEMON_SERVICE_STORAGED,
            op_code: op,
            write_gen: 2,
            req_seq: self.seq,
            flags,
            payload_len: payload.len() as u32,
            args,
            ..DaemonCallFrame::empty()
        }
        .seal();
        self.svc
            .handle_portal_call(&frame, &mut self.page3, Some(blk), u64::from(self.seq))
    }

    pub fn attach(&mut self, blk: &mut AuditedMockDisk, allow_fmt: bool) -> DaemonReplyFrame {
        let args = [
            STORAGED_DEFAULT_POOL_UUID,
            u64::from(allow_fmt),
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        self.call(blk, STORAGED_OP_ATTACH_RECOVER, 0, args, &[])
    }

    pub fn format_explicit(
        &mut self,
        blk: &mut AuditedMockDisk,
        vol: u64,
        ok: bool,
    ) -> DaemonReplyFrame {
        let args = [
            vol,
            u64::from(ok),
            STORAGED_DEFAULT_POOL_UUID,
            0,
            0,
            0,
            0,
            0,
        ];
        self.call(blk, STORAGED_OP_FORMAT_EXPLICIT, 0, args, &[])
    }

    pub fn mount_op(
        &mut self,
        blk: &mut AuditedMockDisk,
        op: u16,
        spec: (u64, u64, u64, u64),
        path: &[u8],
    ) -> DaemonReplyFrame {
        let (ns, rw, sess_ok, digest) = spec;
        let args = [
            1,
            ns,
            rw,
            sess_ok,
            u64::from(crc32c_abi(path)),
            digest,
            0,
            0,
        ];
        self.call(blk, op, 0, args, path)
    }

    pub fn unmount(
        &mut self,
        blk: &mut AuditedMockDisk,
        ns: u64,
        sess: u64,
        path: &[u8],
    ) -> DaemonReplyFrame {
        let args = [ns, sess, 0, u64::from(crc32c_abi(path)), 0, 0, 0, 0];
        self.call(blk, STORAGED_OP_UNMOUNT, 0, args, path)
    }

    pub fn persist(
        &mut self,
        blk: &mut AuditedMockDisk,
        flags: u8,
        obj: u64,
        vol: u64,
        sess: u64,
        data: &[u8],
    ) -> DaemonReplyFrame {
        let crc = if data.is_empty() {
            0
        } else {
            u64::from(crc32c_abi(data))
        };
        let args = [obj, crc, vol, sess, 0, 0, 0, 0];
        self.call(blk, STORAGED_OP_PERSIST_JOURNAL, flags, args, data)
    }

    pub fn stat_media(&mut self, blk: &mut AuditedMockDisk) -> DaemonReplyFrame {
        self.call(blk, STORAGED_OP_STAT_MEDIA, 0, [0; 8], &[])
    }
}
