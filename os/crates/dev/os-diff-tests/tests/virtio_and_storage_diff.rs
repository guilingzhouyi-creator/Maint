//! Offline differential verification for OASIS VirtIO 1.2 Split-Virtqueue descriptor chains
//! (`VirtioBlkModernTransport`) and strictly read-only UEFI GPT/MBR/FAT32 partition probing
//! (`os_svc_storage::probe_partition_table`).

use std::cell::RefCell;
use std::rc::Rc;

use os_abi::arch_port::IommuDomainId;
use os_abi::block_abi::{
    BlockGeometry, BlockTransportPort, DmaRegionPort, MmioWidth, MmioWindowPort,
};
use os_abi::codec::{read_u16_le, read_u32_le, read_u64_le};
use os_abi::device_abi::DriverClassId;
use os_abi::error::KernelErrorCode;
use os_abi::storage_fs_abi::{PartitionDesc, PartitionScheme};
use os_drv_block::{
    IsolatedBlockDomain, VIRTQ_MIN_DMA_BYTES, VirtioBlkBarLayout, VirtioBlkModernTransport,
};
use os_svc_storage::{crc32_ieee, probe_partition_table};

const IOVA_BASE: u64 = 0x0020_0000;
const VRING_DESC_F_NEXT: u16 = 1;
const VRING_DESC_F_WRITE: u16 = 2;

/// Independent OASIS VirtIO 1.2 Split-Virtqueue reference device oracle validating every
/// descriptor chain, `VRING_DESC_F_NEXT`/`VRING_DESC_F_WRITE` flag, and `avail`/`used` wrap.
struct SpecVirtqueueOracle {
    dev_feat_sel: u32,
    drv_feat_sel: u32,
    status: u8,
    queue_size: u16,
    queue_enable: u16,
    desc_iova: u64,
    avail_iova: u64,
    used_iova: u64,
    used_idx: u16,
    dma: Vec<u8>,
    disk: Vec<u8>,
    verified_chains: u32,
    flushes: u32,
}

impl SpecVirtqueueOracle {
    fn new(sectors: usize) -> Rc<RefCell<Self>> {
        Rc::new(RefCell::new(Self {
            dev_feat_sel: 0,
            drv_feat_sel: 0,
            status: 0,
            queue_size: 8,
            queue_enable: 0,
            desc_iova: 0,
            avail_iova: 0,
            used_iova: 0,
            used_idx: 0,
            dma: vec![0u8; VIRTQ_MIN_DMA_BYTES],
            disk: vec![0u8; sectors * 512],
            verified_chains: 0,
            flushes: 0,
        }))
    }

    fn off(&self, iova: u64) -> Option<usize> {
        let rel = iova.checked_sub(IOVA_BASE)? as usize;
        (rel < self.dma.len()).then_some(rel)
    }

    fn step_spec_queue(&mut self) {
        if self.queue_enable == 0 {
            return;
        }
        let (Some(doff), Some(aoff), Some(uoff)) = (
            self.off(self.desc_iova),
            self.off(self.avail_iova),
            self.off(self.used_iova),
        ) else {
            return;
        };
        let avail_idx = read_u16_le(&self.dma, aoff + 2);
        while self.used_idx != avail_idx {
            let slot = usize::from(self.used_idx % self.queue_size);
            let head = read_u16_le(&self.dma, aoff + 4 + slot * 2);
            // Walk descriptor chain strictly per OASIS VirtIO 1.2 §2.7.5.
            let mut cur = head;
            let mut chain = Vec::new();
            for _ in 0..4 {
                let d = doff + usize::from(cur) * 16;
                let addr = read_u64_le(&self.dma, d);
                let len = read_u32_le(&self.dma, d + 8);
                let flags = read_u16_le(&self.dma, d + 12);
                let next = read_u16_le(&self.dma, d + 14);
                chain.push((addr, len, flags));
                if (flags & VRING_DESC_F_NEXT) == 0 {
                    break;
                }
                cur = next;
            }
            assert!(
                chain.len() == 2 || chain.len() == 3,
                "invalid VirtIO-Blk descriptor chain len {}",
                chain.len()
            );
            // Descriptor 0 MUST be 16-byte device-readable VirtioBlkReqHdr.
            assert_eq!(chain[0].1, 16);
            assert_eq!(chain[0].2 & VRING_DESC_F_WRITE, 0);
            let hoff_opt = self.off(chain[0].0);
            assert!(hoff_opt.is_some(), "hdr IOVA out of DMA window");
            let Some(hoff) = hoff_opt else {
                return;
            };
            let req_type = read_u32_le(&self.dma, hoff);
            let sector = read_u64_le(&self.dma, hoff + 8) as usize;
            let last = chain[chain.len() - 1];
            assert_eq!(last.1, 1);
            assert_ne!(last.2 & VRING_DESC_F_WRITE, 0);
            let soff_opt = self.off(last.0);
            assert!(soff_opt.is_some(), "status IOVA out of DMA window");
            let Some(soff) = soff_opt else {
                return;
            };

            let mut written_len = 1u32;
            match req_type {
                0 => {
                    // VIRTIO_BLK_T_IN (read)
                    assert_eq!(chain.len(), 3);
                    assert_ne!(chain[1].2 & VRING_DESC_F_WRITE, 0);
                    let len = chain[1].1 as usize;
                    let boff_opt = self.off(chain[1].0);
                    assert!(boff_opt.is_some(), "data IOVA out of DMA window");
                    let Some(boff) = boff_opt else {
                        return;
                    };
                    let start = sector * 512;
                    self.dma[boff..boff + len].copy_from_slice(&self.disk[start..start + len]);
                    written_len = len as u32 + 1;
                }
                1 => {
                    // VIRTIO_BLK_T_OUT (write)
                    assert_eq!(chain.len(), 3);
                    assert_eq!(chain[1].2 & VRING_DESC_F_WRITE, 0);
                    let len = chain[1].1 as usize;
                    let boff_opt = self.off(chain[1].0);
                    assert!(boff_opt.is_some(), "data IOVA out of DMA window");
                    let Some(boff) = boff_opt else {
                        return;
                    };
                    let start = sector * 512;
                    self.disk[start..start + len].copy_from_slice(&self.dma[boff..boff + len]);
                }
                4 => {
                    // VIRTIO_BLK_T_FLUSH
                    assert_eq!(chain.len(), 2);
                    self.flushes += 1;
                }
                other => {
                    assert_eq!(other, 0, "unexpected VirtIO-Blk req_type");
                    return;
                }
            }
            self.dma[soff] = 0; // VIRTIO_BLK_S_OK
            let uslot = usize::from(self.used_idx % self.queue_size);
            let elem = uoff + 4 + uslot * 8;
            self.dma[elem..elem + 4].copy_from_slice(&u32::from(head).to_le_bytes());
            self.dma[elem + 4..elem + 8].copy_from_slice(&written_len.to_le_bytes());
            self.used_idx = self.used_idx.wrapping_add(1);
            self.dma[uoff + 2..uoff + 4].copy_from_slice(&self.used_idx.to_le_bytes());
            self.verified_chains += 1;
        }
    }
}

struct OracleMmio(Rc<RefCell<SpecVirtqueueOracle>>);
struct OracleDma(Rc<RefCell<SpecVirtqueueOracle>>);

impl MmioWindowPort for OracleMmio {
    fn len(&self) -> usize {
        0x4000
    }
    fn read(&self, off: usize, _w: MmioWidth) -> Result<u64, KernelErrorCode> {
        let s = self.0.borrow();
        Ok(match off {
            0x004 => {
                if s.dev_feat_sel == 0 {
                    1 << 9 // VIRTIO_BLK_F_FLUSH
                } else {
                    (1 << 0) | (1 << 1) // VERSION_1 | ACCESS_PLATFORM
                }
            }
            0x014 => u64::from(s.status),
            0x018 => u64::from(s.queue_size),
            0x01C => u64::from(s.queue_enable),
            0x3000 => (s.disk.len() / 512) as u64,
            _ => 0,
        })
    }
    fn write(&self, off: usize, _w: MmioWidth, val: u64) -> Result<(), KernelErrorCode> {
        let mut s = self.0.borrow_mut();
        match off {
            0x000 => s.dev_feat_sel = val as u32,
            0x008 => s.drv_feat_sel = val as u32,
            0x014 => {
                s.status = val as u8;
                if val == 0 {
                    s.queue_enable = 0;
                    s.used_idx = 0;
                }
            }
            0x018 => s.queue_size = val as u16,
            0x01C => s.queue_enable = val as u16,
            0x020 => s.desc_iova = (s.desc_iova & !0xFFFF_FFFF) | (val & 0xFFFF_FFFF),
            0x024 => s.desc_iova = (s.desc_iova & 0xFFFF_FFFF) | ((val & 0xFFFF_FFFF) << 32),
            0x028 => s.avail_iova = (s.avail_iova & !0xFFFF_FFFF) | (val & 0xFFFF_FFFF),
            0x02C => s.avail_iova = (s.avail_iova & 0xFFFF_FFFF) | ((val & 0xFFFF_FFFF) << 32),
            0x030 => s.used_iova = (s.used_iova & !0xFFFF_FFFF) | (val & 0xFFFF_FFFF),
            0x034 => s.used_iova = (s.used_iova & 0xFFFF_FFFF) | ((val & 0xFFFF_FFFF) << 32),
            0x1000 => s.step_spec_queue(),
            _ => {}
        }
        Ok(())
    }
}

impl DmaRegionPort for OracleDma {
    fn iova_base(&self) -> u64 {
        IOVA_BASE
    }
    fn len(&self) -> usize {
        self.0.borrow().dma.len()
    }
    fn write_bytes(&mut self, offset: usize, src: &[u8]) -> Result<(), KernelErrorCode> {
        let mut s = self.0.borrow_mut();
        let dst = s
            .dma
            .get_mut(offset..offset + src.len())
            .ok_or(KernelErrorCode::Overrun)?;
        dst.copy_from_slice(src);
        Ok(())
    }
    fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<(), KernelErrorCode> {
        let s = self.0.borrow();
        let src = s
            .dma
            .get(offset..offset + dst.len())
            .ok_or(KernelErrorCode::Overrun)?;
        dst.copy_from_slice(src);
        Ok(())
    }
    fn fence_release(&self) {}
    fn fence_acquire(&self) {}
}

#[test]
fn virtio_split_virtqueue_matches_oasis_spec_across_32_wrapped_io_cycles() {
    let oracle = SpecVirtqueueOracle::new(64);
    let layout = VirtioBlkBarLayout {
        common_off: 0x0000,
        notify_off: 0x1000,
        notify_off_multiplier: 4,
        isr_off: 0x2000,
        device_off: 0x3000,
    };
    let dom_res = IsolatedBlockDomain::<8>::new(DriverClassId::BLOCK, 1, IommuDomainId(1), 512, 64);
    assert!(dom_res.is_ok());
    let Ok(mut dom) = dom_res else {
        return;
    };
    assert!(
        dom.grant_dma_window(IOVA_BASE, VIRTQ_MIN_DMA_BYTES as u64, true)
            .is_ok()
    );
    let drv_res = VirtioBlkModernTransport::<_, _, 8>::init(
        OracleMmio(Rc::clone(&oracle)),
        OracleDma(Rc::clone(&oracle)),
        layout,
        dom,
        true,
    );
    assert!(drv_res.is_ok(), "VirtIO init failed: {:?}", drv_res.err());
    let Ok(mut drv) = drv_res else {
        return;
    };

    // Exercise 32 writes + reads + flushes (wrapping Q=8 ring 12+ times) and assert byte parity.
    for i in 0..32u64 {
        let lba = i % 32;
        let mut pat = [0u8; 512];
        for (idx, b) in pat.iter_mut().enumerate() {
            *b = ((i as usize).wrapping_mul(37).wrapping_add(idx)) as u8;
        }
        assert!(drv.write_sectors(lba, &pat, (i % 4) == 0).is_ok());
        let mut readback = [0u8; 512];
        assert!(drv.read_sectors(lba, &mut readback).is_ok());
        assert_eq!(readback, pat, "sector {lba} mismatch on cycle {i}");
    }
    let st = oracle.borrow();
    assert_eq!(st.flushes, 8);
    assert_eq!(st.verified_chains, 32 * 2 + 8);
}

struct ReadOnlyAuditedDisk {
    sectors: Vec<[u8; 512]>,
    write_attempts: u32,
    flush_attempts: u32,
}

impl BlockTransportPort for ReadOnlyAuditedDisk {
    fn geometry(&self) -> BlockGeometry {
        BlockGeometry {
            sector_bytes: 512,
            total_sectors: self.sectors.len() as u64,
            supports_flush: true,
            read_only: true,
        }
    }
    fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), KernelErrorCode> {
        for i in 0..(dst.len() / 512) {
            let s = self
                .sectors
                .get(lba as usize + i)
                .ok_or(KernelErrorCode::Overrun)?;
            dst[i * 512..(i + 1) * 512].copy_from_slice(s);
        }
        Ok(())
    }
    fn write_sectors(&mut self, _lba: u64, _src: &[u8], _fua: bool) -> Result<(), KernelErrorCode> {
        self.write_attempts += 1;
        Err(KernelErrorCode::PermissionDenied)
    }
    fn flush(&mut self) -> Result<(), KernelErrorCode> {
        self.flush_attempts += 1;
        Err(KernelErrorCode::PermissionDenied)
    }
    fn quiesce_and_reset(&mut self) -> Result<(), KernelErrorCode> {
        Ok(())
    }
}

#[test]
fn gpt_and_fat32_mbr_readonly_probing_performs_zero_disk_writes_and_matches_crc32() {
    // 1. Valid UEFI GPT disk with ESP FAT32 BPB at LBA 34 (read-only audit).
    let mut disk = ReadOnlyAuditedDisk {
        sectors: vec![[0u8; 512]; 128],
        write_attempts: 0,
        flush_attempts: 0,
    };
    // Protective MBR (0xEE) at LBA 0.
    disk.sectors[0][450] = 0xEE;
    disk.sectors[0][454..458].copy_from_slice(&1u32.to_le_bytes());
    disk.sectors[0][458..462].copy_from_slice(&127u32.to_le_bytes());
    disk.sectors[0][510] = 0x55;
    disk.sectors[0][511] = 0xAA;

    // Partition entry #0 at LBA 2 (start=34, end=97 -> 64 sectors, UTF-16LE name "ESP").
    let mut entries = [0u8; 128 * 4];
    entries[0..16].copy_from_slice(&[
        0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9,
        0x3B,
    ]);
    entries[16..32].fill(0x11);
    entries[32..40].copy_from_slice(&34u64.to_le_bytes());
    entries[40..48].copy_from_slice(&97u64.to_le_bytes());
    entries[56..62].copy_from_slice(&[b'E', 0, b'S', 0, b'P', 0]);
    disk.sectors[2].copy_from_slice(&entries);

    // GPT header at LBA 1.
    let mut hdr = [0u8; 512];
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
    hdr[24..32].copy_from_slice(&1u64.to_le_bytes());
    hdr[32..40].copy_from_slice(&127u64.to_le_bytes());
    hdr[40..48].copy_from_slice(&34u64.to_le_bytes());
    hdr[48..56].copy_from_slice(&120u64.to_le_bytes());
    hdr[72..80].copy_from_slice(&2u64.to_le_bytes());
    hdr[80..84].copy_from_slice(&4u32.to_le_bytes());
    hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
    let ent_crc = crc32_ieee(&entries);
    hdr[88..92].copy_from_slice(&ent_crc.to_le_bytes());
    let hdr_crc = crc32_ieee(&hdr[..92]);
    hdr[16..20].copy_from_slice(&hdr_crc.to_le_bytes());
    disk.sectors[1] = hdr;

    // Seed valid read-only FAT32 BPB signature inside partition 0 (LBA 34).
    disk.sectors[34][11..13].copy_from_slice(&512u16.to_le_bytes());
    disk.sectors[34][13] = 1;
    disk.sectors[34][82..90].copy_from_slice(b"FAT32   ");
    disk.sectors[34][510] = 0x55;
    disk.sectors[34][511] = 0xAA;

    let mut out = [PartitionDesc::ZERO; 8];
    let res = probe_partition_table(&mut disk, &mut out);
    assert_eq!(res, Ok((PartitionScheme::Gpt, 1)));
    assert_eq!(out[0].start_lba, 34);
    assert_eq!(out[0].sector_count, 64);
    assert_eq!(out[0].name_str(), "ESP");
    assert_eq!(disk.write_attempts, 0, "GPT probe MUST perform 0 writes");
    assert_eq!(disk.flush_attempts, 0, "GPT probe MUST perform 0 flushes");

    // Corrupting one header byte MUST fail closed with InvalidCrc and 0 writes.
    disk.sectors[1][40] ^= 0xFF;
    assert_eq!(
        probe_partition_table(&mut disk, &mut out),
        Err(KernelErrorCode::InvalidCrc)
    );
    assert_eq!(disk.write_attempts, 0);
}
