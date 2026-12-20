//! Zero-unsafe Ring 1 `SYSD.ELF` crash-durable block persistence probe over Ring 0 VT-d +
//! Modern VirtIO-blk (`ClosedSyscallOp::DriverDmaControl`), backed by `os-svc-storage::BlockPoolStore`.

use os_abi::block_abi::{
    BLK_DMA_SUBOP_FLUSH, BLK_DMA_SUBOP_LOG_PERSIST_MARKER, BLK_DMA_SUBOP_QUERY_SECTORS,
    BLK_DMA_SUBOP_READ_SECTORS, BLK_DMA_SUBOP_WRITE_SECTORS, BlockGeometry, BlockTransportPort,
};
use os_abi::error::KernelErrorCode;
use os_svc_storage::BlockPoolStore;
use os_user_rt::{ConsoleShmPortalView, sys_driver_dma_control};

const Q2_PERSIST_POOL_UUID: u64 = 0x4741_5445_4F53_5132;
const Q2_PERSIST_OBJ_ID: u64 = 0x2026;
const Q2_PERSIST_PAYLOAD: &[u8] = b"GATEOS_Q2_VTD_VIRTIO_PERSIST_V1";
const BOUNCE_MAX_BYTES: usize = 4096;

struct SysdDmaBlockPort<'a> {
    portal: &'a mut ConsoleShmPortalView,
    total_sectors: u64,
}

impl BlockTransportPort for SysdDmaBlockPort<'_> {
    fn geometry(&self) -> BlockGeometry {
        BlockGeometry {
            sector_bytes: 512,
            total_sectors: self.total_sectors,
            supports_flush: true,
            read_only: false,
        }
    }

    fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), KernelErrorCode> {
        if dst.is_empty() || !dst.len().is_multiple_of(512) || dst.len() > BOUNCE_MAX_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        let rc = sys_driver_dma_control(BLK_DMA_SUBOP_READ_SECTORS, lba, 0, dst.len() as u64);
        if rc != 0 {
            return Err(KernelErrorCode::InternalCorruption);
        }
        let n_words = dst.len() / 4;
        self.portal.with_regions(|r| {
            if r.surface.len() < n_words {
                return Err(KernelErrorCode::BufferTooSmall);
            }
            for (i, &w) in r.surface[..n_words].iter().enumerate() {
                dst[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
            Ok(())
        })
    }

    fn write_sectors(
        &mut self,
        lba: u64,
        src: &[u8],
        flush_fua: bool,
    ) -> Result<(), KernelErrorCode> {
        if src.is_empty() || !src.len().is_multiple_of(512) || src.len() > BOUNCE_MAX_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        let n_words = src.len() / 4;
        self.portal.with_regions(|r| {
            if r.surface.len() < n_words {
                return Err(KernelErrorCode::BufferTooSmall);
            }
            for i in 0..n_words {
                let w = u32::from_le_bytes([
                    src[i * 4],
                    src[i * 4 + 1],
                    src[i * 4 + 2],
                    src[i * 4 + 3],
                ]);
                r.surface[i] = w;
            }
            Ok(())
        })?;
        let rc = sys_driver_dma_control(BLK_DMA_SUBOP_WRITE_SECTORS, lba, 0, src.len() as u64);
        if rc != 0 {
            return Err(KernelErrorCode::InternalCorruption);
        }
        if flush_fua {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), KernelErrorCode> {
        if sys_driver_dma_control(BLK_DMA_SUBOP_FLUSH, 0, 0, 0) != 0 {
            return Err(KernelErrorCode::InternalCorruption);
        }
        Ok(())
    }

    fn quiesce_and_reset(&mut self) -> Result<(), KernelErrorCode> {
        Ok(())
    }
}

/// Run cold-reboot persistence verification when Ring 0 reports an active VT-d + VirtIO-blk disk.
/// No-op (`0` overhead) on Mode 1/2 boots where `DMAR`/disk is absent (default-deny DMA).
pub fn run_boot_block_persistence_probe(portal: &mut ConsoleShmPortalView) {
    let total_sectors = sys_driver_dma_control(BLK_DMA_SUBOP_QUERY_SECTORS, 0, 0, 0);
    if total_sectors == 0 || total_sectors == u64::MAX {
        return;
    }
    let mut blk = SysdDmaBlockPort {
        portal,
        total_sectors,
    };
    let mut pool = BlockPoolStore::<16>::new(Q2_PERSIST_POOL_UUID);
    let mut read_buf = [0u8; 64];

    if let Ok(rep) = pool.recover_from_disk(&mut blk)
        && rep.recovered_records >= 1
        && let Ok(n) = pool.read_verified_object(&mut blk, Q2_PERSIST_OBJ_ID, &mut read_buf)
        && &read_buf[..n] == Q2_PERSIST_PAYLOAD
    {
        let _ = sys_driver_dma_control(BLK_DMA_SUBOP_LOG_PERSIST_MARKER, 2, 0, 0);
    } else if pool.format_fresh(&mut blk).is_ok()
        && pool
            .put_durable_object(&mut blk, Q2_PERSIST_OBJ_ID, Q2_PERSIST_PAYLOAD)
            .is_ok()
        && let Ok(n) = pool.read_verified_object(&mut blk, Q2_PERSIST_OBJ_ID, &mut read_buf)
        && &read_buf[..n] == Q2_PERSIST_PAYLOAD
    {
        let _ = sys_driver_dma_control(BLK_DMA_SUBOP_LOG_PERSIST_MARKER, 1, 0, 0);
    }

    // Scrub the temporary 4 KiB bounce region before Ring 2 `CONSOLE.ELF` paints its surface.
    blk.portal.with_regions(|r| {
        let clear_words = r.surface.len().min(BOUNCE_MAX_BYTES / 4);
        for slot in &mut r.surface[..clear_words] {
            *slot = 0;
        }
    });
}
