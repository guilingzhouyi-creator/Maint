//! Zero-unsafe Isolated CPL3 Block Driver Process (`os-blkdrv-bin`, `\EFI\OS\BLKDRV.ELF`).
//!
//! Executes strictly in isolated hardware address space `ASID=3` (`ProcessRealm::DriverHost`):
//! - Zero Ring 1 governance/storage dependencies and zero access to `ConsoleShmPortalV2`.
//! - Drives OASIS VirtIO 1.2 Modern PCI MMIO hardware directly via `os_drv_block::VirtioBlkModernTransport`
//!   with `VIRTIO_F_ACCESS_PLATFORM` (mandatory VT-d IOVA translation) and `IsolatedBlockDomain`.
//! - Serves `BlkDrvPortalV2` block requests from Ring 1 `SYSD.ELF` over dedicated 8 KiB SHM.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

mod dma_window;

use core::sync::atomic::{Ordering, fence};

use os_abi::arch_port::IommuDomainId;
use os_abi::blkdrv_shm::{
    BLKDRV_PORTAL_MAGIC, BLKDRV_REQ_FAULT_INJECT, BLKDRV_REQ_FLUSH, BLKDRV_REQ_QUIESCE,
    BLKDRV_REQ_READ, BLKDRV_REQ_WRITE, BLKDRV_SHM_BYTES, BLKDRV_SHM_DATA_OFF, BLKDRV_STATE_READY,
    BLKPORTAL_OFF_ABI_VER, BLKPORTAL_OFF_BAR_LEN, BLKPORTAL_OFF_BAR_VA, BLKPORTAL_OFF_COMMON_OFF,
    BLKPORTAL_OFF_COMPLETED_OPS, BLKPORTAL_OFF_DEVICE_OFF, BLKPORTAL_OFF_DMA_IOVA,
    BLKPORTAL_OFF_DMA_VA, BLKPORTAL_OFF_DRIVER_READY, BLKPORTAL_OFF_GRANT_EPOCH,
    BLKPORTAL_OFF_MAGIC, BLKPORTAL_OFF_NOTIFY_MULT, BLKPORTAL_OFF_NOTIFY_OFF,
    BLKPORTAL_OFF_REQ_EPOCH, BLKPORTAL_OFF_REQ_LBA, BLKPORTAL_OFF_REQ_LEN, BLKPORTAL_OFF_REQ_OP,
    BLKPORTAL_OFF_REQ_SEQ, BLKPORTAL_OFF_RESP_EPOCH, BLKPORTAL_OFF_RESP_SEQ,
    BLKPORTAL_OFF_RESP_STATUS, BLKPORTAL_OFF_SECTOR_BYTES, BLKPORTAL_OFF_STATE,
    BLKPORTAL_OFF_SUPPORTS_FLUSH, BLKPORTAL_OFF_TOTAL_SECTORS,
};
use os_abi::block_abi::{BlockTransportPort, MmioWidth, MmioWindowPort};
use os_abi::constants::{ABI_VERSION, KERN_DRV_BLK_SHM_VA};
use os_abi::device_abi::DriverClassId;
use os_abi::error::KernelErrorCode;
use os_arch_x86_64::CheckedMmioWindow;
use os_drv_block::{
    IsolatedBlockDomain, VIRTQ_MIN_DMA_BYTES, VirtioBlkBarLayout, VirtioBlkModernTransport,
};
use os_user_rt::{sys_exit_console, sys_wait_notify};

use crate::dma_window::WindowDmaRegion;

const UNMAPPED_FAULT_PROBE_VA: u64 = 0x0000_0000_0000_1000;

fn copy_shm_to_buf(
    shm: &CheckedMmioWindow,
    base_off: usize,
    dst: &mut [u8],
) -> Result<(), KernelErrorCode> {
    let mut i = 0usize;
    while i < dst.len() {
        let off = BLKDRV_SHM_DATA_OFF + base_off + i;
        if (dst.len() - i) >= 8 {
            let w = shm.read(off, MmioWidth::U64)?;
            dst[i..i + 8].copy_from_slice(&w.to_le_bytes());
            i += 8;
        } else {
            dst[i] = shm.read(off, MmioWidth::U8)? as u8;
            i += 1;
        }
    }
    Ok(())
}

fn copy_buf_to_shm(
    shm: &CheckedMmioWindow,
    base_off: usize,
    src: &[u8],
) -> Result<(), KernelErrorCode> {
    let mut i = 0usize;
    while i < src.len() {
        let off = BLKDRV_SHM_DATA_OFF + base_off + i;
        if (src.len() - i) >= 8 {
            let w = u64::from_le_bytes([
                src[i],
                src[i + 1],
                src[i + 2],
                src[i + 3],
                src[i + 4],
                src[i + 5],
                src[i + 6],
                src[i + 7],
            ]);
            shm.write(off, MmioWidth::U64, w)?;
            i += 8;
        } else {
            shm.write(off, MmioWidth::U8, u64::from(src[i]))?;
            i += 1;
        }
    }
    Ok(())
}

fn init_transport_from_portal(
    shm: &CheckedMmioWindow,
) -> Result<
    (
        VirtioBlkModernTransport<CheckedMmioWindow, WindowDmaRegion, 4>,
        u32,
    ),
    KernelErrorCode,
> {
    let magic = shm.read(BLKPORTAL_OFF_MAGIC, MmioWidth::U32)? as u32;
    let ver = shm.read(BLKPORTAL_OFF_ABI_VER, MmioWidth::U16)? as u16;
    if magic != BLKDRV_PORTAL_MAGIC || ver != ABI_VERSION {
        return Err(KernelErrorCode::InvalidMagic);
    }
    let grant_epoch = shm.read(BLKPORTAL_OFF_GRANT_EPOCH, MmioWidth::U32)? as u32;
    let bar_va = shm.read(BLKPORTAL_OFF_BAR_VA, MmioWidth::U64)?;
    let bar_len = shm.read(BLKPORTAL_OFF_BAR_LEN, MmioWidth::U32)? as usize;
    let common_off = shm.read(BLKPORTAL_OFF_COMMON_OFF, MmioWidth::U32)? as usize;
    let notify_off = shm.read(BLKPORTAL_OFF_NOTIFY_OFF, MmioWidth::U32)? as usize;
    let notify_mult = shm.read(BLKPORTAL_OFF_NOTIFY_MULT, MmioWidth::U32)? as u32;
    let device_off = shm.read(BLKPORTAL_OFF_DEVICE_OFF, MmioWidth::U32)? as usize;
    let dma_va = shm.read(BLKPORTAL_OFF_DMA_VA, MmioWidth::U64)?;
    let dma_iova = shm.read(BLKPORTAL_OFF_DMA_IOVA, MmioWidth::U64)?;

    let bar_mmio = CheckedMmioWindow::new_checked(bar_va, bar_len)?;
    let cap_lo = bar_mmio.read(device_off, MmioWidth::U32)?;
    let cap_hi = bar_mmio.read(device_off + 4, MmioWidth::U32)?;
    let hw_sectors = (cap_lo | (cap_hi << 32)).max(1);

    let dma_win = CheckedMmioWindow::new_checked(dma_va, VIRTQ_MIN_DMA_BYTES)?;
    let dma_region = WindowDmaRegion::new(dma_iova, dma_win)?;

    let mut domain =
        IsolatedBlockDomain::<4>::new(DriverClassId::BLOCK, 1, IommuDomainId(1), 512, hw_sectors)?;
    domain.grant_dma_window(dma_iova, VIRTQ_MIN_DMA_BYTES as u64, true)?;

    let layout = VirtioBlkBarLayout {
        common_off,
        notify_off,
        notify_off_multiplier: notify_mult,
        isr_off: 0,
        device_off,
    };
    let transport = VirtioBlkModernTransport::init(bar_mmio, dma_region, layout, domain, true)?;
    let geom = transport.geometry();
    shm.write(
        BLKPORTAL_OFF_TOTAL_SECTORS,
        MmioWidth::U64,
        geom.total_sectors,
    )?;
    shm.write(
        BLKPORTAL_OFF_SECTOR_BYTES,
        MmioWidth::U32,
        u64::from(geom.sector_bytes),
    )?;
    shm.write(
        BLKPORTAL_OFF_SUPPORTS_FLUSH,
        MmioWidth::U8,
        u64::from(u8::from(geom.supports_flush)),
    )?;
    shm.write(BLKPORTAL_OFF_DRIVER_READY, MmioWidth::U8, 1)?;
    shm.write(
        BLKPORTAL_OFF_STATE,
        MmioWidth::U16,
        u64::from(BLKDRV_STATE_READY),
    )?;
    fence(Ordering::Release);
    Ok((transport, grant_epoch))
}

/// Safe entry point executed inside isolated CPL3 `BLKDRV.ELF` (`ASID=3`, `ProcessRealm::DriverHost`).
pub fn run_blkdrv(shm_va: u64) -> ! {
    let base = if shm_va != 0 {
        shm_va
    } else {
        KERN_DRV_BLK_SHM_VA
    };
    let Ok(shm) = CheckedMmioWindow::new_checked(base, BLKDRV_SHM_BYTES) else {
        sys_exit_console(os_abi::KERN_USER_EXIT_PORTAL_ERR);
    };
    let Ok((mut transport, my_grant_epoch)) = init_transport_from_portal(&shm) else {
        sys_exit_console(os_abi::KERN_USER_EXIT_PORTAL_ERR);
    };

    let mut completed_ops = 0u64;
    let mut sector_buf = [0u8; 512];

    // Yield back to Ring 1 `SYSD.ELF` immediately after reporting VirtIO geometry ready.
    let _ = sys_wait_notify(0);

    loop {
        fence(Ordering::Acquire);
        let req_seq = shm.read(BLKPORTAL_OFF_REQ_SEQ, MmioWidth::U32).unwrap_or(0) as u32;
        let resp_seq = shm
            .read(BLKPORTAL_OFF_RESP_SEQ, MmioWidth::U32)
            .unwrap_or(0) as u32;
        if req_seq == 0 || req_seq == resp_seq {
            let _ = sys_wait_notify(0);
            continue;
        }

        let req_op = shm.read(BLKPORTAL_OFF_REQ_OP, MmioWidth::U32).unwrap_or(0) as u32;
        let req_lba = shm.read(BLKPORTAL_OFF_REQ_LBA, MmioWidth::U64).unwrap_or(0);
        let req_len = shm.read(BLKPORTAL_OFF_REQ_LEN, MmioWidth::U32).unwrap_or(0) as usize;
        let req_epoch = shm
            .read(BLKPORTAL_OFF_REQ_EPOCH, MmioWidth::U32)
            .unwrap_or(0) as u32;

        let res: Result<(), KernelErrorCode> = if req_epoch != my_grant_epoch {
            Err(KernelErrorCode::OwnerMismatch)
        } else {
            match req_op {
                BLKDRV_REQ_READ => {
                    if req_len == 0 || req_len > 4096 || !req_len.is_multiple_of(512) {
                        Err(KernelErrorCode::InvalidLength)
                    } else {
                        let sectors = req_len / 512;
                        let mut ok = Ok(());
                        for s in 0..sectors {
                            if let Err(e) = transport
                                .read_sectors(req_lba + s as u64, &mut sector_buf)
                                .and_then(|()| copy_buf_to_shm(&shm, s * 512, &sector_buf))
                            {
                                ok = Err(e);
                                break;
                            }
                        }
                        ok
                    }
                }
                BLKDRV_REQ_WRITE => {
                    if req_len == 0 || req_len > 4096 || !req_len.is_multiple_of(512) {
                        Err(KernelErrorCode::InvalidLength)
                    } else {
                        let sectors = req_len / 512;
                        let mut ok = Ok(());
                        for s in 0..sectors {
                            if let Err(e) = copy_shm_to_buf(&shm, s * 512, &mut sector_buf)
                                .and_then(|()| {
                                    transport.write_sectors(req_lba + s as u64, &sector_buf, false)
                                })
                            {
                                ok = Err(e);
                                break;
                            }
                        }
                        ok
                    }
                }
                BLKDRV_REQ_FLUSH => transport.flush(),
                BLKDRV_REQ_QUIESCE => transport.quiesce_and_reset(),
                BLKDRV_REQ_FAULT_INJECT => {
                    // Intentional controlled Mode 5 fault-containment probe: dereference an unmapped
                    // page (`0x1000`) inside isolated `ASID=3` to prove Ring 0 silences PCI Bus Master,
                    // unmaps VT-d DMA + flushes IOTLB, and lets Ring 1 `SYSD.ELF` restart cleanly.
                    if let Ok(bad) = CheckedMmioWindow::new_checked(UNMAPPED_FAULT_PROBE_VA, 4096) {
                        let _ = bad.read(0, MmioWidth::U32);
                    }
                    Err(KernelErrorCode::InternalCorruption)
                }
                _ => Err(KernelErrorCode::InvalidRequest),
            }
        };

        let status = match res {
            Ok(()) => {
                completed_ops = completed_ops.saturating_add(1);
                0u32
            }
            Err(e) => e as u32,
        };
        let _ = shm.write(BLKPORTAL_OFF_RESP_STATUS, MmioWidth::U32, u64::from(status));
        let _ = shm.write(
            BLKPORTAL_OFF_RESP_EPOCH,
            MmioWidth::U32,
            u64::from(my_grant_epoch),
        );
        let _ = shm.write(BLKPORTAL_OFF_COMPLETED_OPS, MmioWidth::U64, completed_ops);
        fence(Ordering::Release);
        let _ = shm.write(BLKPORTAL_OFF_RESP_SEQ, MmioWidth::U32, u64::from(req_seq));
        let _ = sys_wait_notify(0);
    }
}
