//! Zero-unsafe Isolated CPL3 Block Driver Process (`os-blkdrv-bin`, `\EFI\OS\BLKDRV.ELF`).
//!
//! Executes strictly in isolated hardware address space `ASID=3` (`ProcessRealm::DriverHost`):
//! - Zero Ring 1 governance/storage dependencies and zero access to `ConsoleShmPortal`.
//! - Drives OASIS VirtIO 1.2 Modern PCI MMIO hardware directly via `os_drv_block::VirtioBlkModernTransport`
//!   with `VIRTIO_F_ACCESS_PLATFORM` (mandatory VT-d IOVA translation) and `IsolatedBlockDomain`.
//! - Implements [`os_abi::ports::DriverHostPort`] via [`BlkDrvHostState`] and serves `BlkDrvPortal`
//!   block requests from Ring 1 `SYSD.ELF` over dedicated 8 KiB SHM.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

mod dma_window;
pub mod io_loop;

use core::sync::atomic::{Ordering, fence};

use os_abi::arch_port::IommuDomainId;
use os_abi::blkdrv_shm::{
    BLKDRV_PORTAL_MAGIC, BLKDRV_SHM_BYTES, BLKDRV_STATE_READY, BLKDRV_TRANSPORT_NVME_PCIE,
    BLKDRV_TRANSPORT_VIRTIO_MODERN, BLKPORTAL_OFF_ABI_VER, BLKPORTAL_OFF_BAR_LEN,
    BLKPORTAL_OFF_BAR_VA, BLKPORTAL_OFF_COMMON_OFF, BLKPORTAL_OFF_DEVICE_OFF,
    BLKPORTAL_OFF_DMA_IOVA, BLKPORTAL_OFF_DMA_VA, BLKPORTAL_OFF_DRIVER_READY,
    BLKPORTAL_OFF_GRANT_EPOCH, BLKPORTAL_OFF_MAGIC, BLKPORTAL_OFF_NOTIFY_MULT,
    BLKPORTAL_OFF_NOTIFY_OFF, BLKPORTAL_OFF_SECTOR_BYTES, BLKPORTAL_OFF_STATE,
    BLKPORTAL_OFF_SUPPORTS_FLUSH, BLKPORTAL_OFF_TOTAL_SECTORS, BLKPORTAL_OFF_TRANSPORT_KIND,
};
use os_abi::block_abi::{BlockGeometry, BlockTransportPort, MmioWidth, MmioWindowPort};
use os_abi::constants::{ABI_VERSION, KERN_DRV_BLK_SHM_VA};
use os_abi::device_abi::DriverClassId;
use os_abi::error::KernelErrorCode;
use os_abi::ports::DriverHostPort;
use os_arch_x86_64::CheckedMmioWindow;
use os_drv_block::{
    IsolatedBlockDomain, NVME_MIN_DMA_BYTES, NvmePciTransport, VIRTQ_MIN_DMA_BYTES,
    VirtioBlkBarLayout, VirtioBlkModernTransport,
};
use os_user_rt::{sys_exit_console, sys_wait_notify};

use crate::dma_window::WindowDmaRegion;
pub use crate::io_loop::BlkDrvHostState;
use crate::io_loop::PipelinedBlockTransport;

enum ActiveBlockTransport {
    Virtio(VirtioBlkModernTransport<CheckedMmioWindow, WindowDmaRegion, 4>),
    Nvme(NvmePciTransport<CheckedMmioWindow, WindowDmaRegion, 4>),
}

impl BlockTransportPort for ActiveBlockTransport {
    fn geometry(&self) -> BlockGeometry {
        match self {
            Self::Virtio(t) => t.geometry(),
            Self::Nvme(t) => t.geometry(),
        }
    }

    fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), KernelErrorCode> {
        match self {
            Self::Virtio(t) => t.read_sectors(lba, dst),
            Self::Nvme(t) => t.read_sectors(lba, dst),
        }
    }

    fn write_sectors(&mut self, lba: u64, src: &[u8], fua: bool) -> Result<(), KernelErrorCode> {
        match self {
            Self::Virtio(t) => t.write_sectors(lba, src, fua),
            Self::Nvme(t) => t.write_sectors(lba, src, fua),
        }
    }

    fn flush(&mut self) -> Result<(), KernelErrorCode> {
        match self {
            Self::Virtio(t) => t.flush(),
            Self::Nvme(t) => t.flush(),
        }
    }

    fn quiesce_and_reset(&mut self) -> Result<(), KernelErrorCode> {
        match self {
            Self::Virtio(t) => t.quiesce_and_reset(),
            Self::Nvme(t) => t.quiesce_and_reset(),
        }
    }
}

impl PipelinedBlockTransport for ActiveBlockTransport {
    fn transfer_batch(
        &mut self,
        lba: u64,
        buf: &mut [u8],
        is_write: bool,
    ) -> Result<(), KernelErrorCode> {
        match self {
            Self::Nvme(t) if buf.len() > 512 => {
                t.transfer_sectors_pipelined(lba, buf, is_write, false)
            }
            Self::Nvme(t) => {
                if is_write {
                    t.write_sectors(lba, buf, false)
                } else {
                    t.read_sectors(lba, buf)
                }
            }
            Self::Virtio(t) => {
                for s in 0..(buf.len() / 512) {
                    let sec_lba = lba.checked_add(s as u64).ok_or(KernelErrorCode::Overrun)?;
                    let chunk = &mut buf[s * 512..(s + 1) * 512];
                    if is_write {
                        t.write_sectors(sec_lba, chunk, false)?;
                    } else {
                        t.read_sectors(sec_lba, chunk)?;
                    }
                }
                Ok(())
            }
        }
    }
}

fn init_transport_from_portal(
    shm: &CheckedMmioWindow,
) -> Result<(ActiveBlockTransport, BlkDrvHostState), KernelErrorCode> {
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
    let transport_kind = shm.read(BLKPORTAL_OFF_TRANSPORT_KIND, MmioWidth::U32)? as u32;
    let dma_va = shm.read(BLKPORTAL_OFF_DMA_VA, MmioWidth::U64)?;
    let dma_iova = shm.read(BLKPORTAL_OFF_DMA_IOVA, MmioWidth::U64)?;

    let bar_mmio = CheckedMmioWindow::new_checked(bar_va, bar_len)?;
    let transport = match transport_kind {
        BLKDRV_TRANSPORT_VIRTIO_MODERN => {
            let cap_lo = bar_mmio.read(device_off, MmioWidth::U32)?;
            let cap_hi = bar_mmio.read(device_off + 4, MmioWidth::U32)?;
            let hw_sectors = (cap_lo | (cap_hi << 32)).max(1);

            let dma_win = CheckedMmioWindow::new_checked(dma_va, VIRTQ_MIN_DMA_BYTES)?;
            let dma_region = WindowDmaRegion::new(dma_iova, dma_win)?;

            let mut domain = IsolatedBlockDomain::<4>::new(
                DriverClassId::BLOCK,
                1,
                IommuDomainId(1),
                512,
                hw_sectors,
            )?;
            domain.grant_dma_window(dma_iova, VIRTQ_MIN_DMA_BYTES as u64, true)?;

            let layout = VirtioBlkBarLayout {
                common_off,
                notify_off,
                notify_off_multiplier: notify_mult,
                isr_off: 0,
                device_off,
            };
            ActiveBlockTransport::Virtio(VirtioBlkModernTransport::init(
                bar_mmio, dma_region, layout, domain, true,
            )?)
        }
        BLKDRV_TRANSPORT_NVME_PCIE => {
            let dma_win = CheckedMmioWindow::new_checked(dma_va, NVME_MIN_DMA_BYTES)?;
            let dma_region = WindowDmaRegion::new(dma_iova, dma_win)?;

            let mut domain =
                IsolatedBlockDomain::<4>::new(DriverClassId::BLOCK, 1, IommuDomainId(1), 512, 1)?;
            domain.grant_dma_window(dma_iova, NVME_MIN_DMA_BYTES as u64, true)?;
            ActiveBlockTransport::Nvme(NvmePciTransport::init(bar_mmio, dma_region, domain)?)
        }
        _ => return Err(KernelErrorCode::Unsupported),
    };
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
    let mut host = BlkDrvHostState::ZERO;
    host.total_sectors = geom.total_sectors;
    host.supports_flush = geom.supports_flush;
    host.init_host(grant_epoch.max(1))?;
    Ok((transport, host))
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
    let Ok((mut transport, mut host)) = init_transport_from_portal(&shm) else {
        sys_exit_console(os_abi::KERN_USER_EXIT_PORTAL_ERR);
    };

    let mut io_buf = [0u8; 4096];
    let _ = sys_wait_notify(0);
    loop {
        let _ = io_loop::step_portal_request(&shm, &mut transport, &mut host, &mut io_buf);
        let _ = sys_wait_notify(0);
    }
}
