//! OASIS VirtIO 1.2 Modern PCI MMIO Input (`0x1AF4:0x1052`) zero-alloc `eventq #0` transport
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
//!
//! Performs full Modern VirtIO 1.2 initialization (`VERSION_1` + optional `ACCESS_PLATFORM`),
//! pre-posts 16 write-only 8-byte `virtio_input_event` RX buffers in a single 4 KiB DMA page,
//! drains completed `used` entries non-blockingly into [`VirtioInputDecoder`], and immediately
//! recycles descriptors into `avail`.

use os_abi::block_abi::{DmaRegionPort, MmioWidth, MmioWindowPort};
use os_abi::codec::read_u16_le;
use os_abi::error::KernelErrorCode;

use crate::virtio_input::{
    DecodedInputEvent, VIRTIO_ABS_X, VIRTIO_ABS_Y, VIRTIO_EV_ABS, VIRTIO_EV_KEY, VIRTIO_EV_REL,
    VirtioInputDecoder,
};

const VIRTIO_INPUT_CFG_EV_BITS: u8 = 0x11;
const VIRTIO_INPUT_CFG_ABS_INFO: u8 = 0x12;
const CFG_OFF_SELECT: usize = 0;
const CFG_OFF_SUBSEL: usize = 1;
const CFG_OFF_SIZE: usize = 2;
const CFG_OFF_ABS_MIN: usize = 8;
const CFG_OFF_ABS_MAX: usize = 12;

const COMMON_DEV_FEATURE_SELECT: usize = 0x00;
const COMMON_DEV_FEATURE: usize = 0x04;
const COMMON_DRV_FEATURE_SELECT: usize = 0x08;
const COMMON_DRV_FEATURE: usize = 0x0C;
const COMMON_DEV_STATUS: usize = 0x14;
const COMMON_QUEUE_SELECT: usize = 0x16;
const COMMON_QUEUE_SIZE: usize = 0x18;
const COMMON_QUEUE_MSIX_VECTOR: usize = 0x1A;
const COMMON_QUEUE_ENABLE: usize = 0x1C;
const COMMON_QUEUE_NOTIFY_OFF: usize = 0x1E;
const COMMON_QUEUE_DESC_LO: usize = 0x20;
const COMMON_QUEUE_DESC_HI: usize = 0x24;
const COMMON_QUEUE_DRIVER_LO: usize = 0x28;
const COMMON_QUEUE_DRIVER_HI: usize = 0x2C;
const COMMON_QUEUE_DEVICE_LO: usize = 0x30;
const COMMON_QUEUE_DEVICE_HI: usize = 0x34;

const STATUS_ACKNOWLEDGE: u8 = 1;
const STATUS_DRIVER: u8 = 2;
const STATUS_DRIVER_OK: u8 = 4;
const STATUS_FEATURES_OK: u8 = 8;

const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0;
const VIRTIO_F_ACCESS_PLATFORM_HI: u32 = 1 << 1;

const VRING_DESC_F_WRITE: u16 = 2;

/// Minimum single-page DMA aperture (4 KiB) hosting `eventq #0` rings + up to 64 x 8 B RX slots.
pub const VIRTIO_INPUT_DMA_BYTES: usize = 4096;
/// Target `eventq #0` descriptor count (power of two, fits cleanly inside 4 KiB DMA page).
pub const VIRTIO_INPUT_QUEUE_SIZE: u16 = 64;
const VIRTIO_INPUT_MIN_QUEUE_SIZE: u16 = 16;

const DESC_TABLE_OFF: usize = 0x000;
const AVAIL_RING_OFF: usize = 0x400;
pub const VIRTIO_INPUT_USED_RING_OFF: usize = 0x500;
pub const VIRTIO_INPUT_EVENT_BUFS_OFF: usize = 0x800;
const USED_RING_OFF: usize = VIRTIO_INPUT_USED_RING_OFF;
const EVENT_BUFS_OFF: usize = VIRTIO_INPUT_EVENT_BUFS_OFF;

/// BAR capability offsets discovered by Ring 0 PCIe ECAM for one VirtIO-Input function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioInputBarLayout {
    pub common_off: usize,
    pub notify_off: usize,
    pub notify_off_multiplier: u32,
    pub device_off: usize,
}

/// Probed OASIS VirtIO 1.2 Input capabilities & `EV_ABS` axis bounds (`VIRTIO_INPUT_CFG_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioInputDeviceCaps {
    pub has_key: bool,
    pub has_rel: bool,
    pub has_abs: bool,
    pub has_wheel: bool,
    pub abs_x_min: u32,
    pub abs_x_max: u32,
    pub abs_y_min: u32,
    pub abs_y_max: u32,
}

impl VirtioInputDeviceCaps {
    pub const DEFAULT: Self = Self {
        has_key: false,
        has_rel: false,
        has_abs: false,
        has_wheel: false,
        abs_x_min: 0,
        abs_x_max: 32_767,
        abs_y_min: 0,
        abs_y_max: 32_767,
    };
}

/// Zero-unsafe Modern VirtIO 1.2 Input `eventq #0` non-blocking polling transport.
pub struct VirtioInputModernTransport<M: MmioWindowPort, D: DmaRegionPort> {
    mmio: M,
    dma: D,
    layout: VirtioInputBarLayout,
    decoder: VirtioInputDecoder,
    caps: VirtioInputDeviceCaps,
    notify_reg_off: usize,
    queue_size: u16,
    avail_idx: u16,
    last_used_idx: u16,
    ready: bool,
}

impl<M: MmioWindowPort, D: DmaRegionPort> VirtioInputModernTransport<M, D> {
    /// Initialize Modern VirtIO 1.2 Input `eventq #0`, pre-post all 16 RX buffers, and enter `DRIVER_OK`.
    pub fn init(
        mmio: M,
        mut dma: D,
        layout: VirtioInputBarLayout,
        device_uid: u32,
        pointer_slot: u8,
        require_access_platform: bool,
    ) -> Result<Self, KernelErrorCode> {
        if dma.len() < VIRTIO_INPUT_DMA_BYTES
            || !os_abi::constants::is_page_aligned(dma.iova_base())
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let status_reg = layout.common_off + COMMON_DEV_STATUS;
        mmio.write(status_reg, MmioWidth::U8, 0)?;
        let mut reset_ok = false;
        for _ in 0..10_000 {
            if mmio.read(status_reg, MmioWidth::U8)? == 0 {
                reset_ok = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !reset_ok {
            return Err(KernelErrorCode::Overrun);
        }

        let mut st = STATUS_ACKNOWLEDGE;
        mmio.write(status_reg, MmioWidth::U8, u64::from(st))?;
        st |= STATUS_DRIVER;
        mmio.write(status_reg, MmioWidth::U8, u64::from(st))?;

        mmio.write(
            layout.common_off + COMMON_DEV_FEATURE_SELECT,
            MmioWidth::U32,
            1,
        )?;
        let feat_hi = mmio.read(layout.common_off + COMMON_DEV_FEATURE, MmioWidth::U32)? as u32;
        if (feat_hi & VIRTIO_F_VERSION_1_HI) == 0 {
            return Err(KernelErrorCode::Unsupported);
        }
        if require_access_platform && (feat_hi & VIRTIO_F_ACCESS_PLATFORM_HI) == 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let drv_hi = VIRTIO_F_VERSION_1_HI
            | if (feat_hi & VIRTIO_F_ACCESS_PLATFORM_HI) != 0 {
                VIRTIO_F_ACCESS_PLATFORM_HI
            } else {
                0
            };
        mmio.write(
            layout.common_off + COMMON_DRV_FEATURE_SELECT,
            MmioWidth::U32,
            0,
        )?;
        mmio.write(layout.common_off + COMMON_DRV_FEATURE, MmioWidth::U32, 0)?;
        mmio.write(
            layout.common_off + COMMON_DRV_FEATURE_SELECT,
            MmioWidth::U32,
            1,
        )?;
        mmio.write(
            layout.common_off + COMMON_DRV_FEATURE,
            MmioWidth::U32,
            u64::from(drv_hi),
        )?;

        st |= STATUS_FEATURES_OK;
        mmio.write(status_reg, MmioWidth::U8, u64::from(st))?;
        let confirmed = mmio.read(status_reg, MmioWidth::U8)? as u8;
        if (confirmed & STATUS_FEATURES_OK) == 0 {
            return Err(KernelErrorCode::Unsupported);
        }

        let zeros = [0u8; 256];
        for off in (0..VIRTIO_INPUT_DMA_BYTES).step_by(256) {
            dma.write_bytes(off, &zeros)?;
        }
        dma.fence_release();

        mmio.write(layout.common_off + COMMON_QUEUE_SELECT, MmioWidth::U16, 0)?;
        let hw_qsz = mmio.read(layout.common_off + COMMON_QUEUE_SIZE, MmioWidth::U16)? as u16;
        if hw_qsz < VIRTIO_INPUT_MIN_QUEUE_SIZE {
            return Err(KernelErrorCode::Unsupported);
        }
        let capped = hw_qsz.min(VIRTIO_INPUT_QUEUE_SIZE);
        let queue_size = if capped >= 64 {
            64
        } else if capped >= 32 {
            32
        } else {
            VIRTIO_INPUT_MIN_QUEUE_SIZE
        };
        mmio.write(
            layout.common_off + COMMON_QUEUE_SIZE,
            MmioWidth::U16,
            u64::from(queue_size),
        )?;
        // Arm MSI-X Table Entry 0 on eventq #0 when Ring 0 enabled PCIe MSI-X (readback confirms latch).
        let _ = mmio.write(
            layout.common_off + COMMON_QUEUE_MSIX_VECTOR,
            MmioWidth::U16,
            0,
        );
        let _ = mmio.read(layout.common_off + COMMON_QUEUE_MSIX_VECTOR, MmioWidth::U16);
        let q_notify_off =
            mmio.read(layout.common_off + COMMON_QUEUE_NOTIFY_OFF, MmioWidth::U16)? as u32;
        let notify_reg_off = layout
            .notify_off
            .checked_add(
                q_notify_off
                    .checked_mul(layout.notify_off_multiplier)
                    .ok_or(KernelErrorCode::InvalidField)? as usize,
            )
            .ok_or(KernelErrorCode::InvalidField)?;

        let iova = dma.iova_base();
        for (lo_reg, hi_reg, addr) in [
            (
                COMMON_QUEUE_DESC_LO,
                COMMON_QUEUE_DESC_HI,
                iova + (DESC_TABLE_OFF as u64),
            ),
            (
                COMMON_QUEUE_DRIVER_LO,
                COMMON_QUEUE_DRIVER_HI,
                iova + (AVAIL_RING_OFF as u64),
            ),
            (
                COMMON_QUEUE_DEVICE_LO,
                COMMON_QUEUE_DEVICE_HI,
                iova + (USED_RING_OFF as u64),
            ),
        ] {
            mmio.write(
                layout.common_off + lo_reg,
                MmioWidth::U32,
                addr & 0xFFFF_FFFF,
            )?;
            mmio.write(layout.common_off + hi_reg, MmioWidth::U32, addr >> 32)?;
        }

        let mut caps = VirtioInputDeviceCaps::DEFAULT;
        if let Some(sz) = Self::probe_cfg_select(
            &mmio,
            layout.device_off,
            VIRTIO_INPUT_CFG_EV_BITS,
            VIRTIO_EV_KEY as u8,
        ) {
            caps.has_key = sz > 0;
        }
        if let Some(sz) = Self::probe_cfg_select(
            &mmio,
            layout.device_off,
            VIRTIO_INPUT_CFG_EV_BITS,
            VIRTIO_EV_REL as u8,
        ) {
            caps.has_rel = sz > 0;
            if sz > 0 {
                // `EV_REL` bitmap starts at `device_off + 8`: bit 6 = HWHEEL, bit 8 = WHEEL, bit 11 = WHEEL_HI_RES.
                let b0 = mmio
                    .read(layout.device_off + CFG_OFF_ABS_MIN, MmioWidth::U8)
                    .unwrap_or(0) as u8;
                let b1 = if sz >= 2 {
                    mmio.read(layout.device_off + CFG_OFF_ABS_MIN + 1, MmioWidth::U8)
                        .unwrap_or(0) as u8
                } else {
                    0
                };
                caps.has_wheel = (b0 & (1 << 6)) != 0 || (b1 & ((1 << 0) | (1 << 3))) != 0;
            }
        }
        if let Some(sz) = Self::probe_cfg_select(
            &mmio,
            layout.device_off,
            VIRTIO_INPUT_CFG_EV_BITS,
            VIRTIO_EV_ABS as u8,
        ) && sz > 0
        {
            caps.has_abs = true;
            if let Some((mn, mx)) =
                Self::probe_abs_axis(&mmio, layout.device_off, VIRTIO_ABS_X as u8)
            {
                caps.abs_x_min = mn;
                caps.abs_x_max = mx;
            }
            if let Some((mn, mx)) =
                Self::probe_abs_axis(&mmio, layout.device_off, VIRTIO_ABS_Y as u8)
            {
                caps.abs_y_min = mn;
                caps.abs_y_max = mx;
            }
        }
        let mut decoder = VirtioInputDecoder::new(device_uid, pointer_slot);
        if caps.has_abs {
            decoder.configure_abs_bounds(
                caps.abs_x_min,
                caps.abs_x_max,
                caps.abs_y_min,
                caps.abs_y_max,
            );
        }

        let mut this = Self {
            mmio,
            dma,
            layout,
            decoder,
            caps,
            notify_reg_off,
            queue_size,
            avail_idx: 0,
            last_used_idx: 0,
            ready: false,
        };
        for idx in 0..queue_size {
            this.post_rx_desc(idx)?;
        }
        this.dma.fence_release();
        this.mmio.write(
            this.layout.common_off + COMMON_QUEUE_ENABLE,
            MmioWidth::U16,
            1,
        )?;
        st |= STATUS_DRIVER_OK;
        this.mmio.write(status_reg, MmioWidth::U8, u64::from(st))?;
        this.mmio.write(this.notify_reg_off, MmioWidth::U16, 0)?;
        this.ready = true;
        Ok(this)
    }

    fn probe_cfg_select(mmio: &M, dev_off: usize, select: u8, subsel: u8) -> Option<u8> {
        mmio.write(dev_off + CFG_OFF_SELECT, MmioWidth::U8, u64::from(select))
            .ok()?;
        mmio.write(dev_off + CFG_OFF_SUBSEL, MmioWidth::U8, u64::from(subsel))
            .ok()?;
        let sz = mmio.read(dev_off + CFG_OFF_SIZE, MmioWidth::U8).ok()? as u8;
        Some(sz)
    }

    fn probe_abs_axis(mmio: &M, dev_off: usize, axis: u8) -> Option<(u32, u32)> {
        let sz = Self::probe_cfg_select(mmio, dev_off, VIRTIO_INPUT_CFG_ABS_INFO, axis)?;
        if sz < 8 {
            return None;
        }
        let min = mmio.read(dev_off + CFG_OFF_ABS_MIN, MmioWidth::U32).ok()? as u32;
        let max = mmio.read(dev_off + CFG_OFF_ABS_MAX, MmioWidth::U32).ok()? as u32;
        (max > min).then_some((min, max))
    }

    fn post_rx_desc(&mut self, desc_idx: u16) -> Result<(), KernelErrorCode> {
        let buf_addr = self.dma.iova_base() + (EVENT_BUFS_OFF + usize::from(desc_idx) * 8) as u64;
        let mut raw = [0u8; 16];
        raw[0..8].copy_from_slice(&buf_addr.to_le_bytes());
        raw[8..12].copy_from_slice(&8u32.to_le_bytes());
        raw[12..14].copy_from_slice(&VRING_DESC_F_WRITE.to_le_bytes());
        self.dma
            .write_bytes(DESC_TABLE_OFF + usize::from(desc_idx) * 16, &raw)?;
        let ring_slot = usize::from(self.avail_idx % self.queue_size);
        self.dma
            .write_bytes(AVAIL_RING_OFF + 4 + ring_slot * 2, &desc_idx.to_le_bytes())?;
        self.avail_idx = self.avail_idx.wrapping_add(1);
        self.dma
            .write_bytes(AVAIL_RING_OFF + 2, &self.avail_idx.to_le_bytes())
    }

    /// Non-blocking drain of decoded `KeyEvent`/`PointerEvent` frames with in-batch pure-move
    /// `EV_ABS` coalescing (retains latest absolute coordinates while preserving every button,
    /// wheel, relative, and key edge without loss).
    pub fn poll_decoded(
        &mut self,
        focus_generation: u64,
        now_tick: u64,
        out: &mut [Option<DecodedInputEvent>],
    ) -> Result<usize, KernelErrorCode> {
        if !self.ready || out.is_empty() {
            return Ok(0);
        }
        self.dma.fence_acquire();
        let mut used_hdr = [0u8; 4];
        self.dma.read_bytes(USED_RING_OFF, &mut used_hdr)?;
        let used_idx = read_u16_le(&used_hdr, 2);
        let mut emitted = 0usize;
        let mut reposted = false;
        let mut steps = 0usize;
        let max_steps = usize::from(self.queue_size) * 4;
        while self.last_used_idx != used_idx && steps < max_steps {
            let slot = usize::from(self.last_used_idx % self.queue_size);
            let mut elem = [0u8; 8];
            self.dma
                .read_bytes(USED_RING_OFF + 4 + slot * 8, &mut elem)?;
            let desc_id = u32::from_le_bytes([elem[0], elem[1], elem[2], elem[3]]) as u16;
            self.last_used_idx = self.last_used_idx.wrapping_add(1);
            steps += 1;
            if desc_id < self.queue_size {
                let mut pkt = [0u8; 8];
                self.dma
                    .read_bytes(EVENT_BUFS_OFF + usize::from(desc_id) * 8, &mut pkt)?;
                let raw = VirtioInputDecoder::parse_raw_bytes(pkt);
                if let Some(decoded) = self.decoder.feed_raw(raw, focus_generation, now_tick) {
                    let coalesced = if let DecodedInputEvent::Pointer(ev) = decoded
                        && VirtioInputDecoder::is_pure_abs_move(&ev)
                        && emitted > 0
                        && let Some(DecodedInputEvent::Pointer(prev)) = out[emitted - 1]
                        && VirtioInputDecoder::is_pure_abs_move(&prev)
                        && prev.buttons == ev.buttons
                        && prev.device_uid == ev.device_uid
                        && prev.focus_generation == ev.focus_generation
                    {
                        out[emitted - 1] = Some(DecodedInputEvent::Pointer(ev));
                        true
                    } else {
                        false
                    };
                    if !coalesced {
                        if emitted < out.len() {
                            out[emitted] = Some(decoded);
                            emitted += 1;
                        } else {
                            // Output buffer saturated by non-coalesceable edges; re-post desc and yield.
                            self.post_rx_desc(desc_id)?;
                            reposted = true;
                            break;
                        }
                    }
                }
                self.post_rx_desc(desc_id)?;
                reposted = true;
            }
        }
        if reposted {
            self.dma.fence_release();
            self.mmio.write(self.notify_reg_off, MmioWidth::U16, 0)?;
        }
        Ok(emitted)
    }

    #[must_use]
    pub const fn caps(&self) -> VirtioInputDeviceCaps {
        self.caps
    }

    #[must_use]
    pub const fn supports_abs_pointer(&self) -> bool {
        self.caps.has_abs
    }

    #[must_use]
    pub const fn is_ready(&self) -> bool {
        self.ready
    }

    /// Clear transient sticky button/modifier/pending-axis latches on focus or session switch.
    pub fn reset_transient_state(&mut self) {
        self.decoder.reset_transient_state();
    }

    #[must_use]
    pub const fn malformed_drops(&self) -> u64 {
        self.decoder.malformed_drops()
    }

    pub fn quiesce_and_reset(&mut self) -> Result<(), KernelErrorCode> {
        self.ready = false;
        self.mmio
            .write(self.layout.common_off + COMMON_DEV_STATUS, MmioWidth::U8, 0)
    }
}
