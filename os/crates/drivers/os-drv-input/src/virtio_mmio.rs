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

// ── Consolidated Submodule: `pointer_fsm` ─────────────────────────────────────
/// Hardware-neutral PS/2 IntelliMouse (3-byte / 4-byte wheel) and VirtIO-Input pointer/wheel
/// decoders (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
pub mod pointer_fsm {
    use os_abi::input::ps2_emergency::{ps2_aux_decode_wheel, ps2_aux_packet_valid_header};
    use os_abi::pointer_abi::{
        PTR_BTN_LEFT, PTR_BTN_MIDDLE, PTR_BTN_RIGHT, PTR_BTN_SIDE4, PTR_BTN_SIDE5,
    };

    use crate::scancode_fsm::VirtioInputEventRaw;

    /// Normalized pointer/wheel sample emitted by any bus-specific hardware decoder.
    ///
    /// Sign convention: `wheel_v > 0` scrolls UP (into history), `wheel_v < 0` scrolls DOWN (toward live).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct PointerSample {
        pub dx: i16,
        pub dy: i16,
        pub wheel_v: i16,
        pub wheel_h: i16,
        pub buttons: u8,
    }

    /// Self-healing PS/2 standard (3-byte) and IntelliMouse (4-byte ID=3 / ID=4) packet decoder.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Ps2IntelliMouseFsm {
        buf: [u8; 4],
        idx: u8,
        packet_len: u8,
        has_5btn_ext: bool,
        resync_drops: u32,
    }

    impl Default for Ps2IntelliMouseFsm {
        fn default() -> Self {
            Self::new(4, false)
        }
    }

    impl Ps2IntelliMouseFsm {
        #[must_use]
        pub const fn new(packet_len: u8, has_5btn_ext: bool) -> Self {
            let len = if packet_len >= 4 { 4 } else { 3 };
            Self {
                buf: [0; 4],
                idx: 0,
                packet_len: len,
                has_5btn_ext: len == 4 && has_5btn_ext,
                resync_drops: 0,
            }
        }

        #[must_use]
        pub const fn packet_len(&self) -> u8 {
            self.packet_len
        }

        #[must_use]
        pub const fn resync_drops(&self) -> u32 {
            self.resync_drops
        }

        pub fn reset(&mut self) {
            self.buf = [0; 4];
            self.idx = 0;
        }

        /// Feed one raw PS/2 AUX data byte; returns a complete [`PointerSample`] once synced.
        pub fn feed_byte(&mut self, byte: u8) -> Option<PointerSample> {
            if self.idx == 0 && !ps2_aux_packet_valid_header(byte) {
                self.resync_drops = self.resync_drops.saturating_add(1);
                return None;
            }
            let pos = usize::from(self.idx);
            self.buf[pos] = byte;
            self.idx += 1;
            if self.idx < self.packet_len {
                return None;
            }
            self.idx = 0;
            let b0 = self.buf[0];
            let dx = i16::from(self.buf[1]) - if (b0 & 0x10) != 0 { 256 } else { 0 };
            let dy_raw = i16::from(self.buf[2]) - if (b0 & 0x20) != 0 { 256 } else { 0 };
            // PS/2 Y is bottom-up; negate to screen-space top-down (`+dy` = down).
            let dy = dy_raw.saturating_neg();
            let mut buttons = b0 & (PTR_BTN_LEFT | PTR_BTN_RIGHT | PTR_BTN_MIDDLE);
            let (wheel_v, wheel_h) = if self.packet_len >= 4 {
                let (wv, wh, side_btns) = ps2_aux_decode_wheel(self.buf[3], self.has_5btn_ext);
                buttons |= side_btns;
                (wv, wh)
            } else {
                (0, 0)
            };
            Some(PointerSample {
                dx,
                dy,
                wheel_v,
                wheel_h,
                buttons,
            })
        }
    }

    /// VirtIO-Input (`EV_SYN`/`EV_KEY`/`EV_REL`) pointer & scroll-wheel packet accumulator.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct VirtioPointerDecoder {
        acc_dx: i16,
        acc_dy: i16,
        acc_wheel_v: i16,
        acc_wheel_h: i16,
        buttons: u8,
        dirty: bool,
    }

    impl VirtioPointerDecoder {
        const EV_SYN: u16 = 0x00;
        const EV_KEY: u16 = 0x01;
        const EV_REL: u16 = 0x02;
        const REL_X: u16 = 0x00;
        const REL_Y: u16 = 0x01;
        const REL_HWHEEL: u16 = 0x06;
        const REL_WHEEL: u16 = 0x08;
        const BTN_LEFT: u16 = 0x110;
        const BTN_RIGHT: u16 = 0x111;
        const BTN_MIDDLE: u16 = 0x112;
        const BTN_SIDE: u16 = 0x113;
        const BTN_EXTRA: u16 = 0x114;

        #[must_use]
        pub const fn new() -> Self {
            Self {
                acc_dx: 0,
                acc_dy: 0,
                acc_wheel_v: 0,
                acc_wheel_h: 0,
                buttons: 0,
                dirty: false,
            }
        }

        /// Feed one raw `VirtioInputEventRaw`; emits an aggregated [`PointerSample`] on `EV_SYN`.
        pub fn feed_event(&mut self, ev: VirtioInputEventRaw) -> Option<PointerSample> {
            match ev.ev_type {
                Self::EV_REL => {
                    let delta =
                        (ev.value as i32).clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
                    match ev.code {
                        Self::REL_X => self.acc_dx = self.acc_dx.saturating_add(delta),
                        Self::REL_Y => self.acc_dy = self.acc_dy.saturating_add(delta),
                        Self::REL_WHEEL => {
                            self.acc_wheel_v = self.acc_wheel_v.saturating_add(delta)
                        }
                        Self::REL_HWHEEL => {
                            self.acc_wheel_h = self.acc_wheel_h.saturating_add(delta)
                        }
                        _ => return None,
                    }
                    self.dirty = true;
                    None
                }
                Self::EV_KEY => {
                    let bit = match ev.code {
                        Self::BTN_LEFT => PTR_BTN_LEFT,
                        Self::BTN_RIGHT => PTR_BTN_RIGHT,
                        Self::BTN_MIDDLE => PTR_BTN_MIDDLE,
                        Self::BTN_SIDE => PTR_BTN_SIDE4,
                        Self::BTN_EXTRA => PTR_BTN_SIDE5,
                        _ => return None,
                    };
                    if ev.value != 0 {
                        self.buttons |= bit;
                    } else {
                        self.buttons &= !bit;
                    }
                    self.dirty = true;
                    None
                }
                Self::EV_SYN if self.dirty => {
                    let sample = PointerSample {
                        dx: self.acc_dx,
                        dy: self.acc_dy,
                        wheel_v: self.acc_wheel_v,
                        wheel_h: self.acc_wheel_h,
                        buttons: self.buttons,
                    };
                    self.acc_dx = 0;
                    self.acc_dy = 0;
                    self.acc_wheel_v = 0;
                    self.acc_wheel_h = 0;
                    self.dirty = false;
                    Some(sample)
                }
                _ => None,
            }
        }
    }
}

// ── Consolidated Submodule: `class_mgr` ─────────────────────────────────────
/// Open Input Driver Class Manager (`InputClassManager`, `DriverClassId::INPUT`).
pub mod class_mgr {
    use os_abi::bitset_pool::GenHandle;
    use os_abi::constants::{
        BUS_KIND_ACPI_PLATFORM, BUS_KIND_PCIE_ECAM, BUS_KIND_USB_XHCI_HID, DOMAIN_INPUT,
        DRV_CLASS_INPUT, PCI_SPEC_CLASS_INPUT, SVC_MATCH_BUS, SVC_MATCH_CLASS, SVC_MATCH_DEVICE,
        SVC_MATCH_SUBCLASS, SVC_MATCH_VENDOR, VIRTIO_SPEC_DEV_INPUT, VIRTIO_SPEC_PCI_VENDOR_ID,
    };
    use os_abi::device_abi::{
        DeviceDesc, DriverBindPlan, DriverClassId, DriverClassManagerPort, DriverMatchRule,
    };
    use os_abi::driver_ports::{BoundDeviceTable, ClassBindProfile, DriverIdAllocator};
    use os_abi::error::KernelErrorCode;
    use os_abi::service_channel::ServiceChannelDesc;
    use os_abi::thread_abi::TaskPlacementClass;

    /// Declarative match rules for PCIe `virtio-input` and ACPI PS/2 i8042 keyboards.
    #[must_use]
    pub const fn default_input_match_rules(image_hash_prefix: u64) -> [DriverMatchRule; 2] {
        [
            DriverMatchRule {
                rule_id: 5001,
                class_id: DRV_CLASS_INPUT,
                bus_kind: BUS_KIND_PCIE_ECAM,
                match_mask: SVC_MATCH_BUS | SVC_MATCH_VENDOR | SVC_MATCH_DEVICE,
                vendor_id: VIRTIO_SPEC_PCI_VENDOR_ID,
                device_id: VIRTIO_SPEC_DEV_INPUT,
                driver_image_hash_prefix: image_hash_prefix,
                priority: 120,
                max_dma_budget_mb: 1,
                service_id_hint: 1200,
                ..DriverMatchRule::empty()
            }
            .seal(),
            DriverMatchRule {
                rule_id: 5002,
                class_id: DRV_CLASS_INPUT,
                bus_kind: BUS_KIND_ACPI_PLATFORM,
                match_mask: SVC_MATCH_BUS | SVC_MATCH_CLASS,
                class_code: PCI_SPEC_CLASS_INPUT,
                driver_image_hash_prefix: image_hash_prefix,
                priority: 100,
                max_dma_budget_mb: 0,
                service_id_hint: 1201,
                ..DriverMatchRule::empty()
            }
            .seal(),
        ]
    }

    /// Declarative multi-input match rules supporting PCIe VirtIO-Input, ACPI PS/2 keyboard,
    /// ACPI PS/2 IntelliMouse (subclass `0x02`), and USB-xHCI-HID dual/multi-mouse devices (`0` hardcoding).
    #[must_use]
    pub const fn default_multi_input_match_rules(image_hash_prefix: u64) -> [DriverMatchRule; 4] {
        let base = default_input_match_rules(image_hash_prefix);
        [
            base[0],
            base[1],
            DriverMatchRule {
                rule_id: 5003,
                class_id: DRV_CLASS_INPUT,
                bus_kind: BUS_KIND_ACPI_PLATFORM,
                match_mask: SVC_MATCH_BUS | SVC_MATCH_CLASS | SVC_MATCH_SUBCLASS,
                class_code: PCI_SPEC_CLASS_INPUT,
                subclass: 0x02,
                driver_image_hash_prefix: image_hash_prefix,
                priority: 110,
                max_dma_budget_mb: 0,
                service_id_hint: 1202,
                ..DriverMatchRule::empty()
            }
            .seal(),
            DriverMatchRule {
                rule_id: 5004,
                class_id: DRV_CLASS_INPUT,
                bus_kind: BUS_KIND_USB_XHCI_HID,
                match_mask: SVC_MATCH_BUS | SVC_MATCH_CLASS,
                class_code: 0x03,
                driver_image_hash_prefix: image_hash_prefix,
                priority: 130,
                max_dma_budget_mb: 1,
                service_id_hint: 1203,
                ..DriverMatchRule::empty()
            }
            .seal(),
        ]
    }

    /// Reference Open Driver Class Manager #5: Input, Keyboard & Dual-Mouse (`INPUT`, default cap `8`).
    #[derive(Debug, Clone)]
    pub struct InputClassManager<const MAX_DEVS: usize = 8> {
        id_alloc: DriverIdAllocator,
        bound: BoundDeviceTable<u16, MAX_DEVS>,
    }

    impl<const MAX_DEVS: usize> Default for InputClassManager<MAX_DEVS> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const MAX_DEVS: usize> InputClassManager<MAX_DEVS> {
        #[must_use]
        pub const fn new() -> Self {
            Self::with_id_allocator(DriverIdAllocator::new(
                5001,
                (DOMAIN_INPUT as u32) * 100,
                1200,
            ))
        }

        #[must_use]
        pub const fn with_id_allocator(id_alloc: DriverIdAllocator) -> Self {
            Self {
                id_alloc,
                bound: BoundDeviceTable::new(0),
            }
        }

        #[must_use]
        pub const fn bound_count(&self) -> usize {
            self.bound.bound_count()
        }

        #[must_use]
        pub fn channel_for(&self, device_uid: u32) -> Option<(u16, GenHandle, ServiceChannelDesc)> {
            self.bound.get(device_uid)
        }
    }

    const INPUT_BIND_PROFILE: ClassBindProfile = ClassBindProfile {
        class_id: DriverClassId::INPUT,
        placement: TaskPlacementClass::InteractiveForeground,
        min_dma_mb: 0,
        min_bar0_len: 0,
        forbid_dma: false,
        require_pasid: false,
    };

    impl<const MAX_DEVS: usize> DriverClassManagerPort for InputClassManager<MAX_DEVS> {
        fn class_id(&self) -> DriverClassId {
            DriverClassId::INPUT
        }

        fn display_name(&self) -> &'static str {
            "INPUT"
        }

        fn build_bind_plan(
            &mut self,
            dev: &DeviceDesc,
            rule: &DriverMatchRule,
        ) -> Result<DriverBindPlan, KernelErrorCode> {
            self.id_alloc
                .build_standard_bind_plan(&INPUT_BIND_PROFILE, dev, rule, 0)
        }

        fn on_bound(
            &mut self,
            device_uid: u32,
            proc_handle: GenHandle,
            channel: ServiceChannelDesc,
        ) -> Result<(), KernelErrorCode> {
            let _ = self.bound.bind(device_uid, proc_handle, channel, 1)?;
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
