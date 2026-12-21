//! Hardware-neutral PS/2 IntelliMouse (3-byte / 4-byte wheel) and VirtIO-Input pointer/wheel
//! decoders (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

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
        if self.idx == 0 {
            // Byte 0 MUST have sync bit 3 (`0x08`) set and neither X/Y overflow bit (`0xC0`) set.
            if (byte & 0x08) == 0 || (byte & 0xC0) != 0 {
                self.resync_drops = self.resync_drops.saturating_add(1);
                return None;
            }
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
            let b3 = self.buf[3];
            if self.has_5btn_ext {
                if (b3 & 0x10) != 0 {
                    buttons |= PTR_BTN_SIDE4;
                }
                if (b3 & 0x20) != 0 {
                    buttons |= PTR_BTN_SIDE5;
                }
                match b3 & 0x0F {
                    0x01 => (-1, 0),
                    0x0F => (1, 0),
                    0x02 => (0, 1),
                    0x0E => (0, -1),
                    _ => (0, 0),
                }
            } else {
                // Standard IntelliMouse (ID=3): signed 8-bit Z where -1 = wheel up -> invert to +1.
                let z = (b3 as i8) as i16;
                (z.saturating_neg(), 0)
            }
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
                    Self::REL_WHEEL => self.acc_wheel_v = self.acc_wheel_v.saturating_add(delta),
                    Self::REL_HWHEEL => self.acc_wheel_h = self.acc_wheel_h.saturating_add(delta),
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
