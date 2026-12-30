//! x86_64 COM1/UART16550 serial driver implementing arch-neutral `os_abi::RescueTransportPort`.
//!
//! Uses strongly-typed length-prefixed binary `RescueFrame` framing (zero PTY, zero ANSI).

use os_abi::error::KernelErrorCode;
use os_abi::rescue_port::{RESCUE_MAX_FRAME_BYTES, RescueTransportPort};

pub const COM1_PORT: u16 = 0x03F8;
pub const COM2_PORT: u16 = 0x02F8;

/// Minimal audited UART 16550 port-I/O driver (`2` unsafe blocks total).
#[derive(Debug, Clone, Copy)]
pub struct Uart16550 {
    base_port: u16,
}

impl Uart16550 {
    #[must_use]
    pub const fn new(base_port: u16) -> Self {
        Self { base_port }
    }

    #[must_use]
    pub const fn com1() -> Self {
        Self::new(COM1_PORT)
    }

    #[must_use]
    pub const fn com2() -> Self {
        Self::new(COM2_PORT)
    }

    /// Probe and initialize optional UART via 16550 Scratch Register (`base + 7`, `0x5A` probe).
    #[cold]
    pub fn probe_and_init(&self) -> bool {
        self.outb(7, 0x5A);
        if self.inb(7) != 0x5A {
            return false;
        }
        self.init();
        true
    }

    #[must_use]
    pub const fn base_port(&self) -> u16 {
        self.base_port
    }

    #[inline]
    fn inb(self, offset: u16) -> u8 {
        #[cfg(any(target_os = "none", target_os = "uefi"))]
        {
            let val: u8;
            let port = self.base_port.wrapping_add(offset);
            // SAFETY: Reading UART 16550 I/O register at configured COM port in ring 0 bare-metal/UEFI mode.
            unsafe {
                core::arch::asm!("in al, dx", out("al") val, in("dx") port, options(nomem, nostack));
            }
            val
        }
        #[cfg(not(any(target_os = "none", target_os = "uefi")))]
        {
            let _ = offset;
            0
        }
    }

    #[inline]
    fn outb(self, offset: u16, value: u8) {
        #[cfg(any(target_os = "none", target_os = "uefi"))]
        {
            let port = self.base_port.wrapping_add(offset);
            // SAFETY: Writing UART 16550 I/O register at configured COM port in ring 0 bare-metal/UEFI mode.
            unsafe {
                core::arch::asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack));
            }
        }
        #[cfg(not(any(target_os = "none", target_os = "uefi")))]
        {
            let _ = (offset, value);
        }
    }

    /// Initialize UART 16550 to 115200 8N1 with FIFO enabled (no interrupts).
    #[cold]
    pub fn init(&self) {
        const SEQ: [(u8, u8); 7] = [
            (1, 0x00),
            (3, 0x80),
            (0, 0x01),
            (1, 0x00),
            (3, 0x03),
            (2, 0xC7),
            (4, 0x0B),
        ];
        for &(reg, val) in &SEQ {
            self.outb(u16::from(reg), val);
        }
    }

    pub fn write_byte(&self, byte: u8) {
        for _ in 0..131_072 {
            if (self.inb(5) & 0x20) != 0 {
                break;
            }
            core::hint::spin_loop();
        }
        self.outb(0, byte);
    }

    /// Wait (bounded) until both TX holding and shift registers are empty (`LSR.TEMT = 1`).
    pub fn flush_tx(&self) {
        for _ in 0..131_072 {
            if (self.inb(5) & 0x40) != 0 {
                break;
            }
            core::hint::spin_loop();
        }
    }

    #[inline(never)]
    pub fn write_str(&self, msg: &str) {
        for &b in msg.as_bytes() {
            self.write_byte(b);
        }
    }

    pub fn try_read_byte(&self) -> Option<u8> {
        if (self.inb(5) & 0x01) != 0 {
            Some(self.inb(0))
        } else {
            None
        }
    }
}

impl RescueTransportPort for Uart16550 {
    type Error = KernelErrorCode;

    fn write_frame(&mut self, encoded_frame: &[u8]) -> Result<(), Self::Error> {
        if encoded_frame.is_empty() || encoded_frame.len() > RESCUE_MAX_FRAME_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        let len_hdr = (encoded_frame.len() as u16).to_le_bytes();
        self.write_byte(len_hdr[0]);
        self.write_byte(len_hdr[1]);
        for &b in encoded_frame {
            self.write_byte(b);
        }
        Ok(())
    }

    fn read_frame(&mut self, out: &mut [u8]) -> Result<Option<usize>, Self::Error> {
        let Some(lo) = self.try_read_byte() else {
            return Ok(None);
        };
        let Some(hi) = self.try_read_byte() else {
            return Err(KernelErrorCode::InvalidLength);
        };
        let frame_len = usize::from(u16::from_le_bytes([lo, hi]));
        if frame_len == 0 || frame_len > RESCUE_MAX_FRAME_BYTES || frame_len > out.len() {
            return Err(KernelErrorCode::InvalidLength);
        }
        for slot in out.iter_mut().take(frame_len) {
            let Some(b) = self.try_read_byte() else {
                return Err(KernelErrorCode::InvalidLength);
            };
            *slot = b;
        }
        Ok(Some(frame_len))
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        for _ in 0..8192 {
            if (self.inb(5) & 0x40) != 0 {
                break;
            }
        }
        Ok(())
    }
}
