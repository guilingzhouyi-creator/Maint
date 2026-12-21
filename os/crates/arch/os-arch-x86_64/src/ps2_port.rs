//! Non-blocking bounded i8042 PS/2 keyboard & AUX mouse reader (`0` blocking busy-wait).

#[cfg(target_os = "none")]
use crate::cpu::msr::{X86_PORT_PS2_DATA, X86_PORT_PS2_STATUS};

const PS2_STATUS_OBF: u8 = 1 << 0;
const PS2_STATUS_IBF: u8 = 1 << 1;
const PS2_STATUS_AUX_DATA: u8 = 1 << 5;

/// Raw i8042 byte tagged by controller source (prevents AUX mouse bytes from stalling port `0x60`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ps2PortByte {
    Keyboard(u8),
    AuxMouse(u8),
}

/// Bounded single-instruction i8042 port I/O restricted strictly to status/command (`0x64`)
/// or data (`0x60`) ports (`is_cmd == true` -> `0x64`, `false` -> `0x60`).
#[inline(never)]
#[must_use]
pub fn ps2_io_port(is_cmd: bool, write_val: Option<u8>) -> u8 {
    #[cfg(target_os = "none")]
    {
        let port = if is_cmd {
            X86_PORT_PS2_STATUS
        } else {
            X86_PORT_PS2_DATA
        };
        // SAFETY: `port` is statically restricted to i8042 `0x64` or `0x60` at CPL0.
        unsafe {
            if let Some(val) = write_val {
                core::arch::asm!(
                    "out dx, al",
                    in("dx") port,
                    in("al") val,
                    options(nomem, nostack, preserves_flags)
                );
                0
            } else {
                let out: u8;
                core::arch::asm!(
                    "in al, dx",
                    in("dx") port,
                    out("al") out,
                    options(nomem, nostack, preserves_flags)
                );
                out
            }
        }
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (is_cmd, write_val);
        0
    }
}

/// Poll one raw PS/2 byte (keyboard or AUX mouse) without blocking.
#[must_use]
pub fn try_read_ps2_byte() -> Option<Ps2PortByte> {
    #[cfg(target_os = "none")]
    {
        let status = ps2_io_port(true, None);
        if (status & PS2_STATUS_OBF) == 0 {
            return None;
        }
        let data = ps2_io_port(false, None);
        Some(if (status & PS2_STATUS_AUX_DATA) != 0 {
            Ps2PortByte::AuxMouse(data)
        } else {
            Ps2PortByte::Keyboard(data)
        })
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (PS2_STATUS_OBF, PS2_STATUS_IBF, PS2_STATUS_AUX_DATA);
        None
    }
}

/// Poll one raw PS/2 keyboard scancode byte without blocking.
#[must_use]
pub fn try_read_ps2_scancode() -> Option<u8> {
    match try_read_ps2_byte() {
        Some(Ps2PortByte::Keyboard(sc)) => Some(sc),
        _ => None,
    }
}

#[cfg(target_os = "none")]
#[cold]
fn ps2_wait_status(mask: u8, want: u8) -> bool {
    for _ in 0..256u16 {
        if (ps2_io_port(true, None) & mask) == want {
            return true;
        }
    }
    false
}

#[cfg(target_os = "none")]
#[cold]
fn send_ps2_aux(val: u8) -> u8 {
    if !ps2_wait_status(PS2_STATUS_IBF, 0) {
        return 0;
    }
    let _ = ps2_io_port(true, Some(0xD4));
    if !ps2_wait_status(PS2_STATUS_IBF, 0) {
        return 0;
    }
    let _ = ps2_io_port(false, Some(val));
    let want = PS2_STATUS_OBF | PS2_STATUS_AUX_DATA;
    if ps2_wait_status(want, want) {
        ps2_io_port(false, None)
    } else {
        0
    }
}

/// Bounded non-blocking i8042 AUX mouse + IntelliMouse scroll-wheel (ID=3/4) enable probe.
/// Returns `true` when 4-byte wheel packets are active, `false` for 3-byte fallback or absent AUX.
#[cold]
#[inline(never)]
#[must_use]
pub fn init_ps2_intellimouse_nonblocking() -> bool {
    #[cfg(target_os = "none")]
    {
        static MAGIC_SEQ: [u8; 6] = [0xF3, 200, 0xF3, 100, 0xF3, 80];
        if !ps2_wait_status(PS2_STATUS_IBF, 0) {
            return false;
        }
        let _ = ps2_io_port(true, Some(0xA8));
        for &b in &MAGIC_SEQ {
            let _ = send_ps2_aux(b);
        }
        let dev_id = if send_ps2_aux(0xF2) == 0xFA {
            let want = PS2_STATUS_OBF | PS2_STATUS_AUX_DATA;
            if ps2_wait_status(want, want) {
                ps2_io_port(false, None)
            } else {
                0
            }
        } else {
            0
        };
        let _ = send_ps2_aux(0xF4);
        dev_id == 3 || dev_id == 4
    }
    #[cfg(not(target_os = "none"))]
    {
        false
    }
}
