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
fn ps2_io_wait(is_cmd: bool, write_val: Option<u8>) -> u8 {
    let (mask, want) = if write_val.is_some() {
        (PS2_STATUS_IBF, 0)
    } else {
        (
            PS2_STATUS_OBF | PS2_STATUS_AUX_DATA,
            PS2_STATUS_OBF | PS2_STATUS_AUX_DATA,
        )
    };
    for _ in 0..256u16 {
        if (ps2_io_port(true, None) & mask) == want {
            let reply = ps2_io_port(is_cmd, write_val);
            return if write_val.is_some() { 1 } else { reply };
        }
    }
    0
}

#[cfg(target_os = "none")]
#[cold]
fn send_ps2_aux(val: u8) -> u8 {
    if ps2_io_wait(true, Some(0xD4)) == 0 || ps2_io_wait(false, Some(val)) == 0 {
        return 0;
    }
    ps2_io_wait(false, None)
}

/// Bounded non-blocking i8042 AUX mouse + IntelliMouse scroll-wheel (ID=3/4) enable probe.
/// Returns `true` when 4-byte wheel packets are active, `false` for 3-byte fallback or absent AUX.
#[cold]
#[must_use]
pub fn init_ps2_intellimouse_nonblocking() -> bool {
    #[cfg(target_os = "none")]
    {
        static PROBE_SEQ: [u8; 7] = [0xF3, 200, 0xF3, 100, 0xF3, 80, 0xF2];
        let mut has_wheel = false;
        if ps2_io_wait(true, Some(0xA8)) != 0 {
            let mut last_ack = 0u8;
            for &cmd_byte in &PROBE_SEQ {
                last_ack = send_ps2_aux(cmd_byte);
            }
            if last_ack == 0xFA {
                let mouse_id = ps2_io_wait(false, None);
                has_wheel = mouse_id == 3 || mouse_id == 4;
            }
            // Restore 200 Hz reporting (probe leaves controller at 80 Hz) before enabling stream.
            static POST_SEQ: [u8; 3] = [0xF3, 200, 0xF4];
            for &b in &POST_SEQ {
                let _ = send_ps2_aux(b);
            }
        }
        has_wheel
    }
    #[cfg(not(target_os = "none"))]
    {
        false
    }
}
