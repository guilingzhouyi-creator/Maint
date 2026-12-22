//! Strictly architecture-neutral offline rescue transport contract and strongly-typed
//! binary frame codec (Zero-PTY, zero ANSI escape sequences, zero shell parsing).

use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, write_bytes};
use crate::constants::ABI_RESCUE_FRAME_MAGIC;
use crate::error::KernelErrorCode;

pub const RESCUE_FRAME_HEADER_BYTES: usize = 12;
pub const RESCUE_FRAME_TRAILER_BYTES: usize = 4;
pub const RESCUE_MAX_PAYLOAD_BYTES: usize = 512;
pub const RESCUE_MAX_FRAME_BYTES: usize =
    RESCUE_FRAME_HEADER_BYTES + RESCUE_MAX_PAYLOAD_BYTES + RESCUE_FRAME_TRAILER_BYTES;

/// Closed offline rescue opcode set (7 privileged local recovery commands + auth/reply frames).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RescueOpcode {
    InspectHealth = 0x0001,
    ListTasks = 0x0002,
    StopService = 0x0003,
    FreezeDelegations = 0x0004,
    ExportEvidence = 0x0005,
    SwitchBootSlot = 0x0006,
    RecoverOwnership = 0x0007,
    ReadDiagnostics = 0x0008,
    DumpProcessTable = 0x0009,
    Challenge = 0x0080,
    AuthResponse = 0x0081,
    ReplyOk = 0x0090,
    ReplyErr = 0x0091,
}

impl RescueOpcode {
    #[inline]
    #[must_use]
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            0x0001 => Some(Self::InspectHealth),
            0x0002 => Some(Self::ListTasks),
            0x0003 => Some(Self::StopService),
            0x0004 => Some(Self::FreezeDelegations),
            0x0005 => Some(Self::ExportEvidence),
            0x0006 => Some(Self::SwitchBootSlot),
            0x0007 => Some(Self::RecoverOwnership),
            0x0008 => Some(Self::ReadDiagnostics),
            0x0009 => Some(Self::DumpProcessTable),
            0x0080 => Some(Self::Challenge),
            0x0081 => Some(Self::AuthResponse),
            0x0090 => Some(Self::ReplyOk),
            0x0091 => Some(Self::ReplyErr),
            _ => None,
        }
    }

    #[inline]
    #[must_use]
    pub const fn requires_auth(self) -> bool {
        matches!(
            self,
            Self::StopService
                | Self::FreezeDelegations
                | Self::ExportEvidence
                | Self::SwitchBootSlot
                | Self::RecoverOwnership
        )
    }
}

/// Bounded CRC32C-sealed rescue protocol frame:
/// `[Magic 4B | Seq 4B | Opcode 2B | PayloadLen 2B | Payload <= 512B | Crc32c 4B]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RescueFrame {
    pub seq: u32,
    pub opcode: RescueOpcode,
    pub payload_len: u16,
    pub payload: [u8; RESCUE_MAX_PAYLOAD_BYTES],
}

impl RescueFrame {
    #[must_use]
    pub const fn empty(seq: u32, opcode: RescueOpcode) -> Self {
        Self {
            seq,
            opcode,
            payload_len: 0,
            payload: [0u8; RESCUE_MAX_PAYLOAD_BYTES],
        }
    }

    pub fn from_payload(
        seq: u32,
        opcode: RescueOpcode,
        data: &[u8],
    ) -> Result<Self, KernelErrorCode> {
        if seq == 0 || data.len() > RESCUE_MAX_PAYLOAD_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        let mut frame = Self::empty(seq, opcode);
        frame.payload_len = data.len() as u16;
        frame.payload[..data.len()].copy_from_slice(data);
        Ok(frame)
    }

    #[must_use]
    pub fn payload_slice(&self) -> &[u8] {
        let len = usize::from(self.payload_len).min(RESCUE_MAX_PAYLOAD_BYTES);
        &self.payload[..len]
    }

    /// Encode this frame into `out` and return total encoded byte count.
    pub fn encode_into(&self, out: &mut [u8]) -> Result<usize, KernelErrorCode> {
        let plen = usize::from(self.payload_len);
        if self.seq == 0 || plen > RESCUE_MAX_PAYLOAD_BYTES {
            return Err(KernelErrorCode::InvalidField);
        }
        let total = RESCUE_FRAME_HEADER_BYTES + plen + RESCUE_FRAME_TRAILER_BYTES;
        if out.len() < total {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        let _ = write_bytes(out, 0, &ABI_RESCUE_FRAME_MAGIC.to_le_bytes());
        let _ = write_bytes(out, 4, &self.seq.to_le_bytes());
        let _ = write_bytes(out, 8, &(self.opcode as u16).to_le_bytes());
        let _ = write_bytes(out, 10, &self.payload_len.to_le_bytes());
        let _ = write_bytes(out, RESCUE_FRAME_HEADER_BYTES, &self.payload[..plen]);
        let crc = crc32c_abi(&out[..RESCUE_FRAME_HEADER_BYTES + plen]);
        let _ = write_bytes(out, RESCUE_FRAME_HEADER_BYTES + plen, &crc.to_le_bytes());
        Ok(total)
    }

    /// Strictly validate magic, sequence, closed opcode, exact length, and CRC32C.
    pub fn decode_from(raw: &[u8]) -> Result<Self, KernelErrorCode> {
        if raw.len() < RESCUE_FRAME_HEADER_BYTES + RESCUE_FRAME_TRAILER_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        let magic = read_u32_le(raw, 0);
        if magic != ABI_RESCUE_FRAME_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        let seq = read_u32_le(raw, 4);
        if seq == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let opcode =
            RescueOpcode::from_u16(read_u16_le(raw, 8)).ok_or(KernelErrorCode::UnknownOpcode)?;
        let payload_len = read_u16_le(raw, 10);
        let plen = usize::from(payload_len);
        if plen > RESCUE_MAX_PAYLOAD_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        let expected_len = RESCUE_FRAME_HEADER_BYTES + plen + RESCUE_FRAME_TRAILER_BYTES;
        if raw.len() != expected_len {
            return Err(KernelErrorCode::InvalidLength);
        }
        let body_end = RESCUE_FRAME_HEADER_BYTES + plen;
        let stored_crc = read_u32_le(raw, body_end);
        if crc32c_abi(&raw[..body_end]) != stored_crc {
            return Err(KernelErrorCode::InvalidCrc);
        }
        let mut frame = Self::empty(seq, opcode);
        frame.payload_len = payload_len;
        frame.payload[..plen].copy_from_slice(&raw[RESCUE_FRAME_HEADER_BYTES..body_end]);
        Ok(frame)
    }
}

/// Architecture-neutral local rescue transport port (implemented by UART/serial drivers on
/// each architecture or by a framebuffer/in-memory transport during recovery or testing).
pub trait RescueTransportPort {
    type Error;

    fn write_frame(&mut self, encoded_frame: &[u8]) -> Result<(), Self::Error>;
    fn read_frame(&mut self, out: &mut [u8]) -> Result<Option<usize>, Self::Error>;
    fn flush(&mut self) -> Result<(), Self::Error>;
}
