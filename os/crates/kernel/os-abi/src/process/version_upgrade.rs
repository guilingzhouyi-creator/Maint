//! Decoupled OS vs Terminal Version Descriptors, Capability Negotiation, and Signed A/B
//! Upgrade Manifest Wire ABI (`#![no_std]`, `#![forbid(unsafe_code)]`, `0` heap, `0 B` `.data`).

use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::ABI_VERSION;

pub use crate::process::upgrade_manifest::SignedUpgradeManifest;

/// Wire magics for decoupled version descriptors and signed A/B upgrade manifests.
pub const OS_VERSION_DESC_MAGIC: u32 = u32::from_le_bytes(*b"GOSV");
pub const TERMINAL_VERSION_DESC_MAGIC: u32 = u32::from_le_bytes(*b"GTRV");
pub const UPGRADE_MANIFEST_MAGIC: u32 = u32::from_le_bytes(*b"GUP1");
pub const UPGRADE_VAULT_MAGIC: u32 = u32::from_le_bytes(*b"GUV1");
pub const UPGRADE_SIG_DOMAIN: &[u8] = b"GATEOS-UPGRADE-V1";

/// Fixed wire sizes (`#[repr(C)]`, zero padding).
pub const OS_VERSION_DESC_BYTES: usize = 64;
pub const TERMINAL_VERSION_DESC_BYTES: usize = 64;
pub const UPGRADE_MANIFEST_BYTES: usize = 128;

/// Allowlisted `STORAGED.ELF` system metadata object ID for persistent A/B upgrade state.
pub const UPGRADE_STATE_VAULT_OBJ_ID: u64 = 0x0001_0030;
/// Allowlisted `STORAGED.ELF` system metadata object ID for durable `EffectReceipt` ledger.
pub const EFFECT_RECEIPT_VAULT_OBJ_ID: u64 = 0x0001_0031;

/// Boot health mask required before promoting a newly booted staged slot to LKG.
pub const UPGRADE_HEALTH_BIT_KERNEL: u32 = 1 << 0;
pub const UPGRADE_HEALTH_BIT_DAEMONS: u32 = 1 << 1;
pub const UPGRADE_HEALTH_BIT_SELFCHECK: u32 = 1 << 2;
pub const UPGRADE_REQUIRED_HEALTH_MASK: u32 =
    UPGRADE_HEALTH_BIT_KERNEL | UPGRADE_HEALTH_BIT_DAEMONS | UPGRADE_HEALTH_BIT_SELFCHECK;

/// Shared OS <-> Terminal negotiated protocol capability bitmask namespace (`P2-3`).
/// Both `OsVersionDesc::capabilities_mask` and `TerminalVersionDesc::protocol_caps` MUST use
/// these identical bit positions so bitwise intersection (`os_caps & term_caps`) is 1:1 semantic.
pub const PROTO_CAP_ZERO_PTY_RPC: u64 = 1 << 0;
pub const PROTO_CAP_STREAM_CHUNKS: u64 = 1 << 1;
pub const PROTO_CAP_SHARED_GLYPH_ATLAS: u64 = 1 << 2;
pub const PROTO_CAP_A11Y_TREE: u64 = 1 << 3;
pub const PROTO_CAP_T2_APPROVAL_MODAL: u64 = 1 << 4;
pub const PROTO_CAP_DECOUPLED_UPGRADE: u64 = 1 << 5;
pub const PROTO_CAPS_ALL_M18: u64 = PROTO_CAP_ZERO_PTY_RPC
    | PROTO_CAP_STREAM_CHUNKS
    | PROTO_CAP_SHARED_GLYPH_ATLAS
    | PROTO_CAP_A11Y_TREE
    | PROTO_CAP_T2_APPROVAL_MODAL
    | PROTO_CAP_DECOUPLED_UPGRADE;

/// Canonical OS-advertised protocol capabilities (same bit namespace as `TERM_CAP_*`).
pub const OS_CAP_DAEMON_PORTAL: u64 = PROTO_CAP_ZERO_PTY_RPC;
pub const OS_CAP_GOS1_TELEMETRY: u64 = PROTO_CAP_STREAM_CHUNKS;
pub const OS_CAP_SHADOW_SWAPCHAIN: u64 = PROTO_CAP_SHARED_GLYPH_ATLAS;
pub const OS_CAP_DURABLE_RECEIPTS: u64 = PROTO_CAP_A11Y_TREE;
pub const OS_CAP_AB_UPGRADE: u64 = PROTO_CAP_T2_APPROVAL_MODAL;
pub const OS_CAP_DECOUPLED_TERMINAL: u64 = PROTO_CAP_DECOUPLED_UPGRADE;
pub const OS_CAPS_ALL_M18: u64 = PROTO_CAPS_ALL_M18;

/// Terminal protocol capability bits negotiated against `OsVersionDesc::capabilities_mask`.
pub const TERM_CAP_ZERO_PTY: u64 = PROTO_CAP_ZERO_PTY_RPC;
pub const TERM_CAP_STREAM_CHUNKS: u64 = PROTO_CAP_STREAM_CHUNKS;
pub const TERM_CAP_SHARED_GLYPH_ATLAS: u64 = PROTO_CAP_SHARED_GLYPH_ATLAS;
pub const TERM_CAP_A11Y_TREE: u64 = PROTO_CAP_A11Y_TREE;
pub const TERM_CAP_T2_APPROVAL_MODAL: u64 = PROTO_CAP_T2_APPROVAL_MODAL;
pub const TERM_CAP_DECOUPLED_UPGRADE: u64 = PROTO_CAP_DECOUPLED_UPGRADE;
pub const TERM_CAPS_ALL_M18: u64 = PROTO_CAPS_ALL_M18;

/// Compact 32-bit packed semantic version (`(major << 16) | (minor << 8) | patch`).
/// Matches `Gos1BootEpoch::{os_ver_packed, console_ver_packed}` bit-for-bit.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SemVerPacked {
    pub major: u16,
    pub minor: u8,
    pub patch: u8,
}

impl SemVerPacked {
    pub const ZERO: Self = Self {
        major: 0,
        minor: 0,
        patch: 0,
    };

    #[inline]
    #[must_use]
    pub const fn new(major: u16, minor: u8, patch: u8) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    #[inline]
    #[must_use]
    pub const fn to_u32(self) -> u32 {
        ((self.major as u32) << 16) | ((self.minor as u32) << 8) | (self.patch as u32)
    }

    #[inline]
    #[must_use]
    pub const fn from_u32(raw: u32) -> Self {
        Self {
            major: (raw >> 16) as u16,
            minor: ((raw >> 8) & 0xFF) as u8,
            patch: (raw & 0xFF) as u8,
        }
    }

    #[inline]
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.to_u32() == 0
    }

    #[inline]
    #[must_use]
    pub const fn ge(self, other: Self) -> bool {
        self.to_u32() >= other.to_u32()
    }
}

/// Authoritative GateOS operating system release version (`5.5.0` -> `0x0005_0500`).
/// Strictly decoupled from the modernized Terminal (`os-console`) release version (`1.0.0`).
pub const GATEOS_OS_VERSION: SemVerPacked = SemVerPacked::new(5, 5, 0);
pub const GATEOS_OS_MIN_TERMINAL_VERSION: SemVerPacked = SemVerPacked::new(1, 0, 0);
pub const GATEOS_OS_MAX_TERMINAL_MAJOR: u16 = 1;
/// Default Terminal version anchor (`1.0.0` -> `0x0001_0000`, independently upgradable).
pub const GATEOS_DEFAULT_TERMINAL_VERSION: SemVerPacked = SemVerPacked::new(1, 0, 0);

/// 64-byte CRC32C-sealed OS version & A/B slot identity descriptor (`"GOSV"`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsVersionDesc {
    pub magic: u32,
    pub os_version: SemVerPacked,
    pub min_terminal_ver: SemVerPacked,
    pub abi_version: u16,
    pub max_terminal_major: u16,
    pub active_slot: u8,
    pub lkg_slot: u8,
    pub channel: u8,
    pub flags: u8,
    pub security_epoch: u32,
    pub capabilities_mask: u64,
    pub build_epoch: u32,
    pub manifest_sha256_prefix: [u8; 16],
    pub reserved: [u32; 2],
    pub crc32c: u32,
}
const _: () = assert!(core::mem::size_of::<OsVersionDesc>() == OS_VERSION_DESC_BYTES);

impl OsVersionDesc {
    // ALLOW_REASON: flat zero-alloc bare-metal constructor seals all 64 B descriptor fields at once.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub const fn new_sealed(
        os_version: SemVerPacked,
        min_terminal_ver: SemVerPacked,
        max_terminal_major: u16,
        active_slot: u8,
        lkg_slot: u8,
        security_epoch: u32,
        capabilities_mask: u64,
        manifest_sha256_prefix: [u8; 16],
    ) -> Self {
        let mut d = Self {
            magic: OS_VERSION_DESC_MAGIC,
            os_version,
            min_terminal_ver,
            abi_version: ABI_VERSION,
            max_terminal_major,
            active_slot: active_slot & 1,
            lkg_slot: lkg_slot & 1,
            channel: 0,
            flags: 0,
            security_epoch,
            build_epoch: 1,
            capabilities_mask,
            manifest_sha256_prefix,
            reserved: [0; 2],
            crc32c: 0,
        };
        let mut raw = [0u8; OS_VERSION_DESC_BYTES];
        d.write_body_into(&mut raw);
        d.crc32c = crc32c_abi(raw.split_at(OS_VERSION_DESC_BYTES - 4).0);
        d
    }

    #[must_use]
    pub const fn current_default(active_slot: u8, lkg_slot: u8, security_epoch: u32) -> Self {
        Self::new_sealed(
            GATEOS_OS_VERSION,
            GATEOS_OS_MIN_TERMINAL_VERSION,
            GATEOS_OS_MAX_TERMINAL_MAJOR,
            active_slot,
            lkg_slot,
            security_epoch,
            OS_CAPS_ALL_M18,
            [0; 16],
        )
    }

    const fn write_body_into(&self, out: &mut [u8; OS_VERSION_DESC_BYTES]) {
        let _ = write_bytes(out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(out, 4, &self.os_version.to_u32().to_le_bytes());
        let _ = write_bytes(out, 8, &self.min_terminal_ver.to_u32().to_le_bytes());
        let _ = write_bytes(out, 12, &self.abi_version.to_le_bytes());
        let _ = write_bytes(out, 14, &self.max_terminal_major.to_le_bytes());
        out[16] = self.active_slot;
        out[17] = self.lkg_slot;
        out[18] = self.channel;
        out[19] = self.flags;
        let _ = write_bytes(out, 20, &self.security_epoch.to_le_bytes());
        let _ = write_bytes(out, 24, &self.capabilities_mask.to_le_bytes());
        let _ = write_bytes(out, 32, &self.build_epoch.to_le_bytes());
        let _ = write_bytes(out, 36, &self.manifest_sha256_prefix);
        let _ = write_bytes(out, 52, &self.reserved[0].to_le_bytes());
        let _ = write_bytes(out, 56, &self.reserved[1].to_le_bytes());
    }

    #[must_use]
    pub const fn verify_crc(&self) -> bool {
        if self.magic != OS_VERSION_DESC_MAGIC || self.os_version.is_zero() {
            return false;
        }
        let mut raw = [0u8; OS_VERSION_DESC_BYTES];
        self.write_body_into(&mut raw);
        crc32c_abi(raw.split_at(OS_VERSION_DESC_BYTES - 4).0) == self.crc32c
    }

    pub fn encode_bytes(&self, out: &mut [u8]) -> Option<usize> {
        if out.len() < OS_VERSION_DESC_BYTES {
            return None;
        }
        let mut tmp = [0u8; OS_VERSION_DESC_BYTES];
        self.write_body_into(&mut tmp);
        let crc = crc32c_abi(&tmp[..OS_VERSION_DESC_BYTES - 4]);
        let _ = write_bytes(&mut tmp, OS_VERSION_DESC_BYTES - 4, &crc.to_le_bytes());
        let _ = write_bytes(out, 0, &tmp);
        Some(OS_VERSION_DESC_BYTES)
    }

    #[must_use]
    pub fn decode_and_verify(raw: &[u8]) -> Option<Self> {
        let b = raw.first_chunk::<OS_VERSION_DESC_BYTES>()?;
        let magic = read_u32_le(b, 0);
        let crc = read_u32_le(b, OS_VERSION_DESC_BYTES - 4);
        if magic != OS_VERSION_DESC_MAGIC || crc32c_abi(&b[..OS_VERSION_DESC_BYTES - 4]) != crc {
            return None;
        }
        let mut prefix = [0u8; 16];
        prefix.copy_from_slice(&b[36..52]);
        let d = Self {
            magic,
            os_version: SemVerPacked::from_u32(read_u32_le(b, 4)),
            min_terminal_ver: SemVerPacked::from_u32(read_u32_le(b, 8)),
            abi_version: read_u16_le(b, 12),
            max_terminal_major: read_u16_le(b, 14),
            active_slot: b[16],
            lkg_slot: b[17],
            channel: b[18],
            flags: b[19],
            security_epoch: read_u32_le(b, 20),
            capabilities_mask: read_u64_le(b, 24),
            build_epoch: read_u32_le(b, 32),
            manifest_sha256_prefix: prefix,
            reserved: [read_u32_le(b, 52), read_u32_le(b, 56)],
            crc32c: crc,
        };
        if d.os_version.is_zero() || d.active_slot > 1 || d.lkg_slot > 1 {
            return None;
        }
        Some(d)
    }
}

/// 64-byte CRC32C-sealed modernized Terminal version & capability descriptor (`"GTRV"`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalVersionDesc {
    pub magic: u32,
    pub terminal_version: SemVerPacked,
    pub min_os_ver: SemVerPacked,
    pub abi_version: u16,
    pub renderer_rev: u16,
    pub active_slot: u8,
    pub lkg_slot: u8,
    pub flags: u8,
    pub reserved0: u8,
    pub security_epoch: u32,
    pub protocol_caps: u64,
    pub ui_caps: u64,
    pub build_sha256_prefix: [u8; 16],
    pub build_epoch: u32,
    pub crc32c: u32,
}
const _: () = assert!(core::mem::size_of::<TerminalVersionDesc>() == TERMINAL_VERSION_DESC_BYTES);

impl TerminalVersionDesc {
    // ALLOW_REASON: flat zero-alloc bare-metal constructor seals all 64 B descriptor fields at once.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub const fn new_sealed(
        terminal_version: SemVerPacked,
        min_os_ver: SemVerPacked,
        renderer_rev: u16,
        active_slot: u8,
        lkg_slot: u8,
        security_epoch: u32,
        protocol_caps: u64,
        ui_caps: u64,
        build_sha256_prefix: [u8; 16],
    ) -> Self {
        let mut d = Self {
            magic: TERMINAL_VERSION_DESC_MAGIC,
            terminal_version,
            min_os_ver,
            abi_version: ABI_VERSION,
            renderer_rev,
            active_slot: active_slot & 1,
            lkg_slot: lkg_slot & 1,
            flags: 0,
            reserved0: 0,
            security_epoch,
            protocol_caps,
            ui_caps,
            build_sha256_prefix,
            build_epoch: 1,
            crc32c: 0,
        };
        let mut raw = [0u8; TERMINAL_VERSION_DESC_BYTES];
        d.write_body_into(&mut raw);
        d.crc32c = crc32c_abi(raw.split_at(TERMINAL_VERSION_DESC_BYTES - 4).0);
        d
    }

    const fn write_body_into(&self, out: &mut [u8; TERMINAL_VERSION_DESC_BYTES]) {
        let _ = write_bytes(out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(out, 4, &self.terminal_version.to_u32().to_le_bytes());
        let _ = write_bytes(out, 8, &self.min_os_ver.to_u32().to_le_bytes());
        let _ = write_bytes(out, 12, &self.abi_version.to_le_bytes());
        let _ = write_bytes(out, 14, &self.renderer_rev.to_le_bytes());
        out[16] = self.active_slot;
        out[17] = self.lkg_slot;
        out[18] = self.flags;
        out[19] = self.reserved0;
        let _ = write_bytes(out, 20, &self.security_epoch.to_le_bytes());
        let _ = write_bytes(out, 24, &self.protocol_caps.to_le_bytes());
        let _ = write_bytes(out, 32, &self.ui_caps.to_le_bytes());
        let _ = write_bytes(out, 40, &self.build_sha256_prefix);
        let _ = write_bytes(out, 56, &self.build_epoch.to_le_bytes());
    }

    #[must_use]
    pub const fn verify_crc(&self) -> bool {
        if self.magic != TERMINAL_VERSION_DESC_MAGIC || self.terminal_version.is_zero() {
            return false;
        }
        let mut raw = [0u8; TERMINAL_VERSION_DESC_BYTES];
        self.write_body_into(&mut raw);
        crc32c_abi(raw.split_at(TERMINAL_VERSION_DESC_BYTES - 4).0) == self.crc32c
    }

    pub fn encode_bytes(&self, out: &mut [u8]) -> Option<usize> {
        if out.len() < TERMINAL_VERSION_DESC_BYTES {
            return None;
        }
        let mut tmp = [0u8; TERMINAL_VERSION_DESC_BYTES];
        self.write_body_into(&mut tmp);
        let crc = crc32c_abi(&tmp[..TERMINAL_VERSION_DESC_BYTES - 4]);
        let _ = write_bytes(
            &mut tmp,
            TERMINAL_VERSION_DESC_BYTES - 4,
            &crc.to_le_bytes(),
        );
        let _ = write_bytes(out, 0, &tmp);
        Some(TERMINAL_VERSION_DESC_BYTES)
    }

    #[must_use]
    pub fn decode_and_verify(raw: &[u8]) -> Option<Self> {
        let b = raw.first_chunk::<TERMINAL_VERSION_DESC_BYTES>()?;
        let magic = read_u32_le(b, 0);
        let crc = read_u32_le(b, TERMINAL_VERSION_DESC_BYTES - 4);
        if magic != TERMINAL_VERSION_DESC_MAGIC
            || crc32c_abi(&b[..TERMINAL_VERSION_DESC_BYTES - 4]) != crc
        {
            return None;
        }
        let mut prefix = [0u8; 16];
        prefix.copy_from_slice(&b[40..56]);
        let d = Self {
            magic,
            terminal_version: SemVerPacked::from_u32(read_u32_le(b, 4)),
            min_os_ver: SemVerPacked::from_u32(read_u32_le(b, 8)),
            abi_version: read_u16_le(b, 12),
            renderer_rev: read_u16_le(b, 14),
            active_slot: b[16],
            lkg_slot: b[17],
            flags: b[18],
            reserved0: b[19],
            security_epoch: read_u32_le(b, 20),
            protocol_caps: read_u64_le(b, 24),
            ui_caps: read_u64_le(b, 32),
            build_sha256_prefix: prefix,
            build_epoch: read_u32_le(b, 56),
            crc32c: crc,
        };
        if d.terminal_version.is_zero() || d.active_slot > 1 || d.lkg_slot > 1 {
            return None;
        }
        Some(d)
    }
}

/// Fail-closed incompatibility reasons for OS <-> Terminal version negotiation.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionCompatReason {
    Ok = 0,
    CorruptDescriptor = 1,
    AbiMismatch = 2,
    OsTooOldForTerminal = 3,
    TerminalTooOldForOs = 4,
    TerminalMajorExceedsOs = 5,
}

/// Negotiated compatibility verdict between independent OS and Terminal version descriptors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionCompatVerdict {
    Compatible {
        negotiated_caps: u64,
    },
    DegradedFeatures {
        negotiated_caps: u64,
        missing_caps: u64,
    },
    Incompatible {
        reason: VersionCompatReason,
    },
}

/// Deterministically negotiate compatibility between decoupled OS and Terminal descriptors.
#[must_use]
pub const fn negotiate_os_terminal_compat(
    os: &OsVersionDesc,
    term: &TerminalVersionDesc,
) -> VersionCompatVerdict {
    if !os.verify_crc() || !term.verify_crc() {
        return VersionCompatVerdict::Incompatible {
            reason: VersionCompatReason::CorruptDescriptor,
        };
    }
    if os.abi_version != term.abi_version || os.abi_version == 0 {
        return VersionCompatVerdict::Incompatible {
            reason: VersionCompatReason::AbiMismatch,
        };
    }
    if !os.os_version.ge(term.min_os_ver) {
        return VersionCompatVerdict::Incompatible {
            reason: VersionCompatReason::OsTooOldForTerminal,
        };
    }
    if !term.terminal_version.ge(os.min_terminal_ver) {
        return VersionCompatVerdict::Incompatible {
            reason: VersionCompatReason::TerminalTooOldForOs,
        };
    }
    if os.max_terminal_major != 0 && term.terminal_version.major > os.max_terminal_major {
        return VersionCompatVerdict::Incompatible {
            reason: VersionCompatReason::TerminalMajorExceedsOs,
        };
    }
    let negotiated_caps = os.capabilities_mask & term.protocol_caps;
    let missing_caps = term.protocol_caps & !negotiated_caps;
    if missing_caps == 0 {
        VersionCompatVerdict::Compatible { negotiated_caps }
    } else {
        VersionCompatVerdict::DegradedFeatures {
            negotiated_caps,
            missing_caps,
        }
    }
}

/// Strictly decoupled upgrade target tracks: OS image upgrades never mutate Terminal A/B slots.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeTargetKind {
    OsImage = 1,
    TerminalBundle = 2,
}

impl UpgradeTargetKind {
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::OsImage),
            2 => Some(Self::TerminalBundle),
            _ => None,
        }
    }
}

/// A/B slot lifecycle phase for one independent upgrade track.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AbTrackPhase {
    #[default]
    Idle = 0,
    StagedVerified = 1,
    PendingBootConfirm = 2,
    RolledBackToLkg = 3,
}

impl AbTrackPhase {
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Idle),
            1 => Some(Self::StagedVerified),
            2 => Some(Self::PendingBootConfirm),
            3 => Some(Self::RolledBackToLkg),
            _ => None,
        }
    }
}

/// Sub-operation selector for `STORAGED_OP_UPGRADE_CTL` (`0x0210`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeCtlSubOp {
    Status = 1,
    StageVerify = 2,
    CommitT2 = 3,
    ConfirmHealth = 4,
    RollbackT2 = 5,
    OnBootCheck = 6,
    RegisterKey = 7,
    RevokeKey = 8,
}

impl UpgradeCtlSubOp {
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Status),
            2 => Some(Self::StageVerify),
            3 => Some(Self::CommitT2),
            4 => Some(Self::ConfirmHealth),
            5 => Some(Self::RollbackT2),
            6 => Some(Self::OnBootCheck),
            7 => Some(Self::RegisterKey),
            8 => Some(Self::RevokeKey),
            _ => None,
        }
    }
}

// ── Consolidated Submodule: `rescue_port` ─────────────────────────────────────
/// Strictly architecture-neutral offline rescue transport contract and strongly-typed
/// binary frame codec (Zero-PTY, zero ANSI escape sequences, zero shell parsing).
pub mod rescue_port {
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
            let opcode = RescueOpcode::from_u16(read_u16_le(raw, 8))
                .ok_or(KernelErrorCode::UnknownOpcode)?;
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
}
