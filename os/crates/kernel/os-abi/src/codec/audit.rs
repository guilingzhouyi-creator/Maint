//! Canonical Option-B Ring 0 audit record (`MacAuditEntry <= 96 B`) and lightweight
//! keyed symmetric PRF (`siphash24_128`) + zero-SHA T0 summary helper (`fast_summary16`).

/// Fixed 96-byte cache-aligned Ring 0 audit entry (Option B: zero Merkle tree in Ring 0).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MacAuditEntry {
    pub seq: u64,
    pub policy_epoch: u64,
    pub tool_id: u32,
    pub domain_id: u16,
    pub error_code: u16,
    pub decision: u8,
    pub reserved: [u8; 7],
    pub args_sha256_prefix: [u8; 16],
    pub uri_sha256_prefix: [u8; 16],
    pub prev_mac: [u8; 16],
    pub mac: [u8; 16],
}

const _: () = {
    assert!(core::mem::size_of::<MacAuditEntry>() <= 96);
    assert!(core::mem::size_of::<MacAuditEntry>() == 96);
    assert!(core::mem::align_of::<MacAuditEntry>() == 8);
};

impl MacAuditEntry {
    /// Deterministic 80-byte MAC input serialization (all payload + link fields excluding `mac`).
    #[must_use]
    pub fn serialize_mac_input(&self) -> [u8; 80] {
        let mut buf = [0u8; 80];
        buf[0..8].copy_from_slice(&self.seq.to_le_bytes());
        buf[8..16].copy_from_slice(&self.policy_epoch.to_le_bytes());
        buf[16..20].copy_from_slice(&self.tool_id.to_le_bytes());
        buf[20..22].copy_from_slice(&self.domain_id.to_le_bytes());
        buf[22..24].copy_from_slice(&self.error_code.to_le_bytes());
        buf[24] = self.decision;
        buf[25..32].copy_from_slice(&self.reserved);
        buf[32..48].copy_from_slice(&self.prev_mac);
        buf[48..64].copy_from_slice(&self.args_sha256_prefix);
        buf[64..80].copy_from_slice(&self.uri_sha256_prefix);
        buf
    }

    /// Zero-copy register-packed 10-word representation bit-identical to `serialize_mac_input()`.
    #[inline(always)]
    #[must_use]
    pub const fn to_mac_words10(&self) -> [u64; 10] {
        use crate::codec::read_u64_le;
        let w2 = (self.tool_id as u64)
            | ((self.domain_id as u64) << 32)
            | ((self.error_code as u64) << 48);
        let w3 = u64::from_le_bytes([
            self.decision,
            self.reserved[0],
            self.reserved[1],
            self.reserved[2],
            self.reserved[3],
            self.reserved[4],
            self.reserved[5],
            self.reserved[6],
        ]);
        [
            self.seq,
            self.policy_epoch,
            w2,
            w3,
            read_u64_le(&self.prev_mac, 0),
            read_u64_le(&self.prev_mac, 8),
            read_u64_le(&self.args_sha256_prefix, 0),
            read_u64_le(&self.args_sha256_prefix, 8),
            read_u64_le(&self.uri_sha256_prefix, 0),
            read_u64_le(&self.uri_sha256_prefix, 8),
        ]
    }
}

#[inline(always)]
const fn sip_round(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13);
    v[1] ^= v[0];
    v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(16);
    v[3] ^= v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(21);
    v[3] ^= v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(17);
    v[1] ^= v[2];
    v[2] = v[2].rotate_left(32);
}

/// Single-pass standard SipHash-2-4-128 keyed directly by derived `(k0, k1)` (no raw key kept in RAM).
#[inline]
#[must_use]
pub fn siphash24_128_keyed(k0: u64, k1: u64, bytes: &[u8]) -> [u8; 16] {
    siphash24_128_k(k0, k1, bytes)
}

/// Single-pass standard SipHash-2-4-128 (`v1 ^= 0xee`, `v2 ^= 0xee`, `v1 ^= 0xdd`).
#[inline]
fn siphash24_128_k(k0: u64, k1: u64, bytes: &[u8]) -> [u8; 16] {
    let mut v = [
        k0 ^ 0x736F_6D65_7073_6575,
        k1 ^ 0x646F_7261_6E64_6F6D ^ 0xEE,
        k0 ^ 0x6C79_6765_6E65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    let chunks = bytes.len() / 8;
    let mut i = 0usize;
    while i < chunks {
        let off = i * 8;
        let m = u64::from_le_bytes([
            bytes[off],
            bytes[off + 1],
            bytes[off + 2],
            bytes[off + 3],
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]);
        v[3] ^= m;
        sip_round(&mut v);
        sip_round(&mut v);
        v[0] ^= m;
        i += 1;
    }
    let rem_off = chunks * 8;
    let rem = bytes.len() - rem_off;
    let mut tail = ((bytes.len() as u64) & 0xFF) << 56;
    let mut r = 0usize;
    while r < rem {
        tail |= u64::from(bytes[rem_off + r]) << (r * 8);
        r += 1;
    }
    v[3] ^= tail;
    sip_round(&mut v);
    sip_round(&mut v);
    v[0] ^= tail;

    v[2] ^= 0xEE;
    sip_round(&mut v);
    sip_round(&mut v);
    sip_round(&mut v);
    sip_round(&mut v);
    let lo = v[0] ^ v[1] ^ v[2] ^ v[3];

    v[1] ^= 0xDD;
    sip_round(&mut v);
    sip_round(&mut v);
    sip_round(&mut v);
    sip_round(&mut v);
    let hi = v[0] ^ v[1] ^ v[2] ^ v[3];

    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&lo.to_le_bytes());
    out[8..16].copy_from_slice(&hi.to_le_bytes());
    out
}

/// Pre-derive the `(k0, k1)` SipHash-2-4-128 key words once from a 32-byte key.
#[inline(always)]
#[must_use]
pub const fn siphash_derive_keys(key: &[u8; 32]) -> (u64, u64) {
    use crate::codec::read_u64_le;
    let k0 = read_u64_le(key, 0) ^ read_u64_le(key, 16).rotate_left(17);
    let k1 = read_u64_le(key, 8) ^ read_u64_le(key, 24).rotate_left(31);
    (k0, k1)
}

/// Register-native SipHash-2-4-128 over an exact 80-byte (`[u64; 10]`) audit payload.
/// Bit-identical to `siphash24_128(key, &entry.serialize_mac_input())` with zero byte-copy buffer.
#[inline(always)]
#[must_use]
pub fn siphash24_128_words10(k0: u64, k1: u64, words: [u64; 10]) -> [u8; 16] {
    let mut v = [
        k0 ^ 0x736F_6D65_7073_6575,
        k1 ^ 0x646F_7261_6E64_6F6D ^ 0xEE,
        k0 ^ 0x6C79_6765_6E65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    macro_rules! absorb {
        ($m:expr) => {{
            let m = $m;
            v[3] ^= m;
            sip_round(&mut v);
            sip_round(&mut v);
            v[0] ^= m;
        }};
    }
    absorb!(words[0]);
    absorb!(words[1]);
    absorb!(words[2]);
    absorb!(words[3]);
    absorb!(words[4]);
    absorb!(words[5]);
    absorb!(words[6]);
    absorb!(words[7]);
    absorb!(words[8]);
    absorb!(words[9]);
    // Exact 80-byte length trailer: `(80u64 & 0xFF) << 56`.
    absorb!(80u64 << 56);

    v[2] ^= 0xEE;
    sip_round(&mut v);
    sip_round(&mut v);
    sip_round(&mut v);
    sip_round(&mut v);
    let lo = v[0] ^ v[1] ^ v[2] ^ v[3];

    v[1] ^= 0xDD;
    sip_round(&mut v);
    sip_round(&mut v);
    sip_round(&mut v);
    sip_round(&mut v);
    let hi = v[0] ^ v[1] ^ v[2] ^ v[3];

    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&lo.to_le_bytes());
    out[8..16].copy_from_slice(&hi.to_le_bytes());
    out
}

/// Lightweight 128-bit keyed symmetric MAC (`SipHash-2-4-128`, single pass, zero SHA-256).
#[must_use]
pub fn siphash24_128(key: &[u8; 32], bytes: &[u8]) -> [u8; 16] {
    let (k0, k1) = siphash_derive_keys(key);
    siphash24_128_k(k0, k1, bytes)
}

/// Non-cryptographic domain-separated 16-byte summary for fast-path logging without SHA-256
/// (single-pass SipHash-2-4-128).
#[must_use]
pub fn fast_summary16(domain: &[u8; 8], bytes: &[u8]) -> [u8; 16] {
    use crate::codec::read_u64_le;
    let k0 = read_u64_le(domain, 0);
    let k1 = 0x9E37_79B9_7F4A_7C15_u64 ^ (bytes.len() as u64);
    siphash24_128_k(k0, k1, bytes)
}

// ── Consolidated Submodule: `error` ─────────────────────────────────────
/// Deterministic machine-readable kernel error codes shared by ABI, TCB, and Ring 1 codecs.
pub mod error {
    /// Canonical kernel/ABI error codes (`u16`, stable discriminants; `0` = success).
    #[repr(u16)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum KernelErrorCode {
        Ok = 0,
        InvalidMagic = 1,
        UnsupportedVersion = 2,
        InvalidLength = 3,
        InvalidField = 4,
        InvalidCrc = 5,
        ReservedNonZero = 6,
        UnknownFlag = 7,
        UnknownOpcode = 8,
        InvalidUri = 9,
        UriTooLong = 10,
        InvalidPolicy = 11,
        PolicyDowngradeDenied = 12,
        PolicyNoOp = 13,
        PolicyEpochOverflow = 14,
        ReceiptSeqOverflow = 15,
        StalePolicyEpoch = 16,
        IdentityMismatch = 17,
        PrincipalDenied = 18,
        TierDenied = 19,
        ApprovalRequired = 20,
        ApprovalConflict = 21,
        ApprovalExpired = 22,
        ApprovalConsumed = 23,
        ApprovalQueueFull = 24,
        CapTableFull = 25,
        OwnerMismatch = 26,
        InvalidGeneration = 27,
        CapRetired = 28,
        PermissionDenied = 29,
        CorruptCdt = 30,
        CdtQueueFull = 31,
        EpochBitmapFull = 32,
        ReplyConsumed = 33,
        BudgetExhausted = 34,
        BudgetContextRevoked = 35,
        NamespaceDenied = 36,
        MountCapRevoked = 37,
        InvalidMountFlags = 38,
        ResourceNotFound = 39,
        ToolNotFound = 40,
        ProviderConflict = 41,
        BackpressureFull = 42,
        ShmPoisoned = 43,
        ProtocolError = 44,
        NotInitialized = 45,
        UnsupportedOpcode = 46,
        UnsupportedArch = 47,
        Unsupported = 48,
        InternalCorruption = 49,
        InvalidTransfer = 50,
        EntropyUnavailable = 51,
        QuotaExceeded = 52,
        InvalidCdtParent = 53,
        SlotNotFound = 54,
        InvalidObjectKind = 55,
        InvalidRights = 56,
        BufferTooSmall = 57,
        Suspended = 58,
        InvalidRequest = 59,
        Overrun = 60,
        Cancelled = 61,
        Busy = 62,
    }

    impl KernelErrorCode {
        const ALL: [Self; 63] = [
            Self::Ok,
            Self::InvalidMagic,
            Self::UnsupportedVersion,
            Self::InvalidLength,
            Self::InvalidField,
            Self::InvalidCrc,
            Self::ReservedNonZero,
            Self::UnknownFlag,
            Self::UnknownOpcode,
            Self::InvalidUri,
            Self::UriTooLong,
            Self::InvalidPolicy,
            Self::PolicyDowngradeDenied,
            Self::PolicyNoOp,
            Self::PolicyEpochOverflow,
            Self::ReceiptSeqOverflow,
            Self::StalePolicyEpoch,
            Self::IdentityMismatch,
            Self::PrincipalDenied,
            Self::TierDenied,
            Self::ApprovalRequired,
            Self::ApprovalConflict,
            Self::ApprovalExpired,
            Self::ApprovalConsumed,
            Self::ApprovalQueueFull,
            Self::CapTableFull,
            Self::OwnerMismatch,
            Self::InvalidGeneration,
            Self::CapRetired,
            Self::PermissionDenied,
            Self::CorruptCdt,
            Self::CdtQueueFull,
            Self::EpochBitmapFull,
            Self::ReplyConsumed,
            Self::BudgetExhausted,
            Self::BudgetContextRevoked,
            Self::NamespaceDenied,
            Self::MountCapRevoked,
            Self::InvalidMountFlags,
            Self::ResourceNotFound,
            Self::ToolNotFound,
            Self::ProviderConflict,
            Self::BackpressureFull,
            Self::ShmPoisoned,
            Self::ProtocolError,
            Self::NotInitialized,
            Self::UnsupportedOpcode,
            Self::UnsupportedArch,
            Self::Unsupported,
            Self::InternalCorruption,
            Self::InvalidTransfer,
            Self::EntropyUnavailable,
            Self::QuotaExceeded,
            Self::InvalidCdtParent,
            Self::SlotNotFound,
            Self::InvalidObjectKind,
            Self::InvalidRights,
            Self::BufferTooSmall,
            Self::Suspended,
            Self::InvalidRequest,
            Self::Overrun,
            Self::Cancelled,
            Self::Busy,
        ];

        const NAME_LIST: [&'static str; 63] = [
            "Ok",
            "InvalidMagic",
            "UnsupportedVersion",
            "InvalidLength",
            "InvalidField",
            "InvalidCrc",
            "ReservedNonZero",
            "UnknownFlag",
            "UnknownOpcode",
            "InvalidUri",
            "UriTooLong",
            "InvalidPolicy",
            "PolicyDowngradeDenied",
            "PolicyNoOp",
            "PolicyEpochOverflow",
            "ReceiptSeqOverflow",
            "StalePolicyEpoch",
            "IdentityMismatch",
            "PrincipalDenied",
            "TierDenied",
            "ApprovalRequired",
            "ApprovalConflict",
            "ApprovalExpired",
            "ApprovalConsumed",
            "ApprovalQueueFull",
            "CapTableFull",
            "OwnerMismatch",
            "InvalidGeneration",
            "CapRetired",
            "PermissionDenied",
            "CorruptCdt",
            "CdtQueueFull",
            "EpochBitmapFull",
            "ReplyConsumed",
            "BudgetExhausted",
            "BudgetContextRevoked",
            "NamespaceDenied",
            "MountCapRevoked",
            "InvalidMountFlags",
            "ResourceNotFound",
            "ToolNotFound",
            "ProviderConflict",
            "BackpressureFull",
            "ShmPoisoned",
            "ProtocolError",
            "NotInitialized",
            "UnsupportedOpcode",
            "UnsupportedArch",
            "Unsupported",
            "InternalCorruption",
            "InvalidTransfer",
            "EntropyUnavailable",
            "QuotaExceeded",
            "InvalidCdtParent",
            "SlotNotFound",
            "InvalidObjectKind",
            "InvalidRights",
            "BufferTooSmall",
            "Suspended",
            "InvalidRequest",
            "Overrun",
            "Cancelled",
            "Busy",
        ];

        const NAME_TOTAL: usize = {
            let mut s = 0usize;
            let mut i = 0usize;
            while i < Self::NAME_LIST.len() {
                s += Self::NAME_LIST[i].len();
                i += 1;
            }
            s
        };

        const NAME_PACKED: ([u8; Self::NAME_TOTAL], [u8; 63]) = {
            let mut buf = [0u8; Self::NAME_TOTAL];
            let mut lens = [0u8; 63];
            let mut pos = 0usize;
            let mut i = 0usize;
            while i < Self::NAME_LIST.len() {
                let b = Self::NAME_LIST[i].as_bytes();
                lens[i] = b.len() as u8;
                let mut j = 0usize;
                while j < b.len() {
                    buf[pos + j] = b[j];
                    j += 1;
                }
                pos += b.len();
                i += 1;
            }
            (buf, lens)
        };

        const HINT_LIST: [&'static str; 15] = [
            "ok",
            "target not found or offline",
            "op not registered in Ring 1",
            "T2 approval required",
            "approval invalid or consumed",
            "insufficient tier or rights",
            "stale generation or epoch; retry",
            "resource already bound or mounted",
            "invalid argument or flag (F1)",
            "quota or queue limit exceeded",
            "subsystem not initialized",
            "unsupported op or ABI",
            "operation cancelled",
            "target busy; retry",
            "rejected by Ring 1 contract",
        ];

        const HINT_TOTAL: usize = {
            let mut s = 0usize;
            let mut i = 0usize;
            while i < Self::HINT_LIST.len() {
                s += Self::HINT_LIST[i].len();
                i += 1;
            }
            s
        };

        const HINT_PACKED: ([u8; Self::HINT_TOTAL], [u8; 15]) = {
            let mut buf = [0u8; Self::HINT_TOTAL];
            let mut lens = [0u8; 15];
            let mut pos = 0usize;
            let mut i = 0usize;
            while i < Self::HINT_LIST.len() {
                let b = Self::HINT_LIST[i].as_bytes();
                lens[i] = b.len() as u8;
                let mut j = 0usize;
                while j < b.len() {
                    buf[pos + j] = b[j];
                    j += 1;
                }
                pos += b.len();
                i += 1;
            }
            (buf, lens)
        };

        const HINT_MAP: [u8; 63] = {
            let mut m = [14u8; 63];
            m[Self::Ok as usize] = 0;
            m[Self::ResourceNotFound as usize] = 1;
            m[Self::ToolNotFound as usize] = 2;
            m[Self::ApprovalRequired as usize] = 3;
            m[Self::ApprovalExpired as usize] = 4;
            m[Self::ApprovalConsumed as usize] = 4;
            m[Self::ApprovalConflict as usize] = 4;
            m[Self::PermissionDenied as usize] = 5;
            m[Self::TierDenied as usize] = 5;
            m[Self::PrincipalDenied as usize] = 5;
            m[Self::NamespaceDenied as usize] = 5;
            m[Self::InvalidRights as usize] = 5;
            m[Self::InvalidGeneration as usize] = 6;
            m[Self::StalePolicyEpoch as usize] = 6;
            m[Self::CapRetired as usize] = 6;
            m[Self::ProviderConflict as usize] = 7;
            m[Self::InvalidField as usize] = 8;
            m[Self::InvalidMountFlags as usize] = 8;
            m[Self::InvalidRequest as usize] = 8;
            m[Self::QuotaExceeded as usize] = 9;
            m[Self::BudgetExhausted as usize] = 9;
            m[Self::BackpressureFull as usize] = 9;
            m[Self::NotInitialized as usize] = 10;
            m[Self::Unsupported as usize] = 11;
            m[Self::UnsupportedOpcode as usize] = 11;
            m[Self::UnsupportedVersion as usize] = 11;
            m[Self::Cancelled as usize] = 12;
            m[Self::Busy as usize] = 13;
            m
        };

        #[inline]
        #[must_use]
        pub const fn as_u16(self) -> u16 {
            self as u16
        }

        #[inline]
        #[must_use]
        pub const fn from_u16(raw: u16) -> Option<Self> {
            let idx = raw as usize;
            if idx < Self::ALL.len() {
                Some(Self::ALL[idx])
            } else {
                None
            }
        }

        #[inline]
        #[must_use]
        pub const fn is_ok(self) -> bool {
            matches!(self, Self::Ok)
        }

        /// Canonical neutral English symbolic name for Ring 1 / Ring 2 diagnostics (0 reloc, 0 heap).
        #[must_use]
        pub const fn name(self) -> &'static str {
            let idx = self as usize;
            let mut start = 0usize;
            let mut i = 0usize;
            while i < idx {
                start += Self::NAME_PACKED.1[i] as usize;
                i += 1;
            }
            let end = start + Self::NAME_PACKED.1[idx] as usize;
            match core::str::from_utf8(Self::NAME_PACKED.0.split_at(end).0.split_at(start).1) {
                Ok(s) => s,
                Err(_) => "",
            }
        }

        /// Concise neutral remediation hint for operator-facing diagnostics (0 reloc, 0 heap).
        #[must_use]
        pub const fn default_hint(self) -> &'static str {
            let hidx = Self::HINT_MAP[self as usize] as usize;
            let mut start = 0usize;
            let mut i = 0usize;
            while i < hidx {
                start += Self::HINT_PACKED.1[i] as usize;
                i += 1;
            }
            let end = start + Self::HINT_PACKED.1[hidx] as usize;
            match core::str::from_utf8(Self::HINT_PACKED.0.split_at(end).0.split_at(start).1) {
                Ok(s) => s,
                Err(_) => "",
            }
        }
    }
}

// ── Consolidated Submodule: `name_index` ─────────────────────────────────────
/// Shared 128-bucket open-addressing FNV-1a name index with 4-byte inline prefix fast-reject
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
///
/// Used by both `CatalogProjectionView` (Ring 2 read-only projection) and `IdlSchemaRegistry`
/// (Ring 1 authoritative IDL contract registry).
pub mod name_index {
    use crate::error::KernelErrorCode;

    /// Sentinel marking an unoccupied bucket in [`NameBucketIndex128`].
    pub const NAME_BUCKET_EMPTY: u8 = u8::MAX;

    /// Compute the 7-bit folded FNV-1a bucket index (`0..128`) for a command/service name.
    #[inline(always)]
    #[must_use]
    pub const fn fnv1a32_bucket_128(bytes: &[u8]) -> usize {
        let mut h = 0x811C_9DC5u32;
        let mut i = 0usize;
        while i < bytes.len() {
            h ^= bytes[i] as u32;
            h = h.wrapping_mul(0x0100_0193);
            i += 1;
        }
        ((h ^ (h >> 7)) as usize) & 127
    }

    /// Pack up to the first 4 bytes of `bytes` into a big-endian `u32` (GermanString-style fast reject).
    #[inline(always)]
    #[must_use]
    pub const fn inline_prefix4(bytes: &[u8]) -> u32 {
        if bytes.len() >= 4 {
            return u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        }
        let b0 = if !bytes.is_empty() { bytes[0] } else { 0 };
        let b1 = if bytes.len() > 1 { bytes[1] } else { 0 };
        let b2 = if bytes.len() > 2 { bytes[2] } else { 0 };
        u32::from_be_bytes([b0, b1, b2, 0])
    }

    /// Build the matching bitmask for `prefix.len().min(4)` leading bytes of [`inline_prefix4`].
    #[inline(always)]
    #[must_use]
    pub const fn inline_prefix4_mask(prefix_len: usize) -> u32 {
        match prefix_len {
            0 => 0x0000_0000,
            1 => 0xFF00_0000,
            2 => 0xFFFF_0000,
            3 => 0xFFFF_FF00,
            _ => 0xFFFF_FFFF,
        }
    }

    /// 6-bit Fibonacci multiplicative bucket index (`0..64`) for a 4-byte ASCII prefix.
    #[inline(always)]
    #[must_use]
    pub const fn prefix4_bucket(p4: u32) -> usize {
        (p4.wrapping_mul(0x9E37_79B1) >> 26) as usize
    }

    /// Pack up to the first 8 bytes of `bytes` into a big-endian `u64` for exact `<= 8` byte prefix matching.
    #[inline(always)]
    #[must_use]
    pub const fn inline_prefix8(bytes: &[u8]) -> u64 {
        if bytes.len() >= 8 {
            return u64::from_be_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
        }
        let b0 = if !bytes.is_empty() { bytes[0] } else { 0 };
        let b1 = if bytes.len() > 1 { bytes[1] } else { 0 };
        let b2 = if bytes.len() > 2 { bytes[2] } else { 0 };
        let b3 = if bytes.len() > 3 { bytes[3] } else { 0 };
        let b4 = if bytes.len() > 4 { bytes[4] } else { 0 };
        let b5 = if bytes.len() > 5 { bytes[5] } else { 0 };
        let b6 = if bytes.len() > 6 { bytes[6] } else { 0 };
        u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, 0])
    }

    /// Build the matching bitmask for `prefix.len().min(8)` leading bytes of [`inline_prefix8`].
    #[inline(always)]
    #[must_use]
    pub const fn inline_prefix8_mask(prefix_len: usize) -> u64 {
        match prefix_len {
            0 => 0x0000_0000_0000_0000,
            1 => 0xFF00_0000_0000_0000,
            2 => 0xFFFF_0000_0000_0000,
            3 => 0xFFFF_FF00_0000_0000,
            4 => 0xFFFF_FFFF_0000_0000,
            5 => 0xFFFF_FFFF_FF00_0000,
            6 => 0xFFFF_FFFF_FFFF_0000,
            7 => 0xFFFF_FFFF_FFFF_FF00,
            _ => 0xFFFF_FFFF_FFFF_FFFF,
        }
    }

    /// 128-bucket linear-probing name hash table mapping ASCII names to `0..64` slot indices.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct NameBucketIndex128 {
        buckets: [u8; 128],
    }

    impl Default for NameBucketIndex128 {
        fn default() -> Self {
            Self::new()
        }
    }

    impl NameBucketIndex128 {
        /// All-zero sentinel allowing `.bss` (`SHT_NOBITS`) placement before `clear()` at startup.
        pub const ZERO: Self = Self { buckets: [0; 128] };

        #[must_use]
        pub const fn new() -> Self {
            Self {
                buckets: [NAME_BUCKET_EMPTY; 128],
            }
        }

        #[inline(always)]
        pub fn clear(&mut self) {
            self.buckets = [NAME_BUCKET_EMPTY; 128];
        }

        /// Fallibly insert `slot` (`< 255`) under `name`, failing closed on invalid input or full table.
        #[inline]
        pub fn try_insert(&mut self, slot: usize, name: &[u8]) -> Result<(), KernelErrorCode> {
            if slot >= usize::from(NAME_BUCKET_EMPTY) || name.is_empty() {
                return Err(KernelErrorCode::InvalidField);
            }
            let mut b = fnv1a32_bucket_128(name);
            let mut probes = 0usize;
            while probes < 128 {
                let cur = self.buckets[b];
                if cur == NAME_BUCKET_EMPTY || usize::from(cur) == slot {
                    self.buckets[b] = slot as u8;
                    return Ok(());
                }
                b = (b + 1) & 127;
                probes += 1;
            }
            Err(KernelErrorCode::QuotaExceeded)
        }

        /// Insert `slot` (`< 255`) under `name` (idempotent if `slot` is already in its probe chain).
        #[inline]
        pub fn insert(&mut self, slot: usize, name: &[u8]) {
            if self.try_insert(slot, name).is_err() {
                // Bounded capacity callers use `try_insert` to observe saturation explicitly.
            }
        }

        /// Probe for `name`, invoking `matches_slot(slot_idx)` only on candidate bucket hits.
        #[inline]
        #[must_use]
        pub fn lookup<F>(&self, name: &[u8], mut matches_slot: F) -> Option<usize>
        where
            F: FnMut(usize) -> bool,
        {
            if name.is_empty() {
                return None;
            }
            let mut b = fnv1a32_bucket_128(name);
            let mut probes = 0usize;
            while probes < 128 {
                let slot_u8 = self.buckets[b];
                if slot_u8 == NAME_BUCKET_EMPTY {
                    return None;
                }
                let idx = usize::from(slot_u8);
                if matches_slot(idx) {
                    return Some(idx);
                }
                b = (b + 1) & 127;
                probes += 1;
            }
            None
        }
    }
}
