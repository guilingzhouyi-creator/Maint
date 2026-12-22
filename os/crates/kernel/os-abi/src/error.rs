//! Deterministic machine-readable kernel error codes shared by ABI, TCB, and Ring 1 codecs.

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

    const NAME_PACKED: ([u8; Self::NAME_TOTAL], [u16; 64]) = {
        let mut buf = [0u8; Self::NAME_TOTAL];
        let mut offs = [0u16; 64];
        let mut pos = 0usize;
        let mut i = 0usize;
        while i < Self::NAME_LIST.len() {
            offs[i] = pos as u16;
            let b = Self::NAME_LIST[i].as_bytes();
            let mut j = 0usize;
            while j < b.len() {
                buf[pos + j] = b[j];
                j += 1;
            }
            pos += b.len();
            i += 1;
        }
        offs[Self::NAME_LIST.len()] = pos as u16;
        (buf, offs)
    };

    const HINT_LIST: [&'static str; 15] = [
        "ok",
        "target resource not found or offline",
        "operation not registered in Ring 1 sysd",
        "T2 approval required (confirm Layer 2 card)",
        "approval token invalid or already consumed",
        "insufficient session tier or capability rights",
        "stale generation or policy epoch; refresh and retry",
        "resource already bound or mounted",
        "invalid argument value or flag combination (press F1 for schema)",
        "quota, budget, or queue capacity exceeded",
        "subsystem or driver not initialized",
        "unsupported operation or ABI version",
        "operation cancelled",
        "target busy; retry shortly",
        "request rejected by Ring 1 service contract",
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

    const HINT_PACKED: ([u8; Self::HINT_TOTAL], [u16; 16]) = {
        let mut buf = [0u8; Self::HINT_TOTAL];
        let mut offs = [0u16; 16];
        let mut pos = 0usize;
        let mut i = 0usize;
        while i < Self::HINT_LIST.len() {
            offs[i] = pos as u16;
            let b = Self::HINT_LIST[i].as_bytes();
            let mut j = 0usize;
            while j < b.len() {
                buf[pos + j] = b[j];
                j += 1;
            }
            pos += b.len();
            i += 1;
        }
        offs[Self::HINT_LIST.len()] = pos as u16;
        (buf, offs)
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
        let start = Self::NAME_PACKED.1[idx] as usize;
        let end = Self::NAME_PACKED.1[idx + 1] as usize;
        match core::str::from_utf8(Self::NAME_PACKED.0.split_at(end).0.split_at(start).1) {
            Ok(s) => s,
            Err(_) => "",
        }
    }

    /// Concise neutral remediation hint for operator-facing diagnostics (0 reloc, 0 heap).
    #[must_use]
    pub const fn default_hint(self) -> &'static str {
        let hidx = Self::HINT_MAP[self as usize] as usize;
        let start = Self::HINT_PACKED.1[hidx] as usize;
        let end = Self::HINT_PACKED.1[hidx + 1] as usize;
        match core::str::from_utf8(Self::HINT_PACKED.0.split_at(end).0.split_at(start).1) {
            Ok(s) => s,
            Err(_) => "",
        }
    }
}
