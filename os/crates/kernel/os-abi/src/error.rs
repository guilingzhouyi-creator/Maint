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
    #[inline]
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    #[inline]
    #[must_use]
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            0 => Some(Self::Ok),
            1 => Some(Self::InvalidMagic),
            2 => Some(Self::UnsupportedVersion),
            3 => Some(Self::InvalidLength),
            4 => Some(Self::InvalidField),
            5 => Some(Self::InvalidCrc),
            6 => Some(Self::ReservedNonZero),
            7 => Some(Self::UnknownFlag),
            8 => Some(Self::UnknownOpcode),
            9 => Some(Self::InvalidUri),
            10 => Some(Self::UriTooLong),
            11 => Some(Self::InvalidPolicy),
            12 => Some(Self::PolicyDowngradeDenied),
            13 => Some(Self::PolicyNoOp),
            14 => Some(Self::PolicyEpochOverflow),
            15 => Some(Self::ReceiptSeqOverflow),
            16 => Some(Self::StalePolicyEpoch),
            17 => Some(Self::IdentityMismatch),
            18 => Some(Self::PrincipalDenied),
            19 => Some(Self::TierDenied),
            20 => Some(Self::ApprovalRequired),
            21 => Some(Self::ApprovalConflict),
            22 => Some(Self::ApprovalExpired),
            23 => Some(Self::ApprovalConsumed),
            24 => Some(Self::ApprovalQueueFull),
            25 => Some(Self::CapTableFull),
            26 => Some(Self::OwnerMismatch),
            27 => Some(Self::InvalidGeneration),
            28 => Some(Self::CapRetired),
            29 => Some(Self::PermissionDenied),
            30 => Some(Self::CorruptCdt),
            31 => Some(Self::CdtQueueFull),
            32 => Some(Self::EpochBitmapFull),
            33 => Some(Self::ReplyConsumed),
            34 => Some(Self::BudgetExhausted),
            35 => Some(Self::BudgetContextRevoked),
            36 => Some(Self::NamespaceDenied),
            37 => Some(Self::MountCapRevoked),
            38 => Some(Self::InvalidMountFlags),
            39 => Some(Self::ResourceNotFound),
            40 => Some(Self::ToolNotFound),
            41 => Some(Self::ProviderConflict),
            42 => Some(Self::BackpressureFull),
            43 => Some(Self::ShmPoisoned),
            44 => Some(Self::ProtocolError),
            45 => Some(Self::NotInitialized),
            46 => Some(Self::UnsupportedOpcode),
            47 => Some(Self::UnsupportedArch),
            48 => Some(Self::Unsupported),
            49 => Some(Self::InternalCorruption),
            50 => Some(Self::InvalidTransfer),
            51 => Some(Self::EntropyUnavailable),
            52 => Some(Self::QuotaExceeded),
            53 => Some(Self::InvalidCdtParent),
            54 => Some(Self::SlotNotFound),
            55 => Some(Self::InvalidObjectKind),
            56 => Some(Self::InvalidRights),
            57 => Some(Self::BufferTooSmall),
            58 => Some(Self::Suspended),
            59 => Some(Self::InvalidRequest),
            60 => Some(Self::Overrun),
            61 => Some(Self::Cancelled),
            62 => Some(Self::Busy),
            _ => None,
        }
    }

    #[inline]
    #[must_use]
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Ok)
    }

    /// Canonical neutral English symbolic name for Ring 1 / Ring 2 diagnostics (0 heap).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ok => "Ok",
            Self::InvalidMagic => "InvalidMagic",
            Self::UnsupportedVersion => "UnsupportedVersion",
            Self::InvalidLength => "InvalidLength",
            Self::InvalidField => "InvalidField",
            Self::InvalidCrc => "InvalidCrc",
            Self::ReservedNonZero => "ReservedNonZero",
            Self::UnknownFlag => "UnknownFlag",
            Self::UnknownOpcode => "UnknownOpcode",
            Self::InvalidUri => "InvalidUri",
            Self::UriTooLong => "UriTooLong",
            Self::InvalidPolicy => "InvalidPolicy",
            Self::PolicyDowngradeDenied => "PolicyDowngradeDenied",
            Self::PolicyNoOp => "PolicyNoOp",
            Self::PolicyEpochOverflow => "PolicyEpochOverflow",
            Self::ReceiptSeqOverflow => "ReceiptSeqOverflow",
            Self::StalePolicyEpoch => "StalePolicyEpoch",
            Self::IdentityMismatch => "IdentityMismatch",
            Self::PrincipalDenied => "PrincipalDenied",
            Self::TierDenied => "TierDenied",
            Self::ApprovalRequired => "ApprovalRequired",
            Self::ApprovalConflict => "ApprovalConflict",
            Self::ApprovalExpired => "ApprovalExpired",
            Self::ApprovalConsumed => "ApprovalConsumed",
            Self::ApprovalQueueFull => "ApprovalQueueFull",
            Self::CapTableFull => "CapTableFull",
            Self::OwnerMismatch => "OwnerMismatch",
            Self::InvalidGeneration => "InvalidGeneration",
            Self::CapRetired => "CapRetired",
            Self::PermissionDenied => "PermissionDenied",
            Self::CorruptCdt => "CorruptCdt",
            Self::CdtQueueFull => "CdtQueueFull",
            Self::EpochBitmapFull => "EpochBitmapFull",
            Self::ReplyConsumed => "ReplyConsumed",
            Self::BudgetExhausted => "BudgetExhausted",
            Self::BudgetContextRevoked => "BudgetContextRevoked",
            Self::NamespaceDenied => "NamespaceDenied",
            Self::MountCapRevoked => "MountCapRevoked",
            Self::InvalidMountFlags => "InvalidMountFlags",
            Self::ResourceNotFound => "ResourceNotFound",
            Self::ToolNotFound => "ToolNotFound",
            Self::ProviderConflict => "ProviderConflict",
            Self::BackpressureFull => "BackpressureFull",
            Self::ShmPoisoned => "ShmPoisoned",
            Self::ProtocolError => "ProtocolError",
            Self::NotInitialized => "NotInitialized",
            Self::UnsupportedOpcode => "UnsupportedOpcode",
            Self::UnsupportedArch => "UnsupportedArch",
            Self::Unsupported => "Unsupported",
            Self::InternalCorruption => "InternalCorruption",
            Self::InvalidTransfer => "InvalidTransfer",
            Self::EntropyUnavailable => "EntropyUnavailable",
            Self::QuotaExceeded => "QuotaExceeded",
            Self::InvalidCdtParent => "InvalidCdtParent",
            Self::SlotNotFound => "SlotNotFound",
            Self::InvalidObjectKind => "InvalidObjectKind",
            Self::InvalidRights => "InvalidRights",
            Self::BufferTooSmall => "BufferTooSmall",
            Self::Suspended => "Suspended",
            Self::InvalidRequest => "InvalidRequest",
            Self::Overrun => "Overrun",
            Self::Cancelled => "Cancelled",
            Self::Busy => "Busy",
        }
    }

    /// Concise neutral remediation hint for operator-facing diagnostics (0 heap).
    #[must_use]
    pub const fn default_hint(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::ResourceNotFound => "target resource not found or offline",
            Self::ToolNotFound => "operation not registered in Ring 1 sysd",
            Self::ApprovalRequired => "T2 approval required (confirm Layer 2 card)",
            Self::ApprovalExpired | Self::ApprovalConsumed | Self::ApprovalConflict => {
                "approval token invalid or already consumed"
            }
            Self::PermissionDenied
            | Self::TierDenied
            | Self::PrincipalDenied
            | Self::NamespaceDenied
            | Self::InvalidRights => "insufficient session tier or capability rights",
            Self::InvalidGeneration | Self::StalePolicyEpoch | Self::CapRetired => {
                "stale generation or policy epoch; refresh and retry"
            }
            Self::ProviderConflict => "resource already bound or mounted",
            Self::InvalidField | Self::InvalidMountFlags | Self::InvalidRequest => {
                "invalid argument value or flag combination (press F1 for schema)"
            }
            Self::QuotaExceeded | Self::BudgetExhausted | Self::BackpressureFull => {
                "quota, budget, or queue capacity exceeded"
            }
            Self::NotInitialized => "subsystem or driver not initialized",
            Self::Unsupported | Self::UnsupportedOpcode | Self::UnsupportedVersion => {
                "unsupported operation or ABI version"
            }
            Self::Cancelled => "operation cancelled",
            Self::Busy => "target busy; retry shortly",
            _ => "request rejected by Ring 1 service contract",
        }
    }
}
