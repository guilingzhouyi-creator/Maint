//! Centralized Native OS IDL wire magics, effect flags, primitive tags, and strict limits.

/// Maximum parameter descriptors embedded in a single `IdlOpContract` (compact DOD bound; max core op uses 5).
pub const IDL_MAX_PARAMS: usize = 6;
/// Default projected IDL operation capacity in `CatalogProjectionView`.
pub const CONSOLE_CATALOG_CAP: usize = 72;
/// DOD flat SoA parameter pool capacity shared across all projected catalog entries.
pub const CATALOG_PARAM_POOL_CAP: usize = 180;
/// Maximum out-of-band capability handles carried in a single IDL message.
pub const IDL_MAX_HANDLES: usize = 4;
/// Maximum nested container depth accepted by `IdlWireReader`.
pub const IDL_MAX_DEPTH: u8 = 4;
/// Maximum inline binary payload size for a single IDL frame (bytes, 8-byte aligned).
pub const IDL_MAX_PAYLOAD_BYTES: usize = 512;
/// Maximum UTF-8 bytes in a single `IdlParamSpec` name.
pub const IDL_PARAM_NAME_BYTES: usize = 16;
/// Maximum UTF-8 bytes in an `IdlOpContract` human/agent summary.
pub const IDL_SUMMARY_BYTES: usize = 64;
/// Inline byte pool per `IdlOpContract` packing `<choices>\x1F<short_desc>` across params.
pub const IDL_VALUE_HINTS_POOL_BYTES: usize = 96;
/// ASCII Unit Separator dividing choice hints (`a|b|c`) from short parameter description.
pub const IDL_HINT_DESC_SEP: u8 = 0x1F;
/// Maximum columns in a zero-heap `IdlResultTable`.
pub const IDL_MAX_TABLE_COLS: usize = 8;
/// Maximum rows in a zero-heap `IdlResultTable`.
pub const IDL_MAX_TABLE_ROWS: usize = 24;
/// Inline presence marker written in IDL wire payload for an out-of-band capability handle.
pub const IDL_HANDLE_PRESENT_SENTINEL: u32 = 0xFFFF_FFFF;

/// Canonical IDL message header flags (`IdlMessageHeader::flags`).
pub const IDL_MSG_FLAG_REQUEST: u16 = 1 << 0;
pub const IDL_MSG_FLAG_REPLY: u16 = 1 << 1;
pub const IDL_MSG_FLAG_PREVIEW: u16 = 1 << 2;
pub const IDL_MSG_FLAG_HAS_LEASE: u16 = 1 << 3;
pub const IDL_MSG_FLAG_ALL: u16 = 0x000F;

/// Explicit IDL operation effect bits (`IdlEffectMask`; unknown bits fail closed).
pub const IDL_EFFECT_READ_ONLY: u32 = 1 << 0;
pub const IDL_EFFECT_WRITE_EPHEMERAL: u32 = 1 << 1;
pub const IDL_EFFECT_MUTATE_PERSISTENT: u32 = 1 << 2;
pub const IDL_EFFECT_DESTRUCTIVE: u32 = 1 << 3;
pub const IDL_EFFECT_NETWORK_EGRESS: u32 = 1 << 4;
pub const IDL_EFFECT_PRIVILEGED_POLICY: u32 = 1 << 5;
pub const IDL_EFFECT_DEVICE_MMIO: u32 = 1 << 6;
pub const IDL_EFFECT_MEMORY_REMAP: u32 = 1 << 7;
pub const IDL_EFFECT_ALL: u32 = 0x00FF;

/// IDL contract capability/execution flags (`IdlOpContract::contract_flags`).
pub const IDL_CONTRACT_SUPPORTS_PREVIEW: u16 = 1 << 0;
pub const IDL_CONTRACT_IDEMPOTENT: u16 = 1 << 1;
pub const IDL_CONTRACT_CANCELLABLE: u16 = 1 << 2;
pub const IDL_CONTRACT_REVERSIBLE: u16 = 1 << 3;
pub const IDL_CONTRACT_REQUIRES_APPROVAL: u16 = 1 << 4;
pub const IDL_CONTRACT_LOCAL_RING2: u16 = 1 << 5;
/// Context visibility gate: only visible/completable when no desktop session is currently alive.
pub const IDL_CONTRACT_DESKTOP_ABSENT_ONLY: u16 = 1 << 6;
/// Context visibility gate: only visible/completable when a desktop session is currently alive.
pub const IDL_CONTRACT_DESKTOP_PRESENT_ONLY: u16 = 1 << 7;
/// Profile visibility gate: hidden in production (`prod`) profile; exposed only in `dev` profile.
pub const IDL_CONTRACT_DEV_DIAG_ONLY: u16 = 1 << 8;
/// Context visibility gate: only visible/completable inside a windowed Ring 2 console (`desktop_alive && windowed`).
pub const IDL_CONTRACT_WINDOWED_CONSOLE_ONLY: u16 = 1 << 9;
/// Operation is eligible for asynchronous deferrable T2 approval queueing (non-focus-stealing).
pub const IDL_CONTRACT_ASYNC_APPROVAL_ELIGIBLE: u16 = 1 << 10;
/// Product visibility gate: excluded from Ring 2 GUI recommendations (`Ctrl+K` palette) while
/// remaining authorized for explicit typed CLI commands, SDK, and service calls.
pub const IDL_CONTRACT_NO_GUI_RECOMMEND: u16 = 1 << 11;
pub const IDL_CONTRACT_FLAG_ALL: u16 = 0x0FFF;

/// IDL parameter constraint flags (`IdlParamSpec::param_flags`).
pub const IDL_PARAM_REQUIRED: u8 = 1 << 0;
pub const IDL_PARAM_HAS_BOUNDS: u8 = 1 << 1;
pub const IDL_PARAM_SECRET_REDACT: u8 = 1 << 2;
pub const IDL_PARAM_FLAG_ALL: u8 = 0x07;
