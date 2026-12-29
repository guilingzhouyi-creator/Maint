//! Single-source-of-truth (SSOT) NT kernel, WinTrust, SCM, and Win11 perception constants.
//!
//! Keeps `constants.rs` within `ModuleSizeGate` while eliminating duplicated magic numbers,
//! status codes, prefixes, and class IDs across `maint-win32` P0-P3 modules.

use windows_sys::Wdk::System::SystemInformation::SYSTEM_INFORMATION_CLASS as _Ignore;
use windows_sys::core::GUID;

// --- NT status codes (`phnt` / WDK) ---
pub const NT_STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002_u32 as i32;
pub const NT_STATUS_INVALID_INFO_CLASS: i32 = 0xC000_0003_u32 as i32;
pub const NT_STATUS_NOT_SUPPORTED: i32 = 0xC000_00BB_u32 as i32;

// --- NT system / process / object information classes ---
pub const SYSTEM_EXTENDED_HANDLE_INFO_CLASS: u32 = 64;
pub const SYSTEM_PROCESS_ID_INFO_CLASS: i32 = 88;
pub const SYSTEM_QPC_INFO_CLASS: i32 = 124;
pub const SYSTEM_BASIC_PROCESS_INFO_CLASS: i32 = 252;
pub const PROCESS_HANDLE_INFO_CLASS: u32 = 51;
pub const PROCESS_IMAGE_FILE_MAPPING_INFO_CLASS: u32 = 44;
pub const PROCESS_SEQUENCE_NUMBER_INFO_CLASS: u32 = 92;
pub const OBJECT_TYPE_INFO_CLASS: u32 = 2;

// --- NT object / file / handle flags & caps ---
pub const OBJ_DONT_REPARSE_FLAG: u32 = 0x0000_1000;
pub const FILE_READ_ATTRIBUTES_MASK: u32 = 0x0000_0080;
pub const FILE_READ_DATA_MASK: u32 = 0x0000_0001;
pub const FILE_EXECUTE_MASK: u32 = 0x0000_0020;
pub const SYNCHRONIZE_MASK: u32 = 0x0010_0000;
pub const FILE_SHARE_READ_DELETE_MASK: u32 = 0x0000_0001 | 0x0000_0004;
pub const FILE_OPEN_DISPOSITION: u32 = 1;
pub const FILE_NON_DIRECTORY_FILE_OPT: u32 = 0x0000_0040;
pub const FILE_SYNCHRONOUS_IO_NONALERT_OPT: u32 = 0x0000_0020;
pub const FILE_TYPE_DISK_ID: u32 = 1;
pub const PIPE_CLIENT_AUTH_CACHE_LIMIT: usize = 32;
pub const PROCESS_EXTENDED_IS_FROZEN_FLAG: u32 = 1 << 4;
pub const MAX_SYS_HANDLE_BUF_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_PROC_HANDLE_BUF_BYTES: usize = 64 * 1024 * 1024;
pub const RACY_FILE_STAMP_TICKS_100NS: i64 = 500_000; // 50 ms (>3x 15.625 ms coarse tick)

// --- Win32 error codes & attributes not in `constants.rs` ---
pub const INVALID_FILE_ATTRIBUTES_U32: u32 = u32::MAX;
pub const ERROR_SERVICE_DOES_NOT_EXIST_U32: u32 = 1060;
pub const ERROR_NOT_FOUND_U32: u32 = 1168;

// --- WinTrust / Catalog constants ---
pub const HRESULT_S_OK: i32 = 0;
pub const TRUST_E_NOSIGNATURE_HR: i32 = 0x800B_0100_u32 as i32;
pub const TRUST_E_BAD_DIGEST_HR: i32 = 0x8009_6010_u32 as i32;
pub const TRUST_E_SUBJECT_NOT_TRUSTED_HR: i32 = 0x800B_0004_u32 as i32;
pub const TRUST_E_EXPLICIT_DISTRUST_HR: i32 = 0x800B_0111_u32 as i32;
pub const CERT_E_EXPIRED_HR: i32 = 0x800B_0101_u32 as i32;
pub const CERT_E_UNTRUSTEDROOT_HR: i32 = 0x800B_0109_u32 as i32;
pub const CERT_E_UNTRUSTEDTESTROOT_HR: i32 = 0x800B_010D_u32 as i32;
pub const CERT_E_REVOKED_HR: i32 = 0x800B_010C_u32 as i32;
pub const CRYPT_E_REVOKED_HR: i32 = 0x8009_2010_u32 as i32;

pub const WTD_UI_NONE_U32: u32 = 2;
pub const WTD_REVOKE_NONE_U32: u32 = 0;
pub const WTD_CHOICE_FILE_U32: u32 = 1;
pub const WTD_CHOICE_CATALOG_U32: u32 = 2;
pub const WTD_STATEACTION_VERIFY_U32: u32 = 1;
pub const WTD_STATEACTION_CLOSE_U32: u32 = 2;
pub const WTD_REVOCATION_CHECK_NONE_U32: u32 = 0x0010;
pub const WTD_CACHE_ONLY_URL_RETRIEVAL_U32: u32 = 0x1000;
pub const WTD_DISABLE_MD2_MD4_U32: u32 = 0x2000;

/// Ordered catalog digest algorithms: SHA-256 primary, SHA-1 fallback for legacy inbox catalogs.
pub const CATALOG_HASH_ALGORITHMS: &[&str] = &["SHA256", "SHA1"];

pub const WINTRUST_ACTION_GENERIC_VERIFY_V2_GUID: GUID = GUID {
    data1: 0x00aa_c56b,
    data2: 0xcd44,
    data3: 0x11d0,
    data4: [0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee],
};

// --- PnP / Display / Exclusive Fullscreen / Volume Topology constants ---
pub const CR_SUCCESS_U32: u32 = 0;
pub const CM_DRP_SERVICE_PROP: u32 = 0x0000_0005;
pub const QUNS_RUNNING_D3D_FULL_SCREEN: i32 = 3;
pub const UNBUFFERED_COPY_MIN_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB cross-SSD threshold
pub const NT_HARDDISK_VOLUME_PREFIX: &str = r"\Device\HarddiskVolume";

pub const DISPLAY_ADAPTER_CLASS_GUID: GUID = GUID {
    data1: 0x4d36_e968,
    data2: 0xe325,
    data3: 0x11ce,
    data4: [0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18],
};

pub const DEVPKEY_DEVICE_POWER_DATA_FMTID: GUID = GUID {
    data1: 0xa45c_254e,
    data2: 0xdf1c,
    data3: 0x4efd,
    data4: [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0],
};
pub const DEVPKEY_DEVICE_POWER_DATA_PID: u32 = 30;

// --- P4: Win11 24H2+ disk trailer, PnP device interface notify, PCW clock ---
pub const WIN11_24H2_BUILD: u32 = 26_100;
pub const NT_STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023_u32 as i32;
pub const CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE: u32 = 0;
pub const CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL: u32 = 0;
pub const CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL: u32 = 1;
pub const PCW_COUNTERSET_PROCESSOR_INFO: &str = "Processor Information";
pub const PCW_INSTANCE_WILDCARD: &str = "*";
pub const PCW_INSTANCE_TOTAL: &str = "_Total";

/// `GUID_DEVINTERFACE_DISK` (`{53f56307-b6bf-11d0-94f2-00a0c91efb8b}`).
pub const GUID_DEVINTERFACE_DISK: GUID = GUID {
    data1: 0x53f5_6307,
    data2: 0xb6bf,
    data3: 0x11d0,
    data4: [0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b],
};

// --- P0/P1 (Argus v0.10.0+ distilled): NVML crash denylist & sample gap cutoff ---
/// Known crashing `nvml.dll` PE `FileVersion` strings (native AV before return code).
pub const NVML_BLOCKED_DLL_VERSIONS: &[&str] = &["8.17.15.6624"];
/// Known crashing display driver `DriverVersion` strings corresponding to blocked `nvml.dll`.
pub const NVML_BLOCKED_DRIVER_VERSIONS: &[&str] = &["32.0.15.6624"];
/// Maximum valid counter delta interval (65 s in 100 ns ticks); longer intervals indicate sleep/stall.
pub const MAX_TELEMETRY_SAMPLE_GAP_100NS: u64 = 65 * 10_000_000;
/// Minimum active C0 reference cycles required to compute a Hyper-V per-LP frequency ratio.
pub const HV_MIN_REF_CYCLES: u64 = 1_000;
/// Minimum elapsed refresh window (50 ms in 100 ns ticks) preferred when calibrating TSC MHz.
pub const HV_MIN_TSC_CAL_100NS: u64 = 500_000;
/// Inclusive plausible TSC frequency range in MHz.
pub const HV_MIN_VALID_TSC_MHZ: f64 = 100.0;
pub const HV_MAX_VALID_TSC_MHZ: f64 = 12_000.0;

// Compile-time guard verifying our alias type matches `windows-sys`.
const _: fn(_Ignore) = |_| {};
