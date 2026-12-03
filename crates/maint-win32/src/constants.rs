//! Shared Win32, NT Kernel, and Windows Registry constants for `maint-win32`.

pub const CREATE_NO_WINDOW_FLAG: u32 = 0x0800_0000;
pub const NT_EXTENDED_PREFIX: &str = r"\\?\";
pub const NT_DEVICE_PREFIX: &str = r"\??\";

/// NT Native status codes consolidated from `phnt` / WDK headers.
pub const NT_STATUS_SUCCESS: i32 = 0;
pub const NT_STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005_u32 as i32;
pub const NT_STATUS_NO_MORE_FILES: i32 = 0x8000_0006_u32 as i32;
pub const NT_STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
pub const NT_STATUS_ACCESS_DENIED: i32 = 0xC000_0022_u32 as i32;
pub const NT_STATUS_PRIVILEGE_NOT_HELD: i32 = 0xC000_0061_u32 as i32;

/// Win32 file attributes including NTFS/ReFS compression, sparse, and cloud-file hydration guards.
pub const FILE_ATTR_SPARSE_U32: u32 = 0x0000_0200;
pub const FILE_ATTR_REPARSE_POINT_U32: u32 = 0x0000_0400;
pub const FILE_ATTR_COMPRESSED_U32: u32 = 0x0000_0800;
pub const FILE_ATTR_OFFLINE_U32: u32 = 0x0000_1000;
pub const FILE_ATTR_RECALL_ON_OPEN_U32: u32 = 0x0004_0000;
pub const FILE_ATTR_RECALL_ON_DATA_ACCESS_U32: u32 = 0x0040_0000;
/// Mask identifying OneDrive/iCloud/ProjFS cloud placeholders that must not be hydrated on stats/dedup.
pub const FILE_ATTR_CLOUD_PLACEHOLDER_MASK: u32 =
    FILE_ATTR_OFFLINE_U32 | FILE_ATTR_RECALL_ON_OPEN_U32 | FILE_ATTR_RECALL_ON_DATA_ACCESS_U32;

/// `NtQuerySystemInformation` / `NtSetSystemInformation` class & command constants (`System Informer / phnt`).
pub const SYSTEM_MEMORY_LIST_INFORMATION_CLASS: i32 = 80;
pub const MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST: i32 = 5;
/// Architecture-fixed user-mode read-only mapping address of `KUSER_SHARED_DATA` on x86/x64 Windows.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
pub const KUSER_SHARED_DATA_VA: usize = 0x7FFE_0000;

/// Minimum file size (bytes) above which uncompressed files are probed for WOF external backing.
pub const WOF_PROBE_MIN_BYTES: u64 = 8192;
/// 64 KiB aligned buffer size (`8192 * 8` bytes) for `NtQueryDirectoryFileEx(FileIdFullDirectoryInformation)`.
pub const KERNEL_DIR_INFO_SLAB_U64: usize = 8192;
/// Maximum tracked NTFS/ReFS `FileId` entries per single recursive traversal before disabling dedup tracking.
pub const MAX_HARDLINK_TRACK_IDS: usize = 250_000;
/// Preallocated wide UTF-16 buffer capacity for extended `\\?\` path joins.
pub const EXT_PATH_WIDE_CAP: usize = 512;

pub const DEFAULT_SYSTEM_ROOT: &str = r"C:\Windows";
pub const WIN_REL_INF_DIR: &str = "INF";
pub const WIN_REL_INSTALLER_DIR: &str = "Installer";
pub const DRIVER_STORE_REPO_SUFFIX: &str = r"System32\DriverStore\FileRepository";

pub const REG_DISPLAY_CLASS_SUBKEY: &str =
    r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}";
pub const REG_PNP_CLASSES_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Control\Class";
pub const REG_UNINSTALL_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
pub const REG_UNINSTALL_WOW64_SUBKEY: &str =
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";
pub const REG_APP_PATHS_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";
pub const REG_SERVICES_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Services";
pub const REG_NLS_CODEPAGE_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Control\Nls\CodePage";
pub const REG_SESSION_POWER_SUBKEY: &str =
    r"SYSTEM\CurrentControlSet\Control\Session Manager\Power";
pub const REG_SYSMAIN_SERVICE_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Services\SysMain";
pub const REG_DEFENDER_RTP_SUBKEY: &str =
    r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection";
pub const REG_DEFENDER_SCAN_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows Defender\Scan";
pub const REG_DEFENDER_EXCL_PATHS_SUBKEY: &str =
    r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths";
pub const REG_DEFENDER_EXCL_PROCS_SUBKEY: &str =
    r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes";
pub const REG_LOCATION_CONSENT_SUBKEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location";
pub const REG_LFSVC_SERVICE_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Services\lfsvc";
pub const REG_TCPIP6_PARAMS_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters";
pub const REG_TCPIP_INTERFACES_PREFIX: &str =
    r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\";
pub const REG_TCPIP6_INTERFACES_PREFIX: &str =
    r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\";
