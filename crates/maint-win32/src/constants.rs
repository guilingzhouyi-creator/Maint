//! Shared Win32, NT Kernel, and Windows Registry constants for `maint-win32`.

pub const CREATE_NO_WINDOW_FLAG: u32 = 0x0800_0000;
pub const NT_EXTENDED_PREFIX: &str = r"\\?\";
pub const NT_EXTENDED_UNC_PREFIX: &str = r"\\?\UNC\";
pub const NT_DEVICE_PREFIX: &str = r"\??\";

/// Common Win32 / HRESULT error codes shared across filesystem, service, and IPC wrappers.
pub const ERROR_INVALID_FUNCTION_U32: u32 = 1;
pub const ERROR_ACCESS_DENIED_U32: u32 = 5;
pub const ERROR_SHARING_VIOLATION_U32: u32 = 32;
pub const ERROR_NOT_SUPPORTED_U32: u32 = 50;
pub const ERROR_BUFFER_OVERFLOW_U32: u32 = 111;
pub const ERROR_MOD_NOT_FOUND_U32: u32 = 126;
pub const ERROR_PROC_NOT_FOUND_U32: u32 = 127;
pub const ERROR_SERVICE_ALREADY_RUNNING_U32: u32 = 1056;
pub const HRESULT_E_UNEXPECTED_I32: i32 = -2_147_418_113_i32;
pub const CP_UTF8_U32: u32 = 65001;
pub const MAXIMUM_WAIT_OBJECTS_USIZE: usize = 64;

/// `iphlpapi` MIB TCP connection states & Windows WOF algorithms.
pub const TCP_STATE_LISTEN: u32 = 2;
pub const TCP_STATE_ESTABLISHED: u32 = 5;
pub const TCP_STATE_CLOSE_WAIT: u32 = 8;
pub const TCP_STATE_TIME_WAIT: u32 = 11;
pub const WOF_COMPRESSION_LZX_U32: u32 = 1;
pub const STORAGE_PROPERTY_STANDARD_QUERY: u32 = 0;
pub const STORAGE_DEVICE_SEEK_PENALTY_PROP_ID: u32 = 7;

/// Medium-IL-signallable auto-reset NamedEvent SDDL (`SY/BA/OW = GA`, `IU = SYNCHRONIZE|EVENT_MODIFY_STATE`, SACL `ML;;NW;;;ME`).
pub const DEFAULT_SYSTEM_MEM_RESCUE_SDDL: &str =
    "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x00100002;;;IU)S:(ML;;NW;;;ME)";
/// Dual-IL cross-process IPC mutex SDDL (`SY/BA/OW = GA`, `IU = MUTEX_ALL_ACCESS (0x001F0001)`, SACL `ML;;NW;;;ME`).
pub const DEFAULT_DUAL_IL_MUTEX_SDDL: &str =
    "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x001F0001;;;IU)S:(ML;;NW;;;ME)";

/// NT Native status codes consolidated from `phnt` / WDK headers.
pub const NT_STATUS_SUCCESS: i32 = 0;
pub const NT_STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005_u32 as i32;
pub const NT_STATUS_NO_MORE_FILES: i32 = 0x8000_0006_u32 as i32;
pub const NT_STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
pub const NT_STATUS_ACCESS_DENIED: i32 = 0xC000_0022_u32 as i32;
pub const NT_STATUS_PRIVILEGE_NOT_HELD: i32 = 0xC000_0061_u32 as i32;

/// Win32 file attributes including NTFS/ReFS compression, sparse, and cloud-file hydration guards.
pub const FILE_ATTR_READONLY_U32: u32 = 0x0000_0001;
pub const FILE_ATTR_DIRECTORY_U32: u32 = 0x0000_0010;
pub const FILE_ATTR_SPARSE_U32: u32 = 0x0000_0200;
pub const FILE_ATTR_REPARSE_POINT_U32: u32 = 0x0000_0400;
pub const FILE_ATTR_COMPRESSED_U32: u32 = 0x0000_0800;
pub const FILE_ATTR_OFFLINE_U32: u32 = 0x0000_1000;
pub const FILE_ATTR_RECALL_ON_OPEN_U32: u32 = 0x0004_0000;
pub const FILE_ATTR_PINNED_U32: u32 = 0x0008_0000;
pub const FILE_ATTR_UNPINNED_U32: u32 = 0x0010_0000;
pub const FILE_ATTR_RECALL_ON_DATA_ACCESS_U32: u32 = 0x0040_0000;
/// Reparse tags used to separate NTFS Junctions/Symlinks from OneDrive/Cloud Files placeholders.
pub const IO_REPARSE_TAG_MOUNT_POINT_U32: u32 = 0xA000_0003;
pub const IO_REPARSE_TAG_SYMLINK_U32: u32 = 0xA000_000C;
pub const IO_REPARSE_TAG_DEDUP_U32: u32 = 0x8000_0013;
pub const IO_REPARSE_TAG_WOF_U32: u32 = 0x8000_0017;
pub const IO_REPARSE_TAG_APPEXECLINK_U32: u32 = 0x8000_001B;
pub const FILE_ATTR_ENCRYPTED_U32: u32 = 0x0000_4000;
/// USN mutation reasons capturing structural & content changes while filtering out read/close/EA/ACL noise.
pub const USN_REASON_DISK_MUTATION_MASK: u32 = 0x0000_0001 // USN_REASON_DATA_OVERWRITE
    | 0x0000_0002 // USN_REASON_DATA_EXTEND
    | 0x0000_0004 // USN_REASON_DATA_TRUNCATION
    | 0x0000_0100 // USN_REASON_FILE_CREATE
    | 0x0000_0200 // USN_REASON_FILE_DELETE
    | 0x0000_1000 // USN_REASON_RENAME_OLD_NAME
    | 0x0000_2000 // USN_REASON_RENAME_NEW_NAME
    | 0x0001_0000 // USN_REASON_HARD_LINK_CHANGE
    | 0x0002_0000; // USN_REASON_COMPRESSION_CHANGE
pub const IO_REPARSE_TAG_CLOUD_FAMILY_MASK: u32 = 0xFFFF_0FFF;
pub const IO_REPARSE_TAG_CLOUD_BASE: u32 = 0x9000_001A;
/// Mask identifying OneDrive/iCloud/ProjFS cloud placeholders that must not be hydrated on stats/dedup.
pub const FILE_ATTR_CLOUD_PLACEHOLDER_MASK: u32 =
    FILE_ATTR_OFFLINE_U32 | FILE_ATTR_RECALL_ON_OPEN_U32 | FILE_ATTR_RECALL_ON_DATA_ACCESS_U32;

/// True when `tag` identifies a Windows Cloud Files / OneDrive filter reparse point (`IO_REPARSE_TAG_CLOUD*`).
#[inline]
#[must_use]
pub const fn is_cloud_reparse_tag(tag: u32) -> bool {
    (tag & IO_REPARSE_TAG_CLOUD_FAMILY_MASK) == IO_REPARSE_TAG_CLOUD_BASE
}

/// True when a file/directory entry is a symlink/junction OR an unpinned/dehydrated cloud placeholder
/// that must NOT be traversed or opened for content hashing, while permitting locally pinned OneDrive
/// directories as well as transparent WOF/Dedup local data-backing filters.
#[inline]
#[must_use]
pub const fn is_link_or_cloud_dehydrated(attrs: u32, reparse_tag: u32) -> bool {
    if (attrs & FILE_ATTR_CLOUD_PLACEHOLDER_MASK) != 0 {
        return true;
    }
    if (attrs & FILE_ATTR_REPARSE_POINT_U32) == 0 {
        return false;
    }
    if reparse_tag == IO_REPARSE_TAG_WOF_U32 || reparse_tag == IO_REPARSE_TAG_DEDUP_U32 {
        return false;
    }
    if reparse_tag == IO_REPARSE_TAG_MOUNT_POINT_U32
        || reparse_tag == IO_REPARSE_TAG_SYMLINK_U32
        || reparse_tag == IO_REPARSE_TAG_APPEXECLINK_U32
    {
        return true;
    }
    if is_cloud_reparse_tag(reparse_tag) {
        return (attrs & FILE_ATTR_UNPINNED_U32) != 0;
    }
    // Unknown non-cloud reparse points (or missing tag) are skipped conservatively on directories and non-plain files.
    true
}

/// `NtQuerySystemInformation` / `NtSetSystemInformation` class & command constants (`System Informer / phnt`).
pub const SYSTEM_FILECACHE_INFORMATION_CLASS: i32 = 21;
pub const SYSTEM_MEMORY_LIST_INFORMATION_CLASS: i32 = 80;
pub const SYSTEM_COMBINE_PHYSICAL_MEMORY_INFORMATION_CLASS: i32 = 130;
pub const MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST: i32 = 5;
pub const OBJ_CASE_INSENSITIVE_U32: u32 = 0x0000_0040;
pub const FILE_RENAME_FLAG_IGNORE_READONLY_ATTRIBUTE_U32: u32 = 0x0000_0040;
pub const FILE_DISPOSITION_UNSUPPORTED_ERRS: [u32; 3] = [1, 50, 87];
/// Architecture-fixed user-mode read-only mapping address of `KUSER_SHARED_DATA` on x86/x64 Windows.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
pub const KUSER_SHARED_DATA_VA: usize = 0x7FFE_0000;

/// Minimum file size (bytes) above which uncompressed files are probed for WOF external backing.
pub const WOF_PROBE_MIN_BYTES: u64 = 8192;
/// 64 KiB aligned buffer size (`8192 * 8` bytes) for `NtQueryDirectoryFileEx(FileIdFullDirectoryInformation)`.
pub const KERNEL_DIR_INFO_SLAB_U64: usize = 8192;
/// Maximum tracked NTFS/ReFS `FileId` entries per single recursive traversal before disabling dedup tracking.
pub const MAX_HARDLINK_TRACK_IDS: usize =
    maint_core::config::catalog::DEFAULT_MAX_HARDLINK_TRACK_IDS;
/// Bounded timeout (ms) for synchronous WMI enumerator `Next()` calls.
pub const WMI_NEXT_TIMEOUT_MS: i32 = 5_000;
/// Preallocated wide UTF-16 buffer capacity for extended `\\?\` path joins.
pub const EXT_PATH_WIDE_CAP: usize = 512;

pub const DEFAULT_SYSTEM_ROOT: &str = r"C:\Windows";
pub const DEFAULT_PROGRAM_FILES: &str = r"C:\Program Files";
pub const DEFAULT_PROGRAM_FILES_X86: &str = r"C:\Program Files (x86)";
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
pub const REG_DEFENDER_POLICIES_RTP_SUBKEY: &str =
    r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection";
pub const REG_CPU_0_SUBKEY: &str = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0";
pub const REG_MEMORY_MGMT_SUBKEY: &str =
    r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management";
pub const REG_SETUP_COMPACT_SUBKEY: &str = r"SYSTEM\Setup";
pub const REG_TCPIP_PARAMS_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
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
pub const REG_PORTPROXY_V4TOV4_SUBKEY: &str =
    r"SYSTEM\CurrentControlSet\Services\PortProxy\v4tov4\tcp";
pub const REG_DOH_WELL_KNOWN_SUBKEY: &str =
    r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DohWellKnownServers";
pub const REG_INTERNET_SETTINGS_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
pub const REG_INTERNATIONAL_SUBKEY: &str = r"Control Panel\International";
pub const REG_INTERNATIONAL_GEO_SUBKEY: &str = r"Control Panel\International\Geo";
pub const REG_HKCU_ENVIRONMENT_SUBKEY: &str = "Environment";
pub const REG_SESSION_ENV_SUBKEY: &str =
    r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
pub const REG_RUN_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
pub const REG_RUNONCE_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce";
pub const REG_FILESYSTEM_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Control\FileSystem";
pub const REG_APPMODEL_UNLOCK_SUBKEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock";
pub const REG_CBS_REBOOT_PENDING_SUBKEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending";
pub const REG_WU_REBOOT_REQUIRED_SUBKEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired";
pub const REG_SESSION_MANAGER_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager";
pub const REG_POWER_SCHEMES_SUBKEY: &str =
    r"SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes";
pub const REG_LXSS_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Lxss";
pub const REG_DRIVER_PACKAGES_SUBKEY: &str = r"SYSTEM\DriverDatabase\DriverPackages";
pub const FILE_WSL_EXT4_VHDX: &str = "ext4.vhdx";
pub const DLL_SYSTEM32_ICU: &str = r"System32\icu.dll";
pub const DLL_SYSTEM32_NVML: &str = r"System32\nvml.dll";
pub const EXE_SYSTEM32_NOTEPAD: &str = r"System32\notepad.exe";
pub const NVML_MAX_GPUS: u32 = 16;
pub const ADAPTIVE_HOTSPOT_DOMINANCE_PCT: u64 = 55;
pub const EVENTLOG_PER_CHANNEL_LIMIT: usize = 24;
/// Neutral past calendar anchor date used in Task Scheduler `<StartBoundary>` triggers.
pub const DEFAULT_TASK_START_DATE: &str = "2025-01-01";
pub const DEFAULT_GPU_DRIVER_CACHE_TTL_SEC: u64 = 60;
