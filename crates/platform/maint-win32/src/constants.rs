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
/// Cross-integrity-level (Medium/High) cross-process IPC mutex SDDL (`SY/BA/OW = GA`, `IU = MUTEX_ALL_ACCESS (0x001F0001)`, SACL `ML;;NW;;;ME`).
pub const DEFAULT_DUAL_IL_MUTEX_SDDL: &str =
    "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x001F0001;;;IU)S:(ML;;NW;;;ME)";

/// Win32 Windows Integrity Level labels & Mandatory Label RIDs.
pub const WIN32_IL_LOW: &str = "Low";
pub const WIN32_IL_MEDIUM: &str = "Medium";
pub const WIN32_IL_HIGH: &str = "High";
pub const WIN32_IL_SYSTEM: &str = "System";

/// Win32 Mandatory Integrity Level representation & mapping from OS-agnostic [`maint_core::AccessTier`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Win32IntegrityLevel {
    Low,
    Medium,
    High,
    System,
}

impl Win32IntegrityLevel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => WIN32_IL_LOW,
            Self::Medium => WIN32_IL_MEDIUM,
            Self::High => WIN32_IL_HIGH,
            Self::System => WIN32_IL_SYSTEM,
        }
    }

    /// Windows `SECURITY_MANDATORY_*_RID` sub-authority value.
    #[must_use]
    pub const fn mandatory_rid(self) -> u32 {
        match self {
            Self::Low => 0x1000,
            Self::Medium => 0x2000,
            Self::High => 0x3000,
            Self::System => 0x4000,
        }
    }

    /// Canonical SDDL Mandatory Label SID string.
    #[must_use]
    pub const fn sddl_ml_sid(self) -> &'static str {
        match self {
            Self::Low => "LW",
            Self::Medium => "ME",
            Self::High => "HI",
            Self::System => "SI",
        }
    }

    #[must_use]
    pub const fn from_access_tier(tier: maint_core::AccessTier) -> Self {
        match tier {
            maint_core::AccessTier::ReadOnly | maint_core::AccessTier::ReversibleLocal => {
                Self::Medium
            }
            maint_core::AccessTier::ElevatedSystem | maint_core::AccessTier::ElevatedBatch => {
                Self::High
            }
        }
    }

    #[must_use]
    pub const fn for_daemon(is_system_daemon: bool) -> Self {
        if is_system_daemon {
            Self::High
        } else {
            Self::Medium
        }
    }
}

/// Win32 Named Mutex / Named Event IPC prefixes & defaults (absorbed from `maint-core` v5).
pub const IPC_MUTEX_PREFIX: &str = r"Local\Maint_";
pub const DEFAULT_COMPANION_SYNC_MUTEX_PREFIX: &str = r"Local\MaintCompanionSync_";
pub const DEFAULT_SUPERVISOR_MUTEX: &str = r"Global\MaintNetworkSupervisor";
pub const DEFAULT_USER_DAEMON_MUTEX: &str = r"Local\MaintUserDaemon";
pub const DEFAULT_TZ_MUTEX: &str = r"Local\MaintTimezoneCascadeWatcher";
pub const DEFAULT_USER_WAKE_EVENT: &str = r"Local\MaintUserDaemonWake";
pub const DEFAULT_USER_STOP_EVENT: &str = r"Local\MaintUserDaemonStop";
pub const DEFAULT_USER_RELOAD_EVENT: &str = r"Local\MaintUserDaemonReload";
pub const DEFAULT_SYS_WAKE_EVENT: &str = r"Global\MaintSysDohWake";
pub const DEFAULT_SYS_STOP_EVENT: &str = r"Global\MaintSysStop";
pub const DEFAULT_SYS_RELOAD_EVENT: &str = r"Global\MaintSysReload";
pub const DEFAULT_SYS_MEM_RESCUE_EVENT: &str = r"Global\MaintSysMemRescue";
pub const DEFAULT_SYS_TZ_SYNC_EVENT: &str = r"Global\MaintSysTzSync";
pub const IPC_EVENT_USER_POWER_WAKE_PREFIX: &str = r"Local\MaintUserPowerWake_";
pub const IPC_EVENT_USER_NET_CHANGE_PREFIX: &str = r"Local\MaintUserNetChange_";
pub const IPC_EVENT_SYS_POWER_WAKE_PREFIX: &str = r"Local\MaintSysPowerWake_";
pub const EVENT_USER_STOP_FALLBACK: &str = r"Local\MaintStopFallback";
pub const EVENT_USER_WAKE_FALLBACK: &str = r"Local\MaintWakeFallback";
pub const EVENT_USER_RELOAD_FALLBACK: &str = r"Local\MaintReloadFallback";
pub const EVENT_SYS_STOP_FALLBACK: &str = r"Local\MaintSysStopFallback";
pub const EVENT_SYS_DOH_FALLBACK: &str = r"Local\MaintSysDohFallback";
pub const EVENT_SYS_RELOAD_FALLBACK: &str = r"Local\MaintSysReloadFallback";
pub const EVENT_SYS_MEM_RESCUE_FALLBACK: &str = r"Local\MaintSysMemRescueFallback";
pub const EVENT_SYS_TZ_SYNC_FALLBACK: &str = r"Local\MaintSysTzSyncFallback";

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
pub const SYSTEM_STORE_INFORMATION_CLASS: i32 = 109;
pub const SYSTEM_STORE_INFORMATION_VERSION: u32 = 1;
/// `STORE_INFORMATION_CLASS::MemCompressionInfoRequest`; readable with standard user rights.
pub const MEM_COMPRESSION_INFO_REQUEST: u32 = 22;
/// `SYSTEM_STORE_COMPRESSION_INFORMATION_VERSION_V1` accepted by Windows 10/11.
pub const STORE_COMPRESSION_INFORMATION_VERSION: u32 = 3;
pub const SYSTEM_COMBINE_PHYSICAL_MEMORY_INFORMATION_CLASS: i32 = 130;
pub const MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST: i32 = 5;
/// Hard ceiling and retry limit for variable-length `NtQuerySystemInformation(SystemProcessInformation)` loops.
pub const NT_PROC_MAX_QUERY_BYTES: usize = 64 * 1024 * 1024;
pub const NT_PROC_MAX_RETRIES: usize = 4;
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
pub const REG_SYSTEM_BIOS_SUBKEY: &str = r"HARDWARE\DESCRIPTION\System\BIOS";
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

pub const INTERNET_OPTION_REFRESH_U32: u32 = 37;
pub const INTERNET_OPTION_SETTINGS_CHANGED_U32: u32 = 39;
pub const DEFAULT_BROADCAST_SETTING_TIMEOUT_MS: u32 = 500;
pub const SHERB_NOCONFIRMATION_U32: u32 = 0x0000_0001;
pub const SHERB_NOPROGRESSUI_U32: u32 = 0x0000_0002;
pub const SHERB_NOSOUND_U32: u32 = 0x0000_0004;
pub const MAX_SCRATCH_U64_CAPACITY: usize = 262_144;
pub const TASK_XML_NS_2004: &str = "http://schemas.microsoft.com/windows/2004/02/mit/task";

pub const POWER_SCHEME_BALANCED_GUID: &str = "381b4222-f694-41f0-9685-ff5bb260df2e";
pub const POWER_SCHEME_HIGH_PERF_GUID: &str = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";
pub const POWER_SCHEME_POWER_SAVER_GUID: &str = "a1841308-3541-4fab-bc81-f71556f20b4a";
pub const POWER_SCHEME_ULTIMATE_PERF_GUID: &str = "e9a42b02-d5df-448d-aa00-03f14749eb61";

pub const HTTP_STATUS_PROXY_AUTH_REQUIRED: u16 = 407;
pub const WINHTTP_ERROR_TIMEOUT_U32: u32 = 12002;
pub const WINHTTP_ERROR_NAME_NOT_RESOLVED_U32: u32 = 12007;
pub const WINHTTP_ERROR_LOGIN_FAILURE_U32: u32 = 12015;
pub const WINHTTP_ERROR_CANNOT_CONNECT_U32: u32 = 12029;
pub const WINHTTP_ERROR_CONNECTION_RESET_U32: u32 = 12031;
pub const WINHTTP_ERROR_INVALID_SERVER_RESPONSE_U32: u32 = 12152;

/// Win32-specific platform profile defaults migrated out of OS-agnostic `maint-core`.
pub const WIN32_DEFAULT_OUT_DIR: &str = r"%LOCALAPPDATA%\Maint";
pub const WIN32_DEFAULT_NETWORK_ROOT: &str = r"%LOCALAPPDATA%\Maint\network";
pub const WIN32_DEFAULT_DIGEST_PIPE_NAME: &str = r"\\.\pipe\MaintTelemetryV1";
pub const WIN32_REG_POLICY_CHROME: &str = r"SOFTWARE\Policies\Google\Chrome";
pub const WIN32_REG_POLICY_EDGE: &str = r"SOFTWARE\Policies\Microsoft\Edge";
pub const WIN32_BROWSER_POLICY_KEYS: &[&str] = &[WIN32_REG_POLICY_CHROME, WIN32_REG_POLICY_EDGE];
pub const WIN32_DEFAULT_PROTECTED_USER_PREFIXES: &[&str] =
    &[r"%USERPROFILE%\Documents", r"%USERPROFILE%\Downloads"];
pub const WIN32_SHALLOW_SYSTEM_ROOTS: &[&str] = &[
    r"\windows",
    r"\program files",
    r"\program files (x86)",
    r"\programdata",
    r"\users",
];
pub const WIN32_WS_TRIM_PROTECTED_NAMES: &[&str] = &[
    "system",
    "idle",
    "registry",
    "smss",
    "csrss",
    "wininit",
    "winlogon",
    "services",
    "lsass",
    "svchost",
    "dwm",
    "memory compression",
    "msmpeng",
    "nissrv",
    "securityhealthservice",
    "audiodg",
    "vmmem",
    "vmmemwsl",
    "maint",
    "maint-dev",
    "maintd-user",
    "maintd-sys",
];
pub const WIN32_AUTOGC_LZX_BLOCKED_SUBSTRS: &[&str] = &[
    r":\windows\",
    r":\programdata\package cache",
    r":\program files",
    r"\appdata\local\packages\",
    r"\node_modules\",
    r"\.git\",
    r"\.cargo\bin\",
    r"\cargo\bin\",
    r"\.rustup\toolchains\",
    r"\rustup\toolchains\",
];
pub const WIN32_USN_NOISE_SUBSTRINGS: &[&str] = &[
    r"\appdata\local\temp",
    r"\windows\temp",
    r"\windows\prefetch",
    r"\cache_data",
    r"\gpucache",
    r"\dawngraphitecache",
    r"\dawnwebgpucache",
    r"\shadercache",
    r"\code cache",
];
pub const WIN32_ELEVATED_TEMP_PATHS: &[&str] = &[
    r"%SystemRoot%\Temp",
    r"%SystemRoot%\Minidump",
    r"%SystemRoot%\LiveKernelReports",
];
pub const WIN32_ELEVATED_UPDATE_PATHS: &[&str] = &[
    r"%SystemRoot%\SoftwareDistribution\Download",
    r"%SystemRoot%\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache",
];
pub const WIN32_ELEVATED_GPU_CACHE_PATHS: &[&str] = &[
    r"%LOCALAPPDATA%\NVIDIA\DXCache",
    r"%APPDATA%\NVIDIA\ComputeCache",
    r"%LOCALAPPDATA%\NVIDIA Corporation\NV_Cache",
];
pub const WIN32_BLINDSPOT_SKIP_NAMES: &[&str] = &[
    "windows",
    "microsoft",
    "packages",
    "programs",
    "nvidia",
    "nvidia corporation",
    "d3dscache",
    "maint",
    "wsl",
    "code",
    ".cargo",
    ".rustup",
];
