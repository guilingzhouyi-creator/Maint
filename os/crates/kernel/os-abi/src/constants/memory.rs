//! Canonical address-space, page-alignment, boot-zone, and hash SSOT constants (`#![no_std]`).
//!
//! Centralizes all physical/virtual boundary constants and 52-bit page frame masks so no
//! kernel, bootloader, architecture, or driver module duplicates raw hex literals.

use super::boot::ABI_PAGE_BYTES_U64;

/// Low 12-bit offset mask within a 4 KiB page (`0x0FFF`).
pub const ABI_PAGE_OFFSET_MASK: u64 = ABI_PAGE_BYTES_U64 - 1;
/// Canonical 52-bit x86_64 physical page-frame address mask (bits `51:12`).
pub const ABI_PAGE_FRAME_MASK_52: u64 = 0x000F_FFFF_FFFF_F000;
/// 2 MiB huge-page size (`512 * 4 KiB`).
pub const ABI_HUGE_2M_BYTES: u64 = 2 * 1024 * 1024;
/// Canonical 52-bit 2 MiB huge-page physical address mask (bits `51:21`).
pub const ABI_HUGE_2M_MASK_52: u64 = 0x000F_FFFF_FFE0_0000;
/// Reserved low bits `20:12` that must remain zero in a 2 MiB PDE.
pub const ABI_HUGE_2M_RESERVED_MASK: u64 = 0x0000_0000_001F_F000;
/// Canonical 48-bit sign-extension upper bits (`63:48`).
pub const ABI_CANONICAL_UPPER_SIGN_BITS: u64 = 0xFFFF_0000_0000_0000;

/// Lowest canonical higher-half virtual address (`0xFFFF_8000_0000_0000`).
pub const KERN_HIGHER_HALF_MIN: u64 = 0xFFFF_8000_0000_0000;
/// Higher-half ELF kernel link VMA base (`0xFFFF_FFFF_8000_0000`).
pub const KERN_HIGHER_HALF_VMA: u64 = 0xFFFF_FFFF_8000_0000;
/// Highest canonical lower-half user page base (`0x0000_7FFF_FFFF_F000`).
pub const USER_LOWER_HALF_MAX: u64 = 0x0000_7FFF_FFFF_F000;

/// Maximum physical address mapped by early-boot 0..4 GiB HHDM huge pages.
pub const BOOT_HHDM_MAPPED_PHYS_LIMIT: u64 = 4u64 << 30;
/// Upper bound of conventional `< 1 MiB` RAM safe for real-mode AP SIPI trampolines.
pub const BOOT_LOW_MEM_TRAMPOLINE_LIMIT: u64 = 0x0009_0000;
/// Preferred physical base for `< 1 MiB` AP SIPI trampoline allocation (`64 KiB`).
pub const BOOT_AP_TRAMPOLINE_PREF_PHYS: u64 = 0x0001_0000;
/// Fallback physical base for `< 1 MiB` AP SIPI trampoline allocation (`32 KiB`).
pub const BOOT_AP_TRAMPOLINE_FALLBACK_PHYS: u64 = 0x0000_8000;
/// Preferred minimum physical address for Ring 0 dynamic RAM frame zone (`16 MiB`).
pub const BOOT_PRIMARY_ZONE_MIN_PHYS: u64 = 16u64 << 20;
/// Fallback minimum physical address for Ring 0 dynamic RAM frame zone (`2 MiB`).
pub const BOOT_FALLBACK_ZONE_MIN_PHYS: u64 = 2u64 << 20;
/// Minimum contiguous usable pages required to seed the Ring 0 dynamic frame pool.
pub const BOOT_MIN_USABLE_ZONE_PAGES: u64 = 64;

/// Inclusive start of uncacheable platform interrupt-controller MMIO window mapped UC in HHDM.
pub const KERN_MMIO_UC_WINDOW_START: u64 = 0xFEC0_0000;
/// Exclusive end of uncacheable platform interrupt-controller MMIO window mapped UC in HHDM.
pub const KERN_MMIO_UC_WINDOW_END: u64 = 0xFF00_0000;

/// Base VA of the Ring 2 console lazy demand-paged RW+NX scratch VMA.
pub const USER_CONSOLE_LAZY_SCRATCH_VA: u64 = 0x0000_0080_0064_0000;
/// Byte size of the Ring 2 console lazy demand-paged RW+NX scratch VMA (`256 KiB`).
pub const USER_CONSOLE_LAZY_SCRATCH_BYTES: u64 = 64 * ABI_PAGE_BYTES_U64;

/// SplitMix64 golden-ratio mixing constant (`floor(2^64 / phi)`).
pub const HASH_SPLITMIX64_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;
/// RFC 3720 / Castagnoli CRC32C standard check value for ASCII `"123456789"`.
pub const CRC32C_RFC3720_CHECK_VALUE: u32 = 0xE306_9283;

/// Returns `true` iff `addr` is aligned to `ABI_PAGE_BYTES_U64` (`4 KiB`).
#[inline]
#[must_use]
pub const fn is_page_aligned(addr: u64) -> bool {
    (addr & ABI_PAGE_OFFSET_MASK) == 0
}

/// Rounds `addr` up to the next `4 KiB` page boundary with saturation.
#[inline]
#[must_use]
pub const fn align_up_page(addr: u64) -> u64 {
    addr.saturating_add(ABI_PAGE_OFFSET_MASK) & !ABI_PAGE_OFFSET_MASK
}

// ── Consolidated Submodule: `domains` ─────────────────────────────────────
/// Canonical Ring 1 service domain identifiers, typed operation IDs, and control bus opcodes.
pub mod domains {
    /// Canonical service domain identifiers (non-zero, clustered per subsystem).
    pub const DOMAIN_VFS: u16 = 1;
    pub const DOMAIN_NS: u16 = 2;
    pub const DOMAIN_GOV: u16 = 3;
    pub const DOMAIN_PLUMBER: u16 = 4;
    pub const DOMAIN_STORAGE: u16 = 5;
    pub const DOMAIN_PROCMGR: u16 = 6;
    pub const DOMAIN_DEVMGR: u16 = 7;
    pub const DOMAIN_ACCEL: u16 = 8;
    pub const DOMAIN_RESCUE: u16 = 9;
    pub const DOMAIN_FIRMWARE: u16 = 10;
    pub const DOMAIN_DISPLAY: u16 = 11;
    pub const DOMAIN_INPUT: u16 = 12;
    pub const DOMAIN_CONSOLE: u16 = 13;
    pub const DOMAIN_IDL_REGISTRY: u16 = 14;
    pub const DOMAIN_COMPOSITOR: u16 = 15;
    pub const DOMAIN_USER_PROCMGR: u16 = 16;
    pub const DOMAIN_MEMORY: u16 = 17;
    pub const DOMAIN_SCHED: u16 = 18;
    pub const DOMAIN_LOGD: u16 = 19;
    pub const DOMAIN_FONT: u16 = 20;
    pub const DOMAIN_TIME: u16 = 21;

    /// Canonical typed native operation IDs (`u32`, clustered by domain high byte).
    // Domain 0x01: VFS operations.
    pub const OP_VFS_READ: u32 = 0x0101;
    pub const OP_VFS_STAT: u32 = 0x0102;
    pub const OP_VFS_WRITE: u32 = 0x0103;
    pub const OP_VFS_DELETE: u32 = 0x0104;

    // Domain 0x02: Namespace & workspace operations.
    pub const OP_NS_STAT: u32 = 0x0201;
    pub const OP_NS_RFORK: u32 = 0x0202;
    pub const OP_NS_BIND: u32 = 0x0203;
    pub const OP_NS_MOUNT: u32 = 0x0204;
    pub const OP_NS_UNMOUNT: u32 = 0x0205;
    pub const OP_NS_WORKSPACE_ACTIVATE: u32 = 0x0206;

    // Domain 0x03: Governance, approvals, notifications, and settings.
    pub const OP_GOV_INSPECT: u32 = 0x0301;
    pub const OP_GOV_APPLY: u32 = 0x0302;
    pub const OP_GOV_ROLLBACK: u32 = 0x0303;
    pub const OP_GOV_BREAK_GLASS: u32 = 0x0304;
    pub const OP_GOV_DEVICE_ADMIT: u32 = 0x0305;
    pub const OP_GOV_AUDIT_TAIL: u32 = 0x0306;
    pub const OP_GOV_SETTINGS_GET: u32 = 0x0307;
    pub const OP_GOV_SETTINGS_SET: u32 = 0x0308;
    pub const OP_GOV_SETTINGS_RESET: u32 = 0x0309;
    pub const OP_GOV_APPROVAL_LIST: u32 = 0x030A;
    pub const OP_GOV_APPROVAL_DECIDE: u32 = 0x030B;
    pub const OP_GOV_NOTIFY_LIST: u32 = 0x030C;
    pub const OP_GOV_NOTIFY_DISMISS: u32 = 0x030D;
    pub const OP_GOV_DIAG_LOG: u32 = 0x030E;
    pub const OP_GOV_SETTINGS_APPEARANCE: u32 = 0x030F;
    pub const OP_GOV_SETTINGS_UX: u32 = 0x0310;

    // Domain 0x04: Event plumber pub/sub.
    pub const OP_PLUMBER_PUBLISH: u32 = 0x0401;
    pub const OP_PLUMBER_SUBSCRIBE: u32 = 0x0402;

    // Domain 0x05: CoW object storage, pools, disks, and strict mounts.
    pub const OP_STORAGE_LIST: u32 = 0x0501;
    pub const OP_STORAGE_OPEN: u32 = 0x0502;
    pub const OP_STORAGE_READ: u32 = 0x0503;
    pub const OP_STORAGE_WRITE_NEW_VERSION: u32 = 0x0504;
    pub const OP_STORAGE_RENAME: u32 = 0x0505;
    pub const OP_STORAGE_SNAPSHOT: u32 = 0x0506;
    pub const OP_STORAGE_DELETE: u32 = 0x0507;
    pub const OP_STORAGE_STAT: u32 = 0x0508;
    pub const OP_STORAGE_COLLECTION_CREATE: u32 = 0x0509;
    pub const OP_STORAGE_POOL_INSPECT: u32 = 0x0510;
    pub const OP_STORAGE_POOL_REBALANCE: u32 = 0x0511;
    pub const OP_STORAGE_DISK_ATTACH: u32 = 0x0512;
    pub const OP_STORAGE_DISK_OFFLINE: u32 = 0x0513;
    pub const OP_STORAGE_DISK_FORMAT: u32 = 0x0514;
    pub const OP_STORAGE_DISK_LIST: u32 = 0x0515;
    pub const OP_STORAGE_GROWTH_QUERY: u32 = 0x0516;
    pub const OP_STORAGE_MOUNT: u32 = 0x0517;
    pub const OP_STORAGE_UNMOUNT: u32 = 0x0518;
    pub const OP_STORAGE_DISK_PARTITIONS: u32 = 0x0519;
    pub const OP_STORAGE_CACHE_PLAN: u32 = 0x0520;

    // Domain 0x06: Process, scheduler, memory, and session lifecycle.
    pub const OP_PROCMGR_SPAWN: u32 = 0x0601;
    pub const OP_PROCMGR_STOP: u32 = 0x0602;
    pub const OP_PROCMGR_INSPECT: u32 = 0x0603;
    pub const OP_PROCMGR_SCHED_STATS: u32 = 0x0604;
    pub const OP_PROCMGR_MEM_STATS: u32 = 0x0605;
    pub const OP_PROCMGR_SESSION_LAUNCH_CONSOLE: u32 = 0x0606;
    pub const OP_PROCMGR_SESSION_CLOSE_CLIENT: u32 = 0x0607;
    pub const OP_PROCMGR_SESSION_LEAVE_DESKTOP: u32 = 0x0608;
    pub const OP_PROCMGR_SESSION_ENTER_DESKTOP: u32 = 0x0609;
    pub const OP_PROCMGR_SESSION_STATUS: u32 = 0x060A;
    pub const OP_PROCMGR_PROC_INSPECT: u32 = 0x060B;
    pub const OP_PROCMGR_PROC_TERMINATE: u32 = 0x060C;
    pub const OP_PROCMGR_SCHED_POLICY: u32 = 0x060D;
    pub const OP_PROCMGR_MEM_MONITOR: u32 = 0x060E;
    pub const OP_PROCMGR_SVC_LIST: u32 = 0x060F;

    // Domains 0x07..0x10: Devices, accel, rescue, firmware, display, input, console, IDL, compositor, jobs.
    pub const OP_DEVMGR_PROBE: u32 = 0x0701;
    pub const OP_DEVMGR_BIND: u32 = 0x0702;
    pub const OP_DEVMGR_QUARANTINE: u32 = 0x0703;
    pub const OP_DEVMGR_TREE: u32 = 0x0704;
    pub const OP_DEVMGR_DRV_LIST: u32 = 0x0705;
    pub const OP_DEVMGR_DEV_INSPECT: u32 = 0x0706;
    pub const OP_ACCEL_SUBMIT: u32 = 0x0801;
    pub const OP_ACCEL_FENCE_WAIT: u32 = 0x0802;
    pub const OP_RESCUE_DIAG: u32 = 0x0901;
    pub const OP_FW_TELEMETRY_READ: u32 = 0x0A01;
    pub const OP_FW_ATTEST_PROXY: u32 = 0x0A02;
    pub const OP_DISPLAY_SURFACE_INFO: u32 = 0x0B01;
    pub const OP_DISPLAY_COMMIT_RECTS: u32 = 0x0B02;
    pub const OP_DISPLAY_VSYNC_WAIT: u32 = 0x0B03;
    pub const OP_INPUT_POLL_EVENTS: u32 = 0x0C01;
    pub const OP_INPUT_FOCUS_ROUTE: u32 = 0x0C02;
    pub const OP_INPUT_DEVICE_STAT: u32 = 0x0C03;
    pub const OP_CONSOLE_HELP: u32 = 0x0D01;
    pub const OP_CONSOLE_CLEAR: u32 = 0x0D02;
    pub const OP_CONSOLE_STATUS: u32 = 0x0D03;
    pub const OP_CONSOLE_APPROVAL_LIST: u32 = 0x0D04;
    pub const OP_CONSOLE_POWER_HALT: u32 = 0x0D05;
    pub const OP_CONSOLE_THEME: u32 = 0x0D06;
    pub const OP_CONSOLE_EXIT: u32 = 0x0D07;
    pub const OP_IDL_SCHEMA_LIST: u32 = 0x0E01;
    pub const OP_IDL_SCHEMA_INSPECT: u32 = 0x0E02;
    pub const OP_COMPOSITOR_STATS: u32 = 0x0F01;
    pub const OP_COMPOSITOR_FOCUS_SWITCH: u32 = 0x0F02;
    pub const OP_COMPOSITOR_DESKTOP_BAR: u32 = 0x0F03;
    pub const OP_COMPOSITOR_DESKTOP_CONFIG: u32 = 0x0F04;
    pub const OP_COMPOSITOR_DISPLAY_INFO: u32 = 0x0F05;
    pub const OP_COMPOSITOR_DESKTOP_MENU: u32 = 0x0F06;
    pub const OP_COMPOSITOR_CURSOR_STATUS: u32 = 0x0F07;
    pub const OP_COMPOSITOR_CURSOR_SIZE: u32 = 0x0F08;
    pub const OP_COMPOSITOR_CURSOR_CONFIG: u32 = 0x0F09;
    pub const OP_COMPOSITOR_CURSOR_CONFLICTS: u32 = 0x0F0A;
    pub const OP_USER_JOBS_LIST: u32 = 0x1001;
    pub const OP_USER_JOB_CANCEL: u32 = 0x1002;

    // Domain 0x15 (`DOMAIN_TIME = 21`): Native authoritative UTC clock & offline timezone service.
    pub const OP_TIME_NOW: u32 = 0x1501;
    pub const OP_TIME_STATUS: u32 = 0x1502;
    pub const OP_TIME_TZ_SET: u32 = 0x1503;
    pub const OP_TIME_CALIBRATE: u32 = 0x1504;

    /// Native control bus opcodes (`u16`, stable; grouped by subsystem).
    pub const BUS_OP_PING: u16 = 0x0001;
    pub const BUS_OP_INITIALIZE: u16 = 0x0002;
    pub const BUS_OP_CAPABILITIES_QUERY: u16 = 0x0003;
    pub const BUS_OP_TOOLS_LIST: u16 = 0x0004;
    pub const BUS_OP_RESOURCES_LIST: u16 = 0x0005;
    pub const BUS_OP_CAP_TRANSFER: u16 = 0x0010;
    pub const BUS_OP_CAP_ATTENUATE: u16 = 0x0011;
    pub const BUS_OP_CAP_REVOKE: u16 = 0x0012;
    pub const BUS_OP_CAP_DELETE: u16 = 0x0013;
    pub const BUS_OP_CAP_CLUNK: u16 = 0x0014;
    pub const BUS_OP_UNTYPED_RETYPE: u16 = 0x0015;
    pub const BUS_OP_UNTYPED_REVOKE: u16 = 0x0016;
    pub const BUS_OP_VSPACE_MAP: u16 = 0x0017;
    pub const BUS_OP_VSPACE_UNMAP: u16 = 0x0018;
    pub const BUS_OP_ASID_ASSIGN: u16 = 0x0019;
    pub const BUS_OP_IOMMU_MAP: u16 = 0x001A;
    pub const BUS_OP_IOMMU_UNMAP: u16 = 0x001B;
    pub const BUS_OP_IOMMU_INVALIDATE: u16 = 0x001C;
    pub const BUS_OP_IRQ_GET: u16 = 0x001D;
    pub const BUS_OP_IRQ_ACK: u16 = 0x001E;
    pub const BUS_OP_SHM_ALLOC: u16 = 0x001F;
    pub const BUS_OP_TOOLS_CALL: u16 = 0x0030;
    pub const BUS_OP_RESOURCES_READ: u16 = 0x0031;
    pub const BUS_OP_RESOURCES_WRITE_CTL: u16 = 0x0032;
    pub const BUS_OP_RESOURCES_SUBSCRIBE: u16 = 0x0033;
    pub const BUS_OP_RESOURCES_UNSUBSCRIBE: u16 = 0x0034;
    pub const BUS_OP_PROGRESS_NOTIFY: u16 = 0x0035;
    pub const BUS_OP_LIST_CHANGED_NOTIFY: u16 = 0x0036;
    pub const BUS_OP_ELICITATION_CREATE_REQUEST: u16 = 0x0050;
    pub const BUS_OP_ELICITATION_RESPOND: u16 = 0x0051;
    pub const BUS_OP_POLICY_INSPECT: u16 = 0x0052;
    pub const BUS_OP_POLICY_APPLY: u16 = 0x0053;
    pub const BUS_OP_POLICY_ROLLBACK: u16 = 0x0054;
    pub const BUS_OP_POLICY_ADMIN_BREAK_GLASS: u16 = 0x0055;
    pub const BUS_OP_BUDGET_CHARGE: u16 = 0x0056;
    pub const BUS_OP_NS_STAT: u16 = 0x0060;
    pub const BUS_OP_NS_RFORK: u16 = 0x0061;
    pub const BUS_OP_NS_BIND: u16 = 0x0062;
    pub const BUS_OP_NS_MOUNT: u16 = 0x0063;
    pub const BUS_OP_NS_UNMOUNT: u16 = 0x0064;
    pub const BUS_OP_PLUMB_PUBLISH: u16 = 0x0065;
    pub const BUS_OP_PLUMB_SUBSCRIBE: u16 = 0x0066;
    pub const BUS_OP_DIAG_EMIT: u16 = 0x0070;
    pub const BUS_OP_CANCEL_NOTIFY: u16 = 0x0071;
    pub const BUS_OP_FAULT_REPORT: u16 = 0x0072;
}

// ── Consolidated Submodule: `kernel` ─────────────────────────────────────
/// Core kernel object kinds, capability rights, approvals, limits, and bounded loop quanta.
pub mod kernel {
    /// Fast capability IPC call flags.
    pub const KERN_FAST_IPC_FLAG_MUTATING: u16 = 1 << 0;
    pub const KERN_FAST_IPC_FLAG_ALL: u16 = 0x0001;

    /// Kernel object kinds (stable, never reused).
    pub const KERN_OBJ_UNTYPED: u16 = 1;
    pub const KERN_OBJ_CNODE: u16 = 2;
    pub const KERN_OBJ_ENDPOINT: u16 = 3;
    pub const KERN_OBJ_NOTIFICATION: u16 = 4;
    pub const KERN_OBJ_REPLY: u16 = 5;
    pub const KERN_OBJ_TCB: u16 = 6;
    pub const KERN_OBJ_VSPACE: u16 = 7;
    pub const KERN_OBJ_PAGE_TABLE: u16 = 8;
    pub const KERN_OBJ_FRAME: u16 = 9;
    pub const KERN_OBJ_ASID_POOL: u16 = 10;
    pub const KERN_OBJ_BUDGET_CONTEXT: u16 = 11;
    pub const KERN_OBJ_NAMESPACE: u16 = 12;
    pub const KERN_OBJ_GOV_ADMIN: u16 = 13;
    pub const KERN_OBJ_APPROVAL_EP: u16 = 14;
    pub const KERN_OBJ_IRQ_CONTROL: u16 = 15;
    pub const KERN_OBJ_IRQ_HANDLER: u16 = 16;
    pub const KERN_OBJ_IOMMU_DOMAIN: u16 = 17;
    pub const KERN_OBJ_IO_PAGE_TABLE: u16 = 18;
    pub const KERN_OBJ_DEVICE: u16 = 19;
    pub const KERN_OBJ_PLUMBER: u16 = 20;
    pub const KERN_OBJ_AUDIT_RING: u16 = 21;
    pub const KERN_OBJ_SHM_RING: u16 = 22;
    pub const KERN_OBJ_DISPLAY_SURFACE: u16 = 23;
    pub const KERN_OBJ_INPUT_QUEUE: u16 = 24;
    pub const KERN_OBJ_KIND_MAX: u16 = 24;

    /// Capability rights bits (`u32`).
    pub const KERN_CAP_RIGHT_READ: u32 = 1 << 0;
    pub const KERN_CAP_RIGHT_WRITE: u32 = 1 << 1;
    pub const KERN_CAP_RIGHT_EXEC: u32 = 1 << 2;
    pub const KERN_CAP_RIGHT_MAP: u32 = 1 << 3;
    pub const KERN_CAP_RIGHT_GRANT: u32 = 1 << 4;
    pub const KERN_CAP_RIGHT_GRANT_REPLY: u32 = 1 << 5;
    pub const KERN_CAP_RIGHT_REVOKE: u32 = 1 << 6;
    pub const KERN_CAP_RIGHT_DELETE: u32 = 1 << 7;
    pub const KERN_CAP_RIGHT_CONFIGURE: u32 = 1 << 8;
    pub const KERN_CAP_RIGHT_TRANSFER: u32 = 1 << 9;
    pub const KERN_CAP_RIGHT_INVOKE: u32 = 1 << 10;
    pub const KERN_CAP_RIGHT_SET_BADGE: u32 = 1 << 11;
    pub const KERN_CAP_RIGHT_COPY: u32 = 1 << 12;
    pub const KERN_CAP_RIGHT_ALL: u32 = 0x1FFF;

    /// Capability slot flags.
    pub const KERN_CAP_FLAG_LIVE: u16 = 1 << 0;
    pub const KERN_CAP_FLAG_REVOKED: u16 = 1 << 1;
    pub const KERN_CAP_FLAG_RETIRED: u16 = 1 << 2;
    pub const KERN_CAP_FLAG_TRANSFERABLE: u16 = 1 << 3;
    pub const KERN_CAP_FLAG_ALL: u16 = 0x000F;

    /// Page permissions.
    pub const KERN_PAGE_PERM_READ: u8 = 1 << 0;
    pub const KERN_PAGE_PERM_WRITE: u8 = 1 << 1;
    pub const KERN_PAGE_PERM_EXEC: u8 = 1 << 2;
    pub const KERN_PAGE_PERM_DEVICE: u8 = 1 << 3;
    pub const KERN_PAGE_PERM_UNCACHED: u8 = 1 << 4;
    pub const KERN_PAGE_PERM_WRITE_COMBINE: u8 = 1 << 5;
    pub const KERN_PAGE_PERM_ALL: u8 = 0x3F;

    /// Exposure tiers (u8 wire encoding).
    pub const SVC_TIER_T0_READ_ONLY: u8 = 0;
    pub const SVC_TIER_T1_REVERSIBLE: u8 = 1;
    pub const SVC_TIER_T2_ELEVATED: u8 = 2;
    pub const SVC_TIER_MAX: u8 = 2;

    /// Principal kinds (u8 wire encoding).
    pub const SVC_PRINCIPAL_HUMAN_CLI: u8 = 0;
    pub const SVC_PRINCIPAL_AI_AGENT: u8 = 1;
    pub const SVC_PRINCIPAL_DAEMON_USER: u8 = 2;
    pub const SVC_PRINCIPAL_DAEMON_SYS: u8 = 3;
    pub const SVC_PRINCIPAL_KERNEL_SERVICE: u8 = 4;
    pub const SVC_PRINCIPAL_USER_APP: u8 = 5;
    pub const SVC_PRINCIPAL_AUTOMATION: u8 = 6;
    pub const SVC_PRINCIPAL_MAX: u8 = 6;

    /// Approval states (shared across ABI, TCB, and Ring 1 services).
    pub const SVC_APPROVAL_PENDING: u8 = 0;
    pub const SVC_APPROVAL_APPROVED: u8 = 1;
    pub const SVC_APPROVAL_DENIED: u8 = 2;
    pub const SVC_APPROVAL_EXPIRED: u8 = 3;
    pub const SVC_APPROVAL_CANCELLED: u8 = 4;
    pub const SVC_APPROVAL_CONSUMED: u8 = 5;

    /// Approval response decisions.
    pub const SVC_APPROVAL_DECISION_DENY: u8 = 0;
    pub const SVC_APPROVAL_DECISION_APPROVE: u8 = 1;

    /// Reserved high-range canonical TLV tags (`0xFF00..=0xFFFE`).
    pub const ABI_TLV_TAG_TOOL_ID: u16 = 0xFF01;
    pub const ABI_TLV_TAG_OP_MODE: u16 = 0xFF02;
    pub const ABI_TLV_TAG_APPROVAL_ID: u16 = 0xFF03;

    /// Typed execution mode values encoded under [`ABI_TLV_TAG_OP_MODE`].
    pub const SVC_OP_MODE_EXECUTE: u8 = 0;
    pub const SVC_OP_MODE_PREVIEW: u8 = 1;
    pub const SVC_OP_MODE_QUERY_RECEIPT: u8 = 2;

    /// Inline structured payload cap for `NativeRequest` / `NativeReply` (bytes).
    pub const ABI_NATIVE_INLINE_PAYLOAD_MAX: usize = 512;

    /// Native bus frame flags.
    pub const BUS_FLAG_CANCEL: u16 = 1 << 0;
    pub const BUS_FLAG_APPROVAL_CHANNEL: u16 = 1 << 1;
    pub const BUS_FLAG_ALL: u16 = 0x0003;

    /// Static operation manifest flags.
    pub const SVC_MANIFEST_READ_ONLY: u16 = 1 << 0;
    pub const SVC_MANIFEST_DESTRUCTIVE: u16 = 1 << 1;
    pub const SVC_MANIFEST_REQUIRES_ELICITATION: u16 = 1 << 2;
    pub const SVC_MANIFEST_REQUIRES_GOV_ADMIN: u16 = 1 << 3;
    pub const SVC_MANIFEST_ALLOWS_EMPTY_TARGETS: u16 = 1 << 4;
    pub const SVC_MANIFEST_ALLOW_SUBPROCESSES: u16 = 1 << 5;
    pub const SVC_MANIFEST_PUBLIC_DISCOVERY: u16 = 1 << 6;
    pub const SVC_MANIFEST_FLAG_ALL: u16 = 0x007F;

    /// SHM Ring v2 flags and frame kinds.
    pub const ABI_SHM_SLOT_FLAG_BUS: u16 = 1 << 0;
    pub const ABI_SHM_SLOT_FLAG_ALL: u16 = 0x0003;
    pub const ABI_FRAME_KIND_BUS: u16 = 4;
    pub const ABI_FRAME_KIND_MAX: u16 = 8;
    pub const ABI_SCHEMA_ID_NONE: u16 = 0;

    /// Strict capacity and protocol limits.
    pub const ABI_MAX_URI_BYTES: usize = 256;
    pub const ABI_MAX_SCHEME_BYTES: usize = 32;
    pub const ABI_MAX_AUTHORITY_BYTES: usize = 64;
    pub const ABI_MAX_CANONICAL_ARGS_BYTES: usize = 2048;
    pub const ABI_MAX_BUS_PAYLOAD_BYTES: usize = 4096;
    pub const KERN_MAX_CAP_TRANSFER_SLOTS: u16 = 4;
    pub const KERN_MAX_DMA_XFER_BYTES: u64 = 1 << 30;
    pub const KERN_MAX_CNODE_DEPTH: u8 = 8;
    pub const KERN_MAX_CDT_REVOKE_DEPTH: usize = 64;
    pub const KERN_MAX_EPOCH_BITMAP_SLOTS: usize = 64;
    pub const KERN_MAX_EPOCH_BITMAP_BYTES: usize = 8;
    pub const KERN_MAX_OBJECTS: usize = 256;
    pub const KERN_MAX_CAP_SLOTS: usize = 512;
    pub const KERN_MAX_ENDPOINTS: usize = 32;
    pub const KERN_MAX_NOTIFICATIONS: usize = 32;
    pub const KERN_MAX_MOUNTS_PER_NS: usize = 64;
    pub const SVC_MAX_APPROVALS: usize = 64;
    pub const SVC_MAX_APPROVALS_PER_SESSION: usize = 4;
    pub const KERN_MAX_APPROVAL_TTL_TICKS: u64 = 600;
    pub const SVC_DEFAULT_APPROVAL_TTL_TICKS: u64 = 120;
    pub const SVC_DEFAULT_APPROVAL_RETENTION_TICKS: u64 = 16;
    pub const SVC_MIN_PERMIT_TTL_SECS: u64 = 1;
    pub const SVC_APPROVAL_NONCE_BYTES: usize = 16;
    pub const SVC_RESCUE_NONCE_BYTES: usize = 32;
    pub const KERN_MAX_AUDIT_ENTRIES: usize = 256;
    pub const SVC_MAX_LKG_SNAPSHOTS: usize = 8;
    pub const SVC_MAX_PLUMB_HOPS: u8 = 8;
    pub const SVC_MAX_PLUMB_ATTR_BYTES: usize = 64;
    pub const SVC_MAX_POLICY_PREFIXES: usize = 8;
    pub const SVC_MAX_POLICY_CEILINGS: usize = 8;
    pub const SVC_MAX_POLICY_BINDINGS: usize = 6;
    pub const SVC_POLICY_URI_BYTES: usize = 64;
    pub const SVC_POLICY_ID_BYTES: usize = 64;
    pub const SVC_POLICY_SCHEMA_VERSION: u32 = 2;
    pub const SVC_MAX_CHAIN_TTL_SECS: i64 = 3600;
    pub const SVC_MAX_DELEGATION_DEPTH: u8 = 8;
    pub const KERN_MAX_BUDGET_DEPTH: u8 = 8;
    pub const ABI_SHM_CACHE_LINE_BYTES: usize = 64;
    pub const ABI_SHM_SLOT_HEADER_BYTES: usize = 32;
    pub const ABI_SHM_HEADER_BYTES: usize = 192;
    pub const ABI_MAX_SHM_SLOTS: usize = 64;
    pub const ABI_MAX_SHM_PAYLOAD_BYTES: u32 = 1024;

    /// Bounded per-tick execution quanta across all 5 system loops (prevents livelock & caps WCET).
    pub const KERN_MAX_TICK_IRQ: usize = 16;
    pub const KERN_MAX_TICK_SQE: usize = 64;
    pub const KERN_MAX_TICK_REAP: usize = 8;
    pub const KERN_MAX_TICK_SCRUB: usize = 8;
    pub const SVC_MAX_PROCMGR_ACTIONS: usize = 16;
    pub const SVC_MAX_DEVMGR_PROBES: usize = 16;
    pub const SVC_MAX_GOV_ADMISSIONS: usize = 32;
    pub const DRV_MAX_BATCH_SQE: usize = 32;
    pub const DRV_PLATFORM_MAX_BATCH_SQE: usize = 16;
    pub const DRV_TPM2_QUOTE_MAX_BYTES: u32 = 4096;
    pub const DRV_DRAIN_DEADLINE_TICKS: u64 = 64;
    pub const DRV_BLOCK_POLL_SPINS: u32 = 64;
    pub const DRV_ACCEL_TDR_TIMEOUT_TICKS: u64 = 128;
    pub const SVC_PROCMGR_WATCHDOG_MISS_LIMIT: u32 = 3;
    pub const KERN_SELFCHECK_LOOP_TICKS: u32 = 8;
    pub const SVC_UPCALL_DRAIN_BATCH: usize = 16;
    pub const SVC_RECEIPT_DEFAULT_TTL_TICKS: u64 = 1_000;
    pub const SVC_MODAL_APPROVAL_TTL_TICKS: u64 = 10_000_000_000;
    /// Fixed boot kernel infrastructure pages beyond stacks & PT pool (GDT/TSS/IDT/LAPIC/HHDM scratch).
    pub const KERN_BOOT_INFRA_EXTRA_PAGES: usize = 6;
    /// Minimum clamped logical framebuffer dimensions for console/compositor viewport geometry.
    pub const UI_FB_MIN_WIDTH_PX: u32 = 320;
    pub const UI_FB_MIN_HEIGHT_PX: u32 = 200;
}

// ── Consolidated Submodule: `magic` ─────────────────────────────────────
/// Canonical 4-byte ASCII little-endian wire magics and hardware ID ceilings (`RING0_*`).
pub mod magic {
    pub const ABI_BOOT_MAGIC: u32 = u32::from_le_bytes(*b"R0BT");
    pub const ABI_FW_ATTEST_MAGIC: u32 = u32::from_le_bytes(*b"R0FW");
    pub const ABI_HW_TOPO_MAGIC: u32 = u32::from_le_bytes(*b"R0HW");
    pub const ABI_CAP_SLOT_MAGIC: u32 = u32::from_le_bytes(*b"R0CS");
    pub const ABI_UNTYPED_MAGIC: u32 = u32::from_le_bytes(*b"R0UN");
    pub const ABI_PAGE_GRANT_MAGIC: u32 = u32::from_le_bytes(*b"R0PG");
    pub const ABI_DMA_SG_MAGIC: u32 = u32::from_le_bytes(*b"R0DM");
    pub const ABI_IOMMU_MAP_MAGIC: u32 = u32::from_le_bytes(*b"R0IM");
    pub const ABI_NVME_FDP_MAGIC: u32 = u32::from_le_bytes(*b"R0NF");
    pub const ABI_NVME_QUEUE_MAGIC: u32 = u32::from_le_bytes(*b"R0NQ");
    pub const ABI_BUDGET_CTX_MAGIC: u32 = u32::from_le_bytes(*b"R0BC");
    pub const ABI_BUS_FRAME_MAGIC: u32 = u32::from_le_bytes(*b"R0BF");
    pub const ABI_BUS_REPLY_MAGIC: u32 = u32::from_le_bytes(*b"R0BR");
    pub const ABI_POLICY_DESC_MAGIC: u32 = u32::from_le_bytes(*b"R0PL");
    pub const ABI_GLOBAL_OBJ_MAGIC: u32 = u32::from_le_bytes(*b"R0GO");
    pub const ABI_DIAG_MAGIC: u32 = u32::from_le_bytes(*b"R0DG");
    pub const ABI_FAULT_MAGIC: u32 = u32::from_le_bytes(*b"R0FL");
    pub const ABI_SHM_PRODUCER_MAGIC: u32 = u32::from_le_bytes(*b"R0P2");
    pub const ABI_SHM_CONSUMER_MAGIC: u32 = u32::from_le_bytes(*b"R0C2");
    pub const ABI_SHM_CONFIG_MAGIC: u32 = u32::from_le_bytes(*b"R0K2");
    pub const ABI_ENDPOINT_MAGIC: u32 = u32::from_le_bytes(*b"R0EP");
    pub const ABI_NOTIFICATION_MAGIC: u32 = u32::from_le_bytes(*b"R0NT");
    pub const ABI_IPC_BUFFER_MAGIC: u32 = u32::from_le_bytes(*b"R0IB");
    pub const ABI_REPLY_MAGIC: u32 = u32::from_le_bytes(*b"R0RP");
    pub const ABI_FAST_IPC_MAGIC: u32 = u32::from_le_bytes(*b"R0FI");
    pub const ABI_FAST_REPLY_MAGIC: u32 = u32::from_le_bytes(*b"R0FR");
    pub const ABI_RESCUE_FRAME_MAGIC: u32 = u32::from_le_bytes(*b"R0RS");
    pub const ABI_DRIVER_GRANT_MAGIC: u32 = u32::from_le_bytes(*b"R0DR");
    pub const ABI_ACCEL_GRANT_MAGIC: u32 = u32::from_le_bytes(*b"R0AC");
    pub const ABI_SERVICE_CHANNEL_MAGIC: u32 = u32::from_le_bytes(*b"R0SC");
    pub const ABI_DEVICE_DESC_MAGIC: u32 = u32::from_le_bytes(*b"R0DV");
    pub const ABI_MATCH_RULE_MAGIC: u32 = u32::from_le_bytes(*b"R0MR");
    pub const ABI_BIND_PLAN_MAGIC: u32 = u32::from_le_bytes(*b"R0BP");
    pub const ABI_PROC_SPAWN_MAGIC: u32 = u32::from_le_bytes(*b"R0PS");
    pub const ABI_HEARTBEAT_MAGIC: u32 = u32::from_le_bytes(*b"R0HB");
    pub const ABI_DEV_ADMIT_REQ_MAGIC: u32 = u32::from_le_bytes(*b"R0DA");
    pub const ABI_DEV_ADMIT_VERDICT_MAGIC: u32 = u32::from_le_bytes(*b"R0AV");
    pub const ABI_LOOP_TELEMETRY_MAGIC: u32 = u32::from_le_bytes(*b"R0LT");
    pub const ABI_FW_NODE_MAGIC: u32 = u32::from_le_bytes(*b"R0FN");
    pub const ABI_PASSTHROUGH_GRANT_MAGIC: u32 = u32::from_le_bytes(*b"R0PT");
    pub const ABI_S0_SUPERBLOCK_MAGIC: u32 = u32::from_le_bytes(*b"S0SB");
    pub const ABI_IDL_MSG_MAGIC: u32 = u32::from_le_bytes(*b"R0ID");
    pub const ABI_FB_DESC_MAGIC: u32 = u32::from_le_bytes(*b"R0FB");
    pub const ABI_DISPLAY_GRANT_MAGIC: u32 = u32::from_le_bytes(*b"R0SG");
    pub const ABI_KEY_EVENT_MAGIC: u32 = u32::from_le_bytes(*b"R0KY");
    pub const ABI_POINTER_EVENT_MAGIC: u32 = u32::from_le_bytes(*b"R0PM");
    pub const ABI_INPUT_GRANT_MAGIC: u32 = u32::from_le_bytes(*b"R0IG");
    pub const ABI_CONSOLE_PORTAL_MAGIC: u32 = u32::from_le_bytes(*b"R0CP");
    pub const ABI_INIT_USER_MAGIC: u32 = u32::from_le_bytes(*b"R0IU");
    pub const ABI_COMPOSITOR_LAYER_MAGIC: u32 = u32::from_le_bytes(*b"R0CL");
    pub const ABI_ASYNC_SQE_MAGIC: u32 = u32::from_le_bytes(*b"R0AQ");
    pub const ABI_ASYNC_CQE_MAGIC: u32 = u32::from_le_bytes(*b"R0AE");
    pub const ABI_UPCALL_EVENT_MAGIC: u32 = u32::from_le_bytes(*b"R0UP");
    pub const ABI_USER_SESSION_MAGIC: u32 = u32::from_le_bytes(*b"R0US");
    pub const ABI_STREAM_CHUNK_MAGIC: u32 = u32::from_le_bytes(*b"OSST");

    /// Maximum valid 20-bit PCIe Process Address Space ID (PASID `1..=0xF_FFFF`).
    pub const ABI_MAX_PASID: u32 = 0x000F_FFFF;
}

// ── Consolidated Submodule: `idl` ─────────────────────────────────────
/// Centralized Native OS IDL wire magics, effect flags, primitive tags, and strict limits.
pub mod idl {
    /// Maximum parameter descriptors embedded in a single `IdlOpContract` (compact DOD bound; max core op uses 5).
    pub const IDL_MAX_PARAMS: usize = 6;
    /// Default projected IDL operation capacity in `CatalogProjectionView`.
    pub const CONSOLE_CATALOG_CAP: usize = 76;
    /// DOD flat SoA parameter pool capacity shared across all projected catalog entries.
    pub const CATALOG_PARAM_POOL_CAP: usize = 176;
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
}

// ── Consolidated Submodule: `pipeline` ─────────────────────────────────────
/// Plan 9 typed pipeline, dynamic command registry, Ring 2 user process manager,
/// and Ring 1 circuit-breaker / heartbeat SSOT constants.
pub mod pipeline {
    /// Maximum chained stages in one Plan 9 typed pipeline (`Source |> Op1 |> ...`).
    pub const PIPE_MAX_STAGES: usize = 8;

    /// Bounded Ring 1 strongly-typed dependency graph budgets (independent of wire depth 4).
    pub const DEP_GRAPH_MAX_NODES: usize = 32;
    pub const DEP_GRAPH_MAX_EDGES: usize = 64;
    pub const DEP_GRAPH_MAX_DEPTH: u8 = 8;

    /// Maximum dynamic command contracts registered alongside static built-ins.
    pub const IDL_MAX_DYNAMIC_COMMANDS: usize = 64;

    /// Maximum concurrent Ring 2 user sessions and user jobs per session manager.
    pub const SVC_MAX_USER_SESSIONS: usize = 16;
    pub const SVC_MAX_USER_JOBS: usize = 32;

    /// Highest reserved Ring 1 system/driver domain ID (`1..=15`); Ring 2 user jobs must never mutate these.
    pub const DOMAIN_SYSTEM_CEILING: u32 = 15;

    /// Default Ring 1 SystemProcManager circuit breaker & heartbeat watchdog constants.
    pub const SVC_DEFAULT_HEARTBEAT_TIMEOUT_TICKS: u64 = 32;
    pub const SVC_DEFAULT_CB_FAILURE_THRESHOLD: u8 = 3;
    pub const SVC_DEFAULT_CB_COOLDOWN_BASE_TICKS: u64 = 8;
    pub const SVC_DEFAULT_CB_COOLDOWN_MAX_TICKS: u64 = 256;
    pub const SVC_DEFAULT_CB_BACKOFF_SHIFT_MAX: u8 = 5;
    pub const SVC_DEFAULT_CB_JITTER_PCT: u8 = 12;
    pub const SVC_DEFAULT_CB_HALF_OPEN_SUCCESSES: u8 = 1;
    pub const SVC_DEFAULT_CB_SUCCESS_RESET_TICKS: u64 = 64;

    /// Canonical Ring 1 service/driver capacity & scheduler policy ceilings (zero scattered magic numbers).
    pub const SVC_MAX_CATALOG_SERVICES: usize = 32;
    pub const SVC_MAX_OPS_PER_SERVICE: usize = 32;
    pub const SVC_MAX_IDL_CONTRACTS: usize = 64;
    pub const SVC_MAX_PLUMB_ATTR_ITEMS: usize = 32;
    pub const SVC_MAX_BUS_ENUMERATORS: usize = 16;
    pub const SVC_MAX_COMPOSITE_PARENTS: usize = 4;
    pub const SVC_ASYNC_FG_STREAK_LIMIT: u8 = 4;
    pub const SVC_WATCHDOG_L1_STALL_TICKS: u64 = 2_000_000_000;
    pub const SVC_WATCHDOG_L2_STALL_TICKS: u64 = 5_000_000_000;
    pub const SVC_WATCHDOG_L3_RESTART_TICKS: u64 = 15_000_000_000;
    pub const SVC_WATCHDOG_MAX_CONSECUTIVE_L2: u16 = 2;
}

// ── Consolidated Submodule: `firmware` ─────────────────────────────────────
/// Centralized firmware table signatures, node kinds, and standard declarative compat hashes.
///
/// Strictly specification-level ACPI/SMBIOS/TPM2/VirtIO identifiers — zero product hardcoding.
pub mod firmware {
    pub const ACPI_SDT_HEADER_BYTES: usize = 36;
    pub const ACPI_SIG_XSDT: &[u8; 4] = b"XSDT";
    pub const ACPI_SIG_MADT: &[u8; 4] = b"APIC";
    pub const ACPI_SIG_MCFG: &[u8; 4] = b"MCFG";
    pub const ACPI_SIG_DMAR: &[u8; 4] = b"DMAR";
    pub const ACPI_SIG_SRAT: &[u8; 4] = b"SRAT";
    pub const ACPI_SIG_FADT: &[u8; 4] = b"FACP";
    pub const ACPI_SIG_HPET: &[u8; 4] = b"HPET";
    pub const ACPI_SIG_TPM2: &[u8; 4] = b"TPM2";

    /// Open firmware node kind identifiers (`0x8000..=0xFFFF` reserved for external firmware classes).
    pub const SVC_FW_NODE_ACPI_THERMAL: u16 = 1;
    pub const SVC_FW_NODE_ACPI_POWER: u16 = 2;
    pub const SVC_FW_NODE_SMBIOS_SYS: u16 = 3;
    pub const SVC_FW_NODE_TPM2_TIS: u16 = 4;
    pub const SVC_FW_NODE_UEFI_CAPSULE: u16 = 5;
    pub const SVC_FW_NODE_HPET_TIMER: u16 = 6;
    pub const SVC_FW_NODE_EXT_BASE: u16 = 0x8000;

    /// Firmware node descriptor flags (`FirmwareNodeDesc::flags`).
    pub const SVC_FW_FLAG_READ_ONLY: u16 = 1 << 0;
    pub const SVC_FW_FLAG_REQUIRES_ATTEST: u16 = 1 << 1;
    pub const SVC_FW_FLAG_NON_TCB_DELEGABLE: u16 = 1 << 2;
    pub const SVC_FW_FLAG_ALL: u16 = 0x0007;

    /// Standard declarative compatibility hashes (`DriverMatchRule::compat_hash`, data not enum).
    pub const SVC_COMPAT_VIRTIO_BLK: u64 = 0x7669_7274_696F_626C;
    pub const SVC_COMPAT_ACPI_THERMAL: u64 = 0x6163_7069_7468_726D;
    pub const SVC_COMPAT_ACPI_POWER: u64 = 0x6163_7069_706F_7772;
    pub const SVC_COMPAT_SMBIOS_SYS: u64 = 0x736D_6269_6F73_7379;
    pub const SVC_COMPAT_TPM2_TIS: u64 = 0x7470_6D32_7469_7330;
    pub const SVC_COMPAT_UEFI_CAPSULE: u64 = 0x7565_6669_6361_7073;
}

// ── Consolidated Submodule: `timing` ─────────────────────────────────────
/// Canonical timing, pacing, retention, and sampling interval SSOT constants (`#![no_std]`).
pub mod timing {
    /// Default 60 Hz compositor frame-pacer period in microseconds (`1_000_000 / 60`).
    pub const FRAME_PACER_60HZ_US: u64 = 16_667;
    /// High-refresh 120 Hz compositor frame-pacer period in microseconds (`1_000_000 / 120`).
    pub const FRAME_PACER_120HZ_US: u64 = 8_333;
    /// High-refresh 144 Hz compositor frame-pacer period in microseconds (`1_000_000 / 144`).
    pub const FRAME_PACER_144HZ_US: u64 = 6_944;
    /// 500 Hz USB HID / VirtIO-Input polling interval in microseconds.
    pub const INPUT_POLL_500HZ_US: u32 = 2_000;
    /// 1000 Hz USB HID / VirtIO-Input polling interval in microseconds.
    pub const INPUT_POLL_1000HZ_US: u32 = 1_000;
    /// Default retention window for normal-tier Ring 1 system log entries (TSC ticks).
    pub const SYSLOG_NORMAL_TTL_TICKS: u64 = 30_000_000_000;
    /// Ring 0 periodic memory monitor sampling mask (`sample every 64 ticks`).
    pub const MEM_MONITOR_SAMPLE_TICK_MASK: u64 = 63;
    /// Default bounded zero-page folding budget under Elevated memory pressure.
    pub const MEM_COMPACT_ELEVATED_BUDGET_PAGES: u32 = 16;
    /// Default bounded zero-page folding budget under Critical memory pressure.
    pub const MEM_COMPACT_CRITICAL_BUDGET_PAGES: u32 = 32;
    /// Maximum bounded zero-page folding pages allowed in a single Ring 0 compaction call.
    pub const MEM_COMPACT_MAX_CALL_PAGES: usize = 64;
    /// Calibrated Ring 1 render watchdog thresholds in real milliseconds (L1=2s, L2=5s, L3=12s).
    pub const SVC_WATCHDOG_L1_STALL_MS: u64 = 2_000;
    pub const SVC_WATCHDOG_L2_STALL_MS: u64 = 5_000;
    pub const SVC_WATCHDOG_L3_RESTART_MS: u64 = 12_000;
    /// Conservative fallback TSC frequency (`3.5 GHz` in kHz) when uncalibrated, preventing fast-CPU false L3.
    pub const SVC_WATCHDOG_DEFAULT_TSC_KHZ: u64 = 3_500_000;
    /// Fullscreen console bottom status bar modular assembly animation duration (`220 ms`).
    pub const CONSOLE_STATUSBAR_ANIM_MS: u64 = 220;
}

// ── Consolidated Submodule: `slots` ─────────────────────────────────────
/// Canonical process-slot, PID, and client-portal geometry SSOT constants (`#![no_std]`).
pub mod slots {
    /// Fixed Ring 1 Governance & System Daemon PID (`SYSD.ELF`).
    pub const RING1_SYSD_PID: u16 = 1;
    /// Fixed initial Ring 2 console/desktop boot PID (`CONSOLE.ELF` / `DESKTOP.ELF`).
    pub const RING2_INITIAL_CLIENT_PID: u16 = 2;
    /// Fixed Tier 1 isolated block driver host PID (`BLKDRV.ELF`).
    pub const TIER1_BLKDRV_PID: u16 = 3;
    /// Minimum dynamically allocated PID assigned to on-demand spawned Ring 2 processes.
    pub const DYNAMIC_USER_PID_BASE: u16 = 16;

    /// Byte offset between a Ring 2 client's virtual portal base and the start of its private pages
    /// (Domain A + Domain B header occupy the first 2 x 4 KiB = 8 KiB).
    pub const CLIENT_PORTAL_PRIV_BASE_OFFSET: u64 = 8_192;
    /// Number of 4 KiB pages mapped for Ring 1's per-client portal alias window.
    pub const RING1_CLIENT_PORTAL_ALIAS_PAGES: u16 = 16;
    /// Number of fixed control/ring pages preceding the client framebuffer surface in a private portal.
    pub const CLIENT_PORTAL_PRIV_HEADER_PAGES: usize = 14;
    /// Default Ring 2 dynamic slot memory quota (pages) when no per-image override is set.
    pub const DEFAULT_DYNAMIC_SLOT_QUOTA_PAGES: u32 = 512;

    /// Proportional dynamic memory pool domain quota shares (permille of probed hardware RAM).
    pub const MEM_POOL_CONSOLE_QUOTA_PERMILLE: u16 = 650;
    pub const MEM_POOL_GOV_QUOTA_PERMILLE: u16 = 400;
    pub const MEM_POOL_MIN_DOMAIN_QUOTA_PAGES: u32 = 512;
}
