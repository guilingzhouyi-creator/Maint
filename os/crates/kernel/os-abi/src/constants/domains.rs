//! Canonical Ring 1 service domain identifiers, typed operation IDs, and control bus opcodes.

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
