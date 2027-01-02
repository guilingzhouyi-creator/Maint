//! Stable diagnostic call-site IDs (`DiagSiteId`, domains `0x01..0x0C`), telemetry origin tags,
//! and UI/focus telemetry enum SSOT (`os-abi`, `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
//!
//! Directly imported by `os-obs` for compile-time zero-drift AI-Agent bug localization.

/// Subsystem origin emitting a `GOS1` telemetry frame.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TelemetryOriginId {
    #[default]
    Kernel = 0,
    SysGovernance = 1,
    SvcLogd = 2,
    SvcStoraged = 3,
    SvcCompd = 4,
    DrvBlock = 5,
    DrvInput = 6,
    DrvGpu = 7,
    UiDesktop = 8,
    UiConsole = 9,
    SvcDevmgr = 10,
    SvcFont = 11,
}

impl TelemetryOriginId {
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::SysGovernance,
            2 => Self::SvcLogd,
            3 => Self::SvcStoraged,
            4 => Self::SvcCompd,
            5 => Self::DrvBlock,
            6 => Self::DrvInput,
            7 => Self::DrvGpu,
            8 => Self::UiDesktop,
            9 => Self::UiConsole,
            10 => Self::SvcDevmgr,
            11 => Self::SvcFont,
            _ => Self::Kernel,
        }
    }

    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Kernel => "core.kernel",
            Self::SysGovernance => "sys.governance",
            Self::SvcLogd => "svc.logd",
            Self::SvcStoraged => "svc.storaged",
            Self::SvcCompd => "svc.compd",
            Self::DrvBlock => "drv.block",
            Self::DrvInput => "drv.input",
            Self::DrvGpu => "drv.gpu",
            Self::UiDesktop => "ui.desktop",
            Self::UiConsole => "ui.console",
            Self::SvcDevmgr => "svc.devmgr",
            Self::SvcFont => "svc.font",
        }
    }
}

/// Stable 16-bit diagnostic call-site identifier (`0x01` MM, `0x02` ProcLifecycle, `0x03` Session,
/// `0x04` Storage, `0x05` Compositor/UI, `0x06` Driver/Input, `0x07` Watchdog, `0x08` HSM,
/// `0x09` Cursor/ConfigDAG, `0x0A` GPU/Render Dataflow, `0x0B` Clock, `0x0C` NVMe/T2/IDL).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiagSiteId {
    #[default]
    Unspecified = 0x0000,
    R0MemLeakSuspected = 0x0101,
    R0MemLeakQuarantine = 0x0102,
    R0MemLedgerSpawn = 0x0103,
    R0MemLedgerReap = 0x0104,
    R0MemLedgerPeriodic = 0x0105,
    R0MemLedgerCompact = 0x0106,
    R1ProcSpawn = 0x0201,
    R1ProcReap = 0x0202,
    R1ConsoleReplaceBegin = 0x0203,
    R1ConsoleReplaceDone = 0x0204,
    R1SessionSpawnAllocFail = 0x0301,
    R1SessionSpawnReplaceFail = 0x0302,
    R1SessionSpawnInvalidGen = 0x0303,
    R1SessionReapQuarantine = 0x0304,
    R1SessionLaunchDenied = 0x0305,
    R1MemPressureQuarantine = 0x0310,
    R1MemPressureCompact = 0x0311,
    R1MemQuotaReject = 0x0312,
    R1StorageRecoveryState = 0x0401,
    R1StorageWriteDenied = 0x0402,
    R1StoragedCutover = 0x0403,
    R1CompdCutover = 0x0501,
    R1LogdCutover = 0x0502,
    R1PointerClickHit = 0x0503,
    R1PointerClickBlockedModal = 0x0504,
    R1MenuStateSync = 0x0505,
    R1FocusArbitrated = 0x0506,
    R1HotkeyDispatch = 0x0507,
    R1UiActionDispatch = 0x0508,
    R1FontdCutover = 0x0509,
    R1DriverInputSwitch = 0x0601,
    R1DriverInputBoot = 0x0602,
    R1DriverInputFallback = 0x0603,
    R1DevmgrCutover = 0x0604,
    R1WatchdogL1 = 0x0701,
    R1WatchdogL2 = 0x0702,
    R1WatchdogL3Kill = 0x0703,
    R1WatchdogCircuitTrip = 0x0704,
    R1HsmFocusEdge = 0x0801,
    R1HsmModalEdge = 0x0802,
    R1HsmPowerEdge = 0x0803,
    R1HsmPeripheralEdge = 0x0804,
    R1HsmIllegalEdge = 0x0805,
    R1CursorPolicySync = 0x0901,
    R1CursorSizeSet = 0x0902,
    R1CursorIdleHide = 0x0903,
    R1CursorIdleWake = 0x0904,
    R1CursorGuiGate = 0x0905,
    R1ConfigDagConflict = 0x0906,
    R1CompdFenceSubmit = 0x0A01,
    R1CompdDamagePlan = 0x0A02,
    R0GpuRingFull = 0x0A03,
    R0GpuTdrReset = 0x0A04,
    R0ShadowPresent = 0x0A05,
    R0InputRingFull = 0x0A06,
    R1ClockCalibrate = 0x0B01,
    R1ClockStepBackReject = 0x0B02,
    R1NvmeSubmit = 0x0C01,
    R1NvmeComplete = 0x0C02,
    R1NvmeTimeout = 0x0C03,
    R1MountEnforceReject = 0x0C04,
    R1IdlCallReject = 0x0C05,
    R1T2ModalOpen = 0x0C06,
    R1T2ModalDecide = 0x0C07,
    R1T2ExposeHandoff = 0x0C08,
    R1DriverFault = 0x0C09,
    R0KernelDiagDrain = 0x0C0A,
}

impl DiagSiteId {
    #[inline]
    #[must_use]
    pub const fn from_u16(v: u16) -> Self {
        match v {
            0x0101 => Self::R0MemLeakSuspected,
            0x0102 => Self::R0MemLeakQuarantine,
            0x0103 => Self::R0MemLedgerSpawn,
            0x0104 => Self::R0MemLedgerReap,
            0x0105 => Self::R0MemLedgerPeriodic,
            0x0106 => Self::R0MemLedgerCompact,
            0x0201 => Self::R1ProcSpawn,
            0x0202 => Self::R1ProcReap,
            0x0203 => Self::R1ConsoleReplaceBegin,
            0x0204 => Self::R1ConsoleReplaceDone,
            0x0301 => Self::R1SessionSpawnAllocFail,
            0x0302 => Self::R1SessionSpawnReplaceFail,
            0x0303 => Self::R1SessionSpawnInvalidGen,
            0x0304 => Self::R1SessionReapQuarantine,
            0x0305 => Self::R1SessionLaunchDenied,
            0x0310 => Self::R1MemPressureQuarantine,
            0x0311 => Self::R1MemPressureCompact,
            0x0312 => Self::R1MemQuotaReject,
            0x0401 => Self::R1StorageRecoveryState,
            0x0402 => Self::R1StorageWriteDenied,
            0x0403 => Self::R1StoragedCutover,
            0x0501 => Self::R1CompdCutover,
            0x0502 => Self::R1LogdCutover,
            0x0503 => Self::R1PointerClickHit,
            0x0504 => Self::R1PointerClickBlockedModal,
            0x0505 => Self::R1MenuStateSync,
            0x0506 => Self::R1FocusArbitrated,
            0x0507 => Self::R1HotkeyDispatch,
            0x0508 => Self::R1UiActionDispatch,
            0x0509 => Self::R1FontdCutover,
            0x0601 => Self::R1DriverInputSwitch,
            0x0602 => Self::R1DriverInputBoot,
            0x0603 => Self::R1DriverInputFallback,
            0x0604 => Self::R1DevmgrCutover,
            0x0701 => Self::R1WatchdogL1,
            0x0702 => Self::R1WatchdogL2,
            0x0703 => Self::R1WatchdogL3Kill,
            0x0704 => Self::R1WatchdogCircuitTrip,
            0x0801 => Self::R1HsmFocusEdge,
            0x0802 => Self::R1HsmModalEdge,
            0x0803 => Self::R1HsmPowerEdge,
            0x0804 => Self::R1HsmPeripheralEdge,
            0x0805 => Self::R1HsmIllegalEdge,
            0x0901 => Self::R1CursorPolicySync,
            0x0902 => Self::R1CursorSizeSet,
            0x0903 => Self::R1CursorIdleHide,
            0x0904 => Self::R1CursorIdleWake,
            0x0905 => Self::R1CursorGuiGate,
            0x0906 => Self::R1ConfigDagConflict,
            0x0A01 => Self::R1CompdFenceSubmit,
            0x0A02 => Self::R1CompdDamagePlan,
            0x0A03 => Self::R0GpuRingFull,
            0x0A04 => Self::R0GpuTdrReset,
            0x0A05 => Self::R0ShadowPresent,
            0x0A06 => Self::R0InputRingFull,
            0x0B01 => Self::R1ClockCalibrate,
            0x0B02 => Self::R1ClockStepBackReject,
            0x0C01 => Self::R1NvmeSubmit,
            0x0C02 => Self::R1NvmeComplete,
            0x0C03 => Self::R1NvmeTimeout,
            0x0C04 => Self::R1MountEnforceReject,
            0x0C05 => Self::R1IdlCallReject,
            0x0C06 => Self::R1T2ModalOpen,
            0x0C07 => Self::R1T2ModalDecide,
            0x0C08 => Self::R1T2ExposeHandoff,
            0x0C09 => Self::R1DriverFault,
            0x0C0A => Self::R0KernelDiagDrain,
            _ => Self::Unspecified,
        }
    }

    /// Host/obs human-readable name & canonical source location hint (DCE'd from bare-metal ELFs).
    #[must_use]
    pub const fn name_and_hint(self) -> (&'static str, &'static str) {
        match self {
            Self::Unspecified => ("Unspecified", "-"),
            Self::R0MemLeakSuspected => ("R0MemLeakSuspected", "os-kernel/src/mm/mem_domain.rs"),
            Self::R0MemLeakQuarantine => ("R0MemLeakQuarantine", "os-kernel/src/mm/mem_domain.rs"),
            Self::R0MemLedgerSpawn => ("R0MemLedgerSpawn", "os-kernel/src/mm/mem_domain.rs"),
            Self::R0MemLedgerReap => ("R0MemLedgerReap", "os-kernel/src/mm/mem_domain.rs"),
            Self::R0MemLedgerPeriodic => ("R0MemLedgerPeriodic", "os-kernel/src/mm/mem_domain.rs"),
            Self::R0MemLedgerCompact => ("R0MemLedgerCompact", "os-kernel/src/mm/mem_domain.rs"),
            Self::R1ProcSpawn => ("R1ProcSpawn", "os-sysd-bin/src/boot/session_spawn.rs"),
            Self::R1ProcReap => ("R1ProcReap", "os-sysd-bin/src/boot/session_reap.rs"),
            Self::R1ConsoleReplaceBegin => (
                "R1ConsoleReplaceBegin",
                "os-sysd-bin/src/boot/session_spawn.rs",
            ),
            Self::R1ConsoleReplaceDone => (
                "R1ConsoleReplaceDone",
                "os-sysd-bin/src/boot/session_spawn.rs",
            ),
            Self::R1SessionSpawnAllocFail => (
                "R1SessionSpawnAllocFail",
                "os-sysd-bin/src/boot/session_spawn.rs",
            ),
            Self::R1SessionSpawnReplaceFail => (
                "R1SessionSpawnReplaceFail",
                "os-sysd-bin/src/boot/session_spawn.rs",
            ),
            Self::R1SessionSpawnInvalidGen => (
                "R1SessionSpawnInvalidGen",
                "os-sysd-bin/src/boot/session_spawn.rs",
            ),
            Self::R1SessionReapQuarantine => (
                "R1SessionReapQuarantine",
                "os-sysd-bin/src/boot/session_reap.rs",
            ),
            Self::R1SessionLaunchDenied => (
                "R1SessionLaunchDenied",
                "os-sysd-bin/src/boot/session_spawn.rs",
            ),
            Self::R1MemPressureQuarantine => (
                "R1MemPressureQuarantine",
                "os-sysd-bin/src/storage/lifecycle_log.rs",
            ),
            Self::R1MemPressureCompact => (
                "R1MemPressureCompact",
                "os-sysd-bin/src/boot/client_wake.rs",
            ),
            Self::R1MemQuotaReject => ("R1MemQuotaReject", "os-sysd-bin/src/boot/session_spawn.rs"),
            Self::R1StorageRecoveryState => (
                "R1StorageRecoveryState",
                "os-sysd-bin/src/storage/storaged_cutover.rs",
            ),
            Self::R1StorageWriteDenied => (
                "R1StorageWriteDenied",
                "os-sysd-bin/src/storage/storaged_cutover.rs",
            ),
            Self::R1StoragedCutover => (
                "R1StoragedCutover",
                "os-sysd-bin/src/storage/storaged_cutover.rs",
            ),
            Self::R1CompdCutover => ("R1CompdCutover", "os-sysd-bin/src/ui/compd_cutover.rs"),
            Self::R1LogdCutover => ("R1LogdCutover", "os-sysd-bin/src/storage/logd_cutover.rs"),
            Self::R1PointerClickHit => {
                ("R1PointerClickHit", "os-sysd-bin/src/boot/session_focus.rs")
            }
            Self::R1PointerClickBlockedModal => (
                "R1PointerClickBlockedModal",
                "os-sysd-bin/src/boot/session_focus.rs",
            ),
            Self::R1MenuStateSync => ("R1MenuStateSync", "os-sysd-bin/src/boot/session_focus.rs"),
            Self::R1FocusArbitrated => {
                ("R1FocusArbitrated", "os-sysd-bin/src/boot/session_focus.rs")
            }
            Self::R1HotkeyDispatch => ("R1HotkeyDispatch", "os-sysd-bin/src/boot/session_focus.rs"),
            Self::R1UiActionDispatch => (
                "R1UiActionDispatch",
                "os-sysd-bin/src/dispatch/dispatcher.rs",
            ),
            Self::R1FontdCutover => ("R1FontdCutover", "os-sysd-bin/src/ui/fontd_cutover.rs"),
            Self::R1DriverInputSwitch => {
                ("R1DriverInputSwitch", "os-sysd-bin/src/boot/state_init.rs")
            }
            Self::R1DriverInputBoot => ("R1DriverInputBoot", "os-sysd-bin/src/boot/state_init.rs"),
            Self::R1DriverInputFallback => (
                "R1DriverInputFallback",
                "os-sysd-bin/src/boot/state_init.rs",
            ),
            Self::R1DevmgrCutover => ("R1DevmgrCutover", "os-sysd-bin/src/boot/devmgr_cutover.rs"),
            Self::R1WatchdogL1 => ("R1WatchdogL1", "os-sysd-bin/src/storage/lifecycle_log.rs"),
            Self::R1WatchdogL2 => ("R1WatchdogL2", "os-sysd-bin/src/storage/lifecycle_log.rs"),
            Self::R1WatchdogL3Kill => (
                "R1WatchdogL3Kill",
                "os-sysd-bin/src/storage/lifecycle_log.rs",
            ),
            Self::R1WatchdogCircuitTrip => (
                "R1WatchdogCircuitTrip",
                "os-sysd-bin/src/storage/lifecycle_log.rs",
            ),
            Self::R1HsmFocusEdge => ("R1HsmFocusEdge", "os-sysd-bin/src/boot/hsm_runtime.rs"),
            Self::R1HsmModalEdge => ("R1HsmModalEdge", "os-sysd-bin/src/boot/hsm_runtime.rs"),
            Self::R1HsmPowerEdge => ("R1HsmPowerEdge", "os-sysd-bin/src/boot/hsm_runtime.rs"),
            Self::R1HsmPeripheralEdge => {
                ("R1HsmPeripheralEdge", "os-sysd-bin/src/boot/hsm_runtime.rs")
            }
            Self::R1HsmIllegalEdge => ("R1HsmIllegalEdge", "os-sysd-bin/src/boot/hsm_runtime.rs"),
            Self::R1CursorPolicySync => (
                "R1CursorPolicySync",
                "os-sysd-bin/src/ui/cursor_authority.rs",
            ),
            Self::R1CursorSizeSet => ("R1CursorSizeSet", "os-sysd-bin/src/ui/cursor_authority.rs"),
            Self::R1CursorIdleHide => ("R1CursorIdleHide", "os-kernel/src/ipc/shadow_scanout.rs"),
            Self::R1CursorIdleWake => ("R1CursorIdleWake", "os-kernel/src/ipc/shadow_scanout.rs"),
            Self::R1CursorGuiGate => ("R1CursorGuiGate", "os-sysd-bin/src/ui/cursor_authority.rs"),
            Self::R1ConfigDagConflict => (
                "R1ConfigDagConflict",
                "os-sysd-bin/src/ui/cursor_authority.rs",
            ),
            Self::R1CompdFenceSubmit => ("R1CompdFenceSubmit", "os-compd-bin/src/rpc.rs"),
            Self::R1CompdDamagePlan => ("R1CompdDamagePlan", "os-compd-bin/src/rpc.rs"),
            Self::R0GpuRingFull => ("R0GpuRingFull", "os-kernel/src/drivers/vtd_gpu.rs"),
            Self::R0GpuTdrReset => ("R0GpuTdrReset", "os-kernel/src/drivers/vtd_gpu.rs"),
            Self::R0ShadowPresent => ("R0ShadowPresent", "os-kernel/src/ipc/shadow_scanout.rs"),
            Self::R0InputRingFull => ("R0InputRingFull", "os-kernel/src/drivers/input_decode.rs"),
            Self::R1ClockCalibrate => (
                "R1ClockCalibrate",
                "os-sysd-bin/src/providers/time_provider.rs",
            ),
            Self::R1ClockStepBackReject => (
                "R1ClockStepBackReject",
                "os-sysd-bin/src/providers/time_provider.rs",
            ),
            Self::R1NvmeSubmit => ("R1NvmeSubmit", "os-blkdrv-bin/src/lib.rs"),
            Self::R1NvmeComplete => ("R1NvmeComplete", "os-blkdrv-bin/src/lib.rs"),
            Self::R1NvmeTimeout => ("R1NvmeTimeout", "os-blkdrv-bin/src/lib.rs"),
            Self::R1MountEnforceReject => ("R1MountEnforceReject", "os-storaged-bin/src/rpc.rs"),
            Self::R1IdlCallReject => ("R1IdlCallReject", "os-sysd-bin/src/dispatch/dispatcher.rs"),
            Self::R1T2ModalOpen => ("R1T2ModalOpen", "os-sysd-bin/src/ui/approval_modal.rs"),
            Self::R1T2ModalDecide => ("R1T2ModalDecide", "os-sysd-bin/src/ui/approval_modal.rs"),
            Self::R1T2ExposeHandoff => {
                ("R1T2ExposeHandoff", "os-sysd-bin/src/ui/approval_modal.rs")
            }
            Self::R1DriverFault => ("R1DriverFault", "os-sysd-bin/src/boot/client_wake.rs"),
            Self::R0KernelDiagDrain => ("R0KernelDiagDrain", "os-sysd-bin/src/boot/state_init.rs"),
        }
    }
}

/// Classified spatial target hit by an authoritative Z-order pointer click (`PointerClickHit`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UiHitTargetKind {
    #[default]
    Unknown = 0,
    DesktopBackdrop = 1,
    GateOSBadge = 2,
    TerminalPill = 3,
    QuickMenuItem0 = 4,
    QuickMenuItem1 = 5,
    QuickMenuItem2 = 6,
    AppWindow = 7,
    TrustedModal = 8,
}

impl UiHitTargetKind {
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::DesktopBackdrop,
            2 => Self::GateOSBadge,
            3 => Self::TerminalPill,
            4 => Self::QuickMenuItem0,
            5 => Self::QuickMenuItem1,
            6 => Self::QuickMenuItem2,
            7 => Self::AppWindow,
            8 => Self::TrustedModal,
            _ => Self::Unknown,
        }
    }
}

/// Authoritative outcome recorded for one discrete `PointerClickHit` step.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PointerClickOutcome {
    #[default]
    NoOp = 0,
    FocusKept = 1,
    FocusSwitched = 2,
    MenuToggled = 3,
    MenuDismissed = 4,
    ModalBlocked = 5,
}

impl PointerClickOutcome {
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::FocusKept,
            2 => Self::FocusSwitched,
            3 => Self::MenuToggled,
            4 => Self::MenuDismissed,
            5 => Self::ModalBlocked,
            _ => Self::NoOp,
        }
    }
}

/// Authoritative trigger source for a Ring 1 `MenuStateSync` single-writer transition.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MenuSyncSource {
    #[default]
    Unknown = 0,
    GlobalHotkey = 1,
    PointerBadgeClick = 2,
    OutsideClickDismiss = 3,
    LaunchConsoleAutoClose = 4,
    DesktopIdlRequest = 5,
    ModalPreempt = 6,
}

impl MenuSyncSource {
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::GlobalHotkey,
            2 => Self::PointerBadgeClick,
            3 => Self::OutsideClickDismiss,
            4 => Self::LaunchConsoleAutoClose,
            5 => Self::DesktopIdlRequest,
            6 => Self::ModalPreempt,
            _ => Self::Unknown,
        }
    }
}

/// Authoritative reason code for a Ring 1 `ConsoleFocusSwitch` transition.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FocusSwitchReason {
    #[default]
    Unknown = 0,
    Spawned = 1,
    PointerClick = 2,
    HotkeyCycle = 3,
    MenuOverlay = 4,
    MenuRestore = 5,
    LaunchFocusExisting = 6,
    ClientReaped = 7,
    ModalRelease = 8,
}

impl FocusSwitchReason {
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Spawned,
            2 => Self::PointerClick,
            3 => Self::HotkeyCycle,
            4 => Self::MenuOverlay,
            5 => Self::MenuRestore,
            6 => Self::LaunchFocusExisting,
            7 => Self::ClientReaped,
            8 => Self::ModalRelease,
            _ => Self::Unknown,
        }
    }
}

/// Pack `(z_tier, target)` into the 16-bit `code` field of a `PointerClickHit` telemetry frame.
#[inline]
#[must_use]
pub const fn pack_pointer_click_code(z_tier: u8, target: UiHitTargetKind) -> u16 {
    (z_tier as u16) | ((target as u16) << 8)
}

/// Unpack the 16-bit `code` field of a `PointerClickHit` frame into `(z_tier, target)`.
#[inline]
#[must_use]
pub const fn unpack_pointer_click_code(code: u16) -> (u8, UiHitTargetKind) {
    (
        (code & 0xFF) as u8,
        UiHitTargetKind::from_u8((code >> 8) as u8),
    )
}

// ── Consolidated Submodule: `proc_snapshot_ext` ─────────────────────────────────────
/// Extended Ring 0 -> Ring 1 16-slot process snapshot tail (`KernelProcessTableExtSlots`,
/// `ProcessTableView16`, 512 B @ Domain B `5312..5824`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
///
/// Shares the authoritative seqlock header in Domain A [`crate::proc_snapshot::KernelProcessTableSnapshot`]
/// so Ring 1 `proc.list` and `svc.list` observe up to `16` concurrent units (`0..16`) with `+0 B` extra RAM.
pub mod proc_snapshot_ext {
    use core::sync::atomic::{AtomicU64, Ordering};

    use crate::proc_snapshot::{
        KernelProcessTableSnapshot, PROC_SNAPSHOT_MAX_ENTRIES, ProcessSnapshotEntry,
        ProcessTableView,
    };

    /// Extended live process table capacity covering all 16 CPL3/kernel units (`0..16`).
    pub const PROC_SNAPSHOT_EXT_ENTRIES: usize = 16;

    #[repr(C, align(64))]
    struct AtomicExtSlot64 {
        words: [AtomicU64; 8],
    }

    impl AtomicExtSlot64 {
        const fn zero() -> Self {
            Self {
                words: [const { AtomicU64::new(0) }; 8],
            }
        }
    }

    /// 512-byte extension holding process snapshot entries `8..16` in Domain B Page 1 (`R0:RW | R1:RW | R2:UNMAPPED`).
    #[repr(C, align(64))]
    pub struct KernelProcessTableExtSlots {
        slots: [AtomicExtSlot64; PROC_SNAPSHOT_EXT_ENTRIES - PROC_SNAPSHOT_MAX_ENTRIES],
    }

    const _: () = {
        assert!(core::mem::size_of::<KernelProcessTableExtSlots>() == 512);
        assert!(core::mem::align_of::<KernelProcessTableExtSlots>() == 64);
    };

    impl Default for KernelProcessTableExtSlots {
        fn default() -> Self {
            Self::new()
        }
    }

    impl KernelProcessTableExtSlots {
        #[must_use]
        pub const fn new() -> Self {
            Self {
                slots: [const { AtomicExtSlot64::zero() };
                    PROC_SNAPSHOT_EXT_ENTRIES - PROC_SNAPSHOT_MAX_ENTRIES],
            }
        }

        /// Write raw 64-byte slot words into extension slot `ext_idx` (`0..8`, corresponding to global `8..16`).
        pub fn write_ext_slot_words(&self, ext_idx: usize, words: &[u64; 8]) {
            if let Some(slot) = self.slots.get(ext_idx) {
                let mut wi = 0usize;
                while wi < 8 {
                    slot.words[wi].store(words[wi], Ordering::Relaxed);
                    wi += 1;
                }
            }
        }

        /// Read raw 64-byte slot words from extension slot `ext_idx` (`0..8`).
        #[inline]
        pub(crate) fn read_ext_slot(&self, ext_idx: usize) -> ProcessSnapshotEntry {
            let mut words = [0u64; 8];
            if let Some(slot) = self.slots.get(ext_idx) {
                let mut wi = 0usize;
                while wi < 8 {
                    words[wi] = slot.words[wi].load(Ordering::Relaxed);
                    wi += 1;
                }
            }
            ProcessSnapshotEntry::from_words(words)
        }
    }

    /// Consistent 16-entry Ring 1 process snapshot view (`0..8` Domain A + `8..16` Domain B).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ProcessTableView16 {
        pub seq: u32,
        pub entry_count: u8,
        pub active_slot: u8,
        pub focused_slot: u8,
        pub total_ticks: u64,
        pub entries: [ProcessSnapshotEntry; PROC_SNAPSHOT_EXT_ENTRIES],
    }

    impl Default for ProcessTableView16 {
        fn default() -> Self {
            Self::EMPTY
        }
    }

    impl ProcessTableView16 {
        pub const EMPTY: Self = Self {
            seq: 0,
            entry_count: 0,
            active_slot: 0,
            focused_slot: 0,
            total_ticks: 0,
            entries: [ProcessSnapshotEntry::EMPTY; PROC_SNAPSHOT_EXT_ENTRIES],
        };

        #[must_use]
        pub fn active_entries(&self) -> &[ProcessSnapshotEntry] {
            let n = usize::from(self.entry_count).min(PROC_SNAPSHOT_EXT_ENTRIES);
            &self.entries[..n]
        }
    }

    impl From<ProcessTableView> for ProcessTableView16 {
        fn from(base: ProcessTableView) -> Self {
            let mut out = Self {
                seq: base.seq,
                entry_count: base.entry_count.min(PROC_SNAPSHOT_MAX_ENTRIES as u8),
                active_slot: base.active_slot,
                focused_slot: base.focused_slot,
                total_ticks: base.total_ticks,
                entries: [ProcessSnapshotEntry::EMPTY; PROC_SNAPSHOT_EXT_ENTRIES],
            };
            let mut i = 0usize;
            while i < PROC_SNAPSHOT_MAX_ENTRIES {
                out.entries[i] = base.entries[i];
                i += 1;
            }
            out
        }
    }

    /// Write global snapshot slot `idx` (`0..16`) across Domain A base (`0..8`) and optional Domain B ext (`8..16`).
    pub fn write_slot_words_16(
        base: &KernelProcessTableSnapshot,
        ext: Option<&KernelProcessTableExtSlots>,
        idx: usize,
        words: &[u64; 8],
    ) {
        if idx < PROC_SNAPSHOT_MAX_ENTRIES {
            base.write_slot_words(idx, words);
        } else if let Some(e) = ext {
            e.write_ext_slot_words(idx - PROC_SNAPSHOT_MAX_ENTRIES, words);
        }
    }

    /// Tear-free Ring 1 seqlock reader collecting all `0..16` entries into `dst`.
    #[must_use]
    pub fn read_consistent_into_16(
        base: &KernelProcessTableSnapshot,
        ext: &KernelProcessTableExtSlots,
        dst: &mut ProcessTableView16,
    ) -> bool {
        for _ in 0..4 {
            let s0 = base.seq_acquire();
            if s0 == 0 || (s0 & 1) != 0 {
                if s0 == 0 {
                    return false;
                }
                core::hint::spin_loop();
                continue;
            }
            let (raw_count, active, focused, ticks) = base.read_header_relaxed();
            let count = raw_count.min(PROC_SNAPSHOT_EXT_ENTRIES);
            let mut tmp = [ProcessSnapshotEntry::EMPTY; PROC_SNAPSHOT_EXT_ENTRIES];
            let mut idx = 0usize;
            while idx < count {
                tmp[idx] = if idx < PROC_SNAPSHOT_MAX_ENTRIES {
                    base.read_base_slot_relaxed(idx)
                } else {
                    ext.read_ext_slot(idx - PROC_SNAPSHOT_MAX_ENTRIES)
                };
                idx += 1;
            }
            let s1 = base.seq_acquire();
            if s0 == s1 {
                dst.seq = s0;
                dst.entry_count = count as u8;
                dst.active_slot = active;
                dst.focused_slot = focused;
                dst.total_ticks = ticks;
                dst.entries = tmp;
                return true;
            }
        }
        false
    }
}
