//! Canonical human & AI-Agent process/service unit taxonomy (`os-abi`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap).
//!
//! Decouples runtime process/service identity (`core.kernel`, `sys.governance`, `svc.*`, `drv.*`,
//! `ui.*`, `app.*`) from boot ELF image filenames (`\EFI\OS\*.ELF`) and provides a compact
//! 5-cluster taxonomy (`ServiceCluster`) plus health flag bits packed into the existing 64 B
//! [`crate::proc_snapshot::ProcessSnapshotEntry`] with `+0 B` ABI growth.

use crate::boot_image_catalog::{
    BOOT_IMAGE_ID_COMPD, BOOT_IMAGE_ID_CONSOLE, BOOT_IMAGE_ID_DESKTOP, BOOT_IMAGE_ID_DEVMGRD,
    BOOT_IMAGE_ID_EXPLORER, BOOT_IMAGE_ID_FONTD, BOOT_IMAGE_ID_GPUDRV, BOOT_IMAGE_ID_INPUTDRV,
    BOOT_IMAGE_ID_LOGD, BOOT_IMAGE_ID_STORAGED,
};
use crate::operation_abi::ProcessRealm;

/// Health bitmask flags packed into bits `4..8` of the `cluster_and_health` byte in
/// `ProcessSnapshotEntry::reserved1` (low 4 bits store `ServiceCluster as u8`).
pub const UNIT_HEALTH_WRITER_ACTIVE: u8 = 1 << 4;
pub const UNIT_HEALTH_DEGRADED: u8 = 1 << 5;
pub const UNIT_HEALTH_LEAK_SUSPECT: u8 = 1 << 6;
pub const UNIT_HEALTH_READ_ONLY: u8 = 1 << 7;
pub const UNIT_HEALTH_MASK: u8 = 0xF0;

/// Coarse 5-cluster grouping for modern console views and unambiguous AI-Agent clustering.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ServiceCluster {
    #[default]
    Unknown = 0,
    Core = 1,
    Daemon = 2,
    Driver = 3,
    Session = 4,
    App = 5,
}

impl ServiceCluster {
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v & 0x0F {
            1 => Self::Core,
            2 => Self::Daemon,
            3 => Self::Driver,
            4 => Self::Session,
            5 => Self::App,
            _ => Self::Unknown,
        }
    }

    #[inline]
    #[must_use]
    pub const fn from_realm(realm: u8) -> Self {
        match ProcessRealm::from_u8(realm) {
            Some(ProcessRealm::KernelCore | ProcessRealm::GovernanceControl) => Self::Core,
            Some(ProcessRealm::SystemDaemon) => Self::Daemon,
            Some(ProcessRealm::DriverHost) => Self::Driver,
            Some(ProcessRealm::UserSession) => Self::Session,
            Some(ProcessRealm::UserApplication) => Self::App,
            None => Self::Unknown,
        }
    }

    const fn label_packed(self) -> (u8, u8) {
        const OFF: [u8; 7] = [0, 7, 11, 17, 23, 30, 33];
        let i = (self as usize) & 7;
        let idx = if i <= 5 { i } else { 0 };
        (OFF[idx], OFF[idx + 1])
    }

    #[inline]
    #[must_use]
    pub fn label(self) -> &'static str {
        const DATA: &str = "unknowncoredaemondriversessionapp";
        let (s, e) = self.label_packed();
        DATA.get(usize::from(s)..usize::from(e))
            .unwrap_or("unknown")
    }
}

/// Canonical runtime identity of every built-in GateOS kernel, control-root, daemon, driver,
/// session, and application unit (dot-separated hierarchical name, zero `.ELF` leakage).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CanonicalUnitId {
    #[default]
    Unknown = 0,
    CoreKernel = 1,
    SysGovernance = 2,
    SvcLogd = 3,
    SvcStoraged = 4,
    SvcCompd = 5,
    DrvBlock = 6,
    DrvInput = 7,
    DrvGpu = 8,
    UiDesktop = 9,
    UiConsoleSys = 10,
    AppTerminal = 11,
    AppExplorer = 12,
    SvcDevmgr = 13,
    SvcFont = 14,
}

impl CanonicalUnitId {
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::CoreKernel,
            2 => Self::SysGovernance,
            3 => Self::SvcLogd,
            4 => Self::SvcStoraged,
            5 => Self::SvcCompd,
            6 => Self::DrvBlock,
            7 => Self::DrvInput,
            8 => Self::DrvGpu,
            9 => Self::UiDesktop,
            10 => Self::UiConsoleSys,
            11 => Self::AppTerminal,
            12 => Self::AppExplorer,
            13 => Self::SvcDevmgr,
            14 => Self::SvcFont,
            _ => Self::Unknown,
        }
    }

    /// Resolve canonical unit identity from a boot catalog `image_id` and target `ProcessRealm`.
    #[inline]
    #[must_use]
    pub const fn from_boot_image_and_realm(image_id: u16, realm: ProcessRealm) -> Self {
        const BY_IMG: [CanonicalUnitId; 11] = {
            let mut t = [CanonicalUnitId::Unknown; 11];
            t[BOOT_IMAGE_ID_CONSOLE as usize] = CanonicalUnitId::AppTerminal;
            t[BOOT_IMAGE_ID_DESKTOP as usize] = CanonicalUnitId::UiDesktop;
            t[BOOT_IMAGE_ID_INPUTDRV as usize] = CanonicalUnitId::DrvInput;
            t[BOOT_IMAGE_ID_GPUDRV as usize] = CanonicalUnitId::DrvGpu;
            t[BOOT_IMAGE_ID_STORAGED as usize] = CanonicalUnitId::SvcStoraged;
            t[BOOT_IMAGE_ID_LOGD as usize] = CanonicalUnitId::SvcLogd;
            t[BOOT_IMAGE_ID_COMPD as usize] = CanonicalUnitId::SvcCompd;
            t[BOOT_IMAGE_ID_EXPLORER as usize] = CanonicalUnitId::AppExplorer;
            t[BOOT_IMAGE_ID_DEVMGRD as usize] = CanonicalUnitId::SvcDevmgr;
            t[BOOT_IMAGE_ID_FONTD as usize] = CanonicalUnitId::SvcFont;
            t
        };
        if image_id == BOOT_IMAGE_ID_CONSOLE && matches!(realm, ProcessRealm::UserSession) {
            return Self::UiConsoleSys;
        }
        if image_id >= 1 && (image_id as usize) < BY_IMG.len() {
            return BY_IMG[image_id as usize];
        }
        match realm {
            ProcessRealm::KernelCore => Self::CoreKernel,
            ProcessRealm::GovernanceControl => Self::SysGovernance,
            ProcessRealm::DriverHost => Self::DrvBlock,
            _ => Self::Unknown,
        }
    }

    /// Canonical UTF-8 byte slice for zero-copy bare-metal slot labeling.
    #[inline]
    #[must_use]
    pub const fn canonical_bytes(self) -> &'static [u8] {
        self.canonical_name().as_bytes()
    }

    /// Canonical dot-separated runtime unit name displayed in modern consoles & AI-Agent views.
    #[inline]
    #[must_use]
    pub const fn canonical_name(self) -> &'static str {
        match self {
            Self::Unknown => "app.unknown",
            Self::CoreKernel => "core.kernel",
            Self::SysGovernance => "sys.governance",
            Self::SvcLogd => "svc.logd",
            Self::SvcStoraged => "svc.storaged",
            Self::SvcCompd => "svc.compd",
            Self::DrvBlock => "drv.block",
            Self::DrvInput => "drv.input",
            Self::DrvGpu => "drv.gpu",
            Self::UiDesktop => "ui.desktop",
            Self::UiConsoleSys => "ui.console.sys",
            Self::AppTerminal => "app.terminal",
            Self::AppExplorer => "app.explorer",
            Self::SvcDevmgr => "svc.devmgr",
            Self::SvcFont => "svc.font",
        }
    }

    /// Cluster bucket for console/Agent grouping (compact 15-byte `.rodata` LUT, zero jump table).
    #[inline]
    #[must_use]
    pub const fn cluster(self) -> ServiceCluster {
        const CLUSTERS: [ServiceCluster; 15] = [
            ServiceCluster::Unknown,
            ServiceCluster::Core,
            ServiceCluster::Core,
            ServiceCluster::Daemon,
            ServiceCluster::Daemon,
            ServiceCluster::Daemon,
            ServiceCluster::Driver,
            ServiceCluster::Driver,
            ServiceCluster::Driver,
            ServiceCluster::Session,
            ServiceCluster::Session,
            ServiceCluster::App,
            ServiceCluster::App,
            ServiceCluster::Daemon,
            ServiceCluster::Daemon,
        ];
        CLUSTERS[self as usize]
    }

    /// Expected privilege realm enforced during process admission and auditing.
    #[inline]
    #[must_use]
    pub const fn expected_realm(self) -> ProcessRealm {
        match self {
            Self::CoreKernel => ProcessRealm::KernelCore,
            Self::SysGovernance => ProcessRealm::GovernanceControl,
            Self::SvcLogd
            | Self::SvcStoraged
            | Self::SvcCompd
            | Self::SvcDevmgr
            | Self::SvcFont => ProcessRealm::SystemDaemon,
            Self::DrvBlock | Self::DrvInput | Self::DrvGpu => ProcessRealm::DriverHost,
            Self::UiDesktop | Self::UiConsoleSys => ProcessRealm::UserSession,
            Self::Unknown | Self::AppTerminal | Self::AppExplorer => ProcessRealm::UserApplication,
        }
    }

    /// Read-only boot ELF filename metadata (strictly separated from runtime unit identity).
    #[inline]
    #[must_use]
    pub fn boot_image_name(self) -> &'static str {
        const DATA: &str = "-KERNEL.ELFSYSD.ELFLOGD.ELFSTORAGED.ELFCOMPD.ELFBLKDRV.ELFINPUTDRV.ELFGPUDRV.ELFDESKTOP.ELFCONSOLE.ELFEXPLORER.ELFDEVMGRD.ELFFONTD.ELF";
        const STARTS: [u8; 15] = [0, 1, 11, 19, 27, 39, 48, 58, 70, 80, 91, 91, 102, 114, 125];
        const ENDS: [u8; 15] = [
            1, 11, 19, 27, 39, 48, 58, 70, 80, 91, 102, 102, 114, 125, 134,
        ];
        let i = (self as usize).min(14);
        DATA.get(usize::from(STARTS[i])..usize::from(ENDS[i]))
            .unwrap_or("-")
    }
}
