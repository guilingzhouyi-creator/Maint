//! Strongly-typed cross-ring authority realms, catalog visibility states, data provenance,
//! generation-checked resource references, dependency states, and authoritative plan lifecycle FSM.
//!
//! Every enum provides explicit `from_u8` validation; external bytes are NEVER transmuted.

use crate::error::KernelErrorCode;
pub use crate::plan_fsm::{PLAN_LIFECYCLE_FSM, PlanLifecyclePhase};

/// Logical authority ring (privilege boundary; hardware CPL/IOMMU isolation verified separately).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PrivilegeRing {
    Kernel = 0,
    SystemService = 1,
    #[default]
    UserSpace = 2,
}

impl PrivilegeRing {
    #[inline(always)]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Kernel),
            1 => Some(Self::SystemService),
            2 => Some(Self::UserSpace),
            _ => None,
        }
    }
}

/// Strict 3-tier process & service realm classification (eliminates Ring 0/1/2 role ambiguity).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProcessRealm {
    KernelCore = 0,
    GovernanceControl = 1,
    SystemDaemon = 2,
    DriverHost = 3,
    UserSession = 4,
    #[default]
    UserApplication = 5,
}

impl ProcessRealm {
    #[inline(always)]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::KernelCore),
            1 => Some(Self::GovernanceControl),
            2 => Some(Self::SystemDaemon),
            3 => Some(Self::DriverHost),
            4 => Some(Self::UserSession),
            5 => Some(Self::UserApplication),
            _ => None,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn ring(self) -> PrivilegeRing {
        match self {
            Self::KernelCore => PrivilegeRing::Kernel,
            Self::GovernanceControl | Self::SystemDaemon | Self::DriverHost => {
                PrivilegeRing::SystemService
            }
            Self::UserSession | Self::UserApplication => PrivilegeRing::UserSpace,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_ring1_managed(self) -> bool {
        matches!(
            self,
            Self::GovernanceControl | Self::SystemDaemon | Self::DriverHost
        )
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_ring2_user(self) -> bool {
        matches!(self, Self::UserSession | Self::UserApplication)
    }

    #[inline(always)]
    #[must_use]
    pub const fn bit(self) -> u8 {
        1u8 << (self as u8)
    }
}

/// Distinct catalog visibility vs live execution readiness (never infer executable from name).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CatalogEntryState {
    #[default]
    Declared = 0,
    Discoverable = 1,
    ProviderAvailable = 2,
    ExecutableNow = 3,
}

impl CatalogEntryState {
    #[inline(always)]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Declared),
            1 => Some(Self::Discoverable),
            2 => Some(Self::ProviderAvailable),
            3 => Some(Self::ExecutableNow),
            _ => None,
        }
    }
}

/// Explicit provenance & freshness attached to every query snapshot, table, and stream chunk.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DataFreshness {
    Live = 0,
    BootSnapshot = 1,
    Stale = 2,
    #[default]
    Unavailable = 3,
}

impl DataFreshness {
    #[inline(always)]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Live),
            1 => Some(Self::BootSnapshot),
            2 => Some(Self::Stale),
            3 => Some(Self::Unavailable),
            _ => None,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::BootSnapshot => "boot-snapshot",
            Self::Stale => "stale",
            Self::Unavailable => "unavailable",
        }
    }

    /// True iff numeric values from this snapshot may participate in pipeline math/comparisons.
    #[inline(always)]
    #[must_use]
    pub const fn is_computable(self) -> bool {
        matches!(self, Self::Live | Self::BootSnapshot)
    }
}

/// Typed resource kinds for generation-checked `TypedResourceRef` handles (auth stays out-of-band).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResourceKind {
    #[default]
    Unknown = 0,
    Volume = 1,
    Namespace = 2,
    Mount = 3,
    Device = 4,
    Service = 5,
    Job = 6,
    Workspace = 7,
    Surface = 8,
}

impl ResourceKind {
    #[inline(always)]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Unknown),
            1 => Some(Self::Volume),
            2 => Some(Self::Namespace),
            3 => Some(Self::Mount),
            4 => Some(Self::Device),
            5 => Some(Self::Service),
            6 => Some(Self::Job),
            7 => Some(Self::Workspace),
            8 => Some(Self::Surface),
            _ => None,
        }
    }
}

/// Generation-checked typed resource reference (`Ref<Kind>`; never carries bearer privilege).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TypedResourceRef {
    pub kind: u8,
    pub flags: u8,
    pub domain_id: u16,
    pub generation: u32,
    pub resource_id: u64,
}

impl TypedResourceRef {
    #[must_use]
    pub const fn new(
        kind: ResourceKind,
        domain_id: u16,
        resource_id: u64,
        generation: u32,
    ) -> Self {
        Self {
            kind: kind as u8,
            flags: 0,
            domain_id,
            generation,
            resource_id,
        }
    }

    pub const fn validate(&self, expected: ResourceKind) -> Result<(), KernelErrorCode> {
        if self.kind != expected as u8 || self.resource_id == 0 || self.generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(())
    }
}

/// Dependency node resolution states (`CONSOLE_ARCHITECTURE.md` §4.1).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DependencyNodeState {
    Ready = 0,
    Missing = 1,
    Incompatible = 2,
    Pending = 3,
    #[default]
    Unknown = 4,
    ApprovalRequired = 5,
    Denied = 6,
    Conflict = 7,
    Stale = 8,
}

impl DependencyNodeState {
    #[inline(always)]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Ready),
            1 => Some(Self::Missing),
            2 => Some(Self::Incompatible),
            3 => Some(Self::Pending),
            4 => Some(Self::Unknown),
            5 => Some(Self::ApprovalRequired),
            6 => Some(Self::Denied),
            7 => Some(Self::Conflict),
            8 => Some(Self::Stale),
            _ => None,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_blocking(self) -> bool {
        !matches!(self, Self::Ready)
    }
}

/// Typed storage mount access mode (`storage.mount`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MountAccessMode {
    #[default]
    ReadOnly = 0,
    ReadWrite = 1,
}

#[inline]
const fn eq_ascii_ci(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len() {
        if !a[i].eq_ignore_ascii_case(&b[i]) {
            return false;
        }
        i += 1;
    }
    true
}

impl MountAccessMode {
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::ReadOnly),
            1 => Some(Self::ReadWrite),
            _ => None,
        }
    }

    #[must_use]
    pub const fn from_str_token(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        if eq_ascii_ci(b, b"ro") || eq_ascii_ci(b, b"readonly") {
            Some(Self::ReadOnly)
        } else if eq_ascii_ci(b, b"rw") || eq_ascii_ci(b, b"readwrite") {
            Some(Self::ReadWrite)
        } else {
            None
        }
    }
}

/// Typed storage mount lifetime (`storage.mount`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MountLifetime {
    Task = 0,
    #[default]
    Session = 1,
    Persistent = 2,
}

impl MountLifetime {
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Task),
            1 => Some(Self::Session),
            2 => Some(Self::Persistent),
            _ => None,
        }
    }

    #[must_use]
    pub const fn from_str_token(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        if eq_ascii_ci(b, b"task") {
            Some(Self::Task)
        } else if eq_ascii_ci(b, b"session") {
            Some(Self::Session)
        } else if eq_ascii_ci(b, b"persistent") {
            Some(Self::Persistent)
        } else {
            None
        }
    }
}

/// Ring 0 kernel-authenticated caller identity delivered alongside every channel message.
///
/// Ring 1 MUST trust ONLY this kernel-stamped record, never self-reported payload fields.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AuthenticatedPeer {
    pub caller_pid: u16,
    pub caller_domain_id: u16,
    pub caller_realm: u8,
    pub principal_kind: u8,
    pub session_max_tier: u8,
    pub reserved0: u8,
    pub caller_proc_gen: u32,
    pub session_id: u32,
    pub session_rights_mask: u32,
    pub channel_id: u32,
    pub focus_generation: u64,
}

/// Zero-ABA lifecycle anchor binding session surfaces, channels, approvals, streams, and mounts
/// strictly to a Ring 2 terminal user-space process (`ProcessHandle { pid, proc_gen }`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TerminalLifecycleAnchor {
    pub pid: u16,
    pub domain_id: u16,
    pub job_slot: u16,
    pub active: u8,
    pub realm: u8,
    pub proc_gen: u32,
    pub session_id: u32,
    pub surface_cap_slot: u32,
    pub input_cap_slot: u32,
    pub bus_channel_id: u32,
    pub stream_id: u32,
}
