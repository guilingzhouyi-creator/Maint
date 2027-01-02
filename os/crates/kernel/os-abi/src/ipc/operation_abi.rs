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

// ── Consolidated Submodule: `public_notify` ─────────────────────────────────────
/// Lock-free WNF-style public asynchronous system notification ring (`PublicNotificationRing<8>`,
/// exact 576 B in Domain D Page 5 at `20608..21184`, `R1:RW | R2:RO`, `+0 B` extra SHM RAM).
///
/// Strictly isolated from `KernelTrustedAlertChannel` (which uses Ring 1 `TrustedOverlaySurface`
/// and unforgeable `TrustedPalette` `240..=246`):
/// - Ring 1 publishes rate-limited, dismissible user-facing notices (async T2 pending count,
///   background job completion, persisted settings/storage updates).
/// - Ring 2 reads active notices lock-free with zero syscalls and hardware-enforced read-only
///   mapping, so Ring 2 can never forge or spoof system notifications.
pub mod public_notify {
    use core::sync::atomic::{AtomicU32, Ordering};

    use crate::constants::KERN_CONSOLE_SHM_NOTIFY_RING_OFF;

    /// Maximum concurrent active slots in `PublicNotificationRing`.
    pub const PUBLIC_NOTIFY_RING_SLOTS: usize = 8;

    /// Category of a public asynchronous system notification (client palette `0..=20` only).
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum PublicNotificationKind {
        Info = 0,
        AsyncApprovalPending = 1,
        JobCompleted = 2,
        StoragePersisted = 3,
        DeviceEvent = 4,
        StorageError = 5,
    }

    impl PublicNotificationKind {
        #[must_use]
        pub const fn from_u8(raw: u8) -> Self {
            match raw {
                1 => Self::AsyncApprovalPending,
                2 => Self::JobCompleted,
                3 => Self::StoragePersisted,
                4 => Self::DeviceEvent,
                5 => Self::StorageError,
                _ => Self::Info,
            }
        }

        #[must_use]
        pub const fn label(self) -> &'static str {
            match self {
                Self::Info => "info",
                Self::AsyncApprovalPending => "async-t2",
                Self::JobCompleted => "job-done",
                Self::StoragePersisted => "persisted",
                Self::DeviceEvent => "device",
                Self::StorageError => "storage-err",
            }
        }
    }

    /// 64-byte cache-line-aligned public async system notification record (`0` implicit padding).
    #[repr(C, align(64))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SystemNotificationRecord {
        pub id: u32,
        pub source_domain_id: u16,
        pub kind: u8,
        pub dismissed: u8,
        pub tick: u64,
        pub ref_id: u64,
        pub ttl_ticks: u32,
        pub msg_len: u8,
        pub reserved: [u8; 3],
        pub msg: [u8; 32],
    }

    const _: () = {
        assert!(core::mem::size_of::<SystemNotificationRecord>() == 64);
        assert!(core::mem::align_of::<SystemNotificationRecord>() == 64);
    };

    impl SystemNotificationRecord {
        pub const EMPTY: Self = Self {
            id: 0,
            source_domain_id: 0,
            kind: 0,
            dismissed: 0,
            tick: 0,
            ref_id: 0,
            ttl_ticks: 0,
            msg_len: 0,
            reserved: [0; 3],
            msg: [0; 32],
        };

        #[inline]
        #[must_use]
        pub fn is_active(&self) -> bool {
            self.id != 0 && self.dismissed == 0
        }

        #[must_use]
        pub fn message_str(&self) -> &str {
            let len = usize::from(self.msg_len).min(self.msg.len());
            core::str::from_utf8(&self.msg[..len]).unwrap_or("")
        }
    }

    /// 576-byte Domain D lock-free broadcast notification ring (`R1:RW | R2:RO`, `+0 B` RAM).
    #[repr(C, align(64))]
    pub struct PublicNotificationRing<const N: usize = PUBLIC_NOTIFY_RING_SLOTS> {
        seq: AtomicU32,
        next_id: AtomicU32,
        write_idx: AtomicU32,
        active_count: AtomicU32,
        pending_async_approvals: AtomicU32,
        published_total: AtomicU32,
        dropped_rate_limited: AtomicU32,
        last_publish_tick_lo: AtomicU32,
        reserved_hdr: [u32; 8],
        slots: [SystemNotificationRecord; N],
    }

    const _: () = {
        assert!(core::mem::size_of::<PublicNotificationRing<PUBLIC_NOTIFY_RING_SLOTS>>() == 576);
        assert!(core::mem::align_of::<PublicNotificationRing<PUBLIC_NOTIFY_RING_SLOTS>>() == 64);
        assert!(KERN_CONSOLE_SHM_NOTIFY_RING_OFF + 576 <= 23_680);
    };

    impl<const N: usize> Default for PublicNotificationRing<N> {
        fn default() -> Self {
            Self::new_zeroed()
        }
    }

    impl<const N: usize> PublicNotificationRing<N> {
        #[must_use]
        pub const fn new_zeroed() -> Self {
            Self {
                seq: AtomicU32::new(0),
                next_id: AtomicU32::new(0),
                write_idx: AtomicU32::new(0),
                active_count: AtomicU32::new(0),
                pending_async_approvals: AtomicU32::new(0),
                published_total: AtomicU32::new(0),
                dropped_rate_limited: AtomicU32::new(0),
                last_publish_tick_lo: AtomicU32::new(0),
                reserved_hdr: [0; 8],
                slots: [SystemNotificationRecord::EMPTY; N],
            }
        }

        #[inline]
        #[must_use]
        pub fn sequence(&self) -> u32 {
            self.seq.load(Ordering::Acquire)
        }

        #[inline]
        #[must_use]
        pub fn pending_async_approvals(&self) -> u32 {
            self.pending_async_approvals.load(Ordering::Acquire)
        }

        /// Ring 1 updates the mirrored pending async T2 approval badge count.
        pub fn set_pending_async_approvals(&mut self, count: u16) {
            self.pending_async_approvals
                .store(u32::from(count), Ordering::Relaxed);
            self.seq.fetch_add(1, Ordering::Release);
        }

        /// Ring 1 publishes a new public notification (sanitized ASCII, zero heap).
        pub fn publish(
            &mut self,
            kind: PublicNotificationKind,
            source_domain_id: u16,
            ref_id: u64,
            msg: &[u8],
            now_tick: u64,
            ttl_ticks: u32,
        ) -> u32 {
            let id = self.next_id.load(Ordering::Relaxed).wrapping_add(1).max(1);
            self.next_id.store(id, Ordering::Relaxed);
            let idx = (self.write_idx.load(Ordering::Relaxed) as usize) % N;
            let mut rec = SystemNotificationRecord {
                id,
                source_domain_id,
                kind: kind as u8,
                dismissed: 0,
                tick: now_tick,
                ref_id,
                ttl_ticks,
                msg_len: 0,
                reserved: [0; 3],
                msg: [0; 32],
            };
            let n = msg.len().min(rec.msg.len());
            let mut i = 0usize;
            while i < n {
                rec.msg[i] = crate::color_abi::sanitize_display_byte(msg[i]);
                i += 1;
            }
            rec.msg_len = n as u8;
            self.slots[idx] = rec;
            self.write_idx
                .store(((idx + 1) % N) as u32, Ordering::Relaxed);
            self.published_total.fetch_add(1, Ordering::Relaxed);
            self.last_publish_tick_lo
                .store(now_tick as u32, Ordering::Relaxed);
            self.recount_active();
            self.seq.fetch_add(1, Ordering::Release);
            id
        }

        /// Ring 1 dismisses one notification (`id > 0`) or all active notifications (`id == 0`).
        pub fn dismiss(&mut self, id: u32) -> usize {
            let mut count = 0usize;
            for slot in &mut self.slots {
                if slot.is_active() && (id == 0 || slot.id == id) {
                    slot.dismissed = 1;
                    count += 1;
                }
            }
            if count > 0 {
                self.recount_active();
                self.seq.fetch_add(1, Ordering::Release);
            }
            count
        }

        fn recount_active(&self) {
            let mut active = 0u32;
            for slot in &self.slots {
                if slot.is_active() {
                    active += 1;
                }
            }
            self.active_count.store(active, Ordering::Relaxed);
        }

        /// Fast O(1)-when-unchanged newest active toast poll for lightweight Ring 2 shells.
        /// Returns `Some(msg_len)` when `seq` advanced (`0` if cleared), or `None` when unchanged.
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn poll_latest_msg(&self, last_seq: &mut u32, dst: &mut [u8; 32]) -> Option<u8> {
            let s = self.seq.load(Ordering::Acquire);
            if s == *last_seq {
                return None;
            }
            *last_seq = s;
            let mut best_id = 0u32;
            let mut best: Option<&SystemNotificationRecord> = None;
            for slot in &self.slots {
                if slot.is_active() && (best.is_none() || slot.id > best_id) {
                    best_id = slot.id;
                    best = Some(slot);
                }
            }
            if let Some(rec) = best {
                *dst = rec.msg;
                Some(rec.msg_len)
            } else {
                Some(0)
            }
        }

        /// Ring 2 / Ring 1 lock-free snapshot of active notifications (newest first by `id`).
        pub fn snapshot_active(&self, out: &mut [SystemNotificationRecord]) -> (usize, u32) {
            let s = self.seq.load(Ordering::Acquire);
            let mut n = 0usize;
            for slot in &self.slots {
                if slot.is_active() && n < out.len() {
                    out[n] = *slot;
                    n += 1;
                }
            }
            // Compact insertion sort descending by `id` (N <= 8, O(N^2) <= 28 ops).
            let mut i = 1usize;
            while i < n {
                let key = out[i];
                let mut j = i;
                while j > 0 && out[j - 1].id < key.id {
                    out[j] = out[j - 1];
                    j -= 1;
                }
                out[j] = key;
                i += 1;
            }
            (n, s)
        }
    }
}

// ── Consolidated Submodule: `batch_ipc` ─────────────────────────────────────
/// Cache-line-aligned batch submission/completion descriptors (`BatchSqe`, `BatchCqe`)
/// and capability-bound registered buffer descriptors (`FixedBufDesc`) for zero-copy
/// cross-ring batching (`#![no_std]`, `#![forbid(unsafe_code)]`).
pub mod batch_ipc {
    use crate::error::KernelErrorCode;

    /// Operation mutates state and charges Path 1B folded batch audit.
    pub const KERN_BATCH_SQE_FLAG_MUTATING: u16 = 1 << 0;
    /// Payload resides inside a pre-registered `FixedBufTable` slot (zero-copy).
    pub const KERN_BATCH_SQE_FLAG_FIXED_BUF: u16 = 1 << 1;
    /// Operation writes into the registered buffer (requires writable grant).
    pub const KERN_BATCH_SQE_FLAG_WRITE_BUF: u16 = 1 << 2;
    /// Mask of all valid `BatchSqe::op_flags` bits.
    pub const KERN_BATCH_SQE_FLAG_ALL: u16 = KERN_BATCH_SQE_FLAG_MUTATING
        | KERN_BATCH_SQE_FLAG_FIXED_BUF
        | KERN_BATCH_SQE_FLAG_WRITE_BUF;

    /// Maximum operations submitted in one single-trap Ring 0 batch call.
    pub const KERN_MAX_BATCH_OPS: usize = 64;

    /// Fixed buffer permission bits.
    pub const FIXED_BUF_FLAG_READ: u16 = 1 << 0;
    pub const FIXED_BUF_FLAG_WRITE: u16 = 1 << 1;
    pub const FIXED_BUF_FLAG_PINNED: u16 = 1 << 2;
    pub const FIXED_BUF_FLAG_ALL: u16 =
        FIXED_BUF_FLAG_READ | FIXED_BUF_FLAG_WRITE | FIXED_BUF_FLAG_PINNED;

    /// 64-byte cache-line-aligned submission queue entry (`1` entry per 64 B line).
    /// Packs losslessly into 7×`u64` words inside a single 64 B lock-free MPSC ring slot.
    #[repr(C, align(64))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct BatchSqe {
        pub lane_handle: u32,
        pub lane_gen: u32,
        pub buf_slot: u16,
        pub op_flags: u16,
        pub operation_id: u32,
        pub buf_offset: u32,
        pub buf_len: u32,
        pub request_id: u64,
        pub words: [u64; 3],
        pub reserved: u64,
    }

    const _: () = {
        assert!(core::mem::size_of::<BatchSqe>() == 64);
        assert!(core::mem::align_of::<BatchSqe>() == 64);
    };

    impl BatchSqe {
        #[inline(always)]
        #[must_use]
        pub const fn is_mutating(&self) -> bool {
            (self.op_flags & KERN_BATCH_SQE_FLAG_MUTATING) != 0
        }

        #[inline(always)]
        #[must_use]
        pub const fn uses_fixed_buf(&self) -> bool {
            (self.op_flags & KERN_BATCH_SQE_FLAG_FIXED_BUF) != 0
        }

        #[inline(always)]
        #[must_use]
        pub const fn writes_fixed_buf(&self) -> bool {
            (self.op_flags & KERN_BATCH_SQE_FLAG_WRITE_BUF) != 0
        }

        #[inline(always)]
        pub const fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.reserved != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            if (self.op_flags & !KERN_BATCH_SQE_FLAG_ALL) != 0 {
                return Err(KernelErrorCode::UnknownFlag);
            }
            if self.operation_id == 0 || self.request_id == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.writes_fixed_buf() && !self.uses_fixed_buf() {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(())
        }

        /// Pack into 7 `u64` words (56 B) for exact 64 B atomic MPSC slot storage (`seq + 7 words`).
        #[inline(always)]
        #[must_use]
        pub const fn pack_words7(&self) -> [u64; 7] {
            [
                (self.lane_handle as u64) | ((self.lane_gen as u64) << 32),
                (self.buf_slot as u64)
                    | ((self.op_flags as u64) << 16)
                    | ((self.operation_id as u64) << 32),
                (self.buf_offset as u64) | ((self.buf_len as u64) << 32),
                self.request_id,
                self.words[0],
                self.words[1],
                self.words[2],
            ]
        }

        /// Reconstruct losslessly from 7 packed `u64` words.
        #[inline(always)]
        #[must_use]
        pub const fn unpack_words7(w: [u64; 7]) -> Self {
            Self {
                lane_handle: w[0] as u32,
                lane_gen: (w[0] >> 32) as u32,
                buf_slot: w[1] as u16,
                op_flags: (w[1] >> 16) as u16,
                operation_id: (w[1] >> 32) as u32,
                buf_offset: w[2] as u32,
                buf_len: (w[2] >> 32) as u32,
                request_id: w[3],
                words: [w[4], w[5], w[6]],
                reserved: 0,
            }
        }
    }

    /// 32-byte completion queue entry (`2` entries per 64 B cache line).
    #[repr(C, align(32))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct BatchCqe {
        pub request_id: u64,
        pub status: u16,
        pub flags: u16,
        pub audit_batch_id: u32,
        pub result_words: [u64; 2],
    }

    const _: () = {
        assert!(core::mem::size_of::<BatchCqe>() == 32);
        assert!(core::mem::align_of::<BatchCqe>() == 32);
    };

    impl BatchCqe {
        #[inline(always)]
        #[must_use]
        pub const fn ok(request_id: u64, audit_batch_id: u32, result_words: [u64; 2]) -> Self {
            Self {
                request_id,
                status: KernelErrorCode::Ok as u16,
                flags: 0,
                audit_batch_id,
                result_words,
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn err(request_id: u64, code: KernelErrorCode) -> Self {
            Self {
                request_id,
                status: code as u16,
                flags: 0,
                audit_batch_id: 0,
                result_words: [0, 0],
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn status_code(&self) -> Option<KernelErrorCode> {
            KernelErrorCode::from_u16(self.status)
        }
    }

    /// 32-byte descriptor for a capability-bound registered zero-copy buffer (`io_uring` style).
    #[repr(C, align(32))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct FixedBufDesc {
        pub base_vaddr: u64,
        pub len_bytes: u64,
        pub owner_domain_id: u32,
        pub cap_slot: u32,
        pub cap_gen: u32,
        pub flags: u16,
        pub page_shift: u8,
        pub active: u8,
    }

    const _: () = {
        assert!(core::mem::size_of::<FixedBufDesc>() == 32);
        assert!(core::mem::align_of::<FixedBufDesc>() == 32);
    };

    impl FixedBufDesc {
        #[inline]
        pub const fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.base_vaddr == 0
                || self.len_bytes == 0
                || self.owner_domain_id == 0
                || self.cap_slot == 0
                || self.cap_gen == 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.page_shift != 12 && self.page_shift != 21 {
                return Err(KernelErrorCode::InvalidField);
            }
            let align = 1u64 << self.page_shift;
            if !self.base_vaddr.is_multiple_of(align) || !self.len_bytes.is_multiple_of(4096) {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.base_vaddr.checked_add(self.len_bytes).is_none() {
                return Err(KernelErrorCode::InvalidLength);
            }
            if self.flags == 0 || (self.flags & !FIXED_BUF_FLAG_ALL) != 0 {
                return Err(KernelErrorCode::UnknownFlag);
            }
            Ok(())
        }
    }
}
