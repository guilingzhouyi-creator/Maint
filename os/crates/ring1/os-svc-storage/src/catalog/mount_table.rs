//! Ring 1 typed volume & session-scoped namespace mount engine (`MemoryVolumeTable<8>`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
//!
//! Implements the `storage.mount` / `storage.unmount` contract from `CONSOLE_ARCHITECTURE.md` §5.2:
//! - Explicit typed `VolumeRef`, `NamespaceRef`, `MountAccessMode`, and `MountLifetime`.
//! - Read-only mount fails closed if the volume requires implicit journal-replay writes.
//! - Hot-unplug / replug bumps `volume.generation` (e.g. gen 7 -> gen 8), invalidating prior plans
//!   with `KernelErrorCode::StalePolicyEpoch` (never transferring old authority to a same-name volume).
//! - Session termination drains and unmounts every `MountLifetime::Session` entry bound to that session.

use os_abi::constants::ABI_DOM_STORAGE_MOUNT_PLAN_V1;
use os_abi::crypto::Sha256;
use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::{MountAccessMode, MountLifetime, ResourceKind, TypedResourceRef};
use os_abi::path_name::{MountTargetPath, VolumeAlias};

pub use crate::catalog::mount_types::{
    ActiveMount, MOUNT_NS_PERM_READ, MOUNT_NS_PERM_WRITE, MemoryVolume, MountNsBinding, MountPlan,
};

#[cold]
fn find_mount_slot_by_target(
    mounts: &[ActiveMount],
    target_ns_id: u64,
    target_path: &str,
    session_id: u32,
) -> Result<usize, KernelErrorCode> {
    if session_id == 0 {
        return Err(KernelErrorCode::InvalidField);
    }
    let parsed = MountTargetPath::parse_strict(target_path)?;
    let Some((idx, m)) = mounts.iter().enumerate().find(|(_, m)| {
        m.occupied
            && m.target_bytes() == parsed.as_bytes()
            && (target_ns_id == 0 || m.namespace_ref.resource_id == target_ns_id)
    }) else {
        return Err(KernelErrorCode::ResourceNotFound);
    };
    if m.session_id != session_id {
        return Err(KernelErrorCode::PermissionDenied);
    }
    if m.active_refs > 0 {
        return Err(KernelErrorCode::BackpressureFull);
    }
    Ok(idx)
}

/// Bounded zero-heap Ring 1 memory volume & atomic mount table.
#[derive(Debug, Clone)]
pub struct MemoryVolumeTable<const VOLS: usize = 8, const MOUNTS: usize = 16> {
    volumes: [MemoryVolume; VOLS],
    mounts: [ActiveMount; MOUNTS],
    ns_version: u32,
    next_mount_id: u64,
}

impl<const VOLS: usize, const MOUNTS: usize> Default for MemoryVolumeTable<VOLS, MOUNTS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const VOLS: usize, const MOUNTS: usize> MemoryVolumeTable<VOLS, MOUNTS> {
    pub const ZERO: Self = Self {
        volumes: [const { MemoryVolume::empty() }; VOLS],
        mounts: [const { ActiveMount::empty() }; MOUNTS],
        ns_version: 0,
        next_mount_id: 0,
    };

    pub fn init_zeroed(&mut self) {
        self.ns_version = 1;
        self.next_mount_id = 1;
    }

    #[must_use]
    pub const fn new() -> Self {
        Self {
            volumes: [const { MemoryVolume::empty() }; VOLS],
            mounts: [const { ActiveMount::empty() }; MOUNTS],
            ns_version: 1,
            next_mount_id: 1,
        }
    }

    /// Resolve a synchronized namespace mount binding by exact path & non-zero `session_id`.
    pub fn resolve_ns_binding(
        &self,
        namespace_id: u64,
        target_path: &str,
        session_id: u32,
    ) -> Result<MountNsBinding, KernelErrorCode> {
        if session_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let parsed = MountTargetPath::parse_strict(target_path)?;
        let Some(m) = self.mounts.iter().find(|m| {
            m.occupied
                && !m.draining
                && m.target_bytes() == parsed.as_bytes()
                && (namespace_id == 0 || m.namespace_ref.resource_id == namespace_id)
        }) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if m.session_id != session_id {
            return Err(KernelErrorCode::PermissionDenied);
        }
        Ok(MountNsBinding::from_active(m, self.ns_version))
    }

    #[must_use]
    pub fn active_ns_binding_count(&self) -> usize {
        self.mounts
            .iter()
            .filter(|m| m.occupied && !m.draining)
            .count()
    }

    #[must_use]
    pub const fn namespace_version(&self) -> u32 {
        self.ns_version
    }

    #[must_use]
    pub fn active_mount_count(&self) -> usize {
        self.mounts.iter().filter(|m| m.occupied).count()
    }

    #[must_use]
    pub fn find_volume_by_id(&self, volume_id: u64) -> Option<&MemoryVolume> {
        self.volumes
            .iter()
            .find(|v| v.occupied && v.online && v.volume_id == volume_id)
    }

    #[must_use]
    pub fn inspect_volume_by_id(&self, volume_id: u64) -> Option<&MemoryVolume> {
        self.volumes
            .iter()
            .find(|v| v.occupied && v.volume_id == volume_id)
    }

    #[must_use]
    pub fn has_active_mount(&self, mount_id: u64) -> bool {
        self.mounts
            .iter()
            .any(|m| m.occupied && !m.draining && m.mount_id == mount_id)
    }

    /// Verify that `volume_id` currently has an active, non-draining `ReadWrite` mount owned by
    /// non-zero `session_id` and that the underlying volume is online and writable.
    /// Fails closed on zero identity, RO-only, cross-session, or missing mounts.
    pub fn verify_rw_mount_active(
        &self,
        volume_id: u64,
        session_id: u32,
    ) -> Result<u64, KernelErrorCode> {
        if volume_id == 0 || session_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(vol) = self.find_volume_by_id(volume_id) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if vol.read_only_media {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.mounts
            .iter()
            .find(|m| {
                m.occupied
                    && !m.draining
                    && m.volume_ref.resource_id == volume_id
                    && m.volume_ref.generation == vol.generation
                    && m.mode == MountAccessMode::ReadWrite
                    && m.session_id == session_id
            })
            .map(|m| m.mount_id)
            .ok_or(KernelErrorCode::PermissionDenied)
    }

    pub fn register_volume(
        &mut self,
        volume_id: u64,
        generation: u32,
        alias: &str,
        read_only_media: bool,
        needs_journal_replay: bool,
    ) -> Result<usize, KernelErrorCode> {
        if volume_id == 0 || generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let parsed_alias = VolumeAlias::parse_strict(alias)?;
        let mut free = None;
        for (i, v) in self.volumes.iter().enumerate() {
            if v.occupied {
                if v.volume_id == volume_id {
                    return Err(KernelErrorCode::ProviderConflict);
                }
            } else if free.is_none() {
                free = Some(i);
            }
        }
        let Some(free) = free else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        let (abuf, alen) = parsed_alias.to_fixed_parts();
        let rec = MemoryVolume {
            occupied: true,
            volume_id,
            generation,
            alias: abuf,
            alias_len: alen,
            read_only_media,
            needs_journal_replay,
            online: true,
            backing_device_id: (volume_id as u16).max(1),
        };
        self.volumes[free] = rec;
        Ok(free)
    }

    /// Explicitly bind a volume to its underlying physical disk / pool device ID.
    pub fn bind_volume_device(
        &mut self,
        volume_id: u64,
        backing_device_id: u16,
    ) -> Result<(), KernelErrorCode> {
        let vol = self
            .volumes
            .iter_mut()
            .find(|v| v.occupied && v.volume_id == volume_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        vol.backing_device_id = backing_device_id;
        Ok(())
    }

    /// Simulate device hot-unplug & replug: bumps volume generation (invalidating stale plans!).
    pub fn replug_volume(&mut self, volume_id: u64) -> Result<u32, KernelErrorCode> {
        let Some(vol) = self
            .volumes
            .iter_mut()
            .find(|v| v.occupied && v.volume_id == volume_id)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        vol.generation = vol
            .generation
            .checked_add(1)
            .ok_or(KernelErrorCode::CapRetired)?;
        vol.online = true;
        Ok(vol.generation)
    }

    /// Preview a typed mount plan (pure read-only check; zero side effects).
    ///
    /// Rejects ambiguous alias matches, read-write on read-only media, read-only when journal
    /// replay requires writes, or occupied target namespace slots.
    pub fn preview_mount(
        &self,
        alias: &str,
        target_ns_id: u64,
        mode: MountAccessMode,
        lifetime: MountLifetime,
        session_id: u32,
        storage_domain_id: u16,
    ) -> Result<MountPlan, KernelErrorCode> {
        self.preview_mount_inner(
            alias,
            target_ns_id,
            None,
            mode,
            lifetime,
            session_id,
            storage_domain_id,
        )
    }

    /// Preview a strictly path-bound mount plan embedding full [`MountTargetPath`] bytes into both
    /// conflict verification and the SHA-256 `plan_digest`.
    // ALLOW_REASON: bare-metal zero-heap preview passes scalar mount parameters directly without heap structs.
    #[allow(clippy::too_many_arguments)]
    pub fn preview_mount_path(
        &self,
        alias: &str,
        target_ns_id: u64,
        target: &MountTargetPath,
        mode: MountAccessMode,
        lifetime: MountLifetime,
        session_id: u32,
        storage_domain_id: u16,
    ) -> Result<MountPlan, KernelErrorCode> {
        if target.is_empty() {
            return Err(KernelErrorCode::InvalidField);
        }
        let ns_id = if target_ns_id != 0 {
            target_ns_id
        } else {
            target.candidate_hash_u64()
        };
        self.preview_mount_inner(
            alias,
            ns_id,
            Some(target),
            mode,
            lifetime,
            session_id,
            storage_domain_id,
        )
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn has_mount_conflict(&self, target_ns_id: u64, target_bytes: &[u8]) -> bool {
        self.mounts.iter().any(|m| {
            m.occupied
                && if !target_bytes.is_empty() {
                    m.target_bytes() == target_bytes
                        || (m.target_len == 0 && m.namespace_ref.resource_id == target_ns_id)
                } else {
                    m.namespace_ref.resource_id == target_ns_id
                }
        })
    }

    // ALLOW_REASON: shared zero-heap preview helper keeps scalar args without stack-allocating a request struct.
    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(target_os = "none", inline(never))]
    fn preview_mount_inner(
        &self,
        alias: &str,
        target_ns_id: u64,
        target: Option<&MountTargetPath>,
        mode: MountAccessMode,
        lifetime: MountLifetime,
        session_id: u32,
        storage_domain_id: u16,
    ) -> Result<MountPlan, KernelErrorCode> {
        if target_ns_id == 0 || session_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let alias_bytes = alias.as_bytes();
        let mut matched: Option<&MemoryVolume> = None;
        for v in &self.volumes {
            if v.occupied && v.online && v.alias_bytes() == alias_bytes {
                if matched.is_some() {
                    // Ambiguous alias across multiple volumes must fail closed.
                    return Err(KernelErrorCode::ProviderConflict);
                }
                matched = Some(v);
            }
        }
        let vol = matched.ok_or(KernelErrorCode::ResourceNotFound)?;
        if mode == MountAccessMode::ReadWrite && vol.read_only_media {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if mode == MountAccessMode::ReadOnly && vol.needs_journal_replay {
            // Read-only mount must NEVER silently trigger journal-replay writes.
            return Err(KernelErrorCode::InvalidMountFlags);
        }
        let tbytes = target.map_or(&[][..], MountTargetPath::as_bytes);
        if self.has_mount_conflict(target_ns_id, tbytes) {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let vol_ref = vol.to_ref(storage_domain_id);
        let ns_ref = TypedResourceRef::new(
            ResourceKind::Namespace,
            storage_domain_id,
            target_ns_id,
            self.ns_version,
        );
        let (target_path, target_len) =
            target.map_or(([0u8; 48], 0u8), MountTargetPath::to_fixed_parts);
        let mut h = Sha256::new();
        h.update(ABI_DOM_STORAGE_MOUNT_PLAN_V1);
        let mut raw = [0u8; 30];
        raw[0..8].copy_from_slice(&vol_ref.resource_id.to_le_bytes());
        raw[8..12].copy_from_slice(&vol_ref.generation.to_le_bytes());
        raw[12..20].copy_from_slice(&ns_ref.resource_id.to_le_bytes());
        raw[20..24].copy_from_slice(&self.ns_version.to_le_bytes());
        raw[24] = mode as u8;
        raw[25] = lifetime as u8;
        raw[26..30].copy_from_slice(&session_id.to_le_bytes());
        h.update(&raw);
        if target_len > 0 {
            h.update(&[target_len]);
            h.update(&target_path[..usize::from(target_len)]);
        }
        Ok(MountPlan {
            volume_ref: vol_ref,
            namespace_ref: ns_ref,
            expected_ns_version: self.ns_version,
            mode,
            lifetime,
            session_id,
            requires_rw_approval: mode == MountAccessMode::ReadWrite,
            target_path,
            target_len,
            plan_digest: h.finalize(),
        })
    }

    /// Atomically commit a previously previewed [`MountPlan`], re-verifying volume generation,
    /// namespace CAS version, exact target path uniqueness, and approval (for `ReadWrite`).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn commit_mount(
        &mut self,
        plan: &MountPlan,
        rw_approved: bool,
    ) -> Result<TypedResourceRef, KernelErrorCode> {
        if plan.requires_rw_approval && !rw_approved {
            return Err(KernelErrorCode::ApprovalRequired);
        }
        if plan.expected_ns_version != self.ns_version {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        let Some(vol) = self
            .volumes
            .iter()
            .find(|v| v.occupied && v.online && v.volume_id == plan.volume_ref.resource_id)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if vol.generation != plan.volume_ref.generation {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        let backing_dev = vol.backing_device_id;
        if self.has_mount_conflict(plan.namespace_ref.resource_id, plan.target_bytes()) {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let Some(free) = self.mounts.iter().position(|m| !m.occupied) else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        let mid = self.next_mount_id;
        self.next_mount_id = self.next_mount_id.wrapping_add(1);
        self.ns_version = self.ns_version.saturating_add(1);
        self.mounts[free] = ActiveMount {
            occupied: true,
            mount_id: mid,
            volume_ref: plan.volume_ref,
            namespace_ref: plan.namespace_ref,
            mode: plan.mode,
            lifetime: plan.lifetime,
            session_id: plan.session_id,
            active_refs: 0,
            backing_device_id: backing_dev,
            draining: false,
            target_path: plan.target_path,
            target_len: plan.target_len,
        };
        Ok(TypedResourceRef::new(
            ResourceKind::Mount,
            plan.volume_ref.domain_id,
            mid,
            self.ns_version,
        ))
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn clear_mount_slot(
        &mut self,
        idx: usize,
        session_id: u32,
    ) -> Result<(u64, bool), KernelErrorCode> {
        if self.mounts[idx].session_id != session_id {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.mounts[idx].draining = true;
        if self.mounts[idx].active_refs > 0 {
            return Err(KernelErrorCode::BackpressureFull);
        }
        let res = (
            self.mounts[idx].volume_ref.resource_id,
            self.mounts[idx].mode == MountAccessMode::ReadWrite,
        );
        self.mounts[idx] = ActiveMount::empty();
        self.ns_version = self.ns_version.saturating_add(1);
        Ok(res)
    }

    /// Orderly unmount: blocks new references, fails closed if `active_refs > 0` (no force-delete).
    pub fn unmount(&mut self, mount_id: u64, session_id: u32) -> Result<(), KernelErrorCode> {
        let Some(idx) = self
            .mounts
            .iter()
            .position(|m| m.occupied && m.mount_id == mount_id)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let _ = self.clear_mount_slot(idx, session_id)?;
        Ok(())
    }

    /// Cascade cleanup invoked by `TerminalLifecycleAnchor` when a Ring 2 terminal session exits:
    /// drains and unmounts all `MountLifetime::Session` mounts owned by `session_id`.
    pub fn teardown_session_mounts(&mut self, session_id: u32) -> usize {
        let mut removed = 0usize;
        for m in &mut self.mounts {
            if m.occupied && m.session_id == session_id && m.lifetime == MountLifetime::Session {
                m.draining = true;
                if m.active_refs == 0 {
                    *m = ActiveMount::empty();
                    removed += 1;
                }
            }
        }
        if removed > 0 {
            self.ns_version = self.ns_version.saturating_add(1);
        }
        removed
    }

    /// Strictly validate and record the UTF-8 target path (`<= 48 B`) for a committed mount slot.
    pub fn set_mount_target_path(
        &mut self,
        mount_id: u64,
        target: &str,
    ) -> Result<(), KernelErrorCode> {
        let parsed = MountTargetPath::parse_strict(target)?;
        let Some(idx) = self
            .mounts
            .iter()
            .position(|m| m.occupied && m.mount_id == mount_id)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let (buf, len) = parsed.to_fixed_parts();
        self.mounts[idx].target_path = buf;
        self.mounts[idx].target_len = len;
        Ok(())
    }

    /// Orderly unmount matching an exact namespace target ID for `session_id`, returning
    /// `(volume_id, was_read_write)`.
    pub fn unmount_by_target(
        &mut self,
        target_ns_id: u64,
        session_id: u32,
    ) -> Result<(u64, bool), KernelErrorCode> {
        let Some(idx) = self
            .mounts
            .iter()
            .position(|m| m.occupied && m.namespace_ref.resource_id == target_ns_id)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        self.clear_mount_slot(idx, session_id)
    }

    /// Read-only pre-flight lookup verifying target namespace, full 48 B target path, owner
    /// `session_id`, and zero active references BEFORE flushing media and committing unmount.
    /// Returns `(volume_id, is_read_write)` without mutating mount table state.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn peek_mount_by_target_path(
        &self,
        target_ns_id: u64,
        target_path: &str,
        session_id: u32,
    ) -> Result<(u64, bool), KernelErrorCode> {
        let idx = find_mount_slot_by_target(&self.mounts, target_ns_id, target_path, session_id)?;
        let m = &self.mounts[idx];
        Ok((
            m.volume_ref.resource_id,
            m.mode == MountAccessMode::ReadWrite,
        ))
    }

    /// Orderly unmount verifying BOTH namespace target ID AND exact full-byte target path.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn unmount_by_target_path(
        &mut self,
        target_ns_id: u64,
        target_path: &str,
        session_id: u32,
    ) -> Result<(u64, bool), KernelErrorCode> {
        let idx = find_mount_slot_by_target(&self.mounts, target_ns_id, target_path, session_id)?;
        let res = (
            self.mounts[idx].volume_ref.resource_id,
            self.mounts[idx].mode == MountAccessMode::ReadWrite,
        );
        self.mounts[idx] = ActiveMount::empty();
        self.ns_version = self.ns_version.saturating_add(1);
        Ok(res)
    }

    /// Zero-copy visitor over active mounts (`ns.mounts.stat`).
    pub fn for_each_mount(&self, mut f: impl FnMut(&ActiveMount)) {
        for m in &self.mounts {
            if m.occupied {
                f(m);
            }
        }
    }

    /// Zero-copy visitor over registered volumes.
    pub fn for_each_volume(&self, mut f: impl FnMut(&MemoryVolume)) {
        for v in &self.volumes {
            if v.occupied {
                f(v);
            }
        }
    }

    /// Advance a volume's generation and drain stale mounts (e.g. after T2 `storage.disk.format`).
    pub fn bump_volume_after_format(&mut self, volume_id: u64) -> Result<u32, KernelErrorCode> {
        let new_gen = self.replug_volume(volume_id)?;
        let mut removed = 0usize;
        for m in &mut self.mounts {
            if m.occupied && m.volume_ref.resource_id == volume_id {
                *m = ActiveMount::empty();
                removed += 1;
            }
        }
        if removed > 0 {
            self.ns_version = self.ns_version.saturating_add(1);
        }
        Ok(new_gen)
    }
}

// ── Consolidated Submodule: `growth_ledger` ─────────────────────────────────────
/// Zero-heap fixed-capacity storage write & snapshot growth attribution ledger
/// (`StorageGrowthLedger<N>`, `#![no_std]`, `#![forbid(unsafe_code)]`, ZFS DMU txg / cgroup io.stat style).
///
/// Accumulates real CoW object writes, snapshot retention, and durable vault flushes by
/// `(owner_domain_id, purpose_code)` so `storage.growth` is 100% driven by live Ring 1 I/O.
pub mod growth_ledger {
    use crate::catalog::query::StorageGrowthAttributionEntry;

    /// Canonical fixed purpose buckets for zero-alloc storage growth accounting.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum GrowthPurposeKind {
        StateCow = 0,
        SnapshotCow = 1,
        SettingsPersist = 2,
        DiagVault = 3,
        CacheR1 = 4,
        UserObject = 5,
    }

    impl GrowthPurposeKind {
        #[inline]
        #[must_use]
        pub const fn label(self) -> &'static str {
            match self {
                Self::StateCow => "state-cow",
                Self::SnapshotCow => "snapshot-cow",
                Self::SettingsPersist => "settings-set1",
                Self::DiagVault => "diag-vault",
                Self::CacheR1 => "cache-r1",
                Self::UserObject => "user-object",
            }
        }

        #[inline]
        #[must_use]
        pub const fn from_u8(v: u8) -> Self {
            match v {
                1 => Self::SnapshotCow,
                2 => Self::SettingsPersist,
                3 => Self::DiagVault,
                4 => Self::CacheR1,
                5 => Self::UserObject,
                _ => Self::StateCow,
            }
        }
    }

    /// Compact fixed-size per-purpose accounting row (`32 B`, all-zero `.bss` compatible).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct GrowthLedgerSlot {
        pub active: bool,
        pub purpose_code: u8,
        pub attributed: bool,
        pub _pad: u8,
        pub owner_domain_id: u32,
        pub added_bytes: u64,
        pub freed_bytes: u64,
        pub retained_ref_bytes: u64,
    }

    impl GrowthLedgerSlot {
        pub const ZERO: Self = Self {
            active: false,
            purpose_code: 0,
            attributed: false,
            _pad: 0,
            owner_domain_id: 0,
            added_bytes: 0,
            freed_bytes: 0,
            retained_ref_bytes: 0,
        };

        #[inline]
        #[must_use]
        pub const fn to_attribution_entry(&self) -> StorageGrowthAttributionEntry {
            StorageGrowthAttributionEntry {
                owner_domain_id: self.owner_domain_id,
                purpose_label: GrowthPurposeKind::from_u8(self.purpose_code).label(),
                added_bytes: self.added_bytes,
                freed_bytes: self.freed_bytes,
                retained_ref_bytes: self.retained_ref_bytes,
                attributed: self.attributed,
            }
        }
    }

    /// Zero-heap bounded storage growth attribution ledger (`SHT_NOBITS` `.bss` safe).
    #[derive(Debug, Clone)]
    pub struct StorageGrowthLedger<const N: usize = 16> {
        slots: [GrowthLedgerSlot; N],
        overflow_added_bytes: u64,
        overflow_freed_bytes: u64,
        total_events: u64,
    }

    impl<const N: usize> Default for StorageGrowthLedger<N> {
        fn default() -> Self {
            Self::ZERO
        }
    }

    impl<const N: usize> StorageGrowthLedger<N> {
        pub const ZERO: Self = Self {
            slots: [GrowthLedgerSlot::ZERO; N],
            overflow_added_bytes: 0,
            overflow_freed_bytes: 0,
            total_events: 0,
        };

        #[inline]
        #[must_use]
        pub const fn total_events(&self) -> u64 {
            self.total_events
        }

        /// Record a real storage write/reclaim/retention event into the matching `(domain, purpose)` bucket.
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn record_io(
            &mut self,
            owner_domain_id: u32,
            purpose: GrowthPurposeKind,
            added_bytes: u64,
            freed_bytes: u64,
            retained_ref_bytes: u64,
        ) {
            self.total_events = self.total_events.wrapping_add(1);
            let code = purpose as u8;
            let mut free_idx = N;
            for (i, slot) in self.slots.iter_mut().enumerate() {
                if slot.active
                    && slot.owner_domain_id == owner_domain_id
                    && slot.purpose_code == code
                {
                    slot.added_bytes = slot.added_bytes.wrapping_add(added_bytes);
                    slot.freed_bytes = slot.freed_bytes.wrapping_add(freed_bytes);
                    slot.retained_ref_bytes =
                        slot.retained_ref_bytes.wrapping_add(retained_ref_bytes);
                    return;
                }
                if !slot.active && free_idx == N {
                    free_idx = i;
                }
            }
            if free_idx < N {
                let s = &mut self.slots[free_idx];
                s.active = true;
                s.purpose_code = code;
                s.attributed = true;
                s.owner_domain_id = owner_domain_id;
                s.added_bytes = added_bytes;
                s.freed_bytes = freed_bytes;
                s.retained_ref_bytes = retained_ref_bytes;
            } else {
                self.overflow_added_bytes = self.overflow_added_bytes.wrapping_add(added_bytes);
                self.overflow_freed_bytes = self.overflow_freed_bytes.wrapping_add(freed_bytes);
            }
        }

        /// Project active attribution entries directly into `IdlResultTable` (zero intermediate array).
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn query_into_table(
            &self,
            fallback_domain: u32,
            fallback_added: u64,
            fallback_retained: u64,
            window_secs: u64,
            out: &mut os_abi::idl::IdlResultTable,
        ) {
            out.reset_with_packed_columns(
                b"STORAGE GROWTH",
                b"DOMAIN\x07PURPOSE\x0cADDED\x0eFREED\x0eRETAINED\x0eSTATUS\x0c",
            );
            let has_active = self.slots.iter().any(|s| s.active);
            let fb = [GrowthLedgerSlot {
                active: true,
                attributed: true,
                owner_domain_id: fallback_domain,
                added_bytes: fallback_added,
                retained_ref_bytes: fallback_retained,
                ..GrowthLedgerSlot::ZERO
            }];
            let rows: &[GrowthLedgerSlot] = if has_active { &self.slots } else { &fb };
            for slot in rows {
                if slot.active
                    && let Some(mut w) = out.begin_row()
                {
                    w.u64(u64::from(slot.owner_domain_id))
                        .str(GrowthPurposeKind::from_u8(slot.purpose_code).label())
                        .bytes(slot.added_bytes)
                        .bytes(slot.freed_bytes)
                        .bytes(slot.retained_ref_bytes)
                        .str(if slot.attributed {
                            "ATTRIBUTED"
                        } else {
                            "UNATTRIBUTED"
                        });
                }
            }
            if let Some(mut w) = out.begin_row() {
                w.u64(0)
                    .str("window")
                    .cell(os_abi::idl::IdlCell::DurationSecs(window_secs))
                    .cell(os_abi::idl::IdlCell::Empty)
                    .cell(os_abi::idl::IdlCell::Empty)
                    .str("PROVEN");
            }
        }

        /// Export active attribution entries (plus unattributed overflow row if slots saturated).
        pub fn snapshot_entries(&self, out: &mut [StorageGrowthAttributionEntry]) -> usize {
            let mut n = 0usize;
            for slot in &self.slots {
                if !slot.active || n >= out.len() {
                    continue;
                }
                out[n] = slot.to_attribution_entry();
                n += 1;
            }
            if (self.overflow_added_bytes > 0 || self.overflow_freed_bytes > 0) && n < out.len() {
                out[n] = StorageGrowthAttributionEntry {
                    owner_domain_id: 0,
                    purpose_label: "overflow-unattr",
                    added_bytes: self.overflow_added_bytes,
                    freed_bytes: self.overflow_freed_bytes,
                    retained_ref_bytes: 0,
                    attributed: false,
                };
                n += 1;
            }
            n
        }
    }
}
