//! Ring 1 typed volume & session-scoped namespace mount engine (`MemoryVolumeTable<8>`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
//!
//! Implements the `storage.mount` / `storage.unmount` contract from `CONSOLE_ARCHITECTURE.md` §5.2:
//! - Explicit typed `VolumeRef`, `NamespaceRef`, `MountAccessMode`, and `MountLifetime`.
//! - Read-only mount fails closed if the volume requires implicit journal-replay writes.
//! - Hot-unplug / replug bumps `volume.generation` (e.g. gen 7 -> gen 8), invalidating prior plans
//!   with `KernelErrorCode::StalePolicyEpoch` (never transferring old authority to a same-name volume).
//! - Session termination drains and unmounts every `MountLifetime::Session` entry bound to that session.

use os_abi::crypto::Sha256;
use os_abi::error::KernelErrorCode;
use os_abi::idl::copy_fixed_ascii;
use os_abi::operation_abi::{MountAccessMode, MountLifetime, ResourceKind, TypedResourceRef};

/// One in-memory test volume managed by Ring 1 `os-svc-storage` (zero real disk mutation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryVolume {
    pub occupied: bool,
    pub volume_id: u64,
    pub generation: u32,
    pub alias: [u8; 24],
    pub alias_len: u8,
    pub read_only_media: bool,
    pub needs_journal_replay: bool,
    pub online: bool,
}

impl MemoryVolume {
    const fn empty() -> Self {
        Self {
            occupied: false,
            volume_id: 0,
            generation: 0,
            alias: [0; 24],
            alias_len: 0,
            read_only_media: false,
            needs_journal_replay: false,
            online: false,
        }
    }

    #[inline(always)]
    #[must_use]
    pub fn alias_bytes(&self) -> &[u8] {
        let end = usize::from(self.alias_len).min(self.alias.len());
        &self.alias[..end]
    }

    #[must_use]
    pub fn alias_str(&self) -> &str {
        core::str::from_utf8(self.alias_bytes()).unwrap_or("")
    }

    #[must_use]
    pub const fn to_ref(&self, domain_id: u16) -> TypedResourceRef {
        TypedResourceRef::new(
            ResourceKind::Volume,
            domain_id,
            self.volume_id,
            self.generation,
        )
    }
}

/// Previewed, generation-pinned mount plan (zero side effects until explicit commit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountPlan {
    pub volume_ref: TypedResourceRef,
    pub namespace_ref: TypedResourceRef,
    pub expected_ns_version: u32,
    pub mode: MountAccessMode,
    pub lifetime: MountLifetime,
    pub session_id: u32,
    pub requires_rw_approval: bool,
    pub plan_digest: [u8; 32],
}

/// Active published mount entry bound to a session/task lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveMount {
    pub occupied: bool,
    pub mount_id: u64,
    pub volume_ref: TypedResourceRef,
    pub namespace_ref: TypedResourceRef,
    pub mode: MountAccessMode,
    pub lifetime: MountLifetime,
    pub session_id: u32,
    pub active_refs: u16,
    pub draining: bool,
}

impl ActiveMount {
    const fn empty() -> Self {
        Self {
            occupied: false,
            mount_id: 0,
            volume_ref: TypedResourceRef {
                kind: 0,
                flags: 0,
                domain_id: 0,
                generation: 0,
                resource_id: 0,
            },
            namespace_ref: TypedResourceRef {
                kind: 0,
                flags: 0,
                domain_id: 0,
                generation: 0,
                resource_id: 0,
            },
            mode: MountAccessMode::ReadOnly,
            lifetime: MountLifetime::Task,
            session_id: 0,
            active_refs: 0,
            draining: false,
        }
    }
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

    pub fn register_volume(
        &mut self,
        volume_id: u64,
        generation: u32,
        alias: &str,
        read_only_media: bool,
        needs_journal_replay: bool,
    ) -> Result<usize, KernelErrorCode> {
        if volume_id == 0 || generation == 0 || alias.is_empty() {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(free) = self.volumes.iter().position(|v| !v.occupied) else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        let (abuf, alen) = copy_fixed_ascii::<24>(alias);
        let rec = MemoryVolume {
            occupied: true,
            volume_id,
            generation,
            alias: abuf,
            alias_len: alen,
            read_only_media,
            needs_journal_replay,
            online: true,
        };
        self.volumes[free] = rec;
        Ok(free)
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
        if self
            .mounts
            .iter()
            .any(|m| m.occupied && m.namespace_ref.resource_id == target_ns_id)
        {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let vol_ref = vol.to_ref(storage_domain_id);
        let ns_ref = TypedResourceRef::new(
            ResourceKind::Namespace,
            storage_domain_id,
            target_ns_id,
            self.ns_version,
        );
        let mut preimage = [0u8; 54];
        preimage[0..24].copy_from_slice(b"OS-STORAGE-MOUNT-PLAN-V1");
        preimage[24..32].copy_from_slice(&vol_ref.resource_id.to_le_bytes());
        preimage[32..36].copy_from_slice(&vol_ref.generation.to_le_bytes());
        preimage[36..44].copy_from_slice(&ns_ref.resource_id.to_le_bytes());
        preimage[44..48].copy_from_slice(&self.ns_version.to_le_bytes());
        preimage[48] = mode as u8;
        preimage[49] = lifetime as u8;
        preimage[50..54].copy_from_slice(&session_id.to_le_bytes());
        let mut h = Sha256::new();
        h.update(&preimage);
        Ok(MountPlan {
            volume_ref: vol_ref,
            namespace_ref: ns_ref,
            expected_ns_version: self.ns_version,
            mode,
            lifetime,
            session_id,
            requires_rw_approval: mode == MountAccessMode::ReadWrite,
            plan_digest: h.finalize(),
        })
    }

    /// Atomically commit a previously previewed [`MountPlan`], re-verifying volume generation,
    /// namespace CAS version, and approval (for `ReadWrite`).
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
        if self
            .mounts
            .iter()
            .any(|m| m.occupied && m.namespace_ref.resource_id == plan.namespace_ref.resource_id)
        {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let Some(free) = self.mounts.iter().position(|m| !m.occupied) else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        let mid = self.next_mount_id;
        self.next_mount_id = self.next_mount_id.saturating_add(1);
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
            draining: false,
        };
        Ok(TypedResourceRef::new(
            ResourceKind::Mount,
            plan.volume_ref.domain_id,
            mid,
            self.ns_version,
        ))
    }

    /// Orderly unmount: blocks new references, fails closed if `active_refs > 0` (no force-delete).
    pub fn unmount(&mut self, mount_id: u64, session_id: u32) -> Result<(), KernelErrorCode> {
        let Some(m) = self
            .mounts
            .iter_mut()
            .find(|m| m.occupied && m.mount_id == mount_id)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if m.session_id != session_id {
            return Err(KernelErrorCode::PermissionDenied);
        }
        m.draining = true;
        if m.active_refs > 0 {
            return Err(KernelErrorCode::BackpressureFull);
        }
        *m = ActiveMount::empty();
        self.ns_version = self.ns_version.saturating_add(1);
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
}
