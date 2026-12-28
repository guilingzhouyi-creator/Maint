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
use os_abi::idl::copy_fixed_ascii;
use os_abi::operation_abi::{MountAccessMode, MountLifetime, ResourceKind, TypedResourceRef};

pub use crate::catalog::mount_types::{ActiveMount, MemoryVolume, MountPlan};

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

    /// Verify that `volume_id` currently has an active, non-draining `ReadWrite` mount
    /// (scoped to `session_id` when `session_id != 0`) and that the underlying volume is online
    /// and writable. Fails closed with `PermissionDenied` on RO-only or missing mounts.
    pub fn verify_rw_mount_active(
        &self,
        volume_id: u64,
        session_id: u32,
    ) -> Result<u64, KernelErrorCode> {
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
                    && (session_id == 0 || m.session_id == session_id)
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
        let mut h = Sha256::new();
        h.update(ABI_DOM_STORAGE_MOUNT_PLAN_V1);
        let a = vol_ref.resource_id.to_le_bytes();
        let b = vol_ref.generation.to_le_bytes();
        let c = ns_ref.resource_id.to_le_bytes();
        let d = self.ns_version.to_le_bytes();
        let e = session_id.to_le_bytes();
        let raw = [
            a[0],
            a[1],
            a[2],
            a[3],
            a[4],
            a[5],
            a[6],
            a[7],
            b[0],
            b[1],
            b[2],
            b[3],
            c[0],
            c[1],
            c[2],
            c[3],
            c[4],
            c[5],
            c[6],
            c[7],
            d[0],
            d[1],
            d[2],
            d[3],
            mode as u8,
            lifetime as u8,
            e[0],
            e[1],
            e[2],
            e[3],
        ];
        h.update(&raw);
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
        let backing_dev = vol.backing_device_id;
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
        self.next_mount_id = self.next_mount_id.wrapping_add(1);
        self.ns_version = self.ns_version.wrapping_add(1);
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
            target_path: [0; 48],
            target_len: 0,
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

    /// Record the human-readable UTF-8 target path (up to 48 B) for a committed mount slot.
    pub fn set_mount_target_path(&mut self, mount_id: u64, target: &str) {
        if let Some(m) = self
            .mounts
            .iter_mut()
            .find(|m| m.occupied && m.mount_id == mount_id)
        {
            let (buf, len) = copy_fixed_ascii::<48>(target);
            m.target_path = buf;
            m.target_len = len;
        }
    }

    /// Orderly unmount matching an exact namespace target ID for `session_id`, returning
    /// `(volume_id, was_read_write)`.
    pub fn unmount_by_target(
        &mut self,
        target_ns_id: u64,
        session_id: u32,
    ) -> Result<(u64, bool), KernelErrorCode> {
        let Some(m) = self
            .mounts
            .iter_mut()
            .find(|m| m.occupied && m.namespace_ref.resource_id == target_ns_id)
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
        let vol_id = m.volume_ref.resource_id;
        let was_rw = m.mode == MountAccessMode::ReadWrite;
        *m = ActiveMount::empty();
        self.ns_version = self.ns_version.saturating_add(1);
        Ok((vol_id, was_rw))
    }

    /// Orderly unmount verifying BOTH namespace target ID AND exact 48 B target path.
    pub fn unmount_by_target_path(
        &mut self,
        target_ns_id: u64,
        target_path: &str,
        session_id: u32,
    ) -> Result<(u64, bool), KernelErrorCode> {
        let m = self
            .mounts
            .iter_mut()
            .find(|m| {
                m.occupied
                    && m.namespace_ref.resource_id == target_ns_id
                    && (m.target_len == 0 || m.target_str() == target_path)
            })
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        if m.session_id != session_id {
            return Err(KernelErrorCode::PermissionDenied);
        }
        m.draining = true;
        if m.active_refs > 0 {
            return Err(KernelErrorCode::BackpressureFull);
        }
        let res = (
            m.volume_ref.resource_id,
            m.mode == MountAccessMode::ReadWrite,
        );
        *m = ActiveMount::empty();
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
