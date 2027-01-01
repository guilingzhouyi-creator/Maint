//! Zero-heap typed volume, mount plan, and active mount descriptor types (`os-svc-storage`).

use os_abi::operation_abi::{MountAccessMode, MountLifetime, ResourceKind, TypedResourceRef};

/// One volume descriptor managed by Ring 1 `os-svc-storage`.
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
    pub backing_device_id: u16,
}

impl MemoryVolume {
    pub(crate) const fn empty() -> Self {
        Self {
            occupied: false,
            volume_id: 0,
            generation: 0,
            alias: [0; 24],
            alias_len: 0,
            read_only_media: false,
            needs_journal_replay: false,
            online: false,
            backing_device_id: 0,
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
    pub target_path: [u8; 48],
    pub target_len: u8,
    pub plan_digest: [u8; 32],
}

impl MountPlan {
    #[inline(always)]
    #[must_use]
    pub fn target_bytes(&self) -> &[u8] {
        let end = usize::from(self.target_len).min(self.target_path.len());
        &self.target_path[..end]
    }

    #[must_use]
    pub fn target_str(&self) -> &str {
        core::str::from_utf8(self.target_bytes()).unwrap_or("")
    }

    /// Compact little-endian 64-bit prefix of the SHA-256 plan digest for RPC commit verification.
    #[inline]
    #[must_use]
    pub const fn plan_digest_u64(&self) -> u64 {
        u64::from_le_bytes([
            self.plan_digest[0],
            self.plan_digest[1],
            self.plan_digest[2],
            self.plan_digest[3],
            self.plan_digest[4],
            self.plan_digest[5],
            self.plan_digest[6],
            self.plan_digest[7],
        ])
    }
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
    pub backing_device_id: u16,
    pub draining: bool,
    pub target_path: [u8; 48],
    pub target_len: u8,
}

impl ActiveMount {
    pub(crate) const fn empty() -> Self {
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
            backing_device_id: 0,
            draining: false,
            target_path: [0; 48],
            target_len: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub fn target_bytes(&self) -> &[u8] {
        let end = usize::from(self.target_len).min(self.target_path.len());
        &self.target_path[..end]
    }

    #[must_use]
    pub fn target_str(&self) -> &str {
        core::str::from_utf8(self.target_bytes()).unwrap_or("")
    }
}

/// Read permission bit mirrored into synchronized [`MountNsBinding`] entries.
pub const MOUNT_NS_PERM_READ: u8 = 1 << 0;
/// Write permission bit mirrored into synchronized [`MountNsBinding`] entries (RW mounts only).
pub const MOUNT_NS_PERM_WRITE: u8 = 1 << 1;

/// Synchronized Ring 1 namespace mount binding entry kept in lockstep with [`ActiveMount`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountNsBinding {
    pub occupied: bool,
    pub mount_id: u64,
    pub volume_id: u64,
    pub volume_gen: u32,
    pub namespace_id: u64,
    pub ns_version: u32,
    pub session_id: u32,
    pub perms_mask: u8,
    pub target_path: [u8; 48],
    pub target_len: u8,
}

impl MountNsBinding {
    pub(crate) const fn empty() -> Self {
        Self {
            occupied: false,
            mount_id: 0,
            volume_id: 0,
            volume_gen: 0,
            namespace_id: 0,
            ns_version: 0,
            session_id: 0,
            perms_mask: 0,
            target_path: [0; 48],
            target_len: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub fn target_bytes(&self) -> &[u8] {
        let end = usize::from(self.target_len).min(self.target_path.len());
        &self.target_path[..end]
    }

    #[inline(always)]
    #[must_use]
    pub const fn allows_write(&self) -> bool {
        self.occupied && (self.perms_mask & MOUNT_NS_PERM_WRITE) != 0
    }

    /// Derive a synchronized namespace mount binding from an [`ActiveMount`] slot.
    pub(crate) const fn from_active(m: &ActiveMount, ns_version: u32) -> Self {
        if !m.occupied || m.draining {
            return Self::empty();
        }
        let write_bit = if matches!(m.mode, MountAccessMode::ReadWrite) {
            MOUNT_NS_PERM_WRITE
        } else {
            0
        };
        Self {
            occupied: true,
            mount_id: m.mount_id,
            volume_id: m.volume_ref.resource_id,
            volume_gen: m.volume_ref.generation,
            namespace_id: m.namespace_ref.resource_id,
            ns_version,
            session_id: m.session_id,
            perms_mask: MOUNT_NS_PERM_READ | write_bit,
            target_path: m.target_path,
            target_len: m.target_len,
        }
    }
}
