//! Zero-heap, `#![no_std]`, `#![forbid(unsafe_code)]` signed A/B atomic upgrade state machine
//! with decoupled OS vs Terminal slot tracks, anti-downgrade epoch ratchet, and LKG rollback.

use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::ABI_VERSION;
use crate::crypto::ct_eq;
use crate::error::KernelErrorCode;
pub use crate::process::upgrade_manifest::{UpgradeKeyRing, UpgradeKeySlot};
use crate::process::version_upgrade::{
    AbTrackPhase, GATEOS_DEFAULT_TERMINAL_VERSION, GATEOS_OS_MAX_TERMINAL_MAJOR,
    GATEOS_OS_MIN_TERMINAL_VERSION, GATEOS_OS_VERSION, OS_CAPS_ALL_M18, OsVersionDesc,
    SemVerPacked, SignedUpgradeManifest, TERM_CAPS_ALL_M18, TerminalVersionDesc,
    UPGRADE_REQUIRED_HEALTH_MASK, UPGRADE_VAULT_MAGIC, UpgradeTargetKind, VersionCompatVerdict,
    negotiate_os_terminal_compat,
};

/// Default health-confirmation boot attempt budget before automatic LKG rollback.
pub const UPGRADE_DEFAULT_BOOT_BUDGET: u8 = 3;
/// Maximum persisted revoked signing `key_id` tombstones surviving cold reboots (`GUV1`).
pub const UPGRADE_REVOKED_KEY_CAP: usize = 8;
/// Encoded binary size of one [`AbSlotTrack`] inside a `GUV1` vault (`144 B`).
const TRACK_WIRE_BYTES: usize = 144;
/// Total encoded byte size of a `GUV1` vault (`16 B header + 2 * 144 B tracks + 32 B revoked + 4 B CRC = 340 B`).
pub const UPGRADE_VAULT_WIRE_BYTES: usize =
    16 + TRACK_WIRE_BYTES * 2 + UPGRADE_REVOKED_KEY_CAP * 4 + 4;

/// Outcome of `AbUpgradeFsm::on_boot_start` health-budget inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootCheckOutcome {
    HealthyIdle,
    BootAttemptArmed {
        active_slot: u8,
        remaining_attempts: u8,
    },
    AutoRolledBackToLkg {
        restored_slot: u8,
        restored_version: SemVerPacked,
        rollback_count: u32,
    },
}

/// Independent A/B slot state for ONE target track (`OsImage` OR `TerminalBundle`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbSlotTrack {
    pub active_slot: u8,
    pub lkg_slot: u8,
    pub staged_slot: u8,
    pub phase: u8,
    pub boot_attempts_left: u8,
    pub slot_versions: [SemVerPacked; 2],
    pub slot_security_epochs: [u32; 2],
    pub slot_digests: [[u8; 32]; 2],
    pub slot_min_peer: [SemVerPacked; 2],
    pub slot_max_peer_major: [u16; 2],
    pub slot_caps: [u64; 2],
    pub staged_idempotency_key: u64,
    pub commit_count: u32,
    pub lkg_rollback_count: u32,
}

impl AbSlotTrack {
    pub const ZERO: Self = Self {
        active_slot: 0,
        lkg_slot: 0,
        staged_slot: 0,
        phase: AbTrackPhase::Idle as u8,
        boot_attempts_left: 0,
        slot_versions: [SemVerPacked::ZERO; 2],
        slot_security_epochs: [0; 2],
        slot_digests: [[0; 32]; 2],
        slot_min_peer: [SemVerPacked::ZERO; 2],
        slot_max_peer_major: [0; 2],
        slot_caps: [0; 2],
        staged_idempotency_key: 0,
        commit_count: 0,
        lkg_rollback_count: 0,
    };

    #[must_use]
    pub const fn active_version(&self) -> SemVerPacked {
        self.slot_versions[(self.active_slot & 1) as usize]
    }

    #[must_use]
    pub const fn active_security_epoch(&self) -> u32 {
        self.slot_security_epochs[(self.active_slot & 1) as usize]
    }

    #[must_use]
    pub const fn inactive_slot(&self) -> u8 {
        (self.active_slot & 1) ^ 1
    }

    #[must_use]
    pub const fn track_phase(&self) -> AbTrackPhase {
        match self.phase {
            1 => AbTrackPhase::StagedVerified,
            2 => AbTrackPhase::PendingBootConfirm,
            3 => AbTrackPhase::RolledBackToLkg,
            _ => AbTrackPhase::Idle,
        }
    }

    fn encode_into(&self, dst: &mut [u8]) {
        dst[0] = self.active_slot & 1;
        dst[1] = self.lkg_slot & 1;
        dst[2] = self.staged_slot & 1;
        dst[3] = self.phase;
        dst[4] = self.boot_attempts_left;
        dst[5] = 0;
        let _ = write_bytes(dst, 6, &self.slot_max_peer_major[0].to_le_bytes());
        let _ = write_bytes(dst, 8, &self.slot_versions[0].to_u32().to_le_bytes());
        let _ = write_bytes(dst, 12, &self.slot_versions[1].to_u32().to_le_bytes());
        let _ = write_bytes(dst, 16, &self.slot_security_epochs[0].to_le_bytes());
        let _ = write_bytes(dst, 20, &self.slot_security_epochs[1].to_le_bytes());
        let _ = write_bytes(dst, 24, &self.slot_min_peer[0].to_u32().to_le_bytes());
        let _ = write_bytes(dst, 28, &self.slot_min_peer[1].to_u32().to_le_bytes());
        let _ = write_bytes(dst, 32, &self.commit_count.to_le_bytes());
        let _ = write_bytes(dst, 36, &self.lkg_rollback_count.to_le_bytes());
        let _ = write_bytes(dst, 40, &self.slot_caps[0].to_le_bytes());
        let _ = write_bytes(dst, 48, &self.slot_caps[1].to_le_bytes());
        let _ = write_bytes(dst, 56, &self.staged_idempotency_key.to_le_bytes());
        let _ = write_bytes(dst, 64, &self.slot_max_peer_major[1].to_le_bytes());
        let _ = write_bytes(dst, 66, &[0u8; 14]);
        let _ = write_bytes(dst, 80, &self.slot_digests[0]);
        let _ = write_bytes(dst, 112, &self.slot_digests[1]);
    }

    fn decode_from(src: &[u8]) -> Option<Self> {
        if src.len() < TRACK_WIRE_BYTES {
            return None;
        }
        let active_slot = src[0];
        let lkg_slot = src[1];
        let staged_slot = src[2];
        let phase = src[3];
        if active_slot > 1
            || lkg_slot > 1
            || staged_slot > 1
            || AbTrackPhase::from_u8(phase).is_none()
        {
            return None;
        }
        let mut d0 = [0u8; 32];
        let mut d1 = [0u8; 32];
        d0.copy_from_slice(&src[80..112]);
        d1.copy_from_slice(&src[112..144]);
        Some(Self {
            active_slot,
            lkg_slot,
            staged_slot,
            phase,
            boot_attempts_left: src[4],
            slot_versions: [
                SemVerPacked::from_u32(read_u32_le(src, 8)),
                SemVerPacked::from_u32(read_u32_le(src, 12)),
            ],
            slot_security_epochs: [read_u32_le(src, 16), read_u32_le(src, 20)],
            slot_digests: [d0, d1],
            slot_min_peer: [
                SemVerPacked::from_u32(read_u32_le(src, 24)),
                SemVerPacked::from_u32(read_u32_le(src, 28)),
            ],
            slot_max_peer_major: [read_u16_le(src, 6), read_u16_le(src, 64)],
            slot_caps: [read_u64_le(src, 40), read_u64_le(src, 48)],
            staged_idempotency_key: read_u64_le(src, 56),
            commit_count: read_u32_le(src, 32),
            lkg_rollback_count: read_u32_le(src, 36),
        })
    }
}

/// Decoupled OS + Terminal A/B atomic upgrade FSM with LKG rollback & `GUV1` vault codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbUpgradeFsm {
    pub initialized: bool,
    pub os_track: AbSlotTrack,
    pub terminal_track: AbSlotTrack,
    pub revoked_key_ids: [u32; UPGRADE_REVOKED_KEY_CAP],
    pub vault_generation: u64,
}

impl AbUpgradeFsm {
    /// All-zero `.bss` (`SHT_NOBITS`) sentinel (`0 B` ELF `.data`).
    pub const ZERO: Self = Self {
        initialized: false,
        os_track: AbSlotTrack::ZERO,
        terminal_track: AbSlotTrack::ZERO,
        revoked_key_ids: [0; UPGRADE_REVOKED_KEY_CAP],
        vault_generation: 0,
    };

    /// Initialize both decoupled tracks from compiled OS and Terminal release baselines.
    pub fn init_defaults(&mut self, os_ver: SemVerPacked, terminal_ver: SemVerPacked) {
        self.os_track = AbSlotTrack::ZERO;
        self.os_track.slot_versions[0] = os_ver;
        self.os_track.slot_security_epochs[0] = 1;
        self.os_track.slot_min_peer[0] = GATEOS_OS_MIN_TERMINAL_VERSION;
        self.os_track.slot_max_peer_major[0] = GATEOS_OS_MAX_TERMINAL_MAJOR;
        self.os_track.slot_caps[0] = OS_CAPS_ALL_M18;

        self.terminal_track = AbSlotTrack::ZERO;
        self.terminal_track.slot_versions[0] = terminal_ver;
        self.terminal_track.slot_security_epochs[0] = 1;
        self.terminal_track.slot_min_peer[0] = os_ver;
        self.terminal_track.slot_max_peer_major[0] = os_ver.major;
        self.terminal_track.slot_caps[0] = TERM_CAPS_ALL_M18;

        self.revoked_key_ids = [0; UPGRADE_REVOKED_KEY_CAP];
        self.vault_generation = 1;
        self.initialized = true;
    }

    /// Record a durable revoked signing `key_id` tombstone surviving cold reboots.
    pub fn record_revoked_key_id(&mut self, key_id: u32) -> Result<(), KernelErrorCode> {
        if key_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.revoked_key_ids.contains(&key_id) {
            return Ok(());
        }
        for slot in &mut self.revoked_key_ids {
            if *slot == 0 {
                *slot = key_id;
                self.vault_generation = self.vault_generation.saturating_add(1);
                return Ok(());
            }
        }
        Err(KernelErrorCode::QuotaExceeded)
    }

    #[must_use]
    pub fn is_key_revoked(&self, key_id: u32) -> bool {
        key_id != 0 && self.revoked_key_ids.contains(&key_id)
    }

    /// Replay persisted revoked key tombstones into an active [`UpgradeKeyRing`].
    pub fn sync_revocations_into<const KCAP: usize>(&self, keys: &mut UpgradeKeyRing<KCAP>) {
        for &id in &self.revoked_key_ids {
            if id != 0 {
                keys.mark_revoked_tombstone(id);
            }
        }
    }

    pub fn ensure_init(&mut self) {
        if !self.initialized {
            self.init_defaults(GATEOS_OS_VERSION, GATEOS_DEFAULT_TERMINAL_VERSION);
        }
    }

    #[must_use]
    pub fn track(&self, target: UpgradeTargetKind) -> &AbSlotTrack {
        match target {
            UpgradeTargetKind::OsImage => &self.os_track,
            UpgradeTargetKind::TerminalBundle => &self.terminal_track,
        }
    }

    fn track_mut(&mut self, target: UpgradeTargetKind) -> &mut AbSlotTrack {
        match target {
            UpgradeTargetKind::OsImage => &mut self.os_track,
            UpgradeTargetKind::TerminalBundle => &mut self.terminal_track,
        }
    }

    /// Build live sealed [`OsVersionDesc`] reflecting current OS A/B active slot state.
    #[must_use]
    pub fn live_os_desc(&self) -> OsVersionDesc {
        let idx = (self.os_track.active_slot & 1) as usize;
        let mut pfx = [0u8; 16];
        pfx.copy_from_slice(&self.os_track.slot_digests[idx][..16]);
        let ver = if self.os_track.slot_versions[idx].is_zero() {
            GATEOS_OS_VERSION
        } else {
            self.os_track.slot_versions[idx]
        };
        let min_term = if self.os_track.slot_min_peer[idx].is_zero() {
            GATEOS_OS_MIN_TERMINAL_VERSION
        } else {
            self.os_track.slot_min_peer[idx]
        };
        let max_maj = if self.os_track.slot_max_peer_major[idx] != 0 {
            self.os_track.slot_max_peer_major[idx]
        } else {
            GATEOS_OS_MAX_TERMINAL_MAJOR
        };
        OsVersionDesc::new_sealed(
            ver,
            min_term,
            max_maj,
            self.os_track.active_slot,
            self.os_track.lkg_slot,
            self.os_track.slot_security_epochs[idx].max(1),
            if self.os_track.slot_caps[idx] != 0 {
                self.os_track.slot_caps[idx]
            } else {
                OS_CAPS_ALL_M18
            },
            pfx,
        )
    }

    /// Build live sealed [`TerminalVersionDesc`] reflecting current Terminal A/B active slot state.
    #[must_use]
    pub fn live_terminal_desc(&self) -> TerminalVersionDesc {
        let idx = (self.terminal_track.active_slot & 1) as usize;
        let mut pfx = [0u8; 16];
        pfx.copy_from_slice(&self.terminal_track.slot_digests[idx][..16]);
        let ver = if self.terminal_track.slot_versions[idx].is_zero() {
            GATEOS_DEFAULT_TERMINAL_VERSION
        } else {
            self.terminal_track.slot_versions[idx]
        };
        let min_os = if self.terminal_track.slot_min_peer[idx].is_zero() {
            GATEOS_OS_VERSION
        } else {
            self.terminal_track.slot_min_peer[idx]
        };
        TerminalVersionDesc::new_sealed(
            ver,
            min_os,
            1,
            self.terminal_track.active_slot,
            self.terminal_track.lkg_slot,
            self.terminal_track.slot_security_epochs[idx].max(1),
            if self.terminal_track.slot_caps[idx] != 0 {
                self.terminal_track.slot_caps[idx]
            } else {
                TERM_CAPS_ALL_M18
            },
            TERM_CAPS_ALL_M18,
            pfx,
        )
    }

    /// Stage and cryptographically verify an A/B upgrade manifest for one decoupled track.
    ///
    /// Enforces:
    /// - Valid CRC32C + active non-revoked signing key + constant-time HMAC-SHA256 tag.
    /// - Exact `payload_sha256` match.
    /// - Strict monotonic anti-downgrade (`security_epoch >= active_security_epoch`).
    /// - Target slot MUST equal inactive slot (`1 - active_slot`), never overwriting active/LKG.
    /// - Peer compatibility verified via [`negotiate_os_terminal_compat`] (rejects `Incompatible`).
    pub fn stage_and_verify<const KCAP: usize>(
        &mut self,
        manifest: &SignedUpgradeManifest,
        observed_payload_sha256: &[u8; 32],
        keys: &UpgradeKeyRing<KCAP>,
    ) -> Result<VersionCompatVerdict, KernelErrorCode> {
        self.ensure_init();
        let target = UpgradeTargetKind::from_u8(manifest.target_kind)
            .ok_or(KernelErrorCode::InvalidField)?;
        if manifest.abi_version != ABI_VERSION || manifest.payload_bytes == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.is_key_revoked(manifest.key_id) {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let key = keys
            .lookup_active(manifest.key_id)
            .ok_or(KernelErrorCode::PermissionDenied)?;
        if !manifest.verify_with_key(key) {
            return Err(KernelErrorCode::InternalCorruption);
        }
        if !ct_eq(&manifest.payload_sha256, observed_payload_sha256) {
            return Err(KernelErrorCode::InternalCorruption);
        }
        // Reject staging while an unconfirmed boot is still in flight (must confirm or rollback first).
        let cur_phase = self.track(target).track_phase();
        if cur_phase == AbTrackPhase::PendingBootConfirm {
            return Err(KernelErrorCode::Busy);
        }
        let expected_slot = self.track(target).inactive_slot();
        if manifest.target_slot != expected_slot {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let active_epoch = self.track(target).active_security_epoch();
        if manifest.security_epoch < active_epoch {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        // Cross-check compatibility against the live peer track (OS <-> Terminal decoupled matrix).
        let mut pfx = [0u8; 16];
        pfx.copy_from_slice(&manifest.payload_sha256[..16]);
        let verdict = match target {
            UpgradeTargetKind::OsImage => {
                let candidate_os = OsVersionDesc::new_sealed(
                    manifest.version,
                    manifest.min_peer_ver,
                    manifest.max_peer_major,
                    expected_slot,
                    self.os_track.lkg_slot,
                    manifest.security_epoch,
                    if manifest.capabilities_mask != 0 {
                        manifest.capabilities_mask
                    } else {
                        OS_CAPS_ALL_M18
                    },
                    pfx,
                );
                negotiate_os_terminal_compat(&candidate_os, &self.live_terminal_desc())
            }
            UpgradeTargetKind::TerminalBundle => {
                let candidate_term = TerminalVersionDesc::new_sealed(
                    manifest.version,
                    manifest.min_peer_ver,
                    1,
                    expected_slot,
                    self.terminal_track.lkg_slot,
                    manifest.security_epoch,
                    if manifest.capabilities_mask != 0 {
                        manifest.capabilities_mask
                    } else {
                        TERM_CAPS_ALL_M18
                    },
                    TERM_CAPS_ALL_M18,
                    pfx,
                );
                negotiate_os_terminal_compat(&self.live_os_desc(), &candidate_term)
            }
        };
        if matches!(verdict, VersionCompatVerdict::Incompatible { .. }) {
            return Err(KernelErrorCode::Unsupported);
        }

        let tr = self.track_mut(target);
        let si = usize::from(expected_slot);
        tr.staged_slot = expected_slot;
        tr.slot_versions[si] = manifest.version;
        tr.slot_security_epochs[si] = manifest.security_epoch;
        tr.slot_digests[si] = manifest.payload_sha256;
        tr.slot_min_peer[si] = manifest.min_peer_ver;
        tr.slot_max_peer_major[si] = manifest.max_peer_major;
        tr.slot_caps[si] = if manifest.capabilities_mask != 0 {
            manifest.capabilities_mask
        } else if matches!(target, UpgradeTargetKind::OsImage) {
            OS_CAPS_ALL_M18
        } else {
            TERM_CAPS_ALL_M18
        };
        tr.phase = AbTrackPhase::StagedVerified as u8;
        self.vault_generation = self.vault_generation.saturating_add(1);
        Ok(verdict)
    }

    /// Atomically commit a verified staged slot into active boot target (T2 approval mandatory).
    pub fn commit_staged(
        &mut self,
        target: UpgradeTargetKind,
        t2_approved: bool,
        idempotency_key: u64,
        boot_budget: u8,
    ) -> Result<u8, KernelErrorCode> {
        self.ensure_init();
        if !t2_approved {
            return Err(KernelErrorCode::ApprovalRequired);
        }
        let tr = self.track_mut(target);
        if tr.track_phase() == AbTrackPhase::PendingBootConfirm
            && idempotency_key != 0
            && tr.staged_idempotency_key == idempotency_key
        {
            return Ok(tr.active_slot);
        }
        if tr.track_phase() != AbTrackPhase::StagedVerified {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let new_active = tr.staged_slot & 1;
        if new_active == (tr.active_slot & 1) {
            return Err(KernelErrorCode::InvalidRequest);
        }
        // Preserve current active slot as LKG until the new boot passes health confirmation.
        tr.lkg_slot = tr.active_slot & 1;
        tr.active_slot = new_active;
        tr.boot_attempts_left = boot_budget.clamp(1, 5);
        tr.staged_idempotency_key = idempotency_key;
        tr.phase = AbTrackPhase::PendingBootConfirm as u8;
        tr.commit_count = tr.commit_count.saturating_add(1);
        self.vault_generation = self.vault_generation.saturating_add(1);
        Ok(new_active)
    }

    /// Boot-time health-budget check: grants `boot_budget` full boot attempts (`boot_attempts_left > 0`
    /// decrements and boots active slot), and automatically rolls back to `lkg_slot` when an
    /// unconfirmed boot starts with `boot_attempts_left == 0` (exhausted).
    pub fn on_boot_start(&mut self, target: UpgradeTargetKind) -> BootCheckOutcome {
        self.ensure_init();
        let tr = self.track_mut(target);
        if tr.track_phase() != AbTrackPhase::PendingBootConfirm {
            return BootCheckOutcome::HealthyIdle;
        }
        if tr.boot_attempts_left > 0 {
            tr.boot_attempts_left -= 1;
            let active_slot = tr.active_slot;
            let remaining_attempts = tr.boot_attempts_left;
            self.vault_generation = self.vault_generation.saturating_add(1);
            return BootCheckOutcome::BootAttemptArmed {
                active_slot,
                remaining_attempts,
            };
        }
        // Exhausted boot confirmation budget -> automatic fail-safe LKG rollback!
        tr.boot_attempts_left = 0;
        tr.active_slot = tr.lkg_slot & 1;
        tr.phase = AbTrackPhase::RolledBackToLkg as u8;
        tr.lkg_rollback_count = tr.lkg_rollback_count.saturating_add(1);
        let restored_slot = tr.active_slot;
        let restored_version = tr.active_version();
        let rollback_count = tr.lkg_rollback_count;
        self.vault_generation = self.vault_generation.saturating_add(1);
        BootCheckOutcome::AutoRolledBackToLkg {
            restored_slot,
            restored_version,
            rollback_count,
        }
    }

    /// Confirm live boot health for a newly committed slot, promoting `lkg_slot = active_slot`.
    pub fn confirm_boot_health(
        &mut self,
        target: UpgradeTargetKind,
        health_mask: u32,
    ) -> Result<u8, KernelErrorCode> {
        self.ensure_init();
        if (health_mask & UPGRADE_REQUIRED_HEALTH_MASK) != UPGRADE_REQUIRED_HEALTH_MASK {
            return Err(KernelErrorCode::InvalidField);
        }
        let tr = self.track_mut(target);
        if tr.track_phase() != AbTrackPhase::PendingBootConfirm {
            return Err(KernelErrorCode::InvalidRequest);
        }
        tr.lkg_slot = tr.active_slot & 1;
        tr.boot_attempts_left = 0;
        tr.phase = AbTrackPhase::Idle as u8;
        let lkg = tr.lkg_slot;
        self.vault_generation = self.vault_generation.saturating_add(1);
        Ok(lkg)
    }

    /// Explicit operator T2-approved rollback to `lkg_slot` (rejects no-op when already idle on LKG).
    pub fn manual_rollback(
        &mut self,
        target: UpgradeTargetKind,
        t2_approved: bool,
    ) -> Result<u8, KernelErrorCode> {
        self.ensure_init();
        if !t2_approved {
            return Err(KernelErrorCode::ApprovalRequired);
        }
        let tr = self.track_mut(target);
        if tr.active_slot == tr.lkg_slot && tr.track_phase() == AbTrackPhase::Idle {
            return Err(KernelErrorCode::InvalidRequest);
        }
        tr.active_slot = tr.lkg_slot & 1;
        tr.boot_attempts_left = 0;
        tr.phase = AbTrackPhase::RolledBackToLkg as u8;
        tr.lkg_rollback_count = tr.lkg_rollback_count.saturating_add(1);
        let active = tr.active_slot;
        self.vault_generation = self.vault_generation.saturating_add(1);
        Ok(active)
    }

    /// Encode full decoupled A/B upgrade FSM + revoked key tombstones into a `GUV1` vault (`340 B`).
    pub fn encode_vault(&self, out: &mut [u8]) -> Result<usize, KernelErrorCode> {
        if out.len() < UPGRADE_VAULT_WIRE_BYTES {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        let _ = write_bytes(out, 0, &UPGRADE_VAULT_MAGIC.to_le_bytes());
        let _ = write_bytes(out, 4, &2u32.to_le_bytes());
        let _ = write_bytes(out, 8, &self.vault_generation.to_le_bytes());
        self.os_track
            .encode_into(&mut out[16..16 + TRACK_WIRE_BYTES]);
        self.terminal_track
            .encode_into(&mut out[16 + TRACK_WIRE_BYTES..16 + TRACK_WIRE_BYTES * 2]);
        let rev_base = 16 + TRACK_WIRE_BYTES * 2;
        for (i, &kid) in self.revoked_key_ids.iter().enumerate() {
            let _ = write_bytes(out, rev_base + i * 4, &kid.to_le_bytes());
        }
        let crc = crc32c_abi(&out[..UPGRADE_VAULT_WIRE_BYTES - 4]);
        let _ = write_bytes(out, UPGRADE_VAULT_WIRE_BYTES - 4, &crc.to_le_bytes());
        Ok(UPGRADE_VAULT_WIRE_BYTES)
    }

    /// Decode and CRC32C-verify a `GUV1` binary vault recovered from durable storage.
    pub fn decode_vault(&mut self, raw: &[u8]) -> Result<(), KernelErrorCode> {
        if raw.len() < UPGRADE_VAULT_WIRE_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        let slice = &raw[..UPGRADE_VAULT_WIRE_BYTES];
        let magic = read_u32_le(slice, 0);
        let ver = read_u32_le(slice, 4);
        let crc = read_u32_le(slice, UPGRADE_VAULT_WIRE_BYTES - 4);
        if magic != UPGRADE_VAULT_MAGIC || ver != 2 {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if crc32c_abi(&slice[..UPGRADE_VAULT_WIRE_BYTES - 4]) != crc {
            return Err(KernelErrorCode::InternalCorruption);
        }
        let os_tr = AbSlotTrack::decode_from(&slice[16..16 + TRACK_WIRE_BYTES])
            .ok_or(KernelErrorCode::InternalCorruption)?;
        let term_tr =
            AbSlotTrack::decode_from(&slice[16 + TRACK_WIRE_BYTES..16 + TRACK_WIRE_BYTES * 2])
                .ok_or(KernelErrorCode::InternalCorruption)?;
        let rev_base = 16 + TRACK_WIRE_BYTES * 2;
        let mut rev = [0u32; UPGRADE_REVOKED_KEY_CAP];
        for (i, slot) in rev.iter_mut().enumerate() {
            *slot = read_u32_le(slice, rev_base + i * 4);
        }
        self.os_track = os_tr;
        self.terminal_track = term_tr;
        self.revoked_key_ids = rev;
        self.vault_generation = read_u64_le(slice, 8);
        self.initialized = true;
        Ok(())
    }
}

#[doc(hidden)]
pub(crate) mod root_exports {
    pub use super::super::addressing::{DiagFrame, GlobalObjectRef};
    pub use super::super::arch_port::{
        ArchPort, ArchStub, AsidPoolId, BusRootScanPort, FrameId, InterruptCtrlPort, IommuDomainId,
        MonotonicClockKind, MonotonicTimerPort, PagePerms, VSpaceId,
    };
    pub use super::super::boot::{BootCNodeDesc, BootRingTable, MemoryMapEntry};
    pub use super::super::boot_handoff::{
        BOOT_NULL_PAGE_BYTES, ELF_PF_R, ELF_PF_W, ELF_PF_X, ElfSegmentDesc,
        UefiExitBootServicesMachine, UefiExitState, normalize_memory_map, validate_acpi_rsdp_v2,
        validate_acpi_sdt_table, validate_boot_info_with_memmap, validate_elf_wx_segments,
    };
    pub use super::super::boot_image_catalog::{
        ABI_BOOT_IMAGE_CATALOG_MAGIC, ABI_EXT_CATALOG_MAGIC, BOOT_IMAGE_CATALOG_CAP,
        BOOT_IMAGE_ID_COMPD, BOOT_IMAGE_ID_CONSOLE, BOOT_IMAGE_ID_DESKTOP, BOOT_IMAGE_ID_DEVMGRD,
        BOOT_IMAGE_ID_EXPLORER, BOOT_IMAGE_ID_FONTD, BOOT_IMAGE_ID_GPUDRV, BOOT_IMAGE_ID_INPUTDRV,
        BOOT_IMAGE_ID_LOGD, BOOT_IMAGE_ID_STORAGED, BootImageCatalog, BootImageEntry,
        EXT_CATALOG_ENTRY_STRIDE, EXT_CATALOG_HEADER_BYTES, EXT_CATALOG_MAX_PAGES,
        EXT_CATALOG_PAGE_CAP, EXT_CATALOG_PROTO_V1, EXT_CATALOG_SUPPORTED_REQ_CAPS,
        ExternalBootCatalogHeader,
    };
    pub use super::super::boot_info::{FirmwareAttest, HwTopologyDesc, KernelBootInfo};
    pub use super::super::cap_obj::{CapSlotDesc, rights_mask_allowed_for_kind};
    pub use super::super::clock_abi::{
        ABI_CLOCK_STATE_MAGIC, AuthoritativeClockSnapshot, AuthoritativeClockState,
        CLOCK_DEFAULT_FALLBACK_TSC_KHZ, CLOCK_FLAG_ANOMALY_FLAGGED,
        CLOCK_FLAG_MONOTONIC_CALIBRATED, CLOCK_FLAG_NET_CALIBRATED, CLOCK_FLAG_UTC_VALID,
        CLOCK_MAX_DRIFT_PPB, CLOCK_MAX_TZ_OFFSET_MINS, CLOCK_MIN_TZ_OFFSET_MINS, CivilDateTime,
        ClockSourceKind, SNTP_IPV4_UDP_FRAME_BYTES, SNTP_MINIMAL_PACKET_BYTES, SNTP_UDP_PORT,
        SntpMinimalPacket, SntpReplySample, SntpUdpEndpoint, SntpUdpFrame, TimeSyncTransportPort,
        TimezoneConfig, civil_to_unix_secs, parse_tz_offset_mins, unix_secs_to_civil,
    };
    pub use super::super::diag_site::{
        DiagSiteId, FocusSwitchReason, MenuSyncSource, PointerClickOutcome, TelemetryOriginId,
        UiHitTargetKind, pack_pointer_click_code, unpack_pointer_click_code,
    };
    pub use super::super::durable_receipt::{
        DURABLE_RECEIPT_BYTES, DURABLE_RECEIPT_MAGIC, DurableEffectReceipt,
        DurableEffectReceiptLedger, EFFECT_STATE_APPLIED, EFFECT_STATE_CANCELLED,
        EFFECT_STATE_COMMITTING, EFFECT_STATE_FAILED, EFFECT_STATE_READY, EFFECT_STATE_UNKNOWN,
        LOGD_MAX_UNFLUSHED_AUDIT, LogdAuditBoundary, RECEIPT_FLAG_FLUSHED, RECEIPT_FLAG_PERSISTED,
        RECEIPT_FLAG_RECONCILED, RECEIPT_VAULT_MAGIC, ReceiptUpsertOutcome,
    };
    pub use super::super::fast_status::{
        SESSION_FLAG_BOTTOM_BAR_VISIBLE, SESSION_FLAG_COMPACT_AGENT_OUTPUT,
        SESSION_FLAG_CONSOLE_FULLSCREEN, SESSION_FLAG_DESKTOP_ALIVE,
        SESSION_FLAG_DEV_PROFILE_ACTIVE, SESSION_FLAG_QUICK_MENU_OPEN, SessionModeKind,
    };
    pub use super::super::firmware_abi::{
        FW_SNAPSHOT_DEFAULT_MAX_NODES, FirmwareNodeDesc, FirmwareNodeKind, FirmwareTablePort,
        KernelFirmwareSnapshot,
    };
    pub use super::super::gos1::{
        GOS1_ABI_VERSION, GOS1_FLAG_ALL, GOS1_FLAG_DECODE_DROP_SEEN, GOS1_FLAG_RING_OVERWRITTEN,
        GOS1_FLAG_TRUSTED_TIME, GOS1_FLAG_TX_DROP_SEEN, GOS1_HEADER_BYTES, GOS1_MAGIC,
        GOS1_MAX_FRAME_BYTES, GOS1_MAX_PAYLOAD_BYTES, GOS1_PLANE_AUDIT, GOS1_PLANE_DATA,
        GOS1_PLANE_EXEC, GOS1_PLANE_MASK, GOS1_PLANE_RECEIPT, GOS1_TRAILER_BYTES, Gos1AuditReceipt,
        Gos1BootEpoch, Gos1DataChannel, Gos1DataFlow, Gos1DecodeErr, Gos1ExecEvent, Gos1Frame,
        Gos1Header, Gos1Kind, Gos1MemLedger, Gos1Payload, Gos1ScanStep, Gos1StageBatch,
        Gos1StageSample, Gos1SysHealth, encode_gos1_frame, encode_gos1_words, scan_next_gos1,
    };
    pub use super::super::mem_monitor::{
        KernelMemEventKind, KernelMemMonitorRing, KernelMemMonitorSummary, KernelMemSample,
        MEM_MONITOR_RING_SLOTS, PSI_EXP_10S, PSI_EXP_60S, PSI_EXP_300S, PSI_FIXED_ONE,
        classify_pressure_2048, psi_ewma_step_2048,
    };
    pub use super::super::op_dag::{
        DAG_VAULT_MAGIC, DIAG_DAG_VAULT_OBJ_ID, LifecycleFailureReason, OP_DAG_RING_DEFAULT_SLOTS,
        OpDagEdge, OpDagKind, OpDagNode, OpDagRing, decode_op_dag_vault, encode_op_dag_vault,
    };
    pub use super::super::page_grant::{PageGrantDesc, UntypedDesc};
    pub use super::super::proc_snapshot::{
        KernelProcessTableSnapshot, PROC_SNAPSHOT_MAX_ENTRIES, ProcessSnapshotEntry,
        ProcessSnapshotState, ProcessTableView,
    };
    pub use super::super::proc_snapshot_ext::{
        KernelProcessTableExtSlots, PROC_SNAPSHOT_EXT_ENTRIES, ProcessTableView16,
        read_consistent_into_16, write_slot_words_16,
    };
    pub use super::super::procmgr_abi::{
        DeviceAdmissionReq, DeviceAdmissionVerdict, DomainTeardownHookPort, HeartbeatFrame,
        KernelLoopTelemetry, ManagedUnitKind, ProcControlPort, ProcExitNotify, ProcSpawnRequest,
    };
    pub use super::super::pt_xray::{
        ABI_PT_XRAY_MAGIC, PageTableFaultSnapshot, VmaFaultVerdict, classify_pt_fault,
    };
    pub use super::super::rescue_diag::{
        RESCUE_DIAG_RING_SLOTS, RESCUE_ERR_PAYLOAD_BYTES, RESCUE_FLAG_QUARANTINED,
        RESCUE_FLAG_RECOVERABLE, RESCUE_FLAG_RESTARTED, RescueDiagClass, RescueDiagnosticRecord,
        RescueDiagnosticRing, RescueErrorPayload, RescueHintCode, RescueLayer,
    };
    pub use super::super::rescue_port::{
        RESCUE_FRAME_HEADER_BYTES, RESCUE_FRAME_TRAILER_BYTES, RESCUE_MAX_FRAME_BYTES,
        RESCUE_MAX_PAYLOAD_BYTES, RescueFrame, RescueOpcode, RescueTransportPort,
    };
    pub use super::super::runtime_telemetry::{
        KernelRuntimeTelemetry, KernelRuntimeTelemetrySnapshot, RT_ACPI_FLAG_DMAR,
        RT_ACPI_FLAG_FADT, RT_ACPI_FLAG_HPET, RT_ACPI_FLAG_MADT, RT_ACPI_FLAG_MCFG,
        RT_ACPI_FLAG_RSDP, RT_ACPI_FLAG_SRAT, RT_ACPI_FLAG_XSDT, RT_CPU_FLAG_HYBRID,
        RT_CPU_FLAG_INVPCID, RT_CPU_FLAG_PCID, RT_CPU_FLAG_SMAP, RT_CPU_FLAG_SMEP,
        RT_CPU_FLAG_WAITPKG,
    };
    pub use super::super::service_identity::{
        CanonicalUnitId, ServiceCluster, UNIT_HEALTH_DEGRADED, UNIT_HEALTH_LEAK_SUSPECT,
        UNIT_HEALTH_MASK, UNIT_HEALTH_READ_ONLY, UNIT_HEALTH_WRITER_ACTIVE,
    };
    pub use super::super::sys_config::{
        ABI_SYS_CONFIG_MAGIC, OSCFG_DEFAULT_AUTO_FOLD_LINES, OSCFG_DEFAULT_BAND_HEIGHT_PX,
        OSCFG_DEFAULT_COLD_ARCHIVE_BLOCKS, OSCFG_DEFAULT_MAX_RENDER_PAGES,
        OSCFG_DEFAULT_MAX_WINDOWS, OSCFG_DEFAULT_MEM_SAMPLE_TICKS, OSCFG_DEFAULT_RES_H,
        OSCFG_DEFAULT_RES_W, OSCFG_DEFAULT_VEIL_DIM_SHIFT, OSCFG_MAX_MEM_SAMPLE_TICKS,
        OSCFG_MAX_T2_TTL_SECS, OsSystemConfigBlob, PLATFORM_FLAG_DEFAULT,
        PLATFORM_FLAG_EXPOSE_DAMAGE_ATOMIC, PLATFORM_FLAG_STRICT_ZERO_ON_FREE, SYS_CONFIG_OBJ_ID,
    };
    pub use super::super::sys_log::{
        ABI_ANOMALY_LOG_MAGIC, AnomalyLogRecord, DualLogStats, DualTierSystemLog, NormalLogEntry,
    };
    pub use super::super::syscall_abi::{
        ClosedSyscallOp, KERN_SYS_AUDIT_ACK, KERN_SYS_AUDIT_DRAIN, KERN_SYS_BUDGET_DERIVE,
        KERN_SYS_CAP_ATTENUATE, KERN_SYS_CAP_INVOKE_BATCH, KERN_SYS_CAP_INVOKE_FAST,
        KERN_SYS_CAP_REVOKE, KERN_SYS_CLOCK_READ, KERN_SYS_DEVICE_INVENTORY_QUERY,
        KERN_SYS_DRIVER_DMA_CONTROL, KERN_SYS_DRIVER_GRANT_BIND, KERN_SYS_FIRMWARE_QUERY,
        KERN_SYS_IDL_CHANNEL_CALL, KERN_SYS_INPUT_QUEUE_OP, KERN_SYS_IRQ_ACK_WAIT, KERN_SYS_MAX_OP,
        KERN_SYS_MEM_COMMIT_OP, KERN_SYS_PREAUTH_BATCH_SUBMIT, KERN_SYS_PROC_LIFECYCLE_OP,
        KERN_SYS_RESCUE_PROBE, KERN_SYS_SERVICE_BIND_CHANNEL, KERN_SYS_SURFACE_COMMIT_OP,
        KERN_SYS_THREAD_SCHED_OP, KERN_SYS_TOPOLOGY_QUERY, KERN_SYS_USER_WAIT_NOTIFY,
        RingInteractionClass, SyscallFastFrame, pack_dirty_rect_u64, unpack_dirty_rect_u64,
    };
    pub use super::super::thread_abi::{
        SchedBand, TaskPlacementClass, ThreadSpawnDesc, ThreadState,
    };
    pub use super::super::topology::{
        CPU_CORE_FLAG_ALL, CPU_CORE_FLAG_HAS_HFI, CPU_CORE_FLAG_HAS_WAITPKG, CPU_CORE_FLAG_ONLINE,
        CoreTopologyTable, CpuCoreClass, CpuCoreDesc, FULL_CORE_CAPACITY_1024, MAX_LLC_CLUSTERS,
        MAX_NUMA_NODES, MAX_TOPOLOGY_CPUS,
    };
    pub use super::super::upgrade_fsm::{
        AbSlotTrack, AbUpgradeFsm, BootCheckOutcome, UPGRADE_DEFAULT_BOOT_BUDGET,
        UPGRADE_REVOKED_KEY_CAP, UPGRADE_VAULT_WIRE_BYTES, UpgradeKeyRing, UpgradeKeySlot,
    };
    pub use super::super::version_upgrade::{
        AbTrackPhase, EFFECT_RECEIPT_VAULT_OBJ_ID, GATEOS_DEFAULT_TERMINAL_VERSION,
        GATEOS_OS_MAX_TERMINAL_MAJOR, GATEOS_OS_MIN_TERMINAL_VERSION, GATEOS_OS_VERSION,
        OS_CAP_AB_UPGRADE, OS_CAP_DAEMON_PORTAL, OS_CAP_DECOUPLED_TERMINAL,
        OS_CAP_DURABLE_RECEIPTS, OS_CAP_GOS1_TELEMETRY, OS_CAP_SHADOW_SWAPCHAIN, OS_CAPS_ALL_M18,
        OS_VERSION_DESC_BYTES, OS_VERSION_DESC_MAGIC, OsVersionDesc, PROTO_CAP_A11Y_TREE,
        PROTO_CAP_DECOUPLED_UPGRADE, PROTO_CAP_SHARED_GLYPH_ATLAS, PROTO_CAP_STREAM_CHUNKS,
        PROTO_CAP_T2_APPROVAL_MODAL, PROTO_CAP_ZERO_PTY_RPC, PROTO_CAPS_ALL_M18, SemVerPacked,
        SignedUpgradeManifest, TERM_CAP_A11Y_TREE, TERM_CAP_DECOUPLED_UPGRADE,
        TERM_CAP_SHARED_GLYPH_ATLAS, TERM_CAP_STREAM_CHUNKS, TERM_CAP_T2_APPROVAL_MODAL,
        TERM_CAP_ZERO_PTY, TERM_CAPS_ALL_M18, TERMINAL_VERSION_DESC_BYTES,
        TERMINAL_VERSION_DESC_MAGIC, TerminalVersionDesc, UPGRADE_HEALTH_BIT_DAEMONS,
        UPGRADE_HEALTH_BIT_KERNEL, UPGRADE_HEALTH_BIT_SELFCHECK, UPGRADE_MANIFEST_BYTES,
        UPGRADE_MANIFEST_MAGIC, UPGRADE_REQUIRED_HEALTH_MASK, UPGRADE_SIG_DOMAIN,
        UPGRADE_STATE_VAULT_OBJ_ID, UPGRADE_VAULT_MAGIC, UpgradeCtlSubOp, UpgradeTargetKind,
        VersionCompatReason, VersionCompatVerdict, negotiate_os_terminal_compat,
    };
}
