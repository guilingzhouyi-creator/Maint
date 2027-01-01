//! A/B boot slot selector with monotonic `min_security_version` anti-rollback and rescue fallback.

use os_abi::crypto::ct_eq;
use os_abi::error::KernelErrorCode;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootSlotId {
    SlotA = 0,
    SlotB = 1,
    Rescue = 2,
}

/// Sealed boot slot metadata verified against hardware/policy `min_security_version`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootSlotMeta {
    pub slot: BootSlotId,
    pub security_version: u32,
    pub kernel_sha256: [u8; 32],
    pub expected_sha256: [u8; 32],
    pub verified_signature: bool,
    pub boot_attempts_left: u8,
    pub marked_good: bool,
}

impl BootSlotMeta {
    #[must_use]
    pub fn is_bootable(&self, min_security_version: u32) -> bool {
        self.verified_signature
            && self.security_version >= min_security_version
            && (self.marked_good || self.boot_attempts_left > 0)
            && ct_eq(&self.kernel_sha256, &self.expected_sha256)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotSelection {
    pub chosen: BootSlotId,
    pub security_version: u32,
    pub fell_back: bool,
}

/// Select the highest-priority valid slot obeying `min_security_version` anti-rollback:
/// preferred slot -> alternate A/B slot -> read-only rescue slot -> fail-closed `InvalidPolicy`.
pub fn select_boot_slot(
    preferred: BootSlotId,
    slot_a: &BootSlotMeta,
    slot_b: &BootSlotMeta,
    rescue: &BootSlotMeta,
    min_security_version: u32,
) -> Result<SlotSelection, KernelErrorCode> {
    let order: [&BootSlotMeta; 3] = match preferred {
        BootSlotId::SlotA => [slot_a, slot_b, rescue],
        BootSlotId::SlotB => [slot_b, slot_a, rescue],
        BootSlotId::Rescue => [rescue, slot_a, slot_b],
    };
    for (idx, candidate) in order.iter().enumerate() {
        if candidate.is_bootable(min_security_version) {
            return Ok(SlotSelection {
                chosen: candidate.slot,
                security_version: candidate.security_version,
                fell_back: idx > 0,
            });
        }
    }
    Err(KernelErrorCode::InvalidPolicy)
}

/// Magic header for CRC32C-sealed A/B boot health commit records (`"GBH1"`).
pub const BOOT_HEALTH_RECORD_MAGIC: u32 = 0x3148_4247;
/// Default trial boot budget before an unconfirmed A/B slot falls back automatically.
pub const BOOT_DEFAULT_TRIAL_ATTEMPTS: u8 = 3;

/// Stateful A/B + Rescue boot-slot table with trial attempt accounting, monotonic anti-rollback
/// ratchet (`min_security_version`), and CRC32C-sealed health commit persistence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootSlotTable {
    pub preferred: BootSlotId,
    pub active: BootSlotId,
    pub min_security_version: u32,
    pub commit_epoch: u64,
    pub slots: [BootSlotMeta; 3],
}

impl BootSlotTable {
    #[must_use]
    pub const fn new(
        preferred: BootSlotId,
        slot_a: BootSlotMeta,
        slot_b: BootSlotMeta,
        rescue: BootSlotMeta,
        min_security_version: u32,
    ) -> Self {
        Self {
            preferred,
            active: preferred,
            min_security_version,
            commit_epoch: 1,
            slots: [slot_a, slot_b, rescue],
        }
    }

    #[must_use]
    pub const fn slot(&self, id: BootSlotId) -> &BootSlotMeta {
        &self.slots[id as usize]
    }

    /// Select the highest-priority bootable slot and consume one trial attempt if it is not yet
    /// confirmed healthy (`!marked_good`). Automatically falls back when attempts reach 0.
    pub fn begin_boot_attempt(&mut self) -> Result<SlotSelection, KernelErrorCode> {
        let sel = select_boot_slot(
            self.preferred,
            &self.slots[0],
            &self.slots[1],
            &self.slots[2],
            self.min_security_version,
        )?;
        self.active = sel.chosen;
        let meta = &mut self.slots[sel.chosen as usize];
        if !meta.marked_good && meta.boot_attempts_left > 0 {
            meta.boot_attempts_left -= 1;
        }
        Ok(sel)
    }

    /// Commit post-boot health for `slot`: marks it good, refreshes trial attempts, advances
    /// `commit_epoch`, updates `preferred`, and ratchets `min_security_version` monotonically.
    pub fn commit_boot_healthy(
        &mut self,
        slot: BootSlotId,
        new_min_security_version: u32,
    ) -> Result<u64, KernelErrorCode> {
        if new_min_security_version < self.min_security_version {
            return Err(KernelErrorCode::PolicyDowngradeDenied);
        }
        let meta = &mut self.slots[slot as usize];
        if !meta.verified_signature
            || meta.security_version < new_min_security_version
            || !ct_eq(&meta.kernel_sha256, &meta.expected_sha256)
        {
            return Err(KernelErrorCode::InvalidPolicy);
        }
        let next_epoch = self
            .commit_epoch
            .checked_add(1)
            .ok_or(KernelErrorCode::PolicyEpochOverflow)?;
        meta.marked_good = true;
        meta.boot_attempts_left = BOOT_DEFAULT_TRIAL_ATTEMPTS;
        self.min_security_version = new_min_security_version;
        if slot != BootSlotId::Rescue {
            self.preferred = slot;
        }
        self.active = slot;
        self.commit_epoch = next_epoch;
        Ok(self.commit_epoch)
    }

    /// Record an explicit post-handoff boot failure on `slot`: clears `marked_good` and zeroes
    /// remaining trial attempts so the next boot automatically rolls back to the alternate slot.
    pub fn mark_slot_failed(&mut self, slot: BootSlotId) -> Result<u64, KernelErrorCode> {
        let next_epoch = self
            .commit_epoch
            .checked_add(1)
            .ok_or(KernelErrorCode::PolicyEpochOverflow)?;
        let meta = &mut self.slots[slot as usize];
        meta.marked_good = false;
        meta.boot_attempts_left = 0;
        self.commit_epoch = next_epoch;
        Ok(self.commit_epoch)
    }

    /// Encode compact CRC32C-sealed 40-byte boot health summary for NVRAM / ESP persistence.
    #[must_use]
    pub fn encode_health_record(&self) -> [u8; 40] {
        let mut out = [0u8; 40];
        out[0..4].copy_from_slice(&BOOT_HEALTH_RECORD_MAGIC.to_le_bytes());
        out[4] = self.preferred as u8;
        out[5] = self.active as u8;
        out[6] = (u8::from(self.slots[0].marked_good))
            | (u8::from(self.slots[1].marked_good) << 1)
            | (u8::from(self.slots[2].marked_good) << 2);
        out[7] = 0;
        out[8..12].copy_from_slice(&self.min_security_version.to_le_bytes());
        out[12..20].copy_from_slice(&self.commit_epoch.to_le_bytes());
        out[20..24].copy_from_slice(&self.slots[0].security_version.to_le_bytes());
        out[24..28].copy_from_slice(&self.slots[1].security_version.to_le_bytes());
        out[28..32].copy_from_slice(&self.slots[2].security_version.to_le_bytes());
        out[32] = self.slots[0].boot_attempts_left;
        out[33] = self.slots[1].boot_attempts_left;
        out[34] = self.slots[2].boot_attempts_left;
        let crc = os_abi::codec::crc32c_abi(&out[..36]);
        out[36..40].copy_from_slice(&crc.to_le_bytes());
        out
    }

    /// Verify and apply a persisted 40-byte health record (rejects bad magic/CRC, reserved bits,
    /// epoch/SV rollback, per-slot SV mismatch, or promoting an unverified slot to `marked_good`).
    pub fn apply_sealed_health_record(&mut self, raw: &[u8; 40]) -> Result<(), KernelErrorCode> {
        let magic = os_abi::codec::read_u32_le(raw, 0);
        if magic != BOOT_HEALTH_RECORD_MAGIC || raw[7] != 0 || raw[35] != 0 {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if (raw[6] & !0x07) != 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let expected_crc = os_abi::codec::read_u32_le(raw, 36);
        if os_abi::codec::crc32c_abi(&raw[..36]) != expected_crc {
            return Err(KernelErrorCode::InvalidCrc);
        }
        let min_sv = os_abi::codec::read_u32_le(raw, 8);
        if min_sv < self.min_security_version {
            return Err(KernelErrorCode::PolicyDowngradeDenied);
        }
        let epoch = os_abi::codec::read_u64_le(raw, 12);
        if epoch == 0 || epoch < self.commit_epoch {
            return Err(KernelErrorCode::PolicyDowngradeDenied);
        }
        if epoch == u64::MAX {
            return Err(KernelErrorCode::PolicyEpochOverflow);
        }
        let pref = match raw[4] {
            0 => BootSlotId::SlotA,
            1 => BootSlotId::SlotB,
            2 => BootSlotId::Rescue,
            _ => return Err(KernelErrorCode::InvalidField),
        };
        let active = match raw[5] {
            0 => BootSlotId::SlotA,
            1 => BootSlotId::SlotB,
            2 => BootSlotId::Rescue,
            _ => return Err(KernelErrorCode::InvalidField),
        };
        // Validate per-slot sealed security_version & promotion eligibility BEFORE mutating `self`.
        for (i, slot_meta) in self.slots.iter().enumerate() {
            let sealed_sv = os_abi::codec::read_u32_le(raw, 20 + i * 4);
            if sealed_sv != slot_meta.security_version {
                return Err(KernelErrorCode::IdentityMismatch);
            }
            let wants_good = ((raw[6] >> i) & 1) != 0;
            if wants_good
                && (!slot_meta.verified_signature
                    || slot_meta.security_version < min_sv
                    || !ct_eq(&slot_meta.kernel_sha256, &slot_meta.expected_sha256))
            {
                return Err(KernelErrorCode::InvalidPolicy);
            }
        }
        self.preferred = pref;
        self.active = active;
        self.min_security_version = min_sv;
        self.commit_epoch = epoch;
        for i in 0..3 {
            self.slots[i].marked_good = ((raw[6] >> i) & 1) != 0;
            self.slots[i].boot_attempts_left = raw[32 + i];
        }
        Ok(())
    }
}
