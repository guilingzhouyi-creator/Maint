//! Option-B Ring 1 batch audit sealer (`MerkleFrontier` moved out of Ring 0 TCB).
//!
//! Collects drained `MacAuditEntry` batches from `SeqMacAuditRing`, builds an RFC 6962
//! SHA-256 Merkle frontier in Ring 1 using zero-clone incremental peak rollback deltas and
//! pluggable `DigestAccelPort` hardware acceleration (SHA-NI without arch coupling).

use os_abi::arch_port::ArchPort;
use os_abi::audit::MacAuditEntry;
use os_abi::crypto::{SHA256_EMPTY, ct_eq};
use os_abi::error::KernelErrorCode;
use os_abi::service_channel::{DigestAccelPort, SoftDigestAccel};

/// Fixed-memory RFC 6962 Merkle mountain frontier (O(log N) state, zero alloc).
#[derive(Debug, Clone)]
pub struct MerkleFrontier {
    peaks: [[u8; 32]; 32],
    count: u64,
}

impl Default for MerkleFrontier {
    fn default() -> Self {
        Self::new()
    }
}

/// Compact rollback delta recording ONLY the peak heights mutated during a staged batch
/// (avoids cloning the entire 1,032-byte `MerkleFrontier` on every batch).
pub(crate) struct FrontierDelta {
    saved_mask: u32,
    saved_peaks: [[u8; 32]; 32],
    prev_count: u64,
}

impl FrontierDelta {
    #[inline]
    pub(crate) fn begin(frontier: &MerkleFrontier) -> Self {
        Self {
            saved_mask: 0,
            saved_peaks: [[0u8; 32]; 32],
            prev_count: frontier.count,
        }
    }

    #[inline(always)]
    fn record_peak(&mut self, height: usize, old_val: [u8; 32]) {
        let bit = 1u32 << height;
        if (self.saved_mask & bit) == 0 {
            self.saved_mask |= bit;
            self.saved_peaks[height] = old_val;
        }
    }

    #[cold]
    pub(crate) fn rollback(self, frontier: &mut MerkleFrontier) {
        let mut mask = self.saved_mask;
        while mask != 0 {
            let h = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            frontier.peaks[h] = self.saved_peaks[h];
        }
        frontier.count = self.prev_count;
    }
}

impl MerkleFrontier {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            peaks: [[0u8; 32]; 32],
            count: 0,
        }
    }

    #[must_use]
    pub const fn size(&self) -> u64 {
        self.count
    }

    pub fn append_leaf(&mut self, leaf: [u8; 32]) -> Result<u64, KernelErrorCode> {
        self.append_leaf_with(&SoftDigestAccel, leaf, None)
    }

    pub(crate) fn append_leaf_with<D: DigestAccelPort>(
        &mut self,
        accel: &D,
        leaf: [u8; 32],
        delta: Option<&mut FrontierDelta>,
    ) -> Result<u64, KernelErrorCode> {
        if self.count == u64::MAX {
            return Err(KernelErrorCode::ReceiptSeqOverflow);
        }
        let mut cur = leaf;
        let mut idx = self.count;
        let mut h = 0usize;
        while (idx & 1) == 1 && h < 32 {
            cur = accel.sha256_rfc6962_node(&self.peaks[h], &cur);
            idx >>= 1;
            h += 1;
        }
        if h >= 32 {
            return Err(KernelErrorCode::ReceiptSeqOverflow);
        }
        if let Some(d) = delta {
            d.record_peak(h, self.peaks[h]);
        }
        self.peaks[h] = cur;
        self.count += 1;
        Ok(self.count)
    }

    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        self.root_with(&SoftDigestAccel)
    }

    #[must_use]
    pub fn root_with<D: DigestAccelPort>(&self, accel: &D) -> [u8; 32] {
        let mut rem = self.count & u64::from(u32::MAX);
        if rem == 0 {
            return SHA256_EMPTY;
        }
        let h0 = rem.trailing_zeros() as usize;
        rem &= rem - 1;
        let mut acc = self.peaks[h0];
        while rem != 0 {
            let h = rem.trailing_zeros() as usize;
            rem &= rem - 1;
            acc = accel.sha256_rfc6962_node(&self.peaks[h], &acc);
        }
        acc
    }
}

/// Canonical 96-byte audit leaf encoding (`serialize_mac_input(80B) || mac(16B)`).
#[inline]
#[must_use]
pub fn encode_audit_leaf_96(entry: &MacAuditEntry) -> [u8; 96] {
    let mut raw = [0u8; 96];
    raw[..80].copy_from_slice(&entry.serialize_mac_input());
    raw[80..96].copy_from_slice(&entry.mac);
    raw
}

/// Pre-validate monotonic sequence and `prev_mac -> mac` link continuity over a Ring 0 MAC batch.
pub fn validate_mac_batch_continuity(
    has_prev: bool,
    last_seq: u64,
    last_mac: [u8; 16],
    entries: &[MacAuditEntry],
) -> Result<(), KernelErrorCode> {
    if entries.is_empty() {
        return Ok(());
    }
    let mut expected_seq = if has_prev {
        last_seq
            .checked_add(1)
            .ok_or(KernelErrorCode::ReceiptSeqOverflow)?
    } else {
        entries[0].seq
    };
    if expected_seq == 0 {
        return Err(KernelErrorCode::InvalidField);
    }
    let mut expected_prev = if has_prev {
        last_mac
    } else {
        entries[0].prev_mac
    };
    for entry in entries {
        if entry.seq != expected_seq || !ct_eq(&entry.prev_mac, &expected_prev) {
            return Err(KernelErrorCode::InternalCorruption);
        }
        expected_prev = entry.mac;
        expected_seq = expected_seq
            .checked_add(1)
            .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
    }
    Ok(())
}

/// Compute canonical RFC 6962 leaf digest (`0x00 || MacAuditEntry (96B)`) using software SHA-256.
#[must_use]
pub fn compute_audit_leaf(entry: &MacAuditEntry) -> [u8; 32] {
    compute_audit_leaf_with(&SoftDigestAccel, entry)
}

/// Compute canonical RFC 6962 leaf digest via pluggable `DigestAccelPort` (SHA-NI or software).
#[inline]
#[must_use]
pub fn compute_audit_leaf_with<D: DigestAccelPort>(accel: &D, entry: &MacAuditEntry) -> [u8; 32] {
    let raw = encode_audit_leaf_96(entry);
    accel.sha256_rfc6962_leaf_96(&raw)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditSealSummary {
    pub sealed_count: u64,
    pub last_seq: u64,
    pub merkle_root: [u8; 32],
    pub extended_hw_root: bool,
}

/// Stateful Ring 1 batch verifier and RFC 6962 Merkle sealer for Ring 0 MAC batches.
#[derive(Debug, Clone, Default)]
pub struct AuditBatchSealer {
    frontier: MerkleFrontier,
    last_sealed_seq: u64,
    last_sealed_mac: [u8; 16],
    has_sealed: bool,
}

impl AuditBatchSealer {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            frontier: MerkleFrontier::new(),
            last_sealed_seq: 0,
            last_sealed_mac: [0u8; 16],
            has_sealed: false,
        }
    }

    #[must_use]
    pub fn merkle_root(&self) -> [u8; 32] {
        self.frontier.root()
    }

    #[must_use]
    pub const fn merkle_size(&self) -> u64 {
        self.frontier.size()
    }

    #[must_use]
    pub const fn last_sealed_seq(&self) -> u64 {
        self.last_sealed_seq
    }

    /// Transactionally seal a borrowed batch of `MacAuditEntry` records using software SHA-256.
    pub fn seal_batch<P: ArchPort>(
        &mut self,
        entries: &[MacAuditEntry],
        arch: Option<&mut P>,
    ) -> Result<AuditSealSummary, KernelErrorCode> {
        self.seal_batch_with_accel(entries, arch, &SoftDigestAccel)
    }

    /// Zero-clone transactional batch sealing with pluggable `DigestAccelPort` (SHA-NI hook).
    ///
    /// Pre-validates sequence monotonicity and `prev_mac -> mac` continuity before mutating any
    /// frontier peak, records only touched peaks in a sparse rollback delta, and restores exact
    /// pre-call state if `ArchPort::audit_root_extend` fails.
    pub fn seal_batch_with_accel<P: ArchPort, D: DigestAccelPort>(
        &mut self,
        entries: &[MacAuditEntry],
        arch: Option<&mut P>,
        accel: &D,
    ) -> Result<AuditSealSummary, KernelErrorCode> {
        if entries.is_empty() {
            return Ok(AuditSealSummary {
                sealed_count: self.frontier.size(),
                last_seq: self.last_sealed_seq,
                merkle_root: self.frontier.root_with(accel),
                extended_hw_root: false,
            });
        }
        let total_after = self
            .frontier
            .size()
            .checked_add(entries.len() as u64)
            .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
        if total_after > u64::from(u32::MAX) {
            return Err(KernelErrorCode::ReceiptSeqOverflow);
        }
        // Pass 0 (zero-mutation pre-validation): verify seq & MAC chain before touching any peak.
        validate_mac_batch_continuity(
            self.has_sealed,
            self.last_sealed_seq,
            self.last_sealed_mac,
            entries,
        )?;

        // Pass 1: total_after <= u32::MAX guarantees every append_leaf_with succeeds; allocate the
        // 1 KiB rollback delta ONLY when an `ArchPort` hardware root extension can fail.
        let mut extended_hw_root = false;
        let root = if let Some(arch_port) = arch {
            let mut delta = FrontierDelta::begin(&self.frontier);
            for entry in entries {
                let leaf = compute_audit_leaf_with(accel, entry);
                if let Err(err) = self
                    .frontier
                    .append_leaf_with(accel, leaf, Some(&mut delta))
                {
                    delta.rollback(&mut self.frontier);
                    return Err(err);
                }
            }
            let r = self.frontier.root_with(accel);
            if arch_port.audit_root_extend(&r).is_err() {
                delta.rollback(&mut self.frontier);
                return Err(KernelErrorCode::InternalCorruption);
            }
            extended_hw_root = true;
            r
        } else {
            for entry in entries {
                let leaf = compute_audit_leaf_with(accel, entry);
                self.frontier.append_leaf_with(accel, leaf, None)?;
            }
            self.frontier.root_with(accel)
        };
        if let Some(last) = entries.last() {
            self.last_sealed_seq = last.seq;
            self.last_sealed_mac = last.mac;
            self.has_sealed = true;
        }
        Ok(AuditSealSummary {
            sealed_count: self.frontier.size(),
            last_seq: self.last_sealed_seq,
            merkle_root: root,
            extended_hw_root,
        })
    }
}

// ── Consolidated Submodule: `dev_policy` ─────────────────────────────────────
/// Declarative Ring 1 Governance Device Policy Admission (`DevicePolicyAdmission`, `#![no_std]`,
/// `#![forbid(unsafe_code)]`) implementing `os_abi::device_abi::DeviceAdmissionPort`.
///
/// Enforces fail-closed policy evaluation over open `BusKind` / `DriverClassId`, required ACS
/// isolation, per-class DMA/VRAM byte ceilings, PASID authorization, and signed image hash allowlist.
pub mod dev_policy {
    use os_abi::constants::{
        ABI_MAX_PASID, SVC_DENY_REASON_ACS_REQUIRED, SVC_DENY_REASON_DMA_BUDGET_EXCEEDED,
        SVC_DENY_REASON_IMAGE_HASH_DENIED, SVC_DENY_REASON_NO_POLICY_RULE, SVC_DENY_REASON_NONE,
        SVC_DENY_REASON_PASID_DENIED, SVC_DENY_REASON_STALE_POLICY_EPOCH,
        SVC_DEV_FLAG_ACS_ISOLATED,
    };
    use os_abi::device_abi::{BusKind, DeviceAdmissionPort, DriverClassId};
    use os_abi::error::KernelErrorCode;
    use os_abi::procmgr_abi::{DeviceAdmissionReq, DeviceAdmissionVerdict};

    /// Deterministic rejection reason codes sourced directly from `os_abi::constants::device`.
    pub const DENY_REASON_NONE: u8 = SVC_DENY_REASON_NONE;
    pub const DENY_REASON_NO_POLICY_RULE: u8 = SVC_DENY_REASON_NO_POLICY_RULE;
    pub const DENY_REASON_ACS_REQUIRED: u8 = SVC_DENY_REASON_ACS_REQUIRED;
    pub const DENY_REASON_DMA_BUDGET_EXCEEDED: u8 = SVC_DENY_REASON_DMA_BUDGET_EXCEEDED;
    pub const DENY_REASON_PASID_DENIED: u8 = SVC_DENY_REASON_PASID_DENIED;
    pub const DENY_REASON_IMAGE_HASH_DENIED: u8 = SVC_DENY_REASON_IMAGE_HASH_DENIED;
    pub const DENY_REASON_STALE_POLICY_EPOCH: u8 = SVC_DENY_REASON_STALE_POLICY_EPOCH;

    /// Least-privilege default admission policy template for non-TCB firmware/platform drivers
    /// (`BusKind::FIRMWARE_TABLE`, `DriverClassId::FIRMWARE_PLATFORM`, 0 MiB DMA, no PASID).
    #[must_use]
    pub const fn default_fw_platform_policy_rule(
        required_image_hash_prefix: u64,
    ) -> DeviceClassPolicyRule {
        DeviceClassPolicyRule {
            active: true,
            bus_kind: BusKind::FIRMWARE_TABLE,
            class_id: DriverClassId::FIRMWARE_PLATFORM,
            require_acs: false,
            allow_dma: false,
            allow_pasid: false,
            max_dma_mb: 0,
            required_image_hash_prefix,
        }
    }

    /// Declarative per-class device admission rule (data-driven, zero hardcoded vendor logic).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DeviceClassPolicyRule {
        pub active: bool,
        pub bus_kind: BusKind,
        pub class_id: DriverClassId,
        pub require_acs: bool,
        pub allow_dma: bool,
        pub allow_pasid: bool,
        pub max_dma_mb: u16,
        /// If non-zero, requires exact match against `DeviceAdmissionReq::driver_image_hash_prefix`.
        pub required_image_hash_prefix: u64,
    }

    impl DeviceClassPolicyRule {
        const fn empty() -> Self {
            Self {
                active: false,
                bus_kind: BusKind(0),
                class_id: DriverClassId(0),
                require_acs: true,
                allow_dma: false,
                allow_pasid: false,
                max_dma_mb: 0,
                required_image_hash_prefix: 0,
            }
        }
    }

    /// Fail-closed Ring 1 governance device admission evaluator (`1 <= RULES <= 32`, 0 heap).
    #[derive(Debug, Clone)]
    pub struct DevicePolicyAdmission<const RULES: usize = 32> {
        policy_epoch: u64,
        next_audit_seq: u32,
        rules: [DeviceClassPolicyRule; RULES],
        rule_count: usize,
        admitted_count: u64,
        denied_count: u64,
    }

    impl<const RULES: usize> DevicePolicyAdmission<RULES> {
        #[must_use]
        pub const fn new(policy_epoch: u64) -> Self {
            Self {
                policy_epoch: if policy_epoch == 0 { 1 } else { policy_epoch },
                next_audit_seq: 1,
                rules: [const { DeviceClassPolicyRule::empty() }; RULES],
                rule_count: 0,
                admitted_count: 0,
                denied_count: 0,
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn policy_epoch(&self) -> u64 {
            self.policy_epoch
        }

        #[inline(always)]
        #[must_use]
        pub const fn admitted_count(&self) -> u64 {
            self.admitted_count
        }

        #[inline(always)]
        #[must_use]
        pub const fn denied_count(&self) -> u64 {
            self.denied_count
        }

        /// Monotonically advance policy epoch (strictly anti-downgrade).
        pub fn advance_policy_epoch(&mut self, next_epoch: u64) -> Result<(), KernelErrorCode> {
            if next_epoch <= self.policy_epoch {
                return Err(KernelErrorCode::PolicyDowngradeDenied);
            }
            self.policy_epoch = next_epoch;
            Ok(())
        }

        /// Install a declarative class policy rule (zero hardcoded driver types).
        pub fn add_rule(
            &mut self,
            mut rule: DeviceClassPolicyRule,
        ) -> Result<usize, KernelErrorCode> {
            if !rule.class_id.is_valid() {
                return Err(KernelErrorCode::InvalidField);
            }
            if rule.allow_dma {
                if rule.max_dma_mb == 0 {
                    return Err(KernelErrorCode::InvalidField);
                }
            } else if rule.max_dma_mb != 0 || rule.allow_pasid {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.rule_count >= RULES {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            rule.active = true;
            let idx = self.rule_count;
            self.rules[idx] = rule;
            self.rule_count += 1;
            Ok(idx)
        }

        fn make_verdict(
            &mut self,
            device_uid: u32,
            admitted: bool,
            deny_reason: u8,
            approved_dma_mb: u16,
            approved_pasid: bool,
        ) -> DeviceAdmissionVerdict {
            let seq = self.next_audit_seq;
            self.next_audit_seq = self.next_audit_seq.saturating_add(1);
            if admitted {
                self.admitted_count = self.admitted_count.saturating_add(1);
            } else {
                self.denied_count = self.denied_count.saturating_add(1);
            }
            DeviceAdmissionVerdict {
                device_uid,
                admitted: u8::from(admitted),
                deny_reason,
                policy_epoch: self.policy_epoch,
                approved_dma_mb,
                approved_pasid_flag: u8::from(approved_pasid),
                audit_seq: seq,
                ..DeviceAdmissionVerdict::default()
            }
            .seal()
        }
    }

    impl<const RULES: usize> DeviceAdmissionPort for DevicePolicyAdmission<RULES> {
        fn evaluate_device_admission(
            &mut self,
            req: &DeviceAdmissionReq,
        ) -> Result<DeviceAdmissionVerdict, KernelErrorCode> {
            req.validate()?;
            if req.policy_epoch < self.policy_epoch {
                return Ok(self.make_verdict(
                    req.device_uid,
                    false,
                    DENY_REASON_STALE_POLICY_EPOCH,
                    0,
                    false,
                ));
            }
            let mut matched: Option<DeviceClassPolicyRule> = None;
            let mut i = 0usize;
            while i < self.rule_count {
                let r = self.rules[i];
                if r.active
                    && r.class_id.0 == req.class_id
                    && (r.bus_kind.0 == 0 || r.bus_kind.0 == req.bus_kind)
                {
                    matched = Some(r);
                    break;
                }
                i += 1;
            }
            let Some(rule) = matched else {
                return Ok(self.make_verdict(
                    req.device_uid,
                    false,
                    DENY_REASON_NO_POLICY_RULE,
                    0,
                    false,
                ));
            };
            if rule.require_acs && (req.dev_flags & SVC_DEV_FLAG_ACS_ISOLATED) == 0 {
                return Ok(self.make_verdict(
                    req.device_uid,
                    false,
                    DENY_REASON_ACS_REQUIRED,
                    0,
                    false,
                ));
            }
            if rule.required_image_hash_prefix != 0
                && req.driver_image_hash_prefix != rule.required_image_hash_prefix
            {
                return Ok(self.make_verdict(
                    req.device_uid,
                    false,
                    DENY_REASON_IMAGE_HASH_DENIED,
                    0,
                    false,
                ));
            }
            let max_dma_bytes = if rule.allow_dma {
                u64::from(rule.max_dma_mb).saturating_mul(1024 * 1024)
            } else {
                0
            };
            if req.requested_dma_bytes > max_dma_bytes {
                return Ok(self.make_verdict(
                    req.device_uid,
                    false,
                    DENY_REASON_DMA_BUDGET_EXCEEDED,
                    0,
                    false,
                ));
            }
            let wants_pasid = req.requested_pasid != 0;
            if wants_pasid && (!rule.allow_pasid || req.requested_pasid > ABI_MAX_PASID) {
                return Ok(self.make_verdict(
                    req.device_uid,
                    false,
                    DENY_REASON_PASID_DENIED,
                    0,
                    false,
                ));
            }
            Ok(self.make_verdict(
                req.device_uid,
                true,
                DENY_REASON_NONE,
                rule.max_dma_mb,
                wants_pasid && rule.allow_pasid,
            ))
        }
    }
}

// ── Consolidated Submodule: `audit_merkle` ─────────────────────────────────────
/// Zero-alloc Ring 1 CPL3 RFC 6962 Merkle audit bridge enforcing the 7-step
/// durable-commit-before-ACK protocol (C2), composed directly over `audit_seal::MerkleFrontier`.
///
/// Ring 0 never executes SHA-256 Merkle tree updates; it emits single-pass SipHash-128 chained
/// `MacAuditEntry` batches that this Ring 1 service validates, stages via sparse `FrontierDelta`,
/// persists durably via `DurableAuditSinkPort`, and only THEN acknowledges.
pub mod audit_merkle {
    use os_abi::audit::MacAuditEntry;
    use os_abi::error::KernelErrorCode;
    use os_abi::service_channel::SoftDigestAccel;

    use crate::audit_seal::{
        FrontierDelta, MerkleFrontier, compute_audit_leaf_with, validate_mac_batch_continuity,
    };

    /// Durable storage sink implemented by `os-svc-storage` (or test double).
    /// Must flush/fsync the batch and Merkle head before returning `Ok(())`.
    pub trait DurableAuditSinkPort {
        fn commit_durable_batch(
            &mut self,
            boot_generation: u64,
            stream_id: u32,
            batch_id: u64,
            entries: &[MacAuditEntry],
            merkle_root: &[u8; 32],
        ) -> Result<(), KernelErrorCode>;
    }

    /// Receipt emitted strictly AFTER durable commit + Merkle commit, authorizing Ring 0 ACK.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AuditAckReceipt {
        pub boot_generation: u64,
        pub stream_id: u32,
        pub batch_id: u64,
        pub first_seq: u64,
        pub last_seq: u64,
        pub tree_size: u64,
        pub merkle_root: [u8; 32],
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum AuditCommitOutcome {
        Committed(AuditAckReceipt),
        DuplicateAck(AuditAckReceipt),
    }

    /// Stateful CPL3 Ring 1 Merkle audit bridge with durable-before-ACK idempotency (zero heap).
    #[derive(Debug, Clone)]
    pub struct Ring1AuditMerkleBridge {
        boot_generation: u64,
        stream_id: u32,
        frontier: MerkleFrontier,
        last_committed_seq: u64,
        last_committed_mac: [u8; 16],
        last_receipt: Option<AuditAckReceipt>,
    }

    impl Ring1AuditMerkleBridge {
        #[must_use]
        pub const fn new(boot_generation: u64, stream_id: u32) -> Self {
            Self {
                boot_generation: if boot_generation == 0 {
                    1
                } else {
                    boot_generation
                },
                stream_id: if stream_id == 0 { 1 } else { stream_id },
                frontier: MerkleFrontier::new(),
                last_committed_seq: 0,
                last_committed_mac: [0u8; 16],
                last_receipt: None,
            }
        }

        #[must_use]
        pub fn merkle_root(&self) -> [u8; 32] {
            self.frontier.root()
        }

        #[must_use]
        pub const fn tree_size(&self) -> u64 {
            self.frontier.size()
        }

        #[must_use]
        pub const fn last_committed_seq(&self) -> u64 {
            self.last_committed_seq
        }

        /// Execute the 7-step durable commit protocol with zero-clone sparse rollback on sink failure.
        pub fn ingest_and_commit_batch<S: DurableAuditSinkPort>(
            &mut self,
            boot_generation: u64,
            stream_id: u32,
            batch_id: u64,
            entries: &[MacAuditEntry],
            sink: &mut S,
            verify_keyed_mac: impl FnOnce(&[MacAuditEntry]) -> bool,
        ) -> Result<AuditCommitOutcome, KernelErrorCode> {
            if entries.is_empty() || batch_id == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            if boot_generation != self.boot_generation || stream_id != self.stream_id {
                return Err(KernelErrorCode::IdentityMismatch);
            }
            let first_seq = entries[0].seq;
            let last_seq = entries[entries.len() - 1].seq;
            if first_seq == 0 || last_seq < first_seq {
                return Err(KernelErrorCode::InvalidField);
            }
            // Step 1b: idempotent duplicate batch replay (after crash between durable commit and Ring 0 ACK).
            if let Some(prev) = self.last_receipt
                && last_seq <= self.last_committed_seq
            {
                if prev.batch_id == batch_id
                    && prev.first_seq == first_seq
                    && prev.last_seq == last_seq
                {
                    return Ok(AuditCommitOutcome::DuplicateAck(prev));
                }
                return Err(KernelErrorCode::InvalidRequest);
            }
            // Step 2: strict continuity from last committed watermark (shared validator).
            if self.last_committed_seq != 0 {
                let expected_first = self
                    .last_committed_seq
                    .checked_add(1)
                    .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
                if first_seq != expected_first {
                    return Err(KernelErrorCode::InvalidRequest);
                }
            }
            validate_mac_batch_continuity(
                self.last_committed_seq != 0,
                self.last_committed_seq,
                self.last_committed_mac,
                entries,
            )?;
            // Step 3: keyed batch MAC proof verification.
            if !verify_keyed_mac(entries) {
                return Err(KernelErrorCode::InternalCorruption);
            }
            // Step 4: stage RFC 6962 leaves with sparse peak delta (atomic rollback on sink failure).
            let mut delta = FrontierDelta::begin(&self.frontier);
            for entry in entries {
                let leaf = compute_audit_leaf_with(&SoftDigestAccel, entry);
                if let Err(err) =
                    self.frontier
                        .append_leaf_with(&SoftDigestAccel, leaf, Some(&mut delta))
                {
                    delta.rollback(&mut self.frontier);
                    return Err(err);
                }
            }
            let new_root = self.frontier.root();
            // Step 5: durable storage commit MUST succeed before committing watermark or issuing ACK.
            if let Err(err) =
                sink.commit_durable_batch(boot_generation, stream_id, batch_id, entries, &new_root)
            {
                delta.rollback(&mut self.frontier);
                return Err(err);
            }
            // Step 6 & 7: commit watermark and return ACK receipt.
            self.last_committed_seq = last_seq;
            self.last_committed_mac = entries[entries.len() - 1].mac;
            let receipt = AuditAckReceipt {
                boot_generation,
                stream_id,
                batch_id,
                first_seq,
                last_seq,
                tree_size: self.frontier.size(),
                merkle_root: new_root,
            };
            self.last_receipt = Some(receipt);
            Ok(AuditCommitOutcome::Committed(receipt))
        }
    }
}
