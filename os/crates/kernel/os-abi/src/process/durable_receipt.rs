//! Durable Cross-Reboot Idempotent `EffectReceipt` Ledger (`#![no_std]`, `#![forbid(unsafe_code)]`,
//! `0` heap, `0 B` `.data`).
//!
//! Enforces `TRACE_AND_RECOVERY.md` §2–§3:
//! - Effect owners persist `(create_key, instance_id, effect_key, plan_digest, commit_version, state)`
//!   durably in `STORAGED.ELF` (`EFFECT_RECEIPT_VAULT_OBJ_ID = 0x0001_0031`).
//! - `Applied` is strictly absorbing across cold reboots: retrying the same 4-tuple returns
//!   `AlreadyApplied(existing)` rather than re-executing the mutation.
//! - Reusing `create_key` with any mismatched `(instance_id, effect_key, plan_digest)` fails closed.
//! - `Unknown` receipts reject blind retry (`Busy`) and settle ONLY via explicit reconciliation.

use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::daemon_portal::{
    LOGD_FLAG_AUDIT_CRITICAL, LOGD_FLAG_CAP_EXPORT, LOGD_FLAG_CAP_READ, LOGD_FLAG_EMERGENCY_REVOKE,
};
use crate::error::KernelErrorCode;

/// Maximum unflushed audit-critical records permitted before `LOGD` backpressure fails closed.
pub const LOGD_MAX_UNFLUSHED_AUDIT: u32 = 16;

/// Magic identifying one 64-byte CRC32C-sealed `DurableEffectReceipt` (`"GER1"`).
pub const DURABLE_RECEIPT_MAGIC: u32 = u32::from_le_bytes(*b"GER1");
/// Magic identifying a serialized `DurableEffectReceiptLedger` vault (`"GRV1"`).
pub const RECEIPT_VAULT_MAGIC: u32 = u32::from_le_bytes(*b"GRV1");
/// Exact wire size of one `DurableEffectReceipt` (`64 B`, zero padding).
pub const DURABLE_RECEIPT_BYTES: usize = 64;
/// Vault header (`16 B`) + trailer (`4 B`).
pub const RECEIPT_VAULT_OVERHEAD_BYTES: usize = 20;

/// Canonical state codes matching `os_svc_bus::EffectReceiptState` 1:1.
pub const EFFECT_STATE_READY: u8 = 0;
pub const EFFECT_STATE_COMMITTING: u8 = 1;
pub const EFFECT_STATE_APPLIED: u8 = 2;
pub const EFFECT_STATE_FAILED: u8 = 3;
pub const EFFECT_STATE_UNKNOWN: u8 = 4;
pub const EFFECT_STATE_CANCELLED: u8 = 5;

/// Durability confirmation bits carried in [`DurableEffectReceipt::durability_flags`].
pub const RECEIPT_FLAG_PERSISTED: u8 = 1 << 0;
pub const RECEIPT_FLAG_FLUSHED: u8 = 1 << 1;
pub const RECEIPT_FLAG_RECONCILED: u8 = 1 << 2;

/// 64-byte CRC32C-sealed persistent effect receipt (`"GER1"`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DurableEffectReceipt {
    pub magic: u32,
    pub state: u8,
    pub durability_flags: u8,
    pub domain_id: u16,
    pub op_code: u16,
    pub reserved0: u16,
    pub crc32c: u32,
    pub create_key: u64,
    pub instance_id: u64,
    pub effect_key: u64,
    pub plan_digest: u64,
    pub commit_version: u64,
    pub recovery_deadline_tick: u64,
}
const _: () = assert!(core::mem::size_of::<DurableEffectReceipt>() == DURABLE_RECEIPT_BYTES);

impl DurableEffectReceipt {
    pub const ZERO: Self = Self {
        magic: 0,
        state: EFFECT_STATE_READY,
        durability_flags: 0,
        domain_id: 0,
        op_code: 0,
        reserved0: 0,
        crc32c: 0,
        create_key: 0,
        instance_id: 0,
        effect_key: 0,
        plan_digest: 0,
        commit_version: 0,
        recovery_deadline_tick: 0,
    };

    /// Construct and CRC32C-seal a new durable effect receipt.
    // ALLOW_REASON: flat bare-metal constructor populates all 64 B receipt fields directly.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub const fn new_sealed(
        create_key: u64,
        instance_id: u64,
        effect_key: u64,
        plan_digest: u64,
        commit_version: u64,
        recovery_deadline_tick: u64,
        state: u8,
        durability_flags: u8,
        domain_id: u16,
        op_code: u16,
    ) -> Self {
        let mut r = Self {
            magic: DURABLE_RECEIPT_MAGIC,
            state,
            durability_flags,
            domain_id,
            op_code,
            reserved0: 0,
            crc32c: 0,
            create_key,
            instance_id,
            effect_key,
            plan_digest,
            commit_version,
            recovery_deadline_tick,
        };
        r.crc32c = r.compute_crc();
        r
    }

    #[must_use]
    pub const fn compute_crc(&self) -> u32 {
        let mut raw = [0u8; DURABLE_RECEIPT_BYTES];
        self.write_wire_without_crc(&mut raw);
        crc32c_abi(raw.split_at(DURABLE_RECEIPT_BYTES - 4).0)
    }

    const fn write_wire_without_crc(&self, out: &mut [u8; DURABLE_RECEIPT_BYTES]) {
        let _ = write_bytes(out, 0, &self.magic.to_le_bytes());
        out[4] = self.state;
        out[5] = self.durability_flags;
        let _ = write_bytes(out, 6, &self.domain_id.to_le_bytes());
        let _ = write_bytes(out, 8, &self.op_code.to_le_bytes());
        let _ = write_bytes(out, 10, &self.reserved0.to_le_bytes());
        let _ = write_bytes(out, 12, &self.create_key.to_le_bytes());
        let _ = write_bytes(out, 20, &self.instance_id.to_le_bytes());
        let _ = write_bytes(out, 28, &self.effect_key.to_le_bytes());
        let _ = write_bytes(out, 36, &self.plan_digest.to_le_bytes());
        let _ = write_bytes(out, 44, &self.commit_version.to_le_bytes());
        let _ = write_bytes(out, 52, &self.recovery_deadline_tick.to_le_bytes());
    }

    #[must_use]
    pub const fn has_valid_identity(&self) -> bool {
        self.create_key != 0
            && self.instance_id != 0
            && self.effect_key != 0
            && self.plan_digest != 0
            && self.state <= EFFECT_STATE_CANCELLED
    }

    #[must_use]
    pub const fn same_identity(&self, other: &Self) -> bool {
        self.create_key == other.create_key
            && self.instance_id == other.instance_id
            && self.effect_key == other.effect_key
            && self.plan_digest == other.plan_digest
    }

    pub fn encode_bytes(&self, out: &mut [u8]) -> Option<usize> {
        let dst = out.get_mut(..DURABLE_RECEIPT_BYTES)?;
        let mut raw = [0u8; DURABLE_RECEIPT_BYTES];
        self.write_wire_without_crc(&mut raw);
        let crc = crc32c_abi(&raw[..DURABLE_RECEIPT_BYTES - 4]);
        let _ = write_bytes(&mut raw, DURABLE_RECEIPT_BYTES - 4, &crc.to_le_bytes());
        dst.copy_from_slice(&raw);
        Some(DURABLE_RECEIPT_BYTES)
    }

    #[must_use]
    pub fn decode_and_verify(raw: &[u8]) -> Option<Self> {
        let b = raw.first_chunk::<DURABLE_RECEIPT_BYTES>()?;
        let magic = read_u32_le(b, 0);
        let crc = read_u32_le(b, DURABLE_RECEIPT_BYTES - 4);
        if magic != DURABLE_RECEIPT_MAGIC || crc32c_abi(&b[..DURABLE_RECEIPT_BYTES - 4]) != crc {
            return None;
        }
        let r = Self {
            magic,
            state: b[4],
            durability_flags: b[5],
            domain_id: read_u16_le(b, 6),
            op_code: read_u16_le(b, 8),
            reserved0: read_u16_le(b, 10),
            crc32c: crc,
            create_key: read_u64_le(b, 12),
            instance_id: read_u64_le(b, 20),
            effect_key: read_u64_le(b, 28),
            plan_digest: read_u64_le(b, 36),
            commit_version: read_u64_le(b, 44),
            recovery_deadline_tick: read_u64_le(b, 52),
        };
        if !r.has_valid_identity() {
            return None;
        }
        Some(r)
    }
}

/// Outcome of an idempotent [`DurableEffectReceiptLedger::upsert_idempotent`] attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptUpsertOutcome {
    Inserted(usize),
    Updated(usize),
    AlreadyApplied(DurableEffectReceipt),
}

/// Bounded zero-heap persistent receipt ledger (`32 x 64 B = 2,048 B`, fits in 4 KiB Page 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DurableEffectReceiptLedger<const CAP: usize = 32> {
    slots: [DurableEffectReceipt; CAP],
    occupied: [bool; CAP],
    count: u16,
    next_evict_idx: u16,
    vault_epoch: u64,
}

impl<const CAP: usize> DurableEffectReceiptLedger<CAP> {
    /// All-zero `.bss` (`SHT_NOBITS`) sentinel (`0 B` ELF `.data`).
    pub const ZERO: Self = Self {
        slots: [DurableEffectReceipt::ZERO; CAP],
        occupied: [false; CAP],
        count: 0,
        next_evict_idx: 0,
        vault_epoch: 0,
    };

    #[must_use]
    pub const fn len(&self) -> usize {
        self.count as usize
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    #[must_use]
    pub const fn vault_epoch(&self) -> u64 {
        self.vault_epoch
    }

    #[must_use]
    pub fn find_by_create_key(&self, create_key: u64) -> Option<(usize, DurableEffectReceipt)> {
        if create_key == 0 {
            return None;
        }
        for i in 0..CAP {
            if self.occupied[i] && self.slots[i].create_key == create_key {
                return Some((i, self.slots[i]));
            }
        }
        None
    }

    /// Insert or advance a receipt enforcing cross-reboot idempotency & state monotonicity.
    pub fn upsert_idempotent(
        &mut self,
        incoming: DurableEffectReceipt,
    ) -> Result<ReceiptUpsertOutcome, KernelErrorCode> {
        if CAP == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        if !incoming.has_valid_identity() {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut sealed = incoming;
        sealed.magic = DURABLE_RECEIPT_MAGIC;
        sealed.durability_flags |= RECEIPT_FLAG_PERSISTED;
        sealed.crc32c = sealed.compute_crc();

        if let Some((idx, existing)) = self.find_by_create_key(sealed.create_key) {
            if !existing.same_identity(&sealed) {
                return Err(KernelErrorCode::InvalidRequest);
            }
            match existing.state {
                EFFECT_STATE_APPLIED => {
                    // Strictly absorbing across reboots: never re-execute or downgrade!
                    return Ok(ReceiptUpsertOutcome::AlreadyApplied(existing));
                }
                EFFECT_STATE_UNKNOWN => {
                    // Blind retry forbidden while Unknown; must use explicit `reconcile_unknown`.
                    return Err(KernelErrorCode::Busy);
                }
                EFFECT_STATE_CANCELLED => {
                    return Err(KernelErrorCode::InvalidRequest);
                }
                EFFECT_STATE_READY | EFFECT_STATE_COMMITTING => {
                    // Never allow Ready/Committing to regress backwards to Ready.
                    if sealed.state == EFFECT_STATE_READY
                        || (existing.state == EFFECT_STATE_COMMITTING
                            && sealed.state == EFFECT_STATE_CANCELLED)
                    {
                        return Err(KernelErrorCode::InvalidRequest);
                    }
                    self.slots[idx] = sealed;
                    self.vault_epoch = self.vault_epoch.saturating_add(1);
                    return Ok(ReceiptUpsertOutcome::Updated(idx));
                }
                EFFECT_STATE_FAILED => {
                    // Failed effects may retry cleanly into Ready/Committing/Applied.
                    self.slots[idx] = sealed;
                    self.vault_epoch = self.vault_epoch.saturating_add(1);
                    return Ok(ReceiptUpsertOutcome::Updated(idx));
                }
                _ => return Err(KernelErrorCode::InternalCorruption),
            }
        }

        // Allocate free slot; if full, evict oldest terminal non-Unknown slot (preferring Failed/Cancelled).
        let target_idx = if let Some(free) = self.occupied.iter().position(|&o| !o) {
            self.count = self.count.saturating_add(1);
            free
        } else {
            let mut chosen: Option<usize> = None;
            for step in 0..CAP {
                let cand = (usize::from(self.next_evict_idx) + step) % CAP;
                let st = self.slots[cand].state;
                if st == EFFECT_STATE_FAILED || st == EFFECT_STATE_CANCELLED {
                    chosen = Some(cand);
                    break;
                }
            }
            let idx = match chosen {
                Some(i) => i,
                None => {
                    let mut applied_cand: Option<usize> = None;
                    for step in 0..CAP {
                        let cand = (usize::from(self.next_evict_idx) + step) % CAP;
                        if self.slots[cand].state == EFFECT_STATE_APPLIED {
                            applied_cand = Some(cand);
                            break;
                        }
                    }
                    applied_cand.ok_or(KernelErrorCode::QuotaExceeded)?
                }
            };
            self.next_evict_idx = ((idx + 1) % CAP) as u16;
            idx
        };
        self.slots[target_idx] = sealed;
        self.occupied[target_idx] = true;
        self.vault_epoch = self.vault_epoch.saturating_add(1);
        Ok(ReceiptUpsertOutcome::Inserted(target_idx))
    }

    /// Explicitly reconcile an `Unknown` receipt into `Applied` or `Failed` after media inspection.
    pub fn reconcile_unknown(
        &mut self,
        create_key: u64,
        resolved_applied: bool,
        commit_version: u64,
    ) -> Result<DurableEffectReceipt, KernelErrorCode> {
        let (idx, mut rec) = self
            .find_by_create_key(create_key)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        if rec.state != EFFECT_STATE_UNKNOWN {
            return Err(KernelErrorCode::InvalidRequest);
        }
        rec.state = if resolved_applied {
            EFFECT_STATE_APPLIED
        } else {
            EFFECT_STATE_FAILED
        };
        if commit_version != 0 {
            rec.commit_version = commit_version;
        }
        rec.durability_flags |= RECEIPT_FLAG_PERSISTED | RECEIPT_FLAG_RECONCILED;
        rec.crc32c = rec.compute_crc();
        self.slots[idx] = rec;
        self.vault_epoch = self.vault_epoch.saturating_add(1);
        Ok(rec)
    }

    /// Mark all live entries as media-flushed after durable `blk.flush()` succeeds.
    pub fn mark_all_flushed(&mut self) {
        for i in 0..CAP {
            if self.occupied[i] {
                self.slots[i].durability_flags |= RECEIPT_FLAG_FLUSHED;
                self.slots[i].crc32c = self.slots[i].compute_crc();
            }
        }
    }

    /// Serialize all live receipts into a CRC32C-sealed `GRV1` vault.
    pub fn encode_vault(&self, out: &mut [u8]) -> Result<usize, KernelErrorCode> {
        let mut live = 0usize;
        for &o in &self.occupied {
            if o {
                live += 1;
            }
        }
        let total = RECEIPT_VAULT_OVERHEAD_BYTES + live * DURABLE_RECEIPT_BYTES;
        if out.len() < total {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        let _ = write_bytes(out, 0, &RECEIPT_VAULT_MAGIC.to_le_bytes());
        let _ = write_bytes(out, 4, &(live as u32).to_le_bytes());
        let _ = write_bytes(out, 8, &self.vault_epoch.to_le_bytes());
        let mut off = 16usize;
        for i in 0..CAP {
            if self.occupied[i] {
                let _ = self.slots[i].encode_bytes(&mut out[off..off + DURABLE_RECEIPT_BYTES]);
                off += DURABLE_RECEIPT_BYTES;
            }
        }
        let crc = crc32c_abi(&out[..off]);
        let _ = write_bytes(out, off, &crc.to_le_bytes());
        Ok(off + 4)
    }

    /// Decode and CRC32C-verify a `GRV1` receipt vault recovered after cold reboot.
    pub fn decode_vault(&mut self, raw: &[u8]) -> Result<usize, KernelErrorCode> {
        if raw.len() < RECEIPT_VAULT_OVERHEAD_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        let magic = read_u32_le(raw, 0);
        if magic != RECEIPT_VAULT_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        let count = read_u32_le(raw, 4) as usize;
        if count > CAP {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let total = RECEIPT_VAULT_OVERHEAD_BYTES + count * DURABLE_RECEIPT_BYTES;
        if raw.len() < total {
            return Err(KernelErrorCode::InvalidLength);
        }
        let expected_crc = read_u32_le(raw, total - 4);
        if crc32c_abi(&raw[..total - 4]) != expected_crc {
            return Err(KernelErrorCode::InternalCorruption);
        }
        let mut next = Self::ZERO;
        next.vault_epoch = read_u64_le(raw, 8);
        for i in 0..count {
            let off = 16 + i * DURABLE_RECEIPT_BYTES;
            let rec =
                DurableEffectReceipt::decode_and_verify(&raw[off..off + DURABLE_RECEIPT_BYTES])
                    .ok_or(KernelErrorCode::InternalCorruption)?;
            // Reject duplicate create_key in corrupted vault.
            if next.find_by_create_key(rec.create_key).is_some() {
                return Err(KernelErrorCode::InternalCorruption);
            }
            next.slots[i] = rec;
            next.occupied[i] = true;
            next.count = (i + 1) as u16;
        }
        *self = next;
        Ok(count)
    }
}

/// Fail-closed durable audit & read/export capability boundary shared by `LOGD.ELF` and formal proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogdAuditBoundary {
    pub durable_sink_ready: bool,
    pub audit_ack_seq: u32,
    pub audit_flushed_seq: u32,
    pub audit_pending_flush: u32,
    pub audit_denied_unavailable: u32,
    pub emergency_revoke_accepted: u32,
    pub read_denied_count: u32,
    pub export_denied_count: u32,
}

impl LogdAuditBoundary {
    /// All-zero `.bss` (`SHT_NOBITS`) sentinel (`0 B` ELF `.data`).
    pub const ZERO: Self = Self {
        durable_sink_ready: false,
        audit_ack_seq: 0,
        audit_flushed_seq: 0,
        audit_pending_flush: 0,
        audit_denied_unavailable: 0,
        emergency_revoke_accepted: 0,
        read_denied_count: 0,
        export_denied_count: 0,
    };

    /// Pre-check audit durability gate BEFORE mutating logs.
    /// Returns `(is_audit_critical, is_emergency_revoke)`; never increments acceptance counters early.
    pub fn check_audit_critical_gate(
        &mut self,
        flags: u8,
    ) -> Result<(bool, bool), KernelErrorCode> {
        if (flags & LOGD_FLAG_AUDIT_CRITICAL) == 0 {
            return Ok((false, false));
        }
        if (flags & LOGD_FLAG_EMERGENCY_REVOKE) != 0 {
            return Ok((true, true));
        }
        if !self.durable_sink_ready || self.audit_pending_flush >= LOGD_MAX_UNFLUSHED_AUDIT {
            self.audit_denied_unavailable = self.audit_denied_unavailable.saturating_add(1);
            return Err(KernelErrorCode::Suspended);
        }
        Ok((true, false))
    }

    /// Commit audit ACK strictly AFTER underlying record ingestion succeeds.
    pub fn commit_audit_record(&mut self, is_emergency_revoke: bool) -> u32 {
        if is_emergency_revoke {
            self.emergency_revoke_accepted = self.emergency_revoke_accepted.saturating_add(1);
        }
        self.audit_ack_seq = self.audit_ack_seq.saturating_add(1).max(1);
        self.audit_pending_flush = self.audit_pending_flush.saturating_add(1);
        self.audit_ack_seq
    }

    /// Update durable storage readiness and flushed ACK watermark (rejects truncated `> u32::MAX`).
    pub fn set_durability_state(
        &mut self,
        ready: bool,
        flushed_raw: u64,
    ) -> Result<[u64; 4], KernelErrorCode> {
        let flushed_arg = u32::try_from(flushed_raw).map_err(|_| KernelErrorCode::InvalidField)?;
        self.durable_sink_ready = ready;
        let flushed = flushed_arg.min(self.audit_ack_seq);
        if flushed > self.audit_flushed_seq {
            self.audit_flushed_seq = flushed;
            self.audit_pending_flush = self.audit_ack_seq.saturating_sub(self.audit_flushed_seq);
        }
        Ok([
            u64::from(self.durable_sink_ready),
            u64::from(self.audit_flushed_seq),
            u64::from(self.audit_pending_flush),
            u64::from(self.audit_denied_unavailable),
        ])
    }

    /// Require explicit `LOGD_FLAG_CAP_READ` for read-only log tail queries.
    pub fn require_read_cap(&mut self, flags: u8) -> Result<(), KernelErrorCode> {
        if (flags & LOGD_FLAG_CAP_READ) == 0 {
            self.read_denied_count = self.read_denied_count.saturating_add(1);
            return Err(KernelErrorCode::PermissionDenied);
        }
        Ok(())
    }

    /// Require explicit `LOGD_FLAG_CAP_EXPORT` for vault export (strictly split from read-only).
    pub fn require_export_cap(&mut self, flags: u8) -> Result<(), KernelErrorCode> {
        if (flags & LOGD_FLAG_CAP_EXPORT) == 0 {
            self.export_denied_count = self.export_denied_count.saturating_add(1);
            return Err(KernelErrorCode::PermissionDenied);
        }
        Ok(())
    }
}

// ── Consolidated Submodule: `session_mux` ─────────────────────────────────────
/// Ring 1 authoritative terminal session multiplexing & tab reservation contracts (`os-abi`).
///
/// Governs single-window mutex/replace behavior today while reserving fixed-layout, zero-heap
/// tab descriptors for future Ring 1-controlled multi-tab terminal multiplexing without breaking
/// existing ABI footprints (`#![no_std]`, `#![forbid(unsafe_code)]`, `0 B .data`).
pub mod session_mux {
    use crate::error::KernelErrorCode;
    use crate::utf8::str_from_fixed;

    /// Maximum tab descriptors held by a fixed [`TerminalTabMuxState`] snapshot.
    pub const TERMINAL_TAB_MUX_DEFAULT_CAP: usize = 4;

    /// Tab descriptor flag: tab is currently active and holds window input/render lease.
    pub const TERMINAL_TAB_FLAG_ACTIVE: u16 = 1 << 0;
    /// Tab descriptor flag: tab is a windowed child under the resident Desktop Shell.
    pub const TERMINAL_TAB_FLAG_WINDOWED: u16 = 1 << 1;
    /// Tab descriptor flag: tab is backed by a live CPL3 process slot.
    pub const TERMINAL_TAB_FLAG_ALIVE: u16 = 1 << 2;

    /// Ring 1 authoritative policy governing concurrent windowed console launches.
    /// `ReplaceInPlace = 0` so all-zero `.bss` (`0 B .data`) defaults directly to seamless replace.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum TerminalSessionMuxMode {
        /// Atomic seamless replace (default, all-zero `.bss` safe): reclaim existing terminal and reuse slot/rect.
        #[default]
        ReplaceInPlace = 0,
        /// Strict single-instance lock: secondary launches focus the existing terminal.
        SingleExclusive = 1,
        /// Reserved Ring 1 multi-tab multiplexer mode (future tab-strip UI without ABI redesign).
        MultiTabMux = 2,
    }

    impl TerminalSessionMuxMode {
        #[inline]
        #[must_use]
        pub const fn from_u8(v: u8) -> Option<Self> {
            match v {
                0 => Some(Self::ReplaceInPlace),
                1 => Some(Self::SingleExclusive),
                2 => Some(Self::MultiTabMux),
                _ => None,
            }
        }

        #[inline]
        #[must_use]
        pub const fn label(self) -> &'static str {
            match self {
                Self::SingleExclusive => "single-exclusive",
                Self::ReplaceInPlace => "replace-in-place",
                Self::MultiTabMux => "multi-tab-mux",
            }
        }
    }

    /// Requested launch semantics passed to `session.launch-console [--mode replace|focus|tab]`.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum ConsoleLaunchMode {
        /// Reclaim existing windowed terminal (if any) and seamlessly replace it in-place.
        #[default]
        Replace = 0,
        /// Focus existing windowed terminal if alive (0 process churn); launch only if none exists.
        FocusOrLaunch = 1,
        /// Open an additional multiplexed tab when `TerminalSessionMuxMode::MultiTabMux` is enabled.
        NewTab = 2,
    }

    impl ConsoleLaunchMode {
        #[inline]
        #[must_use]
        pub const fn from_u8(v: u8) -> Option<Self> {
            match v {
                0 => Some(Self::Replace),
                1 => Some(Self::FocusOrLaunch),
                2 => Some(Self::NewTab),
                _ => None,
            }
        }

        #[inline]
        #[must_use]
        pub const fn label(self) -> &'static str {
            match self {
                Self::Replace => "replace",
                Self::FocusOrLaunch => "focus",
                Self::NewTab => "tab",
            }
        }
    }

    /// Fixed 32-byte Ring 1-authored descriptor for one terminal instance / future tab entry.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TerminalTabDescriptor {
        pub tab_id: u16,
        pub owner_pid: u16,
        pub slot_idx: u16,
        pub flags: u16,
        pub instance_gen: u32,
        pub surface_id: u32,
        pub title_len: u8,
        pub reserved: [u8; 3],
        pub title: [u8; 12],
    }

    const _: () = assert!(core::mem::size_of::<TerminalTabDescriptor>() == 32);

    impl TerminalTabDescriptor {
        pub const EMPTY: Self = Self {
            tab_id: 0,
            owner_pid: 0,
            slot_idx: 0,
            flags: 0,
            instance_gen: 0,
            surface_id: 0,
            title_len: 0,
            reserved: [0; 3],
            title: [0; 12],
        };

        #[inline]
        #[must_use]
        pub const fn is_alive(&self) -> bool {
            (self.flags & TERMINAL_TAB_FLAG_ALIVE) != 0 && self.owner_pid != 0
        }

        #[inline]
        #[must_use]
        pub fn title_str(&self) -> &str {
            str_from_fixed(
                &self.title,
                usize::from(self.title_len).min(self.title.len()),
            )
        }

        pub fn set_title(&mut self, txt: &str) {
            let bytes = txt.as_bytes();
            let n = bytes.len().min(self.title.len());
            self.title = [0; 12];
            self.title[..n].copy_from_slice(&bytes[..n]);
            self.title_len = n as u8;
        }
    }

    /// Ring 1 authoritative snapshot of single-window or multi-tab terminal multiplexing state.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TerminalTabMuxState<const MAX_TABS: usize = TERMINAL_TAB_MUX_DEFAULT_CAP> {
        pub mode: u8,
        pub active_idx: u8,
        pub tab_count: u8,
        pub reserved0: u8,
        pub mux_epoch: u32,
        pub tabs: [TerminalTabDescriptor; MAX_TABS],
    }

    impl<const MAX_TABS: usize> TerminalTabMuxState<MAX_TABS> {
        pub const ZERO: Self = Self {
            mode: TerminalSessionMuxMode::ReplaceInPlace as u8,
            active_idx: 0,
            tab_count: 0,
            reserved0: 0,
            mux_epoch: 0,
            tabs: [TerminalTabDescriptor::EMPTY; MAX_TABS],
        };

        #[inline]
        #[must_use]
        pub const fn mode_enum(&self) -> TerminalSessionMuxMode {
            match TerminalSessionMuxMode::from_u8(self.mode) {
                Some(m) => m,
                None => TerminalSessionMuxMode::ReplaceInPlace,
            }
        }

        #[must_use]
        pub fn active_tab(&self) -> Option<&TerminalTabDescriptor> {
            let idx = usize::from(self.active_idx);
            if idx < MAX_TABS && self.tabs[idx].is_alive() {
                return Some(&self.tabs[idx]);
            }
            self.tabs.iter().find(|t| t.is_alive())
        }

        /// Upsert a tab descriptor at `idx` and advance `mux_epoch`.
        pub fn set_tab(
            &mut self,
            idx: usize,
            desc: TerminalTabDescriptor,
        ) -> Result<(), KernelErrorCode> {
            if idx >= MAX_TABS {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            self.tabs[idx] = desc;
            self.recount();
            self.mux_epoch = self.mux_epoch.saturating_add(1).max(1);
            Ok(())
        }

        fn recount(&mut self) {
            let mut n = 0u8;
            let mut i = 0usize;
            while i < MAX_TABS {
                if self.tabs[i].is_alive() {
                    n = n.saturating_add(1);
                }
                i += 1;
            }
            self.tab_count = n;
        }
    }
}
