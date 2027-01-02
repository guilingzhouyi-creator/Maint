//! Option-B Ring 0 audit ring (`SeqMacAuditRing`): 1x lightweight keyed symmetric MAC
//! (`siphash24_128`), monotonic `seq`, fail-closed `ReceiptSeqOverflow` on unsealed overflow,
//! and explicit `borrow_batch`/`ack_batch` handoff to Ring 1 Merkle sealing. Zero Merkle state in Ring 0.

use core::fmt;

pub use os_abi::audit::MacAuditEntry;
use os_abi::audit::{siphash_derive_keys, siphash24_128_words10};
use os_abi::constants::ABI_REDACTED_DEBUG_LABEL;
use os_abi::crypto::ct_eq;
use os_abi::error::KernelErrorCode;

/// Bounded Ring 0 audit ring keyed by derived SipHash subkeys (raw key dropped after KDF).
#[derive(Clone)]
pub struct SeqMacAuditRing<const N: usize> {
    entries: [MacAuditEntry; N],
    boot_generation: u64,
    next_seq: u64,
    key_k0: u64,
    key_k1: u64,
    prev_mac: [u8; 16],
    window_anchor_prev_mac: [u8; 16],
    stream_id: u32,
    head: u32,
    len: u32,
    unsealed: u32,
    reserved_urgent: u32,
}

impl<const N: usize> fmt::Debug for SeqMacAuditRing<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeqMacAuditRing")
            .field("len", &self.len)
            .field("unsealed", &self.unsealed)
            .field("reserved_urgent", &self.reserved_urgent)
            .field("boot_generation", &self.boot_generation)
            .field("stream_id", &self.stream_id)
            .field("next_seq", &self.next_seq)
            .field("key", &ABI_REDACTED_DEBUG_LABEL)
            .finish()
    }
}

impl<const N: usize> SeqMacAuditRing<N> {
    #[must_use]
    pub const fn new(key: [u8; 32]) -> Self {
        Self::new_configured(key, 1, 1, 0)
    }

    /// Construct a ring bound to `(boot_generation, stream_id)` with `reserved_urgent` tail slots
    /// kept available for revocation/rescue events even under normal traffic backpressure.
    #[must_use]
    pub const fn new_configured(
        key: [u8; 32],
        boot_generation: u64,
        stream_id: u32,
        reserved_urgent: usize,
    ) -> Self {
        let clamped_reserved = if N > 1 && reserved_urgent < N {
            reserved_urgent
        } else {
            0
        };
        let (key_k0, key_k1) = siphash_derive_keys(&key);
        let boot_generation = if boot_generation == 0 {
            1
        } else {
            boot_generation
        };
        Self {
            entries: [const {
                MacAuditEntry {
                    seq: 0,
                    policy_epoch: 0,
                    tool_id: 0,
                    domain_id: 0,
                    error_code: 0,
                    decision: 0,
                    reserved: [0u8; 7],
                    args_sha256_prefix: [0u8; 16],
                    uri_sha256_prefix: [0u8; 16],
                    prev_mac: [0u8; 16],
                    mac: [0u8; 16],
                }
            }; N],
            head: 0,
            len: 0,
            unsealed: 0,
            reserved_urgent: clamped_reserved as u32,
            boot_generation,
            stream_id: if stream_id == 0 { 1 } else { stream_id },
            next_seq: 1,
            prev_mac: [0u8; 16],
            window_anchor_prev_mac: [0u8; 16],
            key_k0,
            key_k1,
        }
    }

    #[must_use]
    pub const fn boot_generation(&self) -> u64 {
        self.boot_generation
    }
    #[must_use]
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }
    #[must_use]
    pub const fn reserved_urgent_slots(&self) -> usize {
        self.reserved_urgent as usize
    }
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }
    #[must_use]
    pub const fn unsealed_len(&self) -> usize {
        self.unsealed as usize
    }
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
    #[must_use]
    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }
    #[must_use]
    pub const fn tail_mac(&self) -> [u8; 16] {
        self.prev_mac
    }
    #[must_use]
    pub const fn window_anchor_prev_mac(&self) -> [u8; 16] {
        self.window_anchor_prev_mac
    }

    /// True iff at least one normal unsealed slot remains (preserving `reserved_urgent` slots
    /// for revocation/rescue events) and `next_seq` will not overflow.
    #[must_use]
    pub const fn can_append(&self) -> bool {
        self.remaining_normal_slots() > 0
    }

    /// Number of normal unsealed slots remaining (excluding `reserved_urgent`).
    #[must_use]
    pub const fn remaining_normal_slots(&self) -> usize {
        if N == 0 || self.next_seq == u64::MAX {
            return 0;
        }
        N.saturating_sub((self.unsealed + self.reserved_urgent) as usize)
    }

    /// True iff at least one slot remains including the urgent revocation/rescue tail reserve.
    #[must_use]
    pub const fn can_append_urgent(&self) -> bool {
        N > 0 && (self.unsealed as usize) < N && self.next_seq != u64::MAX
    }

    #[inline(always)]
    #[must_use]
    fn compute_mac(&self, entry: &MacAuditEntry) -> [u8; 16] {
        siphash24_128_words10(self.key_k0, self.key_k1, entry.to_mac_words10())
    }

    /// Append one authenticated audit record (`seq` monotonic, chained `prev_mac -> mac`).
    // ALLOW_REASON: explicit flat POD audit binding fields without wrapping structs.
    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &mut self,
        domain_id: u16,
        tool_id: u32,
        decision: u8,
        error_code: u16,
        policy_epoch: u64,
        args_sha256_prefix: [u8; 16],
        uri_sha256_prefix: [u8; 16],
    ) -> Result<(u64, [u8; 16]), KernelErrorCode> {
        if !self.can_append() {
            return Err(KernelErrorCode::ReceiptSeqOverflow);
        }
        self.append_inner(
            domain_id,
            tool_id,
            decision,
            error_code,
            policy_epoch,
            args_sha256_prefix,
            uri_sha256_prefix,
        )
    }

    /// Append a high-priority revocation or offline-rescue audit record using reserved tail slots.
    // ALLOW_REASON: explicit flat POD audit binding fields without wrapping structs.
    #[allow(clippy::too_many_arguments)]
    pub fn append_urgent(
        &mut self,
        domain_id: u16,
        tool_id: u32,
        decision: u8,
        error_code: u16,
        policy_epoch: u64,
        args_sha256_prefix: [u8; 16],
        uri_sha256_prefix: [u8; 16],
    ) -> Result<(u64, [u8; 16]), KernelErrorCode> {
        if !self.can_append_urgent() {
            return Err(KernelErrorCode::ReceiptSeqOverflow);
        }
        self.append_inner(
            domain_id,
            tool_id,
            decision,
            error_code,
            policy_epoch,
            args_sha256_prefix,
            uri_sha256_prefix,
        )
    }

    // ALLOW_REASON: internal helper sharing append logic between normal and urgent lanes.
    #[allow(clippy::too_many_arguments)]
    fn append_inner(
        &mut self,
        domain_id: u16,
        tool_id: u32,
        decision: u8,
        error_code: u16,
        policy_epoch: u64,
        args_sha256_prefix: [u8; 16],
        uri_sha256_prefix: [u8; 16],
    ) -> Result<(u64, [u8; 16]), KernelErrorCode> {
        let seq = self.next_seq;
        let next_seq = seq
            .checked_add(1)
            .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
        let mut entry = MacAuditEntry {
            seq,
            policy_epoch,
            tool_id,
            domain_id,
            error_code,
            decision,
            reserved: [0u8; 7],
            args_sha256_prefix,
            uri_sha256_prefix,
            prev_mac: self.prev_mac,
            mac: [0u8; 16],
        };
        let mac = self.compute_mac(&entry);
        entry.mac = mac;
        let slot = os_abi::codec::wrap_ring_index::<N>((self.head as usize) + (self.len as usize));
        self.entries[slot] = entry;
        if (self.len as usize) == N {
            self.head = os_abi::codec::wrap_ring_index::<N>((self.head as usize) + 1) as u32;
            self.window_anchor_prev_mac = self.entries[self.head as usize].prev_mac;
        } else {
            self.len += 1;
        }
        self.unsealed += 1;
        self.prev_mac = mac;
        self.next_seq = next_seq;
        Ok((seq, mac))
    }

    /// Non-destructively borrow up to `out.len()` oldest unsealed records in chronological
    /// order for two-phase Ring 1 Merkle sealing. Slots remain pinned until `ack_batch`.
    #[must_use]
    pub fn borrow_batch(&self, out: &mut [MacAuditEntry]) -> Option<super::AuditBatchLease> {
        if self.unsealed == 0 || out.is_empty() || N == 0 {
            return None;
        }
        let take = out.len().min(self.unsealed as usize);
        let start_offset = (self.len as usize).saturating_sub(self.unsealed as usize);
        let mut idx = 0usize;
        while idx < take {
            out[idx] = self.entries
                [os_abi::codec::wrap_ring_index::<N>((self.head as usize) + start_offset + idx)];
            idx += 1;
        }
        let first_seq = out[0].seq;
        let last_seq = out[take - 1].seq;
        let anchor_prev_mac = out[0].prev_mac;
        let mut lease = super::AuditBatchLease {
            boot_generation: self.boot_generation,
            stream_id: self.stream_id,
            batch_id: first_seq,
            first_seq,
            last_seq,
            count: take,
            anchor_prev_mac,
            batch_mac: [0u8; 16],
        };
        lease.batch_mac = lease.compute_mac_keyed(self.key_k0, self.key_k1, &out[take - 1].mac);
        Some(lease)
    }

    /// Verify that `entries` match the keyed `AuditBatchLease` binding and MAC chain.
    #[must_use]
    pub fn verify_batch_lease(
        &self,
        lease: &super::AuditBatchLease,
        entries: &[MacAuditEntry],
    ) -> bool {
        if entries.is_empty()
            || entries.len() != lease.count
            || lease.boot_generation != self.boot_generation
            || lease.stream_id != self.stream_id
            || lease.first_seq != entries[0].seq
            || lease.last_seq != entries[entries.len() - 1].seq
            || !ct_eq(&lease.anchor_prev_mac, &entries[0].prev_mac)
        {
            return false;
        }
        let expected_mac =
            lease.compute_mac_keyed(self.key_k0, self.key_k1, &entries[entries.len() - 1].mac);
        if !ct_eq(&expected_mac, &lease.batch_mac) {
            return false;
        }
        self.verify_window(
            entries,
            lease.anchor_prev_mac,
            lease.last_seq.saturating_add(1),
            entries[entries.len() - 1].mac,
        )
    }

    /// Checked batch acknowledgement verifying `(boot_generation, stream_id)` before releasing slots.
    pub fn ack_batch_checked(
        &mut self,
        lease: &super::AuditBatchLease,
    ) -> Result<usize, KernelErrorCode> {
        if lease.boot_generation != self.boot_generation || lease.stream_id != self.stream_id {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        self.ack_batch(lease.first_seq, lease.last_seq)
    }

    /// Release oldest unsealed slots only after Ring 1 confirms contiguous durable sealing of
    /// `[first_seq, last_seq_inclusive]`. Duplicate ACKs for already-acked entries return `Ok(0)`;
    /// gaps/skips or future sequences fail closed without releasing slots.
    pub fn ack_batch(
        &mut self,
        first_seq: u64,
        last_seq_inclusive: u64,
    ) -> Result<usize, os_abi::error::KernelErrorCode> {
        use os_abi::error::KernelErrorCode;
        if first_seq == 0 || last_seq_inclusive < first_seq {
            return Err(KernelErrorCode::InvalidField);
        }
        if last_seq_inclusive >= self.next_seq {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let oldest_unacked_seq = self.next_seq.saturating_sub(self.unsealed as u64);
        if self.unsealed == 0 || last_seq_inclusive < oldest_unacked_seq {
            // Idempotent duplicate ACK for an already-acknowledged prefix.
            return Ok(0);
        }
        if first_seq != oldest_unacked_seq {
            // Out-of-order / skipped sequence range: fail closed without releasing unsealed slots.
            return Err(KernelErrorCode::InvalidRequest);
        }
        let acked = usize::try_from(last_seq_inclusive - oldest_unacked_seq + 1)
            .map_err(|_| KernelErrorCode::InvalidRequest)?;
        if acked > (self.unsealed as usize) {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.unsealed -= acked as u32;
        Ok(acked)
    }

    #[must_use]
    pub fn get(&self, index: usize) -> Option<&MacAuditEntry> {
        if index >= (self.len as usize) || N == 0 {
            return None;
        }
        Some(&self.entries[os_abi::codec::wrap_ring_index::<N>((self.head as usize) + index)])
    }

    /// Snapshot the retained window in chronological order (`oldest -> newest`).
    pub fn snapshot_window(&self, out: &mut [MacAuditEntry]) -> usize {
        let count = (self.len as usize).min(out.len());
        let mut idx = 0usize;
        while idx < count {
            if let Some(entry) = self.get(idx) {
                out[idx] = *entry;
            }
            idx += 1;
        }
        count
    }

    #[must_use]
    pub fn verify(&self, entry: &MacAuditEntry) -> bool {
        ct_eq(&entry.mac, &self.compute_mac(entry))
    }

    #[inline]
    fn verify_entries_iter<'a, F: Fn(usize) -> Option<&'a MacAuditEntry>>(
        &self,
        count: usize,
        anchor: [u8; 16],
        next_seq: u64,
        tail: [u8; 16],
        get_at: F,
    ) -> bool {
        if count == 0 {
            return tail == [0u8; 16];
        }
        let Some(first) = next_seq
            .checked_sub(count as u64)
            .filter(|&s| s >= 1 && next_seq >= 2)
        else {
            return false;
        };
        let mut expected_prev = anchor;
        for idx in 0..count {
            let Some(e) = get_at(idx) else {
                return false;
            };
            if e.seq != first + idx as u64 || !ct_eq(&e.prev_mac, &expected_prev) || !self.verify(e)
            {
                return false;
            }
            expected_prev = e.mac;
        }
        ct_eq(&expected_prev, &tail)
    }

    #[must_use]
    pub fn verify_window(
        &self,
        window: &[MacAuditEntry],
        anchor: [u8; 16],
        next_seq: u64,
        tail: [u8; 16],
    ) -> bool {
        self.verify_entries_iter(window.len(), anchor, next_seq, tail, |i| window.get(i))
    }

    #[must_use]
    pub fn verify_chain(&self) -> bool {
        let (anchor, next_seq, tail) = (self.window_anchor_prev_mac, self.next_seq, self.prev_mac);
        self.verify_entries_iter(self.len as usize, anchor, next_seq, tail, |i| self.get(i))
    }
}

// ── Consolidated Submodule: `receipt` ─────────────────────────────────────
/// Bounded SoA idempotency and commit-receipt table for crash/reply-drop recovery.
///
/// Hot lookup metadata (`idemp_keys: [u64; N]`, `occupied_mask: u64`,
/// `confirmed_terminal_mask: u64`) is packed separately from the cold 152 B `ReceiptEntry`
/// array so a 32-slot miss scan touches at most 4 cache lines (<= 25 ns).
pub mod receipt {
    use os_abi::bitset_pool::valid_mask_u64;
    use os_abi::crypto::ct_eq;
    use os_abi::error::KernelErrorCode;
    use os_abi::native_bus::OperationPhase;

    /// Scoped idempotency key preventing cross-boot, cross-session, or cross-URI collisions.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ReceiptKey {
        pub boot_generation: u64,
        pub session_badge: u64,
        pub domain_id: u16,
        pub tool_id: u32,
        pub uri_sha256: [u8; 32],
        pub idempotency_key: u64,
    }

    /// Authoritative commit and delivery receipt stored inside the TCB.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ReceiptEntry {
        pub key: ReceiptKey,
        pub intent_sha256: [u8; 32],
        pub phase: OperationPhase,
        pub status: KernelErrorCode,
        pub receipt_seq: u64,
        pub audit_chain_prefix: u32,
        pub approval_id: u64,
        pub permit_id: u64,
        pub rev_before: u64,
        pub rev_after: u64,
        pub delivery_confirmed: bool,
        pub updated_tick: u64,
    }

    impl ReceiptEntry {
        const fn empty() -> Self {
            Self {
                key: ReceiptKey {
                    boot_generation: 0,
                    session_badge: 0,
                    domain_id: 0,
                    tool_id: 0,
                    uri_sha256: [0; 32],
                    idempotency_key: 0,
                },
                intent_sha256: [0; 32],
                phase: OperationPhase::Unknown,
                status: KernelErrorCode::Ok,
                receipt_seq: 0,
                audit_chain_prefix: 0,
                approval_id: 0,
                permit_id: 0,
                rev_before: 0,
                rev_after: 0,
                delivery_confirmed: false,
                updated_tick: 0,
            }
        }

        #[inline]
        const fn is_confirmed_terminal(&self) -> bool {
            self.delivery_confirmed && self.phase.is_terminal()
        }
    }

    /// Result of checking a scoped idempotency key against existing kernel receipts.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum IdempotencyCheck<'a> {
        Fresh,
        Replay(&'a ReceiptEntry),
        Conflict,
    }

    /// Bounded zero-alloc SoA kernel receipt table (`N <= 64`).
    #[derive(Debug, Clone)]
    pub struct ReceiptTable<const N: usize> {
        idemp_keys: [u64; N],
        occupied_mask: u64,
        confirmed_terminal_mask: u64,
        active_count: usize,
        entries: [ReceiptEntry; N],
    }

    impl<const N: usize> Default for ReceiptTable<N> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const N: usize> ReceiptTable<N> {
        const VALID_MASK: u64 = valid_mask_u64(N);

        #[must_use]
        pub const fn new() -> Self {
            let _ = Self::VALID_MASK;
            Self {
                idemp_keys: [0u64; N],
                occupied_mask: 0,
                confirmed_terminal_mask: 0,
                active_count: 0,
                entries: [const { ReceiptEntry::empty() }; N],
            }
        }

        #[must_use]
        pub const fn len(&self) -> usize {
            self.active_count
        }

        #[must_use]
        pub const fn is_empty(&self) -> bool {
            self.active_count == 0
        }

        #[inline]
        fn find_index(&self, key: &ReceiptKey) -> Option<usize> {
            if self.occupied_mask == 0 || key.idempotency_key == 0 || key.session_badge == 0 {
                return None;
            }
            let target = key.idempotency_key;
            // Flat branchless-friendly scan over contiguous `idemp_keys`: empty slots hold `0`
            // (never equal to `target != 0`), enabling auto-vectorized miss scans without a serial
            // `mask &= mask - 1` dependency chain.
            let mut hit_mask = 0u64;
            let mut i = 0usize;
            while i < N {
                if self.idemp_keys[i] == target {
                    hit_mask |= 1u64 << i;
                }
                i += 1;
            }
            let mut candidates = hit_mask & self.occupied_mask;
            while candidates != 0 {
                let idx = candidates.trailing_zeros() as usize;
                candidates &= candidates - 1;
                if self.entries[idx].key == *key {
                    return Some(idx);
                }
            }
            None
        }

        #[inline]
        #[must_use]
        pub fn lookup(&self, key: &ReceiptKey) -> Option<&ReceiptEntry> {
            let idx = self.find_index(key)?;
            Some(&self.entries[idx])
        }

        /// Check whether `key` is fresh, an identical idempotent replay, or a conflicting reuse.
        #[must_use]
        pub fn check_idempotency<'a>(
            &'a self,
            key: &ReceiptKey,
            intent_sha256: &[u8; 32],
        ) -> IdempotencyCheck<'a> {
            let Some(existing) = self.lookup(key) else {
                return IdempotencyCheck::Fresh;
            };
            if ct_eq(&existing.intent_sha256, intent_sha256) {
                IdempotencyCheck::Replay(existing)
            } else {
                IdempotencyCheck::Conflict
            }
        }

        /// True iff inserting/updating `key` is guaranteed to succeed without overflowing unconfirmed
        /// receipts (allows pre-check BEFORE consuming permit, budget, or approval).
        #[must_use]
        pub fn can_record(&self, key: &ReceiptKey) -> bool {
            if key.idempotency_key == 0 {
                return true;
            }
            if self.active_count < N || self.confirmed_terminal_mask != 0 {
                return true;
            }
            self.find_index(key).is_some()
        }

        #[inline]
        fn sync_slot(&mut self, idx: usize, entry: ReceiptEntry) {
            let bit = 1u64 << idx;
            self.idemp_keys[idx] = entry.key.idempotency_key;
            self.occupied_mask |= bit;
            if entry.is_confirmed_terminal() {
                self.confirmed_terminal_mask |= bit;
            } else {
                self.confirmed_terminal_mask &= !bit;
            }
            self.entries[idx] = entry;
        }

        /// Record or update a receipt; if full, evicts only the oldest confirmed terminal receipt.
        pub fn record(&mut self, entry: ReceiptEntry) -> Result<(), KernelErrorCode> {
            if entry.key.idempotency_key == 0 || entry.key.session_badge == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            if let Some(idx) = self.find_index(&entry.key) {
                self.sync_slot(idx, entry);
                return Ok(());
            }
            let free = (!self.occupied_mask) & Self::VALID_MASK;
            if free != 0 {
                let idx = free.trailing_zeros() as usize;
                self.sync_slot(idx, entry);
                self.active_count += 1;
                return Ok(());
            }
            let mut mask = self.confirmed_terminal_mask;
            let mut evict: Option<(usize, u64)> = None;
            while mask != 0 {
                let idx = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                let tick = self.entries[idx].updated_tick;
                if evict.is_none_or(|(_, best)| tick < best) {
                    evict = Some((idx, tick));
                }
            }
            let Some((idx, _)) = evict else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            self.sync_slot(idx, entry);
            Ok(())
        }

        /// Mark an existing receipt as delivered to the caller after reply encoding succeeds.
        pub fn confirm_delivery(&mut self, key: &ReceiptKey) -> Result<(), KernelErrorCode> {
            let Some(idx) = self.find_index(key) else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            self.entries[idx].delivery_confirmed = true;
            if self.entries[idx].phase.is_terminal() {
                self.confirmed_terminal_mask |= 1u64 << idx;
            }
            Ok(())
        }
    }
}
