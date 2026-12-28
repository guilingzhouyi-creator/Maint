//! Compact `#![no_std]` + `alloc` FIFO idempotency ledger with single-allocation `Arc<str>` key/session sharing.

use alloc::borrow::{Cow, ToOwned};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use maint_primitives::limits;

use super::errors::GovernanceErrorCode;
use super::ledger::KernelConsumedReceipt;

/// Default session share before applying capacity bounds.
const DEFAULT_SESSION_DIVISOR: usize = 4;

/// Zero-copy result, valid until the next mutation of the ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdempotencyLookupRef<'a> {
    Fresh,
    Replay(&'a KernelConsumedReceipt),
    Conflict {
        key: &'a str,
        prior_args_sha256: &'a str,
    },
}

impl From<IdempotencyLookupRef<'_>> for IdempotencyLookup {
    fn from(value: IdempotencyLookupRef<'_>) -> Self {
        match value {
            IdempotencyLookupRef::Fresh => Self::Fresh,
            IdempotencyLookupRef::Replay(receipt) => Self::Replay(receipt.clone()),
            IdempotencyLookupRef::Conflict {
                key,
                prior_args_sha256,
            } => Self::Conflict {
                key: key.to_owned(),
                prior_args_sha256: prior_args_sha256.to_owned(),
            },
        }
    }
}

/// Outcome of consulting a bounded [`IdempotencyLedger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyLookup {
    Fresh,
    Replay(KernelConsumedReceipt),
    Conflict {
        key: String,
        prior_args_sha256: String,
    },
}

#[derive(Debug, Clone)]
struct IdempotencySlot {
    key: Arc<str>,
    session_id: Arc<str>,
    args_sha256: String,
    receipt: KernelConsumedReceipt,
}

impl IdempotencySlot {
    fn update(
        &mut self,
        session: Option<&str>,
        args_sha256: Cow<'_, str>,
        receipt: Cow<'_, KernelConsumedReceipt>,
    ) -> Result<(), GovernanceErrorCode> {
        let session_id = session.unwrap_or(&receipt.principal_id);
        if self.session_id.as_ref() != session_id
            || self.receipt.principal_id != receipt.principal_id
            || self.receipt.action_name != receipt.action_name
        {
            return Err(GovernanceErrorCode::IdempotencyConflict);
        }
        match args_sha256 {
            Cow::Owned(hash) => self.args_sha256 = hash,
            Cow::Borrowed(hash) => hash.clone_into(&mut self.args_sha256),
        }
        match receipt {
            Cow::Owned(value) => self.receipt = value,
            Cow::Borrowed(value) => {
                // Principal and action were checked above. Keep this pattern exhaustive
                // so new receipt fields require an explicit update policy.
                let KernelConsumedReceipt {
                    decision_id,
                    op_id,
                    consumed_epoch_secs,
                    principal_id: _,
                    action_name: _,
                } = value;
                self.receipt.decision_id.clone_from(decision_id);
                self.receipt.op_id.clone_from(op_id);
                self.receipt.consumed_epoch_secs = *consumed_epoch_secs;
            }
        }
        Ok(())
    }
}

/// Pure `#![no_std]` + `alloc` bounded FIFO idempotency ledger preventing duplicate AI-Agent retries.
///
/// Uses a contiguous `VecDeque<IdempotencySlot>` indexed by monotonic sequence offset so key/session
/// strings are stored once via `Arc<str>` (eliminating redundant multi-`BTreeMap` `String` copies).
#[derive(Debug, Clone)]
pub struct IdempotencyLedger {
    max_entries: usize,
    max_per_session: usize,
    head_seq: u64,
    slots: VecDeque<IdempotencySlot>,
    key_index: BTreeMap<Arc<str>, u64>,
    session_counts: BTreeMap<Arc<str>, usize>,
}

impl Default for IdempotencyLedger {
    fn default() -> Self {
        Self::with_capacity(limits::IDEMPOTENCY_DEFAULT_CAPACITY)
    }
}

impl IdempotencyLedger {
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        let cap = max_entries.clamp(
            limits::IDEMPOTENCY_MIN_CAPACITY,
            limits::IDEMPOTENCY_MAX_CAPACITY,
        );
        let max_per_session = (cap / DEFAULT_SESSION_DIVISOR).clamp(
            limits::IDEMPOTENCY_MIN_CAPACITY,
            limits::IDEMPOTENCY_MAX_PER_SESSION_CAP,
        );
        Self::with_quotas(cap, max_per_session)
    }

    #[must_use]
    pub fn with_quotas(max_entries: usize, max_per_session: usize) -> Self {
        let cap = max_entries.clamp(
            limits::IDEMPOTENCY_MIN_CAPACITY,
            limits::IDEMPOTENCY_MAX_CAPACITY,
        );
        let per_session = max_per_session.clamp(1, cap);
        Self {
            max_entries: cap,
            max_per_session: per_session,
            head_seq: 0,
            slots: VecDeque::with_capacity(cap.min(limits::IDEMPOTENCY_DEFAULT_CAPACITY)),
            key_index: BTreeMap::new(),
            session_counts: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn max_per_session(&self) -> usize {
        self.max_per_session
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Look up an already scoped key. For untrusted client keys use
    /// [`super::scoped_idempotency_key`] before both lookup and recording.
    #[must_use]
    pub fn lookup(&self, key: &str, args_sha256: &str) -> IdempotencyLookup {
        self.lookup_ref(key, args_sha256).into()
    }

    fn slot_index(&self, key: &str) -> Option<usize> {
        usize::try_from(self.key_index.get(key)?.checked_sub(self.head_seq)?).ok()
    }

    /// Borrow the entry for an already scoped key without copying the receipt.
    /// As in [`Self::lookup`], the key alone selects the slot.
    #[must_use]
    pub fn lookup_ref(&self, key: &str, args_sha256: &str) -> IdempotencyLookupRef<'_> {
        let Some(slot) = self.slot_index(key).and_then(|i| self.slots.get(i)) else {
            return IdempotencyLookupRef::Fresh;
        };
        if slot.args_sha256 == args_sha256 {
            IdempotencyLookupRef::Replay(&slot.receipt)
        } else {
            IdempotencyLookupRef::Conflict {
                key: &slot.key,
                prior_args_sha256: &slot.args_sha256,
            }
        }
    }

    /// Record an idempotency entry enforcing both the global FIFO bound and the
    /// per-session quota (fail-closed `QuotaExceeded`; no cross-session eviction pressure).
    ///
    /// A live key is bound to its initial session, principal and action. An update
    /// outside that scope returns [`GovernanceErrorCode::IdempotencyConflict`]
    /// without replacing the receipt, changing quota counts or moving the slot.
    pub fn record_for_session(
        &mut self,
        session_id: &str,
        key: String,
        args_sha256: String,
        receipt: KernelConsumedReceipt,
    ) -> Result<(), GovernanceErrorCode> {
        self.record_inner(
            Some(session_id),
            &key,
            Cow::Owned(args_sha256),
            Cow::Owned(receipt),
        )
    }

    /// Record from caller-owned buffers with the same scope, quota and FIFO rules
    /// as [`Self::record_for_session`]. Reuses existing storage for updates.
    /// The ledger retains no references to the inputs.
    pub fn record_for_session_ref(
        &mut self,
        session_id: &str,
        key: &str,
        args_sha256: &str,
        receipt: &KernelConsumedReceipt,
    ) -> Result<(), GovernanceErrorCode> {
        self.record_inner(
            Some(session_id),
            key,
            Cow::Borrowed(args_sha256),
            Cow::Borrowed(receipt),
        )
    }

    fn record_inner(
        &mut self,
        session: Option<&str>,
        key: &str,
        args_sha256: Cow<'_, str>,
        receipt: Cow<'_, KernelConsumedReceipt>,
    ) -> Result<(), GovernanceErrorCode> {
        if let Some(idx) = self.slot_index(key)
            && let Some(slot) = self.slots.get_mut(idx)
        {
            return slot.update(session, args_sha256, receipt);
        }

        let session_id = session.unwrap_or(&receipt.principal_id);
        let used = self.session_counts.get(session_id).copied().unwrap_or(0);
        let self_evict_frees = self.slots.len() >= self.max_entries
            && self
                .slots
                .front()
                .is_some_and(|front| front.session_id.as_ref() == session_id);
        if used >= self.max_per_session && !self_evict_frees {
            return Err(GovernanceErrorCode::QuotaExceeded);
        }

        while self.slots.len() >= self.max_entries {
            if let Some(evicted) = self.slots.pop_front() {
                self.head_seq = self.head_seq.saturating_add(1);
                self.key_index.remove(evicted.key.as_ref());
                if let Some(count) = self.session_counts.get_mut(evicted.session_id.as_ref()) {
                    if *count <= 1 {
                        self.session_counts.remove(evicted.session_id.as_ref());
                    } else {
                        *count -= 1;
                    }
                }
            }
        }

        let sess_arc = match self.session_counts.get_key_value(session_id) {
            Some((existing, _)) => Arc::clone(existing),
            None => Arc::from(session_id),
        };
        let key_arc: Arc<str> = Arc::from(key);
        let seq = self.head_seq.saturating_add(self.slots.len() as u64);
        self.slots.push_back(IdempotencySlot {
            key: Arc::clone(&key_arc),
            session_id: Arc::clone(&sess_arc),
            args_sha256: args_sha256.into_owned(),
            receipt: receipt.into_owned(),
        });
        self.key_index.insert(key_arc, seq);
        *self.session_counts.entry(sess_arc).or_insert(0) += 1;
        Ok(())
    }

    /// Use the receipt's `principal_id` as the session for [`Self::record_for_session`].
    pub fn record(
        &mut self,
        key: String,
        args_sha256: String,
        receipt: KernelConsumedReceipt,
    ) -> Result<(), GovernanceErrorCode> {
        self.record_inner(None, &key, Cow::Owned(args_sha256), Cow::Owned(receipt))
    }

    /// Use the receipt's `principal_id` as the session for [`Self::record_for_session_ref`].
    pub fn record_ref(
        &mut self,
        key: &str,
        args_sha256: &str,
        receipt: &KernelConsumedReceipt,
    ) -> Result<(), GovernanceErrorCode> {
        self.record_inner(
            None,
            key,
            Cow::Borrowed(args_sha256),
            Cow::Borrowed(receipt),
        )
    }
}
