//! Zero-heap, `#![no_std]`, `#![forbid(unsafe_code)]` 4-state idempotent effect receipt FSM
//! (`Ready -> Committing -> {Applied, Failed, Unknown}` + `Cancelled`, `0 B` ELF `.data`).
//!
//! Strictly separates `create_key`, `instance_id`, and `effect_key` so retrying or cancelling a
//! request never aliases another live instance or overrides an `Applied` / `Unknown` commit.

use os_abi::error::KernelErrorCode;

/// Strictly separated 3-key identity preventing cross-instance or cross-effect aliasing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EffectKeyTriple {
    pub create_key: u64,
    pub instance_id: u64,
    pub effect_key: u64,
}

/// 4-state commit outcome + pre-commit `Ready`/`Cancelled` FSM for irreversible side effects.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EffectReceiptState {
    #[default]
    Ready = 0,
    Committing = 1,
    Applied = 2,
    Failed = 3,
    Unknown = 4,
    Cancelled = 5,
}

/// Verified out-of-band reconciliation outcome for an `Unknown` effect receipt.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectReconcileOutcome {
    Applied = 1,
    Failed = 2,
}

/// Zero-heap, `#![no_std]` 4-state idempotent effect receipt FSM (`0 B` ELF `.data`).
///
/// Enforces:
/// - `Ready -> Committing -> {Applied, Failed, Unknown}` and `Ready -> Cancelled`.
/// - `request_cancel()` NEVER overrides `Committing`, `Applied`, or `Unknown`.
/// - `Applied` is strictly absorbing; `Unknown` resolves solely via explicit reconciliation.
/// - Reusing `create_key` with a different `instance_id`, `effect_key`, or `plan_digest` fails closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectReceiptFsm {
    pub keys: EffectKeyTriple,
    pub plan_digest: u64,
    pub state: EffectReceiptState,
    pub registered: bool,
    pub cancel_rejected_count: u16,
}

impl EffectReceiptFsm {
    /// All-zero sentinel guaranteeing `0 B` ELF `.data`.
    pub const ZERO: Self = Self {
        keys: EffectKeyTriple {
            create_key: 0,
            instance_id: 0,
            effect_key: 0,
        },
        plan_digest: 0,
        state: EffectReceiptState::Ready,
        registered: false,
        cancel_rejected_count: 0,
    };

    /// Register a new effect intent or deduplicate an identical retry (`Ok(true)` = deduplicated).
    pub fn register(
        &mut self,
        keys: EffectKeyTriple,
        plan_digest: u64,
    ) -> Result<bool, KernelErrorCode> {
        if keys.create_key == 0 || keys.instance_id == 0 || keys.effect_key == 0 || plan_digest == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if !self.registered {
            self.keys = keys;
            self.plan_digest = plan_digest;
            self.state = EffectReceiptState::Ready;
            self.registered = true;
            return Ok(false);
        }
        if self.keys != keys || self.plan_digest != plan_digest {
            return Err(KernelErrorCode::InvalidRequest);
        }
        Ok(true)
    }

    /// Enter `Committing` strictly from `Ready`.
    pub fn begin_commit(&mut self) -> Result<(), KernelErrorCode> {
        if !self.registered || self.state != EffectReceiptState::Ready {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.state = EffectReceiptState::Committing;
        Ok(())
    }

    /// Settle `Committing -> Applied` (strictly absorbing).
    pub fn complete_applied(&mut self) -> Result<(), KernelErrorCode> {
        if self.state != EffectReceiptState::Committing {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.state = EffectReceiptState::Applied;
        Ok(())
    }

    /// Settle `Committing -> Failed`.
    pub fn complete_failed(&mut self) -> Result<(), KernelErrorCode> {
        if self.state != EffectReceiptState::Committing {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.state = EffectReceiptState::Failed;
        Ok(())
    }

    /// Settle `Committing -> Unknown` when transport/reply outcome is indeterminate.
    pub fn mark_unknown(&mut self) -> Result<(), KernelErrorCode> {
        if self.state != EffectReceiptState::Committing {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.state = EffectReceiptState::Unknown;
        Ok(())
    }

    /// Request cancellation: succeeds ONLY before commit (`Ready -> Cancelled`); NEVER overrides
    /// `Committing`, `Applied`, or `Unknown`.
    pub fn request_cancel(&mut self) -> Result<(), KernelErrorCode> {
        if !self.registered {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        if self.state == EffectReceiptState::Ready {
            self.state = EffectReceiptState::Cancelled;
            return Ok(());
        }
        self.cancel_rejected_count = self.cancel_rejected_count.saturating_add(1);
        Err(KernelErrorCode::InvalidRequest)
    }

    /// Reconcile `Unknown -> {Applied, Failed}` after explicit out-of-band state inspection.
    pub fn reconcile_unknown(
        &mut self,
        outcome: EffectReconcileOutcome,
    ) -> Result<(), KernelErrorCode> {
        if self.state != EffectReceiptState::Unknown {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.state = match outcome {
            EffectReconcileOutcome::Applied => EffectReceiptState::Applied,
            EffectReconcileOutcome::Failed => EffectReceiptState::Failed,
        };
        Ok(())
    }

    /// Blind retry is permitted ONLY when `Failed` (never when `Committing`, `Applied`, or `Unknown`).
    #[inline]
    #[must_use]
    pub const fn may_blind_retry(&self) -> bool {
        self.registered && matches!(self.state, EffectReceiptState::Failed)
    }

    /// Project this in-memory FSM into a CRC32C-sealed 64 B [`os_abi::DurableEffectReceipt`]
    /// for atomic `STORAGED.ELF` persistence (`EFFECT_RECEIPT_VAULT_OBJ_ID = 0x0001_0031`).
    #[must_use]
    pub const fn to_durable_receipt(
        &self,
        commit_version: u64,
        recovery_deadline_tick: u64,
        domain_id: u16,
        op_code: u16,
    ) -> os_abi::DurableEffectReceipt {
        os_abi::DurableEffectReceipt::new_sealed(
            self.keys.create_key,
            self.keys.instance_id,
            self.keys.effect_key,
            self.plan_digest,
            commit_version,
            recovery_deadline_tick,
            self.state as u8,
            0,
            domain_id,
            op_code,
        )
    }

    /// Hydrate an in-memory [`EffectReceiptFsm`] directly from a CRC32C-verified durable receipt.
    pub fn from_durable_receipt(
        rec: &os_abi::DurableEffectReceipt,
    ) -> Result<Self, KernelErrorCode> {
        if rec.magic != os_abi::DURABLE_RECEIPT_MAGIC || rec.compute_crc() != rec.crc32c {
            return Err(KernelErrorCode::InternalCorruption);
        }
        if !rec.has_valid_identity() {
            return Err(KernelErrorCode::InvalidField);
        }
        let state = match rec.state {
            0 => EffectReceiptState::Ready,
            1 => EffectReceiptState::Committing,
            2 => EffectReceiptState::Applied,
            3 => EffectReceiptState::Failed,
            4 => EffectReceiptState::Unknown,
            5 => EffectReceiptState::Cancelled,
            _ => return Err(KernelErrorCode::InvalidField),
        };
        Ok(Self {
            keys: EffectKeyTriple {
                create_key: rec.create_key,
                instance_id: rec.instance_id,
                effect_key: rec.effect_key,
            },
            plan_digest: rec.plan_digest,
            state,
            registered: true,
            cancel_rejected_count: 0,
        })
    }
}
