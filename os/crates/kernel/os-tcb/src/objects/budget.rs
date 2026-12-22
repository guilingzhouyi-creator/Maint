//! MCS `BudgetContext` (strictly conserved delegation + atomic reclaim) and `SchedulingContext`
//! (seL4 MCS time-budgeted scheduling with bounded IPC donation depth `<= 4`).

use os_abi::error::KernelErrorCode;
use os_abi::policy::BudgetContextDesc;

/// Maximum nested synchronous IPC scheduling-context donation depth.
pub const MAX_IPC_DONATION_DEPTH: u8 = 4;

/// Deterministic blast-radius budget context bound to a domain/TCB.
///
/// Conservation invariant per dimension (`targets`, `bytes`, `deletes`):
/// `consumed + delegated + unallocated == max`, where `remaining == unallocated`.
/// Deriving a child context atomically carves quota from the parent (`delegated += child_max`),
/// preventing sibling oversubscription; reclaiming refunds strictly unused quota once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetContext {
    pub id: u32,
    pub generation: u32,
    pub owner_domain_id: u32,
    pub parent_id: u32,
    pub parent_generation: u32,
    pub epoch: u64,
    pub max_targets: u64,
    pub max_bytes: u64,
    pub max_deletes: u64,
    pub max_subprocesses: u32,
    pub consumed_targets: u64,
    pub consumed_bytes: u64,
    pub consumed_deletes: u64,
    pub consumed_subprocesses: u32,
    pub delegated_targets: u64,
    pub delegated_bytes: u64,
    pub delegated_deletes: u64,
    pub revoked: bool,
    pub reclaimed: bool,
}

impl BudgetContext {
    pub fn from_desc(desc: &BudgetContextDesc) -> Result<Self, KernelErrorCode> {
        desc.validate()?;
        let budgets = Self {
            id: desc.id,
            generation: desc.generation,
            owner_domain_id: desc.owner_domain_id,
            parent_id: desc.parent_id,
            parent_generation: desc.parent_generation,
            epoch: desc.epoch,
            max_targets: desc.max_targets,
            max_bytes: desc.max_bytes,
            max_deletes: desc.max_deletes,
            max_subprocesses: desc.max_subprocesses,
            consumed_targets: desc.consumed_targets,
            consumed_bytes: desc.consumed_bytes,
            consumed_deletes: desc.consumed_deletes,
            consumed_subprocesses: desc.consumed_subprocesses,
            delegated_targets: 0,
            delegated_bytes: 0,
            delegated_deletes: 0,
            revoked: false,
            reclaimed: false,
        };
        if budgets.consumed_subprocesses > 0 {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        if !budgets.is_conserved() {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        Ok(budgets)
    }

    /// True iff `consumed + delegated <= max` holds across all conserved dimensions without overflow.
    #[must_use]
    pub const fn is_conserved(&self) -> bool {
        let Some(t) = self.consumed_targets.checked_add(self.delegated_targets) else {
            return false;
        };
        let Some(b) = self.consumed_bytes.checked_add(self.delegated_bytes) else {
            return false;
        };
        let Some(d) = self.consumed_deletes.checked_add(self.delegated_deletes) else {
            return false;
        };
        t <= self.max_targets && b <= self.max_bytes && d <= self.max_deletes
    }

    #[must_use]
    pub const fn remaining_targets(&self) -> u64 {
        self.max_targets
            .saturating_sub(self.consumed_targets.saturating_add(self.delegated_targets))
    }

    #[must_use]
    pub const fn remaining_bytes(&self) -> u64 {
        self.max_bytes
            .saturating_sub(self.consumed_bytes.saturating_add(self.delegated_bytes))
    }

    #[must_use]
    pub const fn remaining_deletes(&self) -> u64 {
        self.max_deletes
            .saturating_sub(self.consumed_deletes.saturating_add(self.delegated_deletes))
    }

    /// Validate without mutating whether `charge` fits within remaining unallocated budget.
    pub const fn can_charge(
        &self,
        targets: u64,
        bytes: u64,
        deletes: u64,
        subprocesses: u32,
    ) -> Result<(), KernelErrorCode> {
        if self.revoked || self.reclaimed {
            return Err(KernelErrorCode::BudgetContextRevoked);
        }
        if subprocesses > 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let Some(next_targets) = self.consumed_targets.checked_add(targets) else {
            return Err(KernelErrorCode::BudgetExhausted);
        };
        let Some(next_bytes) = self.consumed_bytes.checked_add(bytes) else {
            return Err(KernelErrorCode::BudgetExhausted);
        };
        let Some(next_deletes) = self.consumed_deletes.checked_add(deletes) else {
            return Err(KernelErrorCode::BudgetExhausted);
        };
        let Some(total_targets) = next_targets.checked_add(self.delegated_targets) else {
            return Err(KernelErrorCode::BudgetExhausted);
        };
        let Some(total_bytes) = next_bytes.checked_add(self.delegated_bytes) else {
            return Err(KernelErrorCode::BudgetExhausted);
        };
        let Some(total_deletes) = next_deletes.checked_add(self.delegated_deletes) else {
            return Err(KernelErrorCode::BudgetExhausted);
        };
        if total_targets > self.max_targets
            || total_bytes > self.max_bytes
            || total_deletes > self.max_deletes
        {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        Ok(())
    }

    /// Atomically pre-charge the authoritative `ChargeVector` before side effects.
    /// Zero-PTY is absolute: any subprocess charge is rejected for agent callers.
    pub fn charge(
        &mut self,
        targets: u64,
        bytes: u64,
        deletes: u64,
        subprocesses: u32,
    ) -> Result<(), KernelErrorCode> {
        self.can_charge(targets, bytes, deletes, subprocesses)?;
        self.consumed_targets += targets;
        self.consumed_bytes += bytes;
        self.consumed_deletes += deletes;
        Ok(())
    }

    /// Atomically carve a child budget context from the parent's unallocated remainder.
    /// Sibling children can never oversubscribe the parent's quota (`consumed + delegated <= max`).
    pub fn derive_child(
        &mut self,
        id: u32,
        generation: u32,
        child_targets: u64,
        child_bytes: u64,
        child_deletes: u64,
    ) -> Result<Self, KernelErrorCode> {
        if self.revoked || self.reclaimed {
            return Err(KernelErrorCode::BudgetContextRevoked);
        }
        if id == 0 || generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if child_targets > self.remaining_targets()
            || child_bytes > self.remaining_bytes()
            || child_deletes > self.remaining_deletes()
        {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        let next_del_targets = self
            .delegated_targets
            .checked_add(child_targets)
            .ok_or(KernelErrorCode::BudgetExhausted)?;
        let next_del_bytes = self
            .delegated_bytes
            .checked_add(child_bytes)
            .ok_or(KernelErrorCode::BudgetExhausted)?;
        let next_del_deletes = self
            .delegated_deletes
            .checked_add(child_deletes)
            .ok_or(KernelErrorCode::BudgetExhausted)?;
        self.delegated_targets = next_del_targets;
        self.delegated_bytes = next_del_bytes;
        self.delegated_deletes = next_del_deletes;
        Ok(Self {
            id,
            generation,
            owner_domain_id: self.owner_domain_id,
            parent_id: self.id,
            parent_generation: self.generation,
            epoch: self.epoch,
            max_targets: child_targets,
            max_bytes: child_bytes,
            max_deletes: child_deletes,
            max_subprocesses: 0,
            consumed_targets: 0,
            consumed_bytes: 0,
            consumed_deletes: 0,
            consumed_subprocesses: 0,
            delegated_targets: 0,
            delegated_bytes: 0,
            delegated_deletes: 0,
            revoked: false,
            reclaimed: false,
        })
    }

    /// Atomically revoke and reclaim a direct child context exactly once, folding the child's
    /// consumed spend into the parent and returning strictly unused quota to parent remainder.
    pub fn reclaim_child(&mut self, child: &mut Self) -> Result<(), KernelErrorCode> {
        if child.parent_id != self.id || child.parent_generation != self.generation {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        if child.reclaimed {
            return Err(KernelErrorCode::BudgetContextRevoked);
        }
        if child.delegated_targets != 0
            || child.delegated_bytes != 0
            || child.delegated_deletes != 0
        {
            // All grandchildren must be reclaimed before reclaiming an intermediate node.
            return Err(KernelErrorCode::InvalidRequest);
        }
        let next_del_targets = self
            .delegated_targets
            .checked_sub(child.max_targets)
            .ok_or(KernelErrorCode::InternalCorruption)?;
        let next_del_bytes = self
            .delegated_bytes
            .checked_sub(child.max_bytes)
            .ok_or(KernelErrorCode::InternalCorruption)?;
        let next_del_deletes = self
            .delegated_deletes
            .checked_sub(child.max_deletes)
            .ok_or(KernelErrorCode::InternalCorruption)?;
        let next_cons_targets = self
            .consumed_targets
            .checked_add(child.consumed_targets)
            .ok_or(KernelErrorCode::InternalCorruption)?;
        let next_cons_bytes = self
            .consumed_bytes
            .checked_add(child.consumed_bytes)
            .ok_or(KernelErrorCode::InternalCorruption)?;
        let next_cons_deletes = self
            .consumed_deletes
            .checked_add(child.consumed_deletes)
            .ok_or(KernelErrorCode::InternalCorruption)?;
        self.delegated_targets = next_del_targets;
        self.delegated_bytes = next_del_bytes;
        self.delegated_deletes = next_del_deletes;
        self.consumed_targets = next_cons_targets;
        self.consumed_bytes = next_cons_bytes;
        self.consumed_deletes = next_cons_deletes;
        child.revoked = true;
        child.reclaimed = true;
        Ok(())
    }

    /// Monotonic revocation: once revoked a context never becomes usable again.
    pub fn revoke(&mut self) {
        self.revoked = true;
    }
}

/// seL4 MCS-inspired periodic CPU scheduling context with bounded synchronous IPC donation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedulingContext {
    pub id: u32,
    pub generation: u32,
    pub budget_ticks: u64,
    pub period_ticks: u64,
    pub remaining_ticks: u64,
    pub period_start_tick: u64,
    pub priority_ceiling: u8,
    pub donation_depth: u8,
    pub revoked: bool,
}

impl SchedulingContext {
    pub fn new(
        id: u32,
        generation: u32,
        budget_ticks: u64,
        period_ticks: u64,
        now_tick: u64,
        priority_ceiling: u8,
    ) -> Result<Self, KernelErrorCode> {
        if id == 0 || generation == 0 || budget_ticks == 0 || period_ticks < budget_ticks {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            id,
            generation,
            budget_ticks,
            period_ticks,
            remaining_ticks: budget_ticks,
            period_start_tick: now_tick,
            priority_ceiling,
            donation_depth: 0,
            revoked: false,
        })
    }

    /// Replenish budget when a full period has elapsed; never replenishes early or backward.
    pub fn refill_if_elapsed(&mut self, now_tick: u64) {
        if self.revoked || now_tick < self.period_start_tick {
            return;
        }
        let elapsed = now_tick - self.period_start_tick;
        if elapsed >= self.period_ticks {
            let periods = elapsed / self.period_ticks;
            self.period_start_tick = self
                .period_start_tick
                .saturating_add(periods.saturating_mul(self.period_ticks));
            self.remaining_ticks = self.budget_ticks;
        }
    }

    /// Charge execution ticks against the active period; returns `BudgetExhausted` on overrun.
    pub fn charge_ticks(&mut self, now_tick: u64, ticks: u64) -> Result<u64, KernelErrorCode> {
        if self.revoked {
            return Err(KernelErrorCode::BudgetContextRevoked);
        }
        self.refill_if_elapsed(now_tick);
        let next = self
            .remaining_ticks
            .checked_sub(ticks)
            .ok_or(KernelErrorCode::BudgetExhausted)?;
        self.remaining_ticks = next;
        Ok(next)
    }

    /// Donate remaining scheduling budget across a synchronous IPC hop (`depth <= 4`).
    pub fn donate_to_server(&mut self) -> Result<u8, KernelErrorCode> {
        if self.revoked {
            return Err(KernelErrorCode::BudgetContextRevoked);
        }
        if self.remaining_ticks == 0 {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        if self.donation_depth >= MAX_IPC_DONATION_DEPTH {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        self.donation_depth += 1;
        Ok(self.donation_depth)
    }

    /// Return a previously donated scheduling context when a server replies or faults.
    pub fn return_donation(&mut self) -> Result<u8, KernelErrorCode> {
        if self.donation_depth == 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.donation_depth -= 1;
        Ok(self.donation_depth)
    }

    pub fn revoke(&mut self) {
        self.revoked = true;
        self.remaining_ticks = 0;
    }
}
