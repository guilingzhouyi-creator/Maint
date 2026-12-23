//! Zero-division adaptive NAPI Poll -> IRQ interrupt moderation controller.
//!
//! Shared across Tier 1 isolated drivers so cold start and idle windows park cleanly in
//! IRQ-armed mode while sustained I/O bursts stay in low-latency zero-trap polling mode.

use os_abi::driver_loop::PollBudget;

/// Adaptive hybrid Poll/IRQ hysteresis controller (0 heap, 0 runtime `%`, `.bss`-safe).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterruptModerationController {
    poll_spins_budget: u32,
    idle_spins: u32,
    irq_armed: bool,
    poll_completions: u64,
    irq_acks_issued: u64,
    irq_transitions: u64,
}

impl InterruptModerationController {
    /// Construct a new controller starting in IRQ-armed idle mode with `poll_spins_budget` spins.
    #[must_use]
    pub const fn new(poll_spins_budget: u32) -> Self {
        let budget = if poll_spins_budget == 0 {
            1
        } else {
            poll_spins_budget
        };
        Self {
            poll_spins_budget: budget,
            idle_spins: 0,
            irq_armed: true,
            poll_completions: 0,
            irq_acks_issued: 0,
            irq_transitions: 0,
        }
    }

    /// Update the consecutive idle-spin threshold before parking back into IRQ-armed mode.
    #[inline]
    pub fn set_poll_spins_budget(&mut self, spins: u32) {
        self.poll_spins_budget = spins.max(1);
    }

    /// Notify the controller that new requests were submitted (disarms IRQ for active polling).
    #[inline(always)]
    pub fn on_submit(&mut self) {
        self.idle_spins = 0;
        if self.irq_armed {
            self.irq_armed = false;
            self.irq_transitions = self.irq_transitions.saturating_add(1);
        }
    }

    /// Record a harvest pass; returns `true` iff the driver should now re-arm hardware IRQs.
    #[inline]
    pub fn on_harvest(&mut self, harvested_count: usize, in_flight: u16) -> bool {
        if harvested_count > 0 {
            self.poll_completions = self.poll_completions.saturating_add(harvested_count as u64);
            self.idle_spins = 0;
            return false;
        }
        if in_flight == 0 {
            return self.on_idle_spin();
        }
        false
    }

    /// Record an idle poll spin with zero in-flight requests; returns `true` when IRQ is armed.
    #[inline]
    pub fn on_idle_spin(&mut self) -> bool {
        self.idle_spins = self.idle_spins.saturating_add(1);
        if self.idle_spins >= self.poll_spins_budget {
            if !self.irq_armed {
                self.irq_armed = true;
                self.irq_transitions = self.irq_transitions.saturating_add(1);
            }
            return true;
        }
        false
    }

    /// Record completions arriving after either an IRQ wakeup (acknowledges IRQ and enters burst
    /// poll) or during an active zero-IRQ burst poll window.
    #[inline]
    pub fn on_completion_wake(&mut self, done: usize) {
        self.idle_spins = 0;
        if self.irq_armed {
            self.irq_acks_issued = self.irq_acks_issued.saturating_add(1);
            self.irq_armed = false;
            self.irq_transitions = self.irq_transitions.saturating_add(1);
        } else {
            self.poll_completions = self.poll_completions.saturating_add(done as u64);
        }
    }

    /// Directly set IRQ armed state (for drivers handling explicit poll-budget IRQ re-arm).
    #[inline(always)]
    pub fn set_irq_armed(&mut self, armed: bool) {
        if self.irq_armed != armed {
            self.irq_armed = armed;
            self.irq_transitions = self.irq_transitions.saturating_add(1);
        }
    }

    /// Standard `DriverHostPort::handle_irq_or_rearm` policy with hysteresis and ACK counting.
    #[inline]
    pub fn handle_irq_or_rearm(
        &mut self,
        serviced_items: u16,
        in_flight: u16,
        budget: PollBudget,
    ) -> bool {
        let should_rearm = budget.should_rearm_irq(serviced_items, in_flight)
            && self.idle_spins >= self.poll_spins_budget;
        if should_rearm {
            if !self.irq_armed {
                self.irq_armed = true;
                self.irq_transitions = self.irq_transitions.saturating_add(1);
            }
            self.irq_acks_issued = self.irq_acks_issued.saturating_add(1);
        }
        should_rearm
    }

    /// Record an explicit hardware IRQ acknowledgment.
    #[inline(always)]
    pub fn record_irq_ack(&mut self) {
        self.irq_acks_issued = self.irq_acks_issued.saturating_add(1);
    }

    /// Park safely in IRQ-armed idle state during fault quarantine or hot-unplug teardown.
    #[inline]
    pub fn reset_on_quarantine(&mut self) {
        self.idle_spins = 0;
        self.irq_armed = true;
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_irq_armed(&self) -> bool {
        self.irq_armed
    }

    #[inline(always)]
    #[must_use]
    pub const fn poll_completions(&self) -> u64 {
        self.poll_completions
    }

    #[inline(always)]
    #[must_use]
    pub const fn irq_acks_issued(&self) -> u64 {
        self.irq_acks_issued
    }

    #[inline(always)]
    #[must_use]
    pub const fn irq_transitions(&self) -> u64 {
        self.irq_transitions
    }
}
