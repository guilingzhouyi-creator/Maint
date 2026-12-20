//! Isolated CPL3 Input Driver Loop Host (`InputDriverHost`, `#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::constants::{UI_INPUT_MAX_DRAIN_PER_TICK, UI_INPUT_RING_CAPACITY};
use os_abi::device_abi::DriverClassId;
use os_abi::driver_loop::{
    DriverControlCmd, DriverHostControlState, DriverHostHealth, DriverHostPort, PollBudget,
};
use os_abi::error::KernelErrorCode;
use os_abi::fixed_ring::FixedRing;
use os_abi::input_abi::{InputQueueGrantV2, KeyEventV2};
use os_abi::procmgr_abi::HeartbeatFrameV2;

use crate::scancode_fsm::ScancodeSet1Fsm;

/// CPL3 Input Driver Domain Loop Host aligned 1:1 with `DriverDomainLoop` `D0..=D5`.
#[derive(Debug, Clone)]
pub struct InputDriverHost<const Q: usize = UI_INPUT_RING_CAPACITY> {
    grant: Option<InputQueueGrantV2>,
    ctrl: DriverHostControlState,
    raw_bytes: FixedRing<u8, Q>,
    events_out: FixedRing<KeyEventV2, Q>,
    fsm: ScancodeSet1Fsm,
    focus_generation: u64,
    in_flight_raw: u16,
    events_emitted: u64,
    dropped_overflow: u64,
}

impl<const Q: usize> Default for InputDriverHost<Q> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const Q: usize> InputDriverHost<Q> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            grant: None,
            ctrl: DriverHostControlState::new(),
            raw_bytes: FixedRing::new_filled(0),
            events_out: FixedRing::new_filled(KeyEventV2::empty()),
            fsm: ScancodeSet1Fsm::new(),
            focus_generation: 1,
            in_flight_raw: 0,
            events_emitted: 0,
            dropped_overflow: 0,
        }
    }

    pub fn attach_queue_grant(&mut self, grant: InputQueueGrantV2) -> Result<(), KernelErrorCode> {
        grant.validate()?;
        self.focus_generation = grant.focus_generation.max(1);
        self.grant = Some(grant);
        Ok(())
    }

    /// Update active compositor `focus_generation` and flush stale undelivered key events.
    pub fn set_focus_generation(&mut self, next_gen: u64) {
        if next_gen > self.focus_generation {
            self.focus_generation = next_gen;
            self.events_out.clear();
        }
    }

    pub fn push_control(&mut self, cmd: DriverControlCmd) {
        self.ctrl.push_control(cmd);
    }

    pub fn push_raw_scancode(&mut self, byte: u8) -> Result<(), KernelErrorCode> {
        if self.ctrl.is_quarantined() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.raw_bytes.push(byte)
    }

    #[must_use]
    pub fn pop_key_event(&mut self) -> Option<KeyEventV2> {
        self.events_out.pop()
    }

    #[must_use]
    pub const fn events_emitted(&self) -> u64 {
        self.events_emitted
    }

    #[must_use]
    pub const fn dropped_overflow(&self) -> u64 {
        self.dropped_overflow
    }

    #[must_use]
    pub const fn is_quarantined(&self) -> bool {
        self.ctrl.is_quarantined()
    }

    #[must_use]
    pub const fn last_heartbeat(&self) -> Option<HeartbeatFrameV2> {
        self.ctrl.last_heartbeat()
    }
}

impl<const Q: usize> DriverHostPort for InputDriverHost<Q> {
    fn driver_class_id(&self) -> DriverClassId {
        DriverClassId::INPUT
    }

    fn poll_control(&mut self) -> DriverControlCmd {
        self.ctrl.poll_control()
    }

    fn intake_and_submit(
        &mut self,
        max_sqes: usize,
        expected_epoch: u32,
    ) -> Result<usize, KernelErrorCode> {
        if self.ctrl.is_quarantined() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if let Some(g) = self.grant
            && g.revocation_epoch != expected_epoch
        {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        let cap = max_sqes.min(UI_INPUT_MAX_DRAIN_PER_TICK);
        let avail = self.raw_bytes.len().min(cap);
        self.in_flight_raw = avail as u16;
        Ok(avail)
    }

    fn harvest_completions(&mut self, now_tick: u64) -> Result<usize, KernelErrorCode> {
        let mut produced = 0usize;
        let to_decode = usize::from(self.in_flight_raw);
        self.in_flight_raw = 0;
        for _ in 0..to_decode {
            let Some(b) = self.raw_bytes.pop() else {
                break;
            };
            if let Some(ev) = self.fsm.feed_byte(b, self.focus_generation, now_tick) {
                if self.events_out.push(ev).is_ok() {
                    self.events_emitted = self.events_emitted.saturating_add(1);
                    produced += 1;
                } else {
                    self.dropped_overflow = self.dropped_overflow.saturating_add(1);
                }
            }
        }
        Ok(produced)
    }

    fn in_flight_count(&self) -> u16 {
        self.in_flight_raw
    }

    fn abort_and_quarantine(&mut self, _fault_code: u16) {
        self.ctrl.mark_quarantined();
        self.grant = None;
        self.raw_bytes.clear();
        self.events_out.clear();
        self.in_flight_raw = 0;
    }

    fn emit_heartbeat(&mut self, frame: HeartbeatFrameV2) {
        self.ctrl.emit_heartbeat(frame);
    }

    fn poll_budget(&self) -> PollBudget {
        PollBudget {
            max_items: UI_INPUT_MAX_DRAIN_PER_TICK as u16,
            irq_rearm_watermark: 1,
        }
    }

    fn health_snapshot(&self) -> DriverHostHealth {
        DriverHostHealth {
            class_id: DriverClassId::INPUT,
            in_flight: self.in_flight_raw,
            irq_armed: self.in_flight_raw == 0,
            quarantined: self.ctrl.is_quarantined(),
            completed_total: self.events_emitted,
        }
    }
}
