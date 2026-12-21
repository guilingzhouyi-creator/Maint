//! Zero-heap multi-pointer & dual-mouse scroll-wheel monitor (`DualPointerArbitrator<MAX_MICE>`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Supports simultaneous physical mice (e.g. PS/2 + VirtIO + dual USB-HID mice) in both
//! [`MultiPointerMode::MergedAggregate`] (console default: all mice scroll while preserving
//! hardware `device_uid` provenance) and [`MultiPointerMode::IndependentDual`] (Mouse #0 `Primary`
//! + Mouse #1 `Secondary` with isolated per-mouse state, coordinates, and fault teardown).

use os_abi::error::KernelErrorCode;
use os_abi::pointer_abi::{
    INPUT_CAP_ALL, MultiPointerMode, PTR_FLAG_COALESCED, PTR_FLAG_RELATIVE, PointerEventKind,
    PointerEventV2, PointerSeatRole,
};

use crate::pointer_fsm::PointerSample;

/// Per-mouse live runtime slot tracked inside [`DualPointerArbitrator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PointerDeviceSlot {
    pub active: bool,
    pub device_uid: u32,
    pub bus_kind: u8,
    pub seat_role: PointerSeatRole,
    pub pointer_slot: u8,
    pub cap_flags: u32,
    pub buttons: u8,
    pub abs_x: i32,
    pub abs_y: i32,
    pub events_emitted: u64,
    pub wheel_ticks_total: i64,
    pub fault_count: u32,
}

/// Zero-heap dual/multi-mouse monitor with policy-switchable arbitration and wheel coalescing.
#[derive(Debug, Clone)]
pub struct DualPointerArbitrator<const MAX_MICE: usize = 4> {
    mode: MultiPointerMode,
    slots: [PointerDeviceSlot; MAX_MICE],
    active_count: usize,
    total_events: u64,
    coalesced_events: u64,
}

impl<const MAX_MICE: usize> Default for DualPointerArbitrator<MAX_MICE> {
    fn default() -> Self {
        Self::new(MultiPointerMode::MergedAggregate)
    }
}

impl<const MAX_MICE: usize> DualPointerArbitrator<MAX_MICE> {
    #[must_use]
    pub const fn new(mode: MultiPointerMode) -> Self {
        assert!(MAX_MICE > 0 && MAX_MICE <= 16);
        Self {
            mode,
            slots: [PointerDeviceSlot {
                active: false,
                device_uid: 0,
                bus_kind: 0,
                seat_role: PointerSeatRole::Aux,
                pointer_slot: 0,
                cap_flags: 0,
                buttons: 0,
                abs_x: 0,
                abs_y: 0,
                events_emitted: 0,
                wheel_ticks_total: 0,
                fault_count: 0,
            }; MAX_MICE],
            active_count: 0,
            total_events: 0,
            coalesced_events: 0,
        }
    }

    #[inline]
    #[must_use]
    pub const fn mode(&self) -> MultiPointerMode {
        self.mode
    }

    pub fn set_mode(&mut self, mode: MultiPointerMode) {
        self.mode = mode;
    }

    #[inline]
    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.active_count
    }

    #[inline]
    #[must_use]
    pub const fn total_events(&self) -> u64 {
        self.total_events
    }

    #[inline]
    #[must_use]
    pub const fn coalesced_events(&self) -> u64 {
        self.coalesced_events
    }

    #[must_use]
    pub fn slot_by_uid(&self, device_uid: u32) -> Option<&PointerDeviceSlot> {
        self.slots
            .iter()
            .find(|s| s.active && s.device_uid == device_uid)
    }

    #[must_use]
    pub fn slot_by_index(&self, idx: usize) -> Option<&PointerDeviceSlot> {
        self.slots.get(idx).filter(|s| s.active)
    }

    fn assign_seat_role(&self) -> PointerSeatRole {
        let has_primary = self
            .slots
            .iter()
            .any(|s| s.active && s.seat_role == PointerSeatRole::Primary);
        if !has_primary {
            return PointerSeatRole::Primary;
        }
        let has_secondary = self
            .slots
            .iter()
            .any(|s| s.active && s.seat_role == PointerSeatRole::Secondary);
        if !has_secondary {
            return PointerSeatRole::Secondary;
        }
        PointerSeatRole::Aux
    }

    /// Attach a physical pointer device dynamically (assigns `Primary` -> `Secondary` -> `Aux`).
    pub fn attach_device(
        &mut self,
        device_uid: u32,
        bus_kind: u8,
        cap_flags: u32,
        focus_generation: u64,
    ) -> Result<PointerEventV2, KernelErrorCode> {
        if device_uid == 0 || (cap_flags & !INPUT_CAP_ALL) != 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.slot_by_uid(device_uid).is_some() {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let Some(idx) = self.slots.iter().position(|s| !s.active) else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        let role = self.assign_seat_role();
        self.slots[idx] = PointerDeviceSlot {
            active: true,
            device_uid,
            bus_kind,
            seat_role: role,
            pointer_slot: idx as u8,
            cap_flags,
            buttons: 0,
            abs_x: 0,
            abs_y: 0,
            events_emitted: 0,
            wheel_ticks_total: 0,
            fault_count: 0,
        };
        self.active_count += 1;
        Ok(PointerEventV2::new(
            PointerEventKind::DeviceAttach,
            0,
            device_uid,
            0,
            idx as u8,
            0,
            0,
            0,
            0,
            role,
            focus_generation,
        ))
    }

    /// Detach or fault-isolate one physical mouse without affecting any sibling pointer slot.
    pub fn detach_device(
        &mut self,
        device_uid: u32,
        faulted: bool,
        focus_generation: u64,
    ) -> Option<PointerEventV2> {
        let idx = self
            .slots
            .iter()
            .position(|s| s.active && s.device_uid == device_uid)?;
        let role = self.slots[idx].seat_role;
        self.slots[idx].active = false;
        self.slots[idx].buttons = 0;
        if faulted {
            self.slots[idx].fault_count = self.slots[idx].fault_count.saturating_add(1);
        }
        self.active_count = self.active_count.saturating_sub(1);
        Some(PointerEventV2::new(
            PointerEventKind::DeviceDetach,
            0,
            device_uid,
            0,
            idx as u8,
            0,
            0,
            0,
            0,
            role,
            focus_generation,
        ))
    }

    /// Ingest one normalized [`PointerSample`] from `device_uid` and emit a validated [`PointerEventV2`].
    pub fn ingest_sample(
        &mut self,
        device_uid: u32,
        sample: PointerSample,
        focus_generation: u64,
    ) -> Result<PointerEventV2, KernelErrorCode> {
        let Some(slot) = self
            .slots
            .iter_mut()
            .find(|s| s.active && s.device_uid == device_uid)
        else {
            return Err(KernelErrorCode::InvalidField);
        };
        let btn_changed = sample.buttons != slot.buttons;
        slot.buttons = sample.buttons;
        slot.abs_x = slot.abs_x.saturating_add(i32::from(sample.dx));
        slot.abs_y = slot.abs_y.saturating_add(i32::from(sample.dy));
        slot.events_emitted = slot.events_emitted.saturating_add(1);
        slot.wheel_ticks_total = slot
            .wheel_ticks_total
            .saturating_add(i64::from(sample.wheel_v));
        let kind = if sample.wheel_v != 0 || sample.wheel_h != 0 {
            PointerEventKind::Wheel
        } else if btn_changed {
            PointerEventKind::Button
        } else {
            PointerEventKind::Move
        };
        let out_slot = match self.mode {
            MultiPointerMode::MergedAggregate => 0,
            MultiPointerMode::IndependentDual => slot.pointer_slot,
        };
        self.total_events = self.total_events.saturating_add(1);
        Ok(PointerEventV2::new(
            kind,
            PTR_FLAG_RELATIVE,
            device_uid,
            sample.buttons,
            out_slot,
            sample.dx,
            sample.dy,
            sample.wheel_v,
            sample.wheel_h,
            slot.seat_role,
            focus_generation,
        ))
    }

    /// Coalesce consecutive scroll-wheel events from the same `device_uid` inside a bounded batch
    /// to prevent burst queue overflow while preserving exact net vertical/horizontal wheel totals.
    pub fn push_coalesced(
        &mut self,
        batch: &mut [PointerEventV2],
        len: &mut usize,
        ev: PointerEventV2,
    ) -> bool {
        if ev.event_kind == PointerEventKind::Wheel as u8 && *len > 0 {
            let prev = &mut batch[*len - 1];
            if prev.event_kind == PointerEventKind::Wheel as u8
                && prev.device_uid == ev.device_uid
                && prev.pointer_slot == ev.pointer_slot
                && prev.buttons == ev.buttons
                && prev.focus_generation == ev.focus_generation
            {
                prev.wheel_v = prev.wheel_v.saturating_add(ev.wheel_v);
                prev.wheel_h = prev.wheel_h.saturating_add(ev.wheel_h);
                prev.flags |= PTR_FLAG_COALESCED;
                self.coalesced_events = self.coalesced_events.saturating_add(1);
                return true;
            }
        }
        if *len >= batch.len() {
            return false;
        }
        batch[*len] = ev;
        *len += 1;
        true
    }
}
