//! Unified zero-copy Plan 9 plumber router (Ring 1 OS service): authenticated badge identity,
//! canonical TLV attribute validator, hop limits, and single zero-copy `FixedBuf` event ring.

use os_abi::bitset_pool::SlotMask64;
use os_abi::constants::{SVC_MAX_PLUMB_ATTR_BYTES, SVC_MAX_PLUMB_HOPS};
use os_abi::error::KernelErrorCode;
use os_abi::fixed_ring::FixedRing;
use os_abi::tlv::validate_args_tlv_v2;

pub const PLUMBER_MAX_HOPS: u8 = SVC_MAX_PLUMB_HOPS;
pub const PLUMBER_MAX_ATTRS_BYTES: usize = SVC_MAX_PLUMB_ATTR_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PlumberRule {
    pub rule_id: u32,
    pub source_domain: u32,
    pub dest_domain: u32,
    pub event_kind: u16,
    pub max_hops: u8,
}

/// Caller-supplied dispatch hints; plumber never treats these as authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PlumberDispatch {
    pub event_kind: u16,
    pub requires_approval: bool,
    pub destructive: bool,
    pub hops_so_far: u8,
}

/// Validate canonical TLV attributes (`[u16 tag][u16 len][value]...`, bounded <= 16 items).
pub fn validate_attrs(bytes: &[u8]) -> Result<usize, KernelErrorCode> {
    if bytes.len() > PLUMBER_MAX_ATTRS_BYTES {
        return Err(KernelErrorCode::InvalidLength);
    }
    let count = validate_args_tlv_v2(bytes)?;
    if count > 16 {
        return Err(KernelErrorCode::InvalidLength);
    }
    Ok(count)
}

/// Zero-copy event referencing a pre-registered `FixedBufTable` window (no inline payload copy).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PlumberRefEvent {
    pub event_id: u64,
    pub rule_id: u32,
    pub source_domain: u32,
    pub dest_domain: u32,
    pub event_kind: u16,
    pub buf_slot: u16,
    pub sender_badge: u64,
    pub buf_offset: u32,
    pub buf_len: u32,
    pub hops: u8,
}

/// Single-ring zero-copy Plan 9 plumber router (`R <= 64`, zero heap, O(1) bitmask rule lookup).
#[derive(Debug, Clone)]
pub struct PlumberRouter<const R: usize, const E: usize> {
    rule_active: SlotMask64<R>,
    rule_ids: [u32; R],
    rules: [PlumberRule; R],
    ref_events: FixedRing<PlumberRefEvent, E>,
    next_event_id: u64,
}

impl<const R: usize, const E: usize> Default for PlumberRouter<R, E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const R: usize, const E: usize> PlumberRouter<R, E> {
    const EMPTY_EVENT: PlumberRefEvent = PlumberRefEvent {
        event_id: 0,
        rule_id: 0,
        source_domain: 0,
        dest_domain: 0,
        event_kind: 0,
        buf_slot: 0,
        sender_badge: 0,
        buf_offset: 0,
        buf_len: 0,
        hops: 0,
    };

    #[must_use]
    pub const fn new() -> Self {
        Self {
            rule_active: SlotMask64::new(),
            rule_ids: [0u32; R],
            rules: [const {
                PlumberRule {
                    rule_id: 0,
                    source_domain: 0,
                    dest_domain: 0,
                    event_kind: 0,
                    max_hops: 0,
                }
            }; R],
            ref_events: FixedRing::new_filled(Self::EMPTY_EVENT),
            next_event_id: 1,
        }
    }

    #[inline]
    fn find_rule(&self, rule_id: u32) -> Option<PlumberRule> {
        for idx in self.rule_active.iter() {
            if self.rule_ids[idx] == rule_id {
                return Some(self.rules[idx]);
            }
        }
        None
    }

    pub fn add_rule(
        &mut self,
        rule_id: u32,
        source_domain: u32,
        dest_domain: u32,
        event_kind: u16,
        max_hops: u8,
    ) -> Result<(), KernelErrorCode> {
        if rule_id == 0
            || source_domain == 0
            || dest_domain == 0
            || event_kind == 0
            || max_hops == 0
            || max_hops > PLUMBER_MAX_HOPS
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.find_rule(rule_id).is_some() {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let Some(slot) = self.rule_active.alloc() else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        self.rule_ids[slot] = rule_id;
        self.rules[slot] = PlumberRule {
            rule_id,
            source_domain,
            dest_domain,
            event_kind,
            max_hops,
        };
        Ok(())
    }

    /// Zero-copy high-throughput dispatch referencing a pre-registered `FixedBuf` slice.
    // ALLOW_REASON: flat zero-copy dispatch fields avoiding heap wrapper allocation.
    #[allow(clippy::too_many_arguments)]
    pub fn dispatch_ref(
        &mut self,
        rule_id: u32,
        authenticated_domain: u32,
        sender_badge: u64,
        buf_slot: u16,
        buf_offset: u32,
        buf_len: u32,
        input: &PlumberDispatch,
    ) -> Result<u64, KernelErrorCode> {
        if sender_badge == 0 || authenticated_domain == 0 {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        let Some(rule) = self.find_rule(rule_id) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if rule.source_domain != authenticated_domain || rule.event_kind != input.event_kind {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        if input.requires_approval || input.destructive {
            return Err(KernelErrorCode::ApprovalRequired);
        }
        let next_hop = input
            .hops_so_far
            .checked_add(1)
            .ok_or(KernelErrorCode::Overrun)?;
        if next_hop > rule.max_hops.min(PLUMBER_MAX_HOPS) {
            return Err(KernelErrorCode::Overrun);
        }
        if self.ref_events.is_full() {
            return Err(KernelErrorCode::BackpressureFull);
        }
        let event_id = self.next_event_id;
        self.next_event_id = self
            .next_event_id
            .checked_add(1)
            .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
        self.ref_events.push(PlumberRefEvent {
            event_id,
            rule_id,
            source_domain: authenticated_domain,
            dest_domain: rule.dest_domain,
            event_kind: rule.event_kind,
            buf_slot,
            sender_badge,
            buf_offset,
            buf_len,
            hops: next_hop,
        })?;
        Ok(event_id)
    }

    pub fn pop_ref_event(&mut self) -> Option<PlumberRefEvent> {
        self.ref_events.pop()
    }

    #[must_use]
    pub const fn pending(&self) -> usize {
        self.ref_events.len()
    }

    /// Remove all plumber rules sourced from or destined to `domain_id` on service teardown.
    pub fn remove_rules_by_domain(&mut self, domain_id: u32) -> usize {
        let mut removed = 0usize;
        for idx in self.rule_active.iter() {
            let r = self.rules[idx];
            if r.source_domain == domain_id || r.dest_domain == domain_id {
                self.rule_active.clear(idx);
                self.rule_ids[idx] = 0;
                removed += 1;
            }
        }
        removed
    }
}
