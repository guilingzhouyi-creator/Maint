//! Data-Oriented SoA 3-Tier Declarative Driver Match Engine (`DriverMatchTable<N>`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap):
//!
//! 1. **O(1) Exact `(bus_kind, vendor_id, device_id)` LUT (`exact_lut: [ExactLutEntry; 128]`)**:
//!    shift-XOR open-addressed hash table returning immediately when the highest-ranked matching
//!    exact rule outranks every non-exact rule (`slot < first_non_exact_slot`).
//! 2. **Descending `(score DESC, rule_id ASC)` Compact SoA Early-Exit**:
//!    rules are maintained in strictly descending specificity order inside `0..len`; the very first
//!    matching bit in ascending slot order is mathematically guaranteed to be the global optimum.
//! 3. **Bus-Bucket Bitset Pre-Filter (`bus_masks: [u64; 8]` | `wildcard_bus_mask`)**:
//!    only candidate rules for `dev.bus_kind` (plus bus-wildcard rules) are ever visited.

use os_abi::constants::{
    SVC_DEV_FLAG_ACS_ISOLATED, SVC_MATCH_BUS, SVC_MATCH_CLASS, SVC_MATCH_COMPAT_HASH,
    SVC_MATCH_DEVICE, SVC_MATCH_PROGIF, SVC_MATCH_REQUIRE_ACS, SVC_MATCH_SUBCLASS,
    SVC_MATCH_VENDOR,
};
use os_abi::device_abi::{DeviceDesc, DriverClassId, DriverMatchRule};
use os_abi::error::KernelErrorCode;

const EXACT_LUT_LEN: usize = 128;
const EXACT_LUT_MASK: usize = EXACT_LUT_LEN - 1;
const NO_EXACT_SLOT: u8 = u8::MAX;
const EXACT_REQ_MASK: u16 = SVC_MATCH_BUS | SVC_MATCH_VENDOR | SVC_MATCH_DEVICE;

/// Result returned when [`DriverMatchTable::match_device`] selects the highest-specificity rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatchedRule {
    pub rule: DriverMatchRule,
    pub specificity_score: u32,
}

#[inline(always)]
const fn pack_match_word(
    bus_kind: u16,
    vendor_id: u16,
    device_id: u16,
    class_code: u8,
    subclass: u8,
) -> u64 {
    ((bus_kind as u64) << 48)
        | ((vendor_id as u64) << 32)
        | ((device_id as u64) << 16)
        | ((class_code as u64) << 8)
        | (subclass as u64)
}

#[inline(always)]
const fn pack_match_mask(match_mask: u16) -> u64 {
    let mut mask = 0u64;
    if (match_mask & SVC_MATCH_BUS) != 0 {
        mask |= 0xFFFF_0000_0000_0000;
    }
    if (match_mask & SVC_MATCH_VENDOR) != 0 {
        mask |= 0x0000_FFFF_0000_0000;
    }
    if (match_mask & SVC_MATCH_DEVICE) != 0 {
        mask |= 0x0000_0000_FFFF_0000;
    }
    if (match_mask & SVC_MATCH_CLASS) != 0 {
        mask |= 0x0000_0000_0000_FF00;
    }
    if (match_mask & SVC_MATCH_SUBCLASS) != 0 {
        mask |= 0x0000_0000_0000_00FF;
    }
    mask
}

#[inline(always)]
const fn precompute_specificity_score(match_mask: u16, priority: u16) -> u32 {
    let mut score = (priority & 0x00FF) as u32;
    if (match_mask & (SVC_MATCH_VENDOR | SVC_MATCH_DEVICE)) == (SVC_MATCH_VENDOR | SVC_MATCH_DEVICE)
    {
        score |= 1u32 << 16;
    }
    if (match_mask & SVC_MATCH_COMPAT_HASH) != 0 {
        score |= 1u32 << 12;
    }
    let class_bits = (if (match_mask & SVC_MATCH_CLASS) != 0 {
        4u32
    } else {
        0
    }) | (if (match_mask & SVC_MATCH_SUBCLASS) != 0 {
        2u32
    } else {
        0
    }) | (if (match_mask & SVC_MATCH_PROGIF) != 0 {
        1u32
    } else {
        0
    });
    score |= class_bits << 8;
    if (match_mask & SVC_MATCH_VENDOR) != 0 {
        score |= 1u32 << 11;
    }
    score
}

#[inline(always)]
const fn exact_hash(bus_kind: u16, vid_did: u32) -> usize {
    let x = vid_did ^ ((bus_kind as u32) << 11) ^ ((bus_kind as u32) >> 2);
    let y = x ^ (x >> 7) ^ (x >> 15) ^ (x >> 23);
    (y as usize) & EXACT_LUT_MASK
}

#[inline(always)]
const fn ranks_before(a_score: u32, a_rule_id: u32, b_score: u32, b_rule_id: u32) -> bool {
    a_score > b_score || (a_score == b_score && a_rule_id < b_rule_id)
}

/// Compact 8-byte open-addressed exact `(bus_kind, vendor_id, device_id)` LUT slot (1 KiB total).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct ExactLutEntry {
    vid_did: u32,
    bus_kind: u16,
    slot: u8,
    _pad: u8,
}

impl ExactLutEntry {
    const fn empty() -> Self {
        Self {
            vid_did: 0,
            bus_kind: 0,
            slot: NO_EXACT_SLOT,
            _pad: 0,
        }
    }
}

/// Hot 32-byte L1-dense SoA rule matcher (`2` per 64 B cache line, branchless single-XOR match).
#[repr(C, align(32))]
#[derive(Debug, Clone, Copy, Default)]
struct HotRuleMatcher {
    key_word: u64,
    key_mask: u64,
    score: u32,
    rule_id: u32,
    extra_val: u16,
    extra_mask: u16,
    compat_required: u8,
    _pad: [u8; 3],
}

impl HotRuleMatcher {
    const fn empty() -> Self {
        Self {
            key_word: 0,
            key_mask: 0,
            score: 0,
            rule_id: 0,
            extra_val: 0,
            extra_mask: 0,
            compat_required: 0,
            _pad: [0; 3],
        }
    }
}

const _: () = {
    assert!(core::mem::size_of::<HotRuleMatcher>() == 32);
    assert!(core::mem::size_of::<ExactLutEntry>() == 8);
};

/// Fixed-capacity 3-tier SoA declarative driver match table (`1 <= N <= 64`, 0 heap, 0 hardcoding).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct DriverMatchTable<const N: usize = 64> {
    len: usize,
    first_non_exact_slot: u8,
    bus_masks: [u64; 8],
    wildcard_bus_mask: u64,
    exact_lut: [ExactLutEntry; EXACT_LUT_LEN],
    hot: [HotRuleMatcher; N],
    compat_hashes: [u64; N],
    rules: [DriverMatchRule; N],
}

impl<const N: usize> Default for DriverMatchTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> DriverMatchTable<N> {
    const CHECK_CAPACITY: () = {
        assert!(N > 0 && N <= 64);
    };

    #[must_use]
    pub const fn new() -> Self {
        let () = Self::CHECK_CAPACITY;
        Self {
            len: 0,
            first_non_exact_slot: N as u8,
            bus_masks: [0u64; 8],
            wildcard_bus_mask: 0,
            exact_lut: [const { ExactLutEntry::empty() }; EXACT_LUT_LEN],
            hot: [const { HotRuleMatcher::empty() }; N],
            compat_hashes: [0u64; N],
            rules: [DriverMatchRule::empty(); N],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn rule_count(&self) -> usize {
        self.len
    }

    /// Borrow all active rules in strictly descending `(specificity_score DESC, rule_id ASC)` order.
    #[inline(always)]
    #[must_use]
    pub fn rules_slice(&self) -> &[DriverMatchRule] {
        &self.rules[..self.len]
    }

    fn build_hot_entry(rule: &DriverMatchRule) -> HotRuleMatcher {
        let key_mask = pack_match_mask(rule.match_mask);
        let key_word = pack_match_word(
            rule.bus_kind,
            rule.vendor_id,
            rule.device_id,
            rule.class_code,
            rule.subclass,
        ) & key_mask;
        let mut extra_mask = 0u16;
        let mut extra_val = 0u16;
        if (rule.match_mask & SVC_MATCH_PROGIF) != 0 {
            extra_mask |= 0x00FF;
            extra_val |= u16::from(rule.prog_if);
        }
        if (rule.match_mask & SVC_MATCH_REQUIRE_ACS) != 0 {
            extra_mask |= 0x0100;
            extra_val |= 0x0100;
        }
        HotRuleMatcher {
            key_word,
            key_mask,
            score: precompute_specificity_score(rule.match_mask, rule.priority),
            rule_id: rule.rule_id,
            extra_val,
            extra_mask,
            compat_required: u8::from((rule.match_mask & SVC_MATCH_COMPAT_HASH) != 0),
            _pad: [0; 3],
        }
    }

    fn rebuild_indices(&mut self) {
        self.bus_masks = [0u64; 8];
        self.wildcard_bus_mask = 0;
        self.exact_lut = [const { ExactLutEntry::empty() }; EXACT_LUT_LEN];
        self.first_non_exact_slot = N as u8;

        let mut idx = 0usize;
        while idx < self.len {
            let rule = &self.rules[idx];
            let bit = 1u64 << idx;
            if (rule.match_mask & SVC_MATCH_BUS) != 0 {
                self.bus_masks[usize::from(rule.bus_kind & 7)] |= bit;
            } else {
                self.wildcard_bus_mask |= bit;
            }
            if (rule.match_mask & EXACT_REQ_MASK) == EXACT_REQ_MASK {
                let vid_did = (u32::from(rule.vendor_id) << 16) | u32::from(rule.device_id);
                let mut pos = exact_hash(rule.bus_kind, vid_did);
                let mut probes = 0usize;
                while probes <= self.len {
                    let cur = self.exact_lut[pos];
                    if cur.slot == NO_EXACT_SLOT {
                        self.exact_lut[pos] = ExactLutEntry {
                            vid_did,
                            bus_kind: rule.bus_kind,
                            slot: idx as u8,
                            _pad: 0,
                        };
                        break;
                    }
                    if cur.bus_kind == rule.bus_kind && cur.vid_did == vid_did {
                        // Earlier slot already holds higher (score DESC, rule_id ASC) exact rule.
                        break;
                    }
                    pos = (pos + 1) & EXACT_LUT_MASK;
                    probes += 1;
                }
            } else if usize::from(self.first_non_exact_slot) == N {
                self.first_non_exact_slot = idx as u8;
            }
            idx += 1;
        }
    }

    /// Install a validated declarative `DriverMatchRule` in descending `(score, -rule_id)` order.
    /// Rejects duplicate `rule_id` and equal-priority conflicting rules targeting another `class_id`.
    pub fn register_rule(&mut self, rule: DriverMatchRule) -> Result<usize, KernelErrorCode> {
        rule.validate()?;
        if crate::composite::has_conflicting_match_rule(&self.rules[..self.len], &rule) {
            return Err(KernelErrorCode::ProviderConflict);
        }
        if self.len >= N {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let hot_entry = Self::build_hot_entry(&rule);
        let mut insert_at = self.len;
        let mut scan = 0usize;
        while scan < self.len {
            if ranks_before(
                hot_entry.score,
                hot_entry.rule_id,
                self.hot[scan].score,
                self.hot[scan].rule_id,
            ) {
                insert_at = scan;
                break;
            }
            scan += 1;
        }
        let mut shift = self.len;
        while shift > insert_at {
            self.hot[shift] = self.hot[shift - 1];
            self.compat_hashes[shift] = self.compat_hashes[shift - 1];
            self.rules[shift] = self.rules[shift - 1];
            shift -= 1;
        }
        self.hot[insert_at] = hot_entry;
        self.compat_hashes[insert_at] = rule.compat_hash;
        self.rules[insert_at] = rule;
        self.len += 1;
        self.rebuild_indices();
        Ok(insert_at)
    }

    /// Unregister an existing rule by `rule_id`, keeping the descending index compact.
    pub fn unregister_rule(&mut self, rule_id: u32) -> Result<(), KernelErrorCode> {
        let mut found = N;
        let mut i = 0usize;
        while i < self.len {
            if self.hot[i].rule_id == rule_id {
                found = i;
                break;
            }
            i += 1;
        }
        if found >= self.len {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        let mut shift = found;
        while shift + 1 < self.len {
            self.hot[shift] = self.hot[shift + 1];
            self.compat_hashes[shift] = self.compat_hashes[shift + 1];
            self.rules[shift] = self.rules[shift + 1];
            shift += 1;
        }
        self.len -= 1;
        self.hot[self.len] = HotRuleMatcher::empty();
        self.compat_hashes[self.len] = 0;
        self.rules[self.len] = DriverMatchRule::empty();
        self.rebuild_indices();
        Ok(())
    }

    #[inline(always)]
    fn matches_slot(&self, idx: usize, dev_word: u64, dev_extra: u16, compat_hash: u64) -> bool {
        let h = &self.hot[idx];
        ((dev_word & h.key_mask) ^ h.key_word) == 0
            && ((dev_extra & h.extra_mask) ^ h.extra_val) == 0
            && (h.compat_required == 0 || self.compat_hashes[idx] == compat_hash)
    }

    /// 3-tier match: O(1) exact `(bus, vid, did)` LUT -> bus-bucket bitset descending early-exit.
    #[inline]
    #[must_use]
    pub fn match_device(&self, dev: &DeviceDesc) -> Option<MatchedRule> {
        if self.len == 0 {
            return None;
        }
        let dev_word = pack_match_word(
            dev.bus_kind,
            dev.vendor_id,
            dev.device_id,
            dev.class_code,
            dev.subclass,
        );
        let dev_extra = u16::from(dev.prog_if)
            | if (dev.flags & SVC_DEV_FLAG_ACS_ISOLATED) != 0 {
                0x0100
            } else {
                0
            };

        // Tier 1: O(1) exact (bus_kind, vendor_id, device_id) probe when guaranteed globally optimal.
        let vid_did = (u32::from(dev.vendor_id) << 16) | u32::from(dev.device_id);
        let mut pos = exact_hash(dev.bus_kind, vid_did);
        let mut probes = 0usize;
        while probes <= self.len {
            let cur = self.exact_lut[pos];
            if cur.slot == NO_EXACT_SLOT {
                break;
            }
            if cur.bus_kind == dev.bus_kind && cur.vid_did == vid_did {
                let slot = usize::from(cur.slot);
                if slot < usize::from(self.first_non_exact_slot)
                    && self.matches_slot(slot, dev_word, dev_extra, dev.compat_hash)
                {
                    return Some(MatchedRule {
                        rule: self.rules[slot],
                        specificity_score: self.hot[slot].score,
                    });
                }
                break;
            }
            pos = (pos + 1) & EXACT_LUT_MASK;
            probes += 1;
        }

        // Tier 2 + 3: Bus-bucket pre-filtered descending early-exit (first hit is global optimum).
        let mut scan = self.bus_masks[usize::from(dev.bus_kind & 7)] | self.wildcard_bus_mask;
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if self.matches_slot(idx, dev_word, dev_extra, dev.compat_hash) {
                return Some(MatchedRule {
                    rule: self.rules[idx],
                    specificity_score: self.hot[idx].score,
                });
            }
        }
        None
    }

    /// Count active rules targeting a given open `DriverClassId`.
    #[must_use]
    pub fn count_rules_for_class(&self, class_id: DriverClassId) -> usize {
        let mut count = 0usize;
        let mut idx = 0usize;
        while idx < self.len {
            if self.rules[idx].class_id == class_id.0 {
                count += 1;
            }
            idx += 1;
        }
        count
    }
}

// ── Consolidated Submodule: `loop_engine` ─────────────────────────────────────
/// Standardized 6-stage Ring 1 Device Discovery & Driver Manager Loop (`DevMgrLoop`, `#![no_std]`,
/// `#![forbid(unsafe_code)]`, zero heap, bounded per-tick discovery & lifecycle progression).
pub mod loop_engine {
    use os_abi::constants::SVC_MAX_DEVMGR_PROBES;
    use os_abi::device_abi::{
        BusEnumeratorPort, DeviceAdmissionPort, DeviceLifecycleState, DriverClassId,
        DriverClassManagerPort,
    };
    use os_abi::error::KernelErrorCode;
    use os_abi::procmgr_abi::{HeartbeatFrame, ProcControlPort};

    use crate::composite::{CompositeBindTable, ResolvedComposite};
    use crate::matcher::DriverMatchTable;
    use crate::orchestrator::DriverOrchestrator;
    use crate::orchestrator_types::ClassManagerRegistry;
    use crate::prober::DeviceProber;

    /// Telemetry report produced by one bounded 6-stage `DevMgrLoop` tick (`M0..=M5`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct DevMgrTickReport {
        pub ticks_executed: u64,
        pub discovered: usize,
        pub hot_unplugged: usize,
        pub bindings_started: usize,
        pub brought_online: usize,
        pub composites_resolved: usize,
        pub quarantined: usize,
        pub rebinds_triggered: usize,
        pub should_park: bool,
    }

    /// Ring 1 Device Discovery & Extensible Driver Lifecycle Loop (`M0..=M5`).
    #[derive(Debug, Clone, Copy, Default)]
    pub struct DevMgrLoop {
        ticks_executed: u64,
        last_composite_epoch: u64,
    }

    impl DevMgrLoop {
        #[must_use]
        pub const fn new() -> Self {
            Self {
                ticks_executed: 0,
                last_composite_epoch: 0,
            }
        }

        #[must_use]
        pub const fn ticks_executed(&self) -> u64 {
            self.ticks_executed
        }

        /// Record one live Ring 1 watchdog supervisor heartbeat tick.
        pub fn record_watchdog_tick(&mut self) {
            self.ticks_executed = self.ticks_executed.saturating_add(1);
        }

        /// Execute Stages `M0..=M5` across pluggable buses, declarative rules, governance admission,
        /// open `ClassManagerRegistry`, `CompositeBindTable`, heartbeats, and `ProcControlPort`.
        // ALLOW_REASON: zero-copy orchestrator tick borrows independent Ring 1 subsystems without alloc.
        #[allow(clippy::too_many_arguments)]
        pub fn step_tick<
            const MAX_DEVS: usize,
            const RULES: usize,
            const CLASSES: usize,
            const COMP: usize,
            A: DeviceAdmissionPort,
            C: ProcControlPort,
        >(
            &mut self,
            prober: &mut DeviceProber<MAX_DEVS>,
            orch: &mut DriverOrchestrator<MAX_DEVS>,
            rules: &DriverMatchTable<RULES>,
            enumerators: &mut [&mut dyn BusEnumeratorPort],
            class_managers: &mut [&mut dyn DriverClassManagerPort],
            class_registry: Option<&ClassManagerRegistry<CLASSES>>,
            composites: Option<&CompositeBindTable<COMP>>,
            gov: &mut A,
            proc_ctrl: &mut C,
            driver_heartbeats: &[HeartbeatFrame],
            rebind_uids: &[u32],
        ) -> Result<DevMgrTickReport, KernelErrorCode> {
            self.ticks_executed = self.ticks_executed.saturating_add(1);
            let mut rep = DevMgrTickReport {
                ticks_executed: self.ticks_executed,
                ..DevMgrTickReport::default()
            };

            // M0: Poll all dynamically registered BusEnumeratorPort backends for arrivals & removals.
            for bus in enumerators.iter_mut() {
                let delta = prober.probe_bus(*bus)?;
                for &uid in &delta.added_uids[..delta.added_count] {
                    if let Some(desc) = prober.get(uid).copied()
                        && orch.on_discovered_verified(desc).is_ok()
                    {
                        rep.discovered += 1;
                    }
                }
                for &uid in &delta.removed_uids[..delta.removed_count] {
                    if orch.on_hot_unplug(uid, class_managers, proc_ctrl).is_ok() {
                        rep.hot_unplugged += 1;
                    }
                }
            }

            // M1: Promote Binding devices to Online ONLY upon verified first driver heartbeat.
            for hb in driver_heartbeats.iter().take(SVC_MAX_DEVMGR_PROBES) {
                if let Ok(n) = orch.on_driver_heartbeat(hb) {
                    rep.brought_online += n;
                }
            }

            // M2: Evaluate DFv2 composite specs ONLY when topology changed (0 stack copy on idle ticks).
            if let Some(comp_tbl) = composites
                && comp_tbl.spec_count() > 0
                && orch.topology_epoch() != self.last_composite_epoch
            {
                self.last_composite_epoch = orch.topology_epoch();
                let mut devs = [os_abi::device_abi::DeviceDesc::empty(); MAX_DEVS];
                let mut dev_n = 0usize;
                let mut mask = orch.occupied_mask();
                while mask != 0 && dev_n < MAX_DEVS {
                    let s = mask.trailing_zeros() as usize;
                    mask &= mask - 1;
                    if let Some(r) = orch.record_by_slot(s) {
                        devs[dev_n] = r.device;
                        dev_n += 1;
                    }
                }
                let mut resolved = [ResolvedComposite {
                    composite_id: 0,
                    target_class_id: DriverClassId(0),
                    parent_count: 0,
                    parent_device_uids: [0; 4],
                }; 8];
                rep.composites_resolved =
                    comp_tbl.evaluate_ready(&devs[..dev_n], rules, &mut resolved);
            }

            // M5 (rebind trigger from procmgr HalfOpen): transition Quarantined -> Matched.
            for &uid in rebind_uids.iter().take(SVC_MAX_DEVMGR_PROBES) {
                if orch.request_rebind(uid).is_ok() {
                    rep.rebinds_triggered += 1;
                }
            }

            // M3..M4: Progress ONLY pending slots (`Discovered|Matched|Admitted`) in O(pending) bits!
            let mut scan = orch.pending_bind_mask();
            let mut budget = SVC_MAX_DEVMGR_PROBES;
            while scan != 0 && budget > 0 {
                let slot = scan.trailing_zeros() as usize;
                scan &= scan - 1;
                let Some(rec) = orch.record_by_slot(slot) else {
                    continue;
                };
                if let Some(reg) = class_registry {
                    let class_id =
                        rec.matched_rule
                            .map(|r| DriverClassId(r.class_id))
                            .or_else(|| {
                                rules
                                    .match_device(&rec.device)
                                    .map(|m| DriverClassId(m.rule.class_id))
                            });
                    let Some(cid) = class_id else {
                        continue;
                    };
                    if reg.get(cid).is_none() {
                        continue;
                    }
                }
                budget -= 1;
                let next =
                    orch.drive_slot_toward_online(slot, rules, gov, class_managers, proc_ctrl)?;
                if next == DeviceLifecycleState::Binding {
                    rep.bindings_started += 1;
                } else if next == DeviceLifecycleState::Online {
                    rep.brought_online += 1;
                } else if next == DeviceLifecycleState::Quarantined {
                    rep.quarantined += 1;
                }
            }

            rep.should_park = rep.discovered == 0
                && rep.hot_unplugged == 0
                && rep.bindings_started == 0
                && rep.brought_online == 0
                && rep.quarantined == 0
                && rep.rebinds_triggered == 0;
            Ok(rep)
        }
    }
}
