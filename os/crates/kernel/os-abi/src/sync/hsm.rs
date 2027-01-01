//! Multi-Domain Hierarchical Dynamic State Machine (`os-abi::hsm`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, `0` heap, `0 B` `.data` all-zero `.bss` compatible).
//!
//! Replaces flat boolean flags with compile-time validated hierarchical state trees
//! (Superstate -> Substate -> Leaf, max depth 4), exact Lowest Common Ancestor (LCA)
//! exit/entry chains, shallow-history preservation on superstate preemption, dynamic
//! runtime rule registration with priority & guard masks, and fail-closed illegal-edge rejection.

use crate::error::KernelErrorCode;

/// Sentinel parent ID denoting a top-level root/superstate node.
pub const HSM_ROOT: u8 = 0xFF;
/// Maximum supported hierarchy depth (`Superstate -> Substate -> Leaf -> ActionLeaf`).
pub const HSM_MAX_DEPTH: usize = 4;

/// Node flag: node is a composite superstate containing child states.
pub const HSM_FLAG_SUPERSTATE: u8 = 1 << 0;
/// Node flag: leaving this superstate saves the active child leaf for shallow-history restore.
pub const HSM_FLAG_SHALLOW_HISTORY: u8 = 1 << 1;
/// Node flag: absorbing terminal state permitting zero outgoing transitions.
pub const HSM_FLAG_TERMINAL: u8 = 1 << 2;

/// Canonical orthogonal HSM domain identifiers (open for extension `>= 16`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HsmDomainId {
    #[default]
    Unknown = 0,
    /// Domain 1: Session & GUI/Non-GUI/Trusted-Modal presentation lifecycle.
    SessionPresentation = 1,
    /// Domain 2: Process supervision, exit-latch reconciliation, and daemon anti-livelock recovery.
    ProcSupervision = 2,
    /// Domain 3: Strict peripheral hardware driver classification & GUI-gated activation.
    PeripheralDriver = 3,
    /// Domain 4: Virtual mouse cursor visibility, idle auto-hide, and appearance rebake lifecycle.
    CursorLifecycle = 4,
}

impl HsmDomainId {
    #[inline]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::SessionPresentation,
            2 => Self::ProcSupervision,
            3 => Self::PeripheralDriver,
            4 => Self::CursorLifecycle,
            _ => Self::Unknown,
        }
    }
}

/// Static node descriptor inside an [`HsmTopology`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HsmStateNode {
    pub id: u8,
    pub parent: u8,
    pub depth: u8,
    pub flags: u8,
}

impl HsmStateNode {
    #[must_use]
    pub const fn root_super(id: u8, flags: u8) -> Self {
        Self {
            id,
            parent: HSM_ROOT,
            depth: 0,
            flags: flags | HSM_FLAG_SUPERSTATE,
        }
    }

    #[must_use]
    pub const fn child(id: u8, parent: u8, depth: u8, flags: u8) -> Self {
        Self {
            id,
            parent,
            depth,
            flags,
        }
    }
}

/// Exact exit/entry hook sequence computed along the LCA path for one state transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HsmTransitionPlan {
    pub exits: [u8; HSM_MAX_DEPTH],
    pub exit_len: u8,
    pub entries: [u8; HSM_MAX_DEPTH],
    pub entry_len: u8,
    pub lca: u8,
}

impl HsmTransitionPlan {
    pub const EMPTY: Self = Self {
        exits: [HSM_ROOT; HSM_MAX_DEPTH],
        exit_len: 0,
        entries: [HSM_ROOT; HSM_MAX_DEPTH],
        entry_len: 0,
        lca: HSM_ROOT,
    };

    #[inline]
    #[must_use]
    pub fn exited(&self, state: u8) -> bool {
        let n = usize::from(self.exit_len).min(HSM_MAX_DEPTH);
        let mut i = 0usize;
        while i < n {
            if self.exits[i] == state {
                return true;
            }
            i += 1;
        }
        false
    }

    #[inline]
    #[must_use]
    pub fn entered(&self, state: u8) -> bool {
        let n = usize::from(self.entry_len).min(HSM_MAX_DEPTH);
        let mut i = 0usize;
        while i < n {
            if self.entries[i] == state {
                return true;
            }
            i += 1;
        }
        false
    }
}

/// Compile-time verified hierarchical state tree (`1 <= N <= 32`, acyclic, depth `< HSM_MAX_DEPTH`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HsmTopology<const N: usize> {
    nodes: [HsmStateNode; N],
}

impl<const N: usize> HsmTopology<N> {
    /// Construct and compile-time verify an acyclic hierarchical state topology.
    #[must_use]
    pub const fn new(nodes: [HsmStateNode; N]) -> Self {
        assert!(N > 0 && N <= 32);
        let mut i = 0usize;
        while i < N {
            let n = nodes[i];
            assert!(n.id as usize == i);
            assert!((n.depth as usize) < HSM_MAX_DEPTH);
            if n.parent == HSM_ROOT {
                assert!(n.depth == 0);
            } else {
                let p = n.parent as usize;
                assert!(p < N && p != i);
                assert!(nodes[p].depth + 1 == n.depth);
                assert!((nodes[p].flags & HSM_FLAG_SUPERSTATE) != 0);
                assert!((nodes[p].flags & HSM_FLAG_TERMINAL) == 0);
            }
            if (n.flags & HSM_FLAG_TERMINAL) != 0 {
                assert!((n.flags & HSM_FLAG_SUPERSTATE) == 0);
            }
            i += 1;
        }
        Self { nodes }
    }

    #[inline(always)]
    #[must_use]
    pub const fn parent_of(&self, state: u8) -> u8 {
        if (state as usize) < N {
            self.nodes[state as usize].parent
        } else {
            HSM_ROOT
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_terminal(&self, state: u8) -> bool {
        (state as usize) < N && (self.nodes[state as usize].flags & HSM_FLAG_TERMINAL) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_superstate(&self, state: u8) -> bool {
        (state as usize) < N && (self.nodes[state as usize].flags & HSM_FLAG_SUPERSTATE) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_shallow_history(&self, state: u8) -> bool {
        (state as usize) < N && (self.nodes[state as usize].flags & HSM_FLAG_SHALLOW_HISTORY) != 0
    }

    /// True iff `state == ancestor` or `ancestor` lies strictly on `state`'s parent chain.
    #[inline]
    #[must_use]
    pub const fn is_in(&self, state: u8, ancestor: u8) -> bool {
        slice_is_in(&self.nodes, state, ancestor)
    }

    /// Compute the Lowest Common Ancestor (`HSM_ROOT` when `src` and `dst` are in disjoint trees).
    #[must_use]
    pub const fn lca(&self, src: u8, dst: u8) -> u8 {
        slice_lca(&self.nodes, src, dst)
    }

    /// Compute ordered exit chain (`src -> .. -> child(lca)`) and entry chain (`child(lca) -> .. -> dst`).
    #[must_use]
    pub const fn compute_plan(&self, src: u8, dst: u8) -> HsmTransitionPlan {
        slice_compute_plan(&self.nodes, src, dst)
    }
}

/// Declarative hierarchical transition rule (8 B single-register, all-zero `.bss` compatible).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HsmRule {
    pub from: u8,
    pub to: u8,
    /// Bits `[7:2]` = priority (`0..=63`), bits `[1:0]` = flags (`ACTIVE`, `USE_HISTORY`).
    pub prio_flags: u8,
    pub action_tag: u8,
    pub event: u16,
    pub guard_req: u8,
    pub guard_forbid: u8,
}

/// Rule flag: slot is populated and active.
pub const HSM_RULE_ACTIVE: u8 = 1 << 0;
/// Rule flag: when targeting a superstate with `HSM_FLAG_SHALLOW_HISTORY`, restore saved child leaf.
pub const HSM_RULE_USE_HISTORY: u8 = 1 << 1;

impl HsmRule {
    pub const EMPTY: Self = Self {
        from: 0,
        to: 0,
        prio_flags: 0,
        action_tag: 0,
        event: 0,
        guard_req: 0,
        guard_forbid: 0,
    };

    #[must_use]
    pub const fn new(from: u8, event: u16, to: u8, action_tag: u8, priority: u8) -> Self {
        let clamped_prio = if priority > 63 { 63 } else { priority };
        Self {
            from,
            to,
            prio_flags: (clamped_prio << 2) | HSM_RULE_ACTIVE,
            action_tag,
            event,
            guard_req: 0,
            guard_forbid: 0,
        }
    }

    #[must_use]
    pub const fn with_guards(mut self, req: u8, forbid: u8, use_history: bool) -> Self {
        self.guard_req = req;
        self.guard_forbid = forbid;
        if use_history {
            self.prio_flags |= HSM_RULE_USE_HISTORY;
        }
        self
    }

    #[inline(always)]
    #[must_use]
    pub const fn priority(&self) -> u8 {
        self.prio_flags >> 2
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_active(&self) -> bool {
        (self.prio_flags & HSM_RULE_ACTIVE) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn uses_history(&self) -> bool {
        (self.prio_flags & HSM_RULE_USE_HISTORY) != 0
    }
}

/// Verified outcome returned after a successful hierarchical transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HsmStepOutcome {
    pub from: u8,
    pub to: u8,
    pub lca: u8,
    pub used_history: bool,
    pub action_tag: u16,
    pub plan: HsmTransitionPlan,
}

/// Zero-heap, pointer-free, all-zero `.bss` dynamic hierarchical state machine instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DynamicHsm<const N: usize, const RULES: usize> {
    pub current: u8,
    pub initialized: u8,
    pub rule_count: u8,
    pub domain_id: u8,
    pub epoch: u32,
    pub rejected_edges: u32,
    pub dynamic_rules_added: u32,
    /// Shallow-history storage (`0 = unset`, otherwise `saved_leaf_id + 1`) for all-zero `.bss`.
    history: [u8; N],
    rules: [HsmRule; RULES],
}

impl<const N: usize, const RULES: usize> DynamicHsm<N, RULES> {
    /// All-zero `.bss` sentinel (`0 B` ELF `.data`, zero relocations).
    pub const ZERO: Self = Self {
        current: 0,
        initialized: 0,
        rule_count: 0,
        domain_id: 0,
        epoch: 0,
        rejected_edges: 0,
        dynamic_rules_added: 0,
        history: [0; N],
        rules: [HsmRule::EMPTY; RULES],
    };

    /// Initialize an all-zero HSM instance with domain ID, initial leaf state, and base rules.
    pub fn init(&mut self, domain_id: u8, initial_state: u8, base_rules: &[HsmRule]) {
        self.current = initial_state;
        self.initialized = 1;
        self.domain_id = domain_id;
        self.epoch = 1;
        self.rejected_edges = 0;
        self.dynamic_rules_added = 0;
        self.history = [0; N];
        self.rules = [HsmRule::EMPTY; RULES];
        let count = base_rules.len().min(RULES);
        let mut i = 0usize;
        while i < count {
            self.rules[i] = base_rules[i];
            i += 1;
        }
        self.rule_count = count as u8;
    }

    /// Dynamically register a runtime transition rule (bounded capacity, fail-closed on full).
    pub fn register_dynamic_rule(&mut self, rule: HsmRule) -> Result<usize, KernelErrorCode> {
        if !rule.is_active() || usize::from(rule.from) >= N || usize::from(rule.to) >= N {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut i = 0usize;
        while i < RULES {
            if !self.rules[i].is_active() {
                self.rules[i] = rule;
                if i >= usize::from(self.rule_count) {
                    self.rule_count = (i + 1) as u8;
                }
                self.dynamic_rules_added = self.dynamic_rules_added.saturating_add(1);
                return Ok(i);
            }
            i += 1;
        }
        Err(KernelErrorCode::QuotaExceeded)
    }

    /// Revoke a previously registered rule slot by index.
    pub fn revoke_rule(&mut self, idx: usize) -> bool {
        if idx < RULES && self.rules[idx].is_active() {
            self.rules[idx] = HsmRule::EMPTY;
            true
        } else {
            false
        }
    }

    /// Read saved shallow-history leaf for `superstate`, if any.
    #[inline]
    #[must_use]
    pub const fn shallow_history(&self, superstate: u8) -> Option<u8> {
        if (superstate as usize) < N && self.history[superstate as usize] != 0 {
            Some(self.history[superstate as usize] - 1)
        } else {
            None
        }
    }

    /// Dispatch `event` with `guards` bitmask along the hierarchical ancestry chain.
    /// Rejects terminal-state exits, guard failures, and unregistered edges fail-closed.
    #[inline]
    pub fn dispatch(
        &mut self,
        topo: &HsmTopology<N>,
        event: u16,
        guards: u8,
    ) -> Result<HsmStepOutcome, KernelErrorCode> {
        let mut hdr = HsmMutHeader {
            current: self.current,
            epoch: self.epoch,
            rejected_edges: self.rejected_edges,
            rule_count: self.rule_count,
            initialized: self.initialized,
        };
        let res = dispatch_hsm_slices(
            &topo.nodes,
            &self.rules,
            &mut hdr,
            &mut self.history,
            event,
            guards,
        );
        self.current = hdr.current;
        self.epoch = hdr.epoch;
        self.rejected_edges = hdr.rejected_edges;
        res
    }
}

struct HsmMutHeader {
    current: u8,
    epoch: u32,
    rejected_edges: u32,
    rule_count: u8,
    initialized: u8,
}

#[cfg_attr(not(target_os = "none"), inline(always))]
const fn slice_is_in(nodes: &[HsmStateNode], state: u8, ancestor: u8) -> bool {
    if (state as usize) >= nodes.len() || (ancestor as usize) >= nodes.len() {
        return false;
    }
    let mut cur = state;
    let mut steps = 0usize;
    while steps < HSM_MAX_DEPTH {
        if cur == ancestor {
            return true;
        }
        let p = nodes[cur as usize].parent;
        if p == HSM_ROOT || (p as usize) >= nodes.len() {
            return false;
        }
        cur = p;
        steps += 1;
    }
    false
}

#[cfg_attr(not(target_os = "none"), inline(always))]
const fn slice_lca(nodes: &[HsmStateNode], src: u8, dst: u8) -> u8 {
    if (src as usize) >= nodes.len() || (dst as usize) >= nodes.len() {
        return HSM_ROOT;
    }
    let mut cur = src;
    let mut steps = 0usize;
    while steps < HSM_MAX_DEPTH {
        if slice_is_in(nodes, dst, cur) {
            return cur;
        }
        let p = nodes[cur as usize].parent;
        if p == HSM_ROOT || (p as usize) >= nodes.len() {
            return HSM_ROOT;
        }
        cur = p;
        steps += 1;
    }
    HSM_ROOT
}

#[cfg_attr(not(target_os = "none"), inline(always))]
const fn slice_compute_plan(nodes: &[HsmStateNode], src: u8, dst: u8) -> HsmTransitionPlan {
    if (src as usize) >= nodes.len() || (dst as usize) >= nodes.len() || src == dst {
        return HsmTransitionPlan {
            exits: [HSM_ROOT; HSM_MAX_DEPTH],
            exit_len: 0,
            entries: [HSM_ROOT; HSM_MAX_DEPTH],
            entry_len: 0,
            lca: src,
        };
    }
    let lca = slice_lca(nodes, src, dst);
    let mut exits = [HSM_ROOT; HSM_MAX_DEPTH];
    let mut exit_len = 0usize;
    let mut cur = src;
    while cur != lca && cur != HSM_ROOT && (cur as usize) < nodes.len() && exit_len < HSM_MAX_DEPTH
    {
        exits[exit_len] = cur;
        exit_len += 1;
        cur = nodes[cur as usize].parent;
    }
    let mut rev_entries = [HSM_ROOT; HSM_MAX_DEPTH];
    let mut rev_len = 0usize;
    cur = dst;
    while cur != lca && cur != HSM_ROOT && (cur as usize) < nodes.len() && rev_len < HSM_MAX_DEPTH {
        rev_entries[rev_len] = cur;
        rev_len += 1;
        cur = nodes[cur as usize].parent;
    }
    let mut entries = [HSM_ROOT; HSM_MAX_DEPTH];
    let mut i = 0usize;
    while i < rev_len {
        entries[i] = rev_entries[rev_len - 1 - i];
        i += 1;
    }
    HsmTransitionPlan {
        exits,
        exit_len: exit_len as u8,
        entries,
        entry_len: rev_len as u8,
        lca,
    }
}

#[cfg_attr(target_os = "none", inline(never))]
#[cfg_attr(not(target_os = "none"), inline(always))]
fn dispatch_hsm_slices(
    nodes: &[HsmStateNode],
    rules: &[HsmRule],
    hdr: &mut HsmMutHeader,
    history: &mut [u8],
    event: u16,
    guards: u8,
) -> Result<HsmStepOutcome, KernelErrorCode> {
    let from = hdr.current;
    let n = nodes.len();
    if hdr.initialized == 0
        || usize::from(from) >= n
        || (nodes[usize::from(from)].flags & HSM_FLAG_TERMINAL) != 0
    {
        hdr.rejected_edges = hdr.rejected_edges.saturating_add(1);
        return Err(KernelErrorCode::InvalidRequest);
    }
    let mut chain = [HSM_ROOT; HSM_MAX_DEPTH];
    let mut chain_len = 0usize;
    let mut ancestor = from;
    while usize::from(ancestor) < n && chain_len < HSM_MAX_DEPTH {
        chain[chain_len] = ancestor;
        chain_len += 1;
        let p = nodes[usize::from(ancestor)].parent;
        if p == HSM_ROOT {
            break;
        }
        ancestor = p;
    }

    let mut best_idx: Option<usize> = None;
    let mut best_hop = u8::MAX;
    let mut best_prio = 0u8;
    let mut guard_denied = false;

    let limit = usize::from(hdr.rule_count).min(rules.len());
    let mut i = 0usize;
    while i < limit {
        let r = rules[i];
        if r.is_active() && r.event == event {
            let hop = if chain_len > 0 && r.from == chain[0] {
                0u8
            } else if chain_len > 1 && r.from == chain[1] {
                1u8
            } else if chain_len > 2 && r.from == chain[2] {
                2u8
            } else if chain_len > 3 && r.from == chain[3] {
                3u8
            } else {
                u8::MAX
            };
            if hop != u8::MAX {
                let g_ok = (guards & r.guard_req) == r.guard_req && (guards & r.guard_forbid) == 0;
                if g_ok {
                    if hop < best_hop || (hop == best_hop && r.priority() > best_prio) {
                        best_idx = Some(i);
                        best_hop = hop;
                        best_prio = r.priority();
                    }
                } else {
                    guard_denied = true;
                }
            }
        }
        i += 1;
    }

    let Some(idx) = best_idx else {
        hdr.rejected_edges = hdr.rejected_edges.saturating_add(1);
        return Err(if guard_denied {
            KernelErrorCode::PermissionDenied
        } else {
            KernelErrorCode::InvalidRequest
        });
    };
    let rule = rules[idx];
    let mut dst = rule.to;
    let mut used_history = false;
    if rule.uses_history()
        && usize::from(dst) < n
        && (nodes[usize::from(dst)].flags & HSM_FLAG_SHALLOW_HISTORY) != 0
    {
        if usize::from(dst) < history.len() && history[usize::from(dst)] != 0 {
            let saved = history[usize::from(dst)] - 1;
            if slice_is_in(nodes, saved, dst) {
                dst = saved;
                used_history = true;
            }
        } else if usize::from(dst) + 1 < n && nodes[usize::from(dst) + 1].parent == dst {
            // Shallow history unset on a composite superstate -> land O(1) on its default child.
            dst += 1;
        }
    }
    if usize::from(dst) >= n {
        hdr.rejected_edges = hdr.rejected_edges.saturating_add(1);
        return Err(KernelErrorCode::InvalidField);
    }
    let plan = slice_compute_plan(nodes, from, dst);
    let ex_n = usize::from(plan.exit_len).min(HSM_MAX_DEPTH);
    let mut k = 0usize;
    while k < ex_n {
        let ex = plan.exits[k];
        if usize::from(ex) < n
            && (nodes[usize::from(ex)].flags & HSM_FLAG_SHALLOW_HISTORY) != 0
            && usize::from(ex) < history.len()
        {
            history[usize::from(ex)] = from.saturating_add(1);
        }
        k += 1;
    }
    hdr.current = dst;
    hdr.epoch = hdr.epoch.wrapping_add(1).max(1);
    Ok(HsmStepOutcome {
        from,
        to: dst,
        lca: plan.lca,
        used_history,
        action_tag: u16::from(rule.action_tag),
        plan,
    })
}
