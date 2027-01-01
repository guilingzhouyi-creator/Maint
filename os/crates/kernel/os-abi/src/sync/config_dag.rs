//! Generic Multi-Layer Configuration DAG & Conflict Arbitration Engine
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, `0` heap, `0 B` `.data` all-zero `.bss` compatible).
//!
//! Resolves up to `N` configuration layers across 7 strict authority tiers with explicit
//! `DependsOn` / `AfterOptional` / `ConflictsWith` DAG edges, fail-closed cycle & missing-dep
//! pruning, `PolicyLock` enforcement, and field-level fail-closed fallback on unordered same-tier
//! sibling collisions.

use crate::error::KernelErrorCode;

/// Maximum explicit DAG dependency depth before fail-closed pruning.
pub const CONFIG_DAG_MAX_DEPTH: u8 = 8;

/// Strict configuration authority tier (`higher numeric value = higher override precedence`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum ConfigLayerTier {
    #[default]
    SystemNative = 0,
    HardwareProfile = 1,
    ThemePack = 2,
    SiteOverlay = 3,
    UserConfig = 4,
    RuntimeSession = 5,
    PolicyLock = 6,
}

const TIER_KEYS: &str =
    "native|hardware|theme|site|user|runtime|policy|system|hw|overlay|session|lock";

#[cfg_attr(target_os = "none", inline(never))]
fn next_tier_seg(cursor: &mut usize) -> Option<(usize, usize)> {
    let kb = TIER_KEYS.as_bytes();
    let start = *cursor;
    if start > kb.len() {
        return None;
    }
    let mut end = start;
    while end < kb.len() && kb[end] != b'|' {
        end += 1;
    }
    *cursor = end + 1;
    Some((start, end))
}

impl ConfigLayerTier {
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::HardwareProfile,
            2 => Self::ThemePack,
            3 => Self::SiteOverlay,
            4 => Self::UserConfig,
            5 => Self::RuntimeSession,
            6 => Self::PolicyLock,
            _ => Self::SystemNative,
        }
    }

    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub fn label(self) -> &'static str {
        let target = usize::from(self as u8);
        let (mut cur, mut idx) = (0usize, 0usize);
        while let Some((s, e)) = next_tier_seg(&mut cur) {
            if idx == target {
                return TIER_KEYS.get(s..e).unwrap_or("native");
            }
            idx += 1;
        }
        "native"
    }

    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub fn parse_label(s: &str) -> Option<Self> {
        const TIERS: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 0, 1, 3, 5, 6];
        let (kb, nb, mut cur, mut idx) = (TIER_KEYS.as_bytes(), s.as_bytes(), 0usize, 0usize);
        while let Some((st, en)) = next_tier_seg(&mut cur) {
            if en - st == nb.len() && &kb[st..en] == nb {
                return Some(Self::from_u8(TIERS[idx]));
            }
            idx += 1;
        }
        None
    }
}

/// Directed DAG edge relationship between two configuration layers (`from_id` -> `to_id`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConfigDagEdgeKind {
    /// Hard dependency: `to_id` MUST exist & survive pruning, and is applied BEFORE `from_id`.
    #[default]
    DependsOn = 0,
    /// Soft ordering: if `to_id` exists & is active, `to_id` is applied BEFORE `from_id`.
    AfterOptional = 1,
    /// Explicit mutual exclusion between `from_id` and `to_id`.
    ConflictsWith = 2,
}

/// Structured classification of configuration DAG & merge conflicts.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConfigConflictKind {
    #[default]
    DependencyCycle = 0,
    MissingHardDependency = 1,
    ExplicitMutualExclusion = 2,
    UnorderedSiblingFieldCollision = 3,
    PolicyLockViolation = 4,
}

impl ConfigConflictKind {
    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::DependencyCycle => "dag-cycle",
            Self::MissingHardDependency => "missing-dep",
            Self::ExplicitMutualExclusion => "mutual-exclusion",
            Self::UnorderedSiblingFieldCollision => "sibling-collision",
            Self::PolicyLockViolation => "policy-lock",
        }
    }
}

/// Metadata describing one registered configuration layer (`0` heap, `.bss` zero-safe).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigLayerMeta {
    pub layer_id: u32,
    pub tier: ConfigLayerTier,
    pub field_mask: u32,
    pub lock_mask: u32,
    pub name: [u8; 24],
    pub name_len: u8,
}

impl ConfigLayerMeta {
    pub const ZERO: Self = Self {
        layer_id: 0,
        tier: ConfigLayerTier::SystemNative,
        field_mask: 0,
        lock_mask: 0,
        name: [0; 24],
        name_len: 0,
    };

    #[must_use]
    pub fn with_name(mut self, label: &str) -> Self {
        let bytes = label.as_bytes();
        let n = bytes.len().min(self.name.len());
        self.name = [0; 24];
        self.name[..n].copy_from_slice(&bytes[..n]);
        self.name_len = n as u8;
        self
    }

    #[inline]
    #[must_use]
    pub fn name_str(&self) -> &str {
        let n = usize::from(self.name_len).min(self.name.len());
        core::str::from_utf8(&self.name[..n]).unwrap_or("")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigDagEdge {
    pub from_id: u32,
    pub to_id: u32,
    pub kind: ConfigDagEdgeKind,
}

impl ConfigDagEdge {
    pub const ZERO: Self = Self {
        from_id: 0,
        to_id: 0,
        kind: ConfigDagEdgeKind::DependsOn,
    };
}

/// Single auditable conflict record captured during DAG resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigConflictRecord {
    pub kind: ConfigConflictKind,
    pub layer_a: u32,
    pub layer_b: u32,
    pub field_mask: u32,
    pub fallback_applied: bool,
}

impl ConfigConflictRecord {
    pub const ZERO: Self = Self {
        kind: ConfigConflictKind::DependencyCycle,
        layer_a: 0,
        layer_b: 0,
        field_mask: 0,
        fallback_applied: false,
    };
}

/// Bounded zero-heap conflict audit ledger (`C <= 32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigConflictLedger<const C: usize = 16> {
    pub records: [ConfigConflictRecord; C],
    pub count: u8,
    pub overflow_drops: u16,
}

impl<const C: usize> ConfigConflictLedger<C> {
    pub const ZERO: Self = Self {
        records: [ConfigConflictRecord::ZERO; C],
        count: 0,
        overflow_drops: 0,
    };

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn push_fallback(&mut self, kind: ConfigConflictKind, a: u32, b: u32, mask: u32) {
        self.push(ConfigConflictRecord {
            kind,
            layer_a: a,
            layer_b: b,
            field_mask: mask,
            fallback_applied: true,
        });
    }

    pub fn push(&mut self, rec: ConfigConflictRecord) {
        let n = usize::from(self.count);
        if n < C {
            self.records[n] = rec;
            self.count = (n + 1) as u8;
        } else {
            self.overflow_drops = self.overflow_drops.saturating_add(1);
        }
    }

    #[inline]
    #[must_use]
    pub fn slice(&self) -> &[ConfigConflictRecord] {
        &self.records[..usize::from(self.count).min(C)]
    }

    #[inline]
    #[must_use]
    pub const fn total_conflicts(&self) -> u16 {
        (self.count as u16).saturating_add(self.overflow_drops)
    }
}

/// Deterministic resolution report emitted by [`ConfigDagResolver::resolve`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigDagResolveReport<const N: usize = 16, const C: usize = 16> {
    /// Active layer indices in final deterministic apply order `(tier asc, DAG topo order)`.
    pub apply_order: [u8; N],
    pub apply_len: u8,
    pub max_depth: u8,
    pub active_mask: u16,
    /// Per-field winning layer index (`0..N`), or `0xFF` if unowned by any layer.
    pub effective_field_owner: [u8; 32],
    /// Bitmask of fields that collided between unordered same-tier siblings and fell back.
    pub conflict_field_mask: u32,
    pub policy_locked_mask: u32,
    pub conflicts: ConfigConflictLedger<C>,
}

impl<const N: usize, const C: usize> ConfigDagResolveReport<N, C> {
    pub const ZERO: Self = Self {
        apply_order: [0; N],
        apply_len: 0,
        max_depth: 0,
        active_mask: 0,
        effective_field_owner: [0; 32],
        conflict_field_mask: 0,
        policy_locked_mask: 0,
        conflicts: ConfigConflictLedger::ZERO,
    };

    #[inline]
    #[must_use]
    pub fn apply_slice(&self) -> &[u8] {
        &self.apply_order[..usize::from(self.apply_len).min(N)]
    }
}

/// Zero-heap multi-layer configuration DAG & field-level conflict resolver (`N <= 16`).
#[derive(Debug, Clone, Copy)]
pub struct ConfigDagResolver<const N: usize = 16, const E: usize = 32> {
    layers: [ConfigLayerMeta; N],
    layer_count: u8,
    edges: [ConfigDagEdge; E],
    edge_count: u8,
}

impl<const N: usize, const E: usize> ConfigDagResolver<N, E> {
    pub const ZERO: Self = Self {
        layers: [ConfigLayerMeta::ZERO; N],
        layer_count: 0,
        edges: [ConfigDagEdge::ZERO; E],
        edge_count: 0,
    };

    #[inline]
    #[must_use]
    pub fn find_index(&self, layer_id: u32) -> Option<usize> {
        let n = usize::from(self.layer_count).min(N);
        let mut i = 0usize;
        while i < n {
            if self.layers[i].layer_id == layer_id {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    pub fn add_layer(&mut self, meta: ConfigLayerMeta) -> Result<usize, KernelErrorCode> {
        if N > 16 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.find_index(meta.layer_id).is_some() {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let n = usize::from(self.layer_count);
        if n >= N {
            return Err(KernelErrorCode::Overrun);
        }
        self.layers[n] = meta;
        self.layer_count = (n + 1) as u8;
        Ok(n)
    }

    pub fn add_edge(
        &mut self,
        from_id: u32,
        to_id: u32,
        kind: ConfigDagEdgeKind,
    ) -> Result<(), KernelErrorCode> {
        if from_id == to_id {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let e = usize::from(self.edge_count);
        if e >= E {
            return Err(KernelErrorCode::Overrun);
        }
        self.edges[e] = ConfigDagEdge {
            from_id,
            to_id,
            kind,
        };
        self.edge_count = (e + 1) as u8;
        Ok(())
    }

    /// Resolve all layers via Kahn topological sort + reachability + field-level conflict arbitration.
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub fn resolve<const C: usize>(&self) -> ConfigDagResolveReport<N, C> {
        let mut rep = ConfigDagResolveReport::<N, C>::ZERO;
        rep.effective_field_owner = [0xFF; 32];
        let n = usize::from(self.layer_count).min(N).min(16);
        let ec = usize::from(self.edge_count).min(E);
        if n == 0 {
            return rep;
        }
        let mut active_mask: u16 = if n == 16 { u16::MAX } else { (1u16 << n) - 1 };

        // 1a. Fixed-point pruning of missing hard `DependsOn` prerequisites first (order-independent).
        self.prune_missing_deps(&mut active_mask, &mut rep.conflicts);

        // 1b. Evaluate `ConflictsWith` in deterministic descending-tier order (highest tier first),
        // then re-run `DependsOn` pruning so dependents of conflict-pruned layers never survive.
        let mut tier_ord = 6u8;
        loop {
            let mut ei = 0usize;
            while ei < ec {
                let edge = self.edges[ei];
                ei += 1;
                if edge.kind != ConfigDagEdgeKind::ConflictsWith {
                    continue;
                }
                let (Some(fi), Some(ti)) =
                    (self.find_index(edge.from_id), self.find_index(edge.to_id))
                else {
                    continue;
                };
                if (active_mask & (1u16 << fi)) == 0 || (active_mask & (1u16 << ti)) == 0 {
                    continue;
                }
                let (ta, tb) = (self.layers[fi].tier, self.layers[ti].tier);
                if (ta as u8).max(tb as u8) != tier_ord {
                    continue;
                }
                let (mut fi_a, mut ti_b) = (edge.from_id, edge.to_id);
                let (mut drop_mask, mut rec_fields) = (0u16, 0u32);
                if ta > tb && tb != ConfigLayerTier::SystemNative {
                    (drop_mask, rec_fields) = (1u16 << ti, self.layers[ti].field_mask);
                } else if tb > ta && ta != ConfigLayerTier::SystemNative {
                    (fi_a, ti_b) = (edge.to_id, edge.from_id);
                    (drop_mask, rec_fields) = (1u16 << fi, self.layers[fi].field_mask);
                } else if ta == tb && ta != ConfigLayerTier::SystemNative {
                    drop_mask = (1u16 << fi) | (1u16 << ti);
                    rec_fields = self.layers[fi].field_mask | self.layers[ti].field_mask;
                }
                if drop_mask != 0 {
                    active_mask &= !drop_mask;
                    rep.conflicts.push_fallback(
                        ConfigConflictKind::ExplicitMutualExclusion,
                        fi_a,
                        ti_b,
                        rec_fields,
                    );
                }
            }
            if tier_ord == 0 {
                break;
            }
            tier_ord -= 1;
        }
        self.prune_missing_deps(&mut active_mask, &mut rep.conflicts);

        // 2a. Hard `DependsOn`-only Kahn pass detects true dependency cycles without letting
        // soft `AfterOptional` edges falsely cascade-prune acyclic layers.
        let (h_pos, _, h_depth, _) = self.run_kahn_ordered(active_mask, false);
        let mut ci = 0usize;
        while ci < n {
            if (active_mask & (1u16 << ci)) != 0
                && (h_pos[ci] == 0xFF || h_depth[ci] > CONFIG_DAG_MAX_DEPTH)
            {
                if self.layers[ci].tier != ConfigLayerTier::SystemNative {
                    active_mask &= !(1u16 << ci);
                }
                rep.conflicts.push_fallback(
                    ConfigConflictKind::DependencyCycle,
                    self.layers[ci].layer_id,
                    0,
                    self.layers[ci].field_mask,
                );
            }
            ci += 1;
        }

        // 2b. Final Kahn sort + reachability including both `DependsOn` and non-cyclic `AfterOptional`
        // edges among surviving acyclic nodes. Soft `AfterOptional`-only cycles never prune layers.
        let (mut topo_pos, reach, depth, mut emitted) = self.run_kahn_ordered(active_mask, true);
        let mut di = 0usize;
        while di < n {
            if (active_mask & (1u16 << di)) != 0 {
                if depth[di] > rep.max_depth {
                    rep.max_depth = depth[di];
                }
                if topo_pos[di] == 0xFF {
                    topo_pos[di] = emitted as u8;
                    emitted += 1;
                }
            }
            di += 1;
        }
        rep.active_mask = active_mask;

        // 3. Sort active layers deterministically by `(tier asc, topo_pos asc, layer_id asc)`.
        let mut order = [0u8; N];
        let mut olen = 0usize;
        let mut k = 0usize;
        while k < n {
            if (active_mask & (1u16 << k)) != 0 {
                order[olen] = k as u8;
                olen += 1;
            }
            k += 1;
        }
        let mut a = 1usize;
        while a < olen {
            let cur = order[a];
            let mut b = a;
            let lc = &self.layers[usize::from(cur)];
            let key_c = (lc.tier as u8, topo_pos[usize::from(cur)], lc.layer_id);
            while b > 0 {
                let prev = order[b - 1];
                let lp = &self.layers[usize::from(prev)];
                if key_c < (lp.tier as u8, topo_pos[usize::from(prev)], lp.layer_id) {
                    order[b] = prev;
                    b -= 1;
                } else {
                    break;
                }
            }
            order[b] = cur;
            a += 1;
        }
        rep.apply_order = order;
        rep.apply_len = olen as u8;

        // 4. Detect unordered same-tier sibling field collisions -> field-level fail-closed fallback.
        let mut eff_masks = [0u32; N];
        for idx in 0..n {
            if (active_mask & (1u16 << idx)) != 0 {
                eff_masks[idx] = self.layers[idx].field_mask;
            }
        }
        for p in 0..olen {
            let li = usize::from(order[p]);
            let ti = self.layers[li].tier;
            if ti == ConfigLayerTier::SystemNative {
                continue;
            }
            for &ord_j in &order[p + 1..olen] {
                let lj = usize::from(ord_j);
                let overlap = self.layers[li].field_mask & self.layers[lj].field_mask;
                let ordered = (reach[li] & (1u16 << lj)) != 0 || (reach[lj] & (1u16 << li)) != 0;
                if ti == self.layers[lj].tier && overlap != 0 && !ordered {
                    eff_masks[li] &= !overlap;
                    eff_masks[lj] &= !overlap;
                    rep.conflict_field_mask |= overlap;
                    rep.conflicts.push_fallback(
                        ConfigConflictKind::UnorderedSiblingFieldCollision,
                        self.layers[li].layer_id,
                        self.layers[lj].layer_id,
                        overlap,
                    );
                }
            }
        }

        // 5. Materialize per-field owners with `PolicyLock` enforcement.
        let mut policy_lock_mask = 0u32;
        for &ord_i in &order[..olen] {
            let li = usize::from(ord_i);
            if self.layers[li].tier == ConfigLayerTier::PolicyLock {
                policy_lock_mask |= self.layers[li].lock_mask & eff_masks[li];
            }
        }
        rep.policy_locked_mask = policy_lock_mask;

        for &ord_i in &order[..olen] {
            let li = usize::from(ord_i);
            let (layer, mask) = (&self.layers[li], eff_masks[li]);
            let blocked = if matches!(
                layer.tier,
                ConfigLayerTier::PolicyLock | ConfigLayerTier::SystemNative
            ) {
                0
            } else {
                mask & policy_lock_mask
            };
            if blocked != 0 {
                rep.conflicts.push_fallback(
                    ConfigConflictKind::PolicyLockViolation,
                    layer.layer_id,
                    0,
                    blocked,
                );
            }
            let mut wm = mask & !blocked;
            while wm != 0 {
                let f = wm.trailing_zeros() as usize;
                wm &= wm - 1;
                rep.effective_field_owner[f] = li as u8;
            }
        }
        rep
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn prune_missing_deps<const C: usize>(
        &self,
        am: &mut u16,
        conflicts: &mut ConfigConflictLedger<C>,
    ) {
        let n = usize::from(self.layer_count).min(N).min(16);
        let ec = usize::from(self.edge_count).min(E);
        let mut pass = 0usize;
        while pass <= n {
            let mut changed = false;
            let mut ei = 0usize;
            while ei < ec {
                let edge = self.edges[ei];
                ei += 1;
                if edge.kind != ConfigDagEdgeKind::DependsOn {
                    continue;
                }
                let Some(fi) = self.find_index(edge.from_id) else {
                    continue;
                };
                if (*am & (1u16 << fi)) == 0 {
                    continue;
                }
                let target_ok = self
                    .find_index(edge.to_id)
                    .is_some_and(|ti| (*am & (1u16 << ti)) != 0);
                if !target_ok && self.layers[fi].tier != ConfigLayerTier::SystemNative {
                    *am &= !(1u16 << fi);
                    changed = true;
                    conflicts.push_fallback(
                        ConfigConflictKind::MissingHardDependency,
                        edge.from_id,
                        edge.to_id,
                        self.layers[fi].field_mask,
                    );
                }
            }
            if !changed {
                break;
            }
            pass += 1;
        }
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn run_kahn_ordered(
        &self,
        active_mask: u16,
        include_optional: bool,
    ) -> ([u8; N], [u16; N], [u8; N], usize) {
        let n = usize::from(self.layer_count).min(N).min(16);
        let ec = usize::from(self.edge_count).min(E);
        let mut adj = [0u16; N];
        let mut indeg = [0u8; N];
        let mut ei = 0usize;
        while ei < ec {
            let edge = self.edges[ei];
            ei += 1;
            let ok_kind = edge.kind == ConfigDagEdgeKind::DependsOn
                || (include_optional && edge.kind == ConfigDagEdgeKind::AfterOptional);
            if ok_kind
                && let (Some(fi), Some(ti)) =
                    (self.find_index(edge.from_id), self.find_index(edge.to_id))
                && (active_mask & (1u16 << fi)) != 0
                && (active_mask & (1u16 << ti)) != 0
                && (adj[ti] & (1u16 << fi)) == 0
            {
                adj[ti] |= 1u16 << fi;
                indeg[fi] = indeg[fi].saturating_add(1);
            }
        }
        let mut queue = [0u8; N];
        let mut depth = [1u8; N];
        let mut topo_pos = [0xFFu8; N];
        let mut reach = [0u16; N];
        let (mut qh, mut qt) = (0usize, 0usize);
        let mut i = 0usize;
        while i < n {
            if (active_mask & (1u16 << i)) != 0 && indeg[i] == 0 {
                queue[qt] = i as u8;
                qt += 1;
            }
            i += 1;
        }
        let mut emitted = 0usize;
        while qh < qt {
            let u = usize::from(queue[qh]);
            qh += 1;
            topo_pos[u] = emitted as u8;
            emitted += 1;
            let mut m = adj[u];
            while m != 0 {
                let v = m.trailing_zeros() as usize;
                m &= m - 1;
                reach[v] |= (1u16 << u) | reach[u];
                let cd = depth[u].saturating_add(1);
                if cd > depth[v] {
                    depth[v] = cd;
                }
                indeg[v] = indeg[v].saturating_sub(1);
                if indeg[v] == 0 {
                    queue[qt] = v as u8;
                    qt += 1;
                }
            }
        }
        (topo_pos, reach, depth, emitted)
    }
}
