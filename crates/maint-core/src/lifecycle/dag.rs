//! Zero-dependency Directed Acyclic Graph (DAG) topology validator, topological tier scheduler,
//! and upstream failure cascade evaluator for generic managed extensions.

use crate::error::{MaintError, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DependencyKind {
    CompanionHealthy { id: String },
    TaskHealthy { id: String },
    NetworkStackReady { id: String },
    TcpPortOpen { host: String, port: u16 },
    ProcessRunning { image: String },
    HttpEndpointOk { url: String },
}

impl DependencyKind {
    /// Stable short node key if this dependency references an internal managed resource node.
    #[must_use]
    pub fn managed_target_id(&self) -> Option<&str> {
        match self {
            Self::CompanionHealthy { id }
            | Self::TaskHealthy { id }
            | Self::NetworkStackReady { id } => Some(id.trim()),
            Self::TcpPortOpen { .. }
            | Self::ProcessRunning { .. }
            | Self::HttpEndpointOk { .. } => None,
        }
    }

    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::CompanionHealthy { id } => format!("companion:{id}"),
            Self::TaskHealthy { id } => format!("task:{id}"),
            Self::NetworkStackReady { id } => format!("net-stack:{id}"),
            Self::TcpPortOpen { host, port } => format!("tcp:{host}:{port}"),
            Self::ProcessRunning { image } => format!("proc:{image}"),
            Self::HttpEndpointOk { url } => format!("http:{url}"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct DependencySpec {
    pub target: DependencyKind,
    /// When `true`, downstream stays blocked until target is healthy/ready.
    pub required: bool,
    /// When `true`, dependency is only gated at startup and does not tear down running units.
    pub startup_only: bool,
}

impl Default for DependencySpec {
    fn default() -> Self {
        Self {
            target: DependencyKind::TcpPortOpen {
                host: crate::config::catalog::LOOPBACK_IPV4.to_owned(),
                port: 0,
            },
            required: true,
            startup_only: false,
        }
    }
}

#[derive(
    Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum ManagedUnitKind {
    #[default]
    Companion,
    ScheduledTask,
    NetworkStack,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DagNodeSummary {
    pub id: String,
    pub kind: ManagedUnitKind,
    pub owner: String,
    pub tier: usize,
    pub depends_on: Vec<String>,
    pub external_deps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DagEdgeSummary {
    pub from: String,
    pub to: String,
    pub required: bool,
    pub startup_only: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DagNodeInput {
    pub id: String,
    pub kind: ManagedUnitKind,
    pub owner: String,
    pub dependencies: Vec<DependencySpec>,
}

/// Validated acyclic dependency graph computing deterministic startup/evaluation tiers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct DependencyDag {
    pub nodes: Vec<DagNodeSummary>,
    pub edges: Vec<DagEdgeSummary>,
    pub topo_tiers: Vec<Vec<String>>,
    pub warnings: Vec<String>,
}

fn find_cycle_dfs<'a>(
    node: &'a str,
    adj: &'a BTreeMap<String, Vec<String>>,
    state: &mut BTreeMap<&'a str, u8>,
    stack: &mut Vec<&'a str>,
) -> Option<Vec<String>> {
    state.insert(node, 1);
    stack.push(node);
    if let Some(nexts) = adj.get(node) {
        for nxt in nexts {
            match state.get(nxt.as_str()).copied().unwrap_or(0) {
                0 => {
                    if let Some(cyc) = find_cycle_dfs(nxt.as_str(), adj, state, stack) {
                        return Some(cyc);
                    }
                }
                1 => {
                    let pos = stack.iter().position(|&s| s == nxt.as_str()).unwrap_or(0);
                    let mut cycle: Vec<String> =
                        stack[pos..].iter().map(|s| (*s).to_owned()).collect();
                    cycle.push(nxt.clone());
                    return Some(cycle);
                }
                _ => {}
            }
        }
    }
    stack.pop();
    state.insert(node, 2);
    None
}

impl DependencyDag {
    /// Build and validate a DAG from managed unit descriptors; rejects duplicate IDs or cycles.
    pub fn build(inputs: &[DagNodeInput]) -> Result<Self> {
        let mut by_key: BTreeMap<String, &DagNodeInput> = BTreeMap::new();
        for inp in inputs {
            let key = inp.id.trim().to_ascii_lowercase();
            if key.is_empty() {
                return Err(MaintError::InvalidConfig(
                    "managed dependency node cannot have empty id".to_owned(),
                ));
            }
            if by_key.insert(key, inp).is_some() {
                return Err(MaintError::InvalidConfig(format!(
                    "duplicate managed dependency node id `{}`",
                    inp.id
                )));
            }
        }

        let mut indegree: BTreeMap<String, usize> =
            by_key.keys().map(|k| (k.clone(), 0usize)).collect();
        let mut adj: BTreeMap<String, Vec<String>> =
            by_key.keys().map(|k| (k.clone(), Vec::new())).collect();
        let mut deps_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut ext_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut edges = Vec::new();
        let mut warnings = Vec::new();

        fn resolve_dep_key(
            by_key: &BTreeMap<String, &DagNodeInput>,
            prefix: &str,
            expected_kind: ManagedUnitKind,
            raw_id: &str,
            prefer_raw_fallback: bool,
        ) -> String {
            let raw = raw_id.trim().to_ascii_lowercase();
            let prefixed = format!("{prefix}{raw}");
            if by_key.contains_key(&prefixed) {
                prefixed
            } else if prefer_raw_fallback
                || by_key.get(&raw).is_some_and(|n| n.kind == expected_kind)
            {
                raw
            } else {
                prefixed
            }
        }

        for (node_key, inp) in &by_key {
            let mut internal_deps = BTreeSet::new();
            let mut ext_deps = BTreeSet::new();
            for dep in &inp.dependencies {
                let target_lookup = match &dep.target {
                    DependencyKind::CompanionHealthy { id } => Some(resolve_dep_key(
                        &by_key,
                        "companion:",
                        ManagedUnitKind::Companion,
                        id,
                        true,
                    )),
                    DependencyKind::TaskHealthy { id } => Some(resolve_dep_key(
                        &by_key,
                        "task:",
                        ManagedUnitKind::ScheduledTask,
                        id,
                        false,
                    )),
                    DependencyKind::NetworkStackReady { id } => Some(resolve_dep_key(
                        &by_key,
                        "net:",
                        ManagedUnitKind::NetworkStack,
                        id,
                        false,
                    )),
                    _ => None,
                };
                if let Some(tkey) = target_lookup {
                    if tkey == *node_key {
                        return Err(MaintError::InvalidConfig(format!(
                            "self-dependency cycle detected on `{}`",
                            inp.id
                        )));
                    }
                    if let Some(target_node) = by_key.get(&tkey) {
                        if internal_deps.insert(target_node.id.clone()) {
                            if let Some(v) = adj.get_mut(&tkey) {
                                v.push(node_key.clone());
                            }
                            if let Some(d) = indegree.get_mut(node_key) {
                                *d = d.saturating_add(1);
                            }
                        }
                        edges.push(DagEdgeSummary {
                            from: target_node.id.clone(),
                            to: inp.id.clone(),
                            required: dep.required,
                            startup_only: dep.startup_only,
                        });
                    } else {
                        let lbl = dep.target.label();
                        ext_deps.insert(lbl.clone());
                        if dep.required {
                            warnings.push(format!(
                                "unit `{}` references unregistered managed dependency `{lbl}`",
                                inp.id
                            ));
                        }
                    }
                } else {
                    ext_deps.insert(dep.target.label());
                }
            }
            deps_map.insert(node_key.clone(), internal_deps.into_iter().collect());
            ext_map.insert(node_key.clone(), ext_deps.into_iter().collect());
        }

        // Kahn's algorithm grouped by wave/tier.
        let mut queue: VecDeque<String> = indegree
            .iter()
            .filter_map(|(k, &deg)| (deg == 0).then_some(k.clone()))
            .collect();
        let mut tier_of: BTreeMap<String, usize> = BTreeMap::new();
        let mut topo_tiers: Vec<Vec<String>> = Vec::new();
        let mut visited = 0usize;

        while !queue.is_empty() {
            let wave_len = queue.len();
            let tier_idx = topo_tiers.len();
            let mut wave_ids = Vec::with_capacity(wave_len);
            for _ in 0..wave_len {
                if let Some(u) = queue.pop_front() {
                    visited += 1;
                    tier_of.insert(u.clone(), tier_idx);
                    if let Some(node) = by_key.get(&u) {
                        wave_ids.push(node.id.clone());
                    }
                    if let Some(nbrs) = adj.get(&u) {
                        for v in nbrs {
                            if let Some(deg) = indegree.get_mut(v) {
                                *deg = deg.saturating_sub(1);
                                if *deg == 0 {
                                    queue.push_back(v.clone());
                                }
                            }
                        }
                    }
                }
            }
            wave_ids.sort();
            topo_tiers.push(wave_ids);
        }

        if visited != by_key.len() {
            let mut dfs_state = BTreeMap::new();
            let mut stack = Vec::new();
            for k in by_key.keys() {
                if dfs_state.get(k.as_str()).copied().unwrap_or(0) == 0 {
                    if let Some(cycle) =
                        find_cycle_dfs(k.as_str(), &adj, &mut dfs_state, &mut stack)
                    {
                        return Err(MaintError::InvalidConfig(format!(
                            "dependency cycle detected: {}",
                            cycle.join(" -> ")
                        )));
                    }
                }
            }
            return Err(MaintError::InvalidConfig(
                "dependency cycle detected in managed units".to_owned(),
            ));
        }

        let nodes = by_key
            .iter()
            .map(|(k, inp)| DagNodeSummary {
                id: inp.id.clone(),
                kind: inp.kind,
                owner: inp.owner.clone(),
                tier: tier_of.get(k).copied().unwrap_or(0),
                depends_on: deps_map.remove(k).unwrap_or_default(),
                external_deps: ext_map.remove(k).unwrap_or_default(),
            })
            .collect();

        Ok(Self {
            nodes,
            edges,
            topo_tiers,
            warnings,
        })
    }

    /// Evaluate upstream managed blockers for `node_id` given an upstream health predicate.
    #[must_use]
    pub fn upstream_blockers<F>(&self, node_id: &str, mut is_healthy: F) -> Vec<String>
    where
        F: FnMut(&str) -> bool,
    {
        let mut blockers = Vec::new();
        for e in &self.edges {
            if e.required && e.to.eq_ignore_ascii_case(node_id) && !is_healthy(&e.from) {
                blockers.push(e.from.clone());
            }
        }
        blockers
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dag_builds_tiers_and_rejects_cycles() {
        let nodes = vec![
            DagNodeInput {
                id: "llbot".to_owned(),
                kind: ManagedUnitKind::Companion,
                owner: "qq-agent-stack".to_owned(),
                dependencies: vec![DependencySpec {
                    target: DependencyKind::NetworkStackReady {
                        id: "qq-agent-stack".to_owned(),
                    },
                    required: true,
                    startup_only: false,
                }],
            },
            DagNodeInput {
                id: "astrbot".to_owned(),
                kind: ManagedUnitKind::Companion,
                owner: "qq-agent-stack".to_owned(),
                dependencies: vec![DependencySpec {
                    target: DependencyKind::CompanionHealthy {
                        id: "llbot".to_owned(),
                    },
                    required: true,
                    startup_only: false,
                }],
            },
        ];
        let dag = DependencyDag::build(&nodes).ok();
        assert!(dag.is_some());
        if let Some(d) = dag {
            assert_eq!(d.topo_tiers, vec![vec!["llbot"], vec!["astrbot"]]);
            assert_eq!(d.upstream_blockers("astrbot", |_| false), vec!["llbot"]);
            assert!(d.upstream_blockers("astrbot", |_| true).is_empty());
        }

        let cyc = vec![
            DagNodeInput {
                id: "a".to_owned(),
                kind: ManagedUnitKind::Companion,
                owner: "t".to_owned(),
                dependencies: vec![DependencySpec {
                    target: DependencyKind::CompanionHealthy { id: "b".to_owned() },
                    required: true,
                    startup_only: false,
                }],
            },
            DagNodeInput {
                id: "b".to_owned(),
                kind: ManagedUnitKind::Companion,
                owner: "t".to_owned(),
                dependencies: vec![DependencySpec {
                    target: DependencyKind::CompanionHealthy { id: "a".to_owned() },
                    required: true,
                    startup_only: false,
                }],
            },
        ];
        let err = DependencyDag::build(&cyc).err();
        assert!(err.is_some());
        assert!(err
            .map(|e| e.to_string().contains("cycle"))
            .unwrap_or(false));
    }

    #[test]
    fn dag_allows_shared_companion_and_network_stack_id_without_false_self_cycle() {
        let nodes = vec![
            DagNodeInput {
                id: "net:qq-agent-stack".to_owned(),
                kind: ManagedUnitKind::NetworkStack,
                owner: "qq-agent-stack".to_owned(),
                dependencies: Vec::new(),
            },
            DagNodeInput {
                id: "qq-agent-stack".to_owned(),
                kind: ManagedUnitKind::Companion,
                owner: "qq-agent-stack".to_owned(),
                dependencies: vec![DependencySpec {
                    target: DependencyKind::NetworkStackReady {
                        id: "qq-agent-stack".to_owned(),
                    },
                    required: true,
                    startup_only: false,
                }],
            },
        ];
        let dag = DependencyDag::build(&nodes);
        assert!(dag.is_ok(), "unexpected error: {:?}", dag.err());
        if let Ok(d) = dag {
            assert_eq!(
                d.topo_tiers,
                vec![vec!["net:qq-agent-stack"], vec!["qq-agent-stack"]]
            );
            assert_eq!(
                d.upstream_blockers("qq-agent-stack", |n| n != "net:qq-agent-stack"),
                vec!["net:qq-agent-stack"]
            );
        }
    }
}
