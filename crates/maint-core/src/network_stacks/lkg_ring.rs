//! Generation-tracked immutable network compilation snapshots, bounded LKG rollback ring,
//! and semantic diffing between compiled `.pbprofile` documents (`maint-core` OS-agnostic).

use super::{
    NetworkProcessAliasSpec, NetworkRuleProvenance, NetworkStackConflict, PbProxyRule,
    ProxyBridgeProfileDoc, ResolvedCompanionNetwork,
};
use crate::error::{MaintError, Result};
use crate::math::now_iso_utc;
use crate::sync::{read_json_no_bom, sha256_hex_bytes, write_atomic_utf8};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const DEFAULT_NETWORK_LKG_KEEP: usize = 5;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkCompileSnapshot {
    pub schema: u32,
    pub generation: u64,
    pub compiled_at_utc: String,
    pub source_sha256: String,
    pub profile_sha256: String,
    pub rendered_json: String,
    pub profile: ProxyBridgeProfileDoc,
    pub provenance: Vec<NetworkRuleProvenance>,
    pub conflicts: Vec<NetworkStackConflict>,
    pub merged_stack_ids: Vec<String>,
    pub process_aliases: Vec<NetworkProcessAliasSpec>,
    pub resolved_envs: BTreeMap<String, ResolvedCompanionNetwork>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkRuleDelta {
    pub kind: String,
    pub rule_index: usize,
    pub action: String,
    pub protocol: String,
    pub process_name: String,
    pub target_domains: String,
    pub target_hosts: String,
    pub target_ports: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkSnapshotDiff {
    pub in_sync: bool,
    pub active_sha256: String,
    pub target_sha256: String,
    pub added_rules: Vec<NetworkRuleDelta>,
    pub removed_rules: Vec<NetworkRuleDelta>,
    pub active_rule_count: usize,
    pub target_rule_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkLkgEntry {
    pub generation: u64,
    pub compiled_at_utc: String,
    pub source_sha256: String,
    pub profile_sha256: String,
    pub merged_stack_ids: Vec<String>,
    pub rule_count: usize,
    pub conflict_count: usize,
    pub file_name: String,
}

fn rule_signature(r: &PbProxyRule) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}",
        r.action.trim().to_ascii_uppercase(),
        r.protocol.trim().to_ascii_uppercase(),
        r.process_name.trim().to_ascii_lowercase(),
        r.target_hosts.trim().to_ascii_lowercase(),
        r.target_domains.trim().to_ascii_lowercase(),
        r.target_ports.trim(),
        r.is_enabled,
        r.proxy_config_id
    )
}

fn to_delta(kind: &str, idx: usize, r: &PbProxyRule) -> NetworkRuleDelta {
    NetworkRuleDelta {
        kind: kind.to_owned(),
        rule_index: idx,
        action: r.action.clone(),
        protocol: r.protocol.clone(),
        process_name: r.process_name.clone(),
        target_domains: r.target_domains.clone(),
        target_hosts: r.target_hosts.clone(),
        target_ports: r.target_ports.clone(),
    }
}

/// Compute a deterministic rule-level diff between an active `.pbprofile` and a target `.pbprofile`.
#[must_use]
pub fn diff_pb_profiles(
    active: &ProxyBridgeProfileDoc,
    target: &ProxyBridgeProfileDoc,
    active_sha256: &str,
    target_sha256: &str,
) -> NetworkSnapshotDiff {
    let active_sigs: BTreeMap<String, (usize, &PbProxyRule)> = active
        .proxy_rules
        .iter()
        .enumerate()
        .map(|(i, r)| (rule_signature(r), (i, r)))
        .collect();
    let target_sigs: BTreeMap<String, (usize, &PbProxyRule)> = target
        .proxy_rules
        .iter()
        .enumerate()
        .map(|(i, r)| (rule_signature(r), (i, r)))
        .collect();

    let mut added_rules = Vec::new();
    for (sig, (idx, r)) in &target_sigs {
        if !active_sigs.contains_key(sig) {
            added_rules.push(to_delta("added", *idx, r));
        }
    }
    added_rules.sort_by_key(|d| d.rule_index);

    let mut removed_rules = Vec::new();
    for (sig, (idx, r)) in &active_sigs {
        if !target_sigs.contains_key(sig) {
            removed_rules.push(to_delta("removed", *idx, r));
        }
    }
    removed_rules.sort_by_key(|d| d.rule_index);

    NetworkSnapshotDiff {
        in_sync: active_sha256 == target_sha256
            && added_rules.is_empty()
            && removed_rules.is_empty(),
        active_sha256: active_sha256.to_owned(),
        target_sha256: target_sha256.to_owned(),
        added_rules,
        removed_rules,
        active_rule_count: active.proxy_rules.len(),
        target_rule_count: target.proxy_rules.len(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct LkgRingIndexDoc {
    pub schema: u32,
    pub next_generation: u64,
    pub entries: Vec<NetworkLkgEntry>,
}

/// Bounded LKG snapshot history ring storing verified `.pbprofile` + provenance snapshots on disk.
pub struct LkgCompileRing;

impl LkgCompileRing {
    fn index_path(ring_dir: &Path) -> std::path::PathBuf {
        ring_dir.join("index.json")
    }

    /// List recorded LKG generations sorted newest-first.
    #[must_use]
    pub fn list_entries(ring_dir: &Path) -> Vec<NetworkLkgEntry> {
        let mut idx =
            read_json_no_bom::<LkgRingIndexDoc>(&Self::index_path(ring_dir)).unwrap_or_default();
        idx.entries.sort_by_key(|a| std::cmp::Reverse(a.generation));
        idx.entries
    }

    /// Return next monotonic generation counter without persisting.
    #[must_use]
    pub fn peek_next_generation(ring_dir: &Path) -> u64 {
        let idx =
            read_json_no_bom::<LkgRingIndexDoc>(&Self::index_path(ring_dir)).unwrap_or_default();
        idx.next_generation.max(
            idx.entries
                .iter()
                .map(|e| e.generation)
                .max()
                .unwrap_or(0)
                .saturating_add(1),
        )
    }

    /// Record a verified snapshot into `ring_dir`, pruning oldest entries beyond `keep_max`.
    pub fn record_snapshot(
        ring_dir: &Path,
        mut snap: NetworkCompileSnapshot,
        keep_max: usize,
    ) -> Result<NetworkLkgEntry> {
        fs::create_dir_all(ring_dir)?;
        let mut idx =
            read_json_no_bom::<LkgRingIndexDoc>(&Self::index_path(ring_dir)).unwrap_or_default();
        idx.schema = 1;
        let gen = snap.generation.max(Self::peek_next_generation(ring_dir));
        snap.generation = gen;
        if snap.compiled_at_utc.trim().is_empty() {
            snap.compiled_at_utc = now_iso_utc();
        }
        let file_name = format!("net-gen-{gen:06}.json");
        let snap_path = ring_dir.join(&file_name);
        let mut body = serde_json::to_string_pretty(&snap)?;
        body.push('\n');
        write_atomic_utf8(&snap_path, &body)?;

        let entry = NetworkLkgEntry {
            generation: gen,
            compiled_at_utc: snap.compiled_at_utc.clone(),
            source_sha256: snap.source_sha256.clone(),
            profile_sha256: snap.profile_sha256.clone(),
            merged_stack_ids: snap.merged_stack_ids.clone(),
            rule_count: snap.profile.proxy_rules.len(),
            conflict_count: snap.conflicts.len(),
            file_name,
        };
        idx.entries.retain(|e| e.generation != gen);
        idx.entries.push(entry.clone());
        idx.entries.sort_by_key(|a| std::cmp::Reverse(a.generation));
        let cap = keep_max.clamp(1, 20);
        while idx.entries.len() > cap {
            if let Some(evicted) = idx.entries.pop() {
                let _ = fs::remove_file(ring_dir.join(&evicted.file_name));
            }
        }
        idx.next_generation = gen.saturating_add(1);
        let mut idx_body = serde_json::to_string_pretty(&idx)?;
        idx_body.push('\n');
        write_atomic_utf8(&Self::index_path(ring_dir), &idx_body)?;
        Ok(entry)
    }

    /// Load a specific generation (or latest if `gen_opt` is `None`) and verify its SHA-256.
    pub fn load_generation(
        ring_dir: &Path,
        gen_opt: Option<u64>,
    ) -> Result<NetworkCompileSnapshot> {
        let entries = Self::list_entries(ring_dir);
        let entry = match gen_opt {
            Some(g) => entries
                .into_iter()
                .find(|e| e.generation == g)
                .ok_or_else(|| {
                    MaintError::InvalidConfig(format!("network LKG generation {g} not found"))
                })?,
            None => entries.into_iter().next().ok_or_else(|| {
                MaintError::InvalidConfig(
                    "no recorded network LKG snapshot generations found".to_owned(),
                )
            })?,
        };
        let snap: NetworkCompileSnapshot = read_json_no_bom(&ring_dir.join(&entry.file_name))?;
        let actual_sha = sha256_hex_bytes(snap.rendered_json.as_bytes());
        if actual_sha != entry.profile_sha256 || actual_sha != snap.profile_sha256 {
            return Err(MaintError::InvalidConfig(format!(
                "network LKG generation {} SHA-256 mismatch (expected {}, got {actual_sha})",
                entry.generation, entry.profile_sha256
            )));
        }
        Ok(snap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempSandboxDir;

    #[test]
    fn lkg_ring_records_evicts_and_verifies_generations() {
        let Ok(sb) = TempSandboxDir::create("maint_lkg_ring") else {
            return;
        };
        let ring_dir = sb.path().join("ring");
        for g in 1..=4u64 {
            let rendered = format!("{{\"Version\":\"1.0\",\"gen\":{g}}}\n");
            let sha = sha256_hex_bytes(rendered.as_bytes());
            let snap = NetworkCompileSnapshot {
                schema: 1,
                generation: g,
                compiled_at_utc: "2026-12-10T10:00:00Z".to_owned(),
                source_sha256: sha.clone(),
                profile_sha256: sha,
                rendered_json: rendered,
                profile: ProxyBridgeProfileDoc::default(),
                provenance: Vec::new(),
                conflicts: Vec::new(),
                merged_stack_ids: vec!["qq-agent-stack".to_owned()],
                process_aliases: Vec::new(),
                resolved_envs: BTreeMap::new(),
            };
            assert!(LkgCompileRing::record_snapshot(&ring_dir, snap, 2).is_ok());
        }
        let entries = LkgCompileRing::list_entries(&ring_dir);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].generation, 4);
        assert_eq!(entries[1].generation, 3);
        let loaded3 = LkgCompileRing::load_generation(&ring_dir, Some(3)).ok();
        assert_eq!(loaded3.map(|s| s.generation), Some(3));
        assert!(LkgCompileRing::load_generation(&ring_dir, Some(1)).is_err());
    }
}
