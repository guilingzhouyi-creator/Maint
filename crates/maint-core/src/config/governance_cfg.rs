use crate::error::{MaintError, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ElevationTaskEntry {
    pub order: Option<u32>,
    #[serde(rename = "taskName", alias = "name")]
    pub task_name: String,
    pub trigger: String,
    pub binary: String,
    pub script: String,
    pub purpose: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ElevationTiers {
    pub tier0_user: Vec<ElevationTaskEntry>,
    pub tier1_scheduled_limited: Vec<ElevationTaskEntry>,
    pub tier1_scheduled_highest: Vec<ElevationTaskEntry>,
    pub tier2_batch_order: Vec<serde_json::Value>,
    pub tier3_standalone_human_gate: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ElevationRegistry {
    pub schema: u32,
    pub updated: String,
    pub tiers: ElevationTiers,
    #[serde(rename = "adminScripts")]
    pub admin_scripts: Vec<String>,
    #[serde(rename = "approvedHighestTasks")]
    pub approved_highest_tasks: Vec<ElevationTaskEntry>,
    #[serde(rename = "approvedLimitedTasks")]
    pub approved_limited_tasks: Vec<ElevationTaskEntry>,
}

impl ElevationRegistry {
    /// Load `elevation-registry.json` supporting schema v2 (`tiers.*`) and legacy v1 arrays.
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|source| MaintError::IoPath {
            path: path.to_path_buf(),
            source,
        })?;
        let trimmed = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
        Ok(serde_json::from_str(trimmed)?)
    }

    /// Return lowercase normalized names of all registered Highest + Limited scheduled tasks.
    #[must_use]
    pub fn registered_task_names_lower(&self) -> HashSet<String> {
        let mut out = HashSet::new();
        for item in self
            .tiers
            .tier1_scheduled_highest
            .iter()
            .chain(self.tiers.tier1_scheduled_limited.iter())
            .chain(self.approved_highest_tasks.iter())
            .chain(self.approved_limited_tasks.iter())
        {
            let trimmed = item
                .task_name
                .trim()
                .trim_start_matches('\\')
                .to_ascii_lowercase();
            if !trimmed.is_empty() {
                out.insert(trimmed);
            }
        }
        out
    }

    /// Return lowercase normalized names of registered Highest-privilege scheduled tasks only.
    #[must_use]
    pub fn registered_highest_names_lower(&self) -> HashSet<String> {
        let mut out = HashSet::new();
        for item in self
            .tiers
            .tier1_scheduled_highest
            .iter()
            .chain(self.approved_highest_tasks.iter())
        {
            let trimmed = item
                .task_name
                .trim()
                .trim_start_matches('\\')
                .to_ascii_lowercase();
            if !trimmed.is_empty() {
                out.insert(trimmed);
            }
        }
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GovernanceConstraintSpec {
    pub id: String,
    pub tier: String,
    pub rule: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GovernanceMatrix {
    pub schema: u32,
    pub updated: String,
    #[serde(rename = "actionTiers")]
    pub action_tiers: Vec<serde_json::Value>,
    #[serde(rename = "severityLevels")]
    pub severity_levels: Vec<serde_json::Value>,
    pub constraints: Vec<GovernanceConstraintSpec>,
}

impl GovernanceMatrix {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|source| MaintError::IoPath {
            path: path.to_path_buf(),
            source,
        })?;
        let trimmed = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
        Ok(serde_json::from_str(trimmed)?)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DocsContractCfg {
    pub schema: u32,
    #[serde(rename = "lineBudgets")]
    pub line_budgets: BTreeMap<String, usize>,
    #[serde(rename = "requiredDocs")]
    pub required_docs: Vec<String>,
    #[serde(rename = "checkRetiredPorts")]
    pub check_retired_ports: bool,
    #[serde(rename = "requireVerificationDates")]
    pub require_verification_dates: bool,
    #[serde(rename = "historyFile")]
    pub history_file: String,
}

impl DocsContractCfg {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|source| MaintError::IoPath {
            path: path.to_path_buf(),
            source,
        })?;
        let trimmed = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
        Ok(serde_json::from_str(trimmed)?)
    }

    #[must_use]
    pub fn load_optional(setup_dir: &Path, main_dir: Option<&Path>) -> Option<Self> {
        let candidates = [
            main_dir.map(|m| m.join("config").join("docs-contract.json")),
            main_dir.map(|m| m.join(".docs-contract.json")),
            Some(setup_dir.join(".docs-contract.json")),
            Some(setup_dir.join("docs-contract.json")),
        ];
        for cand in candidates.into_iter().flatten() {
            if cand.is_file() {
                if let Ok(parsed) = Self::load(&cand) {
                    return Some(parsed);
                }
            }
        }
        None
    }
}
