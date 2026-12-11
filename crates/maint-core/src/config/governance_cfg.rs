use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

/// Canonical governance execution safety tier shared across audit specs, AutoGC rules, clean rules, and triage.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
pub enum ActionTier {
    #[default]
    #[serde(rename = "T0_READONLY")]
    T0Readonly,
    #[serde(rename = "T1_USER_AUTO_SAFE")]
    T1UserAutoSafe,
    #[serde(rename = "T2_USER_APPROVAL_GATED")]
    T2UserApprovalGated,
    #[serde(rename = "T3_ELEVATED_BATCH")]
    T3ElevatedBatch,
}

impl ActionTier {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::T0Readonly => "T0_READONLY",
            Self::T1UserAutoSafe => "T1_USER_AUTO_SAFE",
            Self::T2UserApprovalGated => "T2_USER_APPROVAL_GATED",
            Self::T3ElevatedBatch => "T3_ELEVATED_BATCH",
        }
    }

    #[must_use]
    pub fn parse_flex(raw: &str) -> Self {
        match raw.trim() {
            "T1_USER_AUTO_SAFE" => Self::T1UserAutoSafe,
            "T2_USER_APPROVAL_GATED" | "T2" => Self::T2UserApprovalGated,
            "T3_ELEVATED_BATCH" => Self::T3ElevatedBatch,
            _ => Self::T0Readonly,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ElevationTaskEntry {
    pub order: Option<u32>,
    #[serde(rename = "taskName")]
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
}

impl ElevationRegistry {
    /// Generate a machine-agnostic v2 `elevation-registry.json` aligned with native Rust tasks and zero `.ps1` shims.
    #[must_use]
    pub fn default_for_capabilities(proxy_configured: bool, main_dir: &Path) -> Self {
        let exe_disp = main_dir
            .join(super::catalog::DIR_BIN)
            .join(super::catalog::BIN_MAINT_EXE)
            .display()
            .to_string();
        let user_daemon = main_dir
            .join(super::catalog::DIR_BIN)
            .join(super::catalog::BIN_MAINTD_USER_EXE)
            .display()
            .to_string();
        let sys_daemon = main_dir
            .join(super::catalog::DIR_BIN)
            .join(super::catalog::BIN_MAINTD_SYS_EXE)
            .display()
            .to_string();

        let tier0_user = [
            ("maint audit", "Host telemetry audit and CON-* evaluation"),
            (
                "maint autogc",
                "Zoned interleaved AutoGC & LZX cold compression",
            ),
            ("maint context", "Multi-agent context & MCP footprint audit"),
            ("maint report memcache", "Memory/cache trend OLS analytics"),
            ("maint report gc", "Disk & memory GC ledger summary"),
            (
                "maint report logs",
                "Structured log clustering & opId trace",
            ),
            ("maint distill", "Multi-agent lossless session distillation"),
            ("maint clean", "Non-elevated reversible user cache clean"),
        ]
        .into_iter()
        .map(|(name, purpose)| ElevationTaskEntry {
            order: None,
            task_name: name.to_owned(),
            trigger: "CLI / MCP".to_owned(),
            binary: exe_disp.clone(),
            script: String::new(),
            purpose: purpose.to_owned(),
        })
        .collect();

        let tier1_scheduled_limited = vec![
            ElevationTaskEntry {
                order: Some(10),
                task_name: super::catalog::TASK_RUNTIME_GOVERNOR.to_owned(),
                trigger: "Logon (windowless resident daemon)".to_owned(),
                binary: user_daemon.clone(),
                script: String::new(),
                purpose: "Medium-IL adaptive governor & proxy/timezone cascade".to_owned(),
            },
            ElevationTaskEntry {
                order: Some(20),
                task_name: super::catalog::TASK_BOOT_MEM_PROBE.to_owned(),
                trigger: "Logon+PT3M".to_owned(),
                binary: format!("{user_daemon} --bg-exec audit --scope Quick --no-wsl --quiet"),
                script: String::new(),
                purpose: "Windowless cold-boot memory & startup spike baseline probe".to_owned(),
            },
            ElevationTaskEntry {
                order: Some(30),
                task_name: super::catalog::TASK_RUST_WORKER_GC.to_owned(),
                trigger: "Daily 04:00".to_owned(),
                binary: format!(
                    "{user_daemon} --bg-exec autogc --auto-compact-cold --skip-context-audit"
                ),
                script: String::new(),
                purpose: "Windowless daily low-risk LZX/orphan AutoGC".to_owned(),
            },
            ElevationTaskEntry {
                order: Some(40),
                task_name: super::catalog::TASK_JUNK_SCAN.to_owned(),
                trigger: "Weekly Sun 06:00".to_owned(),
                binary: format!("{user_daemon} --bg-exec audit --scope Full --quiet"),
                script: String::new(),
                purpose: "Windowless weekly full read-only health audit".to_owned(),
            },
        ];

        let tier1_scheduled_highest = if proxy_configured {
            vec![
                ElevationTaskEntry {
                    order: Some(10),
                    task_name: super::catalog::TASK_DOH_GUARD.to_owned(),
                    trigger: "Logon + NetworkProfile Event(10000/10001)+PT8S".to_owned(),
                    binary: format!("{sys_daemon} --bg-doh-nudge"),
                    script: String::new(),
                    purpose: "Windowless High-IL DoH wakeup on network change".to_owned(),
                },
                ElevationTaskEntry {
                    order: Some(30),
                    task_name: super::catalog::TASK_PROXY_SUPERVISOR.to_owned(),
                    trigger: "Logon+PT20S (windowless resident daemon)".to_owned(),
                    binary: sys_daemon,
                    script: String::new(),
                    purpose: "High-IL windowless network supervision + DoH Guard daemon".to_owned(),
                },
            ]
        } else {
            Vec::new()
        };

        Self {
            schema: 2,
            updated: "2026-12-01".to_owned(),
            tiers: ElevationTiers {
                tier0_user,
                tier1_scheduled_limited,
                tier1_scheduled_highest,
                ..Default::default()
            },
            admin_scripts: Vec::new(),
        }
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
        for item in &self.tiers.tier1_scheduled_highest {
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
    /// Generate a complete 22-constraint machine-agnostic baseline matrix using default `Policy` thresholds.
    #[must_use]
    pub fn default_baseline() -> Self {
        Self::default_baseline_for_policy(&super::Policy::default())
    }

    /// Generate a complete 22-constraint baseline matrix parameterizing descriptions from `policy` thresholds.
    #[must_use]
    pub fn default_baseline_for_policy(policy: &super::Policy) -> Self {
        let t = &policy.thresholds;
        let q_mult = super::or_pos_f64(
            t.m7_queue_per_core_warn,
            super::policy::DEFAULT_M7_QUEUE_PER_CORE_WARN,
        );
        let dpc_pct = super::or_pos_f64(t.m7_dpc_warn_pct, super::policy::DEFAULT_M7_DPC_WARN_PCT);
        let boot_gb = super::or_pos_f64(
            t.m6_core_boot_priv_healthy_gb,
            super::policy::DEFAULT_M6_CORE_BOOT_PRIV_HEALTHY_GB,
        );
        let cpu_rule = format!(
            "CPU queue < {q_mult:.1}x logical cores, DPC+interrupt < {dpc_pct:.0}%, no thermal throttle"
        );
        let mem2_rule = format!(
            "Boot core baseline <= {boot_gb:.1}GB with cold-boot attribution snapshot persisted"
        );
        let rows: [(&str, &str, &str); 22] = [
            (
                "CON-DISK-01",
                "S2_MEDIUM",
                "system_drive free space >= m1_healthy_gb (S3_HIGH below m1_full_gb)",
            ),
            (
                "CON-DISK-02",
                "S2_MEDIUM",
                "WSL guest usage & vhdx footprint within thresholds",
            ),
            (
                "CON-DISK-03",
                "S2_MEDIUM",
                "Physical disk health=Healthy, fixed volume headroom, queue & latency healthy",
            ),
            ("CON-CPU-01", "S2_MEDIUM", &cpu_rule),
            (
                "CON-GPU-01",
                "S2_MEDIUM",
                "GPU adapter OK, temperature & dedicated VRAM within thresholds",
            ),
            (
                "CON-MEM-01",
                "S2_MEDIUM",
                "NonPagedPool, commit % and Fast Startup (HiberbootEnabled=0) within limits",
            ),
            ("CON-MEM-02", "S2_MEDIUM", &mem2_rule),
            (
                "CON-MEM-03",
                "S2_MEDIUM",
                "No ghost private commits, handle leaks, or runaway duplicate workers",
            ),
            (
                "CON-MEM-04",
                "S2_MEDIUM",
                "Standby cache & CopyRead/SoftFault hit ratios healthy",
            ),
            (
                "CON-PORT-01",
                "S3_HIGH",
                "ports.json bandPlan disjoint with zero duplicate static ports",
            ),
            (
                "CON-PORT-02",
                "S3_HIGH",
                "Configurable port bands clear of Windows ExcludedPortRange",
            ),
            (
                "CON-PORT-03",
                "S3_HIGH",
                "LoopbackOnly ports bound strictly to loopback",
            ),
            (
                "CON-PORT-04",
                "S4_CRITICAL",
                "Proxy supervision live when active & loopback proxyHygiene clean",
            ),
            (
                "CON-ELEV-01",
                "S3_HIGH",
                "All non-Microsoft Highest scheduled tasks registered in elevation-registry.json",
            ),
            (
                "CON-ELEV-02",
                "S2_MEDIUM",
                "Registered adminScripts guarded & TEMP free of stale UAC plan artifacts",
            ),
            (
                "CON-LOG-01",
                "S2_MEDIUM",
                "Incident bundles isolated & aged uncompressed logs pruned",
            ),
            (
                "CON-AGENT-01",
                "S2_MEDIUM",
                "AI coding agent stores bounded & cold sessions LZX-compressed",
            ),
            (
                "CON-AGENT-02",
                "S2_MEDIUM",
                "Session distillation index & optional memory sync ready",
            ),
            (
                "CON-INF-01",
                "S2_MEDIUM",
                "Local inference runtime free of zombie PIDs or stalled VRAM models",
            ),
            (
                "CON-WSL-01",
                "S2_MEDIUM",
                "Idle WSL runtime auto-shutdown governor active",
            ),
            (
                "CON-CTX-01",
                "S2_MEDIUM",
                "Global resident context rules/skills bounded without drift",
            ),
            (
                "CON-CTX-02",
                "S1_LOW",
                "Context cache hit trend & cold component telemetry tracked",
            ),
        ];
        let constraints = rows
            .into_iter()
            .map(|(id, tier, rule)| GovernanceConstraintSpec {
                id: id.to_owned(),
                tier: tier.to_owned(),
                rule: rule.to_owned(),
            })
            .collect();
        Self {
            schema: 2,
            updated: "2026-12-01".to_owned(),
            constraints,
            ..Default::default()
        }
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
        crate::sync::read_json_no_bom(path)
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
