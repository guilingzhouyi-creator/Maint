use crate::error::{MaintError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Append-only production deployment provenance row written inside `<target_home>\releases\deployments.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentLedgerEntry {
    pub schema: u32,
    #[serde(rename = "deployedAtUtc")]
    pub deployed_at_utc: String,
    #[serde(rename = "opId")]
    pub op_id: String,
    #[serde(
        rename = "previousDeployedVersion",
        skip_serializing_if = "Option::is_none"
    )]
    pub previous_deployed_version: Option<String>,
    pub version: String,
    #[serde(rename = "sourceGitCommit")]
    pub source_git_commit: String,
    #[serde(rename = "gitTag")]
    pub git_tag: String,
    pub toolchain: String,
    #[serde(rename = "targetHome")]
    pub target_home: String,
    #[serde(rename = "restartDaemons")]
    pub restart_daemons: bool,
    #[serde(rename = "artifactSha256s")]
    pub artifact_sha256s: BTreeMap<String, String>,
    #[serde(rename = "dossierFile")]
    pub dossier_file: String,
}

/// Parse append-only `deployments.jsonl` entries strictly line by line.
pub fn parse_deployment_ledger(raw_jsonl: &str) -> Result<Vec<DeploymentLedgerEntry>> {
    let mut entries = Vec::new();
    for (idx, line) in raw_jsonl.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let ent = serde_json::from_str::<DeploymentLedgerEntry>(trimmed).map_err(|e| {
            MaintError::InvalidConfig(format!(
                "invalid deployment ledger JSON at line {}: {e}",
                idx + 1
            ))
        })?;
        entries.push(ent);
    }
    Ok(entries)
}

/// Append a deployment entry idempotently (dedup by `op_id`) and serialize as compact JSONL.
pub fn append_deployment_ledger_jsonl(
    existing_jsonl: &str,
    entry: &DeploymentLedgerEntry,
) -> Result<String> {
    let mut entries = parse_deployment_ledger(existing_jsonl)?;
    if let Some(pos) = entries.iter().position(|e| e.op_id == entry.op_id) {
        entries[pos] = entry.clone();
    } else {
        entries.push(entry.clone());
    }
    let mut out = String::new();
    for e in &entries {
        let line = serde_json::to_string(e)?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

/// Render human-readable rollout summary index (`releases/README.md`) from deployment ledger rows.
#[must_use]
pub fn render_deployments_index_markdown(entries: &[DeploymentLedgerEntry]) -> String {
    let mut out = String::from(
        "# Maint 现网部署与版本溯源总表\n\n本目录由 `maint deploy` 原子同步，记录每次上线的版本切换链路、源码提交、守护进程切换状态与客观报告。\n\n| 部署时间 (UTC) | 版本 | 前序部署版本 | 源码提交 | Tag | 守护重启 | 详细报告 |\n|---|---|---|---|---|---|---|\n",
    );
    for e in entries.iter().rev() {
        let prev = e.previous_deployed_version.as_deref().unwrap_or("-");
        let _ = writeln!(
            out,
            "| `{}` | **`{}`** | `{}` | `{}` | `{}` | `{}` | [{}]({}) |",
            e.deployed_at_utc,
            e.version,
            prev,
            e.source_git_commit,
            e.git_tag,
            e.restart_daemons,
            e.dossier_file,
            e.dossier_file
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deployment_ledger_jsonl_and_index_round_trip_without_dev_ops() {
        let mut shas = BTreeMap::new();
        shas.insert("maint.exe".to_owned(), "abc".to_owned());
        let row = DeploymentLedgerEntry {
            schema: 1,
            deployed_at_utc: "2026-12-02T00:05:00Z".to_owned(),
            op_id: "deploy-1".to_owned(),
            previous_deployed_version: Some("0.9.0".to_owned()),
            version: "0.10.0".to_owned(),
            source_git_commit: "deadbee".to_owned(),
            git_tag: "v0.10.0".to_owned(),
            toolchain: "stable-x86_64-pc-windows-gnu".to_owned(),
            target_home: r"C:\Maintenance".to_owned(),
            restart_daemons: true,
            artifact_sha256s: shas,
            dossier_file: "v0.10.0.md".to_owned(),
        };
        let jl = append_deployment_ledger_jsonl("", &row);
        assert!(jl.is_ok());
        if let Ok(text) = jl {
            let parsed = parse_deployment_ledger(&text);
            assert!(parsed.is_ok());
            if let Ok(list) = parsed {
                assert_eq!(list.len(), 1);
                let idx_md = render_deployments_index_markdown(&list);
                assert!(idx_md.contains("[v0.10.0.md](v0.10.0.md)"));
            }
        }
    }
}
