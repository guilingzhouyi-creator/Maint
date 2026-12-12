use crate::shared::{val_f64, val_i64};
use chrono::{Duration, Utc};
use maint_core::config::{expand_env_vars, ContextGovCfg};
use maint_core::math::round_n;
use maint_core::sha256_hex_bytes;
use maint_win32::run_command_capture_bounded;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RtkLeakItem {
    pub family: String,
    pub calls: i64,
    #[serde(rename = "outputTokens")]
    pub output_tokens: i64,
    #[serde(rename = "savedPct")]
    pub saved_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RtkLeaksAudit {
    pub exists: bool,
    #[serde(rename = "configExists")]
    pub config_exists: bool,
    #[serde(rename = "activeFilters")]
    pub active_filters: usize,
    #[serde(rename = "filtersTrusted")]
    pub filters_trusted: bool,
    #[serde(rename = "trustedFiltersCount")]
    pub trusted_filters_count: usize,
    #[serde(rename = "commands30d")]
    pub commands_30d: i64,
    #[serde(rename = "outputTokens30d")]
    pub output_tokens_30d: i64,
    #[serde(rename = "savedPct30d")]
    pub saved_pct_30d: f64,
    #[serde(rename = "savedPct7d")]
    pub saved_pct_7d: Option<f64>,
    #[serde(rename = "allTimeCommands")]
    pub all_time_commands: i64,
    #[serde(rename = "allTimeSavedTokens")]
    pub all_time_saved_tokens: i64,
    #[serde(rename = "allTimeSavedPct")]
    pub all_time_saved_pct: f64,
    #[serde(rename = "oversizedExcluded")]
    pub oversized_excluded: i64,
    #[serde(rename = "parseFailures30d")]
    pub parse_failures_30d: i64,
    #[serde(rename = "recallElisions")]
    pub recall_elisions: i64,
    #[serde(rename = "recallCount")]
    pub recall_count: i64,
    #[serde(rename = "recallRatePct")]
    pub recall_rate_pct: f64,
    pub leaks: Vec<RtkLeakItem>,
}

pub(super) fn run_rtk_gain_json() -> Option<Value> {
    let (ok, bytes) = run_command_capture_bounded(
        maint_core::config::catalog::EXE_RTK,
        &["gain", "-a", "-f", "json"],
        None,
        std::time::Duration::from_secs(
            maint_core::config::catalog::DEFAULT_RTK_SUBPROCESS_TIMEOUT_SEC,
        ),
    )?;
    if !ok {
        return None;
    }
    serde_json::from_slice::<Value>(&bytes).ok()
}

#[must_use]
pub fn audit_rtk_leaks_with_cfg(rolling_days: i64, cg: &ContextGovCfg) -> RtkLeaksAudit {
    if !cg.rtk_audit_enabled {
        return RtkLeaksAudit {
            exists: false,
            config_exists: false,
            active_filters: 0,
            filters_trusted: true,
            trusted_filters_count: 0,
            commands_30d: 0,
            output_tokens_30d: 0,
            saved_pct_30d: 0.0,
            saved_pct_7d: None,
            all_time_commands: 0,
            all_time_saved_tokens: 0,
            all_time_saved_pct: 0.0,
            oversized_excluded: 0,
            parse_failures_30d: 0,
            recall_elisions: 0,
            recall_count: 0,
            recall_rate_pct: 0.0,
            leaks: Vec::new(),
        };
    }
    let local_app = std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(expand_env_vars(r"%USERPROFILE%\AppData\Local")));
    let roam_dir = if !cg.rtk_config_dir.trim().is_empty() {
        PathBuf::from(expand_env_vars(cg.rtk_config_dir.trim()))
    } else {
        std::env::var("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(expand_env_vars(r"%USERPROFILE%\AppData\Roaming")))
            .join("rtk")
    };

    let db_path = local_app.join("rtk").join("history.db");
    let recall_path = local_app.join("rtk").join("recall.db");
    let cfg_exists = roam_dir.join("config.toml").is_file();
    let flt_path = roam_dir.join("filters.toml");
    let active_filters = std::fs::read_to_string(&flt_path)
        .map(|s| {
            s.lines()
                .filter(|ln| ln.trim().starts_with("[filters."))
                .count()
        })
        .unwrap_or(0);
    let trust_path = local_app.join("rtk").join("trusted_filters.json");
    let (filters_trusted, trusted_filters_count) = check_rtk_filter_trust(&flt_path, &trust_path);

    let gain_json = run_rtk_gain_json();
    let summary_val = gain_json.as_ref().and_then(|g| g.get("summary"));
    let recent7d_pct = gain_json
        .as_ref()
        .and_then(|g| g.get("daily"))
        .and_then(Value::as_array)
        .and_then(|arr| {
            let skip = arr.len().saturating_sub(7);
            let mut in7 = 0i64;
            let mut sav7 = 0i64;
            for item in &arr[skip..] {
                in7 += val_i64(item, "input_tokens").unwrap_or(0);
                sav7 += val_i64(item, "saved_tokens").unwrap_or(0);
            }
            if in7 > 0 {
                Some(round_n(sav7 as f64 * 100.0 / in7 as f64, 1))
            } else {
                None
            }
        });

    let (mut elisions_tot, mut recalls_tot) = (0i64, 0i64);
    if recall_path.is_file() {
        if let Ok(rcon) = maint_sessions::core::open_readonly_sqlite(
            &recall_path,
            maint_core::config::catalog::DEFAULT_RTK_SQLITE_TIMEOUT_MS,
        ) {
            if let Ok((el, rc)) = rcon.query_row(
                "SELECT COALESCE(SUM(elisions),0), COALESCE(SUM(recalls),0) FROM recall_stats",
                [],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            ) {
                elisions_tot = el;
                recalls_tot = rc;
            }
        }
    }

    if !db_path.is_file() {
        return RtkLeaksAudit {
            exists: false,
            config_exists: cfg_exists,
            active_filters,
            filters_trusted,
            trusted_filters_count,
            commands_30d: 0,
            output_tokens_30d: 0,
            saved_pct_30d: 0.0,
            saved_pct_7d: None,
            all_time_commands: 0,
            all_time_saved_tokens: 0,
            all_time_saved_pct: 0.0,
            oversized_excluded: 0,
            parse_failures_30d: 0,
            recall_elisions: elisions_tot,
            recall_count: recalls_tot,
            recall_rate_pct: 0.0,
            leaks: Vec::new(),
        };
    }

    let cutoff = (Utc::now() - Duration::days(rolling_days))
        .format("%Y-%m-%dT%H:%M:%S")
        .to_string();
    let (mut tot_cmd, mut tot_in, mut tot_out, mut tot_sav, mut parse_fail_30d) =
        (0i64, 0i64, 0i64, 0i64, 0i64);
    let mut leaks = Vec::new();
    if let Ok(con) = maint_sessions::core::open_readonly_sqlite(
        &db_path,
        maint_core::config::catalog::DEFAULT_RTK_SQLITE_TIMEOUT_MS,
    ) {
        if let Ok((c, i, o, s)) = con.query_row(
            "SELECT COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), COALESCE(SUM(saved_tokens),0) \
             FROM commands WHERE timestamp >= ?1",
            [cutoff.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        ) {
            tot_cmd = c;
            tot_in = i;
            tot_out = o;
            tot_sav = s;
        }
        if let Ok(pf) = con.query_row(
            "SELECT COUNT(*) FROM parse_failures WHERE timestamp >= ?1",
            [cutoff.as_str()],
            |r| r.get::<_, i64>(0),
        ) {
            parse_fail_30d = pf;
        }
        if let Ok(mut stmt) = con.prepare(
            "SELECT \
               CASE \
                 WHEN original_cmd LIKE 'npm run %' THEN substr(original_cmd, 1, 32) \
                 WHEN original_cmd LIKE 'python %' OR original_cmd LIKE 'python3 %' THEN 'python' \
                 WHEN original_cmd LIKE 'pwsh %' THEN 'pwsh' \
                 WHEN original_cmd LIKE 'git status%' THEN 'git status' \
                 WHEN rtk_cmd LIKE 'rtk rg%' THEN 'rg (rtk/shell)' \
                 ELSE substr(original_cmd, 1, 24) \
               END AS family, \
               COUNT(*) AS n, SUM(input_tokens) AS inp, SUM(output_tokens) AS outp, SUM(saved_tokens) AS sav \
             FROM commands WHERE timestamp >= ?1 \
             GROUP BY family HAVING outp >= 50000 AND (sav * 100.0 / MAX(inp, 1)) < 10.0 \
             ORDER BY outp DESC LIMIT 6",
        ) {
            if let Ok(rows) = stmt.query_map([cutoff.as_str()], |r| {
                let fam: String = r.get(0)?;
                let n: i64 = r.get(1)?;
                let inp: i64 = r.get(2)?;
                let outp: i64 = r.get(3)?;
                let sav: i64 = r.get(4)?;
                let matched_fam = cg
                    .cli_leak_categories
                    .iter()
                    .find(|rule| {
                        let cmd_lc = fam.trim().to_ascii_lowercase();
                        rule.patterns
                            .iter()
                            .any(|pat| !pat.trim().is_empty() && cmd_lc.starts_with(&pat.trim().to_ascii_lowercase()))
                    })
                    .map(|r| r.category.clone())
                    .unwrap_or_else(|| fam.trim().to_owned());
                Ok(RtkLeakItem {
                    family: matched_fam,
                    calls: n,
                    output_tokens: outp,
                    saved_pct: round_n(sav as f64 * 100.0 / inp.max(1) as f64, 2),
                })
            }) {
                leaks.extend(rows.flatten());
            }
        }
    }

    let sav_pct = if tot_in > 0 {
        round_n(tot_sav as f64 * 100.0 / tot_in as f64, 1)
    } else {
        0.0
    };
    let recall_pct = if elisions_tot > 0 {
        round_n(recalls_tot as f64 * 100.0 / elisions_tot as f64, 2)
    } else {
        0.0
    };

    RtkLeaksAudit {
        exists: true,
        config_exists: cfg_exists,
        active_filters,
        filters_trusted,
        trusted_filters_count,
        commands_30d: tot_cmd,
        output_tokens_30d: tot_out,
        saved_pct_30d: sav_pct,
        saved_pct_7d: recent7d_pct,
        all_time_commands: summary_val
            .and_then(|s| val_i64(s, "total_commands"))
            .unwrap_or(0),
        all_time_saved_tokens: summary_val
            .and_then(|s| val_i64(s, "total_saved"))
            .unwrap_or(0),
        all_time_saved_pct: round_n(
            summary_val
                .and_then(|s| val_f64(s, "avg_savings_pct"))
                .unwrap_or(0.0),
            1,
        ),
        oversized_excluded: summary_val
            .and_then(|s| val_i64(s, "oversized_excluded"))
            .unwrap_or(0),
        parse_failures_30d: parse_fail_30d,
        recall_elisions: elisions_tot,
        recall_count: recalls_tot,
        recall_rate_pct: recall_pct,
        leaks,
    }
}

pub(super) fn check_rtk_filter_trust(flt_path: &Path, trust_path: &Path) -> (bool, usize) {
    let Ok(raw_trust) = std::fs::read_to_string(trust_path) else {
        return (false, 0);
    };
    let Ok(val) = serde_json::from_str::<Value>(maint_core::strip_utf8_bom(&raw_trust)) else {
        return (false, 0);
    };
    let Some(trusted_map) = val.get("trusted").and_then(Value::as_object) else {
        return (false, 0);
    };
    let cnt = trusted_map.len();
    let Ok(bytes) = std::fs::read(flt_path) else {
        return (false, cnt);
    };
    let actual_sha = sha256_hex_bytes(&bytes);
    let flt_canon = std::fs::canonicalize(flt_path)
        .unwrap_or_else(|_| flt_path.to_path_buf())
        .to_string_lossy()
        .to_ascii_lowercase();
    let flt_norm = flt_canon.strip_prefix(r"\\?\").unwrap_or(&flt_canon);
    let matched = trusted_map.iter().any(|(k, entry)| {
        let kl = k.to_ascii_lowercase();
        let kn = kl.strip_prefix(r"\\?\").unwrap_or(&kl);
        kn == flt_norm
            && entry
                .get("sha256")
                .and_then(Value::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case(&actual_sha))
    });
    (matched, cnt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_rtk_filter_trust_verifies_sha256_and_empty_store() {
        let Ok(td) = tempfile::tempdir() else { return };
        let flt = td.path().join("filters.toml");
        let trust = td.path().join("trusted_filters.json");
        assert!(std::fs::write(&flt, "schema_version = 1\n").is_ok());
        assert!(std::fs::write(&trust, r#"{"version":1,"trusted":{}}"#).is_ok());
        assert_eq!(check_rtk_filter_trust(&flt, &trust), (false, 0));

        let sha = sha256_hex_bytes(b"schema_version = 1\n");
        let canon = std::fs::canonicalize(&flt)
            .unwrap_or_else(|_| flt.clone())
            .to_string_lossy()
            .into_owned();
        let payload = serde_json::json!({
            "version": 1,
            "trusted": { canon: { "sha256": sha, "trusted_at": "2026-11-30T00:00:00Z" } }
        });
        assert!(std::fs::write(&trust, payload.to_string()).is_ok());
        assert_eq!(check_rtk_filter_trust(&flt, &trust), (true, 1));
    }
}
