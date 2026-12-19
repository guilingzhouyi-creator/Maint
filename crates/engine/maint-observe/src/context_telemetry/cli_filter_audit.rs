use maint_core::config::{ContextGovCfg, expand_env_vars};
use maint_core::math::round_n;
use maint_core::sha256_hex_bytes;
use maint_core::{TimeDelta, UtcTimestamp};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CliFilterLeakItem {
    pub family: String,
    pub calls: i64,
    #[serde(rename = "outputTokens")]
    pub output_tokens: i64,
    #[serde(rename = "savedPct")]
    pub saved_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CliFilterAudit {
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
    pub leaks: Vec<CliFilterLeakItem>,
}

fn resolve_data_dir_for_filter(config_dir: &Path, local_app: &Path) -> PathBuf {
    if config_dir.join("history.db").is_file() {
        return config_dir.to_path_buf();
    }
    if let Some(leaf) = config_dir.file_name().filter(|n| !n.is_empty()) {
        return local_app.join(leaf);
    }
    config_dir.to_path_buf()
}

#[must_use]
pub fn audit_cli_filter_leaks_with_cfg(rolling_days: i64, cg: &ContextGovCfg) -> CliFilterAudit {
    let raw_dir = cg.cli_filter_config_dir.trim();
    if !cg.cli_filter_audit_enabled || raw_dir.is_empty() {
        return CliFilterAudit {
            filters_trusted: true,
            ..Default::default()
        };
    }
    let udirs = maint_core::host_user_dirs();
    let roam_dir = PathBuf::from(expand_env_vars(raw_dir));
    let data_dir = resolve_data_dir_for_filter(&roam_dir, &udirs.data_dir);

    let db_path = data_dir.join("history.db");
    let recall_path = data_dir.join("recall.db");
    let cfg_exists = roam_dir.join("config.toml").is_file();
    let flt_path = roam_dir.join("filters.toml");
    let active_filters = std::fs::read_to_string(&flt_path)
        .map(|s| {
            s.lines()
                .filter(|ln| ln.trim().starts_with("[filters."))
                .count()
        })
        .unwrap_or(0);
    let trust_path = data_dir.join("trusted_filters.json");
    let (filters_trusted, trusted_filters_count) = check_cli_filter_trust(&flt_path, &trust_path);

    let (mut elisions_tot, mut recalls_tot) = (0i64, 0i64);
    if recall_path.is_file()
        && let Ok(rcon) = maint_sessions::core::open_readonly_sqlite(
            &recall_path,
            maint_core::config::catalog::DEFAULT_CLI_FILTER_SQLITE_TIMEOUT_MS,
        )
        && let Ok((el, rc)) = rcon.query_row(
            "SELECT COALESCE(SUM(elisions),0), COALESCE(SUM(recalls),0) FROM recall_stats",
            [],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        )
    {
        elisions_tot = el;
        recalls_tot = rc;
    }

    if !db_path.is_file() {
        return CliFilterAudit {
            config_exists: cfg_exists,
            active_filters,
            filters_trusted,
            trusted_filters_count,
            recall_elisions: elisions_tot,
            recall_count: recalls_tot,
            ..Default::default()
        };
    }

    let now_utc = UtcTimestamp::now();
    let cutoff = (now_utc - TimeDelta::days(rolling_days)).to_iso_no_z();
    let cutoff_7d = (now_utc - TimeDelta::days(7)).to_iso_no_z();
    let (mut tot_cmd, mut tot_in, mut tot_out, mut tot_sav, mut parse_fail_30d) =
        (0i64, 0i64, 0i64, 0i64, 0i64);
    let (mut all_cmd, mut all_in, mut all_sav) = (0i64, 0i64, 0i64);
    let mut recent7d_pct: Option<f64> = None;
    let mut leaks = Vec::new();
    if let Ok(con) = maint_sessions::core::open_readonly_sqlite(
        &db_path,
        maint_core::config::catalog::DEFAULT_CLI_FILTER_SQLITE_TIMEOUT_MS,
    ) {
        if let Ok((c, i, s)) = con.query_row(
            "SELECT COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(saved_tokens),0) FROM commands",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ) {
            all_cmd = c;
            all_in = i;
            all_sav = s;
        }
        if let Ok((in7, sav7)) = con.query_row(
            "SELECT COALESCE(SUM(input_tokens),0), COALESCE(SUM(saved_tokens),0) \
             FROM commands WHERE timestamp >= ?1",
            [cutoff_7d.as_str()],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        ) && in7 > 0
        {
            recent7d_pct = Some(round_n(sav7 as f64 * 100.0 / in7 as f64, 1));
        }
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
                 WHEN original_cmd LIKE 'git status%' THEN 'git status' \
                 ELSE substr(original_cmd, 1, 24) \
               END AS family, \
               COUNT(*) AS n, SUM(input_tokens) AS inp, SUM(output_tokens) AS outp, SUM(saved_tokens) AS sav \
             FROM commands WHERE timestamp >= ?1 \
             GROUP BY family HAVING outp >= 50000 AND (sav * 100.0 / MAX(inp, 1)) < 10.0 \
             ORDER BY outp DESC LIMIT 6",
        )
            && let Ok(rows) = stmt.query_map([cutoff.as_str()], |r| {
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
                Ok(CliFilterLeakItem {
                    family: matched_fam,
                    calls: n,
                    output_tokens: outp,
                    saved_pct: round_n(sav as f64 * 100.0 / inp.max(1) as f64, 2),
                })
            }) {
                leaks.extend(rows.flatten());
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
    let all_sav_pct = if all_in > 0 {
        round_n(all_sav as f64 * 100.0 / all_in as f64, 1)
    } else {
        0.0
    };

    CliFilterAudit {
        exists: true,
        config_exists: cfg_exists,
        active_filters,
        filters_trusted,
        trusted_filters_count,
        commands_30d: tot_cmd,
        output_tokens_30d: tot_out,
        saved_pct_30d: sav_pct,
        saved_pct_7d: recent7d_pct,
        all_time_commands: all_cmd,
        all_time_saved_tokens: all_sav,
        all_time_saved_pct: all_sav_pct,
        oversized_excluded: 0,
        parse_failures_30d: parse_fail_30d,
        recall_elisions: elisions_tot,
        recall_count: recalls_tot,
        recall_rate_pct: recall_pct,
        leaks,
    }
}

#[doc(hidden)]
pub fn check_cli_filter_trust(flt_path: &Path, trust_path: &Path) -> (bool, usize) {
    let Ok(raw_trust) = std::fs::read_to_string(trust_path) else {
        return (false, 0);
    };
    let Ok(val) =
        maint_core::from_json_bytes::<Value>(maint_core::strip_utf8_bom(&raw_trust).as_bytes())
    else {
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
