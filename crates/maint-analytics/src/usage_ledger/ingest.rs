use crate::charts::parse_utc_flex;
use maint_core::error::Result;
use maint_core::sha256_hex_bytes;
use maint_win32::os_env::{decode_win_cli_bytes, run_command_capture_bounded};
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DDL_SQL: &str = r#"
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS api_calls (
    call_key TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    epoch REAL NOT NULL,
    day TEXT NOT NULL,
    month TEXT NOT NULL,
    source TEXT NOT NULL,
    agent TEXT NOT NULL,
    model TEXT NOT NULL,
    provider TEXT NOT NULL,
    session TEXT NOT NULL,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cache_write_tokens INTEGER NOT NULL DEFAULT 0,
    cache_read_tokens INTEGER NOT NULL DEFAULT 0,
    reasoning_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0.0,
    credits REAL NOT NULL DEFAULT 0.0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    ttft_ms INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT '',
    is_error INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_calls_epoch ON api_calls(epoch);
CREATE INDEX IF NOT EXISTS idx_calls_day ON api_calls(day);
CREATE INDEX IF NOT EXISTS idx_calls_agent ON api_calls(agent);
CREATE INDEX IF NOT EXISTS idx_calls_session ON api_calls(session);
CREATE INDEX IF NOT EXISTS idx_calls_session_lower ON api_calls(lower(session));

CREATE TABLE IF NOT EXISTS session_rollups (
    agent TEXT NOT NULL,
    session TEXT NOT NULL,
    workspace TEXT NOT NULL DEFAULT '(no-workspace)',
    title TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'root',
    last_ts REAL NOT NULL DEFAULT 0.0,
    in_tokens INTEGER NOT NULL DEFAULT 0,
    out_tokens INTEGER NOT NULL DEFAULT 0,
    cache_tokens INTEGER NOT NULL DEFAULT 0,
    requests INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (agent, session)
);
CREATE TABLE IF NOT EXISTS ledger_meta (
    k TEXT PRIMARY KEY,
    v TEXT NOT NULL
);
"#;

/// Canonical persistent WAL SQLite path (`out_dir/analytics/sessions/usage-ledger.sqlite`),
/// atomically moving an older split DB from `out_dir/analytics/usage-ledger.sqlite` on first access if absent.
#[must_use]
pub fn usage_ledger_db_path(out_dir: &Path) -> PathBuf {
    let outp = maint_core::OutPaths::new(out_dir);
    let canonical = outp.usage_ledger_sqlite();
    if !canonical.is_file() {
        let legacy = outp.legacy_usage_ledger_sqlite();
        if legacy.is_file() && legacy.metadata().map(|m| m.len()).unwrap_or(0) > 0 {
            if let Some(parent) = canonical.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if std::fs::rename(&legacy, &canonical).is_ok() {
                for ext in maint_core::config::catalog::SQLITE_SIDECAR_SUFFIXES {
                    let leg_side = outp.analytics_dir().join(format!(
                        "{}{ext}",
                        maint_core::config::catalog::FILE_USAGE_LEDGER_SQLITE
                    ));
                    let can_side = outp.analytics_sessions_dir().join(format!(
                        "{}{ext}",
                        maint_core::config::catalog::FILE_USAGE_LEDGER_SQLITE
                    ));
                    if leg_side.is_file() {
                        let _ = std::fs::rename(leg_side, can_side);
                    }
                }
            } else if std::fs::copy(&legacy, &canonical).is_ok()
                && canonical.metadata().map(|m| m.len()).unwrap_or(0) > 0
            {
                let _ = std::fs::remove_file(&legacy);
                for ext in maint_core::config::catalog::SQLITE_SIDECAR_SUFFIXES {
                    let leg_side = outp.analytics_dir().join(format!(
                        "{}{ext}",
                        maint_core::config::catalog::FILE_USAGE_LEDGER_SQLITE
                    ));
                    let _ = std::fs::remove_file(leg_side);
                }
            }
        }
    }
    canonical
}

/// Detect an orphaned legacy `out_dir/analytics/usage-ledger.sqlite` once canonical DB is non-empty and newer/populated.
#[must_use]
pub fn superseded_legacy_ledger_bytes(out_dir: &Path) -> Option<(PathBuf, u64)> {
    let outp = maint_core::OutPaths::new(out_dir);
    let canonical = outp.usage_ledger_sqlite();
    let legacy = outp.legacy_usage_ledger_sqlite();
    let canon_meta = canonical.metadata().ok()?;
    let leg_meta = legacy.metadata().ok()?;
    if !canonical.is_file() || !legacy.is_file() || canon_meta.len() == 0 {
        return None;
    }
    let canon_new_or_eq = canon_meta
        .modified()
        .ok()
        .zip(leg_meta.modified().ok())
        .is_none_or(|(c_t, l_t)| c_t >= l_t);
    if !canon_new_or_eq {
        return None;
    }
    let mut total = leg_meta.len();
    for ext in maint_core::config::catalog::SQLITE_SIDECAR_SUFFIXES {
        let side = outp.analytics_dir().join(format!(
            "{}{ext}",
            maint_core::config::catalog::FILE_USAGE_LEDGER_SQLITE
        ));
        total = total.saturating_add(side.metadata().map(|m| m.len()).unwrap_or(0));
    }
    Some((legacy, total))
}

/// Safely reclaim an orphaned legacy `analytics/usage-ledger.sqlite` once `sessions/usage-ledger.sqlite` is active.
pub fn cleanup_superseded_legacy_ledger(out_dir: &Path) -> u64 {
    let Some((legacy, total_bytes)) = superseded_legacy_ledger_bytes(out_dir) else {
        return 0;
    };
    if std::fs::remove_file(&legacy).is_err() {
        return 0;
    }
    let outp = maint_core::OutPaths::new(out_dir);
    for ext in maint_core::config::catalog::SQLITE_SIDECAR_SUFFIXES {
        let side = outp.analytics_dir().join(format!(
            "{}{ext}",
            maint_core::config::catalog::FILE_USAGE_LEDGER_SQLITE
        ));
        let _ = std::fs::remove_file(side);
    }
    total_bytes
}

/// Open (or create/migrate) persistent WAL SQLite `usage-ledger.sqlite`.
pub fn open_ledger(ledger_path: &Path) -> Result<Connection> {
    if let Some(parent) = ledger_path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let con = Connection::open_with_flags(
        ledger_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    con.busy_timeout(Duration::from_millis(5000))?;
    con.execute_batch(DDL_SQL)?;

    let mig: Option<String> = con
        .query_row("SELECT v FROM ledger_meta WHERE k='is_error_v2'", [], |r| {
            r.get(0)
        })
        .ok();
    if mig.is_none() {
        con.execute(
            "UPDATE api_calls SET is_error = CASE \
             WHEN lower(status) IN ('', '0', '200', '201', '204', 'ok', 'done', 'completed', 'success') THEN 0 \
             ELSE 1 END",
            [],
        )?;
        con.execute(
            "INSERT OR REPLACE INTO ledger_meta (k, v) VALUES ('is_error_v2', '1')",
            [],
        )?;
    }
    Ok(con)
}

#[must_use]
pub fn now_unix_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Spawn `magpie.com usage --csv` cleanly with bounded timeout and UTF-8 capture.
#[must_use]
pub fn pull_magpie_usage_csv(magpie_bin: &str, window: &str, timeout_sec: f64) -> String {
    let mut args = vec!["usage", "--csv"];
    if window == "recent2d" {
        args.extend(["--days", "2"]);
    } else {
        args.push(window);
    }
    let Some((exited_ok, bytes)) = run_command_capture_bounded(
        magpie_bin,
        &args,
        None,
        Duration::from_secs_f64(timeout_sec.max(1.0)),
    ) else {
        return String::new();
    };
    if !exited_ok {
        return String::new();
    }
    let text = decode_win_cli_bytes(&bytes);
    let head: String = text.chars().take(500).collect();
    if head.contains("input_tokens") {
        text
    } else {
        String::new()
    }
}

pub fn pull_magpie_usage_incremental(
    con: &Connection,
    magpie_bin: &str,
    full_sync: bool,
) -> (String, String) {
    let now_s = now_unix_secs();
    let row_cnt: i64 = con
        .query_row("SELECT COUNT(*) FROM api_calls", [], |r| r.get(0))
        .unwrap_or(0);
    let last_full: f64 = con
        .query_row(
            "SELECT v FROM ledger_meta WHERE k='last_full_sync_epoch'",
            [],
            |r| r.get::<_, String>(0),
        )
        .ok()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0);
    let need_full = full_sync || row_cnt == 0 || (now_s - last_full) >= 7.0 * 86_400.0;
    let win = if need_full { "all" } else { "recent2d" };
    let csv_text = pull_magpie_usage_csv(magpie_bin, win, 25.0);
    if !csv_text.is_empty() && need_full {
        let stamp = format!("{now_s:.1}");
        let _ = con.execute(
            "INSERT OR REPLACE INTO ledger_meta (k, v) VALUES ('last_full_sync_epoch', ?1)",
            params![stamp],
        );
    }
    (csv_text, win.to_owned())
}

fn parse_csv_records(text: &str) -> Vec<Vec<String>> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut cur_row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' => in_quotes = true,
                ',' => {
                    cur_row.push(std::mem::take(&mut field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    cur_row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut cur_row));
                }
                '\n' => {
                    cur_row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut cur_row));
                }
                _ => field.push(c),
            }
        }
    }
    if !field.is_empty() || !cur_row.is_empty() {
        cur_row.push(field);
        rows.push(cur_row);
    }
    rows
}

fn parse_int_flex(raw: &str) -> i64 {
    let s = raw.trim();
    if s.is_empty() {
        return 0;
    }
    s.parse::<i64>()
        .ok()
        .or_else(|| s.parse::<f64>().ok().map(|f| f as i64))
        .unwrap_or(0)
}

fn parse_f64_flex(raw: &str) -> f64 {
    let s = raw.trim();
    if s.is_empty() {
        return 0.0;
    }
    s.parse::<f64>().unwrap_or(0.0)
}

fn parse_iso_ts_triple(raw: &str) -> (f64, String, String) {
    let s = raw.trim();
    if s.is_empty() {
        return (0.0, "1970-01-01".to_owned(), "1970-01".to_owned());
    }
    if let Some(dt) = parse_utc_flex(s) {
        let ep = dt.timestamp() as f64 + (dt.timestamp_subsec_nanos() as f64 / 1e9);
        return (
            ep,
            dt.format("%Y-%m-%d").to_string(),
            dt.format("%Y-%m").to_string(),
        );
    }
    let day = s
        .get(..10)
        .filter(|d| d.is_ascii())
        .map_or_else(|| "1970-01-01".to_owned(), ToOwned::to_owned);
    let month = s
        .get(..7)
        .filter(|m| m.is_ascii())
        .map_or_else(|| "1970-01".to_owned(), ToOwned::to_owned);
    (0.0, day, month)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestStats {
    #[serde(rename = "totalCsvRows")]
    pub total_csv_rows: usize,
    #[serde(rename = "insertedRows")]
    pub inserted_rows: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window: Option<String>,
}

/// Idempotently insert Magpie CSV usage calls into SQLite via SHA-256 call keys.
pub fn ingest_magpie_csv(con: &Connection, csv_text: &str) -> Result<IngestStats> {
    let head: String = csv_text.chars().take(512).collect();
    if csv_text.is_empty() || !head.contains("input_tokens") {
        return Ok(IngestStats {
            total_csv_rows: 0,
            inserted_rows: 0,
            window: None,
        });
    }
    let records = parse_csv_records(maint_core::strip_utf8_bom(csv_text));
    if records.len() < 2 {
        return Ok(IngestStats {
            total_csv_rows: 0,
            inserted_rows: 0,
            window: None,
        });
    }
    let mut col_idx: HashMap<String, usize> = HashMap::new();
    for (i, h) in records[0].iter().enumerate() {
        col_idx.insert(h.trim().to_owned(), i);
    }
    fn col<'a>(col_idx: &HashMap<String, usize>, row: &'a [String], name: &str) -> &'a str {
        col_idx
            .get(name)
            .and_then(|&i| row.get(i))
            .map(|s| s.trim())
            .unwrap_or("")
    }

    let before: i64 = con
        .query_row("SELECT COUNT(*) FROM api_calls", [], |r| r.get(0))
        .unwrap_or(0);
    let mut total_rows = 0usize;

    let tx = con.unchecked_transaction()?;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT OR IGNORE INTO api_calls (\
             call_key, ts, epoch, day, month, source, agent, model, provider, session, \
             input_tokens, output_tokens, cache_write_tokens, cache_read_tokens, reasoning_tokens, \
             cost_usd, credits, duration_ms, ttft_ms, status, is_error\
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21)",
        )?;

        for row in records.iter().skip(1) {
            let t_raw = col(&col_idx, row, "time");
            if t_raw.is_empty() {
                continue;
            }
            total_rows += 1;
            let src = match col(&col_idx, row, "source") {
                "" => "gateway",
                v => v,
            };
            let agent_raw = col(&col_idx, row, "agent");
            let agent = if agent_raw.is_empty() {
                "unknown".to_owned()
            } else {
                agent_raw.to_ascii_lowercase()
            };
            let model = [
                col(&col_idx, row, "model"),
                col(&col_idx, row, "served_model"),
                col(&col_idx, row, "requested_model"),
            ]
            .into_iter()
            .find(|s| !s.is_empty())
            .unwrap_or("unknown");
            let provider = col(&col_idx, row, "provider");
            let session = col(&col_idx, row, "session").to_ascii_lowercase();
            let in_tok = parse_int_flex(col(&col_idx, row, "input_tokens"));
            let out_tok = parse_int_flex(col(&col_idx, row, "output_tokens"));
            let cw_tok = parse_int_flex(col(&col_idx, row, "cache_write_tokens"));
            let cr_tok = parse_int_flex(col(&col_idx, row, "cache_read_tokens"));
            let reas_tok = parse_int_flex(col(&col_idx, row, "reasoning_tokens"));
            let cost_usd = parse_f64_flex(col(&col_idx, row, "cost_usd"));
            let credits = parse_f64_flex(col(&col_idx, row, "credits"));
            let dur_ms = parse_int_flex(col(&col_idx, row, "duration_ms"));
            let ttft_ms = parse_int_flex(col(&col_idx, row, "ttft_ms"));
            let status = col(&col_idx, row, "status");
            let err = col(&col_idx, row, "error");
            let status_l = status.to_ascii_lowercase();
            let err_l = err.to_ascii_lowercase();
            let has_err_flag = !matches!(
                err_l.as_str(),
                "" | "0" | "false" | "none" | "null" | "nil" | "-"
            );
            let bad_status = !status.is_empty()
                && !(status.starts_with('2')
                    || matches!(
                        status_l.as_str(),
                        "0" | "ok" | "done" | "completed" | "success"
                    ));
            let is_err: i64 = i64::from(has_err_flag || bad_status);

            let (epoch, day, month) = parse_iso_ts_triple(t_raw);
            let key_raw = format!(
                "{src}|{t_raw}|{agent}|{model}|{session}|{in_tok}|{out_tok}|{cw_tok}|{cr_tok}|{reas_tok}|{dur_ms}|{status}"
            );
            let call_key = sha256_hex_bytes(key_raw.as_bytes());

            stmt.execute(params![
                call_key, t_raw, epoch, day, month, src, agent, model, provider, session, in_tok,
                out_tok, cw_tok, cr_tok, reas_tok, cost_usd, credits, dur_ms, ttft_ms, status,
                is_err,
            ])?;
        }
    }
    tx.commit()?;

    let after: i64 = con
        .query_row("SELECT COUNT(*) FROM api_calls", [], |r| r.get(0))
        .unwrap_or(before);
    Ok(IngestStats {
        total_csv_rows: total_rows,
        inserted_rows: (after - before).max(0) as usize,
        window: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_ledger_migration_moves_db_and_cleanup_removes_superseded_duplicate() {
        let td = tempfile::tempdir().ok();
        assert!(td.is_some());
        if let Some(dir) = td {
            let out_dir = dir.path();
            let legacy_dir = out_dir.join("analytics");
            assert!(std::fs::create_dir_all(&legacy_dir).is_ok());
            let legacy = legacy_dir.join("usage-ledger.sqlite");
            assert!(std::fs::write(&legacy, b"sqlite-legacy-payload").is_ok());

            let canonical = usage_ledger_db_path(out_dir);
            assert!(canonical.is_file());
            assert!(
                !legacy.exists(),
                "rename migration must not leave duplicate"
            );

            assert!(std::fs::write(&legacy, b"stale-copy").is_ok());
            std::thread::sleep(Duration::from_millis(15));
            assert!(std::fs::write(&canonical, b"canonical-newer-payload").is_ok());
            assert!(superseded_legacy_ledger_bytes(out_dir).is_some());
            let reclaimed = cleanup_superseded_legacy_ledger(out_dir);
            assert_eq!(reclaimed, 10);
            assert!(!legacy.exists());
            assert!(canonical.is_file());
        }
    }
}
