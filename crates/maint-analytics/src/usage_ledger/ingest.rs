use maint_core::error::Result;
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use maint_core::{sha256_hex_bytes, FastHashMap};
use maint_win32::os_env::{decode_win_cli_bytes, run_command_capture_bounded};
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DDL_SQL: &str = r#"
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA temp_store=MEMORY;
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
CREATE INDEX IF NOT EXISTS idx_calls_month ON api_calls(month);
CREATE INDEX IF NOT EXISTS idx_calls_agent ON api_calls(agent);
CREATE INDEX IF NOT EXISTS idx_calls_model ON api_calls(model);
CREATE INDEX IF NOT EXISTS idx_calls_session ON api_calls(session);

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
CREATE INDEX IF NOT EXISTS idx_rollups_sess_ws ON session_rollups(session, workspace);
CREATE TABLE IF NOT EXISTS ledger_meta (
    k TEXT PRIMARY KEY,
    v TEXT NOT NULL
);
"#;

/// Canonical persistent WAL SQLite path (`out_dir/analytics/sessions/usage-ledger.sqlite`).
#[must_use]
pub fn usage_ledger_db_path(out_dir: &Path) -> PathBuf {
    maint_core::OutPaths::new(out_dir).usage_ledger_sqlite()
}

/// Flush pending WAL frames safely back into the main SQLite database file (`PRAGMA wal_checkpoint(TRUNCATE)`).
pub fn checkpoint_sqlite_wal_file(db_path: &Path) -> Result<()> {
    if !db_path.is_file() || db_path.metadata().map(|m| m.len()).unwrap_or(0) < 100 {
        return Ok(());
    }
    let con = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    con.busy_timeout(Duration::from_millis(5000))?;
    let _: (i32, i32, i32) = con.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
    })?;
    Ok(())
}

/// Losslessly merge all rows from a legacy flat `usage-ledger.sqlite` into the canonical ledger (`maint migrate`).
pub fn merge_usage_ledger_sqlite(src_db: &Path, dst_db: &Path) -> Result<usize> {
    if !src_db.is_file() {
        return Ok(0);
    }
    let _ = checkpoint_sqlite_wal_file(src_db);
    let dst_con = open_ledger(dst_db)?;
    let meta_len = src_db.metadata().map(|m| m.len()).unwrap_or(0);
    if meta_len < 100 {
        return Ok(0);
    }
    let src_str = src_db.to_string_lossy().replace('\'', "''");
    dst_con.execute_batch(&format!("ATTACH DATABASE '{src_str}' AS legacy_src;"))?;

    let mut merged = 0usize;
    let has_table = |tbl: &str| -> bool {
        dst_con
            .query_row(
                "SELECT 1 FROM legacy_src.sqlite_master WHERE type='table' AND name=?1",
                [tbl],
                |_| Ok(()),
            )
            .is_ok()
    };
    if has_table("api_calls") {
        merged += dst_con.execute(
            "INSERT OR IGNORE INTO main.api_calls SELECT * FROM legacy_src.api_calls",
            [],
        )?;
    }
    if has_table("session_rollups") {
        merged += dst_con.execute(
            "INSERT OR IGNORE INTO main.session_rollups SELECT * FROM legacy_src.session_rollups",
            [],
        )?;
    }
    if has_table("ledger_meta") {
        let _ = dst_con.execute(
            "INSERT OR IGNORE INTO main.ledger_meta SELECT * FROM legacy_src.ledger_meta",
            [],
        )?;
    }
    dst_con.execute_batch("DETACH DATABASE legacy_src; PRAGMA wal_checkpoint(TRUNCATE);")?;
    Ok(merged)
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

/// Spawn configured usage CLI (e.g. `magpie.com usage --csv`) cleanly with bounded timeout and UTF-8 capture.
#[must_use]
pub fn pull_usage_csv_with_args(
    magpie_bin: &str,
    base_args: &[String],
    window: &str,
    timeout_sec: f64,
) -> String {
    let mut args: Vec<&str> = if base_args.is_empty() {
        vec!["usage", "--csv"]
    } else {
        base_args
            .iter()
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
            .collect()
    };
    if args.is_empty() {
        args.extend(["usage", "--csv"]);
    }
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

/// Spawn `magpie.com usage --csv` cleanly with bounded timeout and UTF-8 capture.
#[must_use]
pub fn pull_magpie_usage_csv(magpie_bin: &str, window: &str, timeout_sec: f64) -> String {
    pull_usage_csv_with_args(magpie_bin, &[], window, timeout_sec)
}

pub fn pull_magpie_usage_incremental_with_args(
    con: &Connection,
    magpie_bin: &str,
    base_args: &[String],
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
    let csv_text = pull_usage_csv_with_args(magpie_bin, base_args, win, 25.0);
    if !csv_text.is_empty() && need_full {
        let stamp = format!("{now_s:.1}");
        let _ = con.execute(
            "INSERT OR REPLACE INTO ledger_meta (k, v) VALUES ('last_full_sync_epoch', ?1)",
            params![stamp],
        );
    }
    (csv_text, win.to_owned())
}

pub fn pull_magpie_usage_incremental(
    con: &Connection,
    magpie_bin: &str,
    full_sync: bool,
) -> (String, String) {
    pull_magpie_usage_incremental_with_args(con, magpie_bin, &[], full_sync)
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
    let mut col_idx: FastHashMap<String, usize> = FastHashMap::default();
    for (i, h) in records[0].iter().enumerate() {
        col_idx.insert(h.trim().to_owned(), i);
    }
    fn col<'a>(col_idx: &FastHashMap<String, usize>, row: &'a [String], name: &str) -> &'a str {
        col_idx
            .get(name)
            .and_then(|&i| row.get(i))
            .map(|s| s.trim())
            .unwrap_or("")
    }

    let mut inserted_rows = 0usize;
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

            inserted_rows += stmt.execute(params![
                call_key, t_raw, epoch, day, month, src, agent, model, provider, session, in_tok,
                out_tok, cw_tok, cr_tok, reas_tok, cost_usd, credits, dur_ms, ttft_ms, status,
                is_err,
            ])?;
        }
    }
    tx.commit()?;

    Ok(IngestStats {
        total_csv_rows: total_rows,
        inserted_rows,
        window: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_usage_ledger_sqlite_losslessly_combines_rows_idempotently() {
        let td = tempfile::tempdir().ok();
        assert!(td.is_some());
        if let Some(dir) = td {
            let src_db = dir.path().join("legacy-usage-ledger.sqlite");
            let dst_db = usage_ledger_db_path(dir.path());
            let Ok(src_con) = open_ledger(&src_db) else {
                return;
            };
            assert!(src_con
                .execute(
                    "INSERT INTO api_calls(call_key,ts,epoch,day,month,source,agent,model,provider,session,input_tokens,output_tokens) VALUES ('k1','2026-01-01T00:00:00Z',1767225600,'2026-01-01','2026-01','magpie','codex','gpt','openai','s1',10,20)",
                    [],
                )
                .is_ok());
            drop(src_con);

            let merged = merge_usage_ledger_sqlite(&src_db, &dst_db);
            assert_eq!(merged.ok(), Some(1));
            let merged_again = merge_usage_ledger_sqlite(&src_db, &dst_db);
            assert_eq!(merged_again.ok(), Some(0));
            assert!(dst_db.is_file());
        }
    }
}
