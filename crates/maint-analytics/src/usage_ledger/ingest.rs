use crate::charts::parse_utc_flex;
use maint_core::error::Result;
use maint_win32::os_env::decode_win_cli_bytes;
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
/// migrating an older split DB from `out_dir/analytics/usage-ledger.sqlite` on first access if absent.
#[must_use]
pub fn usage_ledger_db_path(out_dir: &Path) -> PathBuf {
    let canonical = out_dir
        .join("analytics")
        .join("sessions")
        .join("usage-ledger.sqlite");
    if !canonical.is_file() {
        let legacy = out_dir.join("analytics").join("usage-ledger.sqlite");
        if legacy.is_file() && legacy.metadata().map(|m| m.len()).unwrap_or(0) > 0 {
            if let Some(parent) = canonical.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::copy(&legacy, &canonical);
        }
    }
    canonical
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
    let mut cmd = Command::new(magpie_bin);
    cmd.args(["usage", "--csv"]);
    if window == "recent2d" {
        cmd.args(["--days", "2"]);
    } else {
        cmd.arg(window);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let Ok(mut child) = cmd.spawn() else {
        return String::new();
    };
    let stdout_handle = child.stdout.take();
    let reader_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut out) = stdout_handle {
            let _ = out.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + Duration::from_secs_f64(timeout_sec.max(1.0));
    let mut exited_ok = false;
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                exited_ok = st.success();
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => break,
        }
    }
    let bytes = reader_thread.join().unwrap_or_default();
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
    let records = parse_csv_records(csv_text.trim_start_matches('\u{FEFF}'));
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
            let call_key = hex::encode(Sha256::digest(key_raw.as_bytes()));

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
