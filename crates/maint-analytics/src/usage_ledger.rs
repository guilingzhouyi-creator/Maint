use crate::charts::{fmt_commas_u64, fmt_commas_usd, parse_utc_flex, round_n};
use chrono::{DateTime, Utc};
use maint_core::error::Result;
use maint_core::logging::decode_win_cli_bytes;
use maint_core::sync::write_atomic_utf8;
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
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

#[derive(Debug, Clone, Default)]
pub struct LedgerSessionTokens {
    pub in_tokens: i64,
    pub out_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
    pub reasoning_tokens: i64,
    pub cost_usd: f64,
    pub requests: i64,
}

pub fn get_session_token_map(con: &Connection) -> Result<HashMap<String, LedgerSessionTokens>> {
    let mut smap = HashMap::new();
    let mut stmt = con.prepare(
        "SELECT lower(session), SUM(input_tokens), SUM(output_tokens), SUM(cache_read_tokens), \
         SUM(cache_write_tokens), SUM(reasoning_tokens), SUM(cost_usd), COUNT(*) \
         FROM api_calls WHERE session != '' GROUP BY session",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            LedgerSessionTokens {
                in_tokens: r.get::<_, Option<i64>>(1)?.unwrap_or(0),
                out_tokens: r.get::<_, Option<i64>>(2)?.unwrap_or(0),
                cache_read_tokens: r.get::<_, Option<i64>>(3)?.unwrap_or(0),
                cache_write_tokens: r.get::<_, Option<i64>>(4)?.unwrap_or(0),
                reasoning_tokens: r.get::<_, Option<i64>>(5)?.unwrap_or(0),
                cost_usd: round_n(r.get::<_, Option<f64>>(6)?.unwrap_or(0.0), 4),
                requests: r.get::<_, Option<i64>>(7)?.unwrap_or(0),
            },
        ))
    })?;
    for item in rows.flatten() {
        smap.insert(item.0, item.1);
    }
    Ok(smap)
}

#[derive(Debug, Clone)]
pub struct SessionRollupInput {
    pub agent: String,
    pub session: String,
    pub workspace: String,
    pub title: String,
    pub role: String,
    pub last_ts: f64,
    pub in_tokens: i64,
    pub out_tokens: i64,
    pub cache_tokens: i64,
    pub requests: i64,
}

pub fn upsert_session_rollups(con: &Connection, rows: &[SessionRollupInput]) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let tx = con.unchecked_transaction()?;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO session_rollups (agent, session, workspace, title, role, last_ts, in_tokens, out_tokens, cache_tokens, requests) \
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10) \
             ON CONFLICT(agent, session) DO UPDATE SET \
             workspace=CASE WHEN excluded.workspace != '(no-workspace)' THEN excluded.workspace ELSE session_rollups.workspace END, \
             title=CASE WHEN excluded.title != '' THEN excluded.title ELSE session_rollups.title END, \
             last_ts=MAX(session_rollups.last_ts, excluded.last_ts), \
             in_tokens=MAX(session_rollups.in_tokens, excluded.in_tokens), \
             out_tokens=MAX(session_rollups.out_tokens, excluded.out_tokens), \
             cache_tokens=MAX(session_rollups.cache_tokens, excluded.cache_tokens), \
             requests=MAX(session_rollups.requests, excluded.requests)",
        )?;
        for r in rows {
            let sid = r.session.trim().to_ascii_lowercase();
            if sid.is_empty() {
                continue;
            }
            let ag = if r.agent.trim().is_empty() {
                "unknown".to_owned()
            } else {
                r.agent.trim().to_ascii_lowercase()
            };
            let title: String = r.title.chars().take(160).collect();
            let ws = if r.workspace.is_empty() {
                "(no-workspace)"
            } else {
                r.workspace.as_str()
            };
            let role = if r.role.is_empty() {
                "root"
            } else {
                r.role.as_str()
            };
            stmt.execute(params![
                ag,
                sid,
                ws,
                title,
                role,
                r.last_ts,
                r.in_tokens,
                r.out_tokens,
                r.cache_tokens,
                r.requests
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

#[inline]
fn cache_hit_pct(in_tok: i64, cache_read_tok: i64) -> f64 {
    let denom = in_tok + cache_read_tok;
    if denom <= 0 {
        0.0
    } else {
        round_n(cache_read_tok as f64 * 100.0 / denom as f64, 1)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WindowTokenStats {
    pub requests: i64,
    #[serde(rename = "okRequests")]
    pub ok_requests: i64,
    #[serde(rename = "errorRequests")]
    pub error_requests: i64,
    #[serde(rename = "inTokens")]
    pub in_tokens: i64,
    #[serde(rename = "outTokens")]
    pub out_tokens: i64,
    #[serde(rename = "cacheReadTokens")]
    pub cache_read_tokens: i64,
    #[serde(rename = "cacheWriteTokens")]
    pub cache_write_tokens: i64,
    #[serde(rename = "reasoningTokens")]
    pub reasoning_tokens: i64,
    #[serde(rename = "cacheHitPct")]
    pub cache_hit_pct: f64,
    #[serde(rename = "costUsd")]
    pub cost_usd: f64,
    pub credits: f64,
}

fn query_window_stats(con: &Connection, min_epoch: f64) -> Result<WindowTokenStats> {
    con.query_row(
        "SELECT COUNT(*), COALESCE(SUM(CASE WHEN is_error=1 THEN 1 ELSE 0 END),0), \
         COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), \
         COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cache_write_tokens),0), \
         COALESCE(SUM(reasoning_tokens),0), COALESCE(SUM(cost_usd),0.0), COALESCE(SUM(credits),0.0) \
         FROM api_calls WHERE epoch >= ?1",
        params![min_epoch],
        |r| {
            let reqs: i64 = r.get(0)?;
            let errs: i64 = r.get(1)?;
            let i_t: i64 = r.get(2)?;
            let o_t: i64 = r.get(3)?;
            let cr_t: i64 = r.get(4)?;
            let cw_t: i64 = r.get(5)?;
            let r_t: i64 = r.get(6)?;
            let cost: f64 = r.get(7)?;
            let cred: f64 = r.get(8)?;
            Ok(WindowTokenStats {
                requests: reqs,
                ok_requests: (reqs - errs).max(0),
                error_requests: errs,
                in_tokens: i_t,
                out_tokens: o_t,
                cache_read_tokens: cr_t,
                cache_write_tokens: cw_t,
                reasoning_tokens: r_t,
                cache_hit_pct: cache_hit_pct(i_t, cr_t),
                cost_usd: round_n(cost, 4),
                credits: round_n(cred, 4),
            })
        },
    )
    .map_err(Into::into)
}

#[derive(Debug, Clone, Serialize)]
pub struct FallbackUnindexed {
    pub count: usize,
    pub requests: i64,
    #[serde(rename = "inTokens")]
    pub in_tokens: i64,
    #[serde(rename = "outTokens")]
    pub out_tokens: i64,
    #[serde(rename = "cacheTokens")]
    pub cache_tokens: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentTokenRow {
    pub agent: String,
    pub requests: i64,
    #[serde(rename = "errorRequests")]
    pub error_requests: i64,
    pub sessions: i64,
    #[serde(rename = "inTokens")]
    pub in_tokens: i64,
    #[serde(rename = "outTokens")]
    pub out_tokens: i64,
    #[serde(rename = "cacheReadTokens")]
    pub cache_read_tokens: i64,
    #[serde(rename = "reasoningTokens")]
    pub reasoning_tokens: i64,
    #[serde(rename = "cacheHitPct")]
    pub cache_hit_pct: f64,
    #[serde(rename = "costUsd")]
    pub cost_usd: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModelTokenRow {
    pub model: String,
    pub requests: i64,
    #[serde(rename = "inTokens")]
    pub in_tokens: i64,
    #[serde(rename = "outTokens")]
    pub out_tokens: i64,
    #[serde(rename = "cacheReadTokens")]
    pub cache_read_tokens: i64,
    #[serde(rename = "cacheHitPct")]
    pub cache_hit_pct: f64,
    #[serde(rename = "costUsd")]
    pub cost_usd: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceTokenRow {
    pub workspace: String,
    pub sessions: usize,
    pub requests: i64,
    #[serde(rename = "inTokens")]
    pub in_tokens: i64,
    #[serde(rename = "outTokens")]
    pub out_tokens: i64,
    #[serde(rename = "cacheReadTokens")]
    pub cache_read_tokens: i64,
    #[serde(rename = "cacheHitPct")]
    pub cache_hit_pct: f64,
    #[serde(rename = "costUsd")]
    pub cost_usd: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DailyTokenRow {
    pub day: String,
    pub requests: i64,
    #[serde(rename = "inTokens")]
    pub in_tokens: i64,
    #[serde(rename = "outTokens")]
    pub out_tokens: i64,
    #[serde(rename = "cacheReadTokens")]
    pub cache_read_tokens: i64,
    #[serde(rename = "cacheHitPct")]
    pub cache_hit_pct: f64,
    #[serde(rename = "costUsd")]
    pub cost_usd: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MonthlyTokenRow {
    pub month: String,
    pub requests: i64,
    #[serde(rename = "inTokens")]
    pub in_tokens: i64,
    #[serde(rename = "outTokens")]
    pub out_tokens: i64,
    #[serde(rename = "cacheReadTokens")]
    pub cache_read_tokens: i64,
    #[serde(rename = "cacheHitPct")]
    pub cache_hit_pct: f64,
    #[serde(rename = "costUsd")]
    pub cost_usd: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TokenAnalyticsReport {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "generatedAt")]
    pub generated_at: String,
    pub ingest: IngestStats,
    #[serde(rename = "allTime")]
    pub all_time: WindowTokenStats,
    pub last24h: WindowTokenStats,
    pub last7d: WindowTokenStats,
    pub last30d: WindowTokenStats,
    #[serde(rename = "fallbackUnindexedSessions")]
    pub fallback_unindexed_sessions: FallbackUnindexed,
    #[serde(rename = "byAgent")]
    pub by_agent: Vec<AgentTokenRow>,
    #[serde(rename = "byModel")]
    pub by_model: Vec<ModelTokenRow>,
    #[serde(rename = "byWorkspace")]
    pub by_workspace: Vec<WorkspaceTokenRow>,
    pub daily14d: Vec<DailyTokenRow>,
    pub monthly: Vec<MonthlyTokenRow>,
}

pub struct BuiltTokenAnalytics {
    pub report: TokenAnalyticsReport,
    pub json_path: PathBuf,
    pub md_path: PathBuf,
}

pub fn build_token_analytics(
    con: &Connection,
    out_dir: &Path,
    ingest_stats: IngestStats,
    now_ts: Option<f64>,
) -> Result<BuiltTokenAnalytics> {
    let now_epoch = now_ts.unwrap_or_else(now_unix_secs);
    let all_time = query_window_stats(con, 0.0)?;
    let win_24h = query_window_stats(con, now_epoch - 86_400.0)?;
    let win_7d = query_window_stats(con, now_epoch - 7.0 * 86_400.0)?;
    let win_30d = query_window_stats(con, now_epoch - 30.0 * 86_400.0)?;

    let mut indexed_sessions: std::collections::HashSet<String> = std::collections::HashSet::new();
    {
        let mut st = con.prepare("SELECT DISTINCT session FROM api_calls WHERE session != ''")?;
        let iter = st.query_map([], |r| r.get::<_, String>(0))?;
        for s in iter.flatten() {
            indexed_sessions.insert(s);
        }
    }
    let mut fb_cnt = 0usize;
    let (mut fb_req, mut fb_in, mut fb_out, mut fb_cache) = (0i64, 0i64, 0i64, 0i64);
    {
        let mut st = con.prepare(
            "SELECT session, in_tokens, out_tokens, cache_tokens, requests \
             FROM session_rollups WHERE (in_tokens > 0 OR out_tokens > 0 OR cache_tokens > 0)",
        )?;
        let iter = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?;
        for (sid, it, ot, ct, req) in iter.flatten() {
            if !indexed_sessions.contains(&sid.to_ascii_lowercase()) {
                fb_cnt += 1;
                fb_req += req;
                fb_in += it;
                fb_out += ot;
                fb_cache += ct;
            }
        }
    }

    let mut by_agent = Vec::new();
    {
        let mut st = con.prepare(
            "SELECT agent, COUNT(*), COALESCE(SUM(CASE WHEN is_error=1 THEN 1 ELSE 0 END),0), \
             COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), \
             COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(reasoning_tokens),0), \
             COALESCE(SUM(cost_usd),0.0), COUNT(DISTINCT CASE WHEN session != '' THEN session END) \
             FROM api_calls GROUP BY agent ORDER BY COUNT(*) DESC, SUM(cost_usd) DESC",
        )?;
        let iter = st.query_map([], |r| {
            let i_v: i64 = r.get(3)?;
            let o_v: i64 = r.get(4)?;
            let cr_v: i64 = r.get(5)?;
            Ok(AgentTokenRow {
                agent: r.get(0)?,
                requests: r.get(1)?,
                error_requests: r.get(2)?,
                sessions: r.get(8)?,
                in_tokens: i_v,
                out_tokens: o_v,
                cache_read_tokens: cr_v,
                reasoning_tokens: r.get(6)?,
                cache_hit_pct: cache_hit_pct(i_v, cr_v),
                cost_usd: round_n(r.get::<_, f64>(7)?, 4),
            })
        })?;
        for row in iter.flatten() {
            by_agent.push(row);
        }
    }

    let mut by_model = Vec::new();
    {
        let mut st = con.prepare(
            "SELECT model, COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), \
             COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cost_usd),0.0) \
             FROM api_calls GROUP BY model ORDER BY SUM(cost_usd) DESC, COUNT(*) DESC LIMIT 18",
        )?;
        let iter = st.query_map([], |r| {
            let i_v: i64 = r.get(2)?;
            let cr_v: i64 = r.get(4)?;
            Ok(ModelTokenRow {
                model: r.get(0)?,
                requests: r.get(1)?,
                in_tokens: i_v,
                out_tokens: r.get(3)?,
                cache_read_tokens: cr_v,
                cache_hit_pct: cache_hit_pct(i_v, cr_v),
                cost_usd: round_n(r.get::<_, f64>(5)?, 4),
            })
        })?;
        for row in iter.flatten() {
            by_model.push(row);
        }
    }

    let mut daily_14d = Vec::new();
    {
        let mut st = con.prepare(
            "SELECT day, COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), \
             COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cost_usd),0.0) \
             FROM api_calls WHERE day != '1970-01-01' GROUP BY day ORDER BY day DESC LIMIT 14",
        )?;
        let iter = st.query_map([], |r| {
            let i_v: i64 = r.get(2)?;
            let cr_v: i64 = r.get(4)?;
            Ok(DailyTokenRow {
                day: r.get(0)?,
                requests: r.get(1)?,
                in_tokens: i_v,
                out_tokens: r.get(3)?,
                cache_read_tokens: cr_v,
                cache_hit_pct: cache_hit_pct(i_v, cr_v),
                cost_usd: round_n(r.get::<_, f64>(5)?, 4),
            })
        })?;
        for row in iter.flatten() {
            daily_14d.push(row);
        }
        daily_14d.reverse();
    }

    let mut monthly = Vec::new();
    {
        let mut st = con.prepare(
            "SELECT month, COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), \
             COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cost_usd),0.0) \
             FROM api_calls WHERE month != '1970-01' GROUP BY month ORDER BY month DESC LIMIT 12",
        )?;
        let iter = st.query_map([], |r| {
            let i_v: i64 = r.get(2)?;
            let cr_v: i64 = r.get(4)?;
            Ok(MonthlyTokenRow {
                month: r.get(0)?,
                requests: r.get(1)?,
                in_tokens: i_v,
                out_tokens: r.get(3)?,
                cache_read_tokens: cr_v,
                cache_hit_pct: cache_hit_pct(i_v, cr_v),
                cost_usd: round_n(r.get::<_, f64>(5)?, 4),
            })
        })?;
        for row in iter.flatten() {
            monthly.push(row);
        }
        monthly.reverse();
    }

    // Fast hash-join workspace attribution
    let mut ws_map: HashMap<String, String> = HashMap::new();
    {
        let mut st =
            con.prepare("SELECT session, MAX(workspace) FROM session_rollups GROUP BY session")?;
        let iter = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for item in iter.flatten() {
            ws_map.insert(item.0, item.1);
        }
    }
    struct WsAcc {
        sessions: BTreeSet<String>,
        requests: i64,
        in_tok: i64,
        out_tok: i64,
        cr_tok: i64,
        cost: f64,
    }
    let mut ws_agg: HashMap<String, WsAcc> = HashMap::new();
    {
        let mut st = con.prepare(
            "SELECT session, COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), \
             COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cost_usd),0.0) \
             FROM api_calls WHERE session != '' GROUP BY session",
        )?;
        let iter = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, f64>(5)?,
            ))
        })?;
        for (sid, reqs, i_t, o_t, cr_t, cost) in iter.flatten() {
            let ws_n = ws_map
                .get(&sid)
                .cloned()
                .unwrap_or_else(|| "(no-workspace)".to_owned());
            let acc = ws_agg.entry(ws_n).or_insert_with(|| WsAcc {
                sessions: BTreeSet::new(),
                requests: 0,
                in_tok: 0,
                out_tok: 0,
                cr_tok: 0,
                cost: 0.0,
            });
            acc.sessions.insert(sid);
            acc.requests += reqs;
            acc.in_tok += i_t;
            acc.out_tok += o_t;
            acc.cr_tok += cr_t;
            acc.cost += cost;
        }
    }
    let mut by_workspace: Vec<WorkspaceTokenRow> = ws_agg
        .into_iter()
        .map(|(ws, acc)| WorkspaceTokenRow {
            workspace: ws,
            sessions: acc.sessions.len(),
            requests: acc.requests,
            in_tokens: acc.in_tok,
            out_tokens: acc.out_tok,
            cache_read_tokens: acc.cr_tok,
            cache_hit_pct: cache_hit_pct(acc.in_tok, acc.cr_tok),
            cost_usd: round_n(acc.cost, 4),
        })
        .collect();
    by_workspace.sort_by(|a, b| {
        b.cost_usd
            .total_cmp(&a.cost_usd)
            .then_with(|| b.requests.cmp(&a.requests))
    });
    by_workspace.truncate(15);

    let gen_at = DateTime::<Utc>::from_timestamp(now_epoch as i64, 0)
        .unwrap_or_else(Utc::now)
        .to_rfc3339();
    let report = TokenAnalyticsReport {
        schema_version: 1,
        generated_at: gen_at.clone(),
        ingest: ingest_stats,
        all_time,
        last24h: win_24h,
        last7d: win_7d,
        last30d: win_30d,
        fallback_unindexed_sessions: FallbackUnindexed {
            count: fb_cnt,
            requests: fb_req,
            in_tokens: fb_in,
            out_tokens: fb_out,
            cache_tokens: fb_cache,
        },
        by_agent,
        by_model,
        by_workspace,
        daily14d: daily_14d,
        monthly,
    };

    let sess_dir = out_dir.join("analytics").join("sessions");
    if !sess_dir.exists() {
        std::fs::create_dir_all(&sess_dir)?;
    }
    let json_path = sess_dir.join("token-analytics-latest.json");
    let md_path = sess_dir.join("token-analytics-latest.md");
    write_atomic_utf8(
        &json_path,
        &format!("{}\n", serde_json::to_string_pretty(&report)?),
    )?;

    let mut md = vec![
        "# 全机 AI 编程助手 Token 与请求累计台账 (Magpie + Session Ledger)".to_owned(),
        format!(
            "- 生成时间：{gen_at} ｜ 本次新增入账调用：**{}** 条（CSV 扫描 {} 条）",
            report.ingest.inserted_rows, report.ingest.total_csv_rows
        ),
        format!(
            "- **全量累计 (All-Time)**：请求 **{}** 次（失败 {}）｜ `In`={} ｜ `Out`={} ｜ `CacheRead`={}（命中 **{}%**）｜ `Reasoning`={} ｜ Cost=**\\${}**",
            fmt_commas_u64(report.all_time.requests.max(0) as u64),
            report.all_time.error_requests,
            fmt_commas_u64(report.all_time.in_tokens.max(0) as u64),
            fmt_commas_u64(report.all_time.out_tokens.max(0) as u64),
            fmt_commas_u64(report.all_time.cache_read_tokens.max(0) as u64),
            report.all_time.cache_hit_pct,
            fmt_commas_u64(report.all_time.reasoning_tokens.max(0) as u64),
            fmt_commas_usd(report.all_time.cost_usd),
        ),
        format!(
            "- **近 30 天 / 7 天 / 24h**：30d=**{}** req (**\\${}**, hit {}%) ｜ 7d=**{}** req (**\\${}**) ｜ 24h=**{}** req (**\\${}**)",
            fmt_commas_u64(report.last30d.requests.max(0) as u64),
            fmt_commas_usd(report.last30d.cost_usd),
            report.last30d.cache_hit_pct,
            fmt_commas_u64(report.last7d.requests.max(0) as u64),
            fmt_commas_usd(report.last7d.cost_usd),
            fmt_commas_u64(report.last24h.requests.max(0) as u64),
            fmt_commas_usd(report.last24h.cost_usd),
        ),
        String::new(),
        "## 按助手累计统计".to_owned(),
        "| 助手 | 请求数 | 会话 | Input | Output | CacheRead | 命中率 | Cost (USD) |".to_owned(),
        "|---|---:|---:|---:|---:|---:|---:|---:|".to_owned(),
    ];
    for a in &report.by_agent {
        md.push(format!(
            "| `{}` | {} | {} | {} | {} | {} | {}% | ${} |",
            a.agent,
            fmt_commas_u64(a.requests.max(0) as u64),
            fmt_commas_u64(a.sessions.max(0) as u64),
            fmt_commas_u64(a.in_tokens.max(0) as u64),
            fmt_commas_u64(a.out_tokens.max(0) as u64),
            fmt_commas_u64(a.cache_read_tokens.max(0) as u64),
            a.cache_hit_pct,
            fmt_commas_usd(a.cost_usd),
        ));
    }
    md.extend([
        String::new(),
        "## Top 12 模型消耗".to_owned(),
        "| 模型 | 请求数 | Input | Output | CacheRead | Cost (USD) |".to_owned(),
        "|---|---:|---:|---:|---:|---:|".to_owned(),
    ]);
    for m in report.by_model.iter().take(12) {
        md.push(format!(
            "| `{}` | {} | {} | {} | {} | ${} |",
            m.model,
            fmt_commas_u64(m.requests.max(0) as u64),
            fmt_commas_u64(m.in_tokens.max(0) as u64),
            fmt_commas_u64(m.out_tokens.max(0) as u64),
            fmt_commas_u64(m.cache_read_tokens.max(0) as u64),
            fmt_commas_usd(m.cost_usd),
        ));
    }
    md.extend([
        String::new(),
        "## 近 14 天日级曲线".to_owned(),
        "| 日期 | 请求数 | Input | Output | CacheRead | 命中率 | Cost (USD) |".to_owned(),
        "|---|---:|---:|---:|---:|---:|---:|".to_owned(),
    ]);
    for d in &report.daily14d {
        md.push(format!(
            "| `{}` | {} | {} | {} | {} | {}% | ${} |",
            d.day,
            fmt_commas_u64(d.requests.max(0) as u64),
            fmt_commas_u64(d.in_tokens.max(0) as u64),
            fmt_commas_u64(d.out_tokens.max(0) as u64),
            fmt_commas_u64(d.cache_read_tokens.max(0) as u64),
            d.cache_hit_pct,
            fmt_commas_usd(d.cost_usd),
        ));
    }
    write_atomic_utf8(&md_path, &format!("{}\n", md.join("\n")))?;

    Ok(BuiltTokenAnalytics {
        report,
        json_path,
        md_path,
    })
}
