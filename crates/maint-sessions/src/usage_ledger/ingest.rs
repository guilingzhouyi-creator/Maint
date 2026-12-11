use crate::core::open_wal_sqlite;
use chrono::Datelike;
use maint_core::config::catalog::DEFAULT_SQLITE_BUSY_TIMEOUT_MS;
use maint_core::error::{MaintError, Result};
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use maint_core::{
    sha256_parts_hex_buf, ExecutionContext, StreamFrameKind, StreamSink, StringInterner,
};
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DDL_SQL: &str = r#"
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
CREATE TABLE IF NOT EXISTS api_calls_rollups (
    day TEXT NOT NULL,
    month TEXT NOT NULL,
    agent TEXT NOT NULL,
    model TEXT NOT NULL,
    max_epoch REAL NOT NULL DEFAULT 0.0,
    requests INTEGER NOT NULL DEFAULT 0,
    error_requests INTEGER NOT NULL DEFAULT 0,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cache_write_tokens INTEGER NOT NULL DEFAULT 0,
    cache_read_tokens INTEGER NOT NULL DEFAULT 0,
    reasoning_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0.0,
    credits REAL NOT NULL DEFAULT 0.0,
    PRIMARY KEY (day, agent, model)
);
CREATE INDEX IF NOT EXISTS idx_rollups_epoch ON api_calls_rollups(max_epoch);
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
    con.busy_timeout(Duration::from_millis(DEFAULT_SQLITE_BUSY_TIMEOUT_MS))?;
    let _: (i32, i32, i32) = con.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
    })?;
    Ok(())
}

/// Flush non-empty WAL frames for canonical SQLite stores (`sessions-catalog.sqlite` & `usage-ledger.sqlite`).
#[must_use]
pub fn checkpoint_canonical_wal_stores(out_dir: &Path) -> Vec<String> {
    let mut warnings = Vec::new();
    let out_paths = maint_core::OutPaths::new(out_dir);
    for db_p in [
        out_paths.sessions_catalog_sqlite(),
        out_paths.usage_ledger_sqlite(),
    ] {
        let wal_p = PathBuf::from(format!("{}-wal", db_p.display()));
        if db_p.is_file() && wal_p.is_file() && wal_p.metadata().map_or(0, |m| m.len()) > 0 {
            if let Err(e) = checkpoint_sqlite_wal_file(&db_p) {
                warnings.push(format!("WAL checkpoint skipped on {}: {e}", db_p.display()));
            }
        }
    }
    warnings
}

/// Open (or create/migrate) persistent WAL SQLite `usage-ledger.sqlite`.
pub fn open_ledger(ledger_path: &Path) -> Result<Connection> {
    let con = open_wal_sqlite(ledger_path, DEFAULT_SQLITE_BUSY_TIMEOUT_MS)?;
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

/// Open existing `usage-ledger.sqlite` read-only with `busy_timeout` and tuned read cache pragmas, skipping DDL/migrations.
pub fn open_ledger_readonly(ledger_path: &Path) -> Result<Connection> {
    Ok(crate::core::open_readonly_sqlite(
        ledger_path,
        DEFAULT_SQLITE_BUSY_TIMEOUT_MS,
    )?)
}

/// Aggregate old `api_calls` rows older than `retain_days` into `api_calls_rollups` cleanly,
/// preserving 100% of `allTime` / `byAgent` / `byModel` / `monthly` totals while bounding `usage-ledger.sqlite` growth.
pub fn compact_api_calls_before_days(
    con: &Connection,
    retain_days: u32,
    now_ts: Option<f64>,
) -> Result<usize> {
    if retain_days == 0 {
        return Ok(0);
    }
    let now_epoch = now_ts.unwrap_or_else(now_unix_secs);
    let cutoff = now_epoch - f64::from(retain_days) * 86_400.0;
    let tx = con.unchecked_transaction()?;
    let old_cnt: i64 = tx.query_row(
        "SELECT COUNT(*) FROM api_calls WHERE epoch < ?1 AND day != '1970-01-01'",
        params![cutoff],
        |r| r.get(0),
    )?;
    if old_cnt <= 0 {
        return Ok(0);
    }
    tx.execute(
        "INSERT INTO api_calls_rollups (
            day, month, agent, model, max_epoch, requests, error_requests,
            input_tokens, output_tokens, cache_write_tokens, cache_read_tokens,
            reasoning_tokens, cost_usd, credits
         )
         SELECT day, month, agent, model, MAX(epoch), COUNT(*),
                COALESCE(SUM(CASE WHEN is_error=1 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0),
                COALESCE(SUM(cache_write_tokens), 0), COALESCE(SUM(cache_read_tokens), 0),
                COALESCE(SUM(reasoning_tokens), 0), COALESCE(SUM(cost_usd), 0.0),
                COALESCE(SUM(credits), 0.0)
         FROM api_calls
         WHERE epoch < ?1 AND day != '1970-01-01'
         GROUP BY day, month, agent, model
         ON CONFLICT(day, agent, model) DO UPDATE SET
            max_epoch = MAX(api_calls_rollups.max_epoch, excluded.max_epoch),
            requests = api_calls_rollups.requests + excluded.requests,
            error_requests = api_calls_rollups.error_requests + excluded.error_requests,
            input_tokens = api_calls_rollups.input_tokens + excluded.input_tokens,
            output_tokens = api_calls_rollups.output_tokens + excluded.output_tokens,
            cache_write_tokens = api_calls_rollups.cache_write_tokens + excluded.cache_write_tokens,
            cache_read_tokens = api_calls_rollups.cache_read_tokens + excluded.cache_read_tokens,
            reasoning_tokens = api_calls_rollups.reasoning_tokens + excluded.reasoning_tokens,
            cost_usd = api_calls_rollups.cost_usd + excluded.cost_usd,
            credits = api_calls_rollups.credits + excluded.credits",
        params![cutoff],
    )?;
    let deleted = tx.execute(
        "DELETE FROM api_calls WHERE epoch < ?1 AND day != '1970-01-01'",
        params![cutoff],
    )?;
    tx.commit()?;
    if deleted >= 500 {
        let _ = con.execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);");
    }
    Ok(deleted)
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
    let port = maint_core::kernel_probe_port();
    let timeout_ms = (timeout_sec.max(1.0) * 1000.0).min(f64::from(u32::MAX)) as u32;
    let Some((exited_ok, bytes)) =
        port.run_command_capture_bounded(magpie_bin, &args, timeout_ms, 16 * 1024 * 1024)
    else {
        return String::new();
    };
    if !exited_ok {
        return String::new();
    }
    let text = port.decode_cli_bytes(&bytes);
    let head: String = text.chars().take(500).collect();
    if head.contains("input_tokens") {
        text
    } else {
        String::new()
    }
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

#[inline]
fn next_csv_record<'a>(
    text: &'a str,
    pos: &mut usize,
    row: &mut Vec<Cow<'a, str>>,
    quote_buf: &mut String,
) -> bool {
    let bytes = text.as_bytes();
    if *pos >= bytes.len() {
        return false;
    }
    row.clear();
    loop {
        if *pos >= bytes.len() {
            row.push(Cow::Borrowed(""));
            return true;
        }
        if bytes[*pos] == b'"' {
            *pos += 1;
            let seg_start = *pos;
            if let Some(rel) = memchr::memchr(b'"', &bytes[*pos..]) {
                let first_close = *pos + rel;
                if bytes.get(first_close + 1) == Some(&b'"') {
                    quote_buf.clear();
                    quote_buf.push_str(&text[seg_start..first_close]);
                    quote_buf.push('"');
                    *pos = first_close + 2;
                    while *pos < bytes.len() {
                        if let Some(next_rel) = memchr::memchr(b'"', &bytes[*pos..]) {
                            let q_pos = *pos + next_rel;
                            quote_buf.push_str(&text[*pos..q_pos]);
                            if bytes.get(q_pos + 1) == Some(&b'"') {
                                quote_buf.push('"');
                                *pos = q_pos + 2;
                            } else {
                                *pos = q_pos + 1;
                                break;
                            }
                        } else {
                            quote_buf.push_str(&text[*pos..]);
                            *pos = bytes.len();
                            break;
                        }
                    }
                    while *pos < bytes.len() && !matches!(bytes[*pos], b',' | b'\r' | b'\n') {
                        let ch_start = *pos;
                        if let Some(d_rel) = memchr::memchr3(b',', b'\r', b'\n', &bytes[*pos..]) {
                            quote_buf.push_str(&text[ch_start..*pos + d_rel]);
                            *pos += d_rel;
                        } else {
                            quote_buf.push_str(&text[ch_start..]);
                            *pos = bytes.len();
                        }
                    }
                    row.push(Cow::Owned(quote_buf.clone()));
                } else {
                    let field_slice = &text[seg_start..first_close];
                    *pos = first_close + 1;
                    if *pos < bytes.len() && !matches!(bytes[*pos], b',' | b'\r' | b'\n') {
                        quote_buf.clear();
                        quote_buf.push_str(field_slice);
                        if let Some(d_rel) = memchr::memchr3(b',', b'\r', b'\n', &bytes[*pos..]) {
                            quote_buf.push_str(&text[*pos..*pos + d_rel]);
                            *pos += d_rel;
                        } else {
                            quote_buf.push_str(&text[*pos..]);
                            *pos = bytes.len();
                        }
                        row.push(Cow::Owned(quote_buf.clone()));
                    } else {
                        row.push(Cow::Borrowed(field_slice));
                    }
                }
            } else {
                row.push(Cow::Borrowed(&text[seg_start..]));
                *pos = bytes.len();
                return true;
            }
        } else {
            let start = *pos;
            if let Some(rel) = memchr::memchr3(b',', b'\r', b'\n', &bytes[*pos..]) {
                let end = *pos + rel;
                row.push(Cow::Borrowed(&text[start..end]));
                *pos = end;
            } else {
                row.push(Cow::Borrowed(&text[start..]));
                *pos = bytes.len();
                return true;
            }
        }

        if *pos >= bytes.len() {
            return true;
        }
        match bytes[*pos] {
            b',' => {
                *pos += 1;
            }
            b'\r' => {
                *pos += 1;
                if bytes.get(*pos) == Some(&b'\n') {
                    *pos += 1;
                }
                return true;
            }
            b'\n' => {
                *pos += 1;
                return true;
            }
            _ => return true,
        }
    }
}

#[inline]
fn parse_u32_2(b: &[u8]) -> Option<u32> {
    let [a, c] = b else { return None };
    if a.is_ascii_digit() && c.is_ascii_digit() {
        Some(u32::from(a - b'0') * 10 + u32::from(c - b'0'))
    } else {
        None
    }
}

#[inline]
fn parse_u32_4(b: &[u8]) -> Option<u32> {
    let [a, b1, c, d] = b else { return None };
    if a.is_ascii_digit() && b1.is_ascii_digit() && c.is_ascii_digit() && d.is_ascii_digit() {
        Some(
            u32::from(a - b'0') * 1000
                + u32::from(b1 - b'0') * 100
                + u32::from(c - b'0') * 10
                + u32::from(d - b'0'),
        )
    } else {
        None
    }
}

#[inline]
const fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y_adj = y - if m <= 2 { 1 } else { 0 };
    let era = y_adj.div_euclid(400);
    let yoe = y_adj.rem_euclid(400);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[inline]
fn write_ymd_10(y: i32, m: u32, d: u32, buf: &mut [u8; 10]) -> bool {
    if !(0..=9999).contains(&y) || m > 99 || d > 99 {
        return false;
    }
    let y = y as u32;
    buf[0] = b'0' + (y / 1000) as u8;
    buf[1] = b'0' + ((y / 100) % 10) as u8;
    buf[2] = b'0' + ((y / 10) % 10) as u8;
    buf[3] = b'0' + (y % 10) as u8;
    buf[4] = b'-';
    buf[5] = b'0' + (m / 10) as u8;
    buf[6] = b'0' + (m % 10) as u8;
    buf[7] = b'-';
    buf[8] = b'0' + (d / 10) as u8;
    buf[9] = b'0' + (d % 10) as u8;
    true
}

#[inline]
fn parse_utc_rfc3339_fast(s: &str) -> Option<(f64, &str, &str)> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b' ') {
        return None;
    }
    if b[13] != b':' || b[16] != b':' {
        return None;
    }
    let y = parse_u32_4(&b[0..4])?;
    let m = parse_u32_2(&b[5..7])?;
    let d = parse_u32_2(&b[8..10])?;
    let hh = parse_u32_2(&b[11..13])?;
    let mm = parse_u32_2(&b[14..16])?;
    let ss = parse_u32_2(&b[17..19])?;
    if !(1970..=2100).contains(&y)
        || !(1..=12).contains(&m)
        || !(1..=31).contains(&d)
        || hh >= 24
        || mm >= 60
        || ss >= 60
    {
        return None;
    }
    let max_d = match m {
        2 => {
            let leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
            if leap {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if d > max_d {
        return None;
    }
    let mut idx = 19usize;
    let mut nanos: u32 = 0;
    if b.get(idx) == Some(&b'.') {
        idx += 1;
        let frac_start = idx;
        let mut mul: u32 = 100_000_000;
        while idx < b.len() && b[idx].is_ascii_digit() {
            if mul > 0 {
                nanos += u32::from(b[idx] - b'0') * mul;
                mul /= 10;
            }
            idx += 1;
        }
        if idx == frac_start {
            return None;
        }
    }
    let tz = &b[idx..];
    let is_utc = matches!(tz, [b'Z'] | [b'z']) || tz == b"+00:00" || tz == b"-00:00";
    if !is_utc {
        return None;
    }
    let days = days_from_civil(i64::from(y), i64::from(m), i64::from(d));
    let secs = days * 86_400 + i64::from(hh) * 3_600 + i64::from(mm) * 60 + i64::from(ss);
    let ep = secs as f64 + (f64::from(nanos) / 1e9);
    Some((ep, &s[..10], &s[..7]))
}

#[derive(Default)]
struct MagpieCsvCols {
    time: Option<usize>,
    source: Option<usize>,
    agent: Option<usize>,
    model: Option<usize>,
    served_model: Option<usize>,
    requested_model: Option<usize>,
    provider: Option<usize>,
    session: Option<usize>,
    input_tokens: Option<usize>,
    output_tokens: Option<usize>,
    cache_write_tokens: Option<usize>,
    cache_read_tokens: Option<usize>,
    reasoning_tokens: Option<usize>,
    cost_usd: Option<usize>,
    credits: Option<usize>,
    duration_ms: Option<usize>,
    ttft_ms: Option<usize>,
    status: Option<usize>,
    error: Option<usize>,
}

impl MagpieCsvCols {
    fn from_header(header: &[Cow<'_, str>]) -> Self {
        let mut cols = Self::default();
        for (i, h) in header.iter().enumerate() {
            match h.trim() {
                "time" => cols.time = Some(i),
                "source" => cols.source = Some(i),
                "agent" => cols.agent = Some(i),
                "model" => cols.model = Some(i),
                "served_model" => cols.served_model = Some(i),
                "requested_model" => cols.requested_model = Some(i),
                "provider" => cols.provider = Some(i),
                "session" => cols.session = Some(i),
                "input_tokens" => cols.input_tokens = Some(i),
                "output_tokens" => cols.output_tokens = Some(i),
                "cache_write_tokens" => cols.cache_write_tokens = Some(i),
                "cache_read_tokens" => cols.cache_read_tokens = Some(i),
                "reasoning_tokens" => cols.reasoning_tokens = Some(i),
                "cost_usd" => cols.cost_usd = Some(i),
                "credits" => cols.credits = Some(i),
                "duration_ms" => cols.duration_ms = Some(i),
                "ttft_ms" => cols.ttft_ms = Some(i),
                "status" => cols.status = Some(i),
                "error" => cols.error = Some(i),
                _ => {}
            }
        }
        cols
    }
}

#[inline]
fn col_slice<'a>(row: &'a [Cow<'a, str>], idx: Option<usize>) -> &'a str {
    idx.and_then(|i| row.get(i)).map_or("", |s| s.trim())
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

fn parse_iso_ts_fast<'a>(raw: &'a str, buf: &'a mut [u8; 10]) -> (f64, &'a str, &'a str) {
    let s = raw.trim();
    if s.is_empty() {
        return (0.0, "1970-01-01", "1970-01");
    }
    if let Some(hit) = parse_utc_rfc3339_fast(s) {
        return hit;
    }
    if let Some(dt) = parse_utc_flex(s) {
        let ep = dt.timestamp() as f64 + (dt.timestamp_subsec_nanos() as f64 / 1e9);
        if write_ymd_10(dt.year(), dt.month(), dt.day(), buf) {
            let ymd = std::str::from_utf8(buf).unwrap_or("1970-01-01");
            return (ep, ymd, &ymd[..7]);
        }
    }
    let day = s.get(..10).filter(|d| d.is_ascii()).unwrap_or("1970-01-01");
    let month = s.get(..7).filter(|m| m.is_ascii()).unwrap_or("1970-01");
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
    ingest_magpie_csv_with_sink(con, csv_text, None)
}

/// Ingest Magpie usage CSV rows bound to an [`ExecutionContext`], guaranteeing cooperative cancellation rollback.
pub fn ingest_magpie_csv_with_ctx(
    con: &Connection,
    csv_text: &str,
    ctx: &mut ExecutionContext<'_>,
) -> Result<IngestStats> {
    ctx.check_cancelled("pre-ingest")?;
    let res = ingest_magpie_csv_with_sink(con, csv_text, ctx.sink_mut());
    if res.is_ok() {
        ctx.check_cancelled("post-ingest")?;
    }
    res
}

/// Ingest Magpie usage CSV rows using batch-local string interning and optional incremental progress streaming.
pub fn ingest_magpie_csv_with_sink(
    con: &Connection,
    csv_text: &str,
    mut sink: Option<&mut dyn StreamSink>,
) -> Result<IngestStats> {
    if csv_text.is_empty() {
        return Ok(IngestStats {
            total_csv_rows: 0,
            inserted_rows: 0,
            window: None,
        });
    }
    let head_end = csv_text
        .char_indices()
        .find(|(idx, _)| *idx >= 512)
        .map_or(csv_text.len(), |(idx, _)| idx);
    if !csv_text[..head_end].contains("input_tokens") {
        return Ok(IngestStats {
            total_csv_rows: 0,
            inserted_rows: 0,
            window: None,
        });
    }
    let stripped = maint_core::strip_utf8_bom(csv_text);
    let mut pos = 0usize;
    let mut row: Vec<Cow<'_, str>> = Vec::with_capacity(24);
    let mut quote_buf = String::with_capacity(64);
    if !next_csv_record(stripped, &mut pos, &mut row, &mut quote_buf) || pos >= stripped.len() {
        return Ok(IngestStats {
            total_csv_rows: 0,
            inserted_rows: 0,
            window: None,
        });
    }
    let cols = MagpieCsvCols::from_header(&row);

    let mut inserted_rows = 0usize;
    let mut total_rows = 0usize;
    let mut agent_buf = String::with_capacity(32);
    let mut session_buf = String::with_capacity(64);
    let mut key_buf = String::with_capacity(256);
    let mut key_hex = [0u8; 64];
    let mut ymd_buf = [0u8; 10];
    let mut dim_interner = StringInterner::with_capacity(64, 2048);

    let tx = con.unchecked_transaction()?;
    let mut cancelled_op: Option<String> = None;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT OR IGNORE INTO api_calls (\
             call_key, ts, epoch, day, month, source, agent, model, provider, session, \
             input_tokens, output_tokens, cache_write_tokens, cache_read_tokens, reasoning_tokens, \
             cost_usd, credits, duration_ms, ttft_ms, status, is_error\
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21)",
        )?;

        while next_csv_record(stripped, &mut pos, &mut row, &mut quote_buf) {
            if sink.as_deref().is_some_and(StreamSink::should_cancel) {
                cancelled_op = Some(sink.as_deref().map_or_else(
                    || "usage-ledger-ingest".to_owned(),
                    |s| s.op_id().to_owned(),
                ));
                break;
            }
            let t_raw = col_slice(&row, cols.time);
            if t_raw.is_empty() {
                continue;
            }
            total_rows += 1;
            let src_raw = match col_slice(&row, cols.source) {
                "" => "gateway",
                v => v,
            };
            let src_id = dim_interner.intern(src_raw);
            let agent_raw = col_slice(&row, cols.agent);
            let agent_id = if agent_raw.is_empty() {
                dim_interner.intern("unknown")
            } else {
                agent_buf.clear();
                agent_buf.push_str(agent_raw);
                agent_buf.make_ascii_lowercase();
                dim_interner.intern(&agent_buf)
            };
            let model_raw = [
                col_slice(&row, cols.model),
                col_slice(&row, cols.served_model),
                col_slice(&row, cols.requested_model),
            ]
            .into_iter()
            .find(|s| !s.is_empty())
            .unwrap_or("unknown");
            let model_id = dim_interner.intern(model_raw);
            let prov_id = dim_interner.intern(col_slice(&row, cols.provider));
            let src = dim_interner.resolve(src_id);
            let agent = dim_interner.resolve(agent_id);
            let model = dim_interner.resolve(model_id);
            let provider = dim_interner.resolve(prov_id);
            let session_raw = col_slice(&row, cols.session);
            session_buf.clear();
            session_buf.push_str(session_raw);
            session_buf.make_ascii_lowercase();
            let session = session_buf.as_str();

            let in_tok = parse_int_flex(col_slice(&row, cols.input_tokens));
            let out_tok = parse_int_flex(col_slice(&row, cols.output_tokens));
            let cw_tok = parse_int_flex(col_slice(&row, cols.cache_write_tokens));
            let cr_tok = parse_int_flex(col_slice(&row, cols.cache_read_tokens));
            let reas_tok = parse_int_flex(col_slice(&row, cols.reasoning_tokens));
            let cost_usd = parse_f64_flex(col_slice(&row, cols.cost_usd));
            let credits = parse_f64_flex(col_slice(&row, cols.credits));
            let dur_ms = parse_int_flex(col_slice(&row, cols.duration_ms));
            let ttft_ms = parse_int_flex(col_slice(&row, cols.ttft_ms));
            let status = col_slice(&row, cols.status);
            let err = col_slice(&row, cols.error);
            let has_err_flag = !(err.is_empty()
                || err == "0"
                || err == "-"
                || err.eq_ignore_ascii_case("false")
                || err.eq_ignore_ascii_case("none")
                || err.eq_ignore_ascii_case("null")
                || err.eq_ignore_ascii_case("nil"));
            let bad_status = !status.is_empty()
                && !(status.starts_with('2')
                    || status == "0"
                    || status.eq_ignore_ascii_case("ok")
                    || status.eq_ignore_ascii_case("done")
                    || status.eq_ignore_ascii_case("completed")
                    || status.eq_ignore_ascii_case("success"));
            let is_err: i64 = i64::from(has_err_flag || bad_status);

            let (epoch, day, month) = parse_iso_ts_fast(t_raw, &mut ymd_buf);
            key_buf.clear();
            let _ = write!(
                key_buf,
                "{src}|{t_raw}|{agent}|{model}|{session}|{in_tok}|{out_tok}|{cw_tok}|{cr_tok}|{reas_tok}|{dur_ms}|{status}"
            );
            let call_key = sha256_parts_hex_buf(&[key_buf.as_bytes()], &mut key_hex);

            inserted_rows += stmt.execute(params![
                call_key, t_raw, epoch, day, month, src, agent, model, provider, session, in_tok,
                out_tok, cw_tok, cr_tok, reas_tok, cost_usd, credits, dur_ms, ttft_ms, status,
                is_err,
            ])?;
            if total_rows.is_multiple_of(500) {
                if let Some(s) = sink.as_deref_mut() {
                    let _ = s.emit_frame_value(
                        StreamFrameKind::Progress,
                        &serde_json::json!({
                            "stage": "usage_ledger_ingest",
                            "totalRows": total_rows,
                            "insertedRows": inserted_rows,
                        }),
                    );
                }
            }
        }
    }
    if let Some(op_id) = cancelled_op {
        tx.rollback()?;
        return Err(MaintError::Cancelled {
            op_id,
            reason: "cancelled during Magpie CSV usage ingestion".to_owned(),
        });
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
    fn ingest_magpie_csv_preserves_call_key_and_parses_fast_and_offset_ts() {
        let Ok(con) = Connection::open_in_memory() else {
            return;
        };
        assert!(con.execute_batch(DDL_SQL).is_ok());
        let csv = "\u{FEFF}time,source,agent,model,provider,session,input_tokens,output_tokens,cache_write_tokens,cache_read_tokens,reasoning_tokens,cost_usd,credits,duration_ms,ttft_ms,status,error\n\
2026-12-07T12:34:56.25Z,gateway,Codex,\"gpt-5.4\",openai,S1,100,20,0,50,5,0.01,0,320,80,200,false\n\
2026-02-28T23:59:59+09:00,proxy,Gemini,gemini-2.5,\"google,vertex\",\"sess \"\"q\"\"\",10,20,1,2,3,0.0,0,100,10,ok,\n";
        let stats = ingest_magpie_csv(&con, csv).ok();
        assert_eq!(stats.as_ref().map(|s| s.total_csv_rows), Some(2));
        assert_eq!(stats.as_ref().map(|s| s.inserted_rows), Some(2));
        let re = ingest_magpie_csv(&con, csv).ok();
        assert_eq!(re.as_ref().map(|s| s.inserted_rows), Some(0));

        let expected_key = maint_core::sha256_hex_bytes(
            b"gateway|2026-12-07T12:34:56.25Z|codex|gpt-5.4|s1|100|20|0|50|5|320|200",
        );
        let row1: std::result::Result<(String, String, String, f64, i64), _> = con.query_row(
            "SELECT call_key, day, month, epoch, is_error FROM api_calls WHERE session='s1'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        );
        assert!(row1.is_ok());
        if let Ok((ck, day, month, ep, err)) = row1 {
            assert_eq!(ck, expected_key);
            assert_eq!(day, "2026-12-07");
            assert_eq!(month, "2026-12");
            assert!((ep - 1796646896.25).abs() < 1e-4);
            assert_eq!(err, 0);
        }
    }

    #[test]
    fn compact_api_calls_preserves_all_time_and_model_totals() {
        let Ok(con) = Connection::open_in_memory() else {
            return;
        };
        assert!(con.execute_batch(DDL_SQL).is_ok());
        assert!(con
            .execute(
                "INSERT INTO api_calls(call_key,ts,epoch,day,month,source,agent,model,provider,session,input_tokens,output_tokens,cost_usd) VALUES ('old1','2026-01-01T00:00:00Z',1000.0,'2026-01-01','2026-01','magpie','codex','gpt-5','openai','s1',100,50,1.5)",
                [],
            )
            .is_ok());
        assert!(con
            .execute(
                "INSERT INTO api_calls(call_key,ts,epoch,day,month,source,agent,model,provider,session,input_tokens,output_tokens,cost_usd) VALUES ('new1','2026-12-08T00:00:00Z',1796688000.0,'2026-12-08','2026-12','magpie','codex','gpt-5','openai','s2',200,80,2.5)",
                [],
            )
            .is_ok());
        let deleted = compact_api_calls_before_days(&con, 30, Some(1796688000.0)).ok();
        assert_eq!(deleted, Some(1));
        let all_reqs: i64 = con
            .query_row(
                "SELECT (SELECT COUNT(*) FROM api_calls) + COALESCE((SELECT SUM(requests) FROM api_calls_rollups), 0)",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        assert_eq!(all_reqs, 2);
    }
}
