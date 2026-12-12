//! Persistent SQLite FTS5 catalog, LRU parse cache migration, WOF skip ledger,
//! and normalized Intermediate Representation (`sessions-ir.jsonl`) exporter.

pub mod schema;

pub use schema::{
    open_sessions_catalog, open_sessions_catalog_readonly, sessions_catalog_db_path,
    SESSIONS_CATALOG_SCHEMA_VERSION,
};

use crate::antigravity::protobuf_db::SessionIndexRow;
use crate::core::{read_distilled_gz, DistilledDigest};
use crate::usage_ledger::now_unix_secs;
use maint_core::error::{MaintError, Result};
use maint_core::FastHashMap;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufWriter, Write as _};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DistillCacheEntry {
    pub ver: u32,
    #[serde(default)]
    pub eff_ts: f64,
    #[serde(default)]
    pub signal_score: u32,
    #[serde(default)]
    pub kind_hint: String,
    #[serde(default)]
    pub workspace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_sub: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subagent_meta: Option<crate::core::SubagentDescriptorMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steps: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CodexTokenCacheEntry {
    pub size: u64,
    #[serde(rename = "mtimeSec")]
    pub mtime_sec: f64,
    #[serde(rename = "in")]
    pub in_tok: i64,
    pub out: i64,
    pub cache: i64,
    pub reqs: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StaticDirCacheEntry {
    #[serde(rename = "mtimeNs")]
    pub mtime_ns: u64,
    pub ts: f64,
    pub stats: crate::antigravity::CachedDirStats,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BrainWalkCacheEntry {
    pub sig: String,
    pub ts: f64,
    pub st: crate::antigravity::brain::BrainWalkResult,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DbCacheEntry {
    Distill(DistillCacheEntry),
    CodexTokens(CodexTokenCacheEntry),
    StaticDir(StaticDirCacheEntry),
    BrainWalk(BrainWalkCacheEntry),
    AgyDb(crate::antigravity::protobuf_db::AgyDbMetrics),
    Other(Value),
}

impl DbCacheEntry {
    #[inline]
    #[must_use]
    pub fn as_distill(&self) -> Option<&DistillCacheEntry> {
        match self {
            Self::Distill(d) => Some(d),
            _ => None,
        }
    }

    #[inline]
    #[must_use]
    pub fn as_codex_tokens(&self) -> Option<&CodexTokenCacheEntry> {
        match self {
            Self::CodexTokens(c) => Some(c),
            _ => None,
        }
    }

    #[inline]
    #[must_use]
    pub fn as_brain_walk(&self) -> Option<&BrainWalkCacheEntry> {
        match self {
            Self::BrainWalk(b) => Some(b),
            _ => None,
        }
    }

    #[inline]
    #[must_use]
    pub fn as_agy_db(&self) -> Option<&crate::antigravity::protobuf_db::AgyDbMetrics> {
        match self {
            Self::AgyDb(a) => Some(a),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SessionSearchHit {
    pub agent: String,
    pub session_id: String,
    pub workspace: String,
    pub title: String,
    pub archive_state: String,
    pub archive_id: String,
    pub signal_score: u32,
    pub logical_mb: f64,
    pub physical_mb: f64,
    pub snippet: String,
    pub distilled_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ColdArchiveRecord {
    pub archive_id: String,
    pub agent: String,
    pub session_id: String,
    pub pack_path: String,
    pub file_count: usize,
    pub raw_bytes: u64,
    pub packed_bytes: u64,
    pub dedup_saved_bytes: u64,
    pub created_utc: String,
    pub restored_utc: Option<String>,
    pub state: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedSessionIrRow {
    pub schema_version: u32,
    pub agent: String,
    pub session_id: String,
    pub role: String,
    pub parent_id: String,
    pub workspace: String,
    pub title: String,
    pub last_modified_ts: f64,
    pub steps: usize,
    pub requests: i64,
    pub logical_mb: f64,
    pub physical_mb: f64,
    pub in_tokens: i64,
    pub out_tokens: i64,
    pub cache_tokens: i64,
    pub signal_score: u32,
    pub kind_hint: String,
    pub gateway_matched: bool,
    pub gateway_distilled: bool,
    pub archive_state: String,
    pub archive_id: String,
    pub wof_algo: String,
    pub source_path: String,
    pub distilled_path: String,
}

/// Load parse cache entries directly from `sessions-catalog.sqlite`.
pub fn load_parse_cache_lru(
    con: &Connection,
    max_entries: usize,
) -> Result<FastHashMap<String, DbCacheEntry>> {
    let mut map = FastHashMap::default();
    let limit = max_entries.clamp(512, 100_000) as i64;
    let mut stmt = con.prepare(
        "SELECT cache_key, payload_json FROM session_parse_cache ORDER BY last_access_epoch DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map([limit], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    for row in rows.flatten() {
        if let Ok(val) = serde_json::from_str::<DbCacheEntry>(&row.1) {
            map.insert(row.0, val);
        }
    }
    Ok(map)
}

/// Persist only keys modified since `baseline` (if supplied), avoiding full-table re-reads/serialization.
pub fn save_parse_cache_diff_lru(
    con: &mut Connection,
    baseline: Option<&FastHashMap<String, DbCacheEntry>>,
    cache: &FastHashMap<String, DbCacheEntry>,
    max_entries: usize,
) -> Result<usize> {
    let now = now_unix_secs();
    let existing: Option<FastHashMap<String, String>> = if baseline.is_none() {
        let mut ex = FastHashMap::with_capacity_and_hasher(cache.len(), Default::default());
        let mut q = con.prepare("SELECT cache_key, payload_json FROM session_parse_cache")?;
        let rows = q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows.flatten() {
            ex.insert(row.0, row.1);
        }
        Some(ex)
    } else {
        None
    };

    let tx = con.transaction()?;
    let mut written = 0usize;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO session_parse_cache(cache_key, payload_json, last_access_epoch)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(cache_key) DO UPDATE SET
                 payload_json=excluded.payload_json,
                 last_access_epoch=excluded.last_access_epoch",
        )?;
        for (k, v) in cache {
            if let Some(prev) = baseline {
                if prev.get(k) == Some(v) {
                    continue;
                }
            }
            if let Ok(raw) = serde_json::to_string(v) {
                if existing
                    .as_ref()
                    .and_then(|ex| ex.get(k))
                    .is_some_and(|old| old == &raw)
                {
                    continue;
                }
                if stmt.execute(params![k, raw, now]).is_ok() {
                    written += 1;
                }
            }
        }
    }
    let cap = max_entries.clamp(512, 100_000) as i64;
    if written > 0 {
        let total: i64 =
            tx.query_row("SELECT COUNT(*) FROM session_parse_cache", [], |r| r.get(0))?;
        if total > cap {
            let excess = total - cap;
            tx.execute(
                "DELETE FROM session_parse_cache WHERE cache_key IN (
                    SELECT cache_key FROM session_parse_cache ORDER BY last_access_epoch ASC LIMIT ?1
                )",
                [excess],
            )?;
        }
    }
    tx.commit()?;
    Ok(cache.len().min(cap as usize))
}

/// Persist only changed parse cache entries atomically in SQLite, preserving real access epochs for LRU eviction.
pub fn save_parse_cache_lru(
    con: &mut Connection,
    cache: &FastHashMap<String, DbCacheEntry>,
    max_entries: usize,
) -> Result<usize> {
    save_parse_cache_diff_lru(con, None, cache, max_entries)
}

/// Record a path skipped by WOF (`NOT_BENEFICIAL`, active lock, etc.) so unmodified files are not re-queued endlessly.
pub fn record_wof_skip(
    con: &Connection,
    path: &Path,
    mtime_ns: i64,
    size_bytes: i64,
    reason: &str,
) {
    let key = path.display().to_string().to_ascii_lowercase();
    let now = now_unix_secs();
    let _ = con.execute(
        "INSERT OR REPLACE INTO wof_skip_cache(path_key, mtime_ns, size_bytes, reason, checked_epoch)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![key, mtime_ns, size_bytes, reason, now],
    );
}

/// Batch-record skipped WOF paths inside a single SQLite transaction.
pub fn record_wof_skips_batch(con: &mut Connection, entries: &[(&Path, i64, i64, &str)]) {
    if entries.is_empty() {
        return;
    }
    let now = now_unix_secs();
    let Ok(tx) = con.unchecked_transaction() else {
        for &(path, mt, sz, reason) in entries {
            record_wof_skip(con, path, mt, sz, reason);
        }
        return;
    };
    if let Ok(mut stmt) = tx.prepare_cached(
        "INSERT OR REPLACE INTO wof_skip_cache(path_key, mtime_ns, size_bytes, reason, checked_epoch)
         VALUES (?1, ?2, ?3, ?4, ?5)",
    ) {
        for &(path, mt, sz, reason) in entries {
            let key = path.display().to_string().to_ascii_lowercase();
            let _ = stmt.execute(params![key, mt, sz, reason, now]);
        }
    }
    let _ = tx.commit();
}

/// True when `path` was previously recorded as skipped at the exact same `(mtime_ns, size_bytes)`.
#[must_use]
pub fn is_wof_skip_cached(con: &Connection, path: &Path, mtime_ns: i64, size_bytes: i64) -> bool {
    let key = path.display().to_string().to_ascii_lowercase();
    con.query_row(
        "SELECT 1 FROM wof_skip_cache WHERE path_key = ?1 AND mtime_ns = ?2 AND size_bytes = ?3 LIMIT 1",
        params![key, mtime_ns, size_bytes],
        |_r| Ok(()),
    )
    .is_ok()
}

/// Upsert collected `SessionIndexRow` items into `agent_sessions` cleanly while preserving existing `sealed` archive links.
pub fn upsert_session_catalog_rows(
    con: &mut Connection,
    rows: &[SessionIndexRow],
    extra_meta: &BTreeMap<(String, String), (String, String)>,
) -> Result<usize> {
    let now = now_unix_secs();
    let tx = con.transaction()?;
    let mut written = 0usize;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO agent_sessions(
                agent, session_id, role, parent_id, archived, pinned, hot,
                age_days, last_modified_ts, workspace, title, steps, requests,
                logical_mb, physical_mb, exec_meta_mb, in_tokens, out_tokens, cache_tokens,
                signal_score, kind_hint, gateway_matched, gateway_distilled,
                source_path, wof_algo, distilled_path, updated_epoch
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                ?8, ?9, ?10, ?11, ?12, ?13,
                ?14, ?15, ?16, ?17, ?18, ?19,
                ?20, ?21, ?22, ?23,
                ?24, ?25, ?26, ?27
            )
            ON CONFLICT(agent, session_id) DO UPDATE SET
                role=excluded.role,
                parent_id=excluded.parent_id,
                archived=excluded.archived,
                pinned=excluded.pinned,
                hot=excluded.hot,
                age_days=excluded.age_days,
                last_modified_ts=excluded.last_modified_ts,
                workspace=CASE WHEN excluded.workspace != '' THEN excluded.workspace ELSE agent_sessions.workspace END,
                title=CASE WHEN excluded.title != '' THEN excluded.title ELSE agent_sessions.title END,
                steps=MAX(agent_sessions.steps, excluded.steps),
                requests=MAX(agent_sessions.requests, excluded.requests),
                logical_mb=excluded.logical_mb,
                physical_mb=excluded.physical_mb,
                exec_meta_mb=excluded.exec_meta_mb,
                in_tokens=MAX(agent_sessions.in_tokens, excluded.in_tokens),
                out_tokens=MAX(agent_sessions.out_tokens, excluded.out_tokens),
                cache_tokens=MAX(agent_sessions.cache_tokens, excluded.cache_tokens),
                signal_score=MAX(agent_sessions.signal_score, excluded.signal_score),
                kind_hint=CASE WHEN excluded.kind_hint != '' THEN excluded.kind_hint ELSE agent_sessions.kind_hint END,
                gateway_matched=MAX(agent_sessions.gateway_matched, excluded.gateway_matched),
                gateway_distilled=MAX(agent_sessions.gateway_distilled, excluded.gateway_distilled),
                source_path=CASE WHEN excluded.source_path != '' THEN excluded.source_path ELSE agent_sessions.source_path END,
                wof_algo=CASE WHEN excluded.wof_algo != '' THEN excluded.wof_algo ELSE agent_sessions.wof_algo END,
                distilled_path=CASE WHEN excluded.distilled_path != '' THEN excluded.distilled_path ELSE agent_sessions.distilled_path END,
                updated_epoch=excluded.updated_epoch",
        )?;
        for r in rows {
            let (src_path, wof_algo) = extra_meta
                .get(&(r.agent.clone(), r.id.clone()))
                .cloned()
                .unwrap_or_default();
            let _ = stmt.execute(params![
                r.agent,
                r.id,
                r.role,
                r.parent_id,
                i32::from(r.archived),
                i32::from(r.pinned),
                i32::from(r.hot),
                r.age_days,
                r.last_modified_ts,
                r.workspace,
                r.title,
                r.steps as i64,
                r.requests,
                r.logical_mb,
                r.physical_mb,
                r.exec_meta_mb,
                r.in_tokens,
                r.out_tokens,
                r.cache_tokens,
                i64::from(r.signal_score),
                r.kind_hint,
                i32::from(r.magpie_gob),
                i32::from(r.magpie_distilled),
                src_path,
                wof_algo,
                r.distilled_path,
                now,
            ]);
            written += 1;
        }
    }
    tx.commit()?;
    Ok(written)
}

/// Upsert a single distilled `DistilledDigest` into `session_capsules_fts`.
pub fn upsert_digest_fts(con: &Connection, digest: &DistilledDigest) -> Result<()> {
    upsert_digest_fts_stmt(con, digest)
}

fn upsert_digest_fts_stmt(con: &Connection, digest: &DistilledDigest) -> Result<()> {
    let mut headings_parts = digest.headings.clone();
    if let Some(ref sm) = digest.subagent_meta {
        if !sm.role_label.is_empty() {
            headings_parts.push(sm.role_label.clone());
        }
        if !sm.type_name.is_empty() {
            headings_parts.push(sm.type_name.clone());
        }
    }
    let headings = headings_parts.join(" | ");
    let mut fp_parts = digest.file_paths.clone();
    let mut conc_parts = digest.conclusions.clone();
    for ch in &digest.subagent_rollups {
        fp_parts.extend(ch.file_paths.iter().take(8).cloned());
        if !ch.role_label.is_empty() || !ch.conclusions.is_empty() {
            conc_parts.push(format!(
                "[subagent {} ({})] {}",
                ch.session_id,
                ch.role_label,
                ch.conclusions.join(" | ")
            ));
        }
    }
    let file_paths = fp_parts.join(" ");
    let symbols = digest.symbols.join(" ");
    let commands = digest.commands.join(" | ");
    let conclusions = conc_parts.join("\n");
    let user_head = digest.user_head.join("\n");
    let body_compact: String = digest
        .dialogue
        .iter()
        .filter_map(|t| t.text.as_deref())
        .collect::<Vec<_>>()
        .join("\n");

    let mut del_stmt = con
        .prepare_cached("DELETE FROM session_capsules_fts WHERE agent = ?1 AND session_id = ?2")?;
    del_stmt.execute(params![digest.agent, digest.id])?;
    let mut ins_stmt = con.prepare_cached(
        "INSERT INTO session_capsules_fts(
            agent, session_id, workspace, title, headings,
            file_paths, symbols, commands, conclusions, user_head, body_compact
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?;
    ins_stmt.execute(params![
        digest.agent,
        digest.id,
        digest.workspace,
        digest.title,
        headings,
        file_paths,
        symbols,
        commands,
        conclusions,
        user_head,
        body_compact,
    ])?;
    Ok(())
}

/// Batch upsert multiple distilled digests into `session_capsules_fts` in one WAL transaction.
pub fn upsert_digests_fts_batch(
    con: &mut Connection,
    digests: &[DistilledDigest],
) -> Result<usize> {
    if digests.is_empty() {
        return Ok(0);
    }
    let tx = con.transaction()?;
    let mut indexed = 0usize;
    for dig in digests {
        if upsert_digest_fts_stmt(&tx, dig).is_ok() {
            indexed += 1;
        }
    }
    tx.commit()?;
    Ok(indexed)
}

/// Incrementally backfill existing distilled `.json.gz` capsules missing from `session_capsules_fts`.
pub fn backfill_missing_fts_from_distilled(
    con: &mut Connection,
    max_per_run: usize,
) -> Result<usize> {
    let cap = max_per_run.clamp(1, 2048) as i64;
    let mut candidates: Vec<(String, String, String)> = Vec::new();
    {
        let mut stmt = con.prepare(
            "SELECT s.agent, s.session_id, s.distilled_path
             FROM agent_sessions s
             WHERE s.distilled_path != ''
               AND NOT EXISTS (
                   SELECT 1 FROM session_capsules_fts f
                   WHERE f.agent = s.agent AND f.session_id = s.session_id
               )
             ORDER BY s.last_modified_ts DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map([cap], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for r in rows.flatten() {
            candidates.push(r);
        }
    }
    if candidates.is_empty() {
        return Ok(0);
    }
    let mut digests = Vec::with_capacity(candidates.len());
    for (agent, sid, dpath) in candidates {
        let p = Path::new(&dpath);
        if !p.is_file() {
            continue;
        }
        if let Ok(mut dig) = read_distilled_gz(p) {
            if dig.agent.is_empty() {
                dig.agent = agent;
            }
            if dig.id.is_empty() {
                dig.id = sid;
            }
            digests.push(dig);
        }
    }
    upsert_digests_fts_batch(con, &digests)
}

/// Return `(distilled_sessions, fts_indexed_sessions)` coverage counts from `sessions-catalog.sqlite`.
pub fn fts_coverage_stats(con: &Connection) -> Result<(usize, usize)> {
    let distilled_cnt: i64 = con
        .query_row(
            "SELECT COUNT(*) FROM agent_sessions WHERE distilled_path != ''",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let fts_cnt: i64 = con
        .query_row("SELECT COUNT(*) FROM session_capsules_fts", [], |r| {
            r.get(0)
        })
        .unwrap_or(0);
    Ok((distilled_cnt.max(0) as usize, fts_cnt.max(0) as usize))
}

/// Mark a batch of reclaimed sessions cleanly in `agent_sessions.archive_state`.
pub fn mark_sessions_reclaimed(
    con: &mut Connection,
    entries: &[(String, String)],
    archive_state: &str,
) -> Result<usize> {
    if entries.is_empty() {
        return Ok(0);
    }
    let now = now_unix_secs();
    let tx = con.transaction()?;
    let mut updated = 0usize;
    {
        let mut stmt = tx.prepare_cached(
            "UPDATE agent_sessions
             SET archive_state = ?1, updated_epoch = ?2
             WHERE LOWER(agent) = LOWER(?3) AND LOWER(session_id) = LOWER(?4)",
        )?;
        for (ag, sid) in entries {
            if let Ok(n) = stmt.execute(params![archive_state, now, ag, sid]) {
                updated += n;
            }
        }
    }
    tx.commit()?;
    Ok(updated)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubagentCatalogSummaryRow {
    pub agent: String,
    pub session_id: String,
    pub title: String,
    pub parent_id: String,
    pub pinned: bool,
    pub hot: bool,
    pub signal_score: i64,
    pub age_days: f64,
    pub physical_mb: f64,
    pub distilled: bool,
    pub archive_state: String,
}

/// Query recent child SubAgent sessions from `agent_sessions` safely.
pub fn query_recent_subagent_sessions(
    con: &Connection,
    agent_filter: Option<&str>,
    limit: usize,
) -> Result<Vec<SubagentCatalogSummaryRow>> {
    let cap = limit.clamp(1, 200) as i64;
    let sql = "SELECT agent, session_id, title, parent_id, pinned, hot, signal_score, age_days, physical_mb, distilled_path, archive_state
         FROM agent_sessions
         WHERE role = 'subagent'
           AND (?1 IS NULL OR LOWER(agent) = LOWER(?1))
         ORDER BY last_modified_ts DESC
         LIMIT ?2";
    let mut stmt = con.prepare(sql)?;
    let ag = agent_filter.map(str::trim).filter(|s| !s.is_empty());
    let rows = stmt.query_map(params![ag, cap], |r| {
        Ok(SubagentCatalogSummaryRow {
            agent: r.get(0)?,
            session_id: r.get(1)?,
            title: r.get(2)?,
            parent_id: r.get(3)?,
            pinned: r.get::<_, i64>(4)? != 0,
            hot: r.get::<_, i64>(5)? != 0,
            signal_score: r.get(6)?,
            age_days: r.get(7)?,
            physical_mb: r.get(8)?,
            distilled: !r.get::<_, String>(9)?.is_empty(),
            archive_state: r.get(10)?,
        })
    })?;
    Ok(rows.flatten().collect())
}

/// Build an FTS5 MATCH string safely from freeform user query words (quotes tokens to prevent syntax injection).
#[must_use]
pub fn sanitize_fts5_query(raw: &str) -> String {
    let tokens: Vec<String> = raw
        .split_whitespace()
        .map(|w| w.trim_matches('"').trim())
        .filter(|w| !w.is_empty())
        .take(12)
        .map(|w| format!("\"{}\"", w.replace('"', "")))
        .collect();
    tokens.join(" AND ")
}

/// Full-text search across distilled sessions (active, WOF-compressed, quarantined, or Level 4 sealed).
pub fn search_sessions_fts(
    con: &Connection,
    query: &str,
    agent_filter: Option<&str>,
    limit: usize,
) -> Result<Vec<SessionSearchHit>> {
    let safe_q = sanitize_fts5_query(query);
    if safe_q.is_empty() {
        return Ok(Vec::new());
    }
    let lim = limit.clamp(1, 200) as i64;
    let mut hits = Vec::new();
    let sql = "SELECT
            f.agent,
            f.session_id,
            COALESCE(NULLIF(s.workspace, ''), f.workspace),
            COALESCE(NULLIF(s.title, ''), f.title),
            COALESCE(s.archive_state, 'active'),
            COALESCE(s.archive_id, ''),
            COALESCE(s.signal_score, 0),
            COALESCE(s.logical_mb, 0.0),
            COALESCE(s.physical_mb, 0.0),
            snippet(session_capsules_fts, -1, '[', ']', ' ... ', 24),
            COALESCE(s.distilled_path, '')
        FROM session_capsules_fts f
        LEFT JOIN agent_sessions s
          ON s.agent = f.agent AND s.session_id = f.session_id
        WHERE session_capsules_fts MATCH ?1
          AND (?2 = '' OR LOWER(f.agent) = LOWER(?2))
        ORDER BY bm25(session_capsules_fts)
        LIMIT ?3";
    let mut stmt = con.prepare(sql)?;
    let ag = agent_filter.unwrap_or("");
    let rows = stmt.query_map(params![safe_q, ag, lim], |r| {
        Ok(SessionSearchHit {
            agent: r.get(0)?,
            session_id: r.get(1)?,
            workspace: r.get(2)?,
            title: r.get(3)?,
            archive_state: r.get(4)?,
            archive_id: r.get(5)?,
            signal_score: r.get::<_, i64>(6)?.max(0) as u32,
            logical_mb: r.get(7)?,
            physical_mb: r.get(8)?,
            snippet: r.get::<_, Option<String>>(9)?.unwrap_or_default(),
            distilled_path: r.get(10)?,
        })
    })?;
    for row in rows.flatten() {
        hits.push(row);
    }
    Ok(hits)
}

/// List cold archives recorded in `sessions-catalog.sqlite`.
pub fn list_cold_archives(con: &Connection, limit: usize) -> Result<Vec<ColdArchiveRecord>> {
    let lim = limit.clamp(1, 500) as i64;
    let mut stmt = con.prepare(
        "SELECT archive_id, agent, session_id, pack_path, file_count,
                raw_bytes, packed_bytes, dedup_saved_bytes, created_utc, restored_utc, state
         FROM cold_archives
         ORDER BY created_utc DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map([lim], |r| {
        Ok(ColdArchiveRecord {
            archive_id: r.get(0)?,
            agent: r.get(1)?,
            session_id: r.get(2)?,
            pack_path: r.get(3)?,
            file_count: r.get::<_, i64>(4)?.max(0) as usize,
            raw_bytes: r.get::<_, i64>(5)?.max(0) as u64,
            packed_bytes: r.get::<_, i64>(6)?.max(0) as u64,
            dedup_saved_bytes: r.get::<_, i64>(7)?.max(0) as u64,
            created_utc: r.get(8)?,
            restored_utc: r.get(9)?,
            state: r.get(10)?,
        })
    })?;
    Ok(rows.flatten().collect())
}

/// Export open normalized Session IR (`sessions-ir.jsonl`) for Magpie / DuckDB / downstream gateways.
pub fn export_normalized_ir_jsonl(con: &Connection, dest: &Path) -> Result<usize> {
    let mut stmt = con.prepare(
        "SELECT agent, session_id, role, parent_id, workspace, title, last_modified_ts,
                steps, requests, logical_mb, physical_mb, in_tokens, out_tokens, cache_tokens,
                signal_score, kind_hint, gateway_matched, gateway_distilled, archive_state,
                archive_id, wof_algo, source_path, distilled_path
         FROM v_normalized_sessions
         ORDER BY last_modified_ts DESC",
    )?;
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|source| MaintError::IoPath {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }
    let tmp = dest.with_extension("jsonl.tmp");
    let file = std::fs::File::create(&tmp).map_err(|source| MaintError::IoPath {
        path: tmp.clone(),
        source,
    })?;
    let mut writer =
        BufWriter::with_capacity(maint_core::config::catalog::DEFAULT_IO_BUF_BYTES, file);
    let mut count = 0usize;
    let rows = stmt.query_map([], |r| {
        Ok(NormalizedSessionIrRow {
            schema_version: SESSIONS_CATALOG_SCHEMA_VERSION,
            agent: r.get(0)?,
            session_id: r.get(1)?,
            role: r.get(2)?,
            parent_id: r.get(3)?,
            workspace: r.get(4)?,
            title: r.get(5)?,
            last_modified_ts: r.get(6)?,
            steps: r.get::<_, i64>(7)?.max(0) as usize,
            requests: r.get(8)?,
            logical_mb: r.get(9)?,
            physical_mb: r.get(10)?,
            in_tokens: r.get(11)?,
            out_tokens: r.get(12)?,
            cache_tokens: r.get(13)?,
            signal_score: r.get::<_, i64>(14)?.max(0) as u32,
            kind_hint: r.get(15)?,
            gateway_matched: r.get::<_, i64>(16)? != 0,
            gateway_distilled: r.get::<_, i64>(17)? != 0,
            archive_state: r.get(18)?,
            archive_id: r.get(19)?,
            wof_algo: r.get(20)?,
            source_path: r.get(21)?,
            distilled_path: r.get(22)?,
        })
    })?;
    for row in rows.flatten() {
        if serde_json::to_writer(&mut writer, &row).is_ok() && writer.write_all(b"\n").is_ok() {
            count += 1;
        }
    }
    writer.flush().map_err(|source| MaintError::IoPath {
        path: tmp.clone(),
        source,
    })?;
    drop(writer);
    std::fs::rename(&tmp, dest).map_err(|source| MaintError::IoPath {
        path: dest.to_path_buf(),
        source,
    })?;
    Ok(count)
}

#[derive(Debug, Clone)]
pub struct ColdSessionCandidateRow {
    pub agent: String,
    pub session_id: String,
    pub source_path: String,
    pub logical_mb: f64,
    pub last_modified_ts: String,
}

/// Query top active session files from `agent_sessions` for cold-seal planning.
pub fn list_active_cold_candidates(
    con: &Connection,
    limit: usize,
) -> Result<Vec<ColdSessionCandidateRow>> {
    let lim = limit.clamp(1, 200) as i64;
    let mut stmt = con.prepare(
        "SELECT agent, session_id, source_path, logical_mb, last_modified_ts
         FROM agent_sessions
         WHERE archive_state = 'active' AND source_path != ''
         ORDER BY logical_mb DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map([lim], |r| {
        let last_modified_ts = match r.get_ref(4)? {
            rusqlite::types::ValueRef::Real(v) => format!("{v:.0}"),
            rusqlite::types::ValueRef::Integer(v) => v.to_string(),
            rusqlite::types::ValueRef::Text(bytes) => String::from_utf8_lossy(bytes).into_owned(),
            rusqlite::types::ValueRef::Null | rusqlite::types::ValueRef::Blob(_) => "0".to_owned(),
        };
        Ok(ColdSessionCandidateRow {
            agent: r.get(0)?,
            session_id: r.get(1)?,
            source_path: r.get(2)?,
            logical_mb: r.get(3)?,
            last_modified_ts,
        })
    })?;
    Ok(rows.flatten().collect())
}

/// Resolve existing on-disk source paths for a session recorded in `agent_sessions`.
pub fn resolve_session_source_paths(
    con: &Connection,
    session_id: &str,
    agent_filter: Option<&str>,
) -> Result<(String, Vec<std::path::PathBuf>)> {
    let mut stmt = con.prepare(
        "SELECT agent, source_path FROM agent_sessions
         WHERE LOWER(session_id) = LOWER(?1)
           AND (?2 = '' OR LOWER(agent) = LOWER(?2))
           AND source_path != ''
         LIMIT 8",
    )?;
    let ag_param = agent_filter.unwrap_or("");
    let mut resolved_agent = agent_filter.unwrap_or("unknown").to_owned();
    let mut paths = Vec::new();
    let rows = stmt.query_map(params![session_id, ag_param], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    for (ag, sp) in rows.flatten() {
        if !ag.is_empty() {
            resolved_agent = ag;
        }
        let p = std::path::PathBuf::from(sp);
        if p.exists() {
            paths.push(p);
        }
    }
    Ok((resolved_agent, paths))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::DistilledTokens;
    use tempfile::tempdir;

    #[test]
    fn catalog_runs_lru_fts5_and_exports_ir() {
        let Ok(td) = tempdir() else { return };
        let out = td.path();
        let Ok(mut con) = open_sessions_catalog(out) else {
            return;
        };
        let mut seed_cache = FastHashMap::default();
        for k in ["k1", "k2", "k3"] {
            seed_cache.insert(
                k.to_owned(),
                DbCacheEntry::Distill(DistillCacheEntry {
                    ver: 3,
                    eff_ts: 0.0,
                    signal_score: 0,
                    kind_hint: String::new(),
                    workspace: String::new(),
                    is_sub: None,
                    parent_id: None,
                    subagent_meta: None,
                    steps: None,
                    title: None,
                }),
            );
        }
        assert!(save_parse_cache_lru(&mut con, &seed_cache, 600).is_ok());
        let Ok(mut cache) = load_parse_cache_lru(&con, 100) else {
            return;
        };
        assert_eq!(cache.len(), 3);
        cache.insert(
            "k4".to_owned(),
            DbCacheEntry::Distill(DistillCacheEntry {
                ver: 3,
                eff_ts: 0.0,
                signal_score: 0,
                kind_hint: String::new(),
                workspace: String::new(),
                is_sub: None,
                parent_id: None,
                subagent_meta: None,
                steps: None,
                title: None,
            }),
        );
        assert!(save_parse_cache_lru(&mut con, &cache, 600).is_ok());

        let row = SessionIndexRow {
            agent: "codex".to_owned(),
            id: "sess-fts-01".to_owned(),
            role: "root".to_owned(),
            workspace: r"R:\CODE\demo".to_owned(),
            title: "Fix NTFS WOF WAL thrashing bug".to_owned(),
            logical_mb: 12.5,
            physical_mb: 4.2,
            signal_score: 92,
            ..Default::default()
        };
        let mut extra = BTreeMap::new();
        extra.insert(
            ("codex".to_owned(), "sess-fts-01".to_owned()),
            (
                r"C:\Users\u\.codex\sessions\s.jsonl".to_owned(),
                "Lzx".to_owned(),
            ),
        );
        assert_eq!(
            upsert_session_catalog_rows(&mut con, &[row], &extra).ok(),
            Some(1)
        );
        let digest = DistilledDigest {
            schema: 3,
            agent: "codex".to_owned(),
            id: "sess-fts-01".to_owned(),
            role: "root".to_owned(),
            parent_id: String::new(),
            workspace: r"R:\CODE\demo".to_owned(),
            title: "Fix NTFS WOF WAL thrashing bug".to_owned(),
            last_modified_ts: 1_764_800_000.0,
            step_count: 10,
            transcript_lines: 20,
            requests: 5,
            models: vec![],
            tokens: DistilledTokens {
                in_tok: 1000,
                out_tok: 200,
                cache: 500,
            },
            top_tools: BTreeMap::new(),
            headings: vec!["WAL guard".to_owned()],
            file_paths: vec!["crates/maint-win32/src/wof.rs".to_owned()],
            symbols: vec!["sqlite_has_active_sidecar".to_owned()],
            commands: vec!["cargo test".to_owned()],
            kind_hint: "bugfix".to_owned(),
            signal_score: 92,
            user_head: vec!["Stop WOF from locking active WAL DBs".to_owned()],
            conclusions: vec!["Added FSCTL_GET_EXTERNAL_BACKING and WAL guard".to_owned()],
            dialogue: vec![],
            errors_count: 0,
            errors_sample: vec![],
            ..Default::default()
        };
        assert!(upsert_digest_fts(&con, &digest).is_ok());

        let hits =
            search_sessions_fts(&con, "sqlite_has_active_sidecar", None, 10).unwrap_or_default();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].session_id, "sess-fts-01");
        assert_eq!(hits[0].workspace, r"R:\CODE\demo");

        let ir_path = maint_core::config::OutPaths::new(out).sessions_ir_jsonl();
        assert_eq!(export_normalized_ir_jsonl(&con, &ir_path).ok(), Some(1));
        assert!(ir_path.is_file());

        // Regression test: `last_modified_ts` stored as SQLite REAL must deserialize cleanly.
        let ro_res = open_sessions_catalog_readonly(out);
        assert!(ro_res.is_ok());
        if let Ok(ro_con) = ro_res {
            let cold = list_active_cold_candidates(&ro_con, 10).unwrap_or_default();
            assert_eq!(cold.len(), 1);
            assert_eq!(cold[0].session_id, "sess-fts-01");
            assert!(cold[0].last_modified_ts.parse::<f64>().is_ok());

            // Regression test: WOF skip cache matches exact (mtime_ns, size_bytes).
            let dummy = out.join("high-entropy.bin");
            record_wof_skip(&con, &dummy, 123_456, 8192, "not_beneficial");
            assert!(is_wof_skip_cached(&ro_con, &dummy, 123_456, 8192));
            assert!(!is_wof_skip_cached(&ro_con, &dummy, 123_457, 8192));
        }
    }

    #[test]
    fn backfill_missing_fts_indexes_historical_distilled_gz_and_marks_reclaimed() {
        let Ok(td) = tempdir() else { return };
        let out = td.path();
        let Ok(mut con) = open_sessions_catalog(out) else {
            return;
        };
        let bf_gz = out
            .join("distilled")
            .join("claude")
            .join("backfill-01.json.gz");
        let bf_dig = DistilledDigest {
            schema: 3,
            agent: "claude".to_owned(),
            id: "backfill-01".to_owned(),
            role: "subagent".to_owned(),
            parent_id: "root-01".to_owned(),
            workspace: r"R:\CODE\demo".to_owned(),
            title: "SubAgent orphan cleanup verification".to_owned(),
            conclusions: vec!["Verified unique marker SUBAGENT_BACKFILL_TOKEN_99".to_owned()],
            ..Default::default()
        };
        assert!(crate::core::write_distilled_gz(&bf_dig, &bf_gz).is_ok());
        let bf_row = SessionIndexRow {
            agent: "claude".to_owned(),
            id: "backfill-01".to_owned(),
            role: "subagent".to_owned(),
            parent_id: "root-01".to_owned(),
            distilled_path: bf_gz.display().to_string(),
            ..Default::default()
        };
        let extra = BTreeMap::new();
        assert_eq!(
            upsert_session_catalog_rows(&mut con, &[bf_row], &extra).ok(),
            Some(1)
        );
        assert_eq!(fts_coverage_stats(&con).ok(), Some((1, 0)));
        assert_eq!(
            backfill_missing_fts_from_distilled(&mut con, 32).ok(),
            Some(1)
        );
        assert_eq!(fts_coverage_stats(&con).ok(), Some((1, 1)));
        let bf_hits =
            search_sessions_fts(&con, "SUBAGENT_BACKFILL_TOKEN_99", None, 10).unwrap_or_default();
        assert_eq!(bf_hits.len(), 1);
        assert_eq!(bf_hits[0].session_id, "backfill-01");
        assert_eq!(
            mark_sessions_reclaimed(
                &mut con,
                &[("claude".to_owned(), "backfill-01".to_owned())],
                "reclaimed"
            )
            .ok(),
            Some(1)
        );
    }
}
