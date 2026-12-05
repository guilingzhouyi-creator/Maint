//! SQLite WAL DDL and schema definitions for unified AI session catalog, FTS5 search,
//! LRU incremental parse cache, WOF skip ledger, and sealed cold archive manifests.

use maint_core::config::catalog::OutPaths;
use maint_core::error::Result;
use rusqlite::Connection;
use std::path::Path;
use std::time::Duration;

pub const SESSIONS_CATALOG_SCHEMA_VERSION: u32 = 1;

const DDL_SQL: &str = r#"
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA temp_store=MEMORY;

CREATE TABLE IF NOT EXISTS catalog_meta (
    k TEXT PRIMARY KEY,
    v TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_sessions (
    agent TEXT NOT NULL,
    session_id TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'root',
    parent_id TEXT NOT NULL DEFAULT '',
    archived INTEGER NOT NULL DEFAULT 0,
    pinned INTEGER NOT NULL DEFAULT 0,
    hot INTEGER NOT NULL DEFAULT 0,
    age_days REAL NOT NULL DEFAULT 0.0,
    last_modified_ts REAL NOT NULL DEFAULT 0.0,
    workspace TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    steps INTEGER NOT NULL DEFAULT 0,
    requests INTEGER NOT NULL DEFAULT 0,
    logical_mb REAL NOT NULL DEFAULT 0.0,
    physical_mb REAL NOT NULL DEFAULT 0.0,
    exec_meta_mb REAL NOT NULL DEFAULT 0.0,
    in_tokens INTEGER NOT NULL DEFAULT 0,
    out_tokens INTEGER NOT NULL DEFAULT 0,
    cache_tokens INTEGER NOT NULL DEFAULT 0,
    signal_score INTEGER NOT NULL DEFAULT 0,
    kind_hint TEXT NOT NULL DEFAULT '',
    gateway_matched INTEGER NOT NULL DEFAULT 0,
    gateway_distilled INTEGER NOT NULL DEFAULT 0,
    source_path TEXT NOT NULL DEFAULT '',
    archive_state TEXT NOT NULL DEFAULT 'active',
    archive_id TEXT NOT NULL DEFAULT '',
    wof_algo TEXT NOT NULL DEFAULT '',
    distilled_path TEXT NOT NULL DEFAULT '',
    updated_epoch REAL NOT NULL DEFAULT 0.0,
    PRIMARY KEY (agent, session_id)
);

CREATE INDEX IF NOT EXISTS idx_agent_sessions_ws ON agent_sessions(workspace);
CREATE INDEX IF NOT EXISTS idx_agent_sessions_ts ON agent_sessions(last_modified_ts DESC);
CREATE INDEX IF NOT EXISTS idx_agent_sessions_state ON agent_sessions(archive_state);

CREATE VIEW IF NOT EXISTS v_normalized_sessions AS
SELECT
    agent,
    session_id,
    role,
    parent_id,
    archived,
    pinned,
    hot,
    age_days,
    last_modified_ts,
    workspace,
    title,
    steps,
    requests,
    logical_mb,
    physical_mb,
    in_tokens,
    out_tokens,
    cache_tokens,
    signal_score,
    kind_hint,
    gateway_matched,
    gateway_distilled,
    archive_state,
    archive_id,
    wof_algo,
    source_path,
    distilled_path
FROM agent_sessions;

CREATE TABLE IF NOT EXISTS session_parse_cache (
    cache_key TEXT PRIMARY KEY,
    mtime_ns INTEGER NOT NULL DEFAULT 0,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    byte_offset INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL,
    last_access_epoch REAL NOT NULL DEFAULT 0.0
);

CREATE INDEX IF NOT EXISTS idx_parse_cache_lru ON session_parse_cache(last_access_epoch ASC);

CREATE TABLE IF NOT EXISTS wof_skip_cache (
    path_key TEXT PRIMARY KEY,
    mtime_ns INTEGER NOT NULL DEFAULT 0,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    reason TEXT NOT NULL DEFAULT '',
    checked_epoch REAL NOT NULL DEFAULT 0.0
);

CREATE TABLE IF NOT EXISTS cold_archives (
    archive_id TEXT PRIMARY KEY,
    agent TEXT NOT NULL,
    session_id TEXT NOT NULL,
    pack_path TEXT NOT NULL,
    manifest_json TEXT NOT NULL,
    file_count INTEGER NOT NULL DEFAULT 0,
    raw_bytes INTEGER NOT NULL DEFAULT 0,
    packed_bytes INTEGER NOT NULL DEFAULT 0,
    dedup_saved_bytes INTEGER NOT NULL DEFAULT 0,
    created_utc TEXT NOT NULL,
    restored_utc TEXT,
    state TEXT NOT NULL DEFAULT 'sealed'
);

CREATE INDEX IF NOT EXISTS idx_cold_archives_agent ON cold_archives(agent, session_id);
"#;

const FTS5_DDL_SQL: &str = r#"
CREATE VIRTUAL TABLE IF NOT EXISTS session_capsules_fts USING fts5(
    agent,
    session_id,
    workspace,
    title,
    headings,
    file_paths,
    symbols,
    commands,
    conclusions,
    user_head,
    body_compact,
    tokenize='unicode61'
);
"#;

/// Canonical path to `<out_dir>/analytics/sessions/sessions-catalog.sqlite`.
#[must_use]
pub fn sessions_catalog_db_path(out_dir: &Path) -> std::path::PathBuf {
    OutPaths::new(out_dir).sessions_catalog_sqlite()
}

/// Open existing `<out_dir>/analytics/sessions/sessions-catalog.sqlite` read-only without taking a write lock,
/// falling back to `open_sessions_catalog` only if the DB file does not exist yet.
pub fn open_sessions_catalog_readonly(out_dir: &Path) -> Result<Connection> {
    let db_path = sessions_catalog_db_path(out_dir);
    if !db_path.is_file() {
        return open_sessions_catalog(out_dir);
    }
    let flags =
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let con = Connection::open_with_flags(&db_path, flags)?;
    con.busy_timeout(Duration::from_millis(3000))?;
    Ok(con)
}

/// Open (or initialize) `<out_dir>/analytics/sessions/sessions-catalog.sqlite` with WAL + FTS5 schema.
pub fn open_sessions_catalog(out_dir: &Path) -> Result<Connection> {
    let db_path = sessions_catalog_db_path(out_dir);
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let con = Connection::open(&db_path)?;
    con.busy_timeout(Duration::from_millis(5000))?;
    con.execute_batch(DDL_SQL)?;
    let _ = con.execute_batch(FTS5_DDL_SQL);
    let schema_ver: Option<String> = con
        .query_row(
            "SELECT v FROM catalog_meta WHERE k = 'schema_version'",
            [],
            |r| r.get(0),
        )
        .ok();
    let expected = SESSIONS_CATALOG_SCHEMA_VERSION.to_string();
    if schema_ver.as_deref() != Some(expected.as_str()) {
        let _ = con.execute(
            "INSERT OR REPLACE INTO catalog_meta(k, v) VALUES ('schema_version', ?1)",
            [expected],
        );
    }
    Ok(con)
}
