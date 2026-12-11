use maint_core::error::Result;
use maint_core::math::round_n;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct SqliteMaintOpts {
    pub db_path: PathBuf,
    pub min_freelist_pct: f64,
    pub min_wal_bytes: u64,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqliteMaintReport {
    pub path: String,
    #[serde(rename = "beforeBytes")]
    pub before_bytes: u64,
    #[serde(rename = "afterBytes")]
    pub after_bytes: u64,
    #[serde(rename = "reclaimedBytes")]
    pub reclaimed_bytes: u64,
    #[serde(rename = "walBytes")]
    pub wal_bytes: u64,
    #[serde(rename = "beforeFreelistPct")]
    pub before_freelist_pct: f64,
    #[serde(rename = "afterFreelistPct")]
    pub after_freelist_pct: f64,
    pub vacuumed: bool,
    #[serde(rename = "skippedReason")]
    pub skipped_reason: Option<String>,
}

fn read_db_metrics(con: &Connection, db_path: &Path) -> Result<(u64, u64, f64)> {
    let page_count: i64 = con
        .query_row("PRAGMA page_count;", [], |r| r.get(0))
        .unwrap_or(0);
    let freelist_count: i64 = con
        .query_row("PRAGMA freelist_count;", [], |r| r.get(0))
        .unwrap_or(0);
    let page_size: i64 = con
        .query_row("PRAGMA page_size;", [], |r| r.get(0))
        .unwrap_or(4096);
    let file_bytes = db_path
        .metadata()
        .map(|m| m.len())
        .unwrap_or_else(|_| (page_count.max(0) * page_size.max(0)) as u64);
    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    let wal_bytes = wal_path.metadata().map(|m| m.len()).unwrap_or(0);
    let pct = if page_count > 0 {
        round_n(
            (freelist_count.max(0) as f64 * 100.0) / page_count as f64,
            2,
        )
    } else {
        0.0
    };
    Ok((file_bytes, wal_bytes, pct))
}

/// Inspect SQLite freelist/WAL bloat (`OnyX` discipline) and run safe checkpoint + `VACUUM` only when unlocked and fragmented. // typos:ignore
pub fn inspect_and_vacuum_sqlite(opts: &SqliteMaintOpts) -> Result<SqliteMaintReport> {
    if !opts.db_path.is_file() {
        return Ok(SqliteMaintReport {
            path: opts.db_path.display().to_string(),
            before_bytes: 0,
            after_bytes: 0,
            reclaimed_bytes: 0,
            wal_bytes: 0,
            before_freelist_pct: 0.0,
            after_freelist_pct: 0.0,
            vacuumed: false,
            skipped_reason: Some("missing".to_owned()),
        });
    }
    if maint_core::kernel_probe_port().is_file_locked(&opts.db_path) {
        let sz = opts.db_path.metadata().map(|m| m.len()).unwrap_or(0);
        return Ok(SqliteMaintReport {
            path: opts.db_path.display().to_string(),
            before_bytes: sz,
            after_bytes: sz,
            reclaimed_bytes: 0,
            wal_bytes: 0,
            before_freelist_pct: 0.0,
            after_freelist_pct: 0.0,
            vacuumed: false,
            skipped_reason: Some("locked".to_owned()),
        });
    }

    let flags = if opts.dry_run {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    };
    let con = Connection::open_with_flags(&opts.db_path, flags)?;
    let (before_bytes, wal_bytes, before_pct) = read_db_metrics(&con, &opts.db_path)?;
    let needs_vacuum = before_pct >= opts.min_freelist_pct;
    let needs_wal_ckpt = wal_bytes >= opts.min_wal_bytes;

    if opts.dry_run || (!needs_vacuum && !needs_wal_ckpt) {
        return Ok(SqliteMaintReport {
            path: opts.db_path.display().to_string(),
            before_bytes,
            after_bytes: before_bytes,
            reclaimed_bytes: 0,
            wal_bytes,
            before_freelist_pct: before_pct,
            after_freelist_pct: before_pct,
            vacuumed: false,
            skipped_reason: Some(if opts.dry_run {
                "dry_run".to_owned()
            } else {
                "below_threshold".to_owned()
            }),
        });
    }

    let timeout_ms = maint_core::config::catalog::DEFAULT_SQLITE_BUSY_TIMEOUT_MS;
    if needs_vacuum {
        con.execute_batch(&format!(
            "PRAGMA busy_timeout={timeout_ms}; PRAGMA wal_checkpoint(TRUNCATE); VACUUM; PRAGMA wal_checkpoint(TRUNCATE);"
        ))?;
    } else {
        con.execute_batch(&format!(
            "PRAGMA busy_timeout={timeout_ms}; PRAGMA wal_checkpoint(TRUNCATE);"
        ))?;
    }
    let (after_bytes, after_wal_bytes, after_pct) = read_db_metrics(&con, &opts.db_path)?;
    let reclaimed_bytes = before_bytes
        .saturating_add(wal_bytes)
        .saturating_sub(after_bytes.saturating_add(after_wal_bytes));

    Ok(SqliteMaintReport {
        path: opts.db_path.display().to_string(),
        before_bytes,
        after_bytes,
        reclaimed_bytes,
        wal_bytes: after_wal_bytes,
        before_freelist_pct: before_pct,
        after_freelist_pct: after_pct,
        vacuumed: needs_vacuum,
        skipped_reason: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_maint_inspects_fragmentation_and_vacuums_when_approved() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let db_path = td.path().join("ledger.sqlite");
        {
            let con = Connection::open(&db_path);
            assert!(con.is_ok());
            if let Ok(c) = con {
                assert!(c
                    .execute_batch(
                        "PRAGMA journal_mode=WAL; CREATE TABLE items(id INTEGER PRIMARY KEY, body TEXT);"
                    )
                    .is_ok());
                for i in 0..800 {
                    assert!(c
                        .execute(
                            "INSERT INTO items(id, body) VALUES (?1, ?2)",
                            rusqlite::params![i, "x".repeat(512)]
                        )
                        .is_ok());
                }
                assert!(c.execute("DELETE FROM items WHERE id >= 80", []).is_ok());
            }
        }

        let dry = inspect_and_vacuum_sqlite(&SqliteMaintOpts {
            db_path: db_path.clone(),
            min_freelist_pct: 20.0,
            min_wal_bytes: 4 * 1024 * 1024,
            dry_run: true,
        });
        assert!(dry.is_ok());
        if let Ok(d) = dry {
            assert!(!d.vacuumed);
            assert!(
                d.before_freelist_pct >= 20.0,
                "expected high fragmentation, got {}",
                d.before_freelist_pct
            );
        }

        let live = inspect_and_vacuum_sqlite(&SqliteMaintOpts {
            db_path,
            min_freelist_pct: 20.0,
            min_wal_bytes: 4 * 1024 * 1024,
            dry_run: false,
        });
        assert!(live.is_ok(), "vacuum failed: {live:?}");
        if let Ok(l) = live {
            assert!(l.vacuumed);
            assert!(
                l.reclaimed_bytes > 0,
                "expected reclaimed bytes > 0 (before={}, after={}, wal={})",
                l.before_bytes,
                l.after_bytes,
                l.wal_bytes
            );
            assert_eq!(l.after_freelist_pct, 0.0);
        }
    }
}
