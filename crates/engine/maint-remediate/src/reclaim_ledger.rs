//! Mutating reclaim ledger writer (`reclaim-ledger.jsonl` / `gc-ledger.jsonl`).
//!
//! Replaces the mutating append path previously in `maint_observe::gc::ledger_io::write_maint_gc_event`.
//! Uses a bounded incremental tail-dedup index (reverse bounded tail scan + `(len, mtime_ns)` cache)
//! so duplicate checks never linearly scan the full JSONL file under the mutex and never perform
//! ASCII `.windows()` brute-force substring matching.

use maint_core::error::Result;
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use maint_core::math::round_n;
use maint_core::sync::named_mutex_key;
use maint_core::{FastHashSet, OutPaths, RollingStore, UtcTimestamp, with_named_lock};
use maint_observe::storage_reclaim::ReclaimLedgerEvent;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

const MAX_INDEXED_FILES: usize = 8;
const TAIL_DEDUP_SCAN_LIMIT: usize = 512;

#[derive(Default)]
struct TailDedupEntry {
    file_len: u64,
    mtime_ns: u64,
    event_keys: FastHashSet<String>,
    op_keys: FastHashSet<String>,
}

static TAIL_DEDUP_CACHE: OnceLock<Mutex<BTreeMap<PathBuf, TailDedupEntry>>> = OnceLock::new();

fn tail_dedup_cache() -> &'static Mutex<BTreeMap<PathBuf, TailDedupEntry>> {
    TAIL_DEDUP_CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

#[derive(Deserialize)]
struct LedgerDedupKeyRow<'a> {
    #[serde(borrow, rename = "eventId", default)]
    event_id: &'a str,
    #[serde(borrow, default)]
    source: &'a str,
    #[serde(borrow, default)]
    mode: &'a str,
    #[serde(borrow, rename = "opId", default)]
    op_id: &'a str,
}

fn meta_len_and_mtime_ns(path: &Path) -> Option<(u64, u64)> {
    let meta = fs::metadata(path).ok()?;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    Some((meta.len(), mtime_ns))
}

fn make_op_key(source: &str, mode: &str, op_id: &str) -> String {
    if op_id.is_empty() {
        String::new()
    } else {
        let mut out = String::with_capacity(source.len() + mode.len() + op_id.len() + 2);
        out.push_str(source);
        out.push('|');
        out.push_str(mode);
        out.push('|');
        out.push_str(op_id);
        out.make_ascii_lowercase();
        out
    }
}

fn insert_bounded_key(set: &mut FastHashSet<String>, key: String) {
    if key.is_empty() {
        return;
    }
    if set.len() >= TAIL_DEDUP_SCAN_LIMIT * 2 {
        set.clear();
    }
    set.insert(key);
}

fn rebuild_tail_dedup_entry(path: &Path) -> TailDedupEntry {
    let mut entry = TailDedupEntry::default();
    if let Some((len, mtime_ns)) = meta_len_and_mtime_ns(path) {
        entry.file_len = len;
        entry.mtime_ns = mtime_ns;
    }
    let mut visited = 0usize;
    maint_core::scan_tail_jsonl_bytes_rev(path, &mut |line| {
        if let Ok(row) = serde_json::from_slice::<LedgerDedupKeyRow<'_>>(line) {
            if !row.event_id.is_empty() {
                insert_bounded_key(&mut entry.event_keys, row.event_id.to_ascii_lowercase());
            }
            let op_k = make_op_key(row.source, row.mode, row.op_id);
            if !op_k.is_empty() {
                insert_bounded_key(&mut entry.op_keys, op_k);
            }
            visited += 1;
            if visited >= TAIL_DEDUP_SCAN_LIMIT {
                return true;
            }
        }
        false
    });
    entry
}

fn normalize_double_map(src: &BTreeMap<String, f64>) -> BTreeMap<String, f64> {
    let mut out = BTreeMap::new();
    for (k, &v) in src {
        let rv = round_n(v, 2);
        if rv > 0.0 {
            out.insert(k.clone(), rv);
        }
    }
    out
}

/// Canonical reclaim ledger path (`out_dir/logs/gc-ledger.jsonl`).
#[must_use]
pub fn reclaim_ledger_path(out_dir: &Path) -> PathBuf {
    OutPaths::new(out_dir).gc_ledger()
}

/// Append a single deduplicated storage/resource reclaim event into the rolling reclaim ledger
/// using a named cross-process mutex and a bounded incremental tail-dedup index.
///
/// Returns `Ok(true)` if appended, `Ok(false)` if rejected as a duplicate in the bounded tail window.
pub fn write_reclaim_event(
    out_dir: &Path,
    main_dir: &Path,
    mut ev: ReclaimLedgerEvent,
) -> Result<bool> {
    let lp = reclaim_ledger_path(out_dir);
    let dt = parse_utc_flex(&ev.ts).unwrap_or_else(UtcTimestamp::now);
    ev.schema = 2;
    ev.ts = dt.to_iso_z();
    ev.day = dt.to_ymd();
    ev.disk_reclaimed_mib = round_n(ev.disk_reclaimed_mib.max(0.0), 2);
    ev.mem_reclaimed_mib = round_n(ev.mem_reclaimed_mib.max(0.0), 2);
    ev.vram_reclaimed_mib = round_n(ev.vram_reclaimed_mib.max(0.0), 2);
    ev.by_volume_mib = normalize_double_map(&ev.by_volume_mib);
    ev.by_category_mib = normalize_double_map(&ev.by_category_mib);
    ev.items.truncate(16);
    for it in &mut ev.items {
        it.mib = round_n(it.mib, 2);
        if it.category.is_empty() {
            it.category = "Other".to_owned();
        }
        if it.volume_id.is_empty() {
            it.volume_id = "OTHER".to_owned();
        }
    }

    let max_rows = maint_core::cached_logging_policy(main_dir)
        .gc_ledger_max_rows
        .max(100);
    let mtx = named_mutex_key(maint_core::config::catalog::IPC_MUTEX_GC_LEDGER);
    let slack = if max_rows >= 8 {
        (max_rows / 4).max(32)
    } else {
        0
    };
    let store = RollingStore::<ReclaimLedgerEvent>::new(&lp, max_rows).with_compaction_slack(slack);

    with_named_lock(&mtx, 1500, || {
        let ev_key = ev.event_id.to_ascii_lowercase();
        let op_key = make_op_key(&ev.source, &ev.mode, &ev.op_id);
        let disk_sig = meta_len_and_mtime_ns(&lp);

        let mut cache = tail_dedup_cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cache.len() >= MAX_INDEXED_FILES
            && !cache.contains_key(&lp)
            && let Some(oldest_k) = cache.keys().next().cloned()
        {
            cache.remove(&oldest_k);
        }

        let needs_rebuild = match (cache.get(&lp), disk_sig) {
            (None, _) | (Some(_), None) => true,
            (Some(ent), Some((len, mtime_ns))) => ent.file_len != len || ent.mtime_ns != mtime_ns,
        };
        if needs_rebuild {
            cache.insert(lp.clone(), rebuild_tail_dedup_entry(&lp));
        }

        if let Some(ent) = cache.get(&lp) {
            let dup_ev = !ev_key.is_empty() && ent.event_keys.contains(&ev_key);
            let dup_op = !op_key.is_empty() && ent.op_keys.contains(&op_key);
            if dup_ev || dup_op {
                return Ok(false);
            }
        }
        drop(cache);

        let _ = store.append_capped(&ev)?;

        let after_sig = meta_len_and_mtime_ns(&lp);
        let mut cache = tail_dedup_cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(ent) = cache.get_mut(&lp) {
            if let Some((len, mtime_ns)) = after_sig {
                ent.file_len = len;
                ent.mtime_ns = mtime_ns;
            }
            insert_bounded_key(&mut ent.event_keys, ev_key);
            insert_bounded_key(&mut ent.op_keys, op_key);
        }
        Ok(true)
    })
}
