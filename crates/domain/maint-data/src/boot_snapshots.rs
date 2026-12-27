//! OS-agnostic deduplicated boot snapshot store (`boot-snapshots.jsonl`) synchronized via PAL [`maint_core::LockPort`].

use maint_core::error::Result;
use maint_core::limits::{
    BOOT_SNAPSHOT_CLUSTER_WINDOW_SECS, BOOT_SNAPSHOT_LOCK_TIMEOUT_MS, BOOT_SNAPSHOT_MAX_OFFENDERS,
    BOOT_SNAPSHOT_MAX_SAMPLES,
};
use maint_core::logging::{for_each_any_log_line, parse_utc_datetime as parse_utc_flex};
use maint_core::sync::named_mutex_key;
use maint_core::{TimeDelta, UtcTimestamp};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;

thread_local! {
    // ALLOW_REASON: clippy false-positive on `thread_local!` `const { ... }` initializer.
    #[allow(clippy::missing_const_for_thread_local)]
    static BOOT_SNAP_SER_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BootSnapshotSaveResult {
    pub changed: bool,
    pub rows: usize,
    pub before: usize,
}

#[derive(Debug, Clone, Default)]
struct BootSnapshotRow {
    boot_time_utc: String,
    captured_at: Option<String>,
    last_sample_at: Option<String>,
    uptime_hours: Option<f64>,
    core_boot_priv_gb: Option<f64>,
    early_app_priv_gb: Option<f64>,
    used_gb: Option<f64>,
    available_gb: Option<f64>,
    free_zero_gb: Option<f64>,
    standby_gb: Option<f64>,
    compressed_mb: Option<f64>,
    commit_pct: Option<f64>,
    non_paged_gb: Option<f64>,
    paged_gb: Option<f64>,
    pagefile_peak_mb: Option<f64>,
    hiberboot_enabled: Option<Value>,
    sys_main_state: Option<String>,
    core_top_families: Option<Vec<Value>>,
    early_top_families: Option<Vec<Value>>,
    peak_used_gb: Option<f64>,
    peak_commit_pct: Option<f64>,
    peak_compressed_mb: Option<f64>,
    peak_boot_cpu_pct: Option<f64>,
    peak_handle_count: Option<u64>,
    handle_count: Option<u64>,
    startup_offenders: Vec<String>,
    boot_samples_count: Option<u64>,
    extra: BTreeMap<String, Value>,
}

impl Serialize for BootSnapshotRow {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("bootTimeUtc", &self.boot_time_utc)?;
        macro_rules! ser_opt {
            ($k:literal, $v:expr) => {
                if let Some(ref val) = $v {
                    map.serialize_entry($k, val)?;
                }
            };
        }
        ser_opt!("capturedAt", self.captured_at);
        ser_opt!("lastSampleAt", self.last_sample_at);
        ser_opt!("uptimeHours", self.uptime_hours);
        ser_opt!("coreBootPrivGb", self.core_boot_priv_gb);
        ser_opt!("earlyAppPrivGb", self.early_app_priv_gb);
        ser_opt!("usedGb", self.used_gb);
        ser_opt!("availableGb", self.available_gb);
        ser_opt!("freeZeroGb", self.free_zero_gb);
        ser_opt!("standbyGb", self.standby_gb);
        ser_opt!("compressedMb", self.compressed_mb);
        ser_opt!("commitPct", self.commit_pct);
        ser_opt!("nonPagedGb", self.non_paged_gb);
        ser_opt!("pagedGb", self.paged_gb);
        ser_opt!("pagefilePeakMb", self.pagefile_peak_mb);
        ser_opt!("hiberbootEnabled", self.hiberboot_enabled);
        ser_opt!("sysMainState", self.sys_main_state);
        ser_opt!("coreTopFamilies", self.core_top_families);
        ser_opt!("earlyTopFamilies", self.early_top_families);
        ser_opt!("peakUsedGb", self.peak_used_gb);
        ser_opt!("peakCommitPct", self.peak_commit_pct);
        ser_opt!("peakCompressedMb", self.peak_compressed_mb);
        ser_opt!("peakBootCpuPct", self.peak_boot_cpu_pct);
        ser_opt!("peakHandleCount", self.peak_handle_count);
        ser_opt!("handleCount", self.handle_count);
        if !self.startup_offenders.is_empty() {
            map.serialize_entry("startupOffenders", &self.startup_offenders)?;
        }
        ser_opt!("bootSamplesCount", self.boot_samples_count);
        for (k, v) in &self.extra {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for BootSnapshotRow {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct RowVisitor;
        impl<'de> serde::de::Visitor<'de> for RowVisitor {
            type Value = BootSnapshotRow;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a boot snapshot JSON object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut row = BootSnapshotRow::default();
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    match key.as_ref() {
                        "bootTimeUtc" => {
                            if let Some(v) = map.next_value::<Option<String>>()? {
                                row.boot_time_utc = v;
                            }
                        }
                        "capturedAt" => row.captured_at = map.next_value()?,
                        "lastSampleAt" => row.last_sample_at = map.next_value()?,
                        "uptimeHours" => row.uptime_hours = map.next_value()?,
                        "coreBootPrivGb" => row.core_boot_priv_gb = map.next_value()?,
                        "earlyAppPrivGb" => row.early_app_priv_gb = map.next_value()?,
                        "usedGb" => row.used_gb = map.next_value()?,
                        "availableGb" => row.available_gb = map.next_value()?,
                        "freeZeroGb" => row.free_zero_gb = map.next_value()?,
                        "standbyGb" => row.standby_gb = map.next_value()?,
                        "compressedMb" => row.compressed_mb = map.next_value()?,
                        "commitPct" => row.commit_pct = map.next_value()?,
                        "nonPagedGb" => row.non_paged_gb = map.next_value()?,
                        "pagedGb" => row.paged_gb = map.next_value()?,
                        "pagefilePeakMb" => row.pagefile_peak_mb = map.next_value()?,
                        "hiberbootEnabled" => row.hiberboot_enabled = map.next_value()?,
                        "sysMainState" => row.sys_main_state = map.next_value()?,
                        "coreTopFamilies" => row.core_top_families = map.next_value()?,
                        "earlyTopFamilies" => row.early_top_families = map.next_value()?,
                        "peakUsedGb" => row.peak_used_gb = map.next_value()?,
                        "peakCommitPct" => row.peak_commit_pct = map.next_value()?,
                        "peakCompressedMb" => row.peak_compressed_mb = map.next_value()?,
                        "peakBootCpuPct" => row.peak_boot_cpu_pct = map.next_value()?,
                        "peakHandleCount" => row.peak_handle_count = map.next_value()?,
                        "handleCount" => row.handle_count = map.next_value()?,
                        "startupOffenders" => {
                            if let Some(v) = map.next_value::<Option<Vec<String>>>()? {
                                row.startup_offenders = v;
                            }
                        }
                        "bootSamplesCount" => row.boot_samples_count = map.next_value()?,
                        _ => {
                            let val: Value = map.next_value()?;
                            row.extra.insert(key.into_owned(), val);
                        }
                    }
                }
                Ok(row)
            }
        }
        deserializer.deserialize_map(RowVisitor)
    }
}

fn parse_boot_dt_iso(raw: &str) -> Option<(UtcTimestamp, String)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let dt = parse_utc_flex(s)?;
    Some((dt, dt.to_iso_z()))
}

fn format_boot_iso(raw: &str) -> String {
    parse_boot_dt_iso(raw).map(|(_, s)| s).unwrap_or_default()
}

fn max_opt_f64(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    a.into_iter().chain(b).reduce(f64::max)
}

fn merge_boot_snapshot_rows(
    existing: BootSnapshotRow,
    incoming: BootSnapshotRow,
) -> BootSnapshotRow {
    let cur_up = existing.uptime_hours.unwrap_or(f64::MAX);
    let new_up = incoming.uptime_hours.unwrap_or(f64::MAX);

    let peak_used = max_opt_f64(
        max_opt_f64(existing.peak_used_gb, existing.used_gb),
        max_opt_f64(incoming.peak_used_gb, incoming.used_gb),
    );
    let peak_commit = max_opt_f64(
        max_opt_f64(existing.peak_commit_pct, existing.commit_pct),
        max_opt_f64(incoming.peak_commit_pct, incoming.commit_pct),
    );
    let peak_comp = max_opt_f64(
        max_opt_f64(existing.peak_compressed_mb, existing.compressed_mb),
        max_opt_f64(incoming.peak_compressed_mb, incoming.compressed_mb),
    );
    let peak_cpu = max_opt_f64(existing.peak_boot_cpu_pct, incoming.peak_boot_cpu_pct);
    let peak_handles = max_opt_f64(
        max_opt_f64(
            existing.peak_handle_count.map(|v| v as f64),
            existing.handle_count.map(|v| v as f64),
        ),
        max_opt_f64(
            incoming.peak_handle_count.map(|v| v as f64),
            incoming.handle_count.map(|v| v as f64),
        ),
    );
    let early_app = if cur_up <= 0.25 && new_up <= 0.25 {
        max_opt_f64(existing.early_app_priv_gb, incoming.early_app_priv_gb)
    } else {
        None
    };

    let mut offenders: Vec<String> = Vec::new();
    for item in existing
        .startup_offenders
        .iter()
        .chain(incoming.startup_offenders.iter())
    {
        if !offenders.iter().any(|x| x == item) {
            offenders.push(item.clone());
        }
    }
    let c1 = existing.boot_samples_count.unwrap_or(1);
    let c2 = incoming.boot_samples_count.unwrap_or(1);
    let incoming_cap = incoming.captured_at.as_deref();
    let existing_last = existing
        .last_sample_at
        .as_deref()
        .or(existing.captured_at.as_deref());
    let incoming_last = incoming.last_sample_at.as_deref().or(incoming_cap);
    let same_sample = incoming_cap.is_some()
        && ((existing.captured_at.as_deref() == incoming_cap
            && existing.uptime_hours == incoming.uptime_hours)
            || existing.last_sample_at.as_deref() == incoming_cap);
    let latest_sample_at = existing_last
        .into_iter()
        .chain(incoming_last)
        .max()
        .map(str::to_owned);

    let (mut base, other) = if new_up < cur_up {
        (incoming, existing)
    } else {
        (existing, incoming)
    };

    if base.used_gb.is_none_or(|x| x <= 0.0) && other.used_gb.is_some() {
        base.used_gb = other.used_gb;
    }
    macro_rules! backfill_opt {
        ($field:ident) => {
            if base.$field.is_none() && other.$field.is_some() {
                base.$field = other.$field;
            }
        };
    }
    backfill_opt!(available_gb);
    backfill_opt!(free_zero_gb);
    backfill_opt!(standby_gb);
    backfill_opt!(compressed_mb);
    backfill_opt!(commit_pct);
    backfill_opt!(non_paged_gb);
    backfill_opt!(paged_gb);
    backfill_opt!(pagefile_peak_mb);
    backfill_opt!(hiberboot_enabled);
    if base.sys_main_state.as_deref().is_none_or(str::is_empty)
        && let Some(s) = other.sys_main_state.filter(|s| !s.is_empty())
    {
        base.sys_main_state = Some(s);
    }
    if base.core_top_families.as_ref().is_none_or(Vec::is_empty)
        && let Some(v) = other.core_top_families.filter(|v| !v.is_empty())
    {
        base.core_top_families = Some(v);
    }
    if base.early_top_families.as_ref().is_none_or(Vec::is_empty)
        && let Some(v) = other.early_top_families.filter(|v| !v.is_empty())
    {
        base.early_top_families = Some(v);
    }
    for (k, v) in other.extra {
        base.extra.entry(k).or_insert(v);
    }

    if let Some(v) = peak_used {
        base.peak_used_gb = Some(v);
    }
    if let Some(v) = peak_commit {
        base.peak_commit_pct = Some(v);
    }
    if let Some(v) = peak_comp {
        base.peak_compressed_mb = Some(v);
    }
    if let Some(v) = peak_cpu {
        base.peak_boot_cpu_pct = Some(v);
    }
    if let Some(v) = peak_handles {
        base.peak_handle_count = Some(v as u64);
    }
    if let Some(e) = early_app {
        base.early_app_priv_gb = Some(e);
    }
    if !offenders.is_empty() {
        offenders.truncate(BOOT_SNAPSHOT_MAX_OFFENDERS);
        base.startup_offenders = offenders;
    }
    let next_count = if same_sample {
        c1.max(c2)
    } else {
        c1.saturating_add(c2)
    };
    if latest_sample_at.is_some() && latest_sample_at.as_deref() != base.captured_at.as_deref() {
        base.last_sample_at = latest_sample_at;
    }
    base.boot_samples_count = Some(next_count.min(BOOT_SNAPSHOT_MAX_SAMPLES));
    base
}

/// Deduplicate & bound `boot-snapshots.jsonl` keyed by `bootTimeUtc` keeping earliest baseline + running peak envelopes.
pub fn save_boot_snapshot_entry(
    boot_snap_path: &Path,
    new_entry: Option<&Value>,
    max_rows: usize,
    keep_days: i64,
) -> Result<BootSnapshotSaveResult> {
    let mtx_name = named_mutex_key(maint_core::config::catalog::IPC_MUTEX_BOOT_SNAPSHOTS);
    let mut out = BootSnapshotSaveResult {
        changed: false,
        rows: 0,
        before: 0,
    };
    maint_core::platform_ports().lock.with_lock(
        &mtx_name,
        BOOT_SNAPSHOT_LOCK_TIMEOUT_MS,
        &mut || {
            // Always compare serialized output against disk bytes to skip redundant fsync/rename writes
            // when a periodic sample produces no envelope change (reduces SSD write amplification).
            let mut raw_buf: Vec<u8> = Vec::new();
            let mut raw_count = 0usize;
            let mut by_boot: BTreeMap<i64, (String, BootSnapshotRow)> = BTreeMap::new();

            let mut insert_row = |mut row: BootSnapshotRow| {
                let Some((b_dt, b_iso)) = parse_boot_dt_iso(&row.boot_time_utc) else {
                    return;
                };
                let ts = b_dt.timestamp();
                let win = BOOT_SNAPSHOT_CLUSTER_WINDOW_SECS;
                let existing_ts = by_boot
                    .range((ts - win)..=(ts + win))
                    .next()
                    .map(|(&k, _)| k);
                if let Some(ref mut cap) = row.captured_at {
                    let cap_iso = format_boot_iso(cap);
                    if !cap_iso.is_empty() {
                        *cap = cap_iso;
                    }
                }
                if let Some(cluster_ts) = existing_ts
                    && let Some((iso, cur)) = by_boot.get_mut(&cluster_ts)
                {
                    row.boot_time_utc.clone_from(iso);
                    let prev = std::mem::take(cur);
                    *cur = merge_boot_snapshot_rows(prev, row);
                } else {
                    row.boot_time_utc.clone_from(&b_iso);
                    by_boot.insert(ts, (b_iso, row));
                }
            };

            let _ = for_each_any_log_line(boot_snap_path, |bl| {
                if bl.trim().is_empty() {
                    return;
                }
                raw_count += 1;
                raw_buf.extend_from_slice(bl.as_bytes());
                raw_buf.push(b'\n');
                if let Ok(bo) = maint_core::from_json_bytes::<BootSnapshotRow>(bl.as_bytes()) {
                    insert_row(bo);
                }
            });
            if let Some(ent) = new_entry
                && let Ok(parsed) = BootSnapshotRow::deserialize(ent)
            {
                insert_row(parsed);
            }

            let mut ordered: Vec<(String, BootSnapshotRow)> = by_boot.into_values().collect();
            if keep_days > 0 && ordered.len() > max_rows {
                let cut_iso = (UtcTimestamp::now() - TimeDelta::days(keep_days)).to_iso_z();
                ordered.retain(|(b, _)| b.as_str() >= cut_iso.as_str());
            }
            if max_rows > 0 && ordered.len() > max_rows {
                ordered = ordered.split_off(ordered.len() - max_rows);
            }
            let (changed, written_rows) =
                BOOT_SNAP_SER_SCRATCH.with(|cell| -> Result<(bool, usize)> {
                    let mut buf = cell.borrow_mut();
                    buf.clear();
                    let need = ordered.len().saturating_mul(256);
                    let cur_len = buf.len();
                    if buf.capacity() < need {
                        buf.reserve(need.saturating_sub(cur_len));
                    }
                    let mut rows_ok = 0usize;
                    for (_, v) in &ordered {
                        if serde_json::to_writer(&mut *buf, v).is_ok() {
                            buf.push(b'\n');
                            rows_ok += 1;
                        }
                    }
                    let changed = buf.as_slice() != raw_buf.as_slice();
                    if changed {
                        maint_core::sync::write_atomic_bytes(boot_snap_path, &buf)?;
                    }
                    if buf.capacity() > 64 * 1024 {
                        buf.shrink_to(16 * 1024);
                    }
                    Ok((changed, rows_ok))
                })?;
            out = BootSnapshotSaveResult {
                changed,
                rows: written_rows,
                before: raw_count,
            };
            Ok(())
        },
    )?;
    Ok(out)
}
