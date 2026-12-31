//! Outbound telemetry push (CloudEvents v1.0.2 webhooks, OTLP/HTTP JSON v1, stream JSONL).

use crate::outbound_dlq::{
    append_push_dlq, post_with_bounded_retry, record_push_delivered, record_push_dropped,
};
use maint_core::config::TelemetryDigestCfg;
use maint_core::error::{MaintError, Result};
use maint_core::store::RollingStore;
use maint_core::{FastHashMap, OutPaths};
use maint_observe::telemetry_digest::{
    DEFAULT_CLOUDEVENT_SCHEMA_BASE_URI, DigestKpis, MaintTelemetryDigestV1,
    TelemetryCloudEventDataV1, TelemetryCloudEventV1, build_cloud_event_dataschema,
    build_cloud_event_envelope, build_digest_cloud_event_data, build_otlp_metrics_json,
    read_latest_push_seq, serialize_cloud_event_json,
};
use serde::Serialize;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

pub use crate::outbound_dlq::push_telemetry_snapshot;

type StreamFileSig = (u64, Option<std::time::SystemTime>);
static PROCESS_PUSH_SEQS: OnceLock<Mutex<FastHashMap<String, Arc<AtomicU64>>>> = OnceLock::new();
static PROCESS_PUSH_SIGS: OnceLock<Mutex<FastHashMap<String, StreamFileSig>>> = OnceLock::new();
static PROCESS_PUSH_STATES: OnceLock<
    Mutex<FastHashMap<String, Vec<std::sync::Weak<crate::PushRuntimeState>>>>,
> = OnceLock::new();

pub(crate) fn register_push_runtime_state(shared: &Arc<crate::PushRuntimeState>) {
    let key = seq_key(&shared.out_dir);
    let map = PROCESS_PUSH_STATES.get_or_init(|| Mutex::new(FastHashMap::default()));
    if let Ok(mut guard) = map.lock() {
        let entry = guard.entry(key).or_default();
        entry.retain(|w| w.strong_count() > 0);
        entry.push(Arc::downgrade(shared));
    }
}

fn notify_live_push_runtimes(out_dir: &Path, seq: u64) {
    let key = seq_key(out_dir);
    let Some(map) = PROCESS_PUSH_STATES.get() else {
        return;
    };
    let targets: Vec<Arc<crate::PushRuntimeState>> = if let Ok(mut guard) = map.lock() {
        if let Some(list) = guard.get_mut(&key) {
            let mut live = Vec::with_capacity(list.len());
            list.retain(|w| {
                if let Some(arc) = w.upgrade() {
                    live.push(arc);
                    true
                } else {
                    false
                }
            });
            live
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    for st in targets {
        st.latest_seq.fetch_max(seq, Ordering::AcqRel);
        if let Ok(mut wake_gen) = st.push_wake.0.lock() {
            *wake_gen = wake_gen.wrapping_add(1);
            st.push_wake.1.notify_all();
        }
    }
}

/// Summary returned by [`emit_telemetry_push_event`] and [`emit_lifecycle_cloud_event`].
#[derive(Debug, Clone, Serialize)]
pub struct PushDispatchOutcome {
    pub emitted: bool,
    pub seq: u64,
    #[serde(rename = "streamPath")]
    pub stream_path: String,
    #[serde(rename = "webhooksAttempted")]
    pub webhooks_attempted: usize,
    #[serde(rename = "webhooksSucceeded")]
    pub webhooks_succeeded: usize,
    #[serde(rename = "otlpAttempted")]
    pub otlp_attempted: usize,
    #[serde(rename = "otlpSucceeded")]
    pub otlp_succeeded: usize,
}

fn seq_key(out_dir: &Path) -> String {
    maint_core::config::normalize_win_path(out_dir).to_ascii_lowercase()
}

/// Initialize the in-memory `AtomicU64` sequence counter for `out_dir` ONCE from disk tail.
pub(crate) fn init_push_seq_counter(out_dir: &Path) -> Arc<AtomicU64> {
    let key = seq_key(out_dir);
    let map = PROCESS_PUSH_SEQS.get_or_init(|| Mutex::new(FastHashMap::default()));
    if let Ok(mut guard) = map.lock() {
        if let Some(existing) = guard.get(&key) {
            return Arc::clone(existing);
        }
        let disk_seq = read_latest_push_seq(out_dir);
        let counter = Arc::new(AtomicU64::new(disk_seq));
        guard.insert(key, Arc::clone(&counter));
        return counter;
    }
    Arc::new(AtomicU64::new(read_latest_push_seq(out_dir)))
}

fn stream_file_sig(path: &Path) -> Option<StreamFileSig> {
    std::fs::metadata(path)
        .ok()
        .map(|m| (m.len(), m.modified().ok()))
}

fn record_push_stream_sig(out_dir: &Path, stream_p: &Path) {
    let map = PROCESS_PUSH_SIGS.get_or_init(|| Mutex::new(FastHashMap::default()));
    if let Some(sig) = stream_file_sig(stream_p)
        && let Ok(mut g) = map.lock()
    {
        g.insert(seq_key(out_dir), sig);
    }
}

/// Seed (at startup) the in-memory `AtomicU64` counter from the persisted `push-stream.jsonl` tail.
pub(crate) fn seed_push_seq_from_disk(out_dir: &Path) -> Arc<AtomicU64> {
    let counter = init_push_seq_counter(out_dir);
    let stream_p = OutPaths::new(out_dir).telemetry_push_stream_jsonl();
    let disk_seq = read_latest_push_seq(out_dir);
    counter.fetch_max(disk_seq, Ordering::AcqRel);
    record_push_stream_sig(out_dir, &stream_p);
    counter
}

fn current_push_seq(out_dir: &Path) -> u64 {
    init_push_seq_counter(out_dir).load(Ordering::Acquire)
}

fn next_push_seq(out_dir: &Path) -> u64 {
    init_push_seq_counter(out_dir)
        .fetch_add(1, Ordering::AcqRel)
        .saturating_add(1)
}

fn next_push_seq_synced(out_dir: &Path, stream_p: &Path) -> u64 {
    let counter = init_push_seq_counter(out_dir);
    let disk_sig = stream_file_sig(stream_p);
    let cached = PROCESS_PUSH_SIGS
        .get_or_init(|| Mutex::new(FastHashMap::default()))
        .lock()
        .ok()
        .and_then(|g| g.get(&seq_key(out_dir)).copied());
    if disk_sig.is_some() && disk_sig != cached {
        counter.fetch_max(read_latest_push_seq(out_dir), Ordering::AcqRel);
    }
    counter.fetch_add(1, Ordering::AcqRel).saturating_add(1)
}

/// Serialize any outbound payload fail-closed (returns error on `serde_json` failure or empty JSON).
pub fn serialize_outbound_json<T: Serialize>(value: &T) -> Result<String> {
    let body = serde_json::to_string(value)?;
    if body.trim().is_empty() {
        return Err(MaintError::InvalidConfig(
            "serialized outbound JSON payload is empty".to_owned(),
        ));
    }
    Ok(body)
}

/// Serialize a CloudEvent envelope fail-closed (validates `dataschema` URI and rejects serialization errors).
pub fn serialize_outbound_cloud_event(event: &TelemetryCloudEventV1) -> Result<String> {
    let _ = build_cloud_event_dataschema(Some(&event.dataschema), None)?;
    let body = serialize_cloud_event_json(event)?;
    if body.trim().is_empty() {
        return Err(MaintError::InvalidConfig(
            "serialized CloudEvent payload is empty".to_owned(),
        ));
    }
    Ok(body)
}

/// Serialize an OTLP/HTTP JSON metrics payload fail-closed.
pub fn serialize_outbound_otlp_metrics(digest: &MaintTelemetryDigestV1) -> Result<String> {
    serialize_outbound_json(&build_otlp_metrics_json(digest))
}

fn dispatch_cloud_event_and_sinks(
    out_dir: &Path,
    main_dir: &Path,
    event_type: &str,
    subject: &str,
    data: TelemetryCloudEventDataV1,
    otlp_digest: Option<&MaintTelemetryDigestV1>,
    cfg: &TelemetryDigestCfg,
) -> Result<PushDispatchOutcome> {
    let paths = OutPaths::new(out_dir);
    let stream_p = paths.telemetry_push_stream_jsonl();
    if !cfg.enabled || !cfg.push.enabled {
        return Ok(PushDispatchOutcome {
            emitted: false,
            seq: current_push_seq(out_dir),
            stream_path: stream_p.display().to_string(),
            webhooks_attempted: 0,
            webhooks_succeeded: 0,
            otlp_attempted: 0,
            otlp_succeeded: 0,
        });
    }

    let _ = build_cloud_event_dataschema(Some(DEFAULT_CLOUDEVENT_SCHEMA_BASE_URI), None)?;

    let (seq, env) = if cfg.push.jsonl_stream_enabled {
        let max_entries = cfg.push.jsonl_max_entries.max(16);
        let slack = (max_entries / 8).clamp(8, 128);
        let store: RollingStore<TelemetryCloudEventV1> =
            RollingStore::new(&stream_p, max_entries).with_compaction_slack(slack);
        let mtx =
            maint_core::sync::named_mutex_key(maint_core::config::catalog::IPC_MUTEX_PUSH_STREAM);
        let mk_env = |s, d| {
            build_cloud_event_envelope(
                s,
                event_type,
                subject,
                d,
                Some(DEFAULT_CLOUDEVENT_SCHEMA_BASE_URI),
                None,
            )
        };
        let mut locked_env: Option<(u64, TelemetryCloudEventV1)> = None;
        match maint_core::with_named_lock(&mtx, 1500, || -> Result<()> {
            let s = next_push_seq_synced(out_dir, &stream_p);
            let env = mk_env(s, data.clone())?;
            store.append_serialized_capped(&env)?;
            record_push_stream_sig(out_dir, &stream_p);
            locked_env = Some((s, env));
            Ok(())
        }) {
            Ok(()) => match locked_env {
                Some(pair) => pair,
                None => {
                    let s = next_push_seq(out_dir);
                    (s, mk_env(s, data)?)
                }
            },
            Err(MaintError::LockTimeout { .. }) => {
                let s = next_push_seq_synced(out_dir, &stream_p);
                let env = mk_env(s, data)?;
                store.append_serialized_capped(&env)?;
                record_push_stream_sig(out_dir, &stream_p);
                (s, env)
            }
            Err(e) => return Err(e),
        }
    } else {
        let s = next_push_seq(out_dir);
        let env = build_cloud_event_envelope(
            s,
            event_type,
            subject,
            data,
            Some(DEFAULT_CLOUDEVENT_SCHEMA_BASE_URI),
            None,
        )?;
        (s, env)
    };
    notify_live_push_runtimes(out_dir, seq);

    let mut wh_att = 0usize;
    let mut wh_ok = 0usize;
    let mut otlp_att = 0usize;
    let mut otlp_ok = 0usize;
    let has_wh = cfg.push.webhooks.iter().any(|w| w.enabled);
    let has_otlp =
        otlp_digest.is_some() && cfg.push.otlp_export_endpoints.iter().any(|e| e.enabled);
    if has_wh || has_otlp {
        let net_opt = maint_core::global_config_plane_pool()
            .snapshot_for(main_dir)
            .ok()
            .map(|s| s.network);
        let http_pol = net_opt
            .as_deref()
            .map(|n| &n.profile.http_client)
            .cloned()
            .unwrap_or_default();
        if has_wh {
            let body = serialize_outbound_cloud_event(&env)?;
            for wh in &cfg.push.webhooks {
                if !wh.enabled {
                    continue;
                }
                let event_matched =
                    wh.events.is_empty() || wh.events.iter().any(|e| e == "*" || e == event_type);
                if !event_matched {
                    continue;
                }
                wh_att += 1;
                match post_with_bounded_retry(
                    wh.url.trim(),
                    &body,
                    "Content-Type: application/cloudevents+json; charset=utf-8\r\n",
                    wh.timeout_ms.clamp(1, 30_000) as i32,
                    &http_pol,
                ) {
                    Ok(_) => {
                        wh_ok += 1;
                        record_push_delivered();
                    }
                    Err(reason) => {
                        record_push_dropped();
                        append_push_dlq(
                            out_dir,
                            "webhook",
                            wh.url.trim(),
                            event_type,
                            seq,
                            &reason,
                        );
                    }
                }
            }
        }
        if let Some(digest) = otlp_digest.filter(|_| has_otlp) {
            let otlp_body = serialize_outbound_otlp_metrics(digest)?;
            for ep in &cfg.push.otlp_export_endpoints {
                if !ep.enabled {
                    continue;
                }
                otlp_att += 1;
                let bearer_tok = (!ep.bearer_env.trim().is_empty())
                    .then(|| std::env::var(ep.bearer_env.trim()).ok())
                    .flatten()
                    .filter(|s| !s.trim().is_empty());
                let otlp_hdr = match bearer_tok {
                    Some(tok) => format!(
                        "Content-Type: application/json\r\nAuthorization: Bearer {}\r\n",
                        tok.trim()
                    ),
                    None => "Content-Type: application/json\r\n".to_owned(),
                };
                match post_with_bounded_retry(
                    ep.url.trim(),
                    &otlp_body,
                    &otlp_hdr,
                    ep.timeout_ms.clamp(1, 30_000) as i32,
                    &http_pol,
                ) {
                    Ok(_) => {
                        otlp_ok += 1;
                        record_push_delivered();
                    }
                    Err(reason) => {
                        record_push_dropped();
                        append_push_dlq(out_dir, "otlp", ep.url.trim(), event_type, seq, &reason);
                    }
                }
            }
        }
    }

    Ok(PushDispatchOutcome {
        emitted: true,
        seq,
        stream_path: stream_p.display().to_string(),
        webhooks_attempted: wh_att,
        webhooks_succeeded: wh_ok,
        otlp_attempted: otlp_att,
        otlp_succeeded: otlp_ok,
    })
}

/// Build a standardized CNCF CloudEvents v1.0.2 frame and dispatch configured sinks (NDJSON, Webhooks, OTLP/HTTP JSON).
pub fn emit_telemetry_push_event(
    out_dir: &Path,
    main_dir: &Path,
    event_type: &str,
    digest: &MaintTelemetryDigestV1,
    cfg: &TelemetryDigestCfg,
) -> Result<PushDispatchOutcome> {
    let data = build_digest_cloud_event_data(digest);
    dispatch_cloud_event_and_sinks(
        out_dir,
        main_dir,
        event_type,
        &digest.window.kind,
        data,
        Some(digest),
        cfg,
    )
}

/// Emit a lightweight CloudEvents v1.0.2 lifecycle frame using cached digest KPIs without SQLite recomputation.
pub fn emit_lifecycle_cloud_event(
    out_dir: &Path,
    main_dir: &Path,
    event_type: &str,
    subject: &str,
    highlights: Vec<String>,
    cfg: &TelemetryDigestCfg,
) -> Result<PushDispatchOutcome> {
    let cached_digest = maint_core::sync::read_json_no_bom::<MaintTelemetryDigestV1>(
        &OutPaths::new(out_dir).telemetry_digest_latest_json(),
    )
    .ok();
    let (window_kind, window_label, kpis, series_ids) = match cached_digest {
        Some(d) => (
            d.window.kind,
            d.window.label,
            d.kpis,
            d.curves.into_iter().map(|c| c.id).collect(),
        ),
        None => {
            let w = cfg.default_window.trim();
            (
                if w.is_empty() {
                    "rolling_7d".to_owned()
                } else {
                    w.to_ascii_lowercase()
                },
                "lifecycle".to_owned(),
                DigestKpis::default(),
                Vec::new(),
            )
        }
    };
    dispatch_cloud_event_and_sinks(
        out_dir,
        main_dir,
        event_type,
        subject,
        TelemetryCloudEventDataV1 {
            window_kind,
            window_label,
            kpis,
            series_ids,
            delta_highlights: highlights,
        },
        None,
        cfg,
    )
}
