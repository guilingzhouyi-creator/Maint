use super::types::{MaintTelemetryDigestV1, TelemetryCloudEventDataV1, TelemetryCloudEventV1};
use super::wire_standards::build_otlp_metrics_json;
use maint_core::config::TelemetryDigestCfg;
use maint_core::discovery::resolve_out_dir_from_home;
use maint_core::error::Result;
use maint_core::store::RollingStore;
use maint_core::{now_iso_utc, OutPaths};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static PROCESS_PUSH_SEQ: AtomicU64 = AtomicU64::new(0);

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

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PushCursorMeta {
    pub seq: u64,
    #[serde(rename = "emittedAtUtc")]
    pub emitted_at_utc: String,
}

fn next_push_seq(out_dir: &Path) -> u64 {
    let cur = PROCESS_PUSH_SEQ.load(Ordering::Relaxed);
    if cur > 0 {
        return PROCESS_PUSH_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
    }
    let stream_p = OutPaths::new(out_dir).telemetry_push_stream_jsonl();
    let tail = RollingStore::<serde_json::Value>::new(&stream_p, 1).read_tail(1);
    let seeded = tail
        .first()
        .and_then(|v| {
            v.get("maintseq")
                .or_else(|| v.get("seq"))
                .and_then(serde_json::Value::as_u64)
        })
        .unwrap_or(0);
    let _ = PROCESS_PUSH_SEQ.compare_exchange(0, seeded, Ordering::SeqCst, Ordering::SeqCst);
    PROCESS_PUSH_SEQ.fetch_add(1, Ordering::SeqCst) + 1
}

/// Read the latest monotonic sequence number recorded in `push-stream.jsonl`.
#[must_use]
pub fn read_latest_push_seq(out_dir: &Path) -> u64 {
    let stream_p = OutPaths::new(out_dir).telemetry_push_stream_jsonl();
    RollingStore::<serde_json::Value>::new(&stream_p, 1)
        .read_tail(1)
        .first()
        .and_then(|v| {
            v.get("maintseq")
                .or_else(|| v.get("seq"))
                .and_then(serde_json::Value::as_u64)
        })
        .unwrap_or(0)
}

/// Read CloudEvents v1.0 frames with `maintseq > after_seq` (capped at `limit`) for SSE `Last-Event-ID` or tailing consumers.
#[must_use]
pub fn read_push_stream_since(
    out_dir: &Path,
    after_seq: u64,
    limit: usize,
) -> Vec<TelemetryCloudEventV1> {
    let stream_p = OutPaths::new(out_dir).telemetry_push_stream_jsonl();
    let rows = RollingStore::<TelemetryCloudEventV1>::new(&stream_p, 0).read_all();
    rows.into_iter()
        .filter(|e| e.maintseq > after_seq)
        .take(limit.clamp(1, 500))
        .collect()
}

fn normalize_ce_type(raw: &str) -> String {
    let t = raw.trim();
    if t.starts_with("dev.maint.") {
        t.to_owned()
    } else if t.is_empty() {
        "dev.maint.telemetry.digest.ready.v1".to_owned()
    } else {
        format!("dev.maint.{t}")
    }
}

/// Build a standardized CNCF CloudEvents v1.0 [`TelemetryCloudEventV1`] and dispatch configured sinks (NDJSON, Webhooks, OTLP/HTTP JSON).
pub fn emit_telemetry_push_event(
    out_dir: &Path,
    main_dir: &Path,
    event_type: &str,
    digest: &MaintTelemetryDigestV1,
    cfg: &TelemetryDigestCfg,
) -> Result<PushDispatchOutcome> {
    let paths = OutPaths::new(out_dir);
    let stream_p = paths.telemetry_push_stream_jsonl();
    if !cfg.enabled || !cfg.push.enabled {
        return Ok(PushDispatchOutcome {
            emitted: false,
            seq: read_latest_push_seq(out_dir),
            stream_path: stream_p.display().to_string(),
            webhooks_attempted: 0,
            webhooks_succeeded: 0,
            otlp_attempted: 0,
            otlp_succeeded: 0,
        });
    }

    let seq = next_push_seq(out_dir);
    let mut delta_highlights = Vec::new();
    if let Some(d) = digest.kpis.disk_delta_pct {
        delta_highlights.push(format!(
            "DiskGC {:.2}GB ({d:+.1}%)",
            digest.kpis.disk_reclaimed_gb
        ));
    } else {
        delta_highlights.push(format!("DiskGC {:.2}GB", digest.kpis.disk_reclaimed_gb));
    }
    if let Some(c_hit) = digest.kpis.avg_copy_hit_pct {
        delta_highlights.push(format!("CopyHit {c_hit:.1}%"));
    }
    if digest.kpis.ai_requests > 0 {
        delta_highlights.push(format!(
            "AI Hit {:.1}% (${:.2})",
            digest.kpis.ai_cache_hit_pct, digest.kpis.ai_cost_usd
        ));
    }
    let ce_type = normalize_ce_type(event_type);
    let env = TelemetryCloudEventV1 {
        specversion: "1.0".to_owned(),
        id: maint_core::new_op_id("ce"),
        source: "urn:maint:host-kernel".to_owned(),
        event_type: ce_type.clone(),
        subject: digest.window.kind.clone(),
        time: now_iso_utc(),
        datacontenttype: "application/json".to_owned(),
        dataschema: "maint://telemetry/schema".to_owned(),
        maintseq: seq,
        data: TelemetryCloudEventDataV1 {
            window_kind: digest.window.kind.clone(),
            window_label: digest.window.label.clone(),
            kpis: digest.kpis.clone(),
            series_ids: digest.curves.iter().map(|c| c.id.clone()).collect(),
            delta_highlights,
        },
    };

    if cfg.push.jsonl_stream_enabled {
        let store: RollingStore<TelemetryCloudEventV1> =
            RollingStore::new(&stream_p, cfg.push.jsonl_max_entries.max(16));
        store.append_serialized_capped(&env)?;
    }

    let mut wh_att = 0usize;
    let mut wh_ok = 0usize;
    let mut otlp_att = 0usize;
    let mut otlp_ok = 0usize;
    let has_wh = cfg.push.webhooks.iter().any(|w| w.enabled);
    let has_otlp = cfg.push.otlp_export_endpoints.iter().any(|e| e.enabled);
    if has_wh || has_otlp {
        let pol_opt = maint_core::global_policy_pool()
            .snapshot_for(main_dir)
            .ok()
            .map(|s| s.policy);
        let http_pol = pol_opt
            .as_deref()
            .map(|p| &p.network_profile.http_client)
            .cloned()
            .unwrap_or_default();
        if has_wh {
            let body = serde_json::to_string(&env).unwrap_or_default();
            for wh in &cfg.push.webhooks {
                if !wh.enabled {
                    continue;
                }
                let event_matched = wh.events.is_empty()
                    || wh.events.iter().any(|e| {
                        e == "*"
                            || e.eq_ignore_ascii_case(event_type)
                            || e.eq_ignore_ascii_case(&ce_type)
                    });
                if !event_matched {
                    continue;
                }
                wh_att += 1;
                if let Ok(resp) = maint_win32::winhttp_post_json(
                    wh.url.trim(),
                    None,
                    &body,
                    Some("Content-Type: application/cloudevents+json; charset=utf-8\r\n"),
                    wh.timeout_ms.clamp(200, 15_000) as i32,
                    &http_pol,
                ) {
                    if (200..300).contains(&resp.status) {
                        wh_ok += 1;
                    }
                }
            }
        }
        if has_otlp {
            let otlp_body =
                serde_json::to_string(&build_otlp_metrics_json(digest)).unwrap_or_default();
            for ep in &cfg.push.otlp_export_endpoints {
                if !ep.enabled {
                    continue;
                }
                otlp_att += 1;
                let bearer_hdr = (!ep.bearer_env.trim().is_empty())
                    .then(|| std::env::var(ep.bearer_env.trim()).ok())
                    .flatten()
                    .filter(|s| !s.trim().is_empty())
                    .map(|tok| {
                        format!(
                            "Content-Type: application/json\r\nAuthorization: Bearer {}\r\n",
                            tok.trim()
                        )
                    });
                if let Ok(resp) = maint_win32::winhttp_post_json(
                    ep.url.trim(),
                    None,
                    &otlp_body,
                    bearer_hdr.as_deref(),
                    ep.timeout_ms.clamp(200, 15_000) as i32,
                    &http_pol,
                ) {
                    if (200..300).contains(&resp.status) {
                        otlp_ok += 1;
                    }
                }
            }
        }
    }

    let _ = resolve_out_dir_from_home;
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
