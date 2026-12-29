//! Pure read-only CloudEvents v1.0.2 DTO builders and push-stream tail readers (zero I/O writes or HTTP sockets).

use super::types::{MaintTelemetryDigestV1, TelemetryCloudEventDataV1, TelemetryCloudEventV1};
use maint_core::error::{MaintError, Result};
use maint_core::store::RollingStore;
use maint_core::{OutPaths, UtcTimestamp, new_op_id};
use std::path::Path;

/// Default RFC 3986 absolute schema base URI used when no explicit `schema_base_uri` is configured.
pub const DEFAULT_CLOUDEVENT_SCHEMA_BASE_URI: &str =
    "https://maint.local/schemas/telemetry-v1.json";

/// Normalize a CloudEvents `type` identifier into the `dev.maint.*` namespace.
#[must_use]
pub fn normalize_cloud_event_type(raw: &str) -> String {
    let t = raw.trim();
    if t.starts_with("dev.maint.") {
        t.to_owned()
    } else if t.is_empty() {
        "dev.maint.telemetry.digest.ready.v1".to_owned()
    } else {
        format!("dev.maint.{t}")
    }
}

/// Validate and construct a strict RFC 3986 absolute URI for CloudEvents v1.0.2 `dataschema`.
pub fn build_cloud_event_dataschema(
    schema_base_uri: Option<&str>,
    fragment: Option<&str>,
) -> Result<String> {
    let raw_base = schema_base_uri
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_CLOUDEVENT_SCHEMA_BASE_URI);
    let base = raw_base.split('#').next().unwrap_or(raw_base).trim();
    let Some((scheme, rest)) = base.split_once("://") else {
        return Err(MaintError::InvalidConfig(format!(
            "CloudEvents dataschema must be an absolute RFC 3986 URI (got `{raw_base}`)"
        )));
    };
    let scheme_ok = !scheme.is_empty()
        && scheme
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if !scheme_ok || host.is_empty() || base.contains(char::is_whitespace) {
        return Err(MaintError::InvalidConfig(format!(
            "invalid CloudEvents dataschema base URI `{raw_base}`"
        )));
    }
    let frag = fragment
        .map(str::trim)
        .map(|f| f.trim_start_matches('#'))
        .filter(|f| !f.is_empty())
        .unwrap_or("/$defs/TelemetryCloudEventDataV1");
    Ok(format!("{base}#{frag}"))
}

/// Build [`TelemetryCloudEventDataV1`] highlights strictly from [`MaintTelemetryDigestV1`] (zero writes).
#[must_use]
pub fn build_digest_cloud_event_data(digest: &MaintTelemetryDigestV1) -> TelemetryCloudEventDataV1 {
    let mut delta_highlights = Vec::new();
    if let Some(d) = digest.kpis.storage_delta_pct {
        delta_highlights.push(format!(
            "StorageReclaim {:.2} GiB ({d:+.1}%)",
            digest.kpis.storage_reclaimed_gib
        ));
    } else {
        delta_highlights.push(format!(
            "StorageReclaim {:.2} GiB",
            digest.kpis.storage_reclaimed_gib
        ));
    }
    if let Some(c_hit) = digest.kpis.avg_copy_hit_pct {
        delta_highlights.push(format!("CopyReadHit {c_hit:.1}%"));
    }
    if digest.kpis.ai_requests > 0 {
        delta_highlights.push(format!(
            "AI CacheHit {:.1}% (${:.2})",
            digest.kpis.ai_cache_hit_pct, digest.kpis.ai_cost_usd
        ));
    }
    TelemetryCloudEventDataV1 {
        window_kind: digest.window.kind.clone(),
        window_label: digest.window.label.clone(),
        kpis: digest.kpis.clone(),
        series_ids: digest.curves.iter().map(|c| c.id.clone()).collect(),
        delta_highlights,
    }
}

/// Build a validated CNCF CloudEvents v1.0.2 [`TelemetryCloudEventV1`] DTO without performing any I/O.
pub fn build_cloud_event_envelope(
    seq: u64,
    event_type: &str,
    subject: &str,
    data: TelemetryCloudEventDataV1,
    schema_base_uri: Option<&str>,
    timestamp: Option<UtcTimestamp>,
) -> Result<TelemetryCloudEventV1> {
    let dataschema = build_cloud_event_dataschema(schema_base_uri, None)?;
    let ts = timestamp.unwrap_or_else(UtcTimestamp::now);
    Ok(TelemetryCloudEventV1 {
        specversion: "1.0".to_owned(),
        id: new_op_id("ce"),
        source: "urn:maint:host-kernel".to_owned(),
        event_type: normalize_cloud_event_type(event_type),
        subject: subject.to_owned(),
        time: ts.to_iso_z(),
        datacontenttype: "application/json".to_owned(),
        dataschema,
        maintseq: seq,
        data,
    })
}

/// Serialize a [`TelemetryCloudEventV1`] fail-closed (never emits silent empty string on serialization error).
pub fn serialize_cloud_event_json(event: &TelemetryCloudEventV1) -> Result<String> {
    Ok(serde_json::to_string(event)?)
}

/// Read the latest monotonic sequence number recorded in `push-stream.jsonl` (pure read-only).
#[must_use]
pub fn read_latest_push_seq(out_dir: &Path) -> u64 {
    #[derive(serde::Deserialize, serde::Serialize)]
    struct PushSeqRow {
        #[serde(default)]
        maintseq: u64,
    }
    let stream_p = OutPaths::new(out_dir).telemetry_push_stream_jsonl();
    RollingStore::<PushSeqRow>::new(&stream_p, 1)
        .read_tail(1)
        .first()
        .map_or(0, |r| r.maintseq)
}

/// Read CloudEvents v1.0.2 frames with `maintseq > after_seq` (capped at `limit`) for SSE/IPC replay (pure read-only).
#[must_use]
pub fn read_push_stream_since(
    out_dir: &Path,
    after_seq: u64,
    limit: usize,
) -> Vec<TelemetryCloudEventV1> {
    let max_items = limit.clamp(1, 500);
    let stream_p = OutPaths::new(out_dir).telemetry_push_stream_jsonl();
    // The store visits newest first. Keep the earliest page after the
    // cursor even if the unread suffix spans many batches.
    let mut page = std::collections::VecDeque::new();
    RollingStore::<TelemetryCloudEventV1>::new(&stream_p, 1).for_each_tail_until(
        usize::MAX,
        |ev| {
            if ev.maintseq <= after_seq {
                return true;
            }
            if page.len() == max_items {
                page.pop_back();
            }
            page.push_front(ev);
            false
        },
    );
    page.into()
}
