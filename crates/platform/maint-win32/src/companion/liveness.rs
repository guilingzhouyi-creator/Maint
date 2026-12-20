use crate::network_win::winhttp_request;
use maint_core::config::{CompanionLivenessProbeSpec, expand_env_vars};
use maint_core::sync::read_json_no_bom;
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionLivenessLive {
    pub id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionLiveProbe {
    pub id: String,
    pub enabled: bool,
    pub dependency_up: bool,
    pub dependency_port_open: bool,
    pub dependency_proc_alive: bool,
    pub all_companions_up: bool,
    pub any_companion_up: bool,
    pub semantic_healthy: bool,
    pub listening_ports: Vec<u16>,
    pub paused: bool,
    pub paused_by: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub liveness: Vec<CompanionLivenessLive>,
}

#[doc(hidden)]
pub fn check_pause_flag_active_at(path: &Path, now_unix: i64) -> bool {
    if !path.is_file() {
        return false;
    }
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        let Ok(v) = read_json_no_bom::<Value>(path) else {
            return false;
        };
        if !v.get("enabled").and_then(Value::as_bool).unwrap_or(false) {
            return false;
        }
        // INTEROP_EXTERNAL: external pause flag files accept snake_case and camelCase expiry fields.
        let exp = v
            .get("expires_at")
            .or_else(|| v.get("expiresAt"))
            .and_then(|x| {
                x.as_i64()
                    .or_else(|| x.as_f64().map(|f| f as i64))
                    .or_else(|| x.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
            })
            .unwrap_or(0);
        if exp > 0 && now_unix >= exp {
            return false;
        }
        // INTEROP_EXTERNAL: external pause flag files accept camelCase and snake_case RFC3339 timestamps.
        if let Some(iso) = v
            .get("expiresAtUtc")
            .or_else(|| v.get("expires_at_utc"))
            .and_then(Value::as_str)
            && let Some(dt) = maint_core::parse_rfc3339(iso.trim())
            && now_unix >= dt.timestamp()
        {
            return false;
        }
        return true;
    }
    true
}

#[doc(hidden)]
pub fn check_pause_flag_active(path: &Path) -> bool {
    check_pause_flag_active_at(path, maint_core::UtcTimestamp::now().timestamp())
}

fn resolve_bearer_token(env_key: &str, env_file: &str) -> Option<String> {
    let key = env_key.trim();
    if key.is_empty() {
        return None;
    }
    if let Ok(v) = std::env::var(key) {
        let t = v.trim();
        if !t.is_empty() {
            return Some(t.to_owned());
        }
    }
    let ef = env_file.trim();
    if ef.is_empty() {
        return None;
    }
    let expanded = expand_env_vars(ef);
    let raw = std::fs::read_to_string(expanded).ok()?;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let clean = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        if let Some((k, v)) = clean.split_once('=')
            && k.trim() == key
        {
            let val = v.trim().trim_matches('"').trim_matches('\'').trim();
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
    }
    None
}

/// Evaluate HTTP status & RFC 6901 JSON Pointer assertions for a semantic keep-alive probe.
#[must_use]
pub fn evaluate_liveness_response(
    probe: &CompanionLivenessProbeSpec,
    status: u16,
    body: &[u8],
) -> (bool, String) {
    let want_status = probe.resolved_expected_status();
    if status != want_status {
        return (
            false,
            format!("http_status={status} expected={want_status}"),
        );
    }
    if probe.json_equals.is_empty() {
        return (true, format!("http_status={status}"));
    }
    let Ok(json_val) = maint_core::from_json_bytes::<Value>(body) else {
        return (false, "invalid_json_response".to_owned());
    };
    for (ptr, expected) in &probe.json_equals {
        match json_val.pointer(ptr) {
            Some(actual) if actual == expected => {}
            Some(actual) => {
                return (
                    false,
                    format!("pointer={ptr} got={actual} expected={expected}"),
                );
            }
            None => {
                return (false, format!("missing_pointer={ptr} expected={expected}"));
            }
        }
    }
    (
        true,
        format!(
            "http_status={status} assertions={}",
            probe.json_equals.len()
        ),
    )
}

/// Execute a configured loopback/HTTP + JSON semantic liveness probe directly via WinHTTP.
#[must_use]
pub fn probe_companion_liveness_check(probe: &CompanionLivenessProbeSpec) -> CompanionLivenessLive {
    let url = expand_env_vars(probe.url.trim());
    let hdr = resolve_bearer_token(&probe.bearer_token_env, &probe.env_file)
        .map(|tok| format!("Authorization: Bearer {tok}\r\n"));
    let timeout_i32 = i32::try_from(probe.resolved_timeout_ms()).unwrap_or(3000);
    match winhttp_request(
        probe.resolved_method(),
        &url,
        None,
        hdr.as_deref(),
        timeout_i32,
    ) {
        Ok(resp) => {
            let status_u16 = u16::try_from(resp.status).unwrap_or(0);
            let (ok, detail) = evaluate_liveness_response(probe, status_u16, &resp.body);
            CompanionLivenessLive {
                id: probe.id.clone(),
                ok,
                status: Some(status_u16),
                detail,
            }
        }
        Err(e) => CompanionLivenessLive {
            id: probe.id.clone(),
            ok: false,
            status: None,
            detail: format!("request_error={e}"),
        },
    }
}
