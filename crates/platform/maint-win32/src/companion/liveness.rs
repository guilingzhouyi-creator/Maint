use crate::network_win::winhttp_request;
pub use maint_core::companion::{
    CompanionLiveProbe, CompanionLivenessLive, check_pause_flag_active, check_pause_flag_active_at,
    evaluate_liveness_response,
};
use maint_core::config::{CompanionLivenessProbeSpec, expand_env_vars};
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

/// Execute a configured loopback/HTTP + JSON semantic liveness probe directly via WinHTTP.
#[must_use]
pub fn probe_companion_liveness_check(probe: &CompanionLivenessProbeSpec) -> CompanionLivenessLive {
    let url = expand_env_vars(probe.url.trim());
    let hdr = if probe.bearer_token_env.trim().is_empty() {
        None
    } else if let Some(token) = resolve_bearer_token(&probe.bearer_token_env, &probe.env_file)
        .filter(|t| t.bytes().all(|b| b.is_ascii_graphic()))
    {
        Some(format!("Authorization: Bearer {token}\r\n"))
    } else {
        return CompanionLivenessLive {
            id: probe.id.clone(),
            ok: false,
            status: None,
            detail: "credential_unavailable".into(),
        };
    };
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
        Err(_) => CompanionLivenessLive {
            id: probe.id.clone(),
            ok: false,
            status: None,
            detail: "request_error".into(),
        },
    }
}
