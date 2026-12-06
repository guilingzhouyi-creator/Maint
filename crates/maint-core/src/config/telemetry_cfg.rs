use crate::config::catalog::{
    DEFAULT_DIGEST_PIPE_NAME as CATALOG_PIPE_NAME, DEFAULT_DIGEST_SSE_BIND as CATALOG_SSE_BIND,
    DEFAULT_DIGEST_SSE_PORT as CATALOG_SSE_PORT, DEFAULT_OTLP_ENDPOINT, TASK_PATH_WEEKLY_DIGEST,
    TASK_WEEKLY_DIGEST,
};
use crate::error::{MaintError, Result};
use serde::{Deserialize, Serialize};

pub const DEFAULT_DIGEST_PIPE_NAME: &str = CATALOG_PIPE_NAME;
pub const DEFAULT_DIGEST_SSE_BIND: &str = CATALOG_SSE_BIND;
pub const DEFAULT_DIGEST_SSE_PORT: u16 = CATALOG_SSE_PORT;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DigestWebhookSpec {
    pub id: String,
    pub url: String,
    pub enabled: bool,
    pub events: Vec<String>,
    pub timeout_ms: u64,
}

impl Default for DigestWebhookSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            url: String::new(),
            enabled: false,
            events: vec![
                "dev.maint.telemetry.digest.ready.v1".to_owned(),
                "dev.maint.telemetry.gc.completed.v1".to_owned(),
                "dev.maint.telemetry.audit.completed.v1".to_owned(),
            ],
            timeout_ms: 2_500,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct OtlpEndpointSpec {
    pub id: String,
    pub url: String,
    pub enabled: bool,
    pub bearer_env: String,
    pub timeout_ms: u64,
}

impl Default for OtlpEndpointSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            url: DEFAULT_OTLP_ENDPOINT.to_owned(),
            enabled: false,
            bearer_env: String::new(),
            timeout_ms: 2_500,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DigestPushCfg {
    pub enabled: bool,
    pub jsonl_stream_enabled: bool,
    pub jsonl_max_entries: usize,
    pub mcp_subscribe_enabled: bool,
    pub sse_enabled: bool,
    pub sse_bind_addr: String,
    pub sse_port: u16,
    pub sse_require_bearer: bool,
    pub named_pipe_enabled: bool,
    pub pipe_name: String,
    pub webhooks: Vec<DigestWebhookSpec>,
    pub otlp_export_endpoints: Vec<OtlpEndpointSpec>,
}

impl Default for DigestPushCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            jsonl_stream_enabled: true,
            jsonl_max_entries: 512,
            mcp_subscribe_enabled: true,
            sse_enabled: false,
            sse_bind_addr: DEFAULT_DIGEST_SSE_BIND.to_owned(),
            sse_port: DEFAULT_DIGEST_SSE_PORT,
            sse_require_bearer: true,
            named_pipe_enabled: false,
            pipe_name: DEFAULT_DIGEST_PIPE_NAME.to_owned(),
            webhooks: Vec::new(),
            otlp_export_endpoints: Vec::new(),
        }
    }
}

impl DigestPushCfg {
    #[must_use]
    pub fn resolved_bind_addr(&self) -> &str {
        let s = self.sse_bind_addr.trim();
        if s.is_empty() {
            DEFAULT_DIGEST_SSE_BIND
        } else {
            s
        }
    }

    #[must_use]
    pub fn resolved_pipe_name(&self) -> &str {
        let s = self.pipe_name.trim();
        if s.is_empty() {
            DEFAULT_DIGEST_PIPE_NAME
        } else {
            s
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.jsonl_max_entries == 0 || self.jsonl_max_entries > 20_000 {
            return Err(MaintError::InvalidConfig(format!(
                "telemetry_digest.push.jsonl_max_entries must be 1..=20000 (got {})",
                self.jsonl_max_entries
            )));
        }
        let bind = self.resolved_bind_addr();
        if !matches!(bind, "127.0.0.1" | "::1" | "localhost") {
            return Err(MaintError::InvalidConfig(format!(
                "telemetry_digest.push.sse_bind_addr must be loopback (`127.0.0.1`, `::1`, or `localhost`; got `{bind}`)"
            )));
        }
        let pipe = self.resolved_pipe_name();
        if !pipe.to_ascii_lowercase().starts_with(r"\\.\pipe\maint") {
            return Err(MaintError::InvalidConfig(format!(
                "telemetry_digest.push.pipe_name must start with `\\\\.\\pipe\\Maint` (got `{pipe}`)"
            )));
        }
        for wh in &self.webhooks {
            if wh.id.trim().is_empty() {
                return Err(MaintError::InvalidConfig(
                    "telemetry_digest.push.webhooks[].id must not be empty".to_owned(),
                ));
            }
            let url = wh.url.trim();
            let low = url.to_ascii_lowercase();
            let valid_scheme = low.starts_with("https://")
                || low.starts_with("http://127.0.0.1")
                || low.starts_with("http://localhost");
            if wh.enabled && !valid_scheme {
                return Err(MaintError::InvalidConfig(format!(
                    "webhook `{}` URL must use `https://` or loopback `http://127.0.0.1|localhost` (got `{url}`)",
                    wh.id
                )));
            }
            if wh.timeout_ms == 0 || wh.timeout_ms > 30_000 {
                return Err(MaintError::InvalidConfig(format!(
                    "webhook `{}` timeout_ms must be 1..=30000 (got {})",
                    wh.id, wh.timeout_ms
                )));
            }
        }
        for ep in &self.otlp_export_endpoints {
            if ep.id.trim().is_empty() {
                return Err(MaintError::InvalidConfig(
                    "telemetry_digest.push.otlp_export_endpoints[].id must not be empty".to_owned(),
                ));
            }
            let url = ep.url.trim();
            let low = url.to_ascii_lowercase();
            let valid_scheme = low.starts_with("https://")
                || low.starts_with("http://127.0.0.1")
                || low.starts_with("http://localhost")
                || low.starts_with("http://[::1]");
            if ep.enabled && !valid_scheme {
                return Err(MaintError::InvalidConfig(format!(
                    "otlp endpoint `{}` URL must use `https://` or loopback `http://127.0.0.1|localhost|[::1]` (got `{url}`)",
                    ep.id
                )));
            }
            if ep.timeout_ms == 0 || ep.timeout_ms > 30_000 {
                return Err(MaintError::InvalidConfig(format!(
                    "otlp endpoint `{}` timeout_ms must be 1..=30000 (got {})",
                    ep.id, ep.timeout_ms
                )));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryDigestCfg {
    pub enabled: bool,
    pub default_window: String,
    pub custom_days: f64,
    pub week_start_day: String,
    pub timezone_mode: String,
    pub tz_offset_minutes: Option<i32>,
    pub refresh_interval_sec: u64,
    pub history_max_entries: usize,
    pub emit_snapshot_file: bool,
    pub openmetrics_enabled: bool,
    pub otlp_http_json_enabled: bool,
    pub schema_discovery_enabled: bool,
    pub compare_previous_period: bool,
    pub scheduled_weekly_digest: bool,
    pub task_name: String,
    pub push: DigestPushCfg,
}

impl Default for TelemetryDigestCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            default_window: "rolling_7d".to_owned(),
            custom_days: 7.0,
            week_start_day: "Mon".to_owned(),
            timezone_mode: "local".to_owned(),
            tz_offset_minutes: None,
            refresh_interval_sec: 900,
            history_max_entries: 365,
            emit_snapshot_file: true,
            openmetrics_enabled: true,
            otlp_http_json_enabled: true,
            schema_discovery_enabled: true,
            compare_previous_period: true,
            scheduled_weekly_digest: false,
            task_name: format!(r"\{}", TASK_WEEKLY_DIGEST),
            push: DigestPushCfg::default(),
        }
    }
}

impl TelemetryDigestCfg {
    #[must_use]
    pub fn resolved_digest_task_name(&self) -> &str {
        let s = self.task_name.trim();
        if s.is_empty() {
            TASK_PATH_WEEKLY_DIGEST
        } else {
            s
        }
    }
    pub fn validate(&self) -> Result<()> {
        let w = self.default_window.trim().to_ascii_lowercase();
        if !matches!(
            w.as_str(),
            "rolling_7d"
                | "calendar_week"
                | "rolling_24h"
                | "rolling_14d"
                | "rolling_30d"
                | "custom_days"
        ) {
            return Err(MaintError::InvalidConfig(format!(
                "telemetry_digest.default_window `{}` must be one of rolling_7d|calendar_week|rolling_24h|rolling_14d|rolling_30d|custom_days",
                self.default_window
            )));
        }
        if !self.custom_days.is_finite() || self.custom_days <= 0.0 || self.custom_days > 3650.0 {
            return Err(MaintError::InvalidConfig(format!(
                "telemetry_digest.custom_days must be in (0, 3650] (got {})",
                self.custom_days
            )));
        }
        let wd = self.week_start_day.trim().to_ascii_lowercase();
        if !matches!(
            wd.as_str(),
            "mon" | "tue" | "wed" | "thu" | "fri" | "sat" | "sun" | "monday" | "sunday"
        ) {
            return Err(MaintError::InvalidConfig(format!(
                "telemetry_digest.week_start_day invalid: `{}`",
                self.week_start_day
            )));
        }
        let tz = self.timezone_mode.trim().to_ascii_lowercase();
        if !matches!(tz.as_str(), "local" | "utc" | "offset") {
            return Err(MaintError::InvalidConfig(format!(
                "telemetry_digest.timezone_mode must be local|utc|offset (got `{}`)",
                self.timezone_mode
            )));
        }
        if let Some(off) = self.tz_offset_minutes {
            if !(-720..=840).contains(&off) {
                return Err(MaintError::InvalidConfig(format!(
                    "telemetry_digest.tz_offset_minutes out of range -720..=840 (got {off})"
                )));
            }
        }
        if self.refresh_interval_sec < 60 || self.refresh_interval_sec > 86_400 {
            return Err(MaintError::InvalidConfig(format!(
                "telemetry_digest.refresh_interval_sec must be 60..=86400 (got {})",
                self.refresh_interval_sec
            )));
        }
        if self.history_max_entries == 0 || self.history_max_entries > 10_000 {
            return Err(MaintError::InvalidConfig(format!(
                "telemetry_digest.history_max_entries must be 1..=10000 (got {})",
                self.history_max_entries
            )));
        }
        self.push.validate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_digest_cfg_validates_loopback_pipe_and_windows() {
        let def = TelemetryDigestCfg::default();
        assert!(def.validate().is_ok());

        let mut bad_bind = def.clone();
        bad_bind.push.sse_bind_addr = "0.0.0.0".to_owned();
        assert!(bad_bind.validate().is_err());

        let mut bad_pipe = def.clone();
        bad_pipe.push.pipe_name = r"\\.\pipe\OtherApp".to_owned();
        assert!(bad_pipe.validate().is_err());

        let mut bad_wh = def.clone();
        bad_wh.push.webhooks.push(DigestWebhookSpec {
            id: "ext".to_owned(),
            url: "http://example.com/hook".to_owned(),
            enabled: true,
            ..Default::default()
        });
        assert!(bad_wh.validate().is_err());

        let mut good_wh = def;
        good_wh.push.webhooks.push(DigestWebhookSpec {
            id: "local-ui".to_owned(),
            url: "http://127.0.0.1:4100/hook".to_owned(),
            enabled: true,
            ..Default::default()
        });
        assert!(good_wh.validate().is_ok());
    }
}
