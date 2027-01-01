use crate::error::{MaintError, Result};
use crate::rules::is_valid_registry_id;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::SocketAddr;

/// Transport mode for periodic HTTPS connectivity probes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpsProbeMode {
    #[default]
    HttpProxy,
    Socks5,
    Direct,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpsProbeCfg {
    pub enabled: bool,
    pub mode: HttpsProbeMode,
    pub proxy: String,
    pub targets: Vec<HttpsProbeTarget>,
    pub interval_secs: u64,
    pub failure_threshold: u32,
    pub recovery_threshold: u32,
    pub slow_threshold_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpsProbeTarget {
    pub id: String,
    pub url: String,
}

impl Default for HttpsProbeCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: HttpsProbeMode::HttpProxy,
            proxy: String::new(),
            targets: Vec::new(),
            interval_secs: 60,
            failure_threshold: 3,
            recovery_threshold: 2,
            slow_threshold_ms: None,
        }
    }
}

impl HttpsProbeCfg {
    pub fn validate(&self) -> Result<()> {
        let invalid =
            |field| MaintError::InvalidConfig(format!("network_profile.https_probe.{field}"));
        if !(30..=600).contains(&self.interval_secs) {
            return Err(invalid("interval_secs must be between 30 and 600"));
        }
        if self.failure_threshold == 0 {
            return Err(invalid("failure_threshold must be positive"));
        }
        if self.recovery_threshold == 0 {
            return Err(invalid("recovery_threshold must be positive"));
        }
        if self.slow_threshold_ms == Some(0) {
            return Err(invalid("slow_threshold_ms must be positive when set"));
        }
        let needs_proxy = !matches!(self.mode, HttpsProbeMode::Direct);
        if (needs_proxy && self.enabled) || !self.proxy.is_empty() {
            let valid_proxy = self
                .proxy
                .parse::<SocketAddr>()
                .is_ok_and(|addr| addr.ip().is_loopback() && addr.port() != 0);
            if !valid_proxy {
                return Err(invalid(
                    "proxy must be a loopback IP address and nonzero port",
                ));
            }
        }
        if self.targets.len() > 4 || (self.enabled && self.targets.is_empty()) {
            return Err(invalid(
                "targets must contain 1 to 4 entries when enabled (at most 4 when disabled)",
            ));
        }
        let mut ids = BTreeSet::new();
        let mut urls = BTreeSet::new();
        for target in &self.targets {
            if target.id != target.id.trim()
                || !is_valid_registry_id(&target.id)
                || !ids.insert(&target.id)
            {
                return Err(invalid("targets must have unique registry IDs"));
            }
            let Some(url) = parse_https_probe_target(&target.url) else {
                return Err(invalid(
                    "targets must be HTTPS URLs with a DNS name, optional nonzero port and path",
                ));
            };
            if !urls.insert(url) {
                return Err(invalid("targets must have unique URLs"));
            }
        }
        Ok(())
    }
}

/// Parses an HTTPS connectivity probe target into DNS hostname, port, and request path.
/// The host is lowercase without a trailing dot and omitted port and path become `443` and `/`.
// The host alphabet also rules out userinfo, bracketed IPs and ambiguous WinHTTP separators.
#[must_use]
pub fn parse_https_probe_target(url: &str) -> Option<(String, u16, &str)> {
    let parts = crate::net_url::parse_http_url(url.trim(), false, true).ok()?;
    let host = parts
        .host
        .strip_suffix('.')
        .unwrap_or(parts.host)
        .to_ascii_lowercase();
    let (_, tld) = host.rsplit_once('.')?;
    if host.len() > 253
        || !tld.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        || tld == "localhost"
        || host == "localhost.localdomain"
        || !host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    // URI path characters, with complete percent escapes. Query, fragment, and backslash are excluded.
    let mut bytes = parts.path.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            if !bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
                || !bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
            {
                return None;
            }
        } else if !b.is_ascii_alphanumeric() && !b"/-._~!$&'()*+,;=:@".contains(&b) {
            return None;
        }
    }
    Some((host, parts.port, parts.path))
}
