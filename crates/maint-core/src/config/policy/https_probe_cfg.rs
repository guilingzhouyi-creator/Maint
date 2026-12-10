use crate::error::{MaintError, Result};
use crate::rules::is_valid_registry_id;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::SocketAddr;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpsProbeCfg {
    pub enabled: bool,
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
    pub(crate) fn validate(&self) -> Result<()> {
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
        if self.enabled || !self.proxy.is_empty() {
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
    let rest = url.strip_prefix("https://")?;
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => {
            if !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (host, port.parse::<u16>().ok().filter(|port| *port != 0)?)
        }
        None => (authority, 443),
    };
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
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
    let mut bytes = path.bytes();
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
    Some((host, port, if path.is_empty() { "/" } else { path }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{NetworkConfig, NetworkProfileCfg};
    use serde_json::json;
    use std::fs;

    fn enabled_probe() -> HttpsProbeCfg {
        HttpsProbeCfg {
            enabled: true,
            proxy: "127.0.0.1:8329".to_owned(),
            targets: vec![HttpsProbeTarget {
                id: "media".to_owned(),
                url: "https://media.example.org/check".to_owned(),
            }],
            ..HttpsProbeCfg::default()
        }
    }

    #[test]
    fn network_presets_default_to_a_disabled_https_probe() {
        for profile in [
            NetworkProfileCfg::default(),
            NetworkProfileCfg::preset_auto_proxy(),
            NetworkProfileCfg::preset_local_ports(),
            NetworkProfileCfg::preset_proxypair(),
        ] {
            assert_eq!(profile.https_probe, HttpsProbeCfg::default());
            assert!(!profile.https_probe.enabled);
            assert!(profile.https_probe.validate().is_ok());
        }
    }

    #[test]
    fn https_probe_rejects_invalid_targets_proxies_and_thresholds() {
        let valid = enabled_probe();
        assert!(valid.validate().is_ok());
        for proxy in ["", "192.0.2.8:8329", "127.0.0.1:0", "localhost:8329"] {
            let mut cfg = valid.clone();
            cfg.proxy = proxy.to_owned();
            assert!(cfg.validate().is_err(), "proxy {proxy:?}");
        }
        for url in [
            "http://media.example.org/check",
            "https://user@media.example.org/check",
            "https://127.0.0.1/check",
            "https://[::1]/check",
            "https://localhost/check",
            "https://a.localhost/check",
            "https://media.example.org:0/check",
            "https://media.example.org:65536/check",
            "https://media.example.org/check?x=y",
            "https://media.example.org/check#x",
            "https://media.example.org\\check",
            "https://media.example.org/%xx",
        ] {
            let mut cfg = valid.clone();
            cfg.targets[0].url = url.to_owned();
            assert!(cfg.validate().is_err(), "URL {url}");
        }
        let mut cfg = valid.clone();
        cfg.targets.push(HttpsProbeTarget {
            id: "other".to_owned(),
            url: "https://MEDIA.example.org:443/check".to_owned(),
        });
        assert!(cfg.validate().is_err());
        cfg.targets[1].url = "https://other.example.org/".to_owned();
        assert!(cfg.validate().is_ok());
        cfg.targets[1].id = cfg.targets[0].id.clone();
        assert!(cfg.validate().is_err());
        for invalid_fields in [
            json!({"interval_secs": 29}),
            json!({"interval_secs": 601}),
            json!({"failure_threshold": 0}),
            json!({"recovery_threshold": 0}),
            json!({"slow_threshold_ms": 0}),
            json!({"targets": []}),
        ] {
            let mut merged = json!(valid);
            crate::config::merge_json_overlay(&mut merged, invalid_fields);
            let cfg = crate::config::parse_json_value::<HttpsProbeCfg>(&merged);
            assert!(matches!(cfg, Ok(cfg) if cfg.validate().is_err()));
        }
    }

    #[test]
    fn https_probe_local_overlay_is_merged_and_validated() -> Result<()> {
        let home = tempfile::tempdir()?;
        let config_dir = home.path().join("config");
        fs::create_dir(&config_dir)?;
        let mut net = NetworkConfig {
            profile: NetworkProfileCfg::preset_proxypair(),
            ..NetworkConfig::default()
        };
        net.profile.https_probe.proxy = "[::1]:8329".to_owned();
        fs::write(
            config_dir.join("network.json"),
            serde_json::to_string(&net)?,
        )?;
        let local_path = config_dir.join("network.local.json");
        fs::write(
            &local_path,
            serde_json::to_string(&json!({
                "profile": { "https_probe": {
                    "enabled": true,
                    "targets": enabled_probe().targets,
                    "interval_secs": 30,
                } }
            }))?,
        )?;
        let effective = NetworkConfig::load_from_main_dir(home.path())?;
        if effective.profile.preset != "proxypair_doh" {
            return Err(MaintError::InvalidConfig(
                "probe overlay changed the network preset".to_owned(),
            ));
        }
        let expected = HttpsProbeCfg {
            proxy: "[::1]:8329".to_owned(),
            interval_secs: 30,
            ..enabled_probe()
        };
        if effective.profile.https_probe != expected {
            return Err(MaintError::InvalidConfig(format!(
                "unexpected merged probe configuration: {:?}",
                effective.profile.https_probe
            )));
        }
        fs::write(
            local_path,
            r#"{"profile":{"https_probe":{"enabled":true}}}"#,
        )?;
        match NetworkConfig::load_from_main_dir(home.path()) {
            Err(MaintError::InvalidConfig(message))
                if message.contains("network_profile.https_probe.targets") =>
            {
                Ok(())
            }
            Err(err) => Err(err),
            Ok(_) => Err(MaintError::InvalidConfig(
                "probe overlay missing targets was accepted".to_owned(),
            )),
        }
    }
}
