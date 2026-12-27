use super::*;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct DohDefaultsCfg {
    pub server: String,
    pub secondary: String,
    pub template: String,
    pub ipv6_server: String,
    pub ipv6_secondary: String,
    pub ipv6_template: String,
}

impl DohDefaultsCfg {
    /// Neutral opt-in DoH bootstrap template (host-specific resolvers belong in `network.local.json`).
    #[must_use]
    pub fn preset_relay_doh() -> Self {
        Self::default()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct HttpClientPolicyCfg {
    pub user_agent: String,
    pub proxy_bypass: String,
    pub no_proxy: String,
    pub session_pool_max: usize,
    pub max_response_bytes: usize,
}

impl Default for HttpClientPolicyCfg {
    fn default() -> Self {
        Self {
            user_agent: crate::config::catalog::DEFAULT_HTTP_USER_AGENT.to_owned(),
            proxy_bypass: crate::config::catalog::DEFAULT_PROXY_BYPASS.to_owned(),
            no_proxy: crate::config::catalog::LOCALHOST_BYPASS_DEFAULT.to_owned(),
            session_pool_max: crate::config::catalog::RANGE_HTTP_CLIENT_SESSION_POOL_MAX.default,
            max_response_bytes: crate::config::catalog::LIMIT_HTTP_MAX_RESPONSE_BYTES.default,
        }
    }
}

impl HttpClientPolicyCfg {
    #[must_use]
    pub fn resolved_user_agent(&self) -> &str {
        non_empty_trimmed(
            &self.user_agent,
            crate::config::catalog::DEFAULT_HTTP_USER_AGENT,
        )
    }

    #[must_use]
    pub fn resolved_proxy_bypass(&self) -> &str {
        non_empty_trimmed(
            &self.proxy_bypass,
            crate::config::catalog::DEFAULT_PROXY_BYPASS,
        )
    }

    #[must_use]
    pub fn resolved_no_proxy(&self) -> &str {
        non_empty_trimmed(
            &self.no_proxy,
            crate::config::catalog::LOCALHOST_BYPASS_DEFAULT,
        )
    }

    #[must_use]
    pub fn resolved_session_pool_max(&self) -> usize {
        crate::config::catalog::RANGE_HTTP_CLIENT_SESSION_POOL_MAX.resolve(self.session_pool_max)
    }

    #[must_use]
    pub fn resolved_max_response_bytes(&self) -> usize {
        crate::config::catalog::LIMIT_HTTP_MAX_RESPONSE_BYTES.resolve(self.max_response_bytes)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct NetworkLogRotationCfg {
    /// Directory scope: `"root"` or `"archive"`.
    pub scope: String,
    pub file_name: String,
    pub max_bytes: u64,
    pub keep_files: usize,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct DohGuardPolicyCfg {
    pub browser_registry_keys: Vec<String>,
    pub browser_doh_templates: Vec<String>,
    pub browser_preferred_languages: String,
    pub disable_quic: bool,
    pub disable_non_proxied_udp: bool,
    pub enforce_privacy_policies: bool,
    pub location_service_name: String,
    pub stale_servers_to_purge: Vec<String>,
    pub probe_domains: Vec<String>,
    pub probe_timeout_sec: u64,
    pub retry_delay_sec: u64,
    pub failopen_cooldown_minutes: i64,
    pub restart_flag_file: String,
}

impl Default for DohGuardPolicyCfg {
    fn default() -> Self {
        Self {
            browser_registry_keys: Vec::new(),
            browser_doh_templates: Vec::new(),
            browser_preferred_languages: String::new(),
            disable_quic: false,
            disable_non_proxied_udp: false,
            enforce_privacy_policies: true,
            location_service_name: crate::config::catalog::DEFAULT_LOCATION_SERVICE_NAME.to_owned(),
            stale_servers_to_purge: Vec::new(),
            probe_domains: vec![crate::config::catalog::DEFAULT_DOH_PROBE_DOMAIN.to_owned()],
            probe_timeout_sec: crate::config::catalog::RANGE_DOH_PROBE_TIMEOUT_SEC.default,
            retry_delay_sec: crate::config::catalog::RANGE_DOH_RETRY_DELAY_SEC.default,
            failopen_cooldown_minutes: crate::config::catalog::RANGE_DOH_FAILOPEN_COOLDOWN_MIN
                .default,
            restart_flag_file: String::new(),
        }
    }
}

impl DohGuardPolicyCfg {
    #[must_use]
    pub fn preset_relay_doh() -> Self {
        Self {
            browser_registry_keys: crate::pal::platform_ports()
                .profile
                .browser_policy_registry_keys()
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            browser_doh_templates: Vec::new(),
            browser_preferred_languages:
                crate::config::catalog::DEFAULT_BROWSER_PREFERRED_LANGUAGES.to_owned(),
            disable_quic: true,
            disable_non_proxied_udp: true,
            enforce_privacy_policies: true,
            location_service_name: crate::config::catalog::DEFAULT_LOCATION_SERVICE_NAME.to_owned(),
            stale_servers_to_purge: Vec::new(),
            probe_domains: vec![crate::config::catalog::DEFAULT_DOH_PROBE_DOMAIN.to_owned()],
            probe_timeout_sec: crate::config::catalog::RANGE_DOH_PROBE_TIMEOUT_SEC.default,
            retry_delay_sec: crate::config::catalog::RANGE_DOH_RETRY_DELAY_SEC.default,
            failopen_cooldown_minutes: crate::config::catalog::RANGE_DOH_FAILOPEN_COOLDOWN_MIN
                .default,
            restart_flag_file: crate::config::catalog::DEFAULT_DOH_RESTART_FLAG_FILE.to_owned(),
        }
    }

    #[must_use]
    pub fn resolved_probe_domains(&self) -> Vec<&str> {
        let clean: Vec<&str> = self
            .probe_domains
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if clean.is_empty() {
            vec!["example.com"]
        } else {
            clean
        }
    }

    #[must_use]
    pub fn resolved_probe_timeout_sec(&self) -> u64 {
        crate::config::catalog::RANGE_DOH_PROBE_TIMEOUT_SEC.resolve(self.probe_timeout_sec)
    }

    #[must_use]
    pub fn resolved_retry_delay_sec(&self) -> u64 {
        crate::config::catalog::RANGE_DOH_RETRY_DELAY_SEC.resolve(self.retry_delay_sec)
    }

    #[must_use]
    pub fn resolved_failopen_cooldown_minutes(&self) -> i64 {
        crate::config::catalog::RANGE_DOH_FAILOPEN_COOLDOWN_MIN
            .resolve_pos(self.failopen_cooldown_minutes)
    }

    #[must_use]
    pub fn resolved_location_service_name(&self) -> &str {
        let s = self.location_service_name.trim();
        if s.is_empty() { "lfsvc" } else { s }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct SupervisorPolicyCfg {
    pub bridge_exe_candidates: Vec<String>,
    pub bridge_profile_candidates: Vec<String>,
    pub bridge_cli_args: Vec<String>,
    pub bridge_hash_rel_path: String,
    pub packet_driver_service: String,
    pub packet_driver_sys_file: String,
    pub conflict_av_processes: Vec<String>,
    pub portproxy_fw_rule_prefix: String,
    pub portproxy_remote_cidrs: String,
    pub cleanup_firewall_rules: Vec<String>,
    pub tcpip6_disabled_components: Option<u32>,
    pub tcp_fin_wait2_delay: Option<u32>,
    pub tcp_timed_wait_delay: Option<u32>,
    pub tcp_max_user_port: Option<u32>,
    pub wsl_proxy_disable_flag: String,
    pub log_rotations: Vec<NetworkLogRotationCfg>,
}

impl Default for SupervisorPolicyCfg {
    fn default() -> Self {
        Self {
            bridge_exe_candidates: Vec::new(),
            bridge_profile_candidates: Vec::new(),
            bridge_cli_args: Vec::new(),
            bridge_hash_rel_path: String::new(),
            packet_driver_service: String::new(),
            packet_driver_sys_file: String::new(),
            conflict_av_processes: Vec::new(),
            portproxy_fw_rule_prefix: crate::config::catalog::DEFAULT_PORTPROXY_FW_RULE_PREFIX
                .to_owned(),
            portproxy_remote_cidrs: crate::config::catalog::DEFAULT_PORTPROXY_REMOTE_CIDRS
                .to_owned(),
            cleanup_firewall_rules: Vec::new(),
            tcpip6_disabled_components: None,
            tcp_fin_wait2_delay: None,
            tcp_timed_wait_delay: None,
            tcp_max_user_port: None,
            wsl_proxy_disable_flag: crate::config::catalog::FILE_WSL_PROXY_DISABLED_FLAG.to_owned(),
            log_rotations: Vec::new(),
        }
    }
}

impl SupervisorPolicyCfg {
    #[must_use]
    pub fn resolved_portproxy_fw_rule_prefix(&self) -> &str {
        let s = self.portproxy_fw_rule_prefix.trim();
        if s.is_empty() {
            crate::config::catalog::DEFAULT_PORTPROXY_FW_RULE_PREFIX
        } else {
            s
        }
    }

    #[must_use]
    pub fn resolved_portproxy_remote_cidrs(&self) -> &str {
        let s = self.portproxy_remote_cidrs.trim();
        if s.is_empty() {
            crate::config::catalog::DEFAULT_PORTPROXY_REMOTE_CIDRS
        } else {
            s
        }
    }

    #[must_use]
    pub fn resolved_bridge_label(&self) -> &str {
        if let Some(first) = self.bridge_exe_candidates.first() {
            let trimmed = first.trim();
            if !trimmed.is_empty() {
                let leaf = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
                let stem = crate::math::strip_exe_suffix(leaf);
                if !stem.is_empty() {
                    return stem;
                }
            }
        }
        "bridge"
    }

    /// Neutral opt-in relay supervisor template (host-specific binaries/drivers belong in `network.local.json`).
    #[must_use]
    pub fn preset_relay_doh() -> Self {
        Self {
            bridge_exe_candidates: Vec::new(),
            bridge_profile_candidates: Vec::new(),
            bridge_cli_args: vec![
                "--config".to_owned(),
                "{profile}".to_owned(),
                "--silent".to_owned(),
            ],
            bridge_hash_rel_path: "archive/bridge-cli.sha256".to_owned(),
            packet_driver_service: String::new(),
            packet_driver_sys_file: String::new(),
            conflict_av_processes: Vec::new(),
            portproxy_fw_rule_prefix: crate::config::catalog::DEFAULT_PORTPROXY_FW_RULE_PREFIX
                .to_owned(),
            portproxy_remote_cidrs: crate::config::catalog::DEFAULT_PORTPROXY_REMOTE_CIDRS
                .to_owned(),
            cleanup_firewall_rules: vec![
                "Maint-NetStack-Default-Block-Direct-IPv6-Outbound".to_owned(),
                "Maint-NetStack-Default-Allow-Proxy-IPv6-Outbound".to_owned(),
            ],
            tcpip6_disabled_components: Some(40),
            tcp_fin_wait2_delay: Some(30),
            tcp_timed_wait_delay: Some(30),
            tcp_max_user_port: Some(65534),
            wsl_proxy_disable_flag: crate::config::catalog::FILE_WSL_PROXY_DISABLED_FLAG.to_owned(),
            log_rotations: vec![
                NetworkLogRotationCfg {
                    scope: "root".to_owned(),
                    file_name: crate::config::catalog::FILE_SERVICE_LOG.to_owned(),
                    max_bytes: 2 * 1024 * 1024,
                    keep_files: 6,
                },
                NetworkLogRotationCfg {
                    scope: "root".to_owned(),
                    file_name: "cascade.log".to_owned(),
                    max_bytes: 512 * 1024,
                    keep_files: 5,
                },
                NetworkLogRotationCfg {
                    scope: "root".to_owned(),
                    file_name: "stack.log".to_owned(),
                    max_bytes: 512 * 1024,
                    keep_files: 5,
                },
                NetworkLogRotationCfg {
                    scope: "root".to_owned(),
                    file_name: crate::config::catalog::FILE_TIMEZONE_CASCADE_LOG.to_owned(),
                    max_bytes: crate::config::catalog::DEFAULT_USER_DAEMON_LOG_MAX_BYTES,
                    keep_files: crate::config::catalog::DEFAULT_USER_DAEMON_LOG_KEEP_FILES,
                },
                NetworkLogRotationCfg {
                    scope: "root".to_owned(),
                    file_name: crate::config::catalog::FILE_BRIDGE_LOG.to_owned(),
                    max_bytes: crate::config::catalog::DEFAULT_BRIDGE_LOG_MAX_BYTES,
                    keep_files: crate::config::catalog::DEFAULT_BRIDGE_LOG_KEEP_FILES,
                },
                NetworkLogRotationCfg {
                    scope: "root".to_owned(),
                    file_name: crate::config::catalog::FILE_BRIDGE_ERROR_LOG.to_owned(),
                    max_bytes: crate::config::catalog::DEFAULT_BRIDGE_ERROR_LOG_MAX_BYTES,
                    keep_files: crate::config::catalog::DEFAULT_BRIDGE_ERROR_LOG_KEEP_FILES,
                },
                NetworkLogRotationCfg {
                    scope: "root".to_owned(),
                    file_name: "runner.log".to_owned(),
                    max_bytes: 1024 * 1024,
                    keep_files: 3,
                },
                NetworkLogRotationCfg {
                    scope: "root".to_owned(),
                    file_name: "fatal.log".to_owned(),
                    max_bytes: 1024 * 1024,
                    keep_files: 3,
                },
                NetworkLogRotationCfg {
                    scope: "archive".to_owned(),
                    file_name: "dns-guard.log".to_owned(),
                    max_bytes: 512 * 1024,
                    keep_files: 5,
                },
            ],
        }
    }
}
