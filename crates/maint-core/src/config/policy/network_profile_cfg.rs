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
    /// Optional preset carrying AliDNS/DNSPod IPv4 bootstrap defaults for ProxyPair users.
    #[must_use]
    pub fn preset_proxypair() -> Self {
        Self {
            server: "1.12.12.12".to_owned(),
            secondary: "120.53.53.53".to_owned(),
            template: "https://doh.pub/dns-query".to_owned(),
            ipv6_server: String::new(),
            ipv6_secondary: String::new(),
            ipv6_template: String::new(),
        }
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
            proxy_bypass: "<local>".to_owned(),
            no_proxy: crate::config::catalog::LOCALHOST_BYPASS_DEFAULT.to_owned(),
            session_pool_max: 8,
            max_response_bytes: 2 * 1024 * 1024,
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
        non_empty_trimmed(&self.proxy_bypass, "<local>")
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
        or_pos_usize(self.session_pool_max, 8)
    }

    #[must_use]
    pub fn resolved_max_response_bytes(&self) -> usize {
        or_pos_usize(self.max_response_bytes, 2 * 1024 * 1024)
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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
            location_service_name: "lfsvc".to_owned(),
            stale_servers_to_purge: Vec::new(),
            probe_domains: vec!["example.com".to_owned()],
            probe_timeout_sec: 12,
            retry_delay_sec: 5,
            failopen_cooldown_minutes: 30,
            restart_flag_file: String::new(),
        }
    }
}

impl DohGuardPolicyCfg {
    #[must_use]
    pub fn preset_proxypair() -> Self {
        Self {
            browser_registry_keys: vec![
                crate::config::catalog::REG_POLICY_CHROME.to_owned(),
                crate::config::catalog::REG_POLICY_EDGE.to_owned(),
            ],
            browser_doh_templates: vec![
                "https://223.5.5.5/dns-query{?dns}".to_owned(),
                "https://1.12.12.12/dns-query{?dns}".to_owned(),
                "https://dns.alidns.com/dns-query{?dns}".to_owned(),
                "https://doh.pub/dns-query{?dns}".to_owned(),
            ],
            browser_preferred_languages: "en-US,en".to_owned(),
            disable_quic: true,
            disable_non_proxied_udp: true,
            enforce_privacy_policies: true,
            location_service_name: "lfsvc".to_owned(),
            stale_servers_to_purge: vec![
                "120.53.53.53".to_owned(),
                "223.5.5.5".to_owned(),
                "223.6.6.6".to_owned(),
                "1.12.12.12".to_owned(),
                "2400:3200::1".to_owned(),
            ],
            probe_domains: vec!["example.com".to_owned(), "www.baidu.com".to_owned()],
            probe_timeout_sec: 12,
            retry_delay_sec: 5,
            failopen_cooldown_minutes: 30,
            restart_flag_file: "restart-mihomo.flag".to_owned(),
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
        or_pos_u64(self.probe_timeout_sec, 12)
    }

    #[must_use]
    pub fn resolved_retry_delay_sec(&self) -> u64 {
        or_pos_u64(self.retry_delay_sec, 5)
    }

    #[must_use]
    pub fn resolved_failopen_cooldown_minutes(&self) -> i64 {
        if self.failopen_cooldown_minutes > 0 {
            self.failopen_cooldown_minutes
        } else {
            30
        }
    }

    #[must_use]
    pub fn resolved_location_service_name(&self) -> &str {
        let s = self.location_service_name.trim();
        if s.is_empty() {
            "lfsvc"
        } else {
            s
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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
            wsl_proxy_disable_flag: "wsl-proxy-disabled.flag".to_owned(),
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
    #[must_use]
    pub fn preset_proxypair() -> Self {
        Self {
            bridge_exe_candidates: vec![
                r"%ProgramFiles%\ProxyBridge\ProxyBridge_CLI.exe".to_owned(),
                r"%PROXY_SETUP%\ProxyBridge_CLI.exe".to_owned(),
                r"%PROXY_ROOT%\ProxyBridge_CLI.exe".to_owned(),
            ],
            bridge_profile_candidates: vec![
                r"%LOCALAPPDATA%\ProxyBridge\antigravity.pbprofile".to_owned(),
                r"%PROXY_SETUP%\antigravity.pbprofile".to_owned(),
            ],
            bridge_cli_args: vec![
                "--config".to_owned(),
                "{profile}".to_owned(),
                "--silent".to_owned(),
            ],
            bridge_hash_rel_path: r"archive\proxybridge-cli.sha256".to_owned(),
            packet_driver_service: "WinDivert".to_owned(),
            packet_driver_sys_file: "WinDivert64.sys".to_owned(),
            conflict_av_processes: Vec::new(),
            portproxy_fw_rule_prefix: "CCSwitch WSL proxy".to_owned(),
            portproxy_remote_cidrs: crate::config::catalog::DEFAULT_PORTPROXY_REMOTE_CIDRS
                .to_owned(),
            cleanup_firewall_rules: vec![
                "AntigravityProxyPair-Block-Direct-IPv6-Outbound".to_owned(),
                "AntigravityProxyPair-Allow-Mihomo-IPv6-Outbound".to_owned(),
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
                    file_name: "timezone-cascade.log".to_owned(),
                    max_bytes: 512 * 1024,
                    keep_files: 5,
                },
                NetworkLogRotationCfg {
                    scope: "root".to_owned(),
                    file_name: "bridge.log".to_owned(),
                    max_bytes: 8 * 1024 * 1024,
                    keep_files: 10,
                },
                NetworkLogRotationCfg {
                    scope: "root".to_owned(),
                    file_name: "bridge-error.log".to_owned(),
                    max_bytes: 1024 * 1024,
                    keep_files: 4,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LocaleTriplet {
    pub locale_name: String,
    pub s_language: String,
    pub locale_hex: String,
}

impl Default for LocaleTriplet {
    fn default() -> Self {
        Self {
            locale_name: "en-US".to_owned(),
            s_language: "ENU".to_owned(),
            locale_hex: "00000409".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkProfileCfg {
    pub enabled: bool,
    pub preset: String,
    pub managed_by_user: Option<bool>,
    pub doh_guard_standalone: bool,
    pub auto_detect_proxy: bool,
    pub proxy_env_cascade: bool,
    pub timezone_cascade: bool,
    pub toolchain_tz_override: bool,
    pub dynamic_locale_from_exit: bool,
    pub tz_switch_stabilize_sec: u64,
    pub tz_switch_min_confirm_hits: u32,
    pub tz_confirm_interval_sec: u64,
    pub tz_flap_max_switches: u32,
    pub tz_flap_window_sec: u64,
    pub tz_flap_cooldown_sec: u64,
    pub proxy_root: String,
    pub upstream_role: String,
    pub bridge_role: String,
    pub upstream_process_names: Vec<String>,
    pub bridge_process_names: Vec<String>,
    pub supervisor_mutex: String,
    pub user_daemon_mutex: String,
    pub tz_mutex: String,
    pub user_wake_event: String,
    pub user_stop_event: String,
    pub sys_wake_event: String,
    pub sys_stop_event: String,
    pub sys_tz_sync_event: String,
    pub supervisor_task_name: String,
    pub wsl_proxy_script: String,
    pub fallback_iana_tz: Option<String>,
    pub geoip_endpoints: Vec<String>,
    pub geoip_timeout_ms: i32,
    pub probe_timeout_ms: u64,
    /// Explicit opt-in before modifying Windows Geolocation (`lfsvc`) or Location Consent.
    pub enable_location_service_for_tz: bool,
    pub extra_tun_adapter_keywords: Vec<String>,
    pub adapter_exclude_keywords: Vec<String>,
    pub route_probe_ipv4: String,
    pub cascade_node_options: String,
    pub cascade_curlrc_files: Vec<String>,
    pub locale_up: LocaleTriplet,
    pub locale_down: LocaleTriplet,
    pub doh_defaults: DohDefaultsCfg,
    pub http_client: HttpClientPolicyCfg,
    pub doh_policy: DohGuardPolicyCfg,
    pub supervisor_policy: SupervisorPolicyCfg,
    /// Opt-in, observation-only HTTPS requests through a loopback HTTP proxy.
    pub https_probe: HttpsProbeCfg,
}

impl Default for NetworkProfileCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            preset: "neutral".to_owned(),
            managed_by_user: None,
            doh_guard_standalone: false,
            auto_detect_proxy: false,
            proxy_env_cascade: false,
            timezone_cascade: false,
            toolchain_tz_override: false,
            dynamic_locale_from_exit: false,
            tz_switch_stabilize_sec: 12,
            tz_switch_min_confirm_hits: 2,
            tz_confirm_interval_sec: 8,
            tz_flap_max_switches: 3,
            tz_flap_window_sec: 180,
            tz_flap_cooldown_sec: 120,
            proxy_root: String::new(),
            upstream_role: String::new(),
            bridge_role: String::new(),
            upstream_process_names: Vec::new(),
            bridge_process_names: Vec::new(),
            supervisor_mutex: crate::config::catalog::DEFAULT_SUPERVISOR_MUTEX.to_owned(),
            user_daemon_mutex: crate::config::catalog::DEFAULT_USER_DAEMON_MUTEX.to_owned(),
            tz_mutex: crate::config::catalog::DEFAULT_TZ_MUTEX.to_owned(),
            user_wake_event: crate::config::catalog::DEFAULT_USER_WAKE_EVENT.to_owned(),
            user_stop_event: crate::config::catalog::DEFAULT_USER_STOP_EVENT.to_owned(),
            sys_wake_event: crate::config::catalog::DEFAULT_SYS_WAKE_EVENT.to_owned(),
            sys_stop_event: crate::config::catalog::DEFAULT_SYS_STOP_EVENT.to_owned(),
            sys_tz_sync_event: crate::config::catalog::DEFAULT_SYS_TZ_SYNC_EVENT.to_owned(),
            supervisor_task_name: String::new(),
            wsl_proxy_script: String::new(),
            fallback_iana_tz: None,
            geoip_endpoints: Vec::new(),
            geoip_timeout_ms: 3500,
            probe_timeout_ms: 900,
            enable_location_service_for_tz: false,
            extra_tun_adapter_keywords: Vec::new(),
            adapter_exclude_keywords: vec![
                "-filter".to_owned(),
                "-qos".to_owned(),
                "-npcap".to_owned(),
                "vswitch ".to_owned(),
                "hyper-v".to_owned(),
                "bluetooth".to_owned(),
            ],
            route_probe_ipv4: "1.1.1.1".to_owned(),
            cascade_node_options: String::new(),
            cascade_curlrc_files: vec![".curlrc".to_owned(), "_curlrc".to_owned()],
            locale_up: LocaleTriplet::default(),
            locale_down: LocaleTriplet::default(),
            doh_defaults: DohDefaultsCfg::default(),
            http_client: HttpClientPolicyCfg::default(),
            doh_policy: DohGuardPolicyCfg::default(),
            supervisor_policy: SupervisorPolicyCfg::default(),
            https_probe: HttpsProbeCfg::default(),
        }
    }
}

impl NetworkProfileCfg {
    /// Vendor-agnostic adaptive proxy & exit-timezone/toolchain preset (zero Clash/ProxyBridge assumptions).
    #[must_use]
    pub fn preset_auto_proxy() -> Self {
        Self {
            enabled: true,
            preset: "auto_proxy".to_owned(),
            managed_by_user: Some(true),
            auto_detect_proxy: true,
            proxy_env_cascade: false,
            timezone_cascade: true,
            toolchain_tz_override: true,
            dynamic_locale_from_exit: true,
            proxy_root: crate::config::catalog::DEFAULT_NETWORK_ROOT.to_owned(),
            wsl_proxy_script: DEFAULT_WSL_PROXY_SCRIPT.to_owned(),
            geoip_endpoints: crate::config::catalog::DEFAULT_GEOIP_ENDPOINTS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            ..Self::default()
        }
    }

    /// Neutral local port & stack governance preset (no third-party proxy vendor defaults).
    #[must_use]
    pub fn preset_local_ports() -> Self {
        Self {
            enabled: true,
            preset: "local_ports".to_owned(),
            managed_by_user: Some(true),
            doh_guard_standalone: false,
            auto_detect_proxy: true,
            proxy_root: crate::config::catalog::DEFAULT_NETWORK_ROOT.to_owned(),
            ..Self::default()
        }
    }

    /// Explicit opt-in ProxyPair + Clash Verge/Mihomo + DoH preset preserving full legacy stack orchestration.
    #[must_use]
    pub fn preset_proxypair() -> Self {
        Self {
            enabled: true,
            preset: "proxypair_doh".to_owned(),
            managed_by_user: Some(true),
            doh_guard_standalone: false,
            auto_detect_proxy: true,
            proxy_env_cascade: true,
            timezone_cascade: true,
            toolchain_tz_override: true,
            dynamic_locale_from_exit: false,
            proxy_root: crate::config::catalog::DEFAULT_NETWORK_ROOT.to_owned(),
            upstream_role: "upstream".to_owned(),
            bridge_role: "bridge".to_owned(),
            upstream_process_names: vec!["verge-mihomo".to_owned(), "clash-verge".to_owned()],
            bridge_process_names: vec!["proxybridge_cli".to_owned()],
            supervisor_mutex: crate::config::catalog::DEFAULT_SUPERVISOR_MUTEX.to_owned(),
            user_daemon_mutex: crate::config::catalog::DEFAULT_USER_DAEMON_MUTEX.to_owned(),
            tz_mutex: crate::config::catalog::DEFAULT_TZ_MUTEX.to_owned(),
            user_wake_event: crate::config::catalog::DEFAULT_USER_WAKE_EVENT.to_owned(),
            user_stop_event: crate::config::catalog::DEFAULT_USER_STOP_EVENT.to_owned(),
            sys_wake_event: crate::config::catalog::DEFAULT_SYS_WAKE_EVENT.to_owned(),
            sys_stop_event: crate::config::catalog::DEFAULT_SYS_STOP_EVENT.to_owned(),
            supervisor_task_name: crate::config::catalog::TASK_PATH_PROXY_SUPERVISOR.to_owned(),
            wsl_proxy_script: DEFAULT_WSL_PROXY_SCRIPT.to_owned(),
            fallback_iana_tz: None,
            geoip_endpoints: vec![
                "http://ip-api.com/json/?fields=status,country,countryCode,city,timezone,query"
                    .to_owned(),
                "https://ipinfo.io/json".to_owned(),
            ],
            geoip_timeout_ms: 3500,
            probe_timeout_ms: 900,
            locale_up: LocaleTriplet::default(),
            locale_down: LocaleTriplet {
                locale_name: "zh-CN".to_owned(),
                s_language: "CHS".to_owned(),
                locale_hex: "00000804".to_owned(),
            },
            doh_defaults: DohDefaultsCfg::preset_proxypair(),
            http_client: HttpClientPolicyCfg {
                no_proxy: DEFAULT_CASCADE_NO_PROXY.to_owned(),
                ..HttpClientPolicyCfg::default()
            },
            doh_policy: DohGuardPolicyCfg::preset_proxypair(),
            supervisor_policy: SupervisorPolicyCfg::preset_proxypair(),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn resolved_supervisor_mutex(&self) -> &str {
        non_empty_trimmed(
            &self.supervisor_mutex,
            crate::config::catalog::DEFAULT_SUPERVISOR_MUTEX,
        )
    }

    #[must_use]
    pub fn resolved_user_daemon_mutex(&self) -> &str {
        non_empty_trimmed(
            &self.user_daemon_mutex,
            crate::config::catalog::DEFAULT_USER_DAEMON_MUTEX,
        )
    }

    #[must_use]
    pub fn resolved_tz_mutex(&self) -> &str {
        non_empty_trimmed(&self.tz_mutex, crate::config::catalog::DEFAULT_TZ_MUTEX)
    }

    #[must_use]
    pub fn resolved_user_wake_event(&self) -> &str {
        non_empty_trimmed(
            &self.user_wake_event,
            crate::config::catalog::DEFAULT_USER_WAKE_EVENT,
        )
    }

    #[must_use]
    pub fn resolved_user_stop_event(&self) -> &str {
        non_empty_trimmed(
            &self.user_stop_event,
            crate::config::catalog::DEFAULT_USER_STOP_EVENT,
        )
    }

    #[must_use]
    pub fn resolved_sys_wake_event(&self) -> &str {
        non_empty_trimmed(
            &self.sys_wake_event,
            crate::config::catalog::DEFAULT_SYS_WAKE_EVENT,
        )
    }

    #[must_use]
    pub fn resolved_sys_stop_event(&self) -> &str {
        non_empty_trimmed(
            &self.sys_stop_event,
            crate::config::catalog::DEFAULT_SYS_STOP_EVENT,
        )
    }

    #[must_use]
    pub fn resolved_sys_tz_sync_event(&self) -> &str {
        non_empty_trimmed(
            &self.sys_tz_sync_event,
            crate::config::catalog::DEFAULT_SYS_TZ_SYNC_EVENT,
        )
    }

    #[must_use]
    pub fn resolved_geoip_endpoints(&self) -> Vec<&str> {
        let configured: Vec<&str> = self
            .geoip_endpoints
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if configured.is_empty() {
            crate::config::catalog::DEFAULT_GEOIP_ENDPOINTS.to_vec()
        } else {
            configured
        }
    }

    #[must_use]
    pub fn resolved_tz_switch_stabilize_sec(&self) -> u64 {
        if self.tz_switch_stabilize_sec > 0 {
            self.tz_switch_stabilize_sec
        } else {
            12
        }
    }

    #[must_use]
    pub fn resolved_tz_switch_min_confirm_hits(&self) -> u32 {
        if self.tz_switch_min_confirm_hits > 0 {
            self.tz_switch_min_confirm_hits
        } else {
            2
        }
    }

    #[must_use]
    pub fn resolved_tz_confirm_interval_sec(&self) -> u64 {
        if self.tz_confirm_interval_sec > 0 {
            self.tz_confirm_interval_sec
        } else {
            8
        }
    }

    #[must_use]
    pub fn resolved_tz_flap_max_switches(&self) -> u32 {
        if self.tz_flap_max_switches > 0 {
            self.tz_flap_max_switches
        } else {
            3
        }
    }

    #[must_use]
    pub fn resolved_tz_flap_window_sec(&self) -> u64 {
        if self.tz_flap_window_sec > 0 {
            self.tz_flap_window_sec
        } else {
            180
        }
    }

    #[must_use]
    pub fn resolved_tz_flap_cooldown_sec(&self) -> u64 {
        if self.tz_flap_cooldown_sec > 0 {
            self.tz_flap_cooldown_sec
        } else {
            120
        }
    }

    #[must_use]
    pub fn resolved_supervisor_task_name(&self) -> &str {
        self.supervisor_task_name.trim()
    }

    #[must_use]
    pub fn resolved_wsl_proxy_script(&self) -> &str {
        self.wsl_proxy_script.trim()
    }

    #[must_use]
    pub fn resolved_geoip_timeout_ms(&self) -> i32 {
        if self.geoip_timeout_ms > 0 {
            self.geoip_timeout_ms
        } else {
            3500
        }
    }

    #[must_use]
    pub fn resolved_probe_timeout_ms(&self) -> u64 {
        or_pos_u64(self.probe_timeout_ms, 900)
    }

    #[must_use]
    pub fn resolved_route_probe_ipv4(&self) -> &str {
        non_empty_trimmed(&self.route_probe_ipv4, "1.1.1.1")
    }
}

#[inline]
pub(super) fn non_empty_trimmed<'a>(raw: &'a str, fallback: &'a str) -> &'a str {
    let t = raw.trim();
    if t.is_empty() {
        fallback
    } else {
        t
    }
}
