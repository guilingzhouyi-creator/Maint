mod policies;

pub use policies::{
    DohDefaultsCfg, DohGuardPolicyCfg, HttpClientPolicyCfg, NetworkLogRotationCfg,
    SupervisorPolicyCfg,
};

use super::*;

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

#[derive(Debug, Clone, Serialize)]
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
    pub https_probe: HttpsProbeCfg,
}

impl NetworkProfileCfg {
    pub(crate) fn from_json_map(
        map: serde_json::Map<String, serde_json::Value>,
    ) -> std::result::Result<Self, String> {
        use crate::config::compact_de::{assign_field, assign_serde_field};
        let mut out = Self::default();
        for (k, v) in map {
            match k.as_str() {
                "enabled" => assign_field("enabled", &mut out.enabled, v)?,
                "preset" => assign_field("preset", &mut out.preset, v)?,
                "managed_by_user" => assign_field("managed_by_user", &mut out.managed_by_user, v)?,
                "doh_guard_standalone" => {
                    assign_field("doh_guard_standalone", &mut out.doh_guard_standalone, v)?
                }
                "auto_detect_proxy" => {
                    assign_field("auto_detect_proxy", &mut out.auto_detect_proxy, v)?
                }
                "proxy_env_cascade" => {
                    assign_field("proxy_env_cascade", &mut out.proxy_env_cascade, v)?
                }
                "timezone_cascade" => {
                    assign_field("timezone_cascade", &mut out.timezone_cascade, v)?
                }
                "toolchain_tz_override" => {
                    assign_field("toolchain_tz_override", &mut out.toolchain_tz_override, v)?
                }
                "dynamic_locale_from_exit" => assign_field(
                    "dynamic_locale_from_exit",
                    &mut out.dynamic_locale_from_exit,
                    v,
                )?,
                "tz_switch_stabilize_sec" => assign_field(
                    "tz_switch_stabilize_sec",
                    &mut out.tz_switch_stabilize_sec,
                    v,
                )?,
                "tz_switch_min_confirm_hits" => assign_field(
                    "tz_switch_min_confirm_hits",
                    &mut out.tz_switch_min_confirm_hits,
                    v,
                )?,
                "tz_confirm_interval_sec" => assign_field(
                    "tz_confirm_interval_sec",
                    &mut out.tz_confirm_interval_sec,
                    v,
                )?,
                "tz_flap_max_switches" => {
                    assign_field("tz_flap_max_switches", &mut out.tz_flap_max_switches, v)?
                }
                "tz_flap_window_sec" => {
                    assign_field("tz_flap_window_sec", &mut out.tz_flap_window_sec, v)?
                }
                "tz_flap_cooldown_sec" => {
                    assign_field("tz_flap_cooldown_sec", &mut out.tz_flap_cooldown_sec, v)?
                }
                "proxy_root" => assign_field("proxy_root", &mut out.proxy_root, v)?,
                "upstream_role" => assign_field("upstream_role", &mut out.upstream_role, v)?,
                "bridge_role" => assign_field("bridge_role", &mut out.bridge_role, v)?,
                "upstream_process_names" => {
                    assign_field("upstream_process_names", &mut out.upstream_process_names, v)?
                }
                "bridge_process_names" => {
                    assign_field("bridge_process_names", &mut out.bridge_process_names, v)?
                }
                "supervisor_mutex" => {
                    assign_field("supervisor_mutex", &mut out.supervisor_mutex, v)?
                }
                "user_daemon_mutex" => {
                    assign_field("user_daemon_mutex", &mut out.user_daemon_mutex, v)?
                }
                "tz_mutex" => assign_field("tz_mutex", &mut out.tz_mutex, v)?,
                "user_wake_event" => assign_field("user_wake_event", &mut out.user_wake_event, v)?,
                "user_stop_event" => assign_field("user_stop_event", &mut out.user_stop_event, v)?,
                "sys_wake_event" => assign_field("sys_wake_event", &mut out.sys_wake_event, v)?,
                "sys_stop_event" => assign_field("sys_stop_event", &mut out.sys_stop_event, v)?,
                "sys_tz_sync_event" => {
                    assign_field("sys_tz_sync_event", &mut out.sys_tz_sync_event, v)?
                }
                "supervisor_task_name" => {
                    assign_field("supervisor_task_name", &mut out.supervisor_task_name, v)?
                }
                "wsl_proxy_script" => {
                    assign_field("wsl_proxy_script", &mut out.wsl_proxy_script, v)?
                }
                "fallback_iana_tz" => {
                    assign_field("fallback_iana_tz", &mut out.fallback_iana_tz, v)?
                }
                "geoip_endpoints" => assign_field("geoip_endpoints", &mut out.geoip_endpoints, v)?,
                "geoip_timeout_ms" => {
                    assign_field("geoip_timeout_ms", &mut out.geoip_timeout_ms, v)?
                }
                "probe_timeout_ms" => {
                    assign_field("probe_timeout_ms", &mut out.probe_timeout_ms, v)?
                }
                "enable_location_service_for_tz" => assign_field(
                    "enable_location_service_for_tz",
                    &mut out.enable_location_service_for_tz,
                    v,
                )?,
                "extra_tun_adapter_keywords" => assign_field(
                    "extra_tun_adapter_keywords",
                    &mut out.extra_tun_adapter_keywords,
                    v,
                )?,
                "adapter_exclude_keywords" => assign_field(
                    "adapter_exclude_keywords",
                    &mut out.adapter_exclude_keywords,
                    v,
                )?,
                "route_probe_ipv4" => {
                    assign_field("route_probe_ipv4", &mut out.route_probe_ipv4, v)?
                }
                "cascade_node_options" => {
                    assign_field("cascade_node_options", &mut out.cascade_node_options, v)?
                }
                "cascade_curlrc_files" => {
                    assign_field("cascade_curlrc_files", &mut out.cascade_curlrc_files, v)?
                }
                "locale_up" => assign_serde_field("locale_up", &mut out.locale_up, v)?,
                "locale_down" => assign_serde_field("locale_down", &mut out.locale_down, v)?,
                "doh_defaults" => assign_serde_field("doh_defaults", &mut out.doh_defaults, v)?,
                "http_client" => assign_serde_field("http_client", &mut out.http_client, v)?,
                "doh_policy" => assign_field("doh_policy", &mut out.doh_policy, v)?,
                "supervisor_policy" => {
                    assign_field("supervisor_policy", &mut out.supervisor_policy, v)?
                }
                "https_probe" => assign_serde_field("https_probe", &mut out.https_probe, v)?,
                _ => {}
            }
        }
        Ok(out)
    }
}

impl crate::config::compact_de::FromJsonVal for NetworkProfileCfg {
    fn from_json_val(val: serde_json::Value) -> std::result::Result<Self, String> {
        Self::from_json_map(crate::config::compact_de::expect_obj_map(val)?)
    }
}

impl<'de> Deserialize<'de> for NetworkProfileCfg {
    fn deserialize<D: serde::de::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        crate::config::compact_de::deserialize_obj_with(deserializer, Self::from_json_map)
    }
}

impl Default for NetworkProfileCfg {
    fn default() -> Self {
        let profile = &crate::pal::platform_ports().profile;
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
            tz_switch_stabilize_sec: crate::config::catalog::RANGE_TZ_STABILIZE_SEC.default,
            tz_switch_min_confirm_hits: crate::config::catalog::RANGE_TZ_MIN_CONFIRM_HITS.default,
            tz_confirm_interval_sec: crate::config::catalog::RANGE_TZ_CONFIRM_INTERVAL_SEC.default,
            tz_flap_max_switches: crate::config::catalog::RANGE_TZ_FLAP_MAX_SWITCHES.default,
            tz_flap_window_sec: crate::config::catalog::RANGE_TZ_FLAP_WINDOW_SEC.default,
            tz_flap_cooldown_sec: crate::config::catalog::RANGE_TZ_FLAP_COOLDOWN_SEC.default,
            proxy_root: String::new(),
            upstream_role: String::new(),
            bridge_role: String::new(),
            upstream_process_names: Vec::new(),
            bridge_process_names: Vec::new(),
            supervisor_mutex: profile.default_supervisor_mutex().to_owned(),
            user_daemon_mutex: profile.default_user_daemon_mutex().to_owned(),
            tz_mutex: profile.default_tz_mutex().to_owned(),
            user_wake_event: profile.default_user_wake_event().to_owned(),
            user_stop_event: profile.default_user_stop_event().to_owned(),
            sys_wake_event: profile.default_sys_wake_event().to_owned(),
            sys_stop_event: profile.default_sys_stop_event().to_owned(),
            sys_tz_sync_event: profile.default_sys_tz_sync_event().to_owned(),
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
    /// Vendor-agnostic adaptive proxy & exit-timezone/toolchain preset.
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
            proxy_root: crate::config::catalog::default_network_root_expr().to_owned(),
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
            proxy_root: crate::config::catalog::default_network_root_expr().to_owned(),
            ..Self::default()
        }
    }

    /// Explicit opt-in dual-role upstream + local relay + DoH preset.
    #[must_use]
    pub fn preset_relay_doh() -> Self {
        Self {
            enabled: true,
            preset: "relay_doh".to_owned(),
            managed_by_user: Some(true),
            doh_guard_standalone: false,
            auto_detect_proxy: true,
            proxy_env_cascade: true,
            timezone_cascade: true,
            toolchain_tz_override: true,
            dynamic_locale_from_exit: false,
            proxy_root: crate::config::catalog::default_network_root_expr().to_owned(),
            upstream_role: "upstream".to_owned(),
            bridge_role: "bridge".to_owned(),
            supervisor_task_name: crate::config::catalog::TASK_PATH_PROXY_SUPERVISOR.to_owned(),
            wsl_proxy_script: DEFAULT_WSL_PROXY_SCRIPT.to_owned(),
            geoip_endpoints: crate::config::catalog::DEFAULT_GEOIP_ENDPOINTS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            geoip_timeout_ms: crate::config::catalog::RANGE_GEOIP_TIMEOUT_MS.default as i32,
            probe_timeout_ms: crate::config::catalog::RANGE_NET_PROBE_TIMEOUT_MS.default,
            doh_defaults: DohDefaultsCfg::preset_relay_doh(),
            http_client: HttpClientPolicyCfg {
                no_proxy: DEFAULT_CASCADE_NO_PROXY.to_owned(),
                ..HttpClientPolicyCfg::default()
            },
            doh_policy: DohGuardPolicyCfg::preset_relay_doh(),
            supervisor_policy: SupervisorPolicyCfg::preset_relay_doh(),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn resolved_supervisor_mutex(&self) -> &str {
        non_empty_trimmed(
            &self.supervisor_mutex,
            crate::pal::platform_ports()
                .profile
                .default_supervisor_mutex(),
        )
    }

    #[must_use]
    pub fn resolved_user_daemon_mutex(&self) -> &str {
        non_empty_trimmed(
            &self.user_daemon_mutex,
            crate::pal::platform_ports()
                .profile
                .default_user_daemon_mutex(),
        )
    }

    #[must_use]
    pub fn resolved_tz_mutex(&self) -> &str {
        non_empty_trimmed(
            &self.tz_mutex,
            crate::pal::platform_ports().profile.default_tz_mutex(),
        )
    }

    #[must_use]
    pub fn resolved_user_wake_event(&self) -> &str {
        non_empty_trimmed(
            &self.user_wake_event,
            crate::pal::platform_ports()
                .profile
                .default_user_wake_event(),
        )
    }

    #[must_use]
    pub fn resolved_user_stop_event(&self) -> &str {
        non_empty_trimmed(
            &self.user_stop_event,
            crate::pal::platform_ports()
                .profile
                .default_user_stop_event(),
        )
    }

    #[must_use]
    pub fn resolved_sys_wake_event(&self) -> &str {
        non_empty_trimmed(
            &self.sys_wake_event,
            crate::pal::platform_ports()
                .profile
                .default_sys_wake_event(),
        )
    }

    #[must_use]
    pub fn resolved_sys_stop_event(&self) -> &str {
        non_empty_trimmed(
            &self.sys_stop_event,
            crate::pal::platform_ports()
                .profile
                .default_sys_stop_event(),
        )
    }

    #[must_use]
    pub fn resolved_sys_tz_sync_event(&self) -> &str {
        non_empty_trimmed(
            &self.sys_tz_sync_event,
            crate::pal::platform_ports()
                .profile
                .default_sys_tz_sync_event(),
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
        crate::config::catalog::RANGE_TZ_STABILIZE_SEC.resolve(self.tz_switch_stabilize_sec)
    }

    #[must_use]
    pub fn resolved_tz_switch_min_confirm_hits(&self) -> u32 {
        crate::config::catalog::RANGE_TZ_MIN_CONFIRM_HITS.resolve(self.tz_switch_min_confirm_hits)
    }

    #[must_use]
    pub fn resolved_tz_confirm_interval_sec(&self) -> u64 {
        crate::config::catalog::RANGE_TZ_CONFIRM_INTERVAL_SEC.resolve(self.tz_confirm_interval_sec)
    }

    #[must_use]
    pub fn resolved_tz_flap_max_switches(&self) -> u32 {
        crate::config::catalog::RANGE_TZ_FLAP_MAX_SWITCHES.resolve(self.tz_flap_max_switches)
    }

    #[must_use]
    pub fn resolved_tz_flap_window_sec(&self) -> u64 {
        crate::config::catalog::RANGE_TZ_FLAP_WINDOW_SEC.resolve(self.tz_flap_window_sec)
    }

    #[must_use]
    pub fn resolved_tz_flap_cooldown_sec(&self) -> u64 {
        crate::config::catalog::RANGE_TZ_FLAP_COOLDOWN_SEC.resolve(self.tz_flap_cooldown_sec)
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
        crate::config::catalog::RANGE_GEOIP_TIMEOUT_MS.resolve_pos(i64::from(self.geoip_timeout_ms))
            as i32
    }

    #[must_use]
    pub fn resolved_probe_timeout_ms(&self) -> u64 {
        crate::config::catalog::RANGE_NET_PROBE_TIMEOUT_MS.resolve(self.probe_timeout_ms)
    }

    #[must_use]
    pub fn resolved_route_probe_ipv4(&self) -> &str {
        non_empty_trimmed(&self.route_probe_ipv4, "1.1.1.1")
    }
}

#[inline]
pub(crate) fn non_empty_trimmed<'a>(raw: &'a str, fallback: &'a str) -> &'a str {
    let t = raw.trim();
    if t.is_empty() { fallback } else { t }
}
