use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PortRole {
    pub port: u16,
    #[serde(rename = "udpPort")]
    pub udp_port: Option<u16>,
    pub band: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protocol: String,
    #[serde(rename = "exposurePolicy")]
    pub exposure_policy: String,
    pub owner: String,
    pub configurable: bool,
    #[serde(rename = "where")]
    pub where_located: Option<String>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct BandPlanEntry {
    pub id: String,
    pub range: [u16; 2],
    pub policy: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protocol: String,
    #[serde(rename = "exposurePolicy")]
    pub exposure_policy: String,
    #[serde(rename = "exceptionPorts")]
    pub exception_ports: Vec<u16>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RegisteredService {
    pub name: String,
    pub ports: Vec<u16>,
    pub process: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protocol: String,
    #[serde(rename = "exposurePolicy")]
    pub exposure_policy: String,
    #[serde(rename = "targetPort")]
    pub target_port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct BandInfo {
    pub range: [u16; 2],
    pub policy: String,
    #[serde(rename = "registeredServices")]
    pub registered_services: Vec<RegisteredService>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct WslPortProxyCfg {
    pub port: u16,
    pub band: String,
    #[serde(rename = "exposurePolicy")]
    pub exposure_policy: String,
    pub listen: String,
    #[serde(rename = "targetHost")]
    pub target_host: String,
    #[serde(rename = "targetPortRole")]
    pub target_port_role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PortsBridges {
    #[serde(rename = "wslPortProxy")]
    pub wsl_port_proxy: Option<WslPortProxyCfg>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct EphemeralPolicies {
    #[serde(rename = "loopbackProcesses")]
    pub loopback_processes: Vec<String>,
    #[serde(rename = "securityDriverProcesses")]
    pub security_driver_processes: Vec<String>,
    #[serde(rename = "externalDynamicServices")]
    pub external_dynamic_services: Vec<ExternalDynamicSvc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ExternalDynamicSvc {
    pub process: String,
    #[serde(rename = "minPort")]
    pub min_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RetiredPort {
    pub port: u16,
    pub was: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub enum ClientBindingFormat {
    #[default]
    JsonPointer,
    YamlPrefix,
}

/// Declarative external client port binding contract checked by `verify_ports_contract`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct ClientPortBinding {
    pub label: String,
    pub path: String,
    pub format: ClientBindingFormat,
    pub query: String,
    #[serde(rename = "expectedRole")]
    pub expected_role: String,
    #[serde(rename = "altQuery")]
    pub alt_query: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PortsConfig {
    pub schema: u32,
    pub block: String,
    pub updated: String,
    pub roles: BTreeMap<String, PortRole>,
    pub bridges: PortsBridges,
    #[serde(rename = "bandPlan")]
    pub band_plan: Vec<BandPlanEntry>,
    pub bands: BTreeMap<String, BandInfo>,
    #[serde(rename = "ephemeralPolicies")]
    pub ephemeral_policies: Option<EphemeralPolicies>,
    pub retired: Vec<RetiredPort>,
    #[serde(rename = "clientBindings")]
    pub client_bindings: Vec<ClientPortBinding>,
    #[serde(rename = "appRules", default, skip_serializing_if = "Vec::is_empty")]
    pub app_rules: Vec<super::PortAppRuleOverrideSpec>,
    #[serde(
        rename = "listenerProtocols",
        default,
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub listener_protocols: BTreeMap<u16, String>,
}

impl PortsConfig {
    /// Build a neutral, machine-agnostic managed `ports.json` template from observed listening services `(port, proc_name, exposure)`.
    ///
    /// Preserves the user's actual scattered numeric port assignments while organizing them into canonical category bands
    /// (`proxyUpstream`, `proxyRelay`, `aiInference`, `devTooling`, `databaseCache`, `ideRpc`, `systemRuntime`, `localServices`)
    /// so audit and inspection stay structured even when raw host port numbers are interleaved.
    #[must_use]
    pub fn build_neutral_managed_template(observed: &[(u16, String, String)]) -> Self {
        let mut bands: BTreeMap<String, BandInfo> = BTreeMap::new();
        let mut roles: BTreeMap<String, PortRole> = BTreeMap::new();
        let mut seen_ports: std::collections::BTreeSet<u16> = std::collections::BTreeSet::new();

        for (port, proc_name, exp) in observed {
            if *port == 0 || !seen_ports.insert(*port) {
                continue;
            }
            let cls = classify_observed_listener(*port, proc_name, exp);
            let clean_name = crate::math::strip_exe_suffix(proc_name);
            let label = if clean_name.is_empty() {
                format!("svc-{port}")
            } else {
                format!("{clean_name}-{port}")
            };
            let exp_val = if exp.is_empty() {
                "LoopbackOnly".to_owned()
            } else {
                exp.clone()
            };
            let band_entry = bands
                .entry(cls.band_id.to_owned())
                .or_insert_with(|| BandInfo {
                    range: [1024, 49151],
                    policy: cls.category.default_policy().to_owned(),
                    registered_services: Vec::new(),
                });
            band_entry.registered_services.push(RegisteredService {
                name: label,
                ports: vec![*port],
                process: proc_name.clone(),
                protocol: cls.protocol.to_owned(),
                exposure_policy: exp_val.clone(),
                target_port: None,
            });
            if cls.category == PortAppCategory::ProxyUpstream && !roles.contains_key("upstream") {
                roles.insert(
                    "upstream".to_owned(),
                    PortRole {
                        port: *port,
                        udp_port: None,
                        band: cls.band_id.to_owned(),
                        protocol: cls.protocol.to_owned(),
                        exposure_policy: exp_val,
                        owner: proc_name.clone(),
                        configurable: true,
                        where_located: cls.proxy_stack_label.map(str::to_owned),
                        note: "Auto-discovered local proxy upstream".to_owned(),
                    },
                );
            } else if cls.category == PortAppCategory::ProxyRelay && !roles.contains_key("bridge") {
                roles.insert(
                    "bridge".to_owned(),
                    PortRole {
                        port: *port,
                        udp_port: None,
                        band: cls.band_id.to_owned(),
                        protocol: cls.protocol.to_owned(),
                        exposure_policy: exp_val,
                        owner: proc_name.clone(),
                        configurable: true,
                        where_located: cls.proxy_stack_label.map(str::to_owned),
                        note: "Auto-discovered local proxy relay".to_owned(),
                    },
                );
            }
        }
        Self {
            schema: 4,
            block: "host-local-ports".to_owned(),
            updated: crate::math::now_iso_utc()
                .split('T')
                .next()
                .unwrap_or_default()
                .to_owned(),
            roles,
            band_plan: vec![BandPlanEntry {
                id: "localServices".to_owned(),
                range: [1024, 49151],
                policy: "RegisteredLocalServices".to_owned(),
                protocol: "tcp".to_owned(),
                exposure_policy: "LoopbackOnly".to_owned(),
                exception_ports: Vec::new(),
                note: "Disjoint OS user-port range covering categorized normalized bands"
                    .to_owned(),
            }],
            bands,
            ..Default::default()
        }
    }

    /// Explicit opt-in preset carrying ProxyBridge + Clash Verge + Antigravity Studio client bindings.
    #[must_use]
    pub fn preset_proxypair() -> Self {
        let mut roles = BTreeMap::new();
        roles.insert(
            "upstream".to_owned(),
            PortRole {
                port: 7897,
                udp_port: None,
                band: "coreProxy".to_owned(),
                protocol: "mixed".to_owned(),
                exposure_policy: "LoopbackOnly".to_owned(),
                owner: "verge-mihomo".to_owned(),
                configurable: true,
                where_located: Some("Clash Verge".to_owned()),
                note: "Primary local SOCKS5/HTTP mixed upstream".to_owned(),
            },
        );
        roles.insert(
            "bridge".to_owned(),
            PortRole {
                port: 8329,
                udp_port: None,
                band: "bridgeRelay".to_owned(),
                protocol: "tcp-relay".to_owned(),
                exposure_policy: "LoopbackOnly".to_owned(),
                owner: "ProxyBridge_CLI".to_owned(),
                configurable: true,
                where_located: Some("antigravity.pbprofile".to_owned()),
                note: "Transparent WFP redirector local bridge".to_owned(),
            },
        );
        Self {
            schema: 4,
            block: "proxypair-doh".to_owned(),
            updated: crate::math::now_iso_utc()
                .split('T')
                .next()
                .unwrap_or_default()
                .to_owned(),
            roles,
            ..Default::default()
        }
    }

    /// Resolve `(upstream_port, bridge_port)` from configured `ports.json` role keys.
    #[must_use]
    pub fn resolve_proxy_ports(&self, upstream_role: &str, bridge_role: &str) -> (u16, u16) {
        let up_role = if upstream_role.trim().is_empty() {
            "upstream"
        } else {
            upstream_role.trim()
        };
        let br_role = if bridge_role.trim().is_empty() {
            "bridge"
        } else {
            bridge_role.trim()
        };
        let up = self
            .roles
            .get(up_role)
            .map(|r| r.port)
            .filter(|&p| p > 0)
            .unwrap_or(0);
        let br = self
            .roles
            .get(br_role)
            .map(|r| r.port)
            .filter(|&p| p > 0)
            .unwrap_or(0);
        (up, br)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DohEndpointSet {
    pub server: String,
    pub secondary: String,
    pub template: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DohRotationCfg {
    pub enabled: bool,
    #[serde(rename = "periodDays")]
    pub period_days: u32,
    pub sets: Vec<DohEndpointSet>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DnsDohConfig {
    pub schema: u32,
    pub server: String,
    pub secondary: String,
    pub template: String,
    pub ipv6: String,
    #[serde(rename = "ipv6Secondary")]
    pub ipv6_secondary: String,
    #[serde(rename = "ipv6Template")]
    pub ipv6_template: String,
    pub rotation: DohRotationCfg,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DnsHealthState {
    pub failures: u32,
    #[serde(rename = "firstFailAt")]
    pub first_fail_at: String,
    #[serde(rename = "cooldownUntil")]
    pub cooldown_until: String,
}

/// Wire transport protocol supported by a detected or configured local proxy endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum ProxyTransportKind {
    #[default]
    Http,
    Socks5,
    Mixed,
    Pac,
    TunnelOrDirect,
}

impl ProxyTransportKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Socks5 => "socks5",
            Self::Mixed => "mixed",
            Self::Pac => "pac",
            Self::TunnelOrDirect => "tunnel_or_direct",
        }
    }

    #[must_use]
    pub const fn supports_http_proxy(self) -> bool {
        matches!(self, Self::Http | Self::Mixed)
    }

    #[must_use]
    pub const fn supports_socks5(self) -> bool {
        matches!(self, Self::Socks5 | Self::Mixed)
    }
}

/// Canonical domain category used by the internal O(1) port normalization table.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
pub enum PortAppCategory {
    ProxyUpstream,
    ProxyRelay,
    AiInference,
    Database,
    IdeRpc,
    DevServer,
    SystemRuntime,
    #[default]
    LocalService,
}

impl PortAppCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProxyUpstream => "ProxyUpstream",
            Self::ProxyRelay => "ProxyRelay",
            Self::AiInference => "AiInference",
            Self::Database => "Database",
            Self::IdeRpc => "IdeRpc",
            Self::DevServer => "DevServer",
            Self::SystemRuntime => "SystemRuntime",
            Self::LocalService => "LocalService",
        }
    }

    #[must_use]
    pub const fn band_id(self) -> &'static str {
        match self {
            Self::ProxyUpstream => "proxyUpstream",
            Self::ProxyRelay => "proxyRelay",
            Self::AiInference => "aiInference",
            Self::Database => "databaseCache",
            Self::IdeRpc => "ideRpc",
            Self::DevServer => "devTooling",
            Self::SystemRuntime => "systemRuntime",
            Self::LocalService => "localServices",
        }
    }

    #[must_use]
    pub const fn default_policy(self) -> &'static str {
        match self {
            Self::ProxyUpstream | Self::ProxyRelay => "ProxyManaged",
            Self::AiInference | Self::DevServer | Self::Database | Self::IdeRpc => {
                "RegisteredDeveloperServices"
            }
            Self::SystemRuntime => "SystemReserved",
            Self::LocalService => "RegisteredLocalServices",
        }
    }

    #[must_use]
    pub fn from_label(raw: &str) -> Self {
        match raw.trim() {
            "ProxyUpstream" | "proxyUpstream" | "coreProxy" => Self::ProxyUpstream,
            "ProxyRelay" | "proxyRelay" | "bridgeRelay" => Self::ProxyRelay,
            "AiInference" | "aiInference" => Self::AiInference,
            "Database" | "databaseCache" => Self::Database,
            "IdeRpc" | "ideRpc" => Self::IdeRpc,
            "DevServer" | "devTooling" => Self::DevServer,
            "SystemRuntime" | "systemRuntime" => Self::SystemRuntime,
            _ => Self::LocalService,
        }
    }
}

/// Result of classifying one observed `(port, process, exposure)` listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortClassification {
    pub category: PortAppCategory,
    pub band_id: &'static str,
    pub protocol: &'static str,
    pub proxy_stack_id: Option<&'static str>,
    pub proxy_stack_label: Option<&'static str>,
}

/// Match a process name against known proxy/relay client definitions (`KNOWN_PROXY_STACK_SPECS`).
#[must_use]
pub fn detect_proxy_stack_for_process(
    proc_name: &str,
) -> Option<&'static crate::config::catalog::KnownProxyStackSpec> {
    let low = proc_name.trim().to_ascii_lowercase();
    if low.is_empty() {
        return None;
    }
    crate::config::catalog::KNOWN_PROXY_STACK_SPECS
        .iter()
        .find(|spec| spec.process_names.iter().any(|p| low.contains(p)))
}

fn classify_port_app_rules_and_fallback(
    overrides: Option<&crate::config::CatalogOverridesDoc>,
    port: u16,
    low: &str,
) -> PortClassification {
    if let Some(ov) = overrides {
        for rule in &ov.port_app_rules {
            if !rule.process_substr.trim().is_empty()
                && low.contains(&rule.process_substr.trim().to_ascii_lowercase())
            {
                return PortClassification {
                    category: PortAppCategory::from_label(&rule.category_id),
                    band_id: "localServices",
                    protocol: "tcp",
                    proxy_stack_id: None,
                    proxy_stack_label: None,
                };
            }
        }
    }
    for rule in crate::config::catalog::KNOWN_PORT_APP_RULES {
        if low.contains(rule.process_substr) {
            return PortClassification {
                category: PortAppCategory::from_label(rule.category_id),
                band_id: rule.band_id,
                protocol: rule.protocol,
                proxy_stack_id: None,
                proxy_stack_label: None,
            };
        }
    }

    if port > 0 && port < 1024 {
        return PortClassification {
            category: PortAppCategory::SystemRuntime,
            band_id: PortAppCategory::SystemRuntime.band_id(),
            protocol: "tcp",
            proxy_stack_id: None,
            proxy_stack_label: None,
        };
    }

    let protocol = match port {
        53 | 5353 => "dns",
        80 | 8000 | 8080 | 3000 | 5173 => "http",
        443 | 8443 => "https",
        5432 => "postgres",
        6379 => "redis",
        3306 => "mysql",
        _ => "tcp",
    };
    PortClassification {
        category: PortAppCategory::LocalService,
        band_id: PortAppCategory::LocalService.band_id(),
        protocol,
        proxy_stack_id: None,
        proxy_stack_label: None,
    }
}

/// Match a process name against custom proxy/relay overrides and compiled-in specs, returning `(id, label, is_bridge, protocol)`.
#[must_use]
pub fn detect_proxy_stack_for_process_with_overrides<'a>(
    overrides: &'a crate::config::CatalogOverridesDoc,
    proc_name: &str,
) -> Option<(&'a str, &'a str, bool, &'a str)> {
    let trimmed = proc_name.trim();
    if trimmed.is_empty() {
        return None;
    }
    let low = trimmed.to_ascii_lowercase();
    if let Some(ref ps) = overrides.proxy_stacks {
        for spec in &ps.stacks {
            let disabled = ps
                .disable_ids
                .iter()
                .any(|d| d.eq_ignore_ascii_case(spec.id.trim()));
            if !disabled
                && spec
                    .process_names
                    .iter()
                    .any(|p| !p.trim().is_empty() && low.contains(&p.trim().to_ascii_lowercase()))
            {
                let proto = if spec.default_protocol.trim().is_empty() {
                    "tcp"
                } else {
                    spec.default_protocol.trim()
                };
                return Some((spec.id.as_str(), spec.label.as_str(), spec.is_bridge, proto));
            }
        }
    }
    for spec in crate::config::catalog::KNOWN_PROXY_STACK_SPECS {
        if let Some(ref ps) = overrides.proxy_stacks {
            if ps
                .disable_ids
                .iter()
                .any(|d| d.eq_ignore_ascii_case(spec.id))
            {
                continue;
            }
        }
        if spec.process_names.iter().any(|p| low.contains(p)) {
            return Some((spec.id, spec.label, spec.is_bridge, spec.default_protocol));
        }
    }
    None
}

/// Classify an observed host listener with optional `CatalogOverridesDoc` overrides.
#[must_use]
pub fn classify_observed_listener_with_overrides(
    overrides: &crate::config::CatalogOverridesDoc,
    port: u16,
    proc_name: &str,
    _exposure: &str,
) -> PortClassification {
    if let Some((_id, _label, is_bridge, proto)) =
        detect_proxy_stack_for_process_with_overrides(overrides, proc_name)
    {
        let cat = if is_bridge {
            PortAppCategory::ProxyRelay
        } else {
            PortAppCategory::ProxyUpstream
        };
        return PortClassification {
            category: cat,
            band_id: cat.band_id(),
            protocol: if proto.eq_ignore_ascii_case("socks5") {
                "socks5"
            } else if proto.eq_ignore_ascii_case("http") {
                "http"
            } else if proto.eq_ignore_ascii_case("mixed") {
                "mixed"
            } else {
                "tcp"
            },
            proxy_stack_id: None,
            proxy_stack_label: None,
        };
    }
    let low = proc_name.trim().to_ascii_lowercase();
    classify_port_app_rules_and_fallback(Some(overrides), port, &low)
}

/// Classify an observed host listener into a normalized domain category, band, and protocol.
#[must_use]
pub fn classify_observed_listener(
    port: u16,
    proc_name: &str,
    _exposure: &str,
) -> PortClassification {
    let low = proc_name.trim().to_ascii_lowercase();
    if !low.is_empty() {
        if let Some(spec) = crate::config::catalog::KNOWN_PROXY_STACK_SPECS
            .iter()
            .find(|spec| spec.process_names.iter().any(|p| low.contains(p)))
        {
            let cat = if spec.is_bridge {
                PortAppCategory::ProxyRelay
            } else {
                PortAppCategory::ProxyUpstream
            };
            return PortClassification {
                category: cat,
                band_id: cat.band_id(),
                protocol: spec.default_protocol,
                proxy_stack_id: Some(spec.id),
                proxy_stack_label: Some(spec.label),
            };
        }
    }
    classify_port_app_rules_and_fallback(None, port, &low)
}

/// Canonical entry inside [`NormalizedPortMap`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedPortEntry {
    pub port: u16,
    pub process: String,
    pub category: PortAppCategory,
    pub band: String,
    pub protocol: String,
    pub exposure_policy: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    pub managed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_stack_id: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub note: String,
}

/// Detected desktop proxy / relay endpoint discovered dynamically or from config.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DetectedProxyEndpoint {
    pub stack_id: String,
    pub label: String,
    pub process: String,
    pub port: u16,
    pub protocol: String,
    pub is_bridge: bool,
    pub managed: bool,
}

/// Compact serializable summary of [`NormalizedPortMap`] for audit, `maint_net_config`, and disclosure.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedPortSummary {
    pub total_ports: usize,
    pub managed_ports: usize,
    pub probed_ports: usize,
    pub categories: BTreeMap<String, usize>,
    pub detected_proxy_endpoints: Vec<DetectedProxyEndpoint>,
    pub entries: Vec<NormalizedPortEntry>,
}

/// Unified O(1) internal port lookup and normalization table ("散而不乱").
///
/// Maps arbitrary scattered numeric ports `0..=65535` to canonical entries via a dense index vector
/// while grouping entries deterministically by domain category and protocol.
#[derive(Debug, Clone)]
pub struct NormalizedPortMap {
    slots: Vec<Option<u16>>,
    entries: Vec<NormalizedPortEntry>,
    by_category: BTreeMap<PortAppCategory, Vec<u16>>,
    detected_proxies: Vec<DetectedProxyEndpoint>,
}

impl NormalizedPortMap {
    /// Build a unified O(1) port map combining configured `ports.json` (when present) and live listeners.
    #[must_use]
    pub fn from_ports_and_observed(
        cfg: Option<&PortsConfig>,
        observed: &[(u16, String, String)],
    ) -> Self {
        Self::from_ports_and_observed_with_overrides(cfg, observed, None)
    }

    /// Normalize configured roles, bands, custom `app_rules`/`listener_protocols`, `CatalogOverridesDoc`, and live listeners.
    #[must_use]
    pub fn from_ports_and_observed_with_overrides(
        cfg: Option<&PortsConfig>,
        observed: &[(u16, String, String)],
        overrides: Option<&super::CatalogOverridesDoc>,
    ) -> Self {
        let mut by_port: BTreeMap<u16, NormalizedPortEntry> = BTreeMap::new();
        let proto_override = |port: u16, fallback: &str| -> String {
            cfg.and_then(|c| c.listener_protocols.get(&port))
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or(fallback)
                .to_owned()
        };
        let match_override_rule = |proc_name: &str| -> Option<(PortAppCategory, String, String)> {
            let low = proc_name.trim().to_ascii_lowercase();
            if low.is_empty() {
                return None;
            }
            let extra_iter = cfg
                .into_iter()
                .flat_map(|c| c.app_rules.iter())
                .chain(overrides.into_iter().flat_map(|o| o.port_app_rules.iter()));
            for rule in extra_iter {
                let sub = rule.process_substr.trim().to_ascii_lowercase();
                if !sub.is_empty() && low.contains(&sub) {
                    let cat = PortAppCategory::from_label(&rule.category_id);
                    let band = if rule.band_id.trim().is_empty() {
                        cat.band_id().to_owned()
                    } else {
                        rule.band_id.trim().to_owned()
                    };
                    let proto = if rule.protocol.trim().is_empty() {
                        "tcp".to_owned()
                    } else {
                        rule.protocol.trim().to_owned()
                    };
                    return Some((cat, band, proto));
                }
            }
            None
        };
        let match_proxy_stack = |proc_name: &str| -> Option<(String, String, String, bool)> {
            let low = proc_name.trim().to_ascii_lowercase();
            if low.is_empty() {
                return None;
            }
            if let Some(ps) = overrides.and_then(|o| o.proxy_stacks.as_ref()) {
                for st in &ps.stacks {
                    if st.process_names.iter().any(|p| {
                        let pl = p.trim().to_ascii_lowercase();
                        !pl.is_empty() && low.contains(&pl)
                    }) {
                        return Some((
                            st.id.clone(),
                            if st.label.is_empty() {
                                st.id.clone()
                            } else {
                                st.label.clone()
                            },
                            if st.default_protocol.is_empty() {
                                "mixed".to_owned()
                            } else {
                                st.default_protocol.clone()
                            },
                            st.is_bridge,
                        ));
                    }
                }
                if let Some(spec) = detect_proxy_stack_for_process(proc_name) {
                    if !ps
                        .disable_ids
                        .iter()
                        .any(|d| d.eq_ignore_ascii_case(spec.id))
                    {
                        return Some((
                            spec.id.to_owned(),
                            spec.label.to_owned(),
                            spec.default_protocol.to_owned(),
                            spec.is_bridge,
                        ));
                    }
                }
                return None;
            }
            detect_proxy_stack_for_process(proc_name).map(|spec| {
                (
                    spec.id.to_owned(),
                    spec.label.to_owned(),
                    spec.default_protocol.to_owned(),
                    spec.is_bridge,
                )
            })
        };

        if let Some(pc) = cfg {
            for (role_name, rv) in &pc.roles {
                if rv.port == 0 {
                    continue;
                }
                let cls = classify_observed_listener(rv.port, &rv.owner, &rv.exposure_policy);
                let cat = if role_name.eq_ignore_ascii_case("bridge")
                    || rv.band.eq_ignore_ascii_case("bridgeRelay")
                {
                    PortAppCategory::ProxyRelay
                } else if role_name.eq_ignore_ascii_case("upstream")
                    || rv.band.eq_ignore_ascii_case("coreProxy")
                {
                    PortAppCategory::ProxyUpstream
                } else if rv.band.trim().is_empty() {
                    cls.category
                } else {
                    PortAppCategory::from_label(&rv.band)
                };
                let protocol = if rv.protocol.trim().is_empty() {
                    proto_override(rv.port, cls.protocol)
                } else {
                    rv.protocol.trim().to_owned()
                };
                by_port.insert(
                    rv.port,
                    NormalizedPortEntry {
                        port: rv.port,
                        process: rv.owner.clone(),
                        category: cat,
                        band: if rv.band.trim().is_empty() {
                            cat.band_id().to_owned()
                        } else {
                            rv.band.clone()
                        },
                        protocol,
                        exposure_policy: rv.exposure_policy.clone(),
                        role: Some(role_name.clone()),
                        managed: true,
                        proxy_stack_id: cls.proxy_stack_id.map(str::to_owned),
                        note: rv.note.clone(),
                    },
                );
            }

            for (band_name, band_info) in &pc.bands {
                for svc in &band_info.registered_services {
                    for &sp in &svc.ports {
                        if sp == 0 || by_port.contains_key(&sp) {
                            continue;
                        }
                        let cls =
                            classify_observed_listener(sp, &svc.process, &svc.exposure_policy);
                        let cat = if band_name.trim().is_empty() {
                            cls.category
                        } else {
                            PortAppCategory::from_label(band_name)
                        };
                        let protocol = if svc.protocol.trim().is_empty() {
                            proto_override(sp, cls.protocol)
                        } else {
                            svc.protocol.trim().to_owned()
                        };
                        by_port.insert(
                            sp,
                            NormalizedPortEntry {
                                port: sp,
                                process: svc.process.clone(),
                                category: cat,
                                band: band_name.clone(),
                                protocol,
                                exposure_policy: svc.exposure_policy.clone(),
                                role: None,
                                managed: true,
                                proxy_stack_id: cls.proxy_stack_id.map(str::to_owned),
                                note: svc.name.clone(),
                            },
                        );
                    }
                }
            }
        }

        for (port, proc_name, exp) in observed {
            if *port == 0 {
                continue;
            }
            if let Some(existing) = by_port.get_mut(port) {
                if existing.process.trim().is_empty() && !proc_name.trim().is_empty() {
                    existing.process = proc_name.clone();
                }
                if existing.proxy_stack_id.is_none() {
                    existing.proxy_stack_id = match_proxy_stack(proc_name).map(|(id, ..)| id);
                }
                continue;
            }
            let entry = if let Some((sid, _, proto, is_bridge)) = match_proxy_stack(proc_name) {
                let cat = if is_bridge {
                    PortAppCategory::ProxyRelay
                } else {
                    PortAppCategory::ProxyUpstream
                };
                NormalizedPortEntry {
                    port: *port,
                    process: proc_name.clone(),
                    category: cat,
                    band: cat.band_id().to_owned(),
                    protocol: proto_override(*port, &proto),
                    exposure_policy: if exp.is_empty() {
                        "LoopbackOnly".to_owned()
                    } else {
                        exp.clone()
                    },
                    role: None,
                    managed: false,
                    proxy_stack_id: Some(sid),
                    note: String::new(),
                }
            } else if let Some((cat, band, proto)) = match_override_rule(proc_name) {
                NormalizedPortEntry {
                    port: *port,
                    process: proc_name.clone(),
                    category: cat,
                    band,
                    protocol: proto_override(*port, &proto),
                    exposure_policy: if exp.is_empty() {
                        "LoopbackOnly".to_owned()
                    } else {
                        exp.clone()
                    },
                    role: None,
                    managed: false,
                    proxy_stack_id: None,
                    note: String::new(),
                }
            } else {
                let cls = classify_observed_listener(*port, proc_name, exp);
                NormalizedPortEntry {
                    port: *port,
                    process: proc_name.clone(),
                    category: cls.category,
                    band: cls.band_id.to_owned(),
                    protocol: proto_override(*port, cls.protocol),
                    exposure_policy: if exp.is_empty() {
                        "LoopbackOnly".to_owned()
                    } else {
                        exp.clone()
                    },
                    role: None,
                    managed: false,
                    proxy_stack_id: cls.proxy_stack_id.map(str::to_owned),
                    note: String::new(),
                }
            };
            by_port.insert(*port, entry);
        }

        let mut entries: Vec<NormalizedPortEntry> = by_port.into_values().collect();
        entries.sort_by(|a, b| {
            a.category
                .cmp(&b.category)
                .then_with(|| a.port.cmp(&b.port))
        });
        // Cap cleanly at u16::MAX so slot index conversion never truncates.
        entries.truncate(usize::from(u16::MAX));

        let mut slots = vec![None; 65_536];
        let mut by_category: BTreeMap<PortAppCategory, Vec<u16>> = BTreeMap::new();
        let mut detected_proxies = Vec::new();
        for (idx, entry) in entries.iter().enumerate() {
            if let Ok(idx_u16) = u16::try_from(idx) {
                slots[usize::from(entry.port)] = Some(idx_u16);
                by_category.entry(entry.category).or_default().push(idx_u16);
            }
            if let Some((id, label, _, is_bridge)) = match_proxy_stack(&entry.process) {
                detected_proxies.push(DetectedProxyEndpoint {
                    stack_id: id,
                    label,
                    process: entry.process.clone(),
                    port: entry.port,
                    protocol: entry.protocol.clone(),
                    is_bridge,
                    managed: entry.managed,
                });
            }
        }

        Self {
            slots,
            entries,
            by_category,
            detected_proxies,
        }
    }

    /// Strict O(1) lookup by numeric port.
    #[must_use]
    pub fn lookup(&self, port: u16) -> Option<&NormalizedPortEntry> {
        let idx = self.slots.get(usize::from(port)).copied().flatten()?;
        self.entries.get(usize::from(idx))
    }

    /// Return all normalized entries belonging to a domain category in sorted order.
    #[must_use]
    pub fn entries_in_category(&self, cat: PortAppCategory) -> Vec<&NormalizedPortEntry> {
        self.by_category
            .get(&cat)
            .map(|idxs| {
                idxs.iter()
                    .filter_map(|&i| self.entries.get(usize::from(i)))
                    .collect()
            })
            .unwrap_or_default()
    }

    #[must_use]
    pub fn entries(&self) -> &[NormalizedPortEntry] {
        &self.entries
    }

    #[must_use]
    pub fn detected_proxies(&self) -> &[DetectedProxyEndpoint] {
        &self.detected_proxies
    }

    /// Produce a clean categorized summary ("散而不乱") suitable for JSON APIs and audits.
    #[must_use]
    pub fn summary(&self) -> NormalizedPortSummary {
        let mut categories = BTreeMap::new();
        for (cat, idxs) in &self.by_category {
            categories.insert(cat.as_str().to_owned(), idxs.len());
        }
        let managed_ports = self.entries.iter().filter(|e| e.managed).count();
        let total_ports = self.entries.len();
        NormalizedPortSummary {
            total_ports,
            managed_ports,
            probed_ports: total_ports.saturating_sub(managed_ports),
            categories,
            detected_proxy_endpoints: self.detected_proxies.clone(),
            entries: self.entries.clone(),
        }
    }
}

/// Consolidated network control-plane configuration (`config\network(.local).json`).
///
/// Unifies proxy/timezone runtime profile, normalized port map, DNS-over-HTTPS policy,
/// and admin-managed declarative network stacks behind one strict IL-safe SSOT.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    pub schema: u32,
    pub updated: String,
    pub profile: super::NetworkProfileCfg,
    pub ports: PortsConfig,
    pub doh: DnsDohConfig,
    pub stacks: crate::network_stacks::NetworkStacksDoc,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            schema: 1,
            updated: String::new(),
            profile: super::NetworkProfileCfg::default(),
            ports: PortsConfig::default(),
            doh: DnsDohConfig::default(),
            stacks: crate::network_stacks::NetworkStacksDoc::default(),
        }
    }
}

impl NetworkConfig {
    /// Load consolidated `network.json` + optional `network.local.json` overlay from `path`.
    pub fn load(path: &Path) -> Result<Self> {
        let val = super::load_json_with_local_overlay(path)?;
        let parsed: Self = super::parse_json_value(&val)?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Load consolidated `config\network(.local).json` under `main_dir`, returning neutral defaults when absent.
    pub fn load_from_main_dir(main_dir: &Path) -> Result<Self> {
        let hp = super::HomePaths::new(main_dir);
        let base_p = hp.network();
        if base_p.is_file() {
            Self::load(&base_p)
        } else {
            let local_p = hp.network_local();
            if local_p.is_file() {
                let mut val = serde_json::to_value(Self::default())?;
                let ov = crate::sync::read_json_no_bom::<serde_json::Value>(&local_p)?;
                super::merge_json_overlay(&mut val, ov);
                let parsed: Self = super::parse_json_value(&val)?;
                parsed.validate()?;
                Ok(parsed)
            } else {
                Ok(Self::default())
            }
        }
    }

    /// Validate nested `profile.https_probe` and all declarative admin `stacks`.
    pub fn validate(&self) -> Result<()> {
        self.profile.https_probe.validate()?;
        for stack in &self.stacks.stacks {
            crate::network_stacks::validate_network_stack_spec(stack, false)?;
        }
        Ok(())
    }

    /// Resolve runtime proxy setup workspace without explicit home directory.
    #[must_use]
    pub fn resolved_proxy_setup_dir(&self) -> std::path::PathBuf {
        let root_raw = self.profile.proxy_root.trim();
        if !root_raw.is_empty() {
            return std::path::PathBuf::from(super::expand_env_vars(root_raw)).join("setup");
        }
        std::path::PathBuf::from(super::expand_env_vars(super::catalog::DEFAULT_NETWORK_ROOT))
            .join("setup")
    }

    /// Resolve runtime proxy setup workspace relative to `main_dir`.
    #[must_use]
    pub fn resolved_proxy_setup_dir_in(&self, main_dir: &Path) -> std::path::PathBuf {
        let root_raw = self.profile.proxy_root.trim();
        if !root_raw.is_empty() {
            let root_p = std::path::PathBuf::from(super::expand_env_vars(root_raw));
            let abs_root = if root_p.is_absolute() {
                root_p
            } else {
                main_dir.join(root_p)
            };
            return abs_root.join("setup");
        }
        main_dir.join(super::catalog::DIR_CONFIG)
    }

    /// Resolve upstream/bridge proxy port pair using `profile.{upstream_role, bridge_role}`.
    #[must_use]
    pub fn resolve_proxy_ports(&self) -> (u16, u16) {
        self.ports
            .resolve_proxy_ports(&self.profile.upstream_role, &self.profile.bridge_role)
    }

    /// Return `true` when explicit managed roles or bands are present.
    #[must_use]
    pub fn is_ports_configured(&self) -> bool {
        !self.ports.roles.is_empty() || !self.ports.bands.is_empty()
    }

    /// Return `true` when explicit primary DoH server or template is present.
    #[must_use]
    pub fn has_doh_configured(&self) -> bool {
        !self.doh.server.trim().is_empty() || !self.doh.template.trim().is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalized_port_map_handles_scattered_ports_and_custom_proxies_in_o1() {
        let observed = vec![
            (10808, "v2rayN.exe".to_owned(), "LoopbackOnly".to_owned()),
            (
                3435,
                "llama-server.exe".to_owned(),
                "LoopbackOnly".to_owned(),
            ),
            (5432, "postgres.exe".to_owned(), "LoopbackOnly".to_owned()),
            (3000, "node.exe".to_owned(), "LoopbackOnly".to_owned()),
            (2080, "sing-box.exe".to_owned(), "LoopbackOnly".to_owned()),
        ];
        let map = NormalizedPortMap::from_ports_and_observed(None, &observed);
        assert_eq!(
            map.lookup(10808).map(|e| e.category),
            Some(PortAppCategory::ProxyUpstream)
        );
        assert_eq!(
            map.lookup(10808).and_then(|e| e.proxy_stack_id.as_deref()),
            Some("v2rayn")
        );
        assert_eq!(
            map.lookup(2080).and_then(|e| e.proxy_stack_id.as_deref()),
            Some("sing-box")
        );
        assert_eq!(
            map.lookup(3435).map(|e| e.category),
            Some(PortAppCategory::AiInference)
        );
        assert_eq!(
            map.lookup(5432).map(|e| e.category),
            Some(PortAppCategory::Database)
        );
        assert_eq!(
            map.lookup(3000).map(|e| e.category),
            Some(PortAppCategory::DevServer)
        );
        assert_eq!(map.detected_proxies().len(), 2);

        let tpl = PortsConfig::build_neutral_managed_template(&observed);
        assert!(tpl.bands.contains_key("proxyUpstream"));
        assert!(tpl.bands.contains_key("aiInference"));
        assert!(tpl.bands.contains_key("databaseCache"));
        assert!(tpl.bands.contains_key("devTooling"));
        assert_eq!(tpl.band_plan.len(), 1);
        assert!(matches!(
            tpl.roles.get("upstream").map(|r| r.port),
            Some(2080 | 10808)
        ));
    }
}
