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
}

impl PortsConfig {
    pub fn load(path: &Path) -> Result<Self> {
        crate::sync::read_json_no_bom(path)
    }

    /// Build a neutral, machine-agnostic managed `ports.json` template from observed listening services `(port, proc_name, exposure)`.
    #[must_use]
    pub fn build_neutral_managed_template(observed: &[(u16, String, String)]) -> Self {
        let mut reg_svcs = Vec::new();
        for (port, proc_name, exp) in observed {
            if *port == 0 {
                continue;
            }
            let clean_name = proc_name.trim_end_matches(".exe");
            let label = if clean_name.is_empty() {
                format!("svc-{port}")
            } else {
                format!("{clean_name}-{port}")
            };
            reg_svcs.push(RegisteredService {
                name: label,
                ports: vec![*port],
                process: proc_name.clone(),
                exposure_policy: if exp.is_empty() {
                    "LoopbackOnly".to_owned()
                } else {
                    exp.clone()
                },
                target_port: None,
            });
        }
        let mut bands = BTreeMap::new();
        bands.insert(
            "localServices".to_owned(),
            BandInfo {
                range: [1024, 49151],
                policy: "RegisteredLocalServices".to_owned(),
                registered_services: reg_svcs,
            },
        );
        Self {
            schema: 4,
            block: "host-local-ports".to_owned(),
            updated: crate::math::now_iso_utc()
                .split('T')
                .next()
                .unwrap_or("2026-12-02")
                .to_owned(),
            band_plan: vec![BandPlanEntry {
                id: "localServices".to_owned(),
                range: [1024, 49151],
                policy: "RegisteredLocalServices".to_owned(),
                exposure_policy: "LoopbackOnly".to_owned(),
                exception_ports: Vec::new(),
                note: "Normalized host local service port inventory".to_owned(),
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
                .unwrap_or("2026-12-02")
                .to_owned(),
            roles,
            client_bindings: vec![
                ClientPortBinding {
                    label: "Clash verge_mixed_port == upstream".to_owned(),
                    path: r"%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\verge.yaml"
                        .to_owned(),
                    format: ClientBindingFormat::YamlPrefix,
                    query: "verge_mixed_port:".to_owned(),
                    expected_role: "upstream".to_owned(),
                    alt_query: String::new(),
                },
                ClientPortBinding {
                    label: "Clash template config.yaml mixed-port == upstream".to_owned(),
                    path: r"%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\config.yaml"
                        .to_owned(),
                    format: ClientBindingFormat::YamlPrefix,
                    query: "mixed-port:".to_owned(),
                    expected_role: "upstream".to_owned(),
                    alt_query: String::new(),
                },
                ClientPortBinding {
                    label: "generated runtime config mixed-port == upstream".to_owned(),
                    path: r"%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\clash-verge.yaml"
                        .to_owned(),
                    format: ClientBindingFormat::YamlPrefix,
                    query: "mixed-port:".to_owned(),
                    expected_role: "upstream".to_owned(),
                    alt_query: String::new(),
                },
                ClientPortBinding {
                    label: "Studio proxy_port == relay".to_owned(),
                    path: r"%APPDATA%\Antigravity Studio\config.v2.json".to_owned(),
                    format: ClientBindingFormat::JsonPointer,
                    query: "/proxy_port".to_owned(),
                    expected_role: "relay".to_owned(),
                    alt_query: String::new(),
                },
                ClientPortBinding {
                    label: "Studio outbound port == upstream".to_owned(),
                    path: r"%APPDATA%\Antigravity Studio\config.v2.json".to_owned(),
                    format: ClientBindingFormat::JsonPointer,
                    query: "/outbound_proxy/port".to_owned(),
                    expected_role: "upstream".to_owned(),
                    alt_query: String::new(),
                },
                ClientPortBinding {
                    label: "bridge profile upstream port (setup)".to_owned(),
                    path: r"%PROXY_SETUP%\antigravity.pbprofile".to_owned(),
                    format: ClientBindingFormat::JsonPointer,
                    query: "/ProxyConfigs/0/Port".to_owned(),
                    expected_role: "upstream".to_owned(),
                    alt_query: String::new(),
                },
                ClientPortBinding {
                    label: "bridge profile upstream port (ProxyBridge)".to_owned(),
                    path: r"%LOCALAPPDATA%\ProxyBridge\antigravity.pbprofile".to_owned(),
                    format: ClientBindingFormat::JsonPointer,
                    query: "/ProxyConfigs/0/Port".to_owned(),
                    expected_role: "upstream".to_owned(),
                    alt_query: String::new(),
                },
            ],
            ..Default::default()
        }
    }

    /// Resolve `(upstream_port, bridge_port)` using configured role names with legacy fallback keys.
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
            .or_else(|| self.roles.get("clash_mixed"))
            .map(|r| r.port)
            .filter(|&p| p > 0)
            .unwrap_or(0);
        let br = self
            .roles
            .get(br_role)
            .or_else(|| self.roles.get("proxy_bridge_socks"))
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

impl DnsDohConfig {
    pub fn load(path: &Path) -> Result<Self> {
        crate::sync::read_json_no_bom(path)
    }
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
