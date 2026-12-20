//! Consolidated network, ports, and DNS-over-HTTPS configuration SSOT.

mod classify;
mod doh_network;
mod port_map;

pub use classify::{
    PortAppCategory, PortClassification, ProxyTransportKind, classify_observed_listener,
    classify_observed_listener_with_overrides, detect_proxy_stack_for_process,
    detect_proxy_stack_for_process_with_overrides,
};
pub use doh_network::{
    DnsDohConfig, DnsHealthState, DohEndpointSet, DohRotationCfg, NetworkConfig,
};
pub use port_map::{
    DetectedProxyEndpoint, NormalizedPortEntry, NormalizedPortMap, NormalizedPortSummary,
};

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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
                .entry(cls.band_id.as_ref().to_owned())
                .or_insert_with(|| BandInfo {
                    range: [1024, 49151],
                    policy: cls.category.default_policy().to_owned(),
                    registered_services: Vec::new(),
                });
            band_entry.registered_services.push(RegisteredService {
                name: label,
                ports: vec![*port],
                process: proc_name.clone(),
                protocol: cls.protocol.as_ref().to_owned(),
                exposure_policy: exp_val.clone(),
                target_port: None,
            });
            if cls.category == PortAppCategory::ProxyUpstream && !roles.contains_key("upstream") {
                roles.insert(
                    "upstream".to_owned(),
                    PortRole {
                        port: *port,
                        udp_port: None,
                        band: cls.band_id.as_ref().to_owned(),
                        protocol: cls.protocol.as_ref().to_owned(),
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
                        band: cls.band_id.as_ref().to_owned(),
                        protocol: cls.protocol.as_ref().to_owned(),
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

    /// Explicit opt-in neutral dual-role upstream + bridge relay port template.
    #[must_use]
    pub fn preset_relay_doh() -> Self {
        let mut roles = BTreeMap::new();
        roles.insert(
            "upstream".to_owned(),
            PortRole {
                port: 7897,
                udp_port: None,
                band: "coreProxy".to_owned(),
                protocol: "mixed".to_owned(),
                exposure_policy: "LoopbackOnly".to_owned(),
                owner: "proxy-upstream".to_owned(),
                configurable: true,
                where_located: Some("Configured Proxy Client".to_owned()),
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
                owner: "proxy-bridge".to_owned(),
                configurable: true,
                where_located: Some("default.pbprofile".to_owned()),
                note: "Transparent WFP redirector local bridge".to_owned(),
            },
        );
        Self {
            schema: 4,
            block: "relay-doh".to_owned(),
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
