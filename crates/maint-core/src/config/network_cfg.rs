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
}

impl PortsConfig {
    pub fn load(path: &Path) -> Result<Self> {
        crate::sync::read_json_no_bom(path)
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
