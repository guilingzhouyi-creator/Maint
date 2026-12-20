//! DNS-over-HTTPS configuration and consolidated `NetworkConfig` SSOT.

use super::PortsConfig;
use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;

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

/// Consolidated network control-plane configuration (`config\network(.local).json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    pub schema: u32,
    pub updated: String,
    pub profile: crate::config::NetworkProfileCfg,
    pub ports: PortsConfig,
    pub doh: DnsDohConfig,
    pub stacks: crate::network_stacks::NetworkStacksDoc,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            schema: 1,
            updated: String::new(),
            profile: crate::config::NetworkProfileCfg::default(),
            ports: PortsConfig::default(),
            doh: DnsDohConfig::default(),
            stacks: crate::network_stacks::NetworkStacksDoc::default(),
        }
    }
}

impl NetworkConfig {
    /// Load consolidated `network.json` + optional `network.local.json` overlay from `path`.
    pub fn load(path: &Path) -> Result<Self> {
        let val = crate::config::load_json_with_local_overlay(path)?;
        let parsed: Self = crate::config::parse_json_value(&val)?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Load consolidated `config\network(.local).json` under `main_dir`, returning neutral defaults when absent.
    pub fn load_from_main_dir(main_dir: &Path) -> Result<Self> {
        let hp = crate::config::HomePaths::new(main_dir);
        let base_p = hp.network();
        if base_p.is_file() {
            Self::load(&base_p)
        } else {
            let local_p = hp.network_local();
            if let Some(ov) = crate::config::read_optional_overlay(&local_p)? {
                let mut val = crate::to_json_value(Self::default())?;
                crate::config::merge_json_overlay(&mut val, ov);
                let parsed: Self = crate::config::parse_json_value(&val)?;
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
            return std::path::PathBuf::from(crate::config::expand_env_vars(root_raw))
                .join(crate::config::catalog::DIR_SETUP);
        }
        let default_root = crate::config::catalog::default_network_root_expr();
        std::path::PathBuf::from(crate::config::expand_env_vars(default_root))
            .join(crate::config::catalog::DIR_SETUP)
    }

    /// Resolve runtime proxy setup workspace relative to `main_dir`.
    #[must_use]
    pub fn resolved_proxy_setup_dir_in(&self, main_dir: &Path) -> std::path::PathBuf {
        let root_raw = self.profile.proxy_root.trim();
        if !root_raw.is_empty() {
            let root_p = std::path::PathBuf::from(crate::config::expand_env_vars(root_raw));
            let abs_root = if root_p.is_absolute() {
                root_p
            } else {
                main_dir.join(root_p)
            };
            return abs_root.join(crate::config::catalog::DIR_SETUP);
        }
        main_dir.join(crate::config::catalog::DIR_CONFIG)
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
