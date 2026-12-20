//! Listener classification, proxy stack detection, and domain category helpers.

use serde::{Deserialize, Serialize};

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
///
/// Preserves open custom `category_label`, `band_id`, and `protocol` metadata from
/// `catalog-overrides.local.json` while retaining fast `PortAppCategory` bucket indexing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortClassification {
    pub category: PortAppCategory,
    pub category_label: std::borrow::Cow<'static, str>,
    pub band_id: std::borrow::Cow<'static, str>,
    pub protocol: std::borrow::Cow<'static, str>,
    pub proxy_stack_id: Option<&'static str>,
    pub proxy_stack_label: Option<&'static str>,
}

/// Match a process name against known proxy/relay client definitions (`KNOWN_PROXY_STACK_SPECS`).
#[must_use]
pub fn detect_proxy_stack_for_process(
    proc_name: &str,
) -> Option<&'static crate::config::catalog::KnownProxyStackSpec> {
    let trimmed = proc_name.trim();
    if trimmed.is_empty() {
        return None;
    }
    crate::config::catalog::KNOWN_PROXY_STACK_SPECS
        .iter()
        .find(|spec| {
            spec.process_names
                .iter()
                .any(|p| crate::sync::contains_ignore_ascii_case(trimmed, p))
        })
}

fn classify_port_app_rules_and_fallback(
    overrides: Option<&crate::config::CatalogOverridesDoc>,
    port: u16,
    proc_trimmed: &str,
) -> PortClassification {
    use std::borrow::Cow;
    if let Some(ov) = overrides {
        for rule in &ov.port_app_rules {
            let sub = rule.process_substr.trim();
            if !sub.is_empty() && crate::sync::contains_ignore_ascii_case(proc_trimmed, sub) {
                let cat = PortAppCategory::from_label(&rule.category_id);
                let cat_label = if rule.category_id.trim().is_empty() {
                    Cow::Borrowed(cat.as_str())
                } else {
                    Cow::Owned(rule.category_id.trim().to_owned())
                };
                let band_id = if rule.band_id.trim().is_empty() {
                    Cow::Borrowed(cat.band_id())
                } else {
                    Cow::Owned(rule.band_id.trim().to_owned())
                };
                let protocol = if rule.protocol.trim().is_empty() {
                    Cow::Borrowed("tcp")
                } else {
                    Cow::Owned(rule.protocol.trim().to_owned())
                };
                return PortClassification {
                    category: cat,
                    category_label: cat_label,
                    band_id,
                    protocol,
                    proxy_stack_id: None,
                    proxy_stack_label: None,
                };
            }
        }
    }
    for rule in crate::config::catalog::KNOWN_PORT_APP_RULES {
        if crate::sync::contains_ignore_ascii_case(proc_trimmed, rule.process_substr) {
            let cat = PortAppCategory::from_label(rule.category_id);
            return PortClassification {
                category: cat,
                category_label: Cow::Borrowed(rule.category_id),
                band_id: Cow::Borrowed(rule.band_id),
                protocol: Cow::Borrowed(rule.protocol),
                proxy_stack_id: None,
                proxy_stack_label: None,
            };
        }
    }

    if port > 0 && port < 1024 {
        return PortClassification {
            category: PortAppCategory::SystemRuntime,
            category_label: Cow::Borrowed(PortAppCategory::SystemRuntime.as_str()),
            band_id: Cow::Borrowed(PortAppCategory::SystemRuntime.band_id()),
            protocol: Cow::Borrowed("tcp"),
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
        category_label: Cow::Borrowed(PortAppCategory::LocalService.as_str()),
        band_id: Cow::Borrowed(PortAppCategory::LocalService.band_id()),
        protocol: Cow::Borrowed(protocol),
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
    if let Some(ref ps) = overrides.proxy_stacks {
        for spec in &ps.stacks {
            let disabled = ps
                .disable_ids
                .iter()
                .any(|d| d.eq_ignore_ascii_case(spec.id.trim()));
            if !disabled
                && spec.process_names.iter().any(|p| {
                    let pt = p.trim();
                    !pt.is_empty() && crate::sync::contains_ignore_ascii_case(trimmed, pt)
                })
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
        if let Some(ref ps) = overrides.proxy_stacks
            && ps
                .disable_ids
                .iter()
                .any(|d| d.eq_ignore_ascii_case(spec.id))
        {
            continue;
        }
        if spec
            .process_names
            .iter()
            .any(|p| crate::sync::contains_ignore_ascii_case(trimmed, p))
        {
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
            category_label: std::borrow::Cow::Borrowed(cat.as_str()),
            band_id: std::borrow::Cow::Borrowed(cat.band_id()),
            protocol: if proto.trim().is_empty() {
                std::borrow::Cow::Borrowed("tcp")
            } else {
                std::borrow::Cow::Owned(proto.trim().to_ascii_lowercase())
            },
            proxy_stack_id: None,
            proxy_stack_label: None,
        };
    }
    classify_port_app_rules_and_fallback(Some(overrides), port, proc_name.trim())
}

/// Classify an observed host listener into a normalized domain category, band, and protocol.
#[must_use]
pub fn classify_observed_listener(
    port: u16,
    proc_name: &str,
    _exposure: &str,
) -> PortClassification {
    let trimmed = proc_name.trim();
    if !trimmed.is_empty()
        && let Some(spec) = crate::config::catalog::KNOWN_PROXY_STACK_SPECS
            .iter()
            .find(|spec| {
                spec.process_names
                    .iter()
                    .any(|p| crate::sync::contains_ignore_ascii_case(trimmed, p))
            })
    {
        let cat = if spec.is_bridge {
            PortAppCategory::ProxyRelay
        } else {
            PortAppCategory::ProxyUpstream
        };
        return PortClassification {
            category: cat,
            category_label: std::borrow::Cow::Borrowed(cat.as_str()),
            band_id: std::borrow::Cow::Borrowed(cat.band_id()),
            protocol: std::borrow::Cow::Borrowed(spec.default_protocol),
            proxy_stack_id: Some(spec.id),
            proxy_stack_label: Some(spec.label),
        };
    }
    classify_port_app_rules_and_fallback(None, port, trimmed)
}
