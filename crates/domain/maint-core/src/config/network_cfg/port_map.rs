//! Unified O(1) internal port lookup and normalization table (`NormalizedPortMap`).

use super::PortsConfig;
use super::classify::{
    PortAppCategory, classify_observed_listener, detect_proxy_stack_for_process,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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

/// Unified O(1) internal port lookup and normalization table.
///
/// Maps arbitrary scattered numeric ports `0..=65535` to canonical entries via a dense index vector
/// while grouping entries deterministically by domain category and protocol.
#[derive(Debug, Clone)]
pub struct NormalizedPortMap {
    /// Sorted `(port, entry_idx)` index (L1-resident, eliminates 262 KiB dense allocation).
    port_slots: Vec<(u16, u16)>,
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
        overrides: Option<&crate::config::CatalogOverridesDoc>,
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
            let trimmed = proc_name.trim();
            if trimmed.is_empty() {
                return None;
            }
            let extra_iter = cfg
                .into_iter()
                .flat_map(|c| c.app_rules.iter())
                .chain(overrides.into_iter().flat_map(|o| o.port_app_rules.iter()));
            for rule in extra_iter {
                let sub = rule.process_substr.trim();
                if !sub.is_empty() && crate::sync::contains_ignore_ascii_case(trimmed, sub) {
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
            let trimmed = proc_name.trim();
            if trimmed.is_empty() {
                return None;
            }
            if let Some(ps) = overrides.and_then(|o| o.proxy_stacks.as_ref()) {
                for st in &ps.stacks {
                    if st.process_names.iter().any(|p| {
                        let pl = p.trim();
                        !pl.is_empty() && crate::sync::contains_ignore_ascii_case(trimmed, pl)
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
                if let Some(spec) = detect_proxy_stack_for_process(proc_name)
                    && !ps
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
                    proto_override(rv.port, cls.protocol.as_ref())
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
                            proto_override(sp, cls.protocol.as_ref())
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
                    band: cls.band_id.into_owned(),
                    protocol: proto_override(*port, cls.protocol.as_ref()),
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

        let mut port_slots: Vec<(u16, u16)> = Vec::with_capacity(entries.len());
        let mut by_category: BTreeMap<PortAppCategory, Vec<u16>> = BTreeMap::new();
        let mut detected_proxies = Vec::new();
        for (idx, entry) in entries.iter().enumerate() {
            if let Ok(idx_u16) = u16::try_from(idx) {
                port_slots.push((entry.port, idx_u16));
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
        port_slots.sort_unstable_by_key(|&(p, _)| p);

        Self {
            port_slots,
            entries,
            by_category,
            detected_proxies,
        }
    }

    /// Lookup entry by numeric port via compact sorted binary search.
    #[must_use]
    pub fn lookup(&self, port: u16) -> Option<&NormalizedPortEntry> {
        let pos = self
            .port_slots
            .binary_search_by_key(&port, |&(p, _)| p)
            .ok()?;
        let (_, idx) = self.port_slots[pos];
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

    /// Produce a clean categorized summary suitable for JSON APIs and audits.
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
