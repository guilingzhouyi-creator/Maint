use super::cached_policy_or_default;
use maint_core::config::expand_env_vars;
use maint_protocol::canonical_open_bus_resources;
use serde_json::Value;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpExposureProfile {
    Core,
    Standard,
    Full,
}

impl McpExposureProfile {
    #[must_use]
    pub fn from_str_opt(raw: Option<&str>) -> Self {
        match raw
            .unwrap_or("standard")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "core" => Self::Core,
            "full" => Self::Full,
            _ => Self::Standard,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpExposureContext {
    pub profile: McpExposureProfile,
    pub workspace_role: maint_core::WorkspaceRoleScope,
    pub expose_mutations: bool,
    pub sampling_allowed: bool,
    pub default_dry_run: bool,
    pub summary_only_plans: bool,
    pub proxy_configured: bool,
    pub prod_initialized: bool,
    pub manual_present: bool,
    pub extensions_configured: bool,
    pub extensions_exposure: &'static str,
    pub telemetry_enabled: bool,
    pub schema_discovery_enabled: bool,
}

impl McpExposureContext {
    pub(crate) fn should_expose_extensions(&self) -> bool {
        match self.extensions_exposure {
            "off" => false,
            "always" => self.profile != McpExposureProfile::Core && self.expose_mutations,
            "full_only" => self.profile == McpExposureProfile::Full,
            _ => {
                self.profile == McpExposureProfile::Full
                    || (self.profile == McpExposureProfile::Standard
                        && self.expose_mutations
                        && self.extensions_configured)
            }
        }
    }
}

#[must_use]
pub fn compute_exposure_context(
    main_dir: &Path,
    profile_override: Option<McpExposureProfile>,
) -> McpExposureContext {
    let snap_opt = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let pol = snap_opt
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.policy))
        .unwrap_or_else(|| cached_policy_or_default(main_dir));
    let net = snap_opt
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.network))
        .unwrap_or_else(|| std::sync::Arc::new(maint_core::config::NetworkConfig::default()));
    let obs = snap_opt
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.observability))
        // An unrelated missing policy or network file must not re-enable
        // explicitly disabled telemetry on a partially initialized host.
        .or_else(|| {
            maint_core::config::LoggingPolicy::load_from_main_dir(main_dir)
                .ok()
                .map(std::sync::Arc::new)
        });
    let profile = profile_override
        .unwrap_or_else(|| McpExposureProfile::from_str_opt(Some(&pol.mcp.profile)));
    let proxy_configured = net.profile.enabled && net.is_ports_configured();
    let hp = maint_core::HomePaths::new(main_dir);
    let prod_initialized = hp.policy().is_file() || hp.deployments_ledger().is_file();
    let manual_raw = pol.manual_path.trim();
    let manual_present =
        !manual_raw.is_empty() && Path::new(&expand_env_vars(manual_raw)).is_file();
    let extensions_configured = !pol.companion_supervisors.is_empty()
        || !pol.agent_adapters.is_empty()
        || !pol.custom_measures.is_empty()
        || !pol.custom_project_markers.is_empty()
        || !pol.blindspot_vendor_safelist_extra.is_empty()
        || !pol.dev_drive_skip_dirs_extra.is_empty()
        || pol.memory_bridge_active()
        || pol.context_governance.enabled == Some(true)
        || pol.inference_governance.enabled == Some(true);
    let extensions_exposure = {
        let s = pol.mcp.extensions_exposure.trim();
        if s.eq_ignore_ascii_case("off") {
            "off"
        } else if s.eq_ignore_ascii_case("always") {
            "always"
        } else if s.eq_ignore_ascii_case("full_only") {
            "full_only"
        } else {
            "auto"
        }
    };
    McpExposureContext {
        profile,
        workspace_role: pol.mcp.workspace_role,
        expose_mutations: pol.mcp.expose_mutation_tools,
        sampling_allowed: snap_opt.as_ref().is_some_and(|s| {
            !s.loaded_from_lkg
                && s.policy.mcp.workspace_role == maint_core::WorkspaceRoleScope::Full
        }),
        default_dry_run: pol.mcp.default_dry_run,
        summary_only_plans: pol.mcp.summary_only_plans,
        proxy_configured,
        prod_initialized,
        manual_present,
        extensions_configured,
        extensions_exposure,
        telemetry_enabled: obs.as_ref().is_some_and(|p| p.telemetry_digest.enabled),
        schema_discovery_enabled: obs
            .as_ref()
            .is_some_and(|p| p.telemetry_digest.schema_discovery_enabled),
    }
}

pub(crate) fn dynamic_inspect_targets(ctx: &McpExposureContext) -> Vec<&'static str> {
    let mut targets = vec![
        "capabilities",
        "telemetry",
        "peers",
        "daemons",
        "tasks",
        "context",
        "dedup",
        "path_collisions",
        "eventlog",
        "extensions",
        "tz_probe",
        "docs_verify",
        "token_ledger",
        "probe_candidate",
        "storage_reclaim",
    ];
    if ctx.profile != McpExposureProfile::Core {
        targets.extend(["project_caches", "git_repositories"]);
    }
    if ctx.telemetry_enabled {
        targets.extend(["logs_health", "telemetry_discovery"]);
    }
    if ctx.proxy_configured {
        targets.push("net");
        targets.push("doh_status");
    }
    if ctx.prod_initialized {
        targets.push("verify_prod");
        targets.push("releases");
    }
    targets
}

pub fn tool_defs(ctx: &McpExposureContext) -> Value {
    let targets = dynamic_inspect_targets(ctx);
    let mut tools = maint_protocol::project_mcp_tools(maint_protocol::McpToolProjection::Stdio {
        is_core_profile: ctx.profile == McpExposureProfile::Core,
        expose_mutations: ctx.expose_mutations,
        expose_extensions: ctx.should_expose_extensions(),
        default_dry_run: ctx.default_dry_run,
        summary_only_plans: ctx.summary_only_plans,
        inspect_targets: &targets,
    });
    if !super::workflow::permits_sampling(ctx)
        && let Some(cp) = tools.as_array_mut().and_then(|items| {
            items
                .iter_mut()
                .find(|v| v["name"] == "maint_control_plane")
        })
        && let Some(actions) = cp
            .pointer_mut("/inputSchema/properties/action/enum")
            .and_then(Value::as_array_mut)
    {
        actions.retain(|v| v != "config.sampling");
        if let Some(props) = cp
            .pointer_mut("/inputSchema/properties")
            .and_then(Value::as_object_mut)
        {
            props.remove("refreshSeconds");
            props.remove("expectedRevision");
        }
        if let Some(rules) = cp
            .pointer_mut("/inputSchema/allOf")
            .and_then(Value::as_array_mut)
        {
            rules.retain(|r| {
                r.pointer("/if/properties/action/const")
                    .is_none_or(|v| v != "config.sampling")
            });
            if rules.is_empty()
                && let Some(input) = cp["inputSchema"].as_object_mut()
            {
                input.remove("allOf");
            }
        }
    }
    tools
}

fn parse_val(raw: &str) -> Value {
    maint_core::from_json_bytes(raw.as_bytes()).unwrap_or(Value::Null)
}

fn parse_array(raw: &str) -> Vec<Value> {
    match parse_val(raw) {
        Value::Array(items) => items,
        _ => Vec::new(),
    }
}

const STDIO_EXTRA_RESOURCES_JSON: &str = r#"[{"uri":"maint://config/catalog","name":"config_catalog","title":"Consolidated 8-Target Configuration Inventory & Hashes","mimeType":"application/json"},{"uri":"maint://config/target/policy","name":"config_policy","title":"Config Target: policy.json (+ policy.local.json)","mimeType":"application/json"},{"uri":"maint://config/target/network","name":"config_network","title":"Config Target: network.json (+ network.local.json)","mimeType":"application/json"},{"uri":"maint://config/target/logging_policy","name":"config_logging_policy","title":"Config Target: logging-policy.json (+ logging-policy.local.json)","mimeType":"application/json"},{"uri":"maint://config/target/catalog_overrides","name":"config_catalog_overrides","title":"Config Target: Compiled SSOT + catalog-overrides.local.json","mimeType":"application/json"},{"uri":"maint://config/target/third_party_extensions","name":"config_third_party_extensions","title":"Config Target: third-party-extensions.json (Medium-IL User Scope)","mimeType":"application/json"},{"uri":"maint://config/target/governance_profile","name":"config_governance_profile","title":"Config Target: governance-profile.json (+ governance-profile.local.json)","mimeType":"application/json"},{"uri":"maint://config/target/docs_contract","name":"config_docs_contract","title":"Config Target: docs-contract.json","mimeType":"application/json"},{"uri":"maint://config/target/integrations","name":"config_integrations","title":"Config Target: integrations.json (+ integrations.local.json)","mimeType":"application/json"},{"uri":"maint://config/zones","name":"recognition_zones","title":"Effective Recognition Zones Registry","mimeType":"application/json"},{"uri":"maint://config/rules","name":"cleanup_rules","title":"Effective Probe & Cleanup Rules Registry","mimeType":"application/json"},{"uri":"maint://config/extensions","name":"extensions_registry","title":"Agent Adapters, Optional Components & Custom Measures","mimeType":"application/json"},{"uri":"maint://extensions/topology","name":"extensions_topology","title":"Extension Dependency DAG & Live Lifecycle Topology","mimeType":"application/json"},{"uri":"maint://config/schema","name":"cli_mcp_schema","title":"CLI & MCP Schema Contract","mimeType":"application/json"},{"uri":"maint://reports/audit-history","name":"audit_history","title":"Audit History Metrics Time-Series","mimeType":"application/json"},{"uri":"maint://reports/autogc-latest","name":"autogc_latest","title":"Latest Storage Reclaim Report","mimeType":"application/json"},{"uri":"maint://reports/memory-file-cache","name":"memory_file_cache_report","title":"Memory File Cache & Runtime Trend Report","mimeType":"application/json"},{"uri":"maint://reports/storage-reclaim","name":"storage_reclaim_report","title":"Storage Reclaim & Disk Clean Trend","mimeType":"application/json"},{"uri":"maint://analytics/sessions","name":"sessions_report","title":"AI Assistant Sessions & Token Analytics","mimeType":"text/markdown"},{"uri":"maint://analytics/session-lifecycle","name":"session_lifecycle","title":"AI Session Opt-In Lifecycle Policy & State","mimeType":"application/json"},{"uri":"maint://analytics/sessions-ir","name":"sessions_ir","title":"Normalized AI Session IR Stream (JSONL)","mimeType":"application/x-ndjson"},{"uri":"maint://config/gateway-interop","name":"gateway_interop","title":"Session Governance & Gateway Interop Profile","mimeType":"application/json"}]"#;

pub(crate) fn resource_defs(ctx: &McpExposureContext) -> Value {
    use std::sync::OnceLock;
    static EXTRA_RES: OnceLock<Vec<Value>> = OnceLock::new();
    static DEPLOY_RES: OnceLock<Value> = OnceLock::new();
    static MANUAL_RES: OnceLock<Value> = OnceLock::new();

    #[cfg(feature = "telemetry-digest")]
    let tel_on = ctx.telemetry_enabled;
    #[cfg(not(feature = "telemetry-digest"))]
    let tel_on = {
        let _ = ctx;
        false
    };

    let mut res = match canonical_open_bus_resources(tel_on, tel_on && ctx.schema_discovery_enabled)
    {
        Value::Array(items) => items,
        _ => Vec::new(),
    };
    res.extend(
        EXTRA_RES
            .get_or_init(|| parse_array(STDIO_EXTRA_RESOURCES_JSON))
            .iter()
            .cloned(),
    );
    if ctx.prod_initialized {
        res.push(
            DEPLOY_RES
                .get_or_init(|| {
                    parse_val(
                        r#"{"uri":"maint://releases/deployments","name":"deployments_ledger","title":"Production Deployments Ledger (last 20)","mimeType":"application/json"}"#,
                    )
                })
                .clone(),
        );
    }
    if ctx.manual_present {
        res.push(
            MANUAL_RES
                .get_or_init(|| {
                    parse_val(
                        r#"{"uri":"maint://manual/guide","name":"host_manual","title":"Host Maintenance Manual Anchor","mimeType":"text/markdown"}"#,
                    )
                })
                .clone(),
        );
    }
    Value::Array(res)
}

const STDIO_EXTRA_TEMPLATES_JSON: &str = r#"[{"uriTemplate":"maint://config/target/{target}","name":"config_target","title":"Inspect Maint Config Target","description":"Read effective JSON for one of the 8 Maint configuration targets (policy, network, logging_policy, catalog_overrides, third_party_extensions, governance_profile, docs_contract, integrations).","mimeType":"application/json"},{"uriTemplate":"maint://reports/memory-file-cache{?hours}","name":"windowed_memory_file_cache_report","title":"Windowed Memory File Cache Trend Report","description":"Query headless Maint memory file cache hit-rate and runtime trend analytics for the requested trailing hours.","mimeType":"application/json"}]"#;

pub(crate) fn resource_template_defs(ctx: &McpExposureContext) -> Value {
    use std::sync::OnceLock;
    static EXTRA_TMPLS: OnceLock<Vec<Value>> = OnceLock::new();

    #[cfg(feature = "telemetry-digest")]
    let tel_on = ctx.telemetry_enabled;
    #[cfg(not(feature = "telemetry-digest"))]
    let tel_on = {
        let _ = ctx;
        false
    };

    let mut templates = match maint_protocol::canonical_open_bus_resource_templates(tel_on) {
        Value::Array(items) => items,
        _ => Vec::new(),
    };
    templates.extend(
        EXTRA_TMPLS
            .get_or_init(|| parse_array(STDIO_EXTRA_TEMPLATES_JSON))
            .iter()
            .cloned(),
    );
    Value::Array(templates)
}

const PROMPTS_JSON: &str = r#"[{"name":"maint_routine_checkup","title":"Routine Host Health Checkup","description":"Guided safe checkup workflow matching the host maintenance manual.","arguments":[{"name":"scope","description":"Audit scope (Quick | Full | Security | Network | Context)","required":false}]},{"name":"maint_disk_triage","title":"Disk & Dev Drive Pressure Triage","description":"Investigate Dev Drive / system drive pressure and stage reversible cleanup plans.","arguments":[]}]"#;

pub(crate) fn prompt_defs() -> Value {
    static PROMPTS: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    PROMPTS.get_or_init(|| parse_val(PROMPTS_JSON)).clone()
}
