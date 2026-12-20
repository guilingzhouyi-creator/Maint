#[cfg(feature = "telemetry-digest")]
use super::{
    CliSchemaFn, McpRequestSession, cached_policy_or_default, exposure_policy_from_rpc,
    notifications::process_mcp_request_with_role_and_ctx,
};
use super::{McpExposureProfile, SharedCliSchemaFn};
use maint_core::error::MaintError;
#[cfg(feature = "telemetry-digest")]
use maint_core::{AccessTier, ExecutionContext, config::OutPaths};
#[cfg(feature = "telemetry-digest")]
use serde_json::json;
#[cfg(feature = "telemetry-digest")]
use std::collections::BTreeSet;
use std::path::Path;

/// Stateless `maint-ops` MCP handler bridged into `maint-bus` Streamable HTTP `/mcp`.
#[cfg(feature = "telemetry-digest")]
pub struct MaintOpsHttpBridge {
    pub profile_override: Option<McpExposureProfile>,
    pub role_override: Option<maint_core::WorkspaceRoleScope>,
    pub cli_schema_fn: Option<SharedCliSchemaFn>,
}

#[cfg(feature = "telemetry-digest")]
impl MaintOpsHttpBridge {
    #[must_use]
    pub fn new(
        profile_override: Option<McpExposureProfile>,
        role_override: Option<maint_core::WorkspaceRoleScope>,
        cli_schema_fn: Option<SharedCliSchemaFn>,
    ) -> Self {
        Self {
            profile_override,
            role_override,
            cli_schema_fn,
        }
    }
}

#[cfg(feature = "telemetry-digest")]
impl maint_bus::McpOpsBridge for MaintOpsHttpBridge {
    fn handle_mcp_request(
        &self,
        call: maint_bus::McpBridgeCall<'_>,
        sink: Option<&mut dyn maint_core::StreamSink>,
    ) -> maint_bus::McpBridgeReply {
        let mut exec_ctx = ExecutionContext::enter(
            call.trace_id,
            Some(call.op_id),
            Some(call.cancel),
            exposure_policy_from_rpc(call.req, AccessTier::ElevatedSystem),
            sink,
        );
        let mut subs = BTreeSet::new();
        let mut last_seq = 0u64;
        let mut sess = McpRequestSession {
            main_dir: call.main_dir,
            out_dir: call.out_dir,
            profile_override: self.profile_override,
            cli_schema_fn: self.cli_schema_fn.as_deref().map(|f| f as &CliSchemaFn),
            subscribed_uris: &mut subs,
            last_push_seq: &mut last_seq,
        };
        let (resp, _notifs) = process_mcp_request_with_role_and_ctx(
            call.req,
            &mut sess,
            self.role_override,
            &mut exec_ctx,
        );
        maint_bus::McpBridgeReply {
            response: resp,
            negotiated_version: maint_protocol::SUPPORTED_MCP_VERSIONS[0],
        }
    }
}

/// Configuration for running an interactive Streamable HTTP `/mcp` server loop from `maint-cli`.
pub struct HttpMcpServeOpts {
    pub profile_override: Option<McpExposureProfile>,
    pub role_override: Option<maint_core::WorkspaceRoleScope>,
    pub bind_addr: String,
    pub port: u16,
    pub trusted_hosts: Vec<String>,
    pub audience: Option<String>,
    pub token_env: Option<String>,
    pub cli_schema_fn: Option<SharedCliSchemaFn>,
}

/// Launch a blocking Streamable HTTP `/mcp` server backed by [`MaintOpsHttpBridge`] until Ctrl-C/stop.
/// Invokes `on_ready` with the serialized JSON readiness banner once the listener binds so library
/// crates never write directly to stdout.
pub fn run_http_mcp_serve_loop<F>(
    main_dir: &Path,
    out_dir: &Path,
    opts: HttpMcpServeOpts,
    on_ready: F,
) -> maint_core::Result<i32>
where
    F: FnOnce(&str),
{
    #[cfg(feature = "telemetry-digest")]
    {
        let base_obs = maint_core::config_plane::global_config_plane_pool()
            .snapshot_for(main_dir)
            .map(|s| (*s.observability).clone())
            .unwrap_or_default();
        let mut cfg = base_obs.telemetry_digest;
        cfg.enabled = true;
        cfg.push.enabled = true;
        cfg.push.sse_enabled = true;
        cfg.push.sse_bind_addr = opts.bind_addr;
        cfg.push.sse_port = opts.port;
        cfg.push.sse_require_bearer = true;
        for h in opts.trusted_hosts {
            if !h.trim().is_empty() && !cfg.push.trusted_hosts.iter().any(|x| x == h.trim()) {
                cfg.push.trusted_hosts.push(h.trim().to_owned());
            }
        }
        if let Some(aud) = opts.audience
            && !aud.trim().is_empty()
        {
            cfg.push.require_audience = Some(aud.trim().to_owned());
        }
        cfg.validate()?;

        let custom_token = match opts.token_env {
            Some(ref var_name) if !var_name.trim().is_empty() => {
                let raw = std::env::var(var_name.trim()).map_err(|_| {
                    MaintError::InvalidConfig(format!(
                        "token env var `{}` is not set",
                        var_name.trim()
                    ))
                })?;
                let tok = raw.trim().to_owned();
                if tok.is_empty() {
                    return Err(MaintError::InvalidConfig(format!(
                        "token env var `{}` is empty",
                        var_name.trim()
                    )));
                }
                Some(tok)
            }
            _ => None,
        };

        let bridge = std::sync::Arc::new(MaintOpsHttpBridge::new(
            opts.profile_override,
            opts.role_override,
            opts.cli_schema_fn,
        ));
        let rt = maint_bus::PushBusRuntime::start_with_bridge_and_token(
            main_dir.to_path_buf(),
            out_dir.to_path_buf(),
            cfg.clone(),
            Some(bridge),
            custom_token,
        );
        let mut ep_opt = None;
        for _ in 0..40 {
            if let Some(ep) = rt.snapshot_meta().2 {
                ep_opt = Some(ep);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let endpoint = ep_opt.ok_or_else(|| {
            MaintError::InvalidConfig(format!(
                "failed to bind Streamable HTTP /mcp listener at {}:{}",
                cfg.push.resolved_bind_addr(),
                cfg.push.sse_port
            ))
        })?;
        let token_file = OutPaths::new(out_dir).telemetry_push_token_file();
        let role = opts
            .role_override
            .unwrap_or_else(|| cached_policy_or_default(main_dir).mcp.workspace_role);
        let ready = json!({
            "ok": true,
            "transport": "http",
            "endpoint": endpoint,
            "mcpEndpoint": format!("{endpoint}/mcp"),
            "tokenFile": token_file.display().to_string(),
            "trustedHosts": cfg.push.trusted_hosts,
            "audience": cfg.push.require_audience,
            "workspaceRole": role.as_str(),
        });
        on_ready(&ready.to_string());
        while !crate::services::stop_requested() {
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        Ok(0)
    }
    #[cfg(not(feature = "telemetry-digest"))]
    {
        let _ = (main_dir, out_dir, opts);
        Err(MaintError::InvalidConfig(
            "HTTP /mcp transport requires `telemetry-digest` feature".to_owned(),
        ))
    }
}
