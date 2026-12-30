use maint_core::error::MaintErrorEnvelope;
use maint_core::{AccessTier, Policy};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::OnceLock;

#[doc(hidden)]
pub mod arg_extract;
mod backend;
mod complete;
mod dispatch;
mod handlers_config;
mod handlers_ops;
mod http_bridge;
mod mrtr_confirm;
mod notifications;
mod push_batch;
pub use push_batch::drain_async_push_notifications;
mod resources;
mod sampling;
mod surface;
mod tasks;
mod workflow;

use arg_extract::{FromJsonArgs, JsonArgs};
use dispatch::dispatch_tool_call;

pub use backend::McpControlBackend;
#[cfg(feature = "telemetry-digest")]
pub use http_bridge::MaintOpsHttpBridge;
pub use http_bridge::{HttpMcpServeOpts, run_http_mcp_serve_loop};
pub use notifications::{
    collect_updated_resource_notifications, handle_jsonrpc_value_with_ctx,
    process_mcp_request_with_role_and_ctx, process_mcp_request_with_subscriptions_and_ctx,
    push_notifications_enabled,
};
pub use surface::{McpExposureContext, McpExposureProfile, compute_exposure_context, tool_defs};

static STARTUP_EXE_SIG: OnceLock<(u64, u128)> = OnceLock::new();

fn current_exe_stat_sig() -> Option<(u64, u128)> {
    let exe = std::env::current_exe().ok()?;
    let meta = std::fs::metadata(exe).ok()?;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    Some((meta.len(), mtime_ns))
}

pub fn record_startup_exe_sig() {
    let _ = STARTUP_EXE_SIG.get_or_init(|| current_exe_stat_sig().unwrap_or((0, 0)));
}

#[must_use]
pub fn detect_running_binary_stale() -> bool {
    let Some(start) = STARTUP_EXE_SIG.get().copied() else {
        return false;
    };
    if start == (0, 0) {
        return false;
    }
    current_exe_stat_sig().is_some_and(|cur| cur != (0, 0) && cur != start)
}

pub(crate) fn cached_policy_or_default(main_dir: &Path) -> std::sync::Arc<Policy> {
    maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| s.policy)
        .unwrap_or_else(|_| std::sync::Arc::new(Policy::default()))
}

fn tool_resource_link(name: &str, args: &Value) -> Option<(&'static str, &'static str)> {
    match name {
        "maint_observe"
            if matches!(
                args.get("action").and_then(Value::as_str),
                Some("collect" | "workflow" | "capabilities")
            ) =>
        {
            None
        }
        "maint_observe" => {
            if let Some(t) = args.get("target").and_then(Value::as_str) {
                match t {
                    "capabilities" => Some(("maint://config/capabilities", "Host Capabilities")),
                    "daemons" => Some(("maint://runtime/daemons", "Runtime Daemon State")),
                    "context" => Some(("maint://config/extensions", "Context Governance")),
                    _ => None,
                }
            } else {
                Some(("maint://reports/audit-latest", "Latest Audit Report"))
            }
        }
        "maint_telemetry" => match args.get("kind").and_then(Value::as_str) {
            Some("digest") => Some(("maint://telemetry/snapshot", "Telemetry Snapshot V1")),
            Some("storage_reclaim") => {
                Some(("maint://reports/storage-reclaim", "Storage Reclaim Report"))
            }
            Some("memory_file_cache") => Some((
                "maint://reports/memory-file-cache",
                "Memory File Cache Report",
            )),
            Some("logs") => Some(("maint://logs/health", "Log Health Snapshot")),
            _ => None,
        },
        _ => None,
    }
}

fn map_error_envelope(err: anyhow::Error) -> MaintErrorEnvelope {
    maint_protocol::build_redacted_error_envelope(
        err.downcast_ref::<maint_core::error::MaintError>(),
        || err.to_string(),
        "Inspect logs via `maint_telemetry(kind='logs')` or verify arguments.",
    )
}

#[doc(hidden)]
pub struct ToolRpcErr(Box<MaintErrorEnvelope>);

impl ToolRpcErr {
    #[inline]
    pub(crate) fn new(env: MaintErrorEnvelope) -> Self {
        Self(Box::new(env))
    }
}

impl From<anyhow::Error> for ToolRpcErr {
    fn from(err: anyhow::Error) -> Self {
        Self::new(map_error_envelope(err))
    }
}

#[doc(hidden)]
pub enum DispatchErr {
    Protocol(i64, String),
    Tool(ToolRpcErr),
}

impl From<anyhow::Error> for DispatchErr {
    fn from(err: anyhow::Error) -> Self {
        Self::Tool(ToolRpcErr::new(map_error_envelope(err)))
    }
}

impl From<maint_core::error::MaintError> for DispatchErr {
    fn from(err: maint_core::error::MaintError) -> Self {
        Self::Tool(ToolRpcErr::new(err.to_envelope()))
    }
}

impl From<serde_json::Error> for DispatchErr {
    fn from(err: serde_json::Error) -> Self {
        Self::from(anyhow::Error::from(err))
    }
}

pub(in crate::mcp) fn parse_typed_args<A: FromJsonArgs>(
    args: &Value,
) -> std::result::Result<A, DispatchErr> {
    let ja = JsonArgs::parse(args)?;
    A::from_json_args(&ja)
}

#[inline]
pub(crate) fn serialize_tool_result<R: Serialize>(
    res: R,
) -> std::result::Result<Value, DispatchErr> {
    maint_core::to_json_value(res)
        .map_err(|e| DispatchErr::Tool(ToolRpcErr::new(map_error_envelope(e.into()))))
}

pub(in crate::mcp) fn invoke_typed<A, R>(
    args: &Value,
    exec: fn(A) -> std::result::Result<R, DispatchErr>,
) -> std::result::Result<Value, DispatchErr>
where
    A: FromJsonArgs,
    R: Serialize,
{
    let typed: A = parse_typed_args(args)?;
    serialize_tool_result(exec(typed)?)
}

pub(in crate::mcp) fn invoke_typed_ctx<A, R>(
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    exec: fn(A, &Path, &Path) -> std::result::Result<R, DispatchErr>,
) -> std::result::Result<Value, DispatchErr>
where
    A: FromJsonArgs,
    R: Serialize,
{
    let typed: A = parse_typed_args(args)?;
    serialize_tool_result(exec(typed, main_dir, out_dir)?)
}

pub type CliSchemaFn = dyn Fn(Option<&str>) -> Value + Sync;
pub type SharedCliSchemaFn = std::sync::Arc<dyn Fn(Option<&str>) -> Value + Send + Sync>;

/// Mutable request context shared across stdio / contract-test MCP JSON-RPC calls.
pub struct McpRequestSession<'a> {
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub profile_override: Option<McpExposureProfile>,
    pub cli_schema_fn: Option<&'a CliSchemaFn>,
    pub subscribed_uris: &'a mut BTreeSet<String>,
    /// Only synchronous sessions poll for push changes on request.
    pub last_push_seq: Option<&'a mut u64>,
}

/// Derive conservative fail-closed [`maint_core::ExposurePolicy`] flags from JSON-RPC `tools/call` arguments.
#[must_use]
pub fn exposure_policy_from_rpc(req: &Value, tier: AccessTier) -> maint_core::ExposurePolicy {
    let is_call = req.get("method").and_then(Value::as_str) == Some("tools/call");
    let dry_run = if is_call {
        req.pointer("/params/arguments/dryRun")
            .and_then(Value::as_bool)
            .unwrap_or(true)
    } else {
        true
    };
    let approve = if is_call {
        req.pointer("/params/arguments/approve")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    } else {
        false
    };
    maint_core::ExposurePolicy {
        tier,
        dry_run,
        approve,
        ..Default::default()
    }
}
