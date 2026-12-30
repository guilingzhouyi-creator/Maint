//! Bounded in-memory MCP `2026-07-28` Tasks runtime (`tasks/get`, `tasks/result`, `tasks/list`, `tasks/cancel`, `tasks/update`).

pub(super) mod events;
use super::{DispatchErr, McpExposureContext, dispatch_tool_call, tool_resource_link};
use maint_core::AccessTier;
use maint_core::exec_ctx::{ExecutionContext, ExposurePolicy};
use maint_protocol::{format_mcp_tool_call_err, format_mcp_tool_call_ok};
use serde_json::Value;

mod wire;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use wire::*;

const MAX_TASKS_RETAINED: usize = 32;
const MAX_CONCURRENT_TASK_WORKERS: usize = 4;
const DEFAULT_TASK_TTL_MS: u64 = 300_000;
const MAX_TASK_TTL_MS: u64 = 900_000;
const DEFAULT_POLL_INTERVAL_MS: u64 = 1_000;

struct TaskRecord {
    owner: (PathBuf, PathBuf, McpExposureContext),
    journal: Option<events::Journal>,
    task_id: String,
    tool_name: String,
    status: String,
    status_message: String,
    created_at: String,
    last_updated_at: String,
    ttl_ms: u64,
    created_instant: Instant,
    cancel_flag: Arc<AtomicBool>,
    result_payload: Option<Value>,
}

impl TaskRecord {
    fn to_wire_json(&self) -> Value {
        maint_core::to_json_value(TaskWire {
            task_id: &self.task_id,
            status: &self.status,
            status_message: &self.status_message,
            created_at: &self.created_at,
            last_updated_at: &self.last_updated_at,
            ttl: self.ttl_ms,
            poll_interval: DEFAULT_POLL_INTERVAL_MS,
            meta: TaskMeta {
                tool: &self.tool_name,
            },
        })
        .unwrap_or(Value::Null)
    }

    fn is_terminal(&self) -> bool {
        matches!(self.status.as_str(), "completed" | "failed" | "cancelled")
    }
}

struct McpTaskRegistry {
    tasks: Mutex<BTreeMap<String, TaskRecord>>,
    active_workers: AtomicUsize,
}

impl McpTaskRegistry {
    fn new() -> Self {
        Self {
            tasks: Mutex::new(BTreeMap::new()),
            active_workers: AtomicUsize::new(0),
        }
    }

    fn prune_locked(map: &mut BTreeMap<String, TaskRecord>) {
        let now = Instant::now();
        map.retain(|_, rec| {
            !rec.is_terminal()
                || now.duration_since(rec.created_instant)
                    < Duration::from_millis(rec.ttl_ms.max(10_000))
        });
    }
    fn reserve(map: &mut BTreeMap<String, TaskRecord>) {
        Self::prune_locked(map);
        while map.len() >= MAX_TASKS_RETAINED {
            let oldest = map
                .iter()
                .filter(|(_, r)| r.is_terminal())
                .min_by_key(|(_, r)| r.created_instant)
                .map(|(k, _)| k.clone())
                .or_else(|| {
                    map.iter()
                        .min_by_key(|(_, r)| r.created_instant)
                        .map(|(k, _)| k.clone())
                });
            let Some(k) = oldest else {
                break;
            };
            map.remove(&k);
        }
    }
}

fn global_task_registry() -> &'static Arc<McpTaskRegistry> {
    static REG: OnceLock<Arc<McpTaskRegistry>> = OnceLock::new();
    REG.get_or_init(|| Arc::new(McpTaskRegistry::new()))
}

fn validated_task_exposure(
    tool_name: &str,
    args: &Value,
    ctx: McpExposureContext,
) -> ExposurePolicy {
    let req_dry = args.get("dryRun").and_then(Value::as_bool);
    let req_approve = args
        .get("approve")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let dry_run = if !ctx.expose_mutations {
        true
    } else {
        req_dry.unwrap_or(!req_approve || ctx.default_dry_run)
    };
    let approve = ctx.expose_mutations && !dry_run && req_approve;
    let tier = if !approve {
        AccessTier::ReadOnly
    } else if tool_name == "maint_control_plane" {
        AccessTier::ElevatedSystem
    } else {
        AccessTier::ReversibleLocal
    };
    ExposurePolicy {
        tier,
        dry_run,
        approve,
        telemetry_enabled: ctx.telemetry_enabled,
        schema_discovery_enabled: ctx.schema_discovery_enabled,
    }
}

/// Enqueue a bounded asynchronous MCP `2026-07-28` tool task and return `CreateTaskResult`.
pub(super) fn spawn_mcp_tool_task(
    tool_name: &str,
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    ctx: McpExposureContext,
    ttl_ms: Option<u64>,
) -> std::result::Result<Value, (i64, String)> {
    let reg = Arc::clone(global_task_registry());
    let cur = reg.active_workers.fetch_add(1, Ordering::AcqRel);
    if cur >= MAX_CONCURRENT_TASK_WORKERS {
        reg.active_workers.fetch_sub(1, Ordering::AcqRel);
        return Err((
            -32001,
            format!(
                "MCP async task capacity exhausted (max {MAX_CONCURRENT_TASK_WORKERS} concurrent tasks)"
            ),
        ));
    }

    let exposure = validated_task_exposure(tool_name, args, ctx);
    let task_id = maint_core::new_op_id("mcptask");
    let now_iso = maint_core::now_iso_utc();
    let eff_ttl = ttl_ms
        .unwrap_or(DEFAULT_TASK_TTL_MS)
        .clamp(5_000, MAX_TASK_TTL_MS);
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let streaming = tool_name == "maint_observe" && args["action"] == "workflow";
    let record = TaskRecord {
        owner: (main_dir.into(), out_dir.into(), ctx),
        journal: streaming.then(events::Journal::default),
        task_id: task_id.clone(),
        tool_name: tool_name.to_owned(),
        status: "working".to_owned(),
        status_message: format!("Executing `{tool_name}` asynchronously"),
        created_at: now_iso.clone(),
        last_updated_at: now_iso,
        ttl_ms: eff_ttl,
        created_instant: Instant::now(),
        cancel_flag: Arc::clone(&cancel_flag),
        result_payload: None,
    };
    let wire = record.to_wire_json();

    if let Ok(mut map) = reg.tasks.lock() {
        McpTaskRegistry::reserve(&mut map);
        map.insert(task_id.clone(), record);
    } else {
        reg.active_workers.fetch_sub(1, Ordering::AcqRel);
        return Err((-32603, "task registry lock poisoned".to_owned()));
    }

    let tname_owned = tool_name.to_owned();
    let args_owned = args.clone();
    let main_owned: PathBuf = main_dir.to_path_buf();
    let out_owned: PathBuf = out_dir.to_path_buf();
    let tid_worker = task_id.clone();
    let reg_worker = Arc::clone(&reg);

    let spawn_res = std::thread::Builder::new()
        .name("maint-mcp-task".to_owned())
        .stack_size(512 * 1024)
        .spawn(move || {
            let mut sink=events::Sink(&tid_worker,0);
            let mut exec_ctx = ExecutionContext::enter(
                Some(&tid_worker),
                Some(&tid_worker),
                Some(Arc::clone(&cancel_flag)),
                exposure,
                streaming.then_some(&mut sink as &mut dyn maint_core::stream::StreamSink),
            );
            let call_res = dispatch_tool_call(
                &tname_owned,
                &args_owned,
                &main_owned,
                &out_owned,
                &ctx,
                &mut exec_ctx,
            );
            let done_iso = maint_core::now_iso_utc();
            if let Ok(mut map) = reg_worker.tasks.lock()
                && let Some(rec) = map.get_mut(&tid_worker)
            {
                rec.last_updated_at = done_iso.clone();
                if cancel_flag.load(Ordering::Acquire) || rec.status == "cancelled" {
                    rec.status = "cancelled".to_owned();
                    rec.status_message = "Task cancelled by client".to_owned();
                } else {
                    match call_res {
                        Ok(raw) => {
                            let link = tool_resource_link(&tname_owned, &args_owned);
                            rec.status = "completed".to_owned();
                            rec.status_message = "Completed".to_owned();
                            rec.result_payload =
                                Some(format_mcp_tool_call_ok(raw, link, &done_iso));
                        }
                        Err(DispatchErr::Tool(env)) => {
                            rec.status = "completed".to_owned();
                            rec.status_message = "Completed with tool error envelope".to_owned();
                            rec.result_payload = Some(format_mcp_tool_call_err(*env.0));
                        }
                        Err(DispatchErr::Protocol(code, msg)) => {
                            let tc = maint_core::current_trace_context();
                            rec.status = "failed".to_owned();
                            rec.status_message = format!("RPC {code}: {msg}");
                            rec.result_payload = Some(format_mcp_tool_call_err(
                                maint_core::error::MaintErrorEnvelope {
                                    ok: false,
                                    exit_code: if code == -32602 { 30 } else { 1 },
                                    error_code: format!("E_MCP_RPC_{}", code.unsigned_abs()),
                                    message: msg,
                                    retryable: false,
                                    hint: "Inspect tool schema via `tools/list` or `maint://protocol/catalog`."
                                        .to_owned(),
                                    trace_id: tc.trace_id,
                                    op_id: tc.parent_op_id,
                                },
                            ));
                        }
                    }
                }
            }
            reg_worker.active_workers.fetch_sub(1, Ordering::AcqRel);
        });

    if let Err(e) = spawn_res {
        reg.active_workers.fetch_sub(1, Ordering::AcqRel);
        if let Ok(mut map) = reg.tasks.lock() {
            map.remove(&task_id);
        }
        return Err((-32603, format!("failed to spawn MCP task worker: {e}")));
    }

    Ok(maint_core::to_json_value(TaskEnvelope { task: wire }).unwrap_or(Value::Null))
}

pub(super) fn get_mcp_task(
    scope: events::Scope<'_>,
    task_id: &str,
) -> std::result::Result<Value, (i64, String)> {
    let reg = global_task_registry();
    let Ok(mut map) = reg.tasks.lock() else {
        return Err((-32603, "task registry lock poisoned".to_owned()));
    };
    McpTaskRegistry::prune_locked(&mut map);
    let Some(rec) = map.get(task_id).filter(|r| r.visible(scope)) else {
        return Err((-32602, format!("unknown or expired taskId `{task_id}`")));
    };
    Ok(rec.to_wire_json())
}

pub(super) fn get_mcp_task_result(
    scope: events::Scope<'_>,
    task_id: &str,
) -> std::result::Result<Value, (i64, String)> {
    let reg = global_task_registry();
    let Ok(mut map) = reg.tasks.lock() else {
        return Err((-32603, "task registry lock poisoned".to_owned()));
    };
    McpTaskRegistry::prune_locked(&mut map);
    let Some(rec) = map.get(task_id).filter(|r| r.visible(scope)) else {
        return Err((-32602, format!("unknown or expired taskId `{task_id}`")));
    };
    if !rec.is_terminal() {
        return Err((
            -32002,
            format!(
                "task `{task_id}` is still `{}` (poll via tasks/get)",
                rec.status
            ),
        ));
    }
    if rec.status == "cancelled" {
        return Err((-32003, format!("task `{task_id}` was cancelled")));
    }
    let mut payload = rec
        .result_payload
        .clone()
        .unwrap_or_else(|| Value::Object(Default::default()));
    if let Some(obj) = payload.as_object_mut()
        && let Ok(meta) = maint_core::to_json_value(RelatedTaskMeta {
            related_task: RelatedTaskRef { task_id },
        })
    {
        obj.insert("_meta".to_owned(), meta);
    }
    Ok(payload)
}

pub(super) fn list_mcp_tasks(
    scope: events::Scope<'_>,
    cursor: Option<&str>,
) -> std::result::Result<Value, (i64, String)> {
    let reg = global_task_registry();
    let Ok(mut map) = reg.tasks.lock() else {
        return Err((-32603, "task registry lock poisoned".to_owned()));
    };
    McpTaskRegistry::prune_locked(&mut map);
    let items: Vec<Value> = map
        .values()
        .filter(|r| r.visible(scope))
        .map(TaskRecord::to_wire_json)
        .collect();
    let (page, next_cursor) = maint_protocol::paginate_mcp_array(Value::Array(items), cursor, 20)
        .map_err(|e| (-32602, e))?;
    Ok(maint_core::to_json_value(TasksPage {
        tasks: page,
        next_cursor,
    })
    .unwrap_or(Value::Null))
}

pub(super) fn cancel_mcp_task(
    scope: events::Scope<'_>,
    task_id: &str,
) -> std::result::Result<Value, (i64, String)> {
    let reg = global_task_registry();
    let Ok(mut map) = reg.tasks.lock() else {
        return Err((-32603, "task registry lock poisoned".to_owned()));
    };
    let Some(rec) = map.get_mut(task_id).filter(|r| r.visible(scope)) else {
        return Err((-32602, format!("unknown or expired taskId `{task_id}`")));
    };
    if rec.is_terminal() {
        return Err((
            -32602,
            format!(
                "cannot cancel terminal task `{task_id}` (status={})",
                rec.status
            ),
        ));
    }
    rec.cancel_flag.store(true, Ordering::Release);
    rec.status = "cancelled".to_owned();
    rec.status_message = "Cancelled by client via tasks/cancel".to_owned();
    rec.last_updated_at = maint_core::now_iso_utc();
    Ok(rec.to_wire_json())
}

/// Update bounded mutable task metadata (`ttl`, `statusMessage`) for an active task (`tasks/update`).
pub(super) fn update_mcp_task(
    scope: events::Scope<'_>,
    task_id: &str,
    patch: &Value,
) -> std::result::Result<Value, (i64, String)> {
    let reg = global_task_registry();
    let Ok(mut map) = reg.tasks.lock() else {
        return Err((-32603, "task registry lock poisoned".to_owned()));
    };
    McpTaskRegistry::prune_locked(&mut map);
    let Some(rec) = map.get_mut(task_id).filter(|r| r.visible(scope)) else {
        return Err((-32602, format!("unknown or expired taskId `{task_id}`")));
    };
    if rec.is_terminal() {
        return Err((
            -32602,
            format!(
                "cannot update terminal task `{task_id}` (status={})",
                rec.status
            ),
        ));
    }
    if let Some(ttl) = patch.get("ttl").and_then(Value::as_u64) {
        rec.ttl_ms = ttl.clamp(5_000, MAX_TASK_TTL_MS);
    }
    if let Some(msg) = patch.get("statusMessage").and_then(Value::as_str) {
        let trimmed = msg.trim();
        if !trimmed.is_empty() {
            rec.status_message = trimmed.chars().take(240).collect();
        }
    }
    if patch.get("status").and_then(Value::as_str) == Some("cancelled") {
        rec.cancel_flag.store(true, Ordering::Release);
        rec.status = "cancelled".to_owned();
        if patch.get("statusMessage").is_none() {
            rec.status_message = "Cancelled via tasks/update".to_owned();
        }
    }
    rec.last_updated_at = maint_core::now_iso_utc();
    Ok(rec.to_wire_json())
}
