use crate::scan_zones::ScanZoneCacheStore;
use maint_core::error::{MaintError, Result};
use maint_core::logging::LogLevel;
use maint_core::{StreamFrameKind, StreamSink};
use serde::Serialize;
use serde_json::Value;
use std::borrow::Cow;
use std::fs;
use std::path::{Path, PathBuf};

pub use maint_core::platform_dto::AuditScope;

#[derive(Debug, Clone)]
pub struct AuditOpts<'a> {
    pub main_dir: &'a Path,
    pub out_dir_override: Option<&'a Path>,
    pub scope: AuditScope,
    pub no_wsl: bool,
    pub quiet: bool,
    pub agent_summary: bool,
    pub include_context: bool,
    pub all_zones: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditConstraintRow {
    pub id: String,
    pub pass: bool,
    pub sev: Cow<'static, str>,
    pub tier: Cow<'static, str>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditRunResult {
    pub exit_code: i32,
    pub verdict: String,
    pub op_id: String,
    #[serde(skip)]
    pub log_level: LogLevel,
    pub report_json_path: PathBuf,
    pub agent_summary_json: String,
    pub report: Value,
    /// Structured row intended for `history-metrics.jsonl` persistence by `maint-ops`.
    pub history_row: Value,
    /// Optional structured row intended for `boot-snapshots.jsonl` persistence by `maint-ops`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boot_snapshot_payload: Option<Value>,
    /// Optional updated zone cache for atomic persistence by `maint-ops` / `maint-remediate`.
    #[serde(skip)]
    pub updated_zone_store: Option<ScanZoneCacheStore>,
}

pub(super) fn check_audit_cancelled(sink: &Option<&mut dyn StreamSink>, stage: &str) -> Result<()> {
    if let Some(s) = sink.as_deref()
        && s.should_cancel()
    {
        return Err(MaintError::Cancelled {
            op_id: s.op_id().to_owned(),
            reason: format!("audit cancelled at `{stage}`"),
        });
    }
    Ok(())
}

pub(super) fn resolve_audit_policy(
    opts: &AuditOpts<'_>,
    out_dir: &Path,
) -> Result<std::sync::Arc<maint_core::config::Policy>> {
    let policy_arc = maint_core::pool::global_policy_pool()
        .snapshot_for(opts.main_dir)?
        .policy;
    let ext_path = maint_core::OutPaths::new(out_dir).third_party_extensions();
    if let Ok(meta) = fs::metadata(&ext_path) {
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        let f_len = meta.len();
        struct MergedPolicyCache {
            base_ptr: usize,
            ext_path: PathBuf,
            mtime_ns: u128,
            len: u64,
            merged: std::sync::Arc<maint_core::config::Policy>,
        }
        static MERGED_POLICY_CACHE: std::sync::OnceLock<
            std::sync::Mutex<Option<MergedPolicyCache>>,
        > = std::sync::OnceLock::new();
        let base_ptr = std::sync::Arc::as_ptr(&policy_arc) as usize;
        let cache = MERGED_POLICY_CACHE.get_or_init(|| std::sync::Mutex::new(None));
        let cached_hit = cache.lock().ok().and_then(|guard| {
            guard
                .as_ref()
                .filter(|c| {
                    c.base_ptr == base_ptr
                        && c.ext_path == ext_path
                        && c.mtime_ns == mtime_ns
                        && c.len == f_len
                })
                .map(|hit| hit.merged.clone())
        });
        if let Some(hit) = cached_hit {
            return Ok(hit);
        }
        let mut merged = (*policy_arc).clone();
        let ext_doc = maint_core::load_third_party_extensions(out_dir);
        let _ = maint_core::merge_user_extensions_into_policy(&mut merged, &ext_doc);
        let arc = std::sync::Arc::new(merged);
        if let Ok(mut w) = cache.lock() {
            *w = Some(MergedPolicyCache {
                base_ptr,
                ext_path,
                mtime_ns,
                len: f_len,
                merged: arc.clone(),
            });
        }
        Ok(arc)
    } else {
        Ok(policy_arc)
    }
}

pub(super) fn emit_audit_summary_frame(sink: Option<&mut dyn StreamSink>, res: &AuditRunResult) {
    if let Some(s) = sink {
        let sum_val = maint_core::from_json_bytes::<Value>(res.agent_summary_json.as_bytes())
            .unwrap_or_else(|_| {
                serde_json::json!({
                    "ok": res.exit_code == 0,
                    "exitCode": res.exit_code,
                    "verdict": res.verdict,
                    "reportJsonPath": res.report_json_path.display().to_string(),
                })
            });
        let _ = s.emit_frame_value(StreamFrameKind::Summary, &sum_val);
    }
}
