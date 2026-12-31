use super::types::{SpikePayload, SpikeRow};
use maint_core::UtcTimestamp;
use maint_core::config::{LoggingPolicy, expand_env_vars};
use maint_core::logging::{get_line_utc, parse_utc_datetime as parse_utc_flex};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

pub use maint_core::store::read_tail_lines;

pub fn read_first_lines(path: &Path, count: usize) -> String {
    let Ok(f) = File::open(path) else {
        return String::new();
    };
    let reader = BufReader::new(f);
    let mut parts = Vec::with_capacity(count);
    for l in reader.lines().take(count).flatten() {
        parts.push(l);
    }
    parts.join("\n")
}

pub fn noise_context_rx() -> Option<&'static maint_core::AcPatternMatcher<()>> {
    static AC: std::sync::OnceLock<Option<maint_core::AcPatternMatcher<()>>> =
        std::sync::OnceLock::new();
    AC.get_or_init(|| {
        maint_core::AcPatternMatcher::build_exact(
            [
                "SyncFiles OK:",
                "UAC_START ",
                "UAC_DONE ",
                "GitCommit (0)",
                "Starting elevated batch",
                r#""event":"uac_step""#,
            ]
            .into_iter()
            .map(|p| (p, ())),
        )
    })
    .as_ref()
}

pub fn resolve_log_dirs(
    out_dir: Option<&Path>,
    _cfg: &LoggingPolicy,
) -> (PathBuf, PathBuf, PathBuf) {
    let base = out_dir.map_or_else(
        || {
            PathBuf::from(expand_env_vars(
                maint_core::config::catalog::default_out_dir_expr(),
            ))
        },
        Path::to_path_buf,
    );
    let op = maint_core::OutPaths::new(&base);
    (op.logs_dir(), op.reports_dir(), op.incidents_dir())
}

pub fn compile_opt_regex(raw: &str) -> Option<maint_core::CompiledRegex> {
    if raw.trim().is_empty() {
        None
    } else {
        maint_core::global_regex_pool().get_or_compile(raw).ok()
    }
}

pub fn load_spike_rows(log_dir: &Path) -> Vec<SpikeRow> {
    let sp_path = log_dir.join(maint_core::config::catalog::FILE_RESOURCE_SPIKES_JSONL);
    let mut out = Vec::new();
    let _ = maint_core::logging::for_each_any_log_line(&sp_path, |ln| {
        if ln.trim_ascii().is_empty() {
            return;
        }
        let Ok(payload) = maint_core::from_json_bytes::<SpikePayload>(ln.as_bytes()) else {
            return;
        };
        if payload.ts.trim().is_empty() {
            return;
        }
        let su = parse_utc_flex(&payload.ts).unwrap_or_else(|| {
            let probe = format!(r#""ts":"{}""#, payload.ts);
            get_line_utc(&probe, UtcTimestamp::now())
        });
        let ts_iso = su.to_iso_z();
        out.push(SpikeRow {
            utc: su,
            ts_iso,
            data: payload,
        });
    });
    out
}
