use crate::clean_catalog::{
    build_host_path_env, discover_rustup_tmp_roots_with_env, effective_registered_rules,
};
use crate::gc::{
    build_maint_gc_trend_report, gc_clean_category_name, gc_drive_key, write_maint_gc_event,
    GcLedgerEvent, GcLedgerItem,
};
use crate::logs::invoke_maint_log_retention;
use chrono::{Duration, Utc};
use maint_core::config::catalog::FILE_CLEAN_ROTATING_LOG;
use maint_core::config::{expand_env_vars, Policy};
use maint_core::error::Result;
use maint_core::logging::{new_op_id, rotate_log_file, LogLevel, MaintEvent};
use maint_core::math::{percent_decode, round_n};
use maint_core::pal::StdFileSystemPort;
use maint_core::rules::{
    eval_versioned_subdirs, resolve_origin_path, HostPathEnv, RegisteredRuleSpec, RuleMatcherSpec,
};
use maint_core::FastHashSet;
use maint_win32::filesystem_ntfs::{
    empty_recycle_bin_safe, get_dir_stats_kernel, is_file_locked, query_drive_free_gb,
    query_recycle_bin_bytes, remove_tree_safe, walk_kernel_tree_with, DirVisitSink,
    KernelDirScanOpts, KernelEntryRef,
};
use maint_win32::memory_pdh::{snapshot_processes_soa, ProcessTableSoA};
use maint_win32::os_env::{run_command_bounded, write_maint_event};
use maint_win32::query_locking_processes;
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration as StdDuration;

fn compile_cached_regex(pat: &str) -> Option<maint_core::CompiledRegex> {
    let clean = pat.trim();
    if clean.is_empty() {
        return None;
    }
    maint_core::global_regex_pool().get_or_compile(clean).ok()
}

/// Decode a local VS Code `file:///` URI (`file:///c%3A/...`) into a Windows `PathBuf`, ignoring remote/virtual URIs.
#[must_use]
pub fn decode_vscode_file_uri(uri: &str) -> Option<PathBuf> {
    let trimmed = uri.trim();
    let prefix = trimmed.get(..8)?;
    if !prefix.eq_ignore_ascii_case("file:///") {
        return None;
    }
    let decoded = percent_decode(&trimmed[8..]);
    let rel = decoded.trim_start_matches('/');
    let win_p = rel.replace('/', "\\");
    let b = win_p.as_bytes();
    if b.len() < 2 || !b[0].is_ascii_alphabetic() || b[1] != b':' {
        return None;
    }
    if b.len() > 2 && b[2] != b'\\' {
        return None;
    }
    Some(PathBuf::from(win_p))
}

#[derive(Debug, Clone)]
pub struct CleanOpts<'a> {
    pub main_dir: &'a Path,
    pub out_dir_override: Option<&'a Path>,
    pub categories: Vec<String>,
    pub paths: Vec<String>,
    pub approve: bool,
    pub max_temp_days: i64,
    pub include_wsl: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CleanActionResult {
    pub category: String,
    pub target: String,
    #[serde(rename = "beforeMb")]
    pub before_mb: f64,
    #[serde(rename = "afterMb")]
    pub after_mb: f64,
    #[serde(rename = "freedMb")]
    pub freed_mb: f64,
    pub skipped: usize,
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CleanReport {
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    #[serde(rename = "opId")]
    pub op_id: String,
    #[serde(rename = "m1BeforeGb")]
    pub m1_before_gb: f64,
    #[serde(rename = "m1AfterGb")]
    pub m1_after_gb: f64,
    #[serde(rename = "deltaGb")]
    pub delta_gb: f64,
    #[serde(rename = "measuredFreedMb")]
    pub measured_freed_mb: f64,
    #[serde(rename = "logPath")]
    pub log_path: String,
    pub actions: Vec<CleanActionResult>,
}

fn dir_or_file_bytes(p: &Path) -> u64 {
    get_dir_stats_kernel(
        p,
        KernelDirScanOpts {
            compute_physical: false,
            probe_wof_physical: false,
            dedup_hardlinks: true,
            ..Default::default()
        },
    )
    .logical_bytes
}

fn is_dir_locked(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let pm_exe = dir.join("rust-analyzer-proc-macro-srv.exe");
    if pm_exe.is_file() && is_file_locked(&pm_exe) {
        return true;
    }
    struct LockedSink {
        found: std::sync::atomic::AtomicBool,
    }
    impl DirVisitSink for LockedSink {
        type Local = ();
        fn should_enter_dir(&self, _local: &mut Self::Local, _entry: &KernelEntryRef<'_>) -> bool {
            !self.found.load(std::sync::atomic::Ordering::Relaxed)
        }
        fn on_file(&self, _local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
            if self.found.load(std::sync::atomic::Ordering::Relaxed) {
                return;
            }
            if !has_lock_probe_ext_u16(entry.name_u16) {
                return;
            }
            use std::os::windows::ffi::OsStringExt;
            let p = entry
                .parent_dir
                .join(std::ffi::OsString::from_wide(entry.name_u16));
            if is_file_locked(&p) {
                self.found.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
        fn merge(&self, _locals: Vec<Self::Local>) {}
    }
    let sink = LockedSink {
        found: std::sync::atomic::AtomicBool::new(false),
    };
    walk_kernel_tree_with(
        dir,
        KernelDirScanOpts {
            max_depth: Some(2),
            ..Default::default()
        },
        1,
        false,
        &sink,
    );
    sink.found.load(std::sync::atomic::Ordering::Relaxed)
}

fn append_line(log_file: &Path, line: &str) {
    let ts = Utc::now().format("%H:%M:%S").to_string();
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_file) {
        let _ = writeln!(f, "[{ts}] {line}");
    }
}

fn has_lock_probe_ext_u16(name_u16: &[u16]) -> bool {
    let Some(dot_pos) = name_u16.iter().rposition(|&c| c == b'.' as u16) else {
        return false;
    };
    let ext = &name_u16[dot_pos + 1..];
    fn eq_ascii_u16(a: &[u16], b: &[u8]) -> bool {
        a.len() == b.len()
            && a.iter()
                .zip(b.iter())
                .all(|(&x, &y)| u8::try_from(x).is_ok_and(|c| c.eq_ignore_ascii_case(&y)))
    }
    eq_ascii_u16(ext, b"exe")
        || eq_ascii_u16(ext, b"dll")
        || eq_ascii_u16(ext, b"vhdx")
        || eq_ascii_u16(ext, b"lock")
        || eq_ascii_u16(ext, b"pid")
}

struct CleanRunCtx<'a> {
    policy: &'a Policy,
    protected_trie: std::sync::Arc<maint_core::config::PathPrefixTrie>,
    opts: &'a CleanOpts<'a>,
    log_buf: String,
    dry_run: bool,
    is_cargo: bool,
    home: &'a str,
    localapp: &'a str,
    appdata: &'a str,
    temp_dir: &'a Path,
    env: &'a maint_core::HostPathEnv,
    reg_rules: &'a [maint_core::RegisteredRuleSpec],
    procs: &'a ProcessTableSoA,
    running_lower: &'a FastHashSet<String>,
    sys_drv: &'a str,
    dev_drv_opt: Option<&'a str>,
    by_drive: BTreeMap<String, f64>,
    by_cat: BTreeMap<String, f64>,
    items: Vec<GcLedgerItem>,
    actions: Vec<CleanActionResult>,
    seen_targets: FastHashSet<String>,
    tot_mb: f64,
}

impl<'a> CleanRunCtx<'a> {
    fn log_line(&mut self, line: &str) {
        use std::fmt::Write as _;
        let ts = Utc::now().format("%H:%M:%S");
        let _ = writeln!(self.log_buf, "[{ts}] {line}");
    }

    fn remove_safe(&mut self, cur_cat: &str, target: &Path, contents_only: bool) {
        self.remove_safe_with_known(cur_cat, target, None, contents_only);
    }

    fn remove_safe_with_known(
        &mut self,
        cur_cat: &str,
        target: &Path,
        known_bytes: Option<u64>,
        contents_only: bool,
    ) {
        if target.as_os_str().is_empty() || (known_bytes.is_none() && !target.exists()) {
            return;
        }
        let seen_key = maint_core::config::normalize_win_path(target).to_ascii_lowercase();
        if !seen_key.is_empty() && !self.seen_targets.insert(seen_key) {
            return;
        }
        if self.protected_trie.contains_or_is_descendant(target) {
            self.log_line(&format!("REFUSED_PROTECTED: {}", target.display()));
            return;
        }
        let b_bytes = known_bytes.unwrap_or_else(|| dir_or_file_bytes(target));
        let b_mb = round_n(b_bytes as f64 / 1_048_576.0, 2);
        if b_bytes == 0 {
            return;
        }
        let target_str = target.display().to_string();
        if self.dry_run {
            self.log_line(&format!("DRYRUN {b_mb:>8.1} MB  {target_str}"));
            self.actions.push(CleanActionResult {
                category: cur_cat.to_owned(),
                target: target_str,
                before_mb: b_mb,
                after_mb: b_mb,
                freed_mb: 0.0,
                skipped: 0,
                status: "DRYRUN".to_owned(),
            });
            return;
        }
        let canon_before = fs::canonicalize(target).ok();
        let res = remove_tree_safe(self.policy, target, contents_only);
        let a_bytes = dir_or_file_bytes(target);
        let a_mb = round_n(a_bytes as f64 / 1_048_576.0, 2);
        let freed_bytes = b_bytes.saturating_sub(a_bytes);
        let freed_mb = round_n(freed_bytes as f64 / 1_048_576.0, 2);
        let skipped = res.unwrap_or(1) as usize;
        self.log_line(&format!(
            "RESULT {b_mb:>8.1} -> {a_mb:>8.1} MB (skipped={skipped})  {target_str}"
        ));
        if skipped > 0 && self.policy.clean_behavior.query_lock_owners {
            let lock_probe_target = if target.is_file() {
                Some(target.to_path_buf())
            } else if target.is_dir() {
                struct FirstLockedFileSink {
                    found: std::sync::atomic::AtomicBool,
                    hit: std::sync::Mutex<Option<PathBuf>>,
                }
                impl DirVisitSink for FirstLockedFileSink {
                    type Local = Option<PathBuf>;
                    fn should_enter_dir(
                        &self,
                        _local: &mut Self::Local,
                        _entry: &KernelEntryRef<'_>,
                    ) -> bool {
                        !self.found.load(std::sync::atomic::Ordering::Relaxed)
                    }
                    fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
                        if self.found.load(std::sync::atomic::Ordering::Relaxed) {
                            return;
                        }
                        use std::os::windows::ffi::OsStringExt;
                        let p = entry
                            .parent_dir
                            .join(std::ffi::OsString::from_wide(entry.name_u16));
                        if is_file_locked(&p) {
                            *local = Some(p);
                            self.found.store(true, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                    fn merge(&self, locals: Vec<Self::Local>) {
                        if let Ok(mut g) = self.hit.lock() {
                            if g.is_none() {
                                *g = locals.into_iter().flatten().next();
                            }
                        }
                    }
                }
                let sink = FirstLockedFileSink {
                    found: std::sync::atomic::AtomicBool::new(false),
                    hit: std::sync::Mutex::new(None),
                };
                walk_kernel_tree_with(
                    target,
                    KernelDirScanOpts {
                        max_depth: Some(1),
                        ..Default::default()
                    },
                    1,
                    false,
                    &sink,
                );
                sink.hit.into_inner().ok().flatten()
            } else {
                None
            };
            if let Some(ref lp) = lock_probe_target {
                let owners = query_locking_processes(lp, 4);
                if !owners.is_empty() {
                    let desc: Vec<String> = owners
                        .iter()
                        .map(|o| format!("{}:{}", o.pid, o.app_name))
                        .collect();
                    self.log_line(&format!(
                        "LOCK_OWNER {} [{}]",
                        lp.display(),
                        desc.join(", ")
                    ));
                }
            }
        }
        if freed_mb > 0.0 {
            let drv = gc_drive_key_from_canonical(canon_before.as_deref(), &target_str);
            let cn = gc_clean_category_name(cur_cat, &target_str);
            self.tot_mb += freed_mb;
            *self.by_drive.entry(drv.clone()).or_insert(0.0) += freed_mb;
            *self.by_cat.entry(cn.clone()).or_insert(0.0) += freed_mb;
            self.items.push(GcLedgerItem {
                id: cur_cat.to_owned(),
                cat: cn,
                drive: drv,
                mb: freed_mb,
                target: target_str.clone(),
            });
        }
        self.actions.push(CleanActionResult {
            category: cur_cat.to_owned(),
            target: target_str,
            before_mb: b_mb,
            after_mb: a_mb,
            freed_mb,
            skipped,
            status: "EXECUTED".to_owned(),
        });
    }
}

/// Declarative safe cleanup rule descriptor matching category codes in `policy.json`.
#[derive(Clone, Copy)]
pub struct CleanupRuleSpec {
    pub id: &'static str,
    pub action_tier: &'static str,
    run: fn(&mut CleanRunCtx<'_>),
}

fn clean_a1_temp(ctx: &mut CleanRunCtx<'_>) {
    let excl_rx = compile_cached_regex(&ctx.policy.a1_temp_exclude_regex);
    let now_sys = std::time::SystemTime::now();
    let cut_days = now_sys
        .checked_sub(StdDuration::from_secs(
            (ctx.opts.max_temp_days.max(1) as u64) * 86_400,
        ))
        .unwrap_or(now_sys);
    let cut_swap = now_sys
        .checked_sub(StdDuration::from_secs(24 * 3600))
        .unwrap_or(now_sys);
    if let Ok(entries) = fs::read_dir(ctx.temp_dir) {
        for ent in entries.flatten() {
            let name_os = ent.file_name();
            let nm = name_os.to_str().unwrap_or("");
            let is_dir = ent.file_type().is_ok_and(|t| t.is_dir());
            if is_dir && nm.starts_with("proc-macro-srv") {
                continue;
            }
            if excl_rx.as_ref().is_some_and(|r| r.is_match(nm)) {
                continue;
            }
            let Ok(meta) = ent.metadata() else {
                continue;
            };
            let mt = meta.modified().unwrap_or(now_sys);
            if is_dir && maint_core::is_ascii_uuid(nm) && mt < cut_swap {
                let p = ent.path();
                let sf = p.join("swap.vhdx");
                if sf.is_file() && !is_file_locked(&sf) {
                    ctx.remove_safe("A1", &p, false);
                }
                continue;
            }
            if mt < cut_days {
                let p = ent.path();
                if is_dir {
                    ctx.remove_safe("A1", &p, false);
                } else if meta.len() > 0 {
                    ctx.remove_safe_with_known("A1", &p, Some(meta.len()), false);
                }
            } else if is_dir && mt < cut_swap {
                let p = ent.path();
                if fs::read_dir(&p).is_ok_and(|mut it| it.next().is_none()) {
                    ctx.remove_safe("A1", &p, false);
                }
            }
        }
    }
}

fn clean_single_chromium_ide_store(
    ctx: &mut CleanRunCtx<'_>,
    app_dir_name: &str,
    ext_dir_name: &str,
    lock_names: &[&str],
    procs: &ProcessTableSoA,
    clean_stale_workspaces: bool,
) {
    let base_app = Path::new(ctx.appdata).join(app_dir_name);
    if clean_stale_workspaces {
        let ws_dir = base_app.join(r"User\workspaceStorage");
        if let Ok(entries) = fs::read_dir(&ws_dir) {
            for ent in entries.flatten() {
                let d = ent.path();
                let wj = d.join("workspace.json");
                if wj.is_file() {
                    if let Ok(raw) = fs::read_to_string(&wj) {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(
                            maint_core::strip_utf8_bom(&raw),
                        ) {
                            // INTEROP_EXTERNAL: VS Code workspace.json stores `folder` or `workspace` URI.
                            let uri_opt = v
                                .get("folder")
                                .and_then(|x| x.as_str())
                                .or_else(|| v.get("workspace").and_then(|x| x.as_str()));
                            if let Some(uri) = uri_opt {
                                if let Some(target_path) = decode_vscode_file_uri(uri) {
                                    let drive_ok = target_path
                                        .to_str()
                                        .and_then(|s| s.get(..2))
                                        .map(|drv| PathBuf::from(format!("{drv}\\")).is_dir())
                                        .unwrap_or(false);
                                    if drive_ok && !target_path.exists() {
                                        ctx.remove_safe("A3", &d, false);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let ide_busy = procs.names_lower.iter().any(|p| {
        let nm = p.as_str().trim_end_matches(".exe");
        lock_names.contains(&nm)
    });

    if !ide_busy {
        ctx.remove_safe("A3", &base_app.join("CachedExtensionVSIXs"), true);
        let cd_dir = base_app.join("CachedData");
        if let Ok(entries) = fs::read_dir(&cd_dir) {
            let mut dirs: Vec<_> = entries
                .flatten()
                .filter(|e| e.path().is_dir())
                .map(|e| {
                    let mt = e
                        .metadata()
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                    (mt, e.path())
                })
                .collect();
            dirs.sort_by_key(|a| std::cmp::Reverse(a.0));
            for (_, old_d) in dirs.into_iter().skip(1) {
                ctx.remove_safe("A3", &old_d, false);
            }
        }
    }

    let ext_dir = Path::new(ctx.home).join(ext_dir_name).join("extensions");
    if !ide_busy && ext_dir.is_dir() {
        let obs_path = ext_dir.join(".obsolete");
        if obs_path.is_file() {
            if let Ok(raw) = fs::read_to_string(&obs_path) {
                if let Ok(map) = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(
                    maint_core::strip_utf8_bom(&raw),
                ) {
                    for (dir_name, flag) in map {
                        if flag.as_bool() == Some(true) {
                            let target = ext_dir.join(&dir_name);
                            if target.is_dir() && !is_dir_locked(&target) {
                                ctx.remove_safe("A3", &target, false);
                            }
                        }
                    }
                }
            }
        }
        if let Some(rx) = compile_cached_regex(
            r"^(.*)-(\d+(?:\.\d+)+)(?:-(?:win32|linux|darwin|alpine)-[a-z0-9]+)?$",
        ) {
            let stale = eval_versioned_subdirs(&StdFileSystemPort, &ext_dir, &rx, 2, false);
            for ent in stale {
                let target = ext_dir.join(&ent.name);
                if target.is_dir() && !is_dir_locked(&target) {
                    ctx.remove_safe("A3", &target, false);
                }
            }
        }
    }
}

fn clean_a3_vscode(ctx: &mut CleanRunCtx<'_>) {
    clean_single_chromium_ide_store(
        ctx,
        "Code",
        ".vscode",
        &["code", "rust-analyzer", "rust-analyzer-proc-macro-srv"],
        ctx.procs,
        true,
    );
    for (app_dir, ext_dir, locks) in [
        ("Cursor", ".cursor", &["cursor"][..]),
        ("Windsurf", ".windsurf", &["windsurf"][..]),
    ] {
        clean_single_chromium_ide_store(ctx, app_dir, ext_dir, locks, ctx.procs, false);
    }
    let effective_adapters = crate::discovery::resolve_effective_adapters_for_home(
        Some(ctx.policy),
        Path::new(ctx.home),
        Path::new(ctx.appdata),
        None,
    );
    for ad in &effective_adapters {
        if !ad.enabled || !ad.kind.eq_ignore_ascii_case("antigravity") {
            continue;
        }
        let app_dir = if ad.label.trim().is_empty() {
            "Antigravity"
        } else {
            ad.label.trim()
        };
        clean_single_chromium_ide_store(
            ctx,
            app_dir,
            ".antigravity",
            &["antigravity"],
            ctx.procs,
            false,
        );
        break;
    }
}

/// Prune `event` table inside any enabled SQLite conversation DB (`A5`) while strictly preserving `session`/`message`/`part` (R6).
#[cfg(feature = "sqlite-sessions")]
pub fn prune_sqlite_event_table(db_path: &Path, dry_run: bool) -> Result<(u64, u64, u64, bool)> {
    if !db_path.is_file() {
        return Ok((0, 0, 0, true));
    }
    let before_bytes = db_path.metadata().map(|m| m.len()).unwrap_or(0);
    let flags = if dry_run {
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
    } else {
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
    };
    let con = rusqlite::Connection::open_with_flags(db_path, flags)
        .map_err(|e| maint_core::error::MaintError::InvalidConfig(e.to_string()))?;
    let _ = con.busy_timeout(StdDuration::from_millis(
        maint_core::config::catalog::DEFAULT_SQLITE_BUSY_TIMEOUT_MS,
    ));
    let event_cnt: i64 = con
        .query_row("SELECT COUNT(*) FROM event", [], |r| r.get(0))
        .unwrap_or(0);
    if event_cnt <= 0 || dry_run {
        return Ok((
            u64::try_from(event_cnt).unwrap_or(0),
            before_bytes,
            before_bytes,
            true,
        ));
    }
    con.execute_batch("DELETE FROM event; VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")
        .map_err(|e| maint_core::error::MaintError::InvalidConfig(e.to_string()))?;
    let integrity: String = con
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap_or_else(|_| "error".to_owned());
    drop(con);
    let after_bytes = db_path.metadata().map(|m| m.len()).unwrap_or(before_bytes);
    Ok((
        u64::try_from(event_cnt).unwrap_or(0),
        before_bytes,
        after_bytes,
        integrity.eq_ignore_ascii_case("ok"),
    ))
}

#[cfg(not(feature = "sqlite-sessions"))]
pub fn prune_sqlite_event_table(_db_path: &Path, _dry_run: bool) -> Result<(u64, u64, u64, bool)> {
    Ok((0, 0, 0, true))
}

#[inline]
fn expand_clean_adapter_path(raw: &str, home: &str) -> PathBuf {
    maint_core::expand_home_and_env(raw, Path::new(home))
}

fn clean_a5_agent_sqlite_events(ctx: &mut CleanRunCtx<'_>) {
    let effective_adapters = crate::discovery::resolve_effective_adapters_for_home(
        Some(ctx.policy),
        Path::new(ctx.home),
        Path::new(ctx.appdata),
        None,
    );
    for ad in &effective_adapters {
        if !ad.enabled || ad.db_rel.trim().is_empty() {
            continue;
        }
        let id_low = ad.id.trim().to_ascii_lowercase();
        let active = !id_low.is_empty()
            && ctx
                .procs
                .names_lower
                .iter()
                .any(|p| p.as_str().trim_end_matches(".exe").contains(&id_low));
        if active {
            ctx.log_line(&format!("SKIP_RUNNING_AGENT_{}: A5", ad.id));
            continue;
        }
        for raw_sp in &ad.store_paths {
            let store = expand_clean_adapter_path(raw_sp, ctx.home);
            for rel in ad.db_rel.split('|') {
                let rel_trimmed = rel.trim();
                if rel_trimmed.is_empty() {
                    continue;
                }
                let db_path = store.join(rel_trimmed);
                if !db_path.is_file() {
                    continue;
                }
                let Ok((cnt, before_b, after_b, ok)) =
                    prune_sqlite_event_table(&db_path, ctx.dry_run)
                else {
                    ctx.log_line(&format!(
                        "WARN_SQLITE_A5: {} open/prune failed",
                        db_path.display()
                    ));
                    continue;
                };
                if cnt == 0 {
                    continue;
                }
                let b_mb = round_n(before_b as f64 / 1_048_576.0, 2);
                let a_mb = round_n(after_b as f64 / 1_048_576.0, 2);
                let freed_mb = round_n(before_b.saturating_sub(after_b) as f64 / 1_048_576.0, 2);
                let target_str = db_path.display().to_string();
                ctx.log_line(&format!(
                    "A5 {} event_rows={cnt} integrity_ok={ok} {b_mb:.1}->{a_mb:.1} MB (freed={freed_mb:.1} MB)",
                    ad.id
                ));
                if !ctx.dry_run && freed_mb > 0.0 {
                    let drv = gc_drive_key(&target_str, "");
                    self_record_external_clean(ctx, "A5", &target_str, &drv, freed_mb);
                }
                ctx.actions.push(CleanActionResult {
                    category: "A5".to_owned(),
                    target: target_str,
                    before_mb: b_mb,
                    after_mb: a_mb,
                    freed_mb: if ctx.dry_run { 0.0 } else { freed_mb },
                    skipped: usize::from(!ok),
                    status: if ctx.dry_run {
                        "DRYRUN".to_owned()
                    } else {
                        "EXECUTED".to_owned()
                    },
                });
            }
        }
    }
}

fn self_record_external_clean(
    ctx: &mut CleanRunCtx<'_>,
    id: &str,
    target_str: &str,
    drv: &str,
    freed_mb: f64,
) {
    let cn = gc_clean_category_name(id, target_str);
    ctx.tot_mb += freed_mb;
    *ctx.by_drive.entry(drv.to_owned()).or_insert(0.0) += freed_mb;
    *ctx.by_cat.entry(cn.clone()).or_insert(0.0) += freed_mb;
    ctx.items.push(GcLedgerItem {
        id: id.to_owned(),
        cat: cn,
        drive: drv.to_owned(),
        mb: freed_mb,
        target: target_str.to_owned(),
    });
}

fn clean_a4_pkg_caches(ctx: &mut CleanRunCtx<'_>) {
    let npm_cache = std::env::var("npm_config_cache")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            ctx.dev_drv_opt
                .map(|d| format!(r"{d}\npm-cache"))
                .unwrap_or_else(|| {
                    Path::new(ctx.localapp)
                        .join("npm-cache")
                        .display()
                        .to_string()
                })
        });
    let uv_cache = std::env::var("UV_CACHE_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            ctx.dev_drv_opt
                .map(|d| format!(r"{d}\uv-cache"))
                .unwrap_or_else(|| {
                    Path::new(ctx.localapp)
                        .join(r"uv\cache")
                        .display()
                        .to_string()
                })
        });
    let pip_dir = std::env::var("PIP_CACHE_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(ctx.localapp).join(r"pip\cache"));
    ctx.remove_safe("A4", &pip_dir, true);
    if ctx.dry_run {
        ctx.remove_safe("A4", Path::new(&npm_cache), true);
        ctx.remove_safe("A4", Path::new(&uv_cache), true);
    } else {
        let cmd_timeout = StdDuration::from_secs(25);
        let _ = run_command_bounded("npm", &["cache", "verify"], cmd_timeout);
        ctx.remove_safe("A4", &Path::new(&npm_cache).join("_npx"), true);
        let _ = run_command_bounded("uv", &["cache", "prune"], cmd_timeout);
        if !ctx.is_cargo {
            let _ = run_command_bounded("cargo-cache", &["-a"], cmd_timeout);
        }
    }
    ctx.remove_safe("A4", &Path::new(ctx.home).join(r"scoop\cache"), true);
}

fn clean_a8_updaters(ctx: &mut CleanRunCtx<'_>) {
    let mut scan_roots = vec![Path::new(ctx.localapp).to_path_buf()];
    let programs_dir = Path::new(ctx.localapp).join("Programs");
    if programs_dir.is_dir() {
        scan_roots.push(programs_dir);
    }
    for base in scan_roots {
        let Ok(entries) = fs::read_dir(&base) else {
            continue;
        };
        for ent in entries.flatten() {
            let p = ent.path();
            let nm = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if !p.is_dir() {
                continue;
            }
            if nm.ends_with("-updater") || nm.starts_with("app_shell_cache_") {
                ctx.remove_safe("A8", &p, true);
                continue;
            }
            // Squirrel updater residue: preserve RELEASES while removing cached `packages\*.nupkg`.
            if p.join("Update.exe").is_file() {
                let pkg_dir = p.join("packages");
                if let Ok(pkgs) = fs::read_dir(&pkg_dir) {
                    for pk in pkgs.flatten() {
                        let pp = pk.path();
                        if pp.is_file()
                            && pp
                                .extension()
                                .and_then(|s| s.to_str())
                                .is_some_and(|e| e.eq_ignore_ascii_case("nupkg"))
                        {
                            ctx.remove_safe("A8", &pp, false);
                        }
                    }
                }
            }
        }
    }
}

fn clean_declarative_rules_for_id(
    ctx: &mut CleanRunCtx<'_>,
    env: &HostPathEnv,
    reg_rules: &[RegisteredRuleSpec],
    running_lower: &FastHashSet<String>,
    sys_drv: &str,
    dry_run: bool,
    cat: &str,
) {
    let policy = ctx.policy;
    for rule in reg_rules.iter().filter(|r| {
        r.cleanable
            && r.action_tier == "T1_USER_AUTO_SAFE"
            && (r.id.eq_ignore_ascii_case(cat) || r.zone_id.eq_ignore_ascii_case(cat))
    }) {
        if !maint_core::should_activate_rule_detect(rule, env, &|p| p.exists()) {
            continue;
        }
        let locked = rule.lock_procs.iter().any(|lp| {
            running_lower.contains(lp.trim_end_matches(".exe").to_ascii_lowercase().as_str())
        });
        if locked {
            ctx.log_line(&format!("SKIP_LOCKED_RULE: {}", rule.id));
            continue;
        }
        let Some(ref origin) = rule.origin else {
            continue;
        };
        let Some(target) = resolve_origin_path(origin, env) else {
            continue;
        };
        if !target.exists() {
            continue;
        }
        if let Some(min_gb) = rule.trigger_gb {
            let cur_gb = dir_or_file_bytes(&target) as f64 / 1_073_741_824.0;
            if cur_gb < min_gb {
                continue;
            }
        }
        match &rule.matcher {
            RuleMatcherSpec::DirSize => {
                ctx.remove_safe(&rule.id, &target, true);
            }
            RuleMatcherSpec::SqliteHealth {
                table: Some(tbl), ..
            } if tbl == "event" && target.is_file() => {
                if let Ok((cnt, before_b, after_b, ok)) = prune_sqlite_event_table(&target, dry_run)
                {
                    if cnt > 0 && !dry_run && ok && before_b > after_b {
                        self_record_external_clean(
                            ctx,
                            &rule.id,
                            &target.display().to_string(),
                            sys_drv,
                            round_n((before_b - after_b) as f64 / 1_048_576.0, 2),
                        );
                    }
                }
            }
            RuleMatcherSpec::KeepNewestSubdirs { .. }
            | RuleMatcherSpec::AgedEntries { .. }
            | RuleMatcherSpec::VersionedSubdirs { .. }
            | RuleMatcherSpec::ZombieEmptyDirs { .. }
            | RuleMatcherSpec::AgedLogsAndBackups { .. }
            | RuleMatcherSpec::GlobFiles { .. } => {
                if let Ok(ev) =
                    crate::probe_engine::evaluate_registered_rule_host(rule, env, policy, false)
                {
                    for vp in ev.victim_paths {
                        ctx.remove_safe(&rule.id, Path::new(&vp), false);
                    }
                }
            }
            _ => {}
        }
    }
}

fn clean_a10_ipch(ctx: &mut CleanRunCtx<'_>) {
    clean_declarative_rules_for_id(
        ctx,
        ctx.env,
        ctx.reg_rules,
        ctx.running_lower,
        ctx.sys_drv,
        ctx.dry_run,
        "A10",
    );
}

fn clean_crashpad_reports_dir(ctx: &mut CleanRunCtx<'_>, cp_rep: &Path) {
    if !cp_rep.is_dir() {
        return;
    }
    if let Ok(files) = fs::read_dir(cp_rep) {
        for f in files.flatten() {
            let fp = f.path();
            if fp.is_file()
                && fp
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("dmp"))
                && !is_file_locked(&fp)
            {
                ctx.remove_safe("A12", &fp, false);
            }
        }
    }
}

fn clean_aged_large_logs_flat_dir(
    ctx: &mut CleanRunCtx<'_>,
    dir: &Path,
    cut_utc: chrono::DateTime<Utc>,
    min_bytes: u64,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        if !p.is_file() {
            continue;
        }
        let nm_low = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_log =
            nm_low.ends_with(".log") || nm_low.ends_with(".log.1") || nm_low.ends_with(".log.old");
        if !is_log {
            continue;
        }
        let Ok(meta) = ent.metadata() else {
            continue;
        };
        if meta.len() < min_bytes {
            continue;
        }
        let mt = meta
            .modified()
            .ok()
            .map(chrono::DateTime::<Utc>::from)
            .unwrap_or_else(Utc::now);
        if mt < cut_utc && !is_file_locked(&p) {
            ctx.remove_safe("A12", &p, false);
        }
    }
}

fn clean_a12_dumps_and_agy(ctx: &mut CleanRunCtx<'_>) {
    let cd_dir = Path::new(ctx.localapp).join("CrashDumps");
    if let Ok(entries) = fs::read_dir(&cd_dir) {
        for ent in entries.flatten() {
            let p = ent.path();
            if p.extension().and_then(|s| s.to_str()) == Some("dmp") && !is_file_locked(&p) {
                ctx.remove_safe("A12", &p, false);
            }
        }
    }
    for cp_rel in [
        r"Microsoft\Edge\User Data\Crashpad\reports",
        r"Google\Chrome\User Data\Crashpad\reports",
        r"BraveSoftware\Brave-Browser\User Data\Crashpad\reports",
    ] {
        clean_crashpad_reports_dir(ctx, &Path::new(ctx.localapp).join(cp_rel));
    }
    let mut crashpad_rels: Vec<PathBuf> = vec![
        Path::new(ctx.appdata).join(r"Code\Crashpad\reports"),
        Path::new(ctx.appdata).join(r"Cursor\Crashpad\reports"),
        Path::new(ctx.appdata).join(r"Windsurf\Crashpad\reports"),
    ];
    let effective_adapters = crate::discovery::resolve_effective_adapters_for_home(
        Some(ctx.policy),
        Path::new(ctx.home),
        Path::new(ctx.appdata),
        None,
    );
    for ad in &effective_adapters {
        if !ad.enabled {
            continue;
        }
        for raw in &ad.extra_cache_dirs {
            let p = expand_clean_adapter_path(raw, ctx.home)
                .join("Crashpad")
                .join("reports");
            if !crashpad_rels.contains(&p) {
                crashpad_rels.push(p);
            }
        }
    }
    for cp in crashpad_rels {
        clean_crashpad_reports_dir(ctx, &cp);
    }
    let cut_7d = Utc::now() - Duration::days(7);
    let min_log_b = 5 * 1024 * 1024;
    for base in [Path::new(ctx.localapp), Path::new(ctx.appdata)] {
        let mut stack: Vec<(PathBuf, usize)> = vec![(base.to_path_buf(), 0)];
        while let Some((cur, depth)) = stack.pop() {
            let Ok(entries) = fs::read_dir(&cur) else {
                continue;
            };
            for ent in entries.flatten() {
                let vp = ent.path();
                if !ent.file_type().is_ok_and(|t| t.is_dir() && !t.is_symlink()) {
                    continue;
                }
                let nm_low = vp
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let cfg_skip = ctx.policy.clean_behavior.skip_dirs.iter().any(|d| {
                    let dl = d.trim().to_ascii_lowercase();
                    !dl.is_empty() && nm_low == dl
                });
                if matches!(nm_low.as_str(), "temp" | "packages" | "winget" | "maint")
                    || cfg_skip
                    || ctx.policy.is_protected_path(&vp)
                {
                    continue;
                }
                clean_aged_large_logs_flat_dir(ctx, &vp, cut_7d, min_log_b);
                if depth < 2 {
                    stack.push((vp, depth + 1));
                }
            }
        }
    }
    let thumb_dir = Path::new(ctx.localapp).join(r"Microsoft\Windows\Explorer");
    if let Ok(entries) = fs::read_dir(&thumb_dir) {
        for ent in entries.flatten() {
            let p = ent.path();
            let nm = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if nm.to_ascii_lowercase().starts_with("thumbcache_") && p.is_file() {
                let mt = ent
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .map(chrono::DateTime::<Utc>::from)
                    .unwrap_or_else(Utc::now);
                if mt < cut_7d && !is_file_locked(&p) {
                    ctx.remove_safe("A12", &p, false);
                }
            }
        }
    }
    let cut30 = Utc::now() - Duration::minutes(30);
    let effective_adapters = crate::discovery::resolve_effective_adapters_for_home(
        Some(ctx.policy),
        Path::new(ctx.home),
        Path::new(ctx.appdata),
        None,
    );
    for ad in &effective_adapters {
        if !ad.enabled {
            continue;
        }
        if ad.temp_prefixes.is_empty() {
            continue;
        }
        for raw_bin in &ad.bin_paths {
            let bin_dir = expand_clean_adapter_path(raw_bin, ctx.home);
            if let Ok(entries) = fs::read_dir(&bin_dir) {
                for ent in entries.flatten() {
                    let p = ent.path();
                    let nm = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    if p.is_file()
                        && ad
                            .temp_prefixes
                            .iter()
                            .any(|pfx| !pfx.is_empty() && nm.starts_with(pfx.as_str()))
                    {
                        let mt = ent
                            .metadata()
                            .ok()
                            .and_then(|m| m.modified().ok())
                            .map(chrono::DateTime::<Utc>::from)
                            .unwrap_or_else(Utc::now);
                        if mt < cut30 {
                            ctx.remove_safe("A12", &p, false);
                        }
                    }
                }
            }
        }
    }
}

fn gc_drive_key_from_canonical(canon_before: Option<&Path>, fallback_str: &str) -> String {
    if let Some(cp) = canon_before {
        let norm = maint_core::config::normalize_win_path(cp);
        if !norm.is_empty() {
            return gc_drive_key(&norm, "");
        }
    }
    gc_drive_key(fallback_str, "")
}

fn clean_a13_rustup_pnpm(ctx: &mut CleanRunCtx<'_>) {
    let rustup_env = std::env::var_os("RUSTUP_HOME").map(PathBuf::from);
    let dev_root_p = ctx.dev_drv_opt.map(Path::new);
    for tmp_dir in
        discover_rustup_tmp_roots_with_env(Path::new(ctx.home), dev_root_p, rustup_env.as_deref())
    {
        ctx.remove_safe("A13", &tmp_dir, true);
    }
    let pw_root = std::env::var("PLAYWRIGHT_BROWSERS_PATH")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(ctx.localapp).join("ms-playwright"));
    if pw_root.is_dir() {
        if let Some(rx) = compile_cached_regex(r"^(.*)-(\d+)$") {
            let stale = eval_versioned_subdirs(&StdFileSystemPort, &pw_root, &rx, 2, true);
            for ent in stale {
                let target = pw_root.join(&ent.name);
                if target.is_dir() && !is_dir_locked(&target) {
                    ctx.remove_safe("A13", &target, false);
                }
            }
        }
    }
    if !ctx.dry_run {
        let _ = run_command_bounded("pnpm", &["store", "prune"], StdDuration::from_secs(25));
    }
}

fn clean_b4_codex(ctx: &mut CleanRunCtx<'_>) {
    clean_declarative_rules_for_id(
        ctx,
        ctx.env,
        ctx.reg_rules,
        ctx.running_lower,
        ctx.sys_drv,
        ctx.dry_run,
        "B4",
    );
}

fn clean_a15_scoped_dirs(ctx: &mut CleanRunCtx<'_>) {
    if let Ok(entries) = fs::read_dir(ctx.temp_dir) {
        for ent in entries.flatten() {
            let name_os = ent.file_name();
            let nm = name_os.to_str().unwrap_or("");
            if nm.starts_with("scoped_dir") && ent.file_type().is_ok_and(|t| t.is_dir()) {
                let p = ent.path();
                if !is_dir_locked(&p) {
                    ctx.remove_safe("A15", &p, false);
                }
            }
        }
    }
}

pub const CLEANUP_RULES: &[CleanupRuleSpec] = &[
    CleanupRuleSpec {
        id: "A1",
        action_tier: "T1_USER_AUTO_SAFE",
        run: clean_a1_temp,
    },
    CleanupRuleSpec {
        id: "A3",
        action_tier: "T1_USER_AUTO_SAFE",
        run: clean_a3_vscode,
    },
    CleanupRuleSpec {
        id: "A4",
        action_tier: "T1_USER_AUTO_SAFE",
        run: clean_a4_pkg_caches,
    },
    CleanupRuleSpec {
        id: "A5",
        action_tier: "T1_USER_AUTO_SAFE",
        run: clean_a5_agent_sqlite_events,
    },
    CleanupRuleSpec {
        id: "A8",
        action_tier: "T1_USER_AUTO_SAFE",
        run: clean_a8_updaters,
    },
    CleanupRuleSpec {
        id: "A10",
        action_tier: "T1_USER_AUTO_SAFE",
        run: clean_a10_ipch,
    },
    CleanupRuleSpec {
        id: "A12",
        action_tier: "T1_USER_AUTO_SAFE",
        run: clean_a12_dumps_and_agy,
    },
    CleanupRuleSpec {
        id: "A13",
        action_tier: "T1_USER_AUTO_SAFE",
        run: clean_a13_rustup_pnpm,
    },
    CleanupRuleSpec {
        id: "B4",
        action_tier: "T1_USER_AUTO_SAFE",
        run: clean_b4_codex,
    },
    CleanupRuleSpec {
        id: "A15",
        action_tier: "T1_USER_AUTO_SAFE",
        run: clean_a15_scoped_dirs,
    },
];

/// Serial user-tier cleanup (`Invoke-Clean` parity) honoring `Policy::ensure_unprotected` strictly.
pub fn run_clean(opts: CleanOpts<'_>) -> Result<CleanReport> {
    let policy = maint_core::pool::global_policy_pool()
        .snapshot_for(opts.main_dir)?
        .policy;
    let out_dir = opts
        .out_dir_override
        .map(PathBuf::from)
        .unwrap_or_else(|| policy.resolved_output_dir());
    let log_dir = out_dir.join("logs");
    fs::create_dir_all(&log_dir)?;

    let op_id = new_op_id("clean");
    let log_file = log_dir.join(FILE_CLEAN_ROTATING_LOG);
    let _ = rotate_log_file(&log_file, 2 * 1024 * 1024, 10, false);

    let dry_run = !opts.approve;
    if !dry_run {
        policy.require_mutation_safelist()?;
    }
    let sys_drv = policy.resolved_system_drive();
    let dev_drv_opt = policy.resolved_dev_drive_prefix();
    let m1_before = query_drive_free_gb(&sys_drv).unwrap_or(0.0);
    let r_before = dev_drv_opt.as_deref().and_then(query_drive_free_gb);
    append_line(
        &log_file,
        &format!(
            "=== Invoke-Clean mode={} M1_before={m1_before} GB ===",
            if dry_run { "DRYRUN" } else { "EXECUTE" }
        ),
    );

    let procs = snapshot_processes_soa();
    let mut running_lower: FastHashSet<String> = FastHashSet::default();
    for p in &procs.names_lower {
        running_lower.insert(p.as_str().trim_end_matches(".exe").to_owned());
    }
    let is_cargo = running_lower.contains("cargo") || running_lower.contains("rustc");

    let home = std::env::var("USERPROFILE").unwrap_or_default();
    let localapp = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let appdata = std::env::var("APPDATA").unwrap_or_default();
    let temp_dir = std::env::temp_dir();

    let env = build_host_path_env(&policy);
    let reg_rules = effective_registered_rules(&policy);
    let mut ctx = CleanRunCtx {
        policy: &policy,
        protected_trie: policy.compiled_protected_trie(),
        opts: &opts,
        log_buf: String::with_capacity(4096),
        dry_run,
        is_cargo,
        home: &home,
        localapp: &localapp,
        appdata: &appdata,
        temp_dir: &temp_dir,
        env: &env,
        reg_rules: &reg_rules,
        procs: &procs,
        running_lower: &running_lower,
        sys_drv: &sys_drv,
        dev_drv_opt: dev_drv_opt.as_deref(),
        by_drive: BTreeMap::new(),
        by_cat: BTreeMap::new(),
        items: Vec::new(),
        actions: Vec::new(),
        seen_targets: FastHashSet::default(),
        tot_mb: 0.0,
    };

    for cat in &opts.categories {
        ctx.log_line(&format!("--- Category {cat} ---"));
        if cat.eq_ignore_ascii_case("A7") || cat.eq_ignore_ascii_case("RECYCLE") {
            let min_mb = policy.clean_behavior.empty_recycle_bin_min_mb as f64;
            let vols = maint_win32::filesystem_ntfs::query_fixed_volumes();
            let drive_list: Vec<String> = if vols.is_empty() {
                vec![sys_drv.clone()]
            } else {
                vols.into_iter().map(|v| v.drive).collect()
            };
            for drv in drive_list {
                let target_rb = format!("{drv}\\$Recycle.Bin");
                if ctx.policy.is_protected_path(Path::new(&target_rb)) {
                    continue;
                }
                let root_slash = format!("{drv}\\");
                let Some((rb_bytes, _)) = query_recycle_bin_bytes(Some(&root_slash)) else {
                    continue;
                };
                if rb_bytes == 0 && !drv.eq_ignore_ascii_case(&sys_drv) {
                    continue;
                }
                let b_mb = round_n(rb_bytes as f64 / 1_048_576.0, 2);
                if dry_run || b_mb < min_mb {
                    ctx.log_line(&format!(
                        "DRYRUN_RECYCLE {drv} {b_mb:.1} MB (min={min_mb:.0} MB)"
                    ));
                    ctx.actions.push(CleanActionResult {
                        category: "A7".to_owned(),
                        target: target_rb,
                        before_mb: b_mb,
                        after_mb: b_mb,
                        freed_mb: 0.0,
                        skipped: 0,
                        status: "DRYRUN".to_owned(),
                    });
                } else if empty_recycle_bin_safe(Some(&root_slash)).is_ok() {
                    let after_b = query_recycle_bin_bytes(Some(&root_slash)).map_or(0, |(b, _)| b);
                    let a_mb = round_n(after_b as f64 / 1_048_576.0, 2);
                    let freed_mb = (b_mb - a_mb).max(0.0);
                    ctx.log_line(&format!("RESULT_RECYCLE {drv} {b_mb:.1} -> {a_mb:.1} MB"));
                    if freed_mb > 0.0 {
                        ctx.tot_mb += freed_mb;
                        *ctx.by_drive.entry(drv.clone()).or_insert(0.0) += freed_mb;
                        *ctx.by_cat.entry("Recycle Bin".to_owned()).or_insert(0.0) += freed_mb;
                    }
                    ctx.actions.push(CleanActionResult {
                        category: "A7".to_owned(),
                        target: target_rb,
                        before_mb: b_mb,
                        after_mb: a_mb,
                        freed_mb,
                        skipped: 0,
                        status: "EXECUTED".to_owned(),
                    });
                }
            }
            continue;
        }
        let mut already_ran_declarative = false;
        if let Some(spec) = CLEANUP_RULES
            .iter()
            .find(|r| r.id.eq_ignore_ascii_case(cat.as_str()))
        {
            (spec.run)(&mut ctx);
            already_ran_declarative = matches!(cat.to_ascii_uppercase().as_str(), "A10" | "B4");
        }
        // Also run T1_USER_AUTO_SAFE declarative catalog rules for this id/zone (e.g. A1 WinGet Temp, A4 Bun, user extensions)
        if !already_ran_declarative {
            clean_declarative_rules_for_id(
                &mut ctx,
                &env,
                &reg_rules,
                &running_lower,
                &sys_drv,
                dry_run,
                cat,
            );
        }
    }

    if opts.include_wsl || policy.wsl_clean.include_in_clean {
        ctx.log_line("--- WSL opt-in T1 safe clean ---");
        let wsl_res =
            crate::wsl_clean::run_wsl_safe_clean(&policy, &out_dir, dry_run, !opts.include_wsl)?;
        if !wsl_res.skipped {
            for act in wsl_res.actions {
                if !dry_run && act.status == "CLEANED" && act.freed_mb >= 0.05 {
                    self_record_external_clean(
                        &mut ctx,
                        &act.id,
                        &act.target,
                        &format!("WSL:{}", wsl_res.distro),
                        act.freed_mb,
                    );
                }
                ctx.actions.push(CleanActionResult {
                    category: act.id,
                    target: act.target,
                    before_mb: act.freed_mb,
                    after_mb: 0.0,
                    freed_mb: act.freed_mb,
                    skipped: usize::from(act.status == "DRYRUN"),
                    status: act.status,
                });
            }
        } else {
            ctx.log_line(&format!("WSL_SKIP: {}", wsl_res.skip_reason));
        }
    }

    for raw_p in &opts.paths {
        let exp = expand_env_vars(raw_p);
        let low = exp.to_ascii_lowercase();
        if is_cargo && (low.contains("target") || low.contains("cargo")) {
            ctx.log_line(&format!("SKIP_RUNNING_CARGO: {exp}"));
            continue;
        }
        ctx.remove_safe("EXPLICIT", Path::new(&exp), false);
    }

    for cm in
        crate::shared::execute_custom_measures_for_phase(&policy, "clean", dry_run, opts.approve)
    {
        ctx.log_line(&format!(
            "CUSTOM_MEASURE [{}] status={} ok={}",
            cm.id, cm.status, cm.exit_ok
        ));
        ctx.actions.push(CleanActionResult {
            category: format!("CUSTOM:{}", cm.id),
            target: if cm.label.is_empty() { cm.id } else { cm.label },
            before_mb: 0.0,
            after_mb: 0.0,
            freed_mb: 0.0,
            skipped: usize::from(
                cm.status.starts_with("DRYRUN") || cm.status.starts_with("SKIPPED"),
            ),
            status: cm.status,
        });
    }

    let CleanRunCtx {
        by_drive,
        by_cat,
        mut items,
        actions,
        tot_mb,
        log_buf,
        ..
    } = ctx;
    if !log_buf.is_empty() {
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&log_file) {
            let _ = f.write_all(log_buf.as_bytes());
        }
    }

    let m1_after = query_drive_free_gb(&sys_drv).unwrap_or(0.0);
    let r_after = dev_drv_opt.as_deref().and_then(query_drive_free_gb);
    let delta_gb = round_n(m1_after - m1_before, 2);

    let ev_data = if dry_run {
        None
    } else {
        Some(json!({
            "dryRun": false,
            "diskReclaimedMb": round_n(tot_mb, 2),
            "byDriveMb": by_drive,
            "byCategoryMb": by_cat,
            "cDeltaGb": delta_gb,
        }))
    };
    let msg = format!(
        "dryRun={dry_run} M1_after={m1_after} delta=+{delta_gb} GB measured={:.1}MB",
        tot_mb
    );
    let _ = write_maint_event(MaintEvent {
        out_dir: Some(&out_dir),
        main_dir: opts.main_dir,
        component: "clean",
        event: "clean_done",
        message: &msg,
        level: LogLevel::Info,
        op_id: &op_id,
        data: ev_data.as_ref(),
    });

    if !dry_run && tot_mb >= 0.1 {
        maint_core::sort_by_f64_key(&mut items, true, |x| x.mb);
        items.truncate(12);
        let log_leaf = log_file
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("clean.log");
        let _ = write_maint_gc_event(
            &out_dir,
            opts.main_dir,
            GcLedgerEvent {
                schema: 1,
                event_id: format!("clean|{op_id}"),
                ts: maint_core::now_iso_utc(),
                day: Utc::now().format("%Y-%m-%d").to_string(),
                source: "clean".to_owned(),
                mode: "EXECUTE".to_owned(),
                op_id: op_id.clone(),
                log_ref: format!(r"logs\{log_leaf}"),
                realm: "DISK".to_owned(),
                disk_reclaimed_mb: round_n(tot_mb, 2),
                by_drive_mb: by_drive,
                by_category_mb: by_cat,
                system_free_before_gb: Some(m1_before),
                system_free_after_gb: Some(m1_after),
                dev_free_before_gb: r_before,
                dev_free_after_gb: r_after,
                items,
                ..Default::default()
            },
        );
        let _ = build_maint_gc_trend_report(&out_dir, opts.main_dir, false);
    }
    let _ = invoke_maint_log_retention(Some(&out_dir), opts.main_dir, false);
    append_line(
        &log_file,
        &format!("=== DONE M1_after={m1_after} GB (delta=+{delta_gb} GB) ==="),
    );
    Ok(CleanReport {
        dry_run,
        op_id,
        m1_before_gb: m1_before,
        m1_after_gb: m1_after,
        delta_gb,
        measured_freed_mb: round_n(tot_mb, 2),
        log_path: log_file.display().to_string(),
        actions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_vscode_file_uri_handles_percent_encoding_and_ignores_remote() {
        assert_eq!(
            decode_vscode_file_uri("file:///c%3A/CODE_game-development/Small_WarThunder"),
            Some(PathBuf::from(r"c:\CODE_game-development\Small_WarThunder"))
        );
        assert_eq!(
            decode_vscode_file_uri("file:///d%3A/my%20docs/%E4%B8%AD%E6%96%87"),
            Some(PathBuf::from("d:\\my docs\\中文"))
        );
        assert_eq!(
            decode_vscode_file_uri("vscode-remote://wsl+Debian/home/devuser/dev"),
            None
        );
        assert_eq!(decode_vscode_file_uri("untitled:workspace"), None);
    }

    #[test]
    fn run_clean_fail_closes_when_protected_prefixes_empty() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let home = td.path();
        let cfg_dir = home.join("config");
        assert!(fs::create_dir_all(&cfg_dir).is_ok());
        assert!(fs::write(
            cfg_dir.join("policy.json"),
            r#"{"protected_prefixes":[],"output_root":""}"#
        )
        .is_ok());

        let dry = run_clean(CleanOpts {
            main_dir: home,
            out_dir_override: Some(home),
            categories: vec![],
            paths: vec![],
            approve: false,
            max_temp_days: 7,
            include_wsl: false,
        });
        assert!(
            dry.is_ok(),
            "dry-run must succeed even without safelist: {dry:?}"
        );

        let approved = run_clean(CleanOpts {
            main_dir: home,
            out_dir_override: Some(home),
            categories: vec!["A15".to_owned()],
            paths: vec![],
            approve: true,
            max_temp_days: 7,
            include_wsl: false,
        });
        assert!(
            approved.is_err(),
            "approve mutation must fail closed when safelist empty"
        );
    }

    #[cfg(feature = "sqlite-sessions")]
    #[test]
    fn prune_sqlite_event_table_deletes_only_events_and_keeps_sessions() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let dbp = td.path().join("opencode.db");
        let Ok(con) = rusqlite::Connection::open(&dbp) else {
            return;
        };
        assert!(con
            .execute_batch(
                "CREATE TABLE session (id TEXT PRIMARY KEY, title TEXT);
                 CREATE TABLE event (id INTEGER PRIMARY KEY, payload TEXT);
                 INSERT INTO session VALUES ('ses_1', 'keep me');
                 INSERT INTO event (payload) VALUES ('evt_a'), ('evt_b');",
            )
            .is_ok());
        drop(con);

        let dry = prune_sqlite_event_table(&dbp, true);
        assert!(dry.is_ok());
        if let Ok((cnt, _, _, ok)) = dry {
            assert_eq!(cnt, 2);
            assert!(ok);
        }

        let exec = prune_sqlite_event_table(&dbp, false);
        assert!(exec.is_ok());
        if let Ok((cnt, _, _, ok)) = exec {
            assert_eq!(cnt, 2);
            assert!(ok);
        }

        let Ok(verify_con) = rusqlite::Connection::open(&dbp) else {
            return;
        };
        let ev_left: i64 = verify_con
            .query_row("SELECT COUNT(*) FROM event", [], |r| r.get(0))
            .unwrap_or(-1);
        let sess_left: i64 = verify_con
            .query_row("SELECT COUNT(*) FROM session", [], |r| r.get(0))
            .unwrap_or(-1);
        assert_eq!(ev_left, 0);
        assert_eq!(sess_left, 1);
    }

    #[test]
    fn discover_rustup_tmp_roots_honors_env_dev_root_and_dedups_canonical_targets() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let home = td.path().join("home");
        let dev = td.path().join("dev");
        let custom_rustup = td.path().join("custom_rustup");
        assert!(fs::create_dir_all(custom_rustup.join("tmp")).is_ok());
        assert!(fs::create_dir_all(dev.join(r"rustup\tmp")).is_ok());
        assert!(fs::create_dir_all(home.join(r".rustup\tmp")).is_ok());

        let roots = discover_rustup_tmp_roots_with_env(&home, Some(&dev), Some(&custom_rustup));
        assert_eq!(roots.len(), 3);
        assert_eq!(roots[0], custom_rustup.join("tmp"));

        // Passing home/.rustup as rustup_home must deduplicate cleanly with fallback
        let dedup = discover_rustup_tmp_roots_with_env(&home, None, Some(&home.join(".rustup")));
        assert_eq!(dedup.len(), 1);
    }

    #[test]
    fn gc_drive_key_from_canonical_prefers_target_volume_over_junction_letter() {
        let k = gc_drive_key_from_canonical(
            Some(Path::new(r"\\?\R:\rustup\tmp")),
            r"C:\Users\dev\.rustup\tmp",
        );
        assert_eq!(k, "R");
    }
}
