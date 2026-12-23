use crate::os_env::ComGuard;
use crate::tasks_lite::{ScheduledTaskInfo, TaskRunState, ole_date_to_rfc3339, split_task_path};
use maint_core::error::{MaintError, Result};
use windows::Win32::Foundation::{VARIANT_BOOL, VARIANT_FALSE, VARIANT_TRUE};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::Win32::System::TaskScheduler::{
    IRegisteredTask, ITaskFolder, ITaskService, TASK_ENUM_HIDDEN, TASK_RUNLEVEL_HIGHEST,
    TASK_RUNLEVEL_TYPE, TASK_STATE, TASK_STATE_DISABLED, TASK_STATE_QUEUED, TASK_STATE_READY,
    TASK_STATE_RUNNING, TaskScheduler,
};
use windows::Win32::System::Variant::VARIANT;
use windows::core::BSTR;

fn map_task_state(st: TASK_STATE) -> TaskRunState {
    if st == TASK_STATE_DISABLED {
        TaskRunState::Disabled
    } else if st == TASK_STATE_QUEUED {
        TaskRunState::Queued
    } else if st == TASK_STATE_READY {
        TaskRunState::Ready
    } else if st == TASK_STATE_RUNNING {
        TaskRunState::Running
    } else {
        TaskRunState::Unknown
    }
}

fn extract_xml_tag_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = xml.find(&open)? + open.len();
    let e = xml[s..].find(&close)? + s;
    let val = xml[s..e].trim();
    if val.is_empty() {
        None
    } else {
        Some(
            val.replace("&amp;", "&")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&quot;", "\""),
        )
    }
}

pub(super) fn connect_task_service() -> Result<(ComGuard, ITaskService)> {
    let guard = ComGuard::init_multithreaded().map_err(|e| MaintError::Win32 {
        api: "CoInitializeEx",
        code: e.code().0 as u32,
        detail: "TaskScheduler COM init failed".to_owned(),
    })?;
    // SAFETY: local in-proc COM creation for `TaskScheduler`.
    let svc: ITaskService = unsafe { CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER) }
        .map_err(|e| MaintError::Win32 {
            api: "CoCreateInstance(TaskScheduler)",
            code: e.code().0 as u32,
            detail: e.to_string(),
        })?;
    let empty = VARIANT::default();
    // SAFETY: local machine connection with empty credential variants.
    unsafe { svc.Connect(&empty, &empty, &empty, &empty) }.map_err(|e| MaintError::Win32 {
        api: "ITaskService::Connect",
        code: e.code().0 as u32,
        detail: e.to_string(),
    })?;
    Ok((guard, svc))
}

pub(super) fn resolve_task_folder_and_leaf(
    svc: &ITaskService,
    task_path: &str,
) -> Result<(ITaskFolder, String)> {
    let (dir, leaf) = split_task_path(task_path);
    let b_dir = BSTR::from(dir);
    // SAFETY: `b_dir` valid BSTR folder path (`\` or `\Sub`).
    let folder = unsafe { svc.GetFolder(&b_dir) }.map_err(|e| MaintError::Win32 {
        api: "ITaskService::GetFolder",
        code: e.code().0 as u32,
        detail: format!("{dir}: {e}"),
    })?;
    Ok((folder, leaf.to_owned()))
}

fn resolve_task(svc: &ITaskService, task_path: &str) -> Result<IRegisteredTask> {
    let (folder, leaf) = resolve_task_folder_and_leaf(svc, task_path)?;
    let b_leaf = BSTR::from(leaf.as_str());
    // SAFETY: `b_leaf` is valid task leaf name within `folder`.
    unsafe { folder.GetTask(&b_leaf) }.map_err(|e| MaintError::Win32 {
        api: "ITaskFolder::GetTask",
        code: e.code().0 as u32,
        detail: format!("{task_path}: {e}"),
    })
}

fn extract_registered_task_info(t: &IRegisteredTask, read_xml: bool) -> Option<ScheduledTaskInfo> {
    // SAFETY: COM getters operate on valid `IRegisteredTask` interface pointer and release wrappers on Drop.
    unsafe {
        let name = t
            .Name()
            .map(|b| b.display().to_string())
            .unwrap_or_default();
        let uri = t
            .Path()
            .map(|b| b.display().to_string())
            .unwrap_or_else(|_| name.clone());
        if uri.is_empty() {
            return None;
        }
        let enabled = t.Enabled().is_ok_and(|b: VARIANT_BOOL| b == VARIANT_TRUE);
        let highest_run_level = t.Definition().and_then(|d| d.Principal()).is_ok_and(|p| {
            let mut rl = TASK_RUNLEVEL_TYPE::default();
            p.RunLevel(&mut rl).is_ok() && rl == TASK_RUNLEVEL_HIGHEST
        });
        let state = t
            .State()
            .map(map_task_state)
            .unwrap_or(TaskRunState::Unknown);
        let last_run_time = t.LastRunTime().ok().and_then(ole_date_to_rfc3339);
        let next_run_time = t.NextRunTime().ok().and_then(ole_date_to_rfc3339);
        let last_task_result = t.LastTaskResult().ok();
        let missed_runs = t
            .NumberOfMissedRuns()
            .ok()
            .and_then(|n| u32::try_from(n).ok());

        let (exec_command, exec_arguments) = if read_xml
            && !uri
                .get(..11)
                .is_some_and(|p| p.eq_ignore_ascii_case(r"\microsoft\"))
        {
            t.Xml()
                .ok()
                .map(|b| {
                    let xml = b.display().to_string();
                    (
                        extract_xml_tag_value(&xml, "Command"),
                        extract_xml_tag_value(&xml, "Arguments"),
                    )
                })
                .unwrap_or((None, None))
        } else {
            (None, None)
        };

        Some(ScheduledTaskInfo {
            uri,
            name,
            enabled,
            highest_run_level,
            state,
            last_run_time,
            next_run_time,
            last_task_result,
            missed_runs,
            exec_command,
            exec_arguments,
        })
    }
}

fn collect_folder_tasks_filtered(
    folder: &ITaskFolder,
    extra_ms_prefixes: Option<&[String]>,
    out: &mut Vec<ScheduledTaskInfo>,
    depth: usize,
) {
    if depth > 16 {
        return;
    }
    // SAFETY: Task Scheduler COM collections are 1-based (`1..=cnt`) and release on Drop.
    unsafe {
        if let Ok(tasks) = folder.GetTasks(TASK_ENUM_HIDDEN.0)
            && let Ok(cnt) = tasks.Count()
        {
            for i in 1..=cnt {
                let idx = VARIANT::from(i);
                if let Ok(t) = tasks.get_Item(&idx)
                    && let Some(info) = extract_registered_task_info(&t, true)
                {
                    out.push(info);
                }
            }
        }
        if let Ok(subs) = folder.GetFolders(0)
            && let Ok(cnt) = subs.Count()
        {
            for i in 1..=cnt {
                let idx = VARIANT::from(i);
                if let Ok(sub) = subs.get_Item(&idx) {
                    if let Some(allowed_ms) = extra_ms_prefixes {
                        let sub_path = sub
                            .Path()
                            .map(|b| b.display().to_string())
                            .unwrap_or_default();
                        if sub_path
                            .get(..10)
                            .is_some_and(|p| p.eq_ignore_ascii_case(r"\microsoft"))
                            && (sub_path.len() == 10 || sub_path.as_bytes().get(10) == Some(&b'\\'))
                        {
                            let sub_low = sub_path.to_ascii_lowercase();
                            let want = allowed_ms.iter().any(|pref| {
                                let p_low = pref.to_ascii_lowercase();
                                p_low.starts_with(&sub_low)
                                    && (p_low.len() == sub_low.len()
                                        || p_low.as_bytes().get(sub_low.len()) == Some(&b'\\'))
                            });
                            if !want {
                                continue;
                            }
                        }
                    }
                    collect_folder_tasks_filtered(&sub, extra_ms_prefixes, out, depth + 1);
                }
            }
        }
    }
}

/// Enumerate all registered Windows scheduled tasks natively via Task Scheduler 2.0 COM.
pub fn query_all_tasks() -> Result<Vec<ScheduledTaskInfo>> {
    let (_guard, svc) = connect_task_service()?;
    let b_root = BSTR::from("\\");
    // SAFETY: root folder `\` always exists on Task Scheduler service.
    let root = unsafe { svc.GetFolder(&b_root) }.map_err(|e| MaintError::Win32 {
        api: "ITaskService::GetFolder(\\)",
        code: e.code().0 as u32,
        detail: e.to_string(),
    })?;
    let mut out = Vec::new();
    collect_folder_tasks_filtered(&root, None, &mut out, 0);
    Ok(out)
}

/// Enumerate user and custom scheduled tasks, skipping `\Microsoft\*` unless explicitly listed in `extra_ms_prefixes`.
pub fn query_user_and_custom_tasks(extra_ms_prefixes: &[String]) -> Result<Vec<ScheduledTaskInfo>> {
    let (_guard, svc) = connect_task_service()?;
    let b_root = BSTR::from("\\");
    // SAFETY: root folder `\` always exists on Task Scheduler service.
    let root = unsafe { svc.GetFolder(&b_root) }.map_err(|e| MaintError::Win32 {
        api: "ITaskService::GetFolder(\\)",
        code: e.code().0 as u32,
        detail: e.to_string(),
    })?;
    let mut out = Vec::new();
    collect_folder_tasks_filtered(&root, Some(extra_ms_prefixes), &mut out, 0);
    Ok(out)
}

/// Query a single scheduled task (including live state/run-time telemetry) by COM task path.
/// Returns `Ok(None)` when the folder or task is not registered (`ERROR_FILE_NOT_FOUND` / `ERROR_PATH_NOT_FOUND`).
pub fn query_task(task_path: &str) -> Result<Option<ScheduledTaskInfo>> {
    let (_guard, svc) = connect_task_service()?;
    match resolve_task(&svc, task_path) {
        Ok(task) => Ok(extract_registered_task_info(&task, true)),
        Err(MaintError::Win32 { code, .. }) if code == 0x8007_0002 || code == 0x8007_0003 => {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Batch-query multiple scheduled tasks over ONE COM `ITaskService` session and folder cache.
/// Pass `read_xml = false` from high-frequency watchers to skip per-task COM XML serialization.
pub fn query_tasks_batch(
    task_paths: &[&str],
    read_xml: bool,
) -> Result<Vec<Option<ScheduledTaskInfo>>> {
    if task_paths.is_empty() {
        return Ok(Vec::new());
    }
    let (_guard, svc) = connect_task_service()?;
    let mut folder_cache: std::collections::HashMap<String, Option<ITaskFolder>> =
        std::collections::HashMap::new();
    let mut out = Vec::with_capacity(task_paths.len());
    for &raw_path in task_paths {
        let (dir, leaf) = split_task_path(raw_path);
        let dir_key = dir.to_ascii_lowercase();
        let folder_opt = folder_cache.entry(dir_key).or_insert_with(|| {
            let b_dir = BSTR::from(dir);
            // SAFETY: `b_dir` valid BSTR folder path (`\` or `\Sub`).
            unsafe { svc.GetFolder(&b_dir) }.ok()
        });
        let Some(ref folder) = *folder_opt else {
            out.push(None);
            continue;
        };
        let b_leaf = BSTR::from(leaf);
        // SAFETY: `b_leaf` is valid task leaf name within `folder`.
        let info = unsafe { folder.GetTask(&b_leaf) }
            .ok()
            .and_then(|t| extract_registered_task_info(&t, read_xml));
        out.push(info);
    }
    Ok(out)
}

/// Trigger execution of a registered scheduled task via COM (`IRegisteredTask::Run`).
pub fn run_scheduled_task(task_path: &str) -> Result<()> {
    let (_guard, svc) = connect_task_service()?;
    let task = resolve_task(&svc, task_path)?;
    let empty = VARIANT::default();
    // SAFETY: local Task Scheduler COM `Run` with empty parameter variant.
    unsafe { task.Run(&empty) }.map_err(|e| MaintError::Win32 {
        api: "IRegisteredTask::Run",
        code: e.code().0 as u32,
        detail: format!("{task_path}: {e}"),
    })?;
    Ok(())
}

/// Stop running instances of a scheduled task via COM (`IRegisteredTask::Stop`).
pub fn stop_scheduled_task(task_path: &str) -> Result<()> {
    let (_guard, svc) = connect_task_service()?;
    let task = resolve_task(&svc, task_path)?;
    // SAFETY: flags = 0 stops all running instances of `task`.
    unsafe { task.Stop(0) }.map_err(|e| MaintError::Win32 {
        api: "IRegisteredTask::Stop",
        code: e.code().0 as u32,
        detail: format!("{task_path}: {e}"),
    })?;
    Ok(())
}

/// Enable or disable a registered scheduled task via COM (`IRegisteredTask::SetEnabled`).
pub fn set_scheduled_task_enabled(task_path: &str, enabled: bool) -> Result<()> {
    let (_guard, svc) = connect_task_service()?;
    let task = resolve_task(&svc, task_path)?;
    let vb = if enabled { VARIANT_TRUE } else { VARIANT_FALSE };
    // SAFETY: sets boolean enabled flag cleanly on COM interface.
    unsafe { task.SetEnabled(vb) }.map_err(|e| MaintError::Win32 {
        api: "IRegisteredTask::SetEnabled",
        code: e.code().0 as u32,
        detail: format!("{task_path}: {e}"),
    })?;
    Ok(())
}

/// Delete a registered scheduled task via COM (`ITaskFolder::DeleteTask`).
pub fn delete_scheduled_task(task_path: &str) -> Result<()> {
    let (_guard, svc) = connect_task_service()?;
    let (folder, leaf) = resolve_task_folder_and_leaf(&svc, task_path)?;
    let b_leaf = BSTR::from(leaf.as_str());
    // SAFETY: deletes registered task `leaf` inside resolved folder.
    unsafe { folder.DeleteTask(&b_leaf, 0) }.map_err(|e| MaintError::Win32 {
        api: "ITaskFolder::DeleteTask",
        code: e.code().0 as u32,
        detail: format!("{task_path}: {e}"),
    })?;
    Ok(())
}
