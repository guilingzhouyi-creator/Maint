use maint_core::error::{MaintError, Result};
use windows::core::{BSTR, HRESULT};
use windows::Win32::Foundation::{VARIANT_BOOL, VARIANT_FALSE, VARIANT_TRUE};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
};
use windows::Win32::System::TaskScheduler::{
    IRegisteredTask, ITaskFolder, ITaskService, TaskScheduler, TASK_ENUM_HIDDEN,
    TASK_RUNLEVEL_HIGHEST, TASK_RUNLEVEL_TYPE,
};
use windows::Win32::System::Variant::VARIANT;

const RPC_E_CHANGED_MODE_HR: HRESULT = HRESULT(0x8001_0106u32 as i32);

struct ComGuard(bool);
impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: balances successful `CoInitializeEx` on this thread.
            unsafe { CoUninitialize() };
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScheduledTaskInfo {
    pub uri: String,
    pub name: String,
    pub enabled: bool,
    pub highest_run_level: bool,
}

fn connect_task_service() -> Result<(ComGuard, ITaskService)> {
    // SAFETY: STA/MTA compatible initialization on thread.
    let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    let need_uninit = hr.is_ok();
    if hr.is_err() && hr != RPC_E_CHANGED_MODE_HR {
        return Err(MaintError::Win32 {
            api: "CoInitializeEx",
            code: hr.0 as u32,
            detail: "TaskScheduler COM init failed".to_owned(),
        });
    }
    let guard = ComGuard(need_uninit);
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

fn split_task_path(raw: &str) -> (&str, &str) {
    let trimmed = raw.trim();
    if let Some(pos) = trimmed.rfind('\\') {
        let dir = &trimmed[..pos];
        let leaf = &trimmed[pos + 1..];
        (if dir.is_empty() { "\\" } else { dir }, leaf)
    } else {
        ("\\", trimmed)
    }
}

fn resolve_task_folder_and_leaf(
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

fn collect_folder_tasks(folder: &ITaskFolder, out: &mut Vec<ScheduledTaskInfo>, depth: usize) {
    if depth > 16 {
        return;
    }
    // SAFETY: Task Scheduler COM collections are 1-based (`1..=cnt`) and release on Drop.
    unsafe {
        if let Ok(tasks) = folder.GetTasks(TASK_ENUM_HIDDEN.0) {
            if let Ok(cnt) = tasks.Count() {
                for i in 1..=cnt {
                    let idx = VARIANT::from(i);
                    if let Ok(t) = tasks.get_Item(&idx) {
                        let name = t.Name().map(|b| b.to_string()).unwrap_or_default();
                        let uri = t
                            .Path()
                            .map(|b| b.to_string())
                            .unwrap_or_else(|_| name.clone());
                        let enabled = t.Enabled().is_ok_and(|b: VARIANT_BOOL| b == VARIANT_TRUE);
                        let highest_run_level =
                            t.Definition().and_then(|d| d.Principal()).is_ok_and(|p| {
                                let mut rl = TASK_RUNLEVEL_TYPE::default();
                                p.RunLevel(&mut rl).is_ok() && rl == TASK_RUNLEVEL_HIGHEST
                            });
                        if !uri.is_empty() {
                            out.push(ScheduledTaskInfo {
                                uri,
                                name,
                                enabled,
                                highest_run_level,
                            });
                        }
                    }
                }
            }
        }
        if let Ok(subs) = folder.GetFolders(0) {
            if let Ok(cnt) = subs.Count() {
                for i in 1..=cnt {
                    let idx = VARIANT::from(i);
                    if let Ok(sub) = subs.get_Item(&idx) {
                        collect_folder_tasks(&sub, out, depth + 1);
                    }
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
    collect_folder_tasks(&root, &mut out, 0);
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
