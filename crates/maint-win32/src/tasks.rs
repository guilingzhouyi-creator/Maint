use crate::os_env::ComGuard;
use maint_core::error::{MaintError, Result};
use windows::core::BSTR;
use windows::Win32::Foundation::{SYSTEMTIME, VARIANT_BOOL, VARIANT_FALSE, VARIANT_TRUE};
use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
use windows::Win32::System::TaskScheduler::{
    IRegisteredTask, ITaskFolder, ITaskService, TaskScheduler, TASK_CREATE_OR_UPDATE,
    TASK_ENUM_HIDDEN, TASK_LOGON_INTERACTIVE_TOKEN, TASK_RUNLEVEL_HIGHEST, TASK_RUNLEVEL_TYPE,
    TASK_STATE, TASK_STATE_DISABLED, TASK_STATE_QUEUED, TASK_STATE_READY, TASK_STATE_RUNNING,
};
use windows::Win32::System::Variant::{VariantTimeToSystemTime, VARIANT};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskRunState {
    Unknown,
    Disabled,
    Queued,
    Ready,
    Running,
}

#[derive(Debug, Clone)]
pub struct ScheduledTaskInfo {
    pub uri: String,
    pub name: String,
    pub enabled: bool,
    pub highest_run_level: bool,
    pub state: TaskRunState,
    pub last_run_time: Option<String>,
    pub next_run_time: Option<String>,
    pub last_task_result: Option<i32>,
    pub missed_runs: Option<u32>,
    pub exec_command: Option<String>,
    pub exec_arguments: Option<String>,
}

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

/// Convert a COM OLE Automation `DATE` (`f64` local timestamp) to RFC3339, filtering Task Scheduler
/// "never ran" sentinel dates (`<= 1900-01-01` and COM variant zero-epoch sentinel `1999-11-30`).
#[must_use]
pub fn ole_date_to_rfc3339(ole_days: f64) -> Option<String> {
    use chrono::{Local, NaiveDate, TimeZone};

    if !ole_days.is_finite() || ole_days <= 2.0 {
        return None;
    }
    let mut st = SYSTEMTIME::default();
    // SAFETY: `st` is an initialized stack out-struct and `VariantTimeToSystemTime` returns 0 on error.
    let ok = unsafe { VariantTimeToSystemTime(ole_days, &mut st) };
    if ok == 0 || st.wYear <= 1900 || (st.wYear == 1999 && st.wMonth == 11 && st.wDay == 30) {
        return None;
    }
    let date = NaiveDate::from_ymd_opt(
        i32::from(st.wYear),
        u32::from(st.wMonth),
        u32::from(st.wDay),
    )?;
    let naive = date.and_hms_opt(
        u32::from(st.wHour),
        u32::from(st.wMinute),
        u32::from(st.wSecond),
    )?;
    Local
        .from_local_datetime(&naive)
        .single()
        .or_else(|| Local.from_local_datetime(&naive).earliest())
        .map(|dt| dt.to_rfc3339())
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

fn connect_task_service() -> Result<(ComGuard, ITaskService)> {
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

fn extract_registered_task_info(t: &IRegisteredTask, read_xml: bool) -> Option<ScheduledTaskInfo> {
    // SAFETY: COM getters operate on valid `IRegisteredTask` interface pointer and release wrappers on Drop.
    unsafe {
        let name = t.Name().map(|b| b.to_string()).unwrap_or_default();
        let uri = t
            .Path()
            .map(|b| b.to_string())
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
                    let xml = b.to_string();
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
        if let Ok(tasks) = folder.GetTasks(TASK_ENUM_HIDDEN.0) {
            if let Ok(cnt) = tasks.Count() {
                for i in 1..=cnt {
                    let idx = VARIANT::from(i);
                    if let Ok(t) = tasks.get_Item(&idx) {
                        if let Some(info) = extract_registered_task_info(&t, true) {
                            out.push(info);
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
                        if let Some(allowed_ms) = extra_ms_prefixes {
                            let sub_path = sub.Path().map(|b| b.to_string()).unwrap_or_default();
                            if sub_path
                                .get(..10)
                                .is_some_and(|p| p.eq_ignore_ascii_case(r"\microsoft"))
                                && (sub_path.len() == 10
                                    || sub_path.as_bytes().get(10) == Some(&b'\\'))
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaintTaskTrigger {
    Logon {
        delay_iso: Option<String>,
        include_network_profile_event: bool,
        event_subscription: Option<maint_core::config::TaskEventTriggerSpec>,
    },
    Daily {
        time_hms: String,
        repetition_interval_iso: Option<String>,
        repetition_duration_iso: Option<String>,
    },
    Weekly {
        time_hms: String,
        day_elem: &'static str,
    },
    Interval {
        start_time_hms: Option<String>,
        interval_iso: String,
        duration_iso: Option<String>,
    },
    Boot {
        delay_iso: Option<String>,
    },
    Idle,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaintTaskSpec {
    pub task_path: String,
    pub description: String,
    pub command: String,
    pub arguments: String,
    pub working_dir: String,
    pub highest_run_level: bool,
    pub hidden: bool,
    pub multiple_instances_ignore_new: bool,
    pub execution_time_limit_iso: Option<String>,
    pub restart_on_failure_count: u8,
    pub restart_on_failure_interval_iso: Option<String>,
    pub start_when_available: bool,
    pub disallow_start_if_on_batteries: bool,
    pub priority: u8,
    pub trigger: MaintTaskTrigger,
}

impl Default for MaintTaskSpec {
    fn default() -> Self {
        Self {
            task_path: String::new(),
            description: String::new(),
            command: String::new(),
            arguments: String::new(),
            working_dir: String::new(),
            highest_run_level: false,
            hidden: true,
            multiple_instances_ignore_new: true,
            execution_time_limit_iso: Some("PT0S".to_owned()),
            restart_on_failure_count: 0,
            restart_on_failure_interval_iso: None,
            start_when_available: true,
            disallow_start_if_on_batteries: false,
            priority: 7,
            trigger: MaintTaskTrigger::Logon {
                delay_iso: None,
                include_network_profile_event: false,
                event_subscription: None,
            },
        }
    }
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn build_repetition_xml(interval_iso: Option<&str>, duration_iso: Option<&str>) -> String {
    let Some(iv) = interval_iso.map(str::trim).filter(|s| !s.is_empty()) else {
        return String::new();
    };
    let dur = duration_iso
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|d| format!("<Duration>{}</Duration>", xml_escape(d)))
        .unwrap_or_default();
    format!(
        "<Repetition><Interval>{}</Interval>{dur}<StopAtDurationEnd>false</StopAtDurationEnd></Repetition>",
        xml_escape(iv)
    )
}

/// Build Task Scheduler 1.4 XML cleanly for native COM registration (`ITaskFolder::RegisterTask`).
#[must_use]
pub fn build_task_xml(spec: &MaintTaskSpec) -> String {
    let mut trig_xml = String::new();
    match &spec.trigger {
        MaintTaskTrigger::Logon {
            delay_iso,
            include_network_profile_event,
            event_subscription,
        } => {
            let delay = delay_iso
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|d| format!("<Delay>{}</Delay>", xml_escape(d)))
                .unwrap_or_default();
            trig_xml.push_str(&format!(
                "<LogonTrigger><Enabled>true</Enabled>{delay}</LogonTrigger>"
            ));
            if let Some(ev) = event_subscription {
                let sub = ev.subscription_xml.trim();
                if !sub.is_empty() {
                    let ev_delay = ev
                        .delay_iso
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|d| format!("<Delay>{}</Delay>", xml_escape(d)))
                        .unwrap_or_default();
                    trig_xml.push_str(&format!(
                        "<EventTrigger><Enabled>true</Enabled>{ev_delay}<Subscription>{}</Subscription></EventTrigger>",
                        xml_escape(sub)
                    ));
                }
            } else if *include_network_profile_event {
                trig_xml.push_str(
                    "<EventTrigger><Enabled>true</Enabled><Delay>PT8S</Delay><Subscription>&lt;QueryList&gt;&lt;Query Id=\"0\" Path=\"Microsoft-Windows-NetworkProfile/Operational\"&gt;&lt;Select Path=\"Microsoft-Windows-NetworkProfile/Operational\"&gt;*[System[(EventID=10000 or EventID=10001)]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription></EventTrigger>",
                );
            }
        }
        MaintTaskTrigger::Daily {
            time_hms,
            repetition_interval_iso,
            repetition_duration_iso,
        } => {
            let rep = build_repetition_xml(
                repetition_interval_iso.as_deref(),
                repetition_duration_iso.as_deref(),
            );
            trig_xml.push_str(&format!(
                "<CalendarTrigger>{rep}<StartBoundary>{}T{}</StartBoundary><Enabled>true</Enabled><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>",
                crate::constants::DEFAULT_TASK_START_DATE,
                xml_escape(time_hms)
            ));
        }
        MaintTaskTrigger::Weekly { time_hms, day_elem } => {
            trig_xml.push_str(&format!(
                "<CalendarTrigger><StartBoundary>{}T{}</StartBoundary><Enabled>true</Enabled><ScheduleByWeek><DaysOfWeek><{day_elem}/></DaysOfWeek><WeeksInterval>1</WeeksInterval></ScheduleByWeek></CalendarTrigger>",
                crate::constants::DEFAULT_TASK_START_DATE,
                xml_escape(time_hms)
            ));
        }
        MaintTaskTrigger::Interval {
            start_time_hms,
            interval_iso,
            duration_iso,
        } => {
            let start_hms = start_time_hms
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("00:00:00");
            let rep = build_repetition_xml(Some(interval_iso), duration_iso.as_deref());
            trig_xml.push_str(&format!(
                "<TimeTrigger>{rep}<StartBoundary>{}T{}</StartBoundary><Enabled>true</Enabled></TimeTrigger>",
                crate::constants::DEFAULT_TASK_START_DATE,
                xml_escape(start_hms)
            ));
        }
        MaintTaskTrigger::Boot { delay_iso } => {
            let delay = delay_iso
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|d| format!("<Delay>{}</Delay>", xml_escape(d)))
                .unwrap_or_default();
            trig_xml.push_str(&format!(
                "<BootTrigger><Enabled>true</Enabled>{delay}</BootTrigger>"
            ));
        }
        MaintTaskTrigger::Idle => {
            trig_xml.push_str("<IdleTrigger><Enabled>true</Enabled></IdleTrigger>");
        }
    }

    let run_level = if spec.highest_run_level {
        "HighestAvailable"
    } else {
        "LeastPrivilege"
    };
    let hidden_str = if spec.hidden { "true" } else { "false" };
    let start_avail_str = if spec.start_when_available {
        "true"
    } else {
        "false"
    };
    let disallow_bat_str = if spec.disallow_start_if_on_batteries {
        "true"
    } else {
        "false"
    };
    let multi_policy = if spec.multiple_instances_ignore_new {
        "IgnoreNew"
    } else {
        "Parallel"
    };
    let time_limit = spec
        .execution_time_limit_iso
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("PT0S");
    let restart_tag = if spec.restart_on_failure_count > 0 {
        let iv = spec
            .restart_on_failure_interval_iso
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("PT1M");
        format!(
            "\n    <RestartOnFailure><Interval>{}</Interval><Count>{}</Count></RestartOnFailure>",
            xml_escape(iv),
            spec.restart_on_failure_count
        )
    } else {
        String::new()
    };
    let args_tag = if spec.arguments.trim().is_empty() {
        String::new()
    } else {
        format!(
            "<Arguments>{}</Arguments>",
            xml_escape(spec.arguments.trim())
        )
    };
    let work_tag = if spec.working_dir.trim().is_empty() {
        String::new()
    } else {
        format!(
            "<WorkingDirectory>{}</WorkingDirectory>",
            xml_escape(spec.working_dir.trim())
        )
    };

    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>{desc}</Description>
  </RegistrationInfo>
  <Triggers>
    {trig_xml}
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>{run_level}</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>{multi_policy}</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>{disallow_bat_str}</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>{start_avail_str}</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>{hidden_str}</Hidden>
    <ExecutionTimeLimit>{limit}</ExecutionTimeLimit>
    <Priority>{prio}</Priority>{restart_tag}
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{cmd}</Command>
      {args_tag}
      {work_tag}
    </Exec>
  </Actions>
</Task>"#,
        desc = xml_escape(&spec.description),
        prio = spec.priority.min(10),
        limit = xml_escape(time_limit),
        cmd = xml_escape(&spec.command),
    )
}

fn ensure_task_folder_and_leaf(
    svc: &ITaskService,
    task_path: &str,
) -> Result<(ITaskFolder, String)> {
    let (dir, leaf) = split_task_path(task_path);
    if let Ok((folder, l)) = resolve_task_folder_and_leaf(svc, task_path) {
        return Ok((folder, l));
    }
    let b_root = BSTR::from("\\");
    // SAFETY: root folder always exists on Task Scheduler service.
    let mut cur = unsafe { svc.GetFolder(&b_root) }.map_err(|e| MaintError::Win32 {
        api: "ITaskService::GetFolder(\\)",
        code: e.code().0 as u32,
        detail: e.to_string(),
    })?;
    let empty = VARIANT::default();
    for seg in dir
        .trim_start_matches('\\')
        .split('\\')
        .filter(|s| !s.is_empty())
    {
        let b_seg = BSTR::from(seg);
        // SAFETY: step-by-step subfolder resolution/creation under root `\`.
        cur = match unsafe { cur.GetFolder(&b_seg) } {
            Ok(f) => f,
            Err(_) => {
                // SAFETY: `cur` is valid COM `ITaskFolder` creation handle for step-by-step subfolder path.
                unsafe { cur.CreateFolder(&b_seg, &empty) }.map_err(|e| MaintError::Win32 {
                    api: "ITaskFolder::CreateFolder",
                    code: e.code().0 as u32,
                    detail: format!("{dir}: {e}"),
                })?
            }
        };
    }
    Ok((cur, leaf.to_owned()))
}

/// Register or update a scheduled task natively from XML via COM (`ITaskFolder::RegisterTask`).
pub fn register_task_xml(task_path: &str, xml: &str) -> Result<()> {
    let (_guard, svc) = connect_task_service()?;
    let (folder, leaf) = ensure_task_folder_and_leaf(&svc, task_path)?;
    let b_leaf = BSTR::from(leaf.as_str());
    let b_xml = BSTR::from(xml);
    let empty = VARIANT::default();
    // SAFETY: valid COM BSTRs and empty interactive logon variants.
    unsafe {
        folder.RegisterTask(
            &b_leaf,
            &b_xml,
            TASK_CREATE_OR_UPDATE.0,
            &empty,
            &empty,
            TASK_LOGON_INTERACTIVE_TOKEN,
            &empty,
        )
    }
    .map_err(|e| MaintError::Win32 {
        api: "ITaskFolder::RegisterTask",
        code: e.code().0 as u32,
        detail: format!("{task_path}: {e}"),
    })?;
    Ok(())
}

/// Resolve the effective merged template list (`specs` + `custom_specs` merged by `task_path`).
#[must_use]
pub fn resolve_catalog_templates(
    policy: &maint_core::config::Policy,
    net_profile: &maint_core::config::NetworkProfileCfg,
) -> Vec<maint_core::config::ScheduledTaskTemplateSpec> {
    let mut templates = if policy.tasks_catalog.specs.is_empty() {
        maint_core::config::TasksCatalogCfg::default().specs
    } else {
        policy.tasks_catalog.specs.clone()
    };
    for custom in &policy.tasks_catalog.custom_specs {
        let cpath = custom.task_path.trim();
        if cpath.is_empty() {
            continue;
        }
        if let Some(pos) = templates
            .iter()
            .position(|t| t.task_path.trim().eq_ignore_ascii_case(cpath))
        {
            templates[pos] = custom.clone();
        } else {
            templates.push(custom.clone());
        }
    }
    for tpl in &mut templates {
        if tpl.id == "runtime_governor" {
            tpl.task_path = policy
                .daemon_schedule
                .resolved_user_daemon_task_name()
                .to_owned();
        } else if tpl.id == "proxy_supervisor" {
            tpl.task_path = net_profile.resolved_supervisor_task_name().to_owned();
        }
    }
    templates
}

/// Convert a single `ScheduledTaskTemplateSpec` into a concrete Win32 `MaintTaskSpec`.
#[must_use]
pub fn template_to_task_spec(
    main_dir: &std::path::Path,
    tpl: &maint_core::config::ScheduledTaskTemplateSpec,
) -> Option<MaintTaskSpec> {
    use maint_core::config::catalog::{BIN_MAINTD_SYS_EXE, BIN_MAINTD_USER_EXE, BIN_MAINT_EXE};

    let task_path = tpl.task_path.trim().to_owned();
    if task_path.is_empty() {
        return None;
    }
    let bin_dir = maint_core::HomePaths::new(main_dir).bin_dir();
    let work_dir = main_dir.display().to_string();
    let raw_bin = tpl.target_binary.trim();
    let command = if raw_bin.is_empty() {
        let def_exe = if tpl.highest_run_level {
            BIN_MAINTD_SYS_EXE
        } else {
            BIN_MAINTD_USER_EXE
        };
        bin_dir.join(def_exe).display().to_string()
    } else {
        let expanded = maint_core::config::expand_env_vars(raw_bin);
        if expanded.contains('\\') || expanded.contains('/') || expanded.contains(':') {
            expanded
        } else if expanded.eq_ignore_ascii_case(BIN_MAINT_EXE)
            || expanded.eq_ignore_ascii_case(BIN_MAINTD_USER_EXE)
            || expanded.eq_ignore_ascii_case(BIN_MAINTD_SYS_EXE)
            || bin_dir.join(&expanded).is_file()
        {
            bin_dir.join(expanded).display().to_string()
        } else {
            expanded
        }
    };
    let resolved_args = if tpl.arguments.trim().is_empty() {
        String::new()
    } else {
        maint_core::config::expand_env_vars(tpl.arguments.trim())
    };
    let resolved_wd = if tpl.working_dir.trim().is_empty() {
        work_dir
    } else {
        maint_core::config::expand_env_vars(tpl.working_dir.trim())
    };
    let trigger = match tpl.trigger_kind.trim().to_ascii_lowercase().as_str() {
        "daily" => MaintTaskTrigger::Daily {
            time_hms: if tpl.time_hms.trim().is_empty() {
                "04:00:00".to_owned()
            } else {
                tpl.time_hms.clone()
            },
            repetition_interval_iso: tpl.repetition_interval_iso.clone(),
            repetition_duration_iso: tpl.repetition_duration_iso.clone(),
        },
        "weekly" => MaintTaskTrigger::Weekly {
            time_hms: if tpl.time_hms.trim().is_empty() {
                "06:00:00".to_owned()
            } else {
                tpl.time_hms.clone()
            },
            day_elem: match tpl.day_of_week.trim().to_ascii_lowercase().as_str() {
                "monday" => "Monday",
                "tuesday" => "Tuesday",
                "wednesday" => "Wednesday",
                "thursday" => "Thursday",
                "friday" => "Friday",
                "saturday" => "Saturday",
                _ => "Sunday",
            },
        },
        "interval" => MaintTaskTrigger::Interval {
            start_time_hms: (!tpl.time_hms.trim().is_empty()).then(|| tpl.time_hms.clone()),
            interval_iso: tpl
                .repetition_interval_iso
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("PT15M")
                .to_owned(),
            duration_iso: tpl.repetition_duration_iso.clone(),
        },
        "boot" => MaintTaskTrigger::Boot {
            delay_iso: tpl.delay_iso.clone(),
        },
        "idle" => MaintTaskTrigger::Idle,
        _ => MaintTaskTrigger::Logon {
            delay_iso: tpl.delay_iso.clone(),
            include_network_profile_event: tpl.include_network_profile_event,
            event_subscription: tpl.event_subscription.clone(),
        },
    };
    Some(MaintTaskSpec {
        task_path,
        description: tpl.description.clone(),
        command,
        arguments: resolved_args,
        working_dir: resolved_wd,
        highest_run_level: tpl.highest_run_level,
        hidden: true,
        multiple_instances_ignore_new: true,
        execution_time_limit_iso: tpl
            .execution_time_limit_iso
            .clone()
            .or_else(|| Some("PT0S".to_owned())),
        restart_on_failure_count: tpl.restart_on_failure_count,
        restart_on_failure_interval_iso: tpl.restart_on_failure_interval_iso.clone(),
        start_when_available: tpl.start_when_available.unwrap_or(true),
        disallow_start_if_on_batteries: tpl.disallow_start_if_on_batteries.unwrap_or(false),
        priority: tpl.priority.unwrap_or(7).min(10),
        trigger,
    })
}

/// Build standard windowless Scheduled Task catalog driven by `policy.tasks_catalog` with built-in SSOT defaults.
#[must_use]
pub fn build_default_task_specs(
    main_dir: &std::path::Path,
    policy: &maint_core::config::Policy,
    net_profile: &maint_core::config::NetworkProfileCfg,
    include_elevated: bool,
) -> Vec<MaintTaskSpec> {
    resolve_catalog_templates(policy, net_profile)
        .into_iter()
        .filter(|tpl| tpl.enabled && (!tpl.highest_run_level || include_elevated))
        .filter_map(|tpl| template_to_task_spec(main_dir, &tpl))
        .collect()
}

/// Build standard windowless Scheduled Task catalog, optionally appending `\Maint-WeeklyDigest`
/// when `include_digest_task` or `telemetry_digest.scheduled_weekly_digest` is true.
#[must_use]
pub fn build_task_specs_with_digest(
    main_dir: &std::path::Path,
    policy: &maint_core::config::Policy,
    net_profile: &maint_core::config::NetworkProfileCfg,
    telemetry_digest: &maint_core::config::TelemetryDigestCfg,
    include_elevated: bool,
    include_digest_task: bool,
) -> Vec<MaintTaskSpec> {
    let mut specs = build_default_task_specs(main_dir, policy, net_profile, include_elevated);
    let want_digest = include_digest_task || telemetry_digest.scheduled_weekly_digest;
    if want_digest {
        let hp = maint_core::HomePaths::new(main_dir);
        let work_dir = main_dir.display().to_string();
        let task_path = telemetry_digest.resolved_digest_task_name().to_owned();
        if !specs
            .iter()
            .any(|s| s.task_path.eq_ignore_ascii_case(&task_path))
        {
            specs.push(MaintTaskSpec {
                task_path,
                command: hp.user_daemon_exe().display().to_string(),
                arguments: "--bg-exec digest --push --quiet".to_owned(),
                working_dir: work_dir,
                description: "Maint weekly unified telemetry digest & push curve generator"
                    .to_owned(),
                ..Default::default()
            });
            if let Some(last) = specs.last_mut() {
                last.trigger = MaintTaskTrigger::Weekly {
                    time_hms: "20:00:00".to_owned(),
                    day_elem: "Sunday",
                };
            }
        }
    }
    specs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_task_xml_escapes_arguments_and_sets_hidden_runlevel() {
        let spec = MaintTaskSpec {
            task_path: r"\Maint-BootMemProbe".to_owned(),
            description: "Boot & Probe <v1>".to_owned(),
            command: r"C:\Maint Home\bin\maintd-user.exe".to_owned(),
            arguments: r"--bg-exec audit --scope Quick --no-wsl".to_owned(),
            working_dir: r"C:\Maint Home".to_owned(),
            highest_run_level: false,
            hidden: true,
            multiple_instances_ignore_new: true,
            trigger: MaintTaskTrigger::Logon {
                delay_iso: Some("PT3M".to_owned()),
                include_network_profile_event: false,
                event_subscription: None,
            },
            ..Default::default()
        };
        let xml = build_task_xml(&spec);
        assert!(xml.contains("Boot &amp; Probe &lt;v1&gt;"));
        assert!(xml.contains("<Hidden>true</Hidden>"));
        assert!(xml.contains("<RunLevel>LeastPrivilege</RunLevel>"));
        assert!(xml.contains("<Delay>PT3M</Delay>"));
        assert!(xml.contains("--bg-exec audit"));
    }

    #[test]
    fn build_task_xml_supports_interval_boot_idle_and_restart_on_failure() {
        let iv_xml = build_task_xml(&MaintTaskSpec {
            task_path: r"\Maint-IntervalProbe".to_owned(),
            description: "Interval probe".to_owned(),
            command: "cmd.exe".to_owned(),
            arguments: "/c exit 0".to_owned(),
            execution_time_limit_iso: Some("PT10M".to_owned()),
            restart_on_failure_count: 3,
            restart_on_failure_interval_iso: Some("PT2M".to_owned()),
            trigger: MaintTaskTrigger::Interval {
                start_time_hms: Some("01:30:00".to_owned()),
                interval_iso: "PT15M".to_owned(),
                duration_iso: None,
            },
            ..Default::default()
        });
        assert!(iv_xml.contains("<TimeTrigger><Repetition><Interval>PT15M</Interval>"));
        assert!(iv_xml.contains("T01:30:00</StartBoundary>"));
        assert!(iv_xml.contains("<ExecutionTimeLimit>PT10M</ExecutionTimeLimit>"));
        assert!(iv_xml.contains(
            "<RestartOnFailure><Interval>PT2M</Interval><Count>3</Count></RestartOnFailure>"
        ));

        let boot_xml = build_task_xml(&MaintTaskSpec {
            trigger: MaintTaskTrigger::Boot {
                delay_iso: Some("PT45S".to_owned()),
            },
            ..Default::default()
        });
        assert!(boot_xml
            .contains("<BootTrigger><Enabled>true</Enabled><Delay>PT45S</Delay></BootTrigger>"));

        let idle_xml = build_task_xml(&MaintTaskSpec {
            trigger: MaintTaskTrigger::Idle,
            ..Default::default()
        });
        assert!(idle_xml.contains("<IdleTrigger><Enabled>true</Enabled></IdleTrigger>"));
    }

    #[test]
    fn ole_date_to_rfc3339_filters_sentinels_and_formats_valid_dates() {
        assert!(ole_date_to_rfc3339(0.0).is_none());
        assert!(ole_date_to_rfc3339(2.0).is_none()); // 1900-01-01 sentinel
        assert!(ole_date_to_rfc3339(36494.0).is_none()); // 1999-11-30 Task Scheduler never-ran sentinel
        assert!(ole_date_to_rfc3339(f64::NAN).is_none());
        let formatted = ole_date_to_rfc3339(46000.5);
        assert!(formatted.is_some());
        if let Some(s) = formatted {
            assert!(chrono::DateTime::parse_from_rfc3339(&s).is_ok());
        }
    }

    #[test]
    fn custom_specs_preserve_defaults_and_support_external_working_dir() {
        let mut pol = maint_core::config::Policy::default();
        let net_prof = maint_core::config::NetworkProfileCfg::default();
        let base = build_default_task_specs(
            std::path::Path::new(r"C:\Maintenance"),
            &pol,
            &net_prof,
            true,
        );
        pol.tasks_catalog
            .custom_specs
            .push(maint_core::config::ScheduledTaskTemplateSpec {
                id: "qq_agent_stack".to_owned(),
                task_path: r"\Maint-QQAgentStack".to_owned(),
                description: "Magpie-coupled QQ agent stack".to_owned(),
                target_binary: r"R:\CODE\qq-agent-stack\scripts\dummy.exe".to_owned(),
                arguments: "--wait-sec 90".to_owned(),
                working_dir: r"R:\CODE\qq-agent-stack".to_owned(),
                highest_run_level: false,
                trigger_kind: "logon".to_owned(),
                delay_iso: Some("PT8S".to_owned()),
                ..Default::default()
            });
        let built = build_default_task_specs(
            std::path::Path::new(r"C:\Maintenance"),
            &pol,
            &net_prof,
            true,
        );
        assert_eq!(built.len(), base.len() + 1);
        assert!(built
            .iter()
            .any(|s| s.task_path == r"\Maint-RuntimeGovernor"));
        let qq = built.iter().find(|s| s.task_path == r"\Maint-QQAgentStack");
        assert!(qq.is_some());
        if let Some(spec) = qq {
            assert_eq!(spec.command, r"R:\CODE\qq-agent-stack\scripts\dummy.exe");
            assert_eq!(spec.working_dir, r"R:\CODE\qq-agent-stack");
            assert_eq!(spec.arguments, "--wait-sec 90");
        }
    }
}
