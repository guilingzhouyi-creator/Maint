use crate::os_env::ComGuard;
use maint_core::error::{MaintError, Result};
use windows::core::BSTR;
use windows::Win32::Foundation::{VARIANT_BOOL, VARIANT_FALSE, VARIANT_TRUE};
use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
use windows::Win32::System::TaskScheduler::{
    IRegisteredTask, ITaskFolder, ITaskService, TaskScheduler, TASK_CREATE_OR_UPDATE,
    TASK_ENUM_HIDDEN, TASK_LOGON_INTERACTIVE_TOKEN, TASK_RUNLEVEL_HIGHEST, TASK_RUNLEVEL_TYPE,
};
use windows::Win32::System::Variant::VARIANT;

#[derive(Debug, Clone)]
pub struct ScheduledTaskInfo {
    pub uri: String,
    pub name: String,
    pub enabled: bool,
    pub highest_run_level: bool,
    pub exec_command: Option<String>,
    pub exec_arguments: Option<String>,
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
                            let (exec_command, exec_arguments) =
                                if !uri.to_ascii_lowercase().starts_with(r"\microsoft\") {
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
                            out.push(ScheduledTaskInfo {
                                uri,
                                name,
                                enabled,
                                highest_run_level,
                                exec_command,
                                exec_arguments,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaintTaskTrigger {
    Logon {
        delay_iso: Option<String>,
        include_network_profile_event: bool,
    },
    Daily {
        time_hms: String,
    },
    Weekly {
        time_hms: String,
        day_elem: &'static str,
    },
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
    pub trigger: MaintTaskTrigger,
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Build Task Scheduler 1.4 XML cleanly for native COM registration (`ITaskFolder::RegisterTask`).
#[must_use]
pub fn build_task_xml(spec: &MaintTaskSpec) -> String {
    let mut trig_xml = String::new();
    match &spec.trigger {
        MaintTaskTrigger::Logon {
            delay_iso,
            include_network_profile_event,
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
            if *include_network_profile_event {
                trig_xml.push_str(
                    "<EventTrigger><Enabled>true</Enabled><Delay>PT8S</Delay><Subscription>&lt;QueryList&gt;&lt;Query Id=\"0\" Path=\"Microsoft-Windows-NetworkProfile/Operational\"&gt;&lt;Select Path=\"Microsoft-Windows-NetworkProfile/Operational\"&gt;*[System[(EventID=10000 or EventID=10001)]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription></EventTrigger>",
                );
            }
        }
        MaintTaskTrigger::Daily { time_hms } => {
            trig_xml.push_str(&format!(
                "<CalendarTrigger><StartBoundary>{}T{}</StartBoundary><Enabled>true</Enabled><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>",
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
    }

    let run_level = if spec.highest_run_level {
        "HighestAvailable"
    } else {
        "LeastPrivilege"
    };
    let hidden_str = if spec.hidden { "true" } else { "false" };
    let multi_policy = if spec.multiple_instances_ignore_new {
        "IgnoreNew"
    } else {
        "Parallel"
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
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>{hidden_str}</Hidden>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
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
        cmd = xml_escape(&spec.command),
    )
}

/// Register or update a scheduled task natively from XML via COM (`ITaskFolder::RegisterTask`).
pub fn register_task_xml(task_path: &str, xml: &str) -> Result<()> {
    let (_guard, svc) = connect_task_service()?;
    let (folder, leaf) = resolve_task_folder_and_leaf(&svc, task_path)?;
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

/// Build standard windowless Scheduled Task catalog driven by `policy.tasks_catalog` with built-in SSOT defaults.
#[must_use]
pub fn build_default_task_specs(
    main_dir: &std::path::Path,
    policy: &maint_core::config::Policy,
    include_elevated: bool,
) -> Vec<MaintTaskSpec> {
    use maint_core::config::catalog::{BIN_MAINTD_SYS_EXE, BIN_MAINTD_USER_EXE};

    let bin_dir = maint_core::HomePaths::new(main_dir).bin_dir();
    let work_dir = main_dir.display().to_string();
    let templates = if policy.tasks_catalog.specs.is_empty() {
        maint_core::config::TasksCatalogCfg::default().specs
    } else {
        policy.tasks_catalog.specs.clone()
    };

    let mut specs = Vec::new();
    for tpl in templates {
        if !tpl.enabled || (tpl.highest_run_level && !include_elevated) {
            continue;
        }
        let task_path = if tpl.id == "runtime_governor" {
            policy
                .daemon_schedule
                .resolved_user_daemon_task_name()
                .to_owned()
        } else if tpl.id == "proxy_supervisor" {
            policy
                .network_profile
                .resolved_supervisor_task_name()
                .to_owned()
        } else {
            tpl.task_path.trim().to_owned()
        };
        if task_path.is_empty() {
            continue;
        }
        let target_bin = if tpl.target_binary.trim().is_empty() {
            if tpl.highest_run_level {
                BIN_MAINTD_SYS_EXE
            } else {
                BIN_MAINTD_USER_EXE
            }
        } else {
            tpl.target_binary.trim()
        };
        let command = bin_dir.join(target_bin).display().to_string();
        let trigger = match tpl.trigger_kind.trim().to_ascii_lowercase().as_str() {
            "daily" => MaintTaskTrigger::Daily {
                time_hms: if tpl.time_hms.trim().is_empty() {
                    "04:00:00".to_owned()
                } else {
                    tpl.time_hms.clone()
                },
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
            _ => MaintTaskTrigger::Logon {
                delay_iso: tpl.delay_iso.clone(),
                include_network_profile_event: tpl.include_network_profile_event,
            },
        };
        specs.push(MaintTaskSpec {
            task_path,
            description: tpl.description,
            command,
            arguments: tpl.arguments,
            working_dir: work_dir.clone(),
            highest_run_level: tpl.highest_run_level,
            hidden: true,
            multiple_instances_ignore_new: true,
            trigger,
        });
    }
    specs
}

/// Build standard windowless Scheduled Task catalog, optionally appending `\Maint-WeeklyDigest`
/// when `include_digest_task` or `policy.telemetry_digest.scheduled_weekly_digest` is true.
#[must_use]
pub fn build_task_specs_with_digest(
    main_dir: &std::path::Path,
    policy: &maint_core::config::Policy,
    include_elevated: bool,
    include_digest_task: bool,
) -> Vec<MaintTaskSpec> {
    let mut specs = build_default_task_specs(main_dir, policy, include_elevated);
    let want_digest = include_digest_task || policy.telemetry_digest.scheduled_weekly_digest;
    if want_digest {
        let hp = maint_core::HomePaths::new(main_dir);
        let work_dir = main_dir.display().to_string();
        let task_path = policy
            .telemetry_digest
            .resolved_digest_task_name()
            .to_owned();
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
                highest_run_level: false,
                hidden: true,
                multiple_instances_ignore_new: true,
                trigger: MaintTaskTrigger::Weekly {
                    time_hms: "20:00:00".to_owned(),
                    day_elem: "Sunday",
                },
            });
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
            },
        };
        let xml = build_task_xml(&spec);
        assert!(xml.contains("Boot &amp; Probe &lt;v1&gt;"));
        assert!(xml.contains("<Hidden>true</Hidden>"));
        assert!(xml.contains("<RunLevel>LeastPrivilege</RunLevel>"));
        assert!(xml.contains("<Delay>PT3M</Delay>"));
        assert!(xml.contains("--bg-exec audit"));
    }
}
