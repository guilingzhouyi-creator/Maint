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
    let xml_ns = crate::constants::TASK_XML_NS_2004;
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
<Task version="1.4" xmlns="{xml_ns}">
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
