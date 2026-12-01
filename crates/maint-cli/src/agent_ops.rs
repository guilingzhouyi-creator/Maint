use crate::protocol::{build_cli_schema, print_value, CliOutputFormat};
use maint_analytics::audit::CONSTRAINT_SPECS;
use maint_analytics::autogc::AUTOGC_RULES;
use maint_analytics::clean::CLEANUP_RULES;
use maint_analytics::discovery::probe_capabilities;
use maint_analytics::sessions_pipeline::default_agent_adapters;
use maint_core::config::Policy;
use maint_core::discovery::MaintHomeResolution;
use maint_win32::os_env::is_current_process_admin;
use maint_win32::snapshot_process_names;
use maint_win32::sync::NamedMutex;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

fn read_state_json(path: &Path) -> Value {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(s.strip_prefix('\u{FEFF}').unwrap_or(&s)).ok())
        .unwrap_or(Value::Null)
}

pub(crate) fn build_capabilities_payload_for_home(
    home_res: &MaintHomeResolution,
    out_dir: &Path,
) -> Value {
    let main_dir = &home_res.main_dir;
    let mut cap = probe_capabilities(Some(main_dir), Some(out_dir));
    cap.home_source = home_res.source.to_owned();
    let policy_opt = Policy::load_from_main_dir(main_dir).ok();
    let adapter_count = policy_opt
        .as_ref()
        .map(|p| {
            if p.agent_adapters.is_empty() {
                default_agent_adapters().len()
            } else {
                p.agent_adapters.iter().filter(|a| a.enabled).count()
            }
        })
        .unwrap_or_else(|| default_agent_adapters().len());
    json!({
        "ok": true,
        "admin": is_current_process_admin(),
        "maintHome": main_dir.display().to_string(),
        "homeSource": home_res.source,
        "initialized": home_res.initialized,
        "capabilities": cap,
        "catalogs": {
            "constraintCount": CONSTRAINT_SPECS.len(),
            "cleanupRuleCount": CLEANUP_RULES.len(),
            "autogcRuleCount": AUTOGC_RULES.len(),
            "activeAgentAdapters": adapter_count,
        },
        "protocol": {
            "formats": ["json", "jsonl", "md", "human"],
            "exitCodes": [0, 1, 10, 20, 30],
            "mcpServeSupported": true,
            "planRollbackSupported": true,
        }
    })
}

pub(crate) fn build_capabilities_payload(main_dir: &Path, out_dir: &Path) -> Value {
    let home_res = MaintHomeResolution {
        main_dir: main_dir.to_path_buf(),
        source: "cli_arg",
        out_dir: out_dir.to_path_buf(),
        initialized: main_dir.join("config").join("policy.json").is_file(),
    };
    build_capabilities_payload_for_home(&home_res, out_dir)
}

pub(crate) fn cmd_capabilities(
    home_res: &MaintHomeResolution,
    out_dir: &Path,
    format: Option<CliOutputFormat>,
    agent_summary: bool,
) -> anyhow::Result<i32> {
    let val = build_capabilities_payload_for_home(home_res, out_dir);
    print_value(&val, format, agent_summary)?;
    Ok(0)
}

pub(crate) fn cmd_schema(
    command: Option<&str>,
    format: Option<CliOutputFormat>,
    agent_summary: bool,
) -> anyhow::Result<i32> {
    let val = build_cli_schema(command);
    print_value(&val, format, agent_summary)?;
    Ok(0)
}

pub(crate) fn build_daemon_status_payload(main_dir: &Path, out_dir: &Path) -> Value {
    let pol = Policy::load_from_main_dir(main_dir).unwrap_or_default();
    let sup_mutex = if pol.network_profile.supervisor_mutex.trim().is_empty() {
        r"Global\AntigravityProxyPairSupervisor"
    } else {
        pol.network_profile.supervisor_mutex.trim()
    };
    let user_mutex = if pol.network_profile.user_daemon_mutex.trim().is_empty() {
        r"Local\PCMaintUserDaemon"
    } else {
        pol.network_profile.user_daemon_mutex.trim()
    };
    let sys_state = read_state_json(&out_dir.join(r"state\daemon-sys-state.json"));
    let user_state = read_state_json(&out_dir.join(r"state\daemon-user-state.json"));
    let procs = snapshot_process_names();
    let sys_pids: Vec<u32> = procs
        .iter()
        .filter(|p| {
            let n = p.name_lower.trim_end_matches(".exe");
            n == "maintd-sys"
        })
        .map(|p| p.pid)
        .collect();
    let user_pids: Vec<u32> = procs
        .iter()
        .filter(|p| {
            let n = p.name_lower.trim_end_matches(".exe");
            n == "maintd-user"
        })
        .map(|p| p.pid)
        .collect();

    json!({
        "ok": true,
        "maintHome": main_dir.display().to_string(),
        "outDir": out_dir.display().to_string(),
        "sysDaemon": {
            "il": "High",
            "mutex": sup_mutex,
            "mutexAlive": NamedMutex::is_existing(sup_mutex),
            "pids": sys_pids,
            "snapshot": sys_state,
        },
        "userDaemon": {
            "il": "Medium",
            "mutex": user_mutex,
            "mutexAlive": NamedMutex::is_existing(user_mutex),
            "pids": user_pids,
            "snapshot": user_state,
        }
    })
}

pub(crate) fn cmd_daemon_status(
    main_dir: &Path,
    out_dir: &Path,
    format: Option<CliOutputFormat>,
    agent_summary: bool,
) -> anyhow::Result<i32> {
    let val = build_daemon_status_payload(main_dir, out_dir);
    print_value(&val, format, agent_summary)?;
    Ok(0)
}
