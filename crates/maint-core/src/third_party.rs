//! Fail-closed validation and Medium-IL user extension registry (`third-party-extensions.json`)
//! for safe, optional third-party scheduled tasks and dependency-coupled companion services.
//!
//! Security boundary: High-IL supervisors (`maintd-sys.exe`) MUST NOT load this user-writable store.
//! Only Medium-IL user runtimes (`maint.exe`, `maintd-user.exe`) merge validated entries from it.

use crate::config::catalog::{
    DISALLOWED_SHELL_EXECUTABLES, TASK_PATH_BOOT_MEM_PROBE, TASK_PATH_DOH_GUARD,
    TASK_PATH_JUNK_SCAN, TASK_PATH_PROXY_SUPERVISOR, TASK_PATH_RUNTIME_GOVERNOR,
    TASK_PATH_RUST_WORKER_GC, TASK_PATH_WEEKLY_DIGEST,
};
use crate::config::{
    CompanionSupervisorSpec, NetworkConfig, OutPaths, Policy, ScheduledTaskTemplateSpec,
};
use crate::error::{MaintError, Result};
use crate::lifecycle::{
    DagNodeInput, DependencyDag, DependencyKind, ManagedUnitKind, ProbeSpec, ProbeTargetKind,
};
use crate::network_stacks::{validate_network_stack_spec, NetworkStackSpec, NetworkStacksDoc};
use crate::sync::{read_json_no_bom, write_atomic_utf8};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub const THIRD_PARTY_EXTENSIONS_SCHEMA: u32 = 1;

const BUILTIN_CORE_TASK_PATHS: &[&str] = &[
    TASK_PATH_RUNTIME_GOVERNOR,
    TASK_PATH_BOOT_MEM_PROBE,
    TASK_PATH_RUST_WORKER_GC,
    TASK_PATH_JUNK_SCAN,
    TASK_PATH_DOH_GUARD,
    TASK_PATH_PROXY_SUPERVISOR,
    TASK_PATH_WEEKLY_DIGEST,
];

/// Medium-IL user-scoped registry for optional third-party tasks and companion supervisors.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ThirdPartyExtensionsDoc {
    pub schema: u32,
    pub third_party_tasks: Vec<ScheduledTaskTemplateSpec>,
    pub third_party_companions: Vec<CompanionSupervisorSpec>,
    #[serde(default)]
    pub network_stacks: Vec<NetworkStackSpec>,
}

impl Default for ThirdPartyExtensionsDoc {
    fn default() -> Self {
        Self {
            schema: THIRD_PARTY_EXTENSIONS_SCHEMA,
            third_party_tasks: Vec::new(),
            third_party_companions: Vec::new(),
            network_stacks: Vec::new(),
        }
    }
}

/// Return `true` if `task_path` matches any built-in core Maint scheduled task path.
#[must_use]
pub fn is_reserved_core_task_path(task_path: &str) -> bool {
    let norm = task_path.trim().to_ascii_lowercase();
    let with_slash = if norm.starts_with('\\') {
        norm
    } else {
        format!(r"\{norm}")
    };
    BUILTIN_CORE_TASK_PATHS
        .iter()
        .any(|r| r.to_ascii_lowercase() == with_slash)
}

/// Return `true` if `task_path` collides with any built-in, catalog-defined, or network-profile core task path.
#[must_use]
pub fn is_reserved_core_task_path_with_policy(
    task_path: &str,
    policy: &Policy,
    net: Option<&NetworkConfig>,
) -> bool {
    if is_reserved_core_task_path(task_path) {
        return true;
    }
    let norm = task_path.trim().to_ascii_lowercase();
    let with_slash = if norm.starts_with('\\') {
        norm
    } else {
        format!(r"\{norm}")
    };
    policy
        .reserved_core_task_paths(net)
        .into_iter()
        .any(|r| r.to_ascii_lowercase() == with_slash)
}

fn binary_leaf_lower(raw_cmd: &str) -> String {
    let clean = raw_cmd.trim().trim_matches('"');
    Path::new(clean)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(clean)
        .to_ascii_lowercase()
}

fn validate_no_shell_injection(context: &str, cmd: &str, args: &str, work_dir: &str) -> Result<()> {
    let clean_cmd = cmd.trim();
    if clean_cmd.is_empty() {
        return Err(MaintError::InvalidConfig(format!(
            "{context}: command binary cannot be empty"
        )));
    }
    if clean_cmd.contains("..") || work_dir.contains("..") {
        return Err(MaintError::InvalidConfig(format!(
            "{context}: path traversal ('..') is forbidden in third-party commands or working_dir"
        )));
    }
    if clean_cmd.contains(['\r', '\n', '\0'])
        || args.contains(['\r', '\n', '\0'])
        || work_dir.contains(['\r', '\n', '\0'])
    {
        return Err(MaintError::InvalidConfig(format!(
            "{context}: control characters are forbidden"
        )));
    }
    let leaf = binary_leaf_lower(clean_cmd);
    if DISALLOWED_SHELL_EXECUTABLES.contains(&leaf.as_str()) {
        return Err(MaintError::InvalidConfig(format!(
            "{context}: blocked unverified shell trampoline `{leaf}` in third-party registration"
        )));
    }
    for token in ["&&", "||", "$(", "`", ">", "<", "|", ";"] {
        if args.contains(token) {
            return Err(MaintError::InvalidConfig(format!(
                "{context}: disallowed shell metacharacter `{token}` in arguments"
            )));
        }
    }
    Ok(())
}

/// Fail-closed validation for user-registered optional third-party scheduled tasks.
pub fn validate_third_party_safe_task(spec: &ScheduledTaskTemplateSpec) -> Result<()> {
    validate_third_party_safe_task_with_policy(spec, None, None)
}

/// Fail-closed validation checking built-in, catalog, and policy-configured core task paths.
pub fn validate_third_party_safe_task_with_policy(
    spec: &ScheduledTaskTemplateSpec,
    policy: Option<&Policy>,
    net: Option<&NetworkConfig>,
) -> Result<()> {
    spec.validate(false)?;
    if spec.highest_run_level {
        return Err(MaintError::InvalidConfig(format!(
            "third-party task `{}` cannot set highest_run_level=true",
            spec.id
        )));
    }
    let reserved = match policy {
        Some(pol) => is_reserved_core_task_path_with_policy(&spec.task_path, pol, net),
        None => is_reserved_core_task_path(&spec.task_path),
    };
    if reserved {
        return Err(MaintError::InvalidConfig(format!(
            "third-party task `{}` cannot overwrite core Maint task path `{}`",
            spec.id, spec.task_path
        )));
    }
    validate_no_shell_injection(
        &format!("third_party_tasks[`{}`]", spec.id),
        &spec.target_binary,
        &spec.arguments,
        &spec.working_dir,
    )?;
    for dep in &spec.depends_on {
        if let DependencyKind::HttpEndpointOk { url } = &dep.target {
            let low = url.trim().to_ascii_lowercase();
            if !(low.starts_with("http://127.0.0.1")
                || low.starts_with("http://localhost")
                || low.starts_with("http://[::1]"))
            {
                return Err(MaintError::InvalidConfig(format!(
                    "third_party_tasks[`{}`].depends_on HTTP probe must target loopback only",
                    spec.id
                )));
            }
        }
    }
    Ok(())
}

fn validate_third_party_probe(ctx: &str, probe: &ProbeSpec) -> Result<()> {
    match &probe.target {
        ProbeTargetKind::HttpJson {
            allow_non_loopback, ..
        } if *allow_non_loopback => Err(MaintError::InvalidConfig(format!(
            "{ctx}.probes[`{}`]: allow_non_loopback=true is forbidden in Medium-IL third-party registry",
            probe.id
        ))),
        ProbeTargetKind::CommandExit {
            command,
            arguments,
            working_dir,
            ..
        } => validate_no_shell_injection(
            &format!("{ctx}.probes[`{}`]", probe.id),
            command,
            arguments,
            working_dir,
        ),
        _ => Ok(()),
    }
}

/// Fail-closed validation for user-registered optional third-party companion services.
pub fn validate_third_party_safe_companion(spec: &CompanionSupervisorSpec) -> Result<()> {
    spec.validate()?;
    let ctx = format!("third_party_companions[`{}`]", spec.id);
    validate_no_shell_injection(
        &ctx,
        &spec.start_command,
        &spec.start_arguments,
        &spec.working_dir,
    )?;
    if !spec.stop_command.trim().is_empty() {
        validate_no_shell_injection(
            &ctx,
            &spec.stop_command,
            &spec.stop_arguments,
            &spec.working_dir,
        )?;
    }
    for chk in &spec.liveness_checks {
        if chk.allow_non_loopback {
            return Err(MaintError::InvalidConfig(format!(
                "{ctx}.liveness_checks[`{}`]: allow_non_loopback=true is forbidden in Medium-IL third-party registry",
                chk.id
            )));
        }
        if !chk.recover_command.trim().is_empty() {
            validate_no_shell_injection(
                &format!("{ctx}.liveness_checks[`{}`]", chk.id),
                &chk.recover_command,
                &chk.recover_arguments,
                &spec.working_dir,
            )?;
        }
    }
    if let Some(ref wr) = spec.watch_reload {
        if !wr.preflight_command.trim().is_empty() {
            validate_no_shell_injection(
                &format!("{ctx}.watch_reload.preflight"),
                &wr.preflight_command,
                &wr.preflight_arguments,
                &spec.working_dir,
            )?;
        }
        if !wr.reload_command.trim().is_empty() {
            validate_no_shell_injection(
                &format!("{ctx}.watch_reload.reload"),
                &wr.reload_command,
                &wr.reload_arguments,
                &spec.working_dir,
            )?;
        }
    }
    if let Some(ref sp) = spec.startup_probe {
        validate_third_party_probe(&ctx, sp)?;
    }
    for rp in &spec.readiness_probes {
        validate_third_party_probe(&ctx, rp)?;
    }
    for dep in &spec.depends_on {
        if let DependencyKind::HttpEndpointOk { url } = &dep.target {
            let low = url.trim().to_ascii_lowercase();
            if !(low.starts_with("http://127.0.0.1")
                || low.starts_with("http://localhost")
                || low.starts_with("http://[::1]"))
            {
                return Err(MaintError::InvalidConfig(format!(
                    "{ctx}.depends_on HTTP probe `{url}` must target loopback only"
                )));
            }
        }
    }
    Ok(())
}

/// Build and validate a unified [`DependencyDag`] across enabled companions, monitored custom tasks,
/// and declarative network stacks (`maint-core` OS-agnostic).
pub fn build_extension_topology(
    policy: &Policy,
    network_stacks: &NetworkStacksDoc,
) -> Result<DependencyDag> {
    let mut inputs = Vec::new();
    for stack in &network_stacks.stacks {
        if stack.enabled {
            inputs.push(DagNodeInput {
                id: format!("net:{}", stack.id),
                kind: ManagedUnitKind::NetworkStack,
                owner: stack.resolved_owner().to_owned(),
                dependencies: Vec::new(),
            });
        }
    }
    for comp in &policy.companion_supervisors {
        if comp.enabled {
            inputs.push(DagNodeInput {
                id: comp.id.clone(),
                kind: ManagedUnitKind::Companion,
                owner: comp.resolved_owner().to_owned(),
                dependencies: comp.effective_dependencies(),
            });
        }
    }
    for task in &policy.tasks_catalog.custom_specs {
        if task.enabled && task.health_check.enabled {
            inputs.push(DagNodeInput {
                id: format!("task:{}", task.id),
                kind: ManagedUnitKind::ScheduledTask,
                owner: task.resolved_owner().to_owned(),
                dependencies: task.depends_on.clone(),
            });
        }
    }
    DependencyDag::build(&inputs)
}

/// Maint-managed TTL pause flag persisted under `<out_dir>\state\companion-pause-<id>.json`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct CompanionPauseState {
    pub enabled: bool,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    pub created_at_utc: String,
}

/// Write or refresh a Maint-managed pause flag file with optional TTL (`0` = no expiry).
pub fn write_companion_pause_flag(
    out_dir: &Path,
    id: &str,
    ttl_sec: u64,
    reason: &str,
) -> Result<(PathBuf, CompanionPauseState)> {
    let path = OutPaths::new(out_dir).companion_pause_file(id);
    let now = chrono::Utc::now();
    let expires_at = (ttl_sec > 0).then(|| {
        now.timestamp()
            .saturating_add(i64::try_from(ttl_sec.min(30 * 86_400)).unwrap_or(86_400))
    });
    let st = CompanionPauseState {
        enabled: true,
        reason: if reason.trim().is_empty() {
            "manual-pause".to_owned()
        } else {
            reason.trim().to_owned()
        },
        expires_at,
        created_at_utc: now.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
    };
    let mut json = crate::to_pretty_json(&st)?;
    json.push('\n');
    write_atomic_utf8(&path, &json)?;
    Ok((path, st))
}

/// Remove a Maint-managed pause flag file if present (returns `true` if removed).
pub fn clear_companion_pause_flag(out_dir: &Path, id: &str) -> Result<bool> {
    let path = OutPaths::new(out_dir).companion_pause_file(id);
    if !path.is_file() {
        return Ok(false);
    }
    std::fs::remove_file(&path)?;
    Ok(true)
}

/// Write a one-shot circuit-breaker reset request marker consumed by `maintd-user`.
pub fn write_circuit_reset_flag(out_dir: &Path, id: &str) -> Result<PathBuf> {
    let path = OutPaths::new(out_dir).circuit_reset_file(id);
    let payload = format!(
        "{{\"id\":\"{}\",\"requestedAtUtc\":\"{}\"}}\n",
        id.trim(),
        crate::now_iso_utc()
    );
    write_atomic_utf8(&path, &payload)?;
    Ok(path)
}

/// Consume a pending circuit-breaker reset request marker for `id`, returning `true` if present.
pub fn consume_circuit_reset_flag(out_dir: &Path, id: &str) -> bool {
    let path = OutPaths::new(out_dir).circuit_reset_file(id);
    if !path.is_file() {
        return false;
    }
    std::fs::remove_file(&path).is_ok()
}

/// Validate every entry inside [`ThirdPartyExtensionsDoc`] (unique ids/paths + fail-closed security gates).
pub fn validate_third_party_doc(doc: &ThirdPartyExtensionsDoc) -> Result<()> {
    let mut task_ids = BTreeSet::new();
    let mut task_paths = BTreeSet::new();
    for t in &doc.third_party_tasks {
        validate_third_party_safe_task(t)?;
        if !task_ids.insert(t.id.trim().to_ascii_lowercase()) {
            return Err(MaintError::InvalidConfig(format!(
                "duplicate third_party_tasks[].id `{}`",
                t.id
            )));
        }
        if !task_paths.insert(t.task_path.trim().to_ascii_lowercase()) {
            return Err(MaintError::InvalidConfig(format!(
                "duplicate third_party_tasks[].task_path `{}`",
                t.task_path
            )));
        }
    }
    let mut comp_ids = BTreeSet::new();
    for c in &doc.third_party_companions {
        validate_third_party_safe_companion(c)?;
        if !comp_ids.insert(c.id.trim().to_ascii_lowercase()) {
            return Err(MaintError::InvalidConfig(format!(
                "duplicate third_party_companions[].id `{}`",
                c.id
            )));
        }
    }
    let mut stack_ids = BTreeSet::new();
    for s in &doc.network_stacks {
        validate_network_stack_spec(s, true)?;
        if !stack_ids.insert(s.id.trim().to_ascii_lowercase()) {
            return Err(MaintError::InvalidConfig(format!(
                "duplicate third-party network_stacks[].id `{}`",
                s.id
            )));
        }
    }
    Ok(())
}

/// Load Medium-IL user extensions from `<out_dir>\config\third-party-extensions.json` (returns empty doc if absent).
#[must_use]
pub fn load_third_party_extensions(out_dir: &Path) -> ThirdPartyExtensionsDoc {
    let path = OutPaths::new(out_dir).third_party_extensions();
    if !path.is_file() {
        return ThirdPartyExtensionsDoc::default();
    }
    read_json_no_bom::<ThirdPartyExtensionsDoc>(&path).unwrap_or_default()
}

/// Atomically persist validated Medium-IL user extensions into `<out_dir>\config\third-party-extensions.json`.
pub fn save_third_party_extensions(out_dir: &Path, doc: &ThirdPartyExtensionsDoc) -> Result<()> {
    validate_third_party_doc(doc)?;
    let path = OutPaths::new(out_dir).third_party_extensions();
    let mut json = crate::to_pretty_json(doc)?;
    json.push('\n');
    write_atomic_utf8(&path, &json)
}

/// Merge validated Medium-IL third-party extensions into a cloned/live [`Policy`] for `maint.exe` / `maintd-user.exe`.
/// Returns skipped rejection warnings without mutating existing core/admin-defined entries on collision.
pub fn merge_user_extensions_into_policy(
    policy: &mut Policy,
    doc: &ThirdPartyExtensionsDoc,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let existing_comp_ids: BTreeSet<String> = policy
        .companion_supervisors
        .iter()
        .map(|c| c.id.trim().to_ascii_lowercase())
        .collect();
    for raw in &doc.third_party_companions {
        if let Err(e) = validate_third_party_safe_companion(raw) {
            warnings.push(format!("rejected third_party companion `{}`: {e}", raw.id));
            continue;
        }
        let low = raw.id.trim().to_ascii_lowercase();
        if existing_comp_ids.contains(&low)
            || policy
                .companion_supervisors
                .iter()
                .any(|c| c.id.trim().eq_ignore_ascii_case(&raw.id))
        {
            warnings.push(format!(
                "skipped third_party companion `{}`: admin policy already defines id",
                raw.id
            ));
            continue;
        }
        policy.companion_supervisors.push(raw.clone());
    }

    let existing_task_paths: BTreeSet<String> = policy
        .tasks_catalog
        .specs
        .iter()
        .chain(policy.tasks_catalog.custom_specs.iter())
        .map(|t| t.task_path.trim().to_ascii_lowercase())
        .collect();
    for raw in &doc.third_party_tasks {
        if let Err(e) = validate_third_party_safe_task(raw) {
            warnings.push(format!("rejected third_party task `{}`: {e}", raw.id));
            continue;
        }
        let tp_low = raw.task_path.trim().to_ascii_lowercase();
        if existing_task_paths.contains(&tp_low)
            || policy.tasks_catalog.custom_specs.iter().any(|t| {
                t.id.trim().eq_ignore_ascii_case(&raw.id)
                    || t.task_path.trim().eq_ignore_ascii_case(&tp_low)
            })
        {
            warnings.push(format!(
                "skipped third_party task `{}` ({}): core/admin catalog already defines it",
                raw.id, raw.task_path
            ));
            continue;
        }
        policy.tasks_catalog.custom_specs.push(raw.clone());
    }
    warnings
}

/// Load `third-party-extensions.json` from `out_dir` and clone/merge them into a fresh effective [`Policy`].
#[must_use]
pub fn effective_policy_with_user_extensions(
    out_dir: &Path,
    policy: &Policy,
) -> (Policy, ThirdPartyExtensionsDoc) {
    let doc = load_third_party_extensions(out_dir);
    let mut eff = policy.clone();
    let _ = merge_user_extensions_into_policy(&mut eff, &doc);
    (eff, doc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CompanionLivenessProbeSpec;

    fn sample_safe_task() -> ScheduledTaskTemplateSpec {
        ScheduledTaskTemplateSpec {
            id: "qq_agent_liveness".to_owned(),
            task_path: r"\Maint-Ext\QQAgent\Liveness".to_owned(),
            target_binary: r"C:\Tools\pythonw.exe".to_owned(),
            arguments: r#""R:\apps\liveness.py" --interval 180"#.to_owned(),
            working_dir: r"R:\apps".to_owned(),
            highest_run_level: false,
            trigger_kind: "logon".to_owned(),
            optional: true,
            owner: "qq-agent-stack".to_owned(),
            log_component: "ext-task:qq-agent-stack".to_owned(),
            ..Default::default()
        }
    }

    #[test]
    fn rejects_elevation_reserved_paths_and_shell_injection() {
        let mut t = sample_safe_task();
        t.highest_run_level = true;
        assert!(validate_third_party_safe_task(&t).is_err());

        let mut core_overwrite = sample_safe_task();
        core_overwrite.task_path = r"\Maint-RuntimeGovernor".to_owned();
        assert!(validate_third_party_safe_task(&core_overwrite).is_err());

        let mut bad_shell = sample_safe_task();
        bad_shell.target_binary = "powershell.exe".to_owned();
        assert!(validate_third_party_safe_task(&bad_shell).is_err());

        let mut chain = sample_safe_task();
        chain.arguments = "run.py && calc.exe".to_owned();
        assert!(validate_third_party_safe_task(&chain).is_err());
    }

    #[test]
    fn merges_valid_user_extensions_without_overwriting_admin_entries() {
        let mut pol = Policy::default();
        let mut comp = CompanionSupervisorSpec {
            id: "demo-bot".to_owned(),
            dep_port: 3425,
            start_command: r"C:\Tools\pythonw.exe".to_owned(),
            start_arguments: "bot.py".to_owned(),
            optional: true,
            owner: "demo-bot".to_owned(),
            ..Default::default()
        };
        comp.liveness_checks.push(CompanionLivenessProbeSpec {
            id: "onebot".to_owned(),
            url: "http://127.0.0.1:3000/get_status".to_owned(),
            ..Default::default()
        });
        let doc = ThirdPartyExtensionsDoc {
            schema: 1,
            third_party_tasks: vec![sample_safe_task()],
            third_party_companions: vec![comp],
            network_stacks: Vec::new(),
        };
        let warns = merge_user_extensions_into_policy(&mut pol, &doc);
        assert!(warns.is_empty(), "unexpected warns: {warns:?}");
        assert_eq!(pol.companion_supervisors.len(), 1);
        assert_eq!(pol.tasks_catalog.custom_specs.len(), 1);

        let mut bad_doc = doc;
        bad_doc.third_party_companions[0].liveness_checks[0].allow_non_loopback = true;
        let warns2 = merge_user_extensions_into_policy(&mut pol, &bad_doc);
        assert_eq!(warns2.len(), 2);
    }
}
