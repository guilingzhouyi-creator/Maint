use super::{append_kv_table, fmt_opt_f64, md_cell};
use serde_json::Value;
use std::fmt::Write;

#[must_use]
pub fn format_audit_markdown(verdict: &str, exit_code: i32, op_id: &str, report: &Value) -> String {
    let mut out = String::from("# Host Health Audit\n\n");
    let generated_at = report
        .get("generatedAt")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let scope = report.get("scope").and_then(Value::as_str).unwrap_or("-");
    let duration = report
        .get("durationSec")
        .and_then(Value::as_f64)
        .map_or_else(|| "-".to_owned(), |d| format!("{d:.1}s"));
    let sys_free = report
        .pointer("/baseline/systemVolume/systemFreeGib")
        .and_then(Value::as_f64);
    let dev_free = report
        .pointer("/baseline/devDrive/devFreeGib")
        .and_then(Value::as_f64);
    let mem_used = report
        .pointer("/baseline/memory/usedGib")
        .and_then(Value::as_f64);
    let commit_pct = report
        .pointer("/baseline/memory/commitPct")
        .and_then(Value::as_f64);
    let pass_cnt = report
        .pointer("/triage/constraintsPass")
        .and_then(Value::as_u64);
    let total_cnt = report
        .pointer("/triage/constraintsTot")
        .and_then(Value::as_u64);
    let constraints_str = match (pass_cnt, total_cnt) {
        (Some(p), Some(t)) => format!("{p}/{t}"),
        _ => "-".to_owned(),
    };

    append_kv_table(
        &mut out,
        &[
            ("Verdict", verdict.to_owned()),
            ("Exit Code", exit_code.to_string()),
            ("Operation ID", op_id.to_owned()),
            ("Scope", scope.to_owned()),
            ("Generated At", generated_at.to_owned()),
            ("Duration", duration),
            ("Constraints Passed", constraints_str),
            ("System Free", fmt_opt_f64(sys_free, 2, " GiB")),
            ("Dev Drive Free", fmt_opt_f64(dev_free, 2, " GiB")),
            ("Memory Used", fmt_opt_f64(mem_used, 2, " GiB")),
            ("Commit Charge", fmt_opt_f64(commit_pct, 1, "%")),
        ],
    );

    if let Some(constraints) = report
        .pointer("/triage/constraints")
        .and_then(Value::as_array)
        && !constraints.is_empty()
    {
        out.push_str("## Governance Constraints\n\n");
        out.push_str("| ID | Status | Severity | Tier | Detail |\n");
        out.push_str("| :--- | :--- | :--- | :--- | :--- |\n");
        for row in constraints {
            let id = row.get("id").and_then(Value::as_str).unwrap_or("-");
            let pass = row.get("pass").and_then(Value::as_bool).unwrap_or(false);
            let sev = row.get("sev").and_then(Value::as_str).unwrap_or("-");
            let tier = row.get("tier").and_then(Value::as_str).unwrap_or("-");
            let detail = row.get("detail").and_then(Value::as_str).unwrap_or("-");
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} |",
                md_cell(id),
                if pass { "PASS" } else { "FAIL" },
                md_cell(sev),
                md_cell(tier),
                md_cell(detail)
            );
        }
        out.push('\n');
    }

    if let Some(actions) = report
        .pointer("/triage/nextActions")
        .and_then(Value::as_array)
        && !actions.is_empty()
    {
        out.push_str("## Recommended Next Actions\n\n");
        out.push_str("| Severity | Action | Command |\n| :--- | :--- | :--- |\n");
        for act in actions.iter().take(12) {
            let sev = act.get("severity").and_then(Value::as_str).unwrap_or("-");
            let summary = act.get("reason").and_then(Value::as_str).unwrap_or("-");
            let cmd = act.get("command").and_then(Value::as_str).unwrap_or("-");
            let _ = writeln!(
                out,
                "| {} | {} | `{}` |",
                md_cell(sev),
                md_cell(summary),
                md_cell(cmd)
            );
        }
        out.push('\n');
    }

    out
}
