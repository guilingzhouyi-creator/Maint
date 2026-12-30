//! Lock-step verification between `.github/labels.yml`, `.github/ISSUE_TEMPLATE/*.yml`,
//! and `.github/workflows/{issue-triage,pr-issue-linker}.yml`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or(manifest)
}

fn read_utf8(path: &Path) -> String {
    let res = fs::read_to_string(path);
    assert!(
        res.is_ok(),
        "failed reading {}: {:?}",
        path.display(),
        res.as_ref().err()
    );
    res.unwrap_or_default()
}

fn parse_declared_labels(raw: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("- name:") {
            let val = rest.trim().trim_matches('"').trim_matches('\'');
            if !val.is_empty() {
                out.insert(val.to_owned());
            }
        }
    }
    out
}

fn extract_quoted_items(raw_list: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = raw_list.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '"' || ch == '\'' {
            let quote = ch;
            let mut buf = String::new();
            for next in chars.by_ref() {
                if next == quote {
                    break;
                }
                buf.push(next);
            }
            if !buf.is_empty() {
                out.push(buf);
            }
        }
    }
    out
}

fn extract_form_frontmatter_labels(raw: &str) -> Vec<String> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("labels:") {
            let inner = rest.trim();
            if inner.starts_with('[') && inner.ends_with(']') {
                return extract_quoted_items(inner);
            }
        }
    }
    Vec::new()
}

fn extract_form_field_headings(raw: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("label:") {
            let val = rest.trim().trim_matches('"').trim_matches('\'');
            if !val.is_empty() {
                out.insert(val.to_owned());
            }
        }
    }
    out
}

fn extract_js_set_labels(raw: &str, const_name: &str) -> Vec<String> {
    let marker = format!("const {const_name} = new Set([");
    let Some(start) = raw.find(&marker) else {
        return Vec::new();
    };
    let rest = &raw[start + marker.len()..];
    let Some(end) = rest.find("]);") else {
        return Vec::new();
    };
    extract_quoted_items(&rest[..end])
}

#[test]
fn issue_templates_labels_and_triage_workflow_stay_in_lockstep() {
    let root = repo_root();
    let labels_yml = read_utf8(&root.join(".github/labels.yml"));
    let declared = parse_declared_labels(&labels_yml);
    for required in [
        "area: os",
        "lang: en",
        "lang: zh-CN",
        "type: tracking",
        "type: rfc",
        "status: pr-open",
        "status: pr-merged",
        "status: fix-released",
    ] {
        assert!(
            declared.contains(required),
            "missing required label `{required}` in .github/labels.yml"
        );
    }

    let triage_yml = read_utf8(&root.join(".github/workflows/issue-triage.yml"));
    let linker_yml = read_utf8(&root.join(".github/workflows/pr-issue-linker.yml"));
    let signal_yml = read_utf8(&root.join(".github/workflows/pr-issue-signal.yml"));
    let config_yml = read_utf8(&root.join(".github/ISSUE_TEMPLATE/config.yml"));

    assert!(
        config_yml.contains("blank_issues_enabled: false"),
        "strict structured Issue chooser requires blank_issues_enabled: false"
    );
    assert!(
        signal_yml.contains("permissions: {}"),
        "pr-issue-signal.yml must stay a zero-privilege doorbell"
    );
    assert!(
        !linker_yml.contains("actions/checkout"),
        "pr-issue-linker.yml must never check out untrusted PR code"
    );
    assert!(
        linker_yml.contains("listPullRequestsAssociatedWithCommit"),
        "pr-issue-linker.yml must resolve merged/closed PRs via commit lookup when workflow_run.pull_requests is empty"
    );
    assert!(
        triage_yml.contains("'state' || 'classify'"),
        "issue-triage.yml must split state and classify concurrency groups so label bursts cannot cancel initial triage"
    );
    assert!(
        triage_yml.contains("github.rest.issues.get("),
        "issue-triage.yml must fetch latest issue labels to avoid stale concurrency payload races"
    );

    let mut all_headings = BTreeSet::new();
    for tpl in [
        "os_workspace_en.yml",
        "os_workspace_zh.yml",
        "governance_kernel_en.yml",
        "governance_kernel_zh.yml",
        "bug_report.yml",
        "bug_report_zh.yml",
        "feature_request.yml",
        "feature_request_zh.yml",
        "perf_regression.yml",
        "perf_regression_zh.yml",
    ] {
        let raw = read_utf8(&root.join(".github/ISSUE_TEMPLATE").join(tpl));
        for lbl in extract_form_frontmatter_labels(&raw) {
            assert!(
                declared.contains(&lbl),
                "issue template `{tpl}` emits undeclared label `{lbl}`"
            );
        }
        all_headings.extend(extract_form_field_headings(&raw));
    }

    for lbl in extract_js_set_labels(&triage_yml, "ALLOWED_LABELS") {
        assert!(
            declared.contains(&lbl),
            "issue-triage.yml ALLOWED_LABELS contains undeclared label `{lbl}`"
        );
    }
    for lbl in extract_js_set_labels(&linker_yml, "PROPAGATABLE_LABELS") {
        assert!(
            declared.contains(&lbl),
            "pr-issue-linker.yml PROPAGATABLE_LABELS contains undeclared label `{lbl}`"
        );
    }

    for expected_heading in [
        "Issue Category",
        "问题类型",
        "OS Layer / Subsystem",
        "OS 层级与子系统",
        "Governance Layer / Crate",
        "治理层级与 Crate",
        "Access Tier & Integrity Level",
        "权限层与完整性级别",
        "Severity",
        "严重程度",
        "Affected Component / Crate",
        "Target Component / Crate",
        "Affected Layer / Crate",
        "受影响组件 / Crate",
        "目标组件 / Crate",
        "受影响层级 / Crate",
    ] {
        assert!(
            all_headings.contains(expected_heading),
            "issue-triage.yml parses heading `{expected_heading}` not found in any ISSUE_TEMPLATE"
        );
        assert!(
            triage_yml.contains(expected_heading),
            "issue-triage.yml missing parser reference for `{expected_heading}`"
        );
    }
}
