//! Pass/fail fixture tests for host Maint AST-grep isolation & governance boundary rules.
//!
//! OS-specific bare-metal AST rules live in `os/.ast-grep/rules/` and are verified by `os-gates`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

struct RuleFixture {
    rule: &'static str,
    fail_path: &'static str,
    fail_src: &'static str,
    pass_path: &'static str,
    pass_src: &'static str,
}

const FIXTURES: &[RuleFixture] = &[
    RuleFixture {
        rule: "no-rustos-legacy-identifiers.yml",
        fail_path: "crates/domain/maint-core/src/probe.rs",
        fail_src: "pub const RUSTOS_LEGACY: u32 = 0;\n",
        pass_path: "crates/domain/maint-core/src/probe.rs",
        pass_src: "pub const CLEAN_CONST: u32 = 0;\n",
    },
    RuleFixture {
        rule: "no-unconsumed-governance-permit.yml",
        fail_path: "crates/core/maint-governance-core/src/probe.rs",
        fail_src: "pub fn probe() { let _gov_permit = authorize(); }\n",
        pass_path: "crates/core/maint-governance-core/src/probe.rs",
        pass_src: "pub fn probe() { let permit = authorize(); consume(permit); }\n",
    },
    RuleFixture {
        rule: "no-direct-command-new.yml",
        fail_path: "crates/core/maint-primitives/src/probe.rs",
        fail_src: "pub fn probe() { let _ = std::process::Command::new(\"cmd\"); }\n",
        pass_path: "crates/core/maint-primitives/src/probe.rs",
        pass_src: "pub const CLEAN: u32 = 1;\n",
    },
    RuleFixture {
        rule: "no-svg-html-in-headless.yml",
        fail_path: "crates/engine/maint-observe/src/probe.rs",
        fail_src: "pub const BAD: &str = \"<svg viewBox='0 0 10 10'></svg>\";\n",
        pass_path: "crates/engine/maint-observe/src/probe.rs",
        pass_src: "pub const CLEAN: &str = \"application/json\";\n",
    },
    RuleFixture {
        rule: "no-manual-alias-match.yml",
        fail_path: "crates/domain/maint-core/src/probe.rs",
        fail_src: "pub fn from_str(s: &str) -> Option<u8> { match s { \"a\" | \"b\" => Some(1), _ => None } }\n",
        pass_path: "crates/domain/maint-core/src/probe.rs",
        pass_src: "pub fn from_str(s: &str) -> Option<u8> { match s { \"a\" => Some(1), _ => None } }\n",
    },
    RuleFixture {
        rule: "no-personal-host-bindings.yml",
        fail_path: "crates/domain/maint-core/src/probe.rs",
        fail_src: "pub const BAD: &str = \"http://127.0.0.1:7897\";\n",
        pass_path: "crates/domain/maint-core/src/probe.rs",
        pass_src: "pub const CLEAN: &str = \"http://127.0.0.1:34020\";\n",
    },
    RuleFixture {
        rule: "no-shorthand-jargon-identifiers.yml",
        fail_path: "crates/domain/maint-core/src/probe.rs",
        fail_src: "pub const BAD: &str = \"m1_healthy_gb\";\n",
        pass_path: "crates/domain/maint-core/src/probe.rs",
        pass_src: "pub const CLEAN: &str = \"system_volume_free_healthy_gib\";\n",
    },
    RuleFixture {
        rule: "no-redundant-utf8-before-serde.yml",
        fail_path: "crates/domain/maint-core/src/probe.rs",
        fail_src: "pub fn p(b: &[u8]) -> Result<serde_json::Value, Box<dyn std::error::Error>> { let s = std::str::from_utf8(b)?; Ok(serde_json::from_str(s)?) }\n",
        pass_path: "crates/domain/maint-core/src/probe.rs",
        pass_src: "pub fn p(b: &[u8]) -> serde_json::Result<serde_json::Value> { maint_core::from_json_bytes(b) }\n",
    },
];

fn ast_grep_available() -> bool {
    Command::new("ast-grep")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn unique_case_dir(tag: usize) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "maint_host_ast_fixture_{}_{}_{}",
        std::process::id(),
        nanos,
        tag
    ))
}

fn write_fixture(root: &Path, rel: &str, src: &str) -> bool {
    let path = root.join(rel);
    let Some(parent) = path.parent() else {
        return false;
    };
    fs::create_dir_all(parent).is_ok() && fs::write(&path, src).is_ok()
}

#[test]
fn ring0_ast_rules_reject_violations_and_accept_clean_fixtures() {
    if !ast_grep_available() {
        return;
    }
    let Some(repo_root) = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(3) else {
        return;
    };
    assert!(repo_root.join(".ast-grep").is_dir());
    for (idx, fixture) in FIXTURES.iter().enumerate() {
        let rule_path = repo_root.join(".ast-grep").join("rules").join(fixture.rule);
        assert!(
            rule_path.is_file(),
            "missing rule file {}",
            rule_path.display()
        );

        let fail_root = unique_case_dir(idx * 2);
        let pass_root = unique_case_dir(idx * 2 + 1);
        assert!(write_fixture(
            &fail_root,
            fixture.fail_path,
            fixture.fail_src
        ));
        assert!(write_fixture(
            &pass_root,
            fixture.pass_path,
            fixture.pass_src
        ));

        let fail_out = Command::new("ast-grep")
            .arg("scan")
            .arg("--rule")
            .arg(&rule_path)
            .arg("--error")
            .arg("--report-style")
            .arg("short")
            .arg(fixture.fail_path)
            .current_dir(&fail_root)
            .output();
        let pass_out = Command::new("ast-grep")
            .arg("scan")
            .arg("--rule")
            .arg(&rule_path)
            .arg("--error")
            .arg("--report-style")
            .arg("short")
            .arg(fixture.pass_path)
            .current_dir(&pass_root)
            .output();

        let _ = fs::remove_dir_all(&fail_root);
        let _ = fs::remove_dir_all(&pass_root);

        let (Ok(out), Ok(pass)) = (fail_out, pass_out) else {
            return;
        };
        assert!(
            !out.status.success(),
            "rule {} failed to flag violating fixture {} (stdout: {}, stderr: {})",
            fixture.rule,
            fixture.fail_path,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            pass.status.success(),
            "rule {} false-positive on clean fixture {} (stdout: {}, stderr: {})",
            fixture.rule,
            fixture.pass_path,
            String::from_utf8_lossy(&pass.stdout),
            String::from_utf8_lossy(&pass.stderr)
        );
    }
}
