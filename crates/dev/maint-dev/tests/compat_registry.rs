use anyhow::ensure;
use maint_core::SemVer3;
use maint_dev::compat::{
    CURRENT_COMPAT_BUDGET, CompatAuditReport, CompatBudgetCeiling, CompatCategory, CompatEntry,
    evaluate_compat_workspace_with_spec,
};
use std::{collections::BTreeSet, fs};

const FILE: &str = "crates/domain/sample/src/lib.rs";
const OLD: &str = concat!("legacy_usage_", "ledger_sqlite");
const OTHER: &str = concat!("compact_", "legacy");

fn bridge() -> CompatEntry {
    CompatEntry {
        id: "COMPAT-LEDGER-READ",
        category: CompatCategory::DataStorage,
        introduced_ver: SemVer3::new(1, 0, 0),
        max_ttl_minors: 2,
        sunset_ver: SemVer3::new(1, 2, 0),
        owner_module: FILE,
        target_replacement: "ledger",
        cleanup_procedure: "Remove the offline import helper.",
        allowed_files: &[FILE],
        patterns: &[OLD],
        max_hits: 1,
    }
}

fn audit(source: &str, entries: &[CompatEntry]) -> anyhow::Result<CompatAuditReport> {
    let root = tempfile::tempdir()?;
    fs::create_dir_all(root.path().join("crates/domain/sample/src"))?;
    fs::write(root.path().join(FILE), source)?;
    let scope = BTreeSet::from([FILE.to_owned()]);
    Ok(evaluate_compat_workspace_with_spec(
        root.path(),
        SemVer3::new(1, 1, 0),
        entries,
        CompatBudgetCeiling {
            max_registered_migrator_hits: 2,
            ..CURRENT_COMPAT_BUDGET
        },
        Some(&scope),
    )?)
}

#[test]
fn registration_only_covers_the_declared_category_file_and_pattern() -> anyhow::Result<()> {
    let report = audit(OLD, &[bridge()])?;
    ensure!(report.ok, "{:?}", report.violations);
    ensure!(report.metrics.registered_migrator_hits == 1);
    let report = audit(
        &format!("{OLD} {OTHER}\n{OTHER}\n#[deprecated]\n"),
        &[bridge()],
    )?;
    ensure!(report.metrics.unregistered_storage_shims == 2);
    ensure!(report.metrics.unregistered_deprecated_attrs == 1);
    ensure!(
        report
            .registry
            .first()
            .is_some_and(|entry| entry.current_hits == 1)
    );
    let wrong = CompatEntry {
        category: CompatCategory::SchemaContract,
        ..bridge()
    };
    ensure!(audit(OLD, &[wrong])?.metrics.unregistered_storage_shims == 1);
    Ok(())
}

#[test]
fn registry_checks_identity_scope_and_lifetime_before_granting_exceptions() -> anyhow::Result<()> {
    let future = SemVer3::new(1, 1, 1);
    for (entry, code) in [
        (
            CompatEntry {
                owner_module: "../outside.rs",
                ..bridge()
            },
            "INVALID_COMPAT_PATH",
        ),
        (
            CompatEntry {
                allowed_files: &["C:/outside.rs"],
                ..bridge()
            },
            "INVALID_COMPAT_PATH",
        ),
        (
            CompatEntry {
                max_hits: 0,
                ..bridge()
            },
            "INVALID_COMPAT_SCOPE",
        ),
        (
            CompatEntry {
                id: "bad id",
                ..bridge()
            },
            "INVALID_COMPAT_ID",
        ),
        (
            CompatEntry {
                patterns: &[""],
                ..bridge()
            },
            "INVALID_COMPAT_SCOPE",
        ),
        (
            CompatEntry {
                allowed_files: &[],
                ..bridge()
            },
            "INVALID_COMPAT_SCOPE",
        ),
        (
            CompatEntry {
                cleanup_procedure: " ",
                ..bridge()
            },
            "INVALID_COMPAT_SCOPE",
        ),
        (
            CompatEntry {
                introduced_ver: future,
                ..bridge()
            },
            "INVALID_COMPAT_WINDOW",
        ),
        (
            CompatEntry {
                sunset_ver: SemVer3::new(1, 1, 0),
                ..bridge()
            },
            "EXPIRED_COMPAT_SUNSET",
        ),
    ] {
        let report = audit(OLD, &[entry])?;
        ensure!(report.violations.iter().any(|v| v.code == code), "{code}");
        ensure!(report.metrics.unregistered_storage_shims == 1, "{code}");
    }
    let report = audit(OLD, &[bridge(), bridge()])?;
    ensure!(
        report
            .violations
            .iter()
            .any(|v| v.code == "DUPLICATE_COMPAT_ID")
    );
    ensure!(report.metrics.unregistered_storage_shims == 1);
    ensure!(report.registry.iter().all(|entry| entry.current_hits == 1));
    let report = audit(&format!("{OLD}\n{OLD}"), &[bridge()])?;
    ensure!(
        report
            .violations
            .iter()
            .any(|v| v.code == "ENTRY_MAX_HITS_EXCEEDED")
    );
    Ok(())
}

#[test]
fn only_a_comment_can_justify_external_dual_reads() -> anyhow::Result<()> {
    let note = concat!("// INTEROP_", "EXTERNAL: provider changed the response key");
    let fallback = concat!("v.get(\"key\").or_", "else(|| v.get(\"old\"))");
    let report = audit(&format!("let s = r#\"{note}\"#;\n{fallback}"), &[])?;
    ensure!(report.metrics.dual_read_fallbacks == 1);
    ensure!(report.interop_boundaries.is_empty());
    let report = audit(&format!("{note}\n{fallback}"), &[])?;
    ensure!(report.ok, "{:?}", report.violations);
    ensure!(report.interop_boundaries.len() == 1);
    Ok(())
}

#[test]
fn interop_context_is_bounded_and_skips_literal_and_block_comment_text() -> anyhow::Result<()> {
    let note = concat!(
        "// INTEROP_",
        "EXTERNAL: upstream payload supports two names"
    );
    let fallback = concat!("v.get(\"key\")\n.or_", "else(|| v.get(\"old\"))");
    for text in [
        format!("let text = r##\"\n{note}\n\"##;"),
        format!("/* outer\n/* nested */\n{note}\n*/"),
        format!("let text = \"\n{note}\n\";"),
    ] {
        let report = audit(&format!("{text}\n{fallback}"), &[])?;
        ensure!(report.interop_boundaries.is_empty());
        ensure!(report.metrics.dual_read_fallbacks == 1);
    }
    for (distance, expected) in [(10, 0), (11, 1)] {
        let source = format!("{note}{}{fallback}", "\r\n".repeat(distance - 1));
        ensure!(audit(&source, &[])?.metrics.dual_read_fallbacks == expected);
    }
    let invalid = concat!("// INTEROP_", "EXTERNAL: temp");
    let report = audit(&format!("{note}\n{invalid}\n{fallback}"), &[])?;
    ensure!(report.metrics.invalid_interop_annotations == 1);
    ensure!(report.metrics.dual_read_fallbacks == 1);
    Ok(())
}

#[test]
fn split_json_fallback_requires_external_justification() -> anyhow::Result<()> {
    let source = concat!("v.get(\"key\")\n.or_", "else( || {\n    v.get(\"old\")\n})");
    let report = audit(source, &[])?;
    ensure!(report.metrics.dual_read_fallbacks == 1);
    ensure!(
        report
            .violations
            .iter()
            .any(|v| v.code == "UNREGISTERED_DUAL_READ_FALLBACK" && v.line == 2)
    );
    let default = concat!("counter\n.or_", "else(|| {\n    None\n});\nv.get(\"key\");");
    ensure!(audit(default, &[])?.ok);
    Ok(())
}

#[test]
fn exact_patterns_apply_independently_to_brand_schema_and_deprecation() -> anyhow::Result<()> {
    const BRAND: &str = concat!("PC", "-Maintenance");
    const SCHEMA: &str = concat!("cFree", "Gb");
    const ATTR: &str = "#[deprecated]";
    for (category, allowed, other, code) in [
        (
            CompatCategory::LegacyBrand,
            BRAND,
            concat!("pc", "-maintenance"),
            "UNREGISTERED_LEGACY_BRAND",
        ),
        (
            CompatCategory::SchemaContract,
            SCHEMA,
            concat!("rFree", "Gb"),
            "UNREGISTERED_DRIVE_PROXY_KEY",
        ),
        (
            CompatCategory::SchemaContract,
            ATTR,
            "#[deprecated(note = \"another\")]",
            "UNREGISTERED_DEPRECATED_ATTR",
        ),
    ] {
        let entry = CompatEntry {
            category,
            patterns: match allowed {
                BRAND => &[BRAND],
                SCHEMA => &[SCHEMA],
                _ => &[ATTR],
            },
            ..bridge()
        };
        ensure!(audit(allowed, &[entry])?.ok);
        let report = audit(&format!("{allowed} {other}"), &[entry])?;
        ensure!(report.violations.iter().any(|v| v.code == code), "{code}");
    }
    Ok(())
}
