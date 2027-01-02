//! Dev-vs-Prod domain purity gate ensuring non-dev workspace crates never depend on
//! `crates/dev/*` packages or activate `dev-*` Cargo features in normal/build edges.

use crate::git::GitGateCheck;
use crate::hidden_command;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Instant;

const DEV_CRATE_NAMES: &[&str] = &[
    "maint-dev",
    "maint-testkit",
    "maint-prof",
    "maint-formal-proofs",
];

#[derive(Deserialize)]
struct MetaDoc {
    packages: Vec<MetaPkg>,
}

#[derive(Deserialize)]
struct MetaPkg {
    name: String,
    manifest_path: String,
    dependencies: Vec<MetaDep>,
    features: std::collections::BTreeMap<String, Vec<String>>,
}

#[derive(Deserialize)]
struct MetaDep {
    name: String,
    kind: Option<String>,
    #[serde(default)]
    features: Vec<String>,
}

fn is_dev_manifest(manifest_path: &str) -> bool {
    manifest_path.replace('\\', "/").contains("/crates/dev/")
}

fn check_pkg_purity(pkg: &MetaPkg, dev_names: &BTreeSet<String>, violations: &mut Vec<String>) {
    if let Some(defaults) = pkg.features.get("default") {
        for feat in defaults {
            if feat.starts_with("dev-") || feat.contains("/dev-") {
                violations.push(format!(
                    "{}: default feature `{feat}` enables dev-only hook",
                    pkg.name
                ));
            }
        }
    }
    for (fname, fdeps) in &pkg.features {
        if fname.starts_with("dev-") {
            continue;
        }
        for dep_feat in fdeps {
            if dep_feat.starts_with("dev-") || dep_feat.contains("/dev-") {
                violations.push(format!(
                    "{}: non-dev feature `{fname}` enables dev-only feature `{dep_feat}`",
                    pkg.name
                ));
            }
        }
    }
    for dep in &pkg.dependencies {
        if dep.kind.as_deref() == Some("dev") {
            continue;
        }
        if dev_names.contains(&dep.name) {
            let kind_lbl = dep.kind.as_deref().unwrap_or("normal");
            violations.push(format!(
                "{}: forbidden {kind_lbl} dependency on dev crate `{}`",
                pkg.name, dep.name
            ));
        }
        for feat in &dep.features {
            if feat.starts_with("dev-") {
                violations.push(format!(
                    "{}: dependency `{}` activates dev-only feature `{feat}`",
                    pkg.name, dep.name
                ));
            }
        }
    }
}

/// Evaluate `DevDomainPurity` via `cargo metadata --format-version 1 --locked --no-deps`.
#[must_use]
pub fn run_dev_domain_purity(root: &Path) -> GitGateCheck {
    let sw = Instant::now();
    let out = match hidden_command("cargo")
        .current_dir(root)
        .args(["metadata", "--format-version", "1", "--locked", "--no-deps"])
        .output()
    {
        Ok(o) => o,
        Err(err) => {
            return GitGateCheck {
                name: "dev-domain-purity".to_owned(),
                ok: false,
                skipped: false,
                duration_ms: sw.elapsed().as_millis() as u64,
                detail: format!("cargo metadata failed to spawn: {err}"),
            };
        }
    };
    if !out.status.success() {
        return GitGateCheck {
            name: "dev-domain-purity".to_owned(),
            ok: false,
            skipped: false,
            duration_ms: sw.elapsed().as_millis() as u64,
            detail: format!(
                "cargo metadata failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        };
    }
    let meta: MetaDoc = match serde_json::from_slice(&out.stdout) {
        Ok(m) => m,
        Err(err) => {
            return GitGateCheck {
                name: "dev-domain-purity".to_owned(),
                ok: false,
                skipped: false,
                duration_ms: sw.elapsed().as_millis() as u64,
                detail: format!("cargo metadata JSON parse error: {err}"),
            };
        }
    };

    let mut dev_names: BTreeSet<String> = DEV_CRATE_NAMES.iter().map(|s| (*s).to_owned()).collect();
    for pkg in &meta.packages {
        if is_dev_manifest(&pkg.manifest_path) {
            dev_names.insert(pkg.name.clone());
        }
    }
    let mut violations = Vec::new();
    let mut prod_checked = 0usize;
    for pkg in &meta.packages {
        if is_dev_manifest(&pkg.manifest_path) || dev_names.contains(&pkg.name) {
            continue;
        }
        prod_checked += 1;
        check_pkg_purity(pkg, &dev_names, &mut violations);
    }

    GitGateCheck {
        name: "dev-domain-purity".to_owned(),
        ok: violations.is_empty(),
        skipped: false,
        duration_ms: sw.elapsed().as_millis() as u64,
        detail: if violations.is_empty() {
            format!("{prod_checked} non-dev workspace crates verified dev-domain-pure")
        } else {
            violations.join("; ")
        },
    }
}
