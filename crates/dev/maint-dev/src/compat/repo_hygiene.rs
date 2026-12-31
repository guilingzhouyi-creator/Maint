use super::{CompatDimensionMetrics, CompatViolation};
use crate::release_report::classify_repo_area;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

const ALLOWED_TIERS: &[&str] = &["core", "domain", "platform", "engine", "apps", "dev"];

const VAGUE_FILENAMES: &[&str] = &[
    "common.rs",
    "helpers.rs",
    "shared.rs",
    "utils.rs",
    "misc.rs",
    "other.rs",
    "portable_stubs.rs",
    "stubs.rs",
    "migrated_unit_tests.rs",
];

const NON_RUST_ASSET_EXTS: &[&str] = &["sh", "ps1", "py", "json", "yml", "yaml", "txt"];

const RING0_EXPOSURE_NEEDLES: &[&str] = &[
    "maint-ring0-",
    "maint-ring1-",
    "maint-rustos-abi",
    "mcp-kernel-wire",
    "experimental-ring0",
    "os-abi",
    "os-tcb",
    "os-arch-x86_64",
    "os-boot-uefi",
    "Ring0",
    "Ring 0",
    "Rust OS",
    "Plan 9",
];

pub(super) struct HygieneSink<'a> {
    metrics: &'a mut CompatDimensionMetrics,
    violations: &'a mut Vec<CompatViolation>,
}

impl HygieneSink<'_> {
    // ALLOW_REASON: internal violation builder binds explicit CompatViolation fields cleanly.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn push(
        &mut self,
        code: &'static str,
        dimension: &'static str,
        file: String,
        line: usize,
        pattern: String,
        message: String,
        remediation: &'static str,
    ) {
        self.metrics.architecture_isolation_violations += 1;
        self.violations.push(CompatViolation {
            code,
            dimension,
            file,
            line,
            pattern,
            message,
            remediation: remediation.to_owned(),
        });
    }
}

pub(super) fn run_whole_repo_hygiene_gates(
    repo_root: &Path,
    metrics: &mut CompatDimensionMetrics,
    violations: &mut Vec<CompatViolation>,
) {
    let mut sink = HygieneSink {
        metrics,
        violations,
    };
    check_workspace_hierarchy_and_layer_dag(repo_root, &mut sink);
    check_ring0_isolation(repo_root, &mut sink);
    check_formal_kani_gates(repo_root, &mut sink);
    check_repo_structure_hygiene(repo_root, &mut sink);
    check_glob_self_checks(repo_root, &mut sink);
    super::module_size_gate::check_module_size_and_dead_code_gates(repo_root, None, &mut sink);
}

pub(super) fn run_scoped_module_size_gates(
    repo_root: &Path,
    filter_paths: Option<&std::collections::BTreeSet<String>>,
    metrics: &mut CompatDimensionMetrics,
    violations: &mut Vec<CompatViolation>,
) {
    let mut sink = HygieneSink {
        metrics,
        violations,
    };
    super::module_size_gate::check_module_size_and_dead_code_gates(
        repo_root,
        filter_paths,
        &mut sink,
    );
}

fn parse_workspace_members(cargo_toml: &str) -> Vec<String> {
    let mut members = Vec::new();
    let mut in_workspace = false;
    let mut in_members = false;
    for line in cargo_toml.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.starts_with('[') {
            in_workspace = t == "[workspace]";
            in_members = false;
            continue;
        }
        if !in_workspace {
            continue;
        }
        if t.starts_with("members") && t.contains('[') {
            in_members = !t.contains(']');
            extract_quoted_tokens(t, &mut members);
        } else if in_members {
            if t.contains(']') {
                in_members = false;
            }
            extract_quoted_tokens(t, &mut members);
        }
    }
    members
}

fn extract_quoted_tokens(line: &str, out: &mut Vec<String>) {
    for (idx, tok) in line.split('"').enumerate() {
        if idx % 2 == 1 {
            let clean = tok.trim().replace('\\', "/");
            if !clean.is_empty() {
                out.push(clean);
            }
        }
    }
}

fn is_layer_dep_allowed(from_tier: &str, from_pkg: &str, to_tier: &str, to_pkg: &str) -> bool {
    match from_tier {
        "core" => to_tier == "core",
        "domain" => {
            to_tier == "core"
                || (to_tier == "domain"
                    && (to_pkg != "maint-protocol" || from_pkg == "maint-protocol"))
        }
        "platform" => to_tier == "core" || to_tier == "domain" || to_tier == "platform",
        "engine" => match to_tier {
            "core" | "engine" => true,
            "domain" => !(from_pkg == "maint-observe" && to_pkg == "maint-protocol"),
            "platform" => from_pkg != "maint-bus" || to_pkg == "maint-posix",
            _ => false,
        },
        "apps" => match to_tier {
            "core" | "domain" | "engine" => true,
            "platform" => matches!(from_pkg, "maintd-user" | "maintd-sys"),
            _ => false,
        },
        "dev" => true,
        _ => false,
    }
}

fn check_workspace_hierarchy_and_layer_dag(repo_root: &Path, sink: &mut HygieneSink<'_>) {
    let cargo_p = maint_core::RepoPaths::new(repo_root).cargo_toml();
    if !cargo_p.is_file() {
        return;
    }
    let Ok(cargo_txt) = fs::read_to_string(&cargo_p) else {
        return;
    };
    let members = parse_workspace_members(&cargo_txt);
    if members.is_empty() {
        return;
    }

    let crates_root = repo_root.join("crates");
    if let Ok(rd) = fs::read_dir(&crates_root) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if !ALLOWED_TIERS.contains(&name) && !crate::should_skip_repo_scan_dir(name) {
                    sink.push(
                        "INVALID_CRATE_TIER_DIR",
                        "ArchitectureIsolation",
                        format!("crates/{name}"),
                        1,
                        name.to_owned(),
                        format!(
                            "Top-level directory `crates/{name}` is outside the 6-tier hierarchy ({}).",
                            ALLOWED_TIERS.join(", ")
                        ),
                        "Move crate under `crates/{core,domain,platform,engine,apps,dev}/<crate>`.",
                    );
                }
            }
        }
    }

    let mut member_set = BTreeSet::new();
    let mut pkg_to_tier: BTreeMap<String, String> = BTreeMap::new();
    for m in &members {
        member_set.insert(m.clone());
        let valid_parts = m
            .strip_prefix("crates/")
            .and_then(|rest| rest.split_once('/'))
            .filter(|(tier, pkg)| {
                ALLOWED_TIERS.contains(tier) && !pkg.is_empty() && !pkg.contains('/')
            });
        let Some((tier, pkg)) = valid_parts else {
            sink.push(
                "INVALID_WORKSPACE_MEMBER",
                "ArchitectureIsolation",
                "Cargo.toml".to_owned(),
                1,
                m.clone(),
                format!(
                    "Workspace member `{m}` does not conform to `crates/<tier>/<crate>`."
                ),
                "Register all workspace crates inside `crates/{core,domain,platform,engine,apps,dev}/<crate>`.",
            );
            continue;
        };
        let member_manifest = repo_root.join(m).join("Cargo.toml");
        if !member_manifest.is_file() {
            sink.push(
                "DANGLING_WORKSPACE_MEMBER",
                "ArchitectureIsolation",
                "Cargo.toml".to_owned(),
                1,
                m.clone(),
                format!("Workspace member `{m}` is missing `Cargo.toml` on disk."),
                "Restore manifest or remove stale member from root `Cargo.toml`.",
            );
            continue;
        }
        pkg_to_tier.insert(pkg.to_owned(), tier.to_owned());
        let probe = format!("{m}/src/lib.rs");
        if classify_repo_area(&probe) == "ci-and-config" {
            sink.push(
                "UNCLASSIFIED_WORKSPACE_CRATE",
                "ArchitectureIsolation",
                "crates/dev/maint-dev/src/release_report.rs".to_owned(),
                1,
                m.clone(),
                format!(
                    "Workspace member `{m}` falls through to `ci-and-config` in `classify_repo_area`."
                ),
                "Register crate path in `release_report::classify_repo_area`.",
            );
        }
    }

    for tier in ALLOWED_TIERS {
        let tier_dir = crates_root.join(tier);
        if let Ok(rd) = fs::read_dir(&tier_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() && p.join("Cargo.toml").is_file() {
                    let pkg = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    let rel = format!("crates/{tier}/{pkg}");
                    if !member_set.contains(&rel) {
                        sink.push(
                            "ORPHAN_WORKSPACE_CRATE",
                            "ArchitectureIsolation",
                            format!("{rel}/Cargo.toml"),
                            1,
                            rel.clone(),
                            format!("Crate `{rel}` on disk is not listed in `[workspace].members`."),
                            "Add crate to root `Cargo.toml` `[workspace].members` or remove orphan crate.",
                        );
                    }
                }
            }
        }
    }

    for m in &members {
        let Some((from_tier, from_pkg)) = m.strip_prefix("crates/").and_then(|r| r.split_once('/'))
        else {
            continue;
        };
        let manifest_rel = format!("{m}/Cargo.toml");
        let Ok(txt) = fs::read_to_string(repo_root.join(&manifest_rel)) else {
            continue;
        };
        let mut cur_sec = "";
        for (idx, line) in txt.lines().enumerate() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if t.starts_with('[') {
                cur_sec = t;
                continue;
            }
            let in_normal_deps = cur_sec == "[dependencies]"
                || (cur_sec.starts_with("[target.") && cur_sec.ends_with(".dependencies]"));
            if !in_normal_deps {
                continue;
            }
            let dep_key = t.split(['=', '.', ' ']).next().map(str::trim).unwrap_or("");
            if dep_key.is_empty() {
                continue;
            }
            let is_optional = t.contains("optional = true");
            let is_ring0_dep = matches!(
                dep_key,
                "maint-ring0-abi"
                    | "maint-ring0-tcb"
                    | "maint-ring0-wire-proto"
                    | "maint-ring0-mcp-bridge"
                    | "maint-ring0-arch-x86_64"
                    | "maint-ring1-services"
                    | "os-abi"
                    | "os-tcb"
                    | "os-arch-x86_64"
                    | "os-boot-uefi"
                    | "os-kernel"
                    | "os-ring1-services"
                    | "os-svc-governance"
                    | "os-wire-proto"
                    | "os-mcp-bridge"
            );
            let touches_os_workspace = t.contains("os/crates/") || t.contains("../os/");
            if touches_os_workspace {
                sink.push(
                    "GOVERNANCE_CORE_ZERO_OS_CONTAMINATION",
                    "ArchitectureIsolation",
                    manifest_rel.clone(),
                    idx + 1,
                    dep_key.to_owned(),
                    format!(
                        "Host Maint crate `{from_pkg}` must NEVER reference the isolated `os/` workspace."
                    ),
                    "Remove all references to `os/` from host Maint crates; only `os/crates/ring1/*` may read-only reuse `crates/core/*`.",
                );
            }
            if is_ring0_dep && from_tier != "dev" {
                sink.push(
                    "EXPERIMENTAL_RING0_EXPOSED",
                    "ArchitectureIsolation",
                    manifest_rel.clone(),
                    idx + 1,
                    dep_key.to_owned(),
                    format!(
                        "Host Maint crate `{from_pkg}` declares forbidden experimental/OS dependency `{dep_key}`."
                    ),
                    "Remove experimental/OS crate dependencies from host Maint workspace; keep `os/` strictly separated.",
                );
            }
            if !is_optional
                && let Some(to_tier) = pkg_to_tier.get(dep_key)
                && !is_layer_dep_allowed(from_tier, from_pkg, to_tier, dep_key)
            {
                sink.push(
                    "LAYER_DAG_VIOLATION",
                    "ArchitectureIsolation",
                    manifest_rel.clone(),
                    idx + 1,
                    format!("{from_tier}/{from_pkg} -> {to_tier}/{dep_key}"),
                    format!(
                        "Layer `{from_tier}` crate `{from_pkg}` must not have non-optional dependency on `{to_tier}` crate `{dep_key}`."
                    ),
                    "Route cross-layer interactions through `maint-core` ports or higher-layer orchestration crates.",
                );
            }
        }
    }
}

fn check_ring0_isolation(repo_root: &Path, sink: &mut HygieneSink<'_>) {
    let public_docs = collect_public_doc_targets(repo_root);
    for (rel, full) in public_docs {
        let Ok(raw) = fs::read_to_string(&full) else {
            continue;
        };
        let scan_text: &str = if rel == "CHANGELOG.md" || rel == "CHANGELOG.zh-CN.md" {
            slice_changelog_unreleased(&raw)
        } else {
            &raw
        };
        for (idx, line) in scan_text.lines().enumerate() {
            for needle in RING0_EXPOSURE_NEEDLES {
                if line.contains(needle) {
                    sink.push(
                        "EXPERIMENTAL_RING0_DOC_EXPOSURE",
                        "ArchitectureIsolation",
                        rel.clone(),
                        idx + 1,
                        (*needle).to_owned(),
                        format!(
                            "Public doc/template `{rel}` exposes internal experimental term `{needle}`."
                        ),
                        "Remove experimental Ring0 references from public/user-facing documentation and templates.",
                    );
                    break;
                }
            }
            let check_legacy_brand =
                rel != "docs/compat-policy.md" && rel != "docs/compat-policy.zh-CN.md";
            if line.contains("pc-maintenance-rs")
                || (check_legacy_brand
                    && (line.contains("pc-maintenance") || line.contains("PC-Maintenance")))
            {
                sink.push(
                    "UNREGISTERED_LEGACY_BRAND",
                    "LegacyBrand",
                    rel.clone(),
                    idx + 1,
                    "pc-maintenance".to_owned(),
                    format!("Public doc/template `{rel}` retains retired legacy brand reference."),
                    "Replace `pc-maintenance-rs` / `PC-Maintenance` with unified `Maint`.",
                );
            }
        }
    }
}

fn check_formal_kani_gates(repo_root: &Path, sink: &mut HygieneSink<'_>) {
    // KANI_HARNESS_UNWIND_MISSING & KANI_SHARD_UNREGISTERED.
    let kani_dir = repo_root.join("crates/dev/maint-formal-proofs/src");
    let formal_yml = fs::read_to_string(repo_root.join(".github/workflows/formal-and-dst.yml"))
        .unwrap_or_default();
    if let Ok(rd) = fs::read_dir(&kani_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if !name.starts_with("kani_") || !name.ends_with(".rs") {
                continue;
            }
            let stem = name.trim_end_matches(".rs");
            if !formal_yml.contains(&format!("{stem}::")) {
                sink.push(
                    "KANI_SHARD_UNREGISTERED",
                    "FormalVerification",
                    format!("crates/dev/maint-formal-proofs/src/{name}"),
                    1,
                    stem.to_owned(),
                    format!(
                        "Kani proof module `{stem}` is not scheduled in `.github/workflows/formal-and-dst.yml`."
                    ),
                    "Register a Kani matrix shard filtering `{stem}::` in formal-and-dst.yml.",
                );
            }
            if let Ok(raw) = fs::read_to_string(&p) {
                let lines: Vec<&str> = raw.lines().collect();
                for (idx, line) in lines.iter().enumerate() {
                    if line.trim() == "#[kani::proof]" {
                        let end = (idx + 2).min(lines.len().saturating_sub(1));
                        let has_unwind = lines[idx..=end]
                            .iter()
                            .any(|l| l.trim().starts_with("#[kani::unwind("));
                        if !has_unwind {
                            sink.push(
                                "KANI_HARNESS_UNWIND_MISSING",
                                "FormalVerification",
                                format!("crates/dev/maint-formal-proofs/src/{name}"),
                                idx + 1,
                                "#[kani::proof]".to_owned(),
                                "Kani harness lacks an explicit `#[kani::unwind(...)]` bound."
                                    .to_owned(),
                                "Add `#[kani::unwind(N)]` immediately below `#[kani::proof]`.",
                            );
                        }
                    }
                }
            }
        }
    }
}

fn collect_public_doc_targets(repo_root: &Path) -> Vec<(String, std::path::PathBuf)> {
    let mut out = Vec::new();
    for rel in [
        "AGENTS.md",
        "README.md",
        "README.zh-CN.md",
        "CONTRIBUTING.md",
        "CONTRIBUTING.zh-CN.md",
        "SECURITY.md",
        "SECURITY.zh-CN.md",
        "SUPPORT.md",
        "SUPPORT.zh-CN.md",
        "CODE_OF_CONDUCT.md",
        "CODE_OF_CONDUCT.zh-CN.md",
        "CHANGELOG.md",
        "CHANGELOG.zh-CN.md",
        ".github/PULL_REQUEST_TEMPLATE.md",
        ".github/copilot-instructions.md",
        ".github/labels.yml",
        ".github/labeler.yml",
    ] {
        let p = repo_root.join(rel);
        if p.is_file() {
            out.push((rel.to_owned(), p));
        }
    }
    let issue_tpl = repo_root.join(".github").join("ISSUE_TEMPLATE");
    if let Ok(rd) = fs::read_dir(&issue_tpl) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file()
                && p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("md"))
            {
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                out.push((format!(".github/ISSUE_TEMPLATE/{name}"), p));
            }
        }
    }
    let docs_dir = repo_root.join("docs");
    if let Ok(rd) = fs::read_dir(&docs_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file()
                && p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("md"))
            {
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                out.push((format!("docs/{name}"), p));
            }
        }
    }
    out
}

fn slice_changelog_unreleased(raw: &str) -> &str {
    let Some(start) = raw.find("## [Unreleased]") else {
        return "";
    };
    let rest = &raw[start..];
    let after_hdr = rest.find('\n').map_or(rest.len(), |i| i + 1);
    let body = &rest[after_hdr..];
    if let Some(next_sec) = body.find("\n## [") {
        &rest[..after_hdr + next_sec]
    } else {
        rest
    }
}

fn check_repo_structure_hygiene(repo_root: &Path, sink: &mut HygieneSink<'_>) {
    for root_dir_name in ["crates", "scripts"] {
        let base = repo_root.join(root_dir_name);
        if !base.is_dir() {
            continue;
        }
        let mut stack = vec![base];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                let rel = p
                    .strip_prefix(repo_root)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/");
                if p.is_dir() {
                    if crate::should_skip_repo_scan_dir(name) {
                        continue;
                    }
                    if root_dir_name == "crates"
                        && rel.contains("/src/")
                        && name.eq_ignore_ascii_case("other")
                    {
                        sink.push(
                            "VAGUE_MODULE_OR_FILE",
                            "RepoStructureHygiene",
                            rel,
                            1,
                            "other/".to_owned(),
                            "Vague module directory `other/` inside crate `src/` is forbidden."
                                .to_owned(),
                            "Split into domain-named modules.",
                        );
                    }
                    stack.push(p);
                } else {
                    let low_name = name.to_ascii_lowercase();
                    if VAGUE_FILENAMES.contains(&low_name.as_str()) {
                        sink.push(
                            "VAGUE_MODULE_OR_FILE",
                            "RepoStructureHygiene",
                            rel.clone(),
                            1,
                            name.to_owned(),
                            format!(
                                "Vague/catch-all filename `{name}` in `{rel}` violates repository naming hygiene."
                            ),
                            "Rename file to describe its specific domain responsibility.",
                        );
                    }
                    if root_dir_name == "crates"
                        && rel.contains("/src/")
                        && let Some(ext) = p.extension().and_then(|s| s.to_str())
                        && NON_RUST_ASSET_EXTS
                            .iter()
                            .any(|e| ext.eq_ignore_ascii_case(e))
                    {
                        sink.push(
                            "NON_RUST_ASSET_IN_SRC",
                            "RepoStructureHygiene",
                            rel.clone(),
                            1,
                            format!("*.{ext}"),
                            format!("Non-Rust asset `{rel}` must not reside under crate `src/`."),
                            "Move non-Rust assets to `crates/<tier>/<crate>/assets/` or `scripts/`.",
                        );
                    }
                }
            }
        }
    }
}

fn check_glob_self_checks(repo_root: &Path, sink: &mut HygieneSink<'_>) {
    let ast_dir = repo_root.join(".ast-grep").join("rules");
    let labeler_p = repo_root.join(".github").join("labeler.yml");
    let mutants_p = repo_root.join(".config").join("mutants.toml");
    let typos_p = repo_root.join("typos.toml");
    if !ast_dir.is_dir() && !labeler_p.is_file() && !mutants_p.is_file() && !typos_p.is_file() {
        return;
    }

    let all_files = collect_all_repo_rel_files(repo_root);
    if all_files.is_empty() {
        return;
    }

    if let Ok(rd) = fs::read_dir(&ast_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.extension().and_then(|s| s.to_str()) == Some("yml")
                && let Ok(txt) = fs::read_to_string(&p)
            {
                let rel = format!(
                    ".ast-grep/rules/{}",
                    p.file_name().and_then(|s| s.to_str()).unwrap_or("")
                );
                for (ln, glob) in parse_yaml_list_globs(&txt, "files:") {
                    if !any_file_matches_glob(&all_files, &glob) {
                        sink.push(
                            "DEAD_CONFIG_GLOB",
                            "RepoStructureHygiene",
                            rel.clone(),
                            ln,
                            glob.clone(),
                            format!("ast-grep rule glob `{glob}` matches zero files in workspace."),
                            "Update glob to match valid 6-tier crate paths.",
                        );
                    }
                }
                for (ln, glob) in parse_yaml_list_globs(&txt, "ignores:") {
                    // Generic test-file globs (`**/tests.rs`, `**/tests/**`) are structural guards;
                    // concrete crate/file ignore paths must match at least one real workspace file.
                    if glob.starts_with("**/") {
                        continue;
                    }
                    if !any_file_matches_glob(&all_files, &glob) {
                        sink.push(
                            "DEAD_CONFIG_GLOB",
                            "RepoStructureHygiene",
                            rel.clone(),
                            ln,
                            glob.clone(),
                            format!("ast-grep rule ignore `{glob}` matches zero files in workspace."),
                            "Remove stale ignore path or update it to match current workspace files.",
                        );
                    }
                }
            }
        }
    }

    if let Ok(txt) = fs::read_to_string(&labeler_p) {
        for (ln, glob) in parse_yaml_list_globs(&txt, "any-glob-to-any-file:") {
            if glob.starts_with('!') {
                continue;
            }
            if !any_file_matches_glob(&all_files, &glob) {
                sink.push(
                    "DEAD_CONFIG_GLOB",
                    "RepoStructureHygiene",
                    ".github/labeler.yml".to_owned(),
                    ln,
                    glob.clone(),
                    format!("Labeler glob `{glob}` matches zero files in workspace."),
                    "Update `.github/labeler.yml` glob to match current paths.",
                );
            }
        }
    }

    if let Ok(txt) = fs::read_to_string(&mutants_p) {
        for (ln, glob) in parse_toml_array_globs(&txt, "examine_globs") {
            if glob.starts_with('!') {
                continue;
            }
            if !any_file_matches_glob(&all_files, &glob) {
                sink.push(
                    "DEAD_CONFIG_GLOB",
                    "RepoStructureHygiene",
                    ".config/mutants.toml".to_owned(),
                    ln,
                    glob.clone(),
                    format!("cargo-mutants examine_globs pattern `{glob}` matches zero files."),
                    "Update `.config/mutants.toml` examine_globs to current crate layout.",
                );
            }
        }
    }

    if let Ok(txt) = fs::read_to_string(&typos_p) {
        for (ln, raw_pat) in parse_toml_array_globs(&txt, "extend-exclude") {
            let trimmed = raw_pat.trim_end_matches('/');
            let is_tracked_tree = [
                "crates/",
                "docs/",
                "scripts/",
                ".github/",
                ".ast-grep/",
                ".config/",
            ]
            .iter()
            .any(|prefix| raw_pat.starts_with(prefix));
            if !is_tracked_tree {
                continue;
            }
            let dir_exists = repo_root.join(trimmed).is_dir();
            let file_exists = repo_root.join(trimmed).is_file();
            let glob_matches = if raw_pat.ends_with('/') {
                let dir_glob = format!("{trimmed}/**");
                any_file_matches_glob(&all_files, &dir_glob)
            } else {
                any_file_matches_glob(&all_files, &raw_pat)
            };
            if !dir_exists && !file_exists && !glob_matches {
                sink.push(
                    "DEAD_CONFIG_GLOB",
                    "RepoStructureHygiene",
                    "typos.toml".to_owned(),
                    ln,
                    raw_pat.clone(),
                    format!("typos.toml extend-exclude path `{raw_pat}` matches zero files in workspace."),
                    "Update `typos.toml` extend-exclude path to match current workspace layout.",
                );
            }
        }
    }
}

fn collect_all_repo_rel_files(repo_root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![repo_root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if p.is_dir() {
                if !crate::should_skip_repo_scan_dir(name) && name != "fuzz" && name != "os" {
                    stack.push(p);
                }
            } else if let Ok(rel) = p.strip_prefix(repo_root) {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    out
}

fn parse_yaml_list_globs(txt: &str, section_key: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut in_sec = false;
    let mut base_indent = 0usize;
    for (idx, raw) in txt.lines().enumerate() {
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let indent = raw.len().saturating_sub(raw.trim_start().len());
        if t == section_key {
            in_sec = true;
            base_indent = indent;
            continue;
        }
        if in_sec {
            if indent <= base_indent && !t.starts_with('-') {
                in_sec = false;
                continue;
            }
            if let Some(after) = t.strip_prefix('-') {
                let item = after
                    .trim()
                    .trim_matches(['\'', '"'])
                    .trim()
                    .replace('\\', "/");
                if !item.is_empty() {
                    out.push((idx + 1, item));
                }
            }
        }
    }
    out
}

fn parse_toml_array_globs(txt: &str, key: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut in_arr = false;
    for (idx, line) in txt.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.starts_with(key) && t.contains('[') {
            in_arr = !t.contains(']');
            for q in extract_toml_quotes(t) {
                out.push((idx + 1, q));
            }
        } else if in_arr {
            if t.contains(']') {
                in_arr = false;
            }
            for q in extract_toml_quotes(t) {
                out.push((idx + 1, q));
            }
        }
    }
    out
}

fn extract_toml_quotes(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (idx, tok) in line.split('"').enumerate() {
        if idx % 2 == 1 {
            let clean = tok.trim().replace('\\', "/");
            if !clean.is_empty() {
                out.push(clean);
            }
        }
    }
    out
}

fn any_file_matches_glob(files: &[String], pattern: &str) -> bool {
    let expanded = expand_brace_patterns(pattern);
    expanded.iter().any(|pat| {
        let p_segs: Vec<&str> = pat.split('/').filter(|s| !s.is_empty()).collect();
        files.iter().any(|f| {
            let f_segs: Vec<&str> = f.split('/').filter(|s| !s.is_empty()).collect();
            glob_segments_match(&p_segs, &f_segs)
        })
    })
}

fn expand_brace_patterns(pat: &str) -> Vec<String> {
    let Some(open) = pat.find('{') else {
        return vec![pat.to_owned()];
    };
    let Some(close_rel) = pat[open + 1..].find('}') else {
        return vec![pat.to_owned()];
    };
    let prefix = &pat[..open];
    let inner = &pat[open + 1..open + 1 + close_rel];
    let suffix = &pat[open + 1 + close_rel + 1..];
    let mut out = Vec::new();
    for alt in inner.split(',') {
        let candidate = format!("{prefix}{alt}{suffix}");
        out.extend(expand_brace_patterns(&candidate));
    }
    out
}

fn glob_segments_match(pat: &[&str], path: &[&str]) -> bool {
    if pat.is_empty() {
        return path.is_empty();
    }
    if pat[0] == "**" {
        for skip in 0..=path.len() {
            if glob_segments_match(&pat[1..], &path[skip..]) {
                return true;
            }
        }
        return false;
    }
    if path.is_empty() {
        return false;
    }
    glob_segment_match(pat[0].as_bytes(), path[0].as_bytes())
        && glob_segments_match(&pat[1..], &path[1..])
}

fn glob_segment_match(pat: &[u8], txt: &[u8]) -> bool {
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < txt.len() {
        if pi < pat.len() && (pat[pi] == b'?' || pat[pi] == txt[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}
