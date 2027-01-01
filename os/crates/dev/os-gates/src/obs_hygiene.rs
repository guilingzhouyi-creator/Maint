//! Gate #33 (`OS_MODULE_CYCLE_RATCHET`) & Gate #34 (`OS_TELEMETRY_ZERO_PRIVACY_LEAK`):
//! - Gate #33 prevents intra-crate horizontal spaghetti across top-level submodules (`src/<mod>/`
//!   or `src/<mod>.rs`) via a strict Tarjan SCC ratchet (inspired by Argus `module-cycles.mjs`):
//!   cycles may only shrink or disappear, never appear in clean crates or grow in existing crates.
//! - Gate #34 enforces `TRACE_AND_RECOVERY.md` §2 zero-keystroke / zero-credential / zero-command-text
//!   privacy boundaries on every telemetry emission path.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::checks::{GateViolation, collect_rs_files, rel_path};

/// Ratchet ceiling of intra-crate cyclic top-level modules (`(crate_name, max_cyclic_modules)`).
/// Crates absent from this list MUST maintain strictly 0 intra-crate top-level module cycles.
/// Zero-slack ratchet of pre-existing intra-crate cyclic top-level modules (`(crate, max_cyclic)`).
/// Crates absent from this list (including `os-abi` and all 5 Ring 1 daemons) MUST maintain 0 cycles.
const MODULE_CYCLE_RATCHET: &[(&str, usize)] = &[
    ("os-arch-x86_64", 3),
    ("os-console", 4),
    ("os-desktop-bin", 4),
    ("os-gfx-raster", 4),
    ("os-kernel", 5),
    ("os-svc-bus", 7),
    ("os-svc-compositor", 2),
    ("os-svc-devmgr", 4),
    ("os-svc-storage", 3),
    ("os-sysd-bin", 4),
    ("os-tcb", 2),
    ("os-user-rt", 4),
];

const FORBIDDEN_TELEMETRY_PRIVACY_TOKENS: &[(&str, &str)] = &[
    ("raw_cmd", "never emit raw CLI command strings in telemetry"),
    ("user_draft", "never emit user drafts in telemetry"),
    (
        "password",
        "never emit password or secret text in telemetry",
    ),
    ("credential", "never emit credentials in telemetry"),
    (
        "permit_payload",
        "never emit capability/permit payloads in telemetry",
    ),
    (
        "keystroke_char",
        "never emit raw keystroke characters in telemetry",
    ),
];

fn top_level_mod_of(src_dir: &Path, file: &Path) -> Option<String> {
    let rel = file.strip_prefix(src_dir).ok()?;
    let mut comps = rel.components();
    let first = comps.next()?.as_os_str().to_str()?;
    if comps.next().is_none() {
        let stem = first.strip_suffix(".rs")?;
        if stem == "lib" || stem == "main" {
            return None;
        }
        return Some(stem.to_owned());
    }
    Some(first.to_owned())
}

fn extract_crate_edges(
    raw: &str,
    valid_mods: &BTreeSet<String>,
    src_mod: &str,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in raw.lines() {
        let code = line.split("//").next().unwrap_or("");
        let mut rest = code;
        while let Some(pos) = rest.find("crate::") {
            let after = &rest[pos + 7..];
            let end = after
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(after.len());
            let ident = &after[..end];
            if ident != src_mod && valid_mods.contains(ident) {
                out.insert(ident.to_owned());
            }
            rest = &after[end..];
        }
    }
    out
}

struct TarjanState<'a> {
    adj: &'a BTreeMap<String, BTreeSet<String>>,
    index: usize,
    indices: BTreeMap<String, usize>,
    lowlink: BTreeMap<String, usize>,
    stack: Vec<String>,
    on_stack: BTreeSet<String>,
    cyclic_nodes: BTreeSet<String>,
}

impl<'a> TarjanState<'a> {
    fn strongconnect(&mut self, v: &str) {
        let v_idx = self.index;
        self.index += 1;
        self.indices.insert(v.to_owned(), v_idx);
        self.lowlink.insert(v.to_owned(), v_idx);
        self.stack.push(v.to_owned());
        self.on_stack.insert(v.to_owned());

        if let Some(neighbors) = self.adj.get(v) {
            for w in neighbors {
                if !self.indices.contains_key(w.as_str()) {
                    self.strongconnect(w);
                    let w_low = self.lowlink.get(w.as_str()).copied().unwrap_or(usize::MAX);
                    if let Some(v_low) = self.lowlink.get_mut(v)
                        && w_low < *v_low
                    {
                        *v_low = w_low;
                    }
                } else if self.on_stack.contains(w.as_str()) {
                    let w_idx = self.indices.get(w.as_str()).copied().unwrap_or(usize::MAX);
                    if let Some(v_low) = self.lowlink.get_mut(v)
                        && w_idx < *v_low
                    {
                        *v_low = w_idx;
                    }
                }
            }
        }

        let is_root = self.lowlink.get(v).copied() == self.indices.get(v).copied();
        if is_root {
            let mut scc = Vec::new();
            while let Some(w) = self.stack.pop() {
                self.on_stack.remove(&w);
                let done = w == v;
                scc.push(w);
                if done {
                    break;
                }
            }
            if scc.len() >= 2 {
                for node in scc {
                    self.cyclic_nodes.insert(node);
                }
            }
        }
    }
}

pub(crate) fn check_module_cycle_ratchet(
    os_root: &Path,
    crates: &[(String, String, std::path::PathBuf)],
    out: &mut Vec<GateViolation>,
) {
    for (tier, pkg, dir) in crates {
        if tier == "dev" {
            continue;
        }
        let src_dir = dir.join("src");
        if !src_dir.is_dir() {
            continue;
        }
        let files = collect_rs_files(&src_dir);
        let mut valid_mods = BTreeSet::new();
        for f in &files {
            if let Some(m) = top_level_mod_of(&src_dir, f) {
                valid_mods.insert(m);
            }
        }
        if valid_mods.len() < 2 {
            continue;
        }
        let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for m in &valid_mods {
            adj.insert(m.clone(), BTreeSet::new());
        }
        for f in &files {
            let Some(src_mod) = top_level_mod_of(&src_dir, f) else {
                continue;
            };
            let Ok(raw) = fs::read_to_string(f) else {
                continue;
            };
            let edges = extract_crate_edges(&raw, &valid_mods, &src_mod);
            if let Some(entry) = adj.get_mut(&src_mod) {
                entry.extend(edges);
            }
        }
        let mut tarjan = TarjanState {
            adj: &adj,
            index: 0,
            indices: BTreeMap::new(),
            lowlink: BTreeMap::new(),
            stack: Vec::new(),
            on_stack: BTreeSet::new(),
            cyclic_nodes: BTreeSet::new(),
        };
        for m in &valid_mods {
            if !tarjan.indices.contains_key(m.as_str()) {
                tarjan.strongconnect(m);
            }
        }
        let ceiling = MODULE_CYCLE_RATCHET
            .iter()
            .find(|(name, _)| *name == pkg.as_str())
            .map_or(0, |(_, cap)| *cap);
        let actual = tarjan.cyclic_nodes.len();
        if actual > ceiling {
            let list: Vec<&str> = tarjan.cyclic_nodes.iter().map(String::as_str).collect();
            out.push(GateViolation {
                code: "OS_MODULE_CYCLE_RATCHET",
                file: rel_path(os_root, &src_dir),
                line: 1,
                message: format!(
                    "Crate `{pkg}` has {actual} cyclic top-level modules (ratchet ceiling {ceiling}): [{}].",
                    list.join(", ")
                ),
            });
        }
    }
}

pub(crate) fn check_telemetry_privacy_boundary(
    os_root: &Path,
    crates: &[(String, String, std::path::PathBuf)],
    out: &mut Vec<GateViolation>,
) {
    for (tier, pkg, dir) in crates {
        if tier == "dev" {
            continue;
        }
        let src_dir = dir.join("src");
        if !src_dir.is_dir() {
            continue;
        }
        for file in collect_rs_files(&src_dir) {
            let Ok(raw) = fs::read_to_string(&file) else {
                continue;
            };
            let rel = rel_path(os_root, &file);
            let is_telem_file = rel.ends_with("trace_sink.rs")
                || rel.ends_with("rescue_io.rs")
                || rel.contains("os-logd-bin/src/");
            let mut call_window = 0usize;
            for (idx, line) in raw.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                if code.contains("emit_trace_")
                    || code.contains("emit_gos1_")
                    || code.contains("sys_proc_emit_")
                {
                    call_window = 10;
                }
                let is_telem_line = is_telem_file || call_window > 0;
                if call_window > 0 {
                    call_window -= 1;
                    if code.contains(");") {
                        call_window = 0;
                    }
                }
                if !is_telem_line {
                    continue;
                }
                for &(tok, hint) in FORBIDDEN_TELEMETRY_PRIVACY_TOKENS {
                    if code.contains(tok) {
                        out.push(GateViolation {
                            code: "OS_TELEMETRY_ZERO_PRIVACY_LEAK",
                            file: rel.clone(),
                            line: idx + 1,
                            message: format!(
                                "Forbidden privacy token `{tok}` in telemetry path of `{pkg}`; {hint} (`TRACE_AND_RECOVERY.md` §2)."
                            ),
                        });
                    }
                }
            }
        }
    }
}
