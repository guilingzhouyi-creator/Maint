use super::redact::{redact_secret_text, rxs, CompactTurn};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use maint_core::config::{expand_env_vars, Policy, WorkspaceAliasCfg};
use maint_core::error::Result;
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use maint_core::math::percent_decode;
pub use maint_core::redaction::sha1_hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

fn kind_header_ac() -> &'static maint_core::AcPatternMatcher<u8> {
    static AC: OnceLock<maint_core::AcPatternMatcher<u8>> = OnceLock::new();
    AC.get_or_init(|| {
        let items: &[(&str, u8)] = &[
            ("重构", 1 << 0),
            ("架构", 1 << 0),
            ("拆解", 1 << 0),
            ("管线", 1 << 0),
            ("设计", 1 << 0),
            ("schema", 1 << 0),
            ("architecture", 1 << 0),
            ("pipeline", 1 << 0),
            ("topology", 1 << 0),
            ("design", 1 << 0),
            ("规范", 1 << 1),
            ("契约", 1 << 1),
            ("红线", 1 << 1),
            ("治理", 1 << 1),
            ("convention", 1 << 1),
            ("contract", 1 << 1),
            ("governance", 1 << 1),
            ("rule", 1 << 1),
            ("陷阱", 1 << 2),
            ("误报", 1 << 2),
            ("绕过", 1 << 2),
            ("pitfall", 1 << 2),
            ("trap", 1 << 2),
            ("workaround", 1 << 2),
            ("防", 1 << 2),
            ("fix", 1 << 3),
            ("bug", 1 << 3),
            ("error", 1 << 3),
            ("traceback", 1 << 3),
            ("failed", 1 << 3),
            ("修复", 1 << 3),
            ("报错", 1 << 3),
            ("排查", 1 << 3),
            ("故障", 1 << 3),
            ("卡死", 1 << 3),
            ("方案", 1 << 4),
            ("选型", 1 << 4),
            ("决策", 1 << 4),
            ("plan", 1 << 4),
            ("decision", 1 << 4),
            ("strategy", 1 << 4),
        ];
        // ALLOW_REASON: static `kind_header_ac` Aho-Corasick patterns built once in `OnceLock`.
        #[allow(clippy::expect_used)]
        maint_core::AcPatternMatcher::build_ascii_ci(items.iter().copied())
            .expect("static kind_header_ac")
    })
}

fn kind_body_ac() -> &'static maint_core::AcPatternMatcher<u8> {
    static AC: OnceLock<maint_core::AcPatternMatcher<u8>> = OnceLock::new();
    AC.get_or_init(|| {
        let items: &[(&str, u8)] = &[
            ("build", 1 << 0),
            ("cargo", 1 << 0),
            ("npm test", 1 << 0),
            ("traceback", 1 << 0),
            ("fix", 1 << 1),
            ("修复", 1 << 1),
            ("resolved", 1 << 1),
        ];
        // ALLOW_REASON: static `kind_body_ac` Aho-Corasick patterns built once in `OnceLock`.
        #[allow(clippy::expect_used)]
        maint_core::AcPatternMatcher::build_ascii_ci(items.iter().copied())
            .expect("static kind_body_ac")
    })
}

#[derive(Debug, Clone)]
pub struct WorkspaceNormCfg {
    pub aliases: Vec<WorkspaceAliasCfg>,
    pub code_roots: Vec<String>,
    pub extra_roots: Vec<String>,
    pub worktree_prefixes: Vec<String>,
    pub code_root_depth: usize,
}

impl Default for WorkspaceNormCfg {
    fn default() -> Self {
        Self {
            aliases: Vec::new(),
            code_roots: Vec::new(),
            extra_roots: Vec::new(),
            worktree_prefixes: Vec::new(),
            code_root_depth: 2,
        }
    }
}

struct PreparedNormCfg {
    aliases: Vec<(String, String, String)>,
    extra_roots: Vec<(String, String, String)>,
    code_roots: Vec<(String, String, String, String)>,
}

fn norm_cfg_hash(cfg: &WorkspaceNormCfg) -> u64 {
    let mut h = 14_695_981_039_346_656_037_u64;
    let mut mix = |s: &str| {
        for &b in s.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(1_099_511_628_211);
        }
        h ^= 0xff;
        h = h.wrapping_mul(1_099_511_628_211);
    };
    for a in &cfg.aliases {
        mix(&a.from);
        mix(&a.to);
    }
    mix("EXTRA");
    for e in &cfg.extra_roots {
        mix(e);
    }
    mix("CODE");
    for c in &cfg.code_roots {
        mix(c);
    }
    h
}

fn get_prepared_norm(cfg: &WorkspaceNormCfg) -> Arc<PreparedNormCfg> {
    static CACHE: OnceLock<Mutex<maint_core::pool::BoundedLruCache<u64, Arc<PreparedNormCfg>>>> =
        OnceLock::new();
    let key = norm_cfg_hash(cfg);
    let pool = CACHE.get_or_init(|| Mutex::new(maint_core::pool::BoundedLruCache::new(8)));
    if let Ok(mut guard) = pool.lock() {
        if let Some(hit) = guard.get(&key) {
            return hit;
        }
    }
    let aliases = cfg
        .aliases
        .iter()
        .filter_map(|a| {
            let fl = decode_uri_or_path(&a.from)
                .replace('\\', "/")
                .trim_end_matches('/')
                .to_ascii_lowercase();
            (!fl.is_empty()).then(|| {
                let fl_slash = format!("{fl}/");
                (fl, fl_slash, decode_uri_or_path(&a.to))
            })
        })
        .collect();
    let extra_roots = cfg
        .extra_roots
        .iter()
        .filter_map(|er| {
            let clean = decode_uri_or_path(er);
            let kl = clean
                .replace('\\', "/")
                .trim_end_matches('/')
                .to_ascii_lowercase();
            (!kl.is_empty()).then(|| {
                let kl_slash = format!("{kl}/");
                (kl, kl_slash, clean)
            })
        })
        .collect();
    let code_roots = cfg
        .code_roots
        .iter()
        .filter_map(|cr| {
            let cont_clean = decode_uri_or_path(cr);
            let cont_slash = cont_clean
                .replace('\\', "/")
                .trim_end_matches('/')
                .to_owned();
            if cont_slash.is_empty() {
                return None;
            }
            let low = cont_slash.to_ascii_lowercase();
            let low_slash = format!("{low}/");
            let pfx = format!("{cont_slash}/");
            let back = cont_slash.replace('/', "\\");
            Some((low_slash, pfx, cont_slash, back))
        })
        .collect();
    let prep = Arc::new(PreparedNormCfg {
        aliases,
        extra_roots,
        code_roots,
    });
    if let Ok(mut guard) = pool.lock() {
        guard.insert(key, Arc::clone(&prep));
    }
    prep
}

impl WorkspaceNormCfg {
    /// Build workspace normalization rules strictly from `Policy` and resolved runtime directories.
    #[must_use]
    pub fn from_policy(policy: &Policy, main_dir: &Path, out_dir: &Path) -> Self {
        let mut extra_roots = Vec::new();
        for raw in &policy.extra_workspace_roots {
            let ex = expand_env_vars(raw);
            if !ex.trim().is_empty() {
                extra_roots.push(ex);
            }
        }
        for p in [main_dir, out_dir] {
            let s = p.display().to_string();
            if !s.trim().is_empty() {
                extra_roots.push(s);
            }
        }
        if let Ok(plane) = maint_core::global_config_plane_pool().snapshot_for(main_dir) {
            if plane.network.profile.enabled || plane.network.is_ports_configured() {
                let setup = plane.network.resolved_proxy_setup_dir_in(main_dir);
                if setup.exists() {
                    extra_roots.push(setup.display().to_string());
                }
            }
        }
        let mut aliases: Vec<WorkspaceAliasCfg> = policy
            .workspace_aliases
            .iter()
            .filter(|a| !a.from.trim().is_empty() && !a.to.trim().is_empty())
            .map(|a| WorkspaceAliasCfg {
                from: expand_env_vars(&a.from),
                to: expand_env_vars(&a.to),
            })
            .collect();
        aliases.sort_by_key(|a| std::cmp::Reverse(a.from.len()));
        let mut worktree_prefixes: Vec<String> = Vec::new();
        if let Ok(cat) = maint_core::cached_agent_catalog(main_dir) {
            for ad in &cat.adapters {
                for wt in &ad.worktree_dirs {
                    let norm = expand_env_vars(wt)
                        .trim()
                        .trim_start_matches("~/")
                        .trim_start_matches("~\\")
                        .replace('\\', "/")
                        .trim_matches('/')
                        .to_ascii_lowercase();
                    if !norm.is_empty() {
                        let needle = format!("/{norm}/");
                        if !worktree_prefixes.contains(&needle) {
                            worktree_prefixes.push(needle);
                        }
                    }
                }
            }
        }
        Self {
            aliases,
            code_roots: policy
                .code_roots
                .iter()
                .map(|r| expand_env_vars(r))
                .filter(|s| !s.trim().is_empty())
                .collect(),
            extra_roots,
            worktree_prefixes,
            code_root_depth: 2,
        }
    }

    fn is_candidate_path(&self, low_slash: &str) -> bool {
        let prep = get_prepared_norm(self);
        if prep
            .aliases
            .iter()
            .any(|(fl, fl_s, _)| low_slash == fl || low_slash.starts_with(fl_s.as_str()))
        {
            return true;
        }
        if prep
            .extra_roots
            .iter()
            .any(|(kl, kl_s, _)| low_slash == kl || low_slash.starts_with(kl_s.as_str()))
        {
            return true;
        }
        prep.code_roots
            .iter()
            .any(|(low_s, _, _, _)| low_slash.starts_with(low_s.as_str()))
    }
}

#[inline]
#[must_use]
pub fn parse_ts_i64(n: i64) -> f64 {
    let f = n as f64;
    if f > 1e12 {
        f / 1000.0
    } else {
        f
    }
}

#[must_use]
pub fn parse_ts_str(s: &str) -> f64 {
    let st = s.trim();
    if st.is_empty() || st.starts_with("0001-01-01") {
        return 0.0;
    }
    if let Ok(num) = st.parse::<f64>() {
        return if num > 1e12 { num / 1000.0 } else { num };
    }
    parse_utc_flex(st)
        .map(|d| d.timestamp() as f64 + (d.timestamp_subsec_nanos() as f64 / 1e9))
        .unwrap_or(0.0)
}

#[must_use]
pub fn parse_ts_flex(raw_opt: Option<&Value>) -> f64 {
    let Some(v) = raw_opt else { return 0.0 };
    if let Some(n) = v.as_f64() {
        return if n > 1e12 { n / 1000.0 } else { n };
    }
    let Some(s) = v.as_str() else { return 0.0 };
    parse_ts_str(s)
}

#[must_use]
pub fn decode_uri_or_path(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let mut u = raw.trim().trim_matches('"').trim_matches('\'').to_owned();
    if let Some(stripped) = u.strip_prefix(r"\\?\") {
        u = stripped.to_owned();
    }
    if u.get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("file:///"))
    {
        u = percent_decode(&u[8..]);
    }
    u = u.replace('/', "\\").trim_end_matches('\\').to_owned();
    let bytes = u.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let lower_drv = (bytes[0] as char).to_ascii_lowercase();
        u = format!("{lower_drv}{}", &u[1..]);
    }
    u
}

#[must_use]
pub fn normalize_to_repo_root_with(path_str: &str, cfg: &WorkspaceNormCfg) -> String {
    let p = decode_uri_or_path(path_str);
    if p.is_empty() {
        return String::new();
    }
    let p_slash = p.replace('\\', "/");
    let low = p_slash.to_ascii_lowercase();
    let worktree_tail = if cfg.worktree_prefixes.is_empty() {
        low.split_once("/.gemini/antigravity/worktrees/")
            .or_else(|| low.split_once("/workbuddy/worktrees/"))
            .or_else(|| low.split_once("/.workbuddy/worktrees/"))
            .map(|(_, t)| t)
    } else {
        cfg.worktree_prefixes
            .iter()
            .find_map(|pfx| low.split_once(pfx.as_str()).map(|(_, t)| t))
            .or_else(|| low.split_once("/worktrees/").map(|(_, t)| t))
    };
    if let Some(tail) = worktree_tail {
        let seg = tail.trim_start_matches('/').split('/').next().unwrap_or("");
        if !seg.is_empty() {
            let max_depth = cfg.code_root_depth.clamp(1, 4);
            for cr in &cfg.code_roots {
                let base = Path::new(cr);
                let cand = base.join(seg);
                if cand.is_dir() {
                    return cand.display().to_string();
                }
                if max_depth > 1 {
                    let mut frontier = vec![base.to_path_buf()];
                    for _ in 1..max_depth {
                        let mut next_frontier = Vec::new();
                        for dir in &frontier {
                            if let Ok(rd) = std::fs::read_dir(dir) {
                                for ent in rd.flatten() {
                                    let p = ent.path();
                                    if !p.is_dir() {
                                        continue;
                                    }
                                    let sub = p.join(seg);
                                    if sub.is_dir() {
                                        return sub.display().to_string();
                                    }
                                    next_frontier.push(p);
                                }
                            }
                        }
                        if next_frontier.is_empty() {
                            break;
                        }
                        frontier = next_frontier;
                    }
                }
            }
            return format!("(worktree:{seg})");
        }
    }
    let prep = get_prepared_norm(cfg);
    for (fl, fl_s, to_clean) in &prep.aliases {
        if low == *fl || low.starts_with(fl_s.as_str()) {
            return to_clean.clone();
        }
    }
    for (kl, kl_s, clean) in &prep.extra_roots {
        if low == *kl || low.starts_with(kl_s.as_str()) {
            return clean.clone();
        }
    }
    for (_, cont_pfx, _, cont_back) in &prep.code_roots {
        if p_slash
            .get(..cont_pfx.len())
            .is_some_and(|pref| pref.eq_ignore_ascii_case(cont_pfx))
        {
            let rest = p_slash[cont_pfx.len()..].trim_start_matches('/');
            let seg = rest.split('/').next().unwrap_or("");
            if !seg.is_empty() && !seg.starts_with('.') {
                return format!("{cont_back}\\{seg}");
            }
        }
    }
    p
}

#[must_use]
pub fn infer_workspace_from_texts_with(
    texts: &[String],
    explicit: &[String],
    cfg: &WorkspaceNormCfg,
) -> (String, Vec<String>) {
    infer_workspace_from_text_slices_with(&[texts], explicit, cfg)
}

#[must_use]
pub fn infer_workspace_from_text_slices_with(
    groups: &[&[String]],
    explicit: &[String],
    cfg: &WorkspaceNormCfg,
) -> (String, Vec<String>) {
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut all_raw: Vec<String> = Vec::new();
    for e in explicit {
        let d = decode_uri_or_path(e);
        if !d.is_empty() {
            all_raw.push(d.clone());
            let r = normalize_to_repo_root_with(&d, cfg);
            if !r.is_empty() {
                *counts.entry(r).or_insert(0) += 10;
            }
        }
    }
    let rx = rxs();
    for text in groups.iter().flat_map(|g| g.iter()).take(40) {
        for cap in rx.ws_path.captures_iter(text) {
            let cand = decode_uri_or_path(&cap[1]);
            let low = cand.replace('\\', "/").to_ascii_lowercase();
            if cfg.is_candidate_path(&low) {
                let r = normalize_to_repo_root_with(&cand, cfg);
                if !r.is_empty() {
                    *counts.entry(r).or_insert(0) += 1;
                }
            }
        }
    }
    let best = counts
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)))
        .map(|(k, _)| k)
        .unwrap_or_else(|| "(no-workspace)".to_owned());
    (best, all_raw)
}

#[derive(Debug, Clone)]
pub struct EngineeringArtifacts {
    pub headings: Vec<String>,
    pub file_paths: Vec<String>,
    pub symbols: Vec<String>,
    pub commands: Vec<String>,
    pub kind_hint: String,
    pub signal_score: u32,
    pub conclusions: Vec<String>,
    pub errors_count: usize,
    pub errors_sample: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct ExtractArtifactsInput<'a> {
    pub aliases: &'a [WorkspaceAliasCfg],
    pub user_msgs: &'a [String],
    pub assistant_msgs: &'a [String],
    pub commands: &'a [String],
    pub raw_paths: &'a [String],
    pub workspace: &'a str,
    pub title: &'a str,
    pub errors: &'a [String],
    pub noise_keywords: &'a [String],
}

/// Extract headings, workspace-relative paths, domain symbols, signal score (0..100) and conclusions.
#[must_use]
pub fn extract_engineering_artifacts(inp: &ExtractArtifactsInput<'_>) -> EngineeringArtifacts {
    let &ExtractArtifactsInput {
        aliases,
        user_msgs,
        assistant_msgs,
        commands,
        raw_paths,
        workspace,
        title,
        errors,
        noise_keywords,
    } = inp;
    let mut all_parts: Vec<&str> = Vec::with_capacity(2 + user_msgs.len() + 6 + commands.len());
    all_parts.push(title);
    for u in user_msgs {
        all_parts.push(u);
    }
    let a_tail = assistant_msgs.len().saturating_sub(6);
    for a in &assistant_msgs[a_tail..] {
        all_parts.push(a);
    }
    for c in commands {
        all_parts.push(c);
    }
    let rx = rxs();

    // Headings
    let mut headings = Vec::new();
    let mut seen_h: HashSet<String> = HashSet::new();
    let h_start = assistant_msgs.len().saturating_sub(8);
    for am in &assistant_msgs[h_start..] {
        for cap in rx.heading.captures_iter(am) {
            let h = redact_secret_text(&cap[2], 100, true);
            if !h.is_empty() && seen_h.insert(h.to_ascii_lowercase()) && headings.len() < 12 {
                headings.push(h);
            }
        }
    }

    // Relative paths
    let mut fp_counts: HashMap<String, usize> = HashMap::new();
    let ws_low = workspace.replace('\\', "/").to_ascii_lowercase();
    let ws_trim = ws_low.trim_end_matches('/').to_owned();
    let mut strip_prefixes: Vec<String> = if !ws_trim.is_empty() && ws_trim != "(no-workspace)" {
        vec![ws_trim.clone()]
    } else {
        Vec::new()
    };
    for WorkspaceAliasCfg { from, to } in aliases {
        let to_norm = decode_uri_or_path(to).replace('\\', "/");
        if to_norm.trim_end_matches('/').eq_ignore_ascii_case(&ws_trim) {
            let from_norm = decode_uri_or_path(from)
                .replace('\\', "/")
                .trim_end_matches('/')
                .to_ascii_lowercase();
            if !from_norm.is_empty() {
                strip_prefixes.push(from_norm);
            }
        }
    }
    strip_prefixes.sort_by_key(|p| std::cmp::Reverse(p.len()));

    for rp in raw_paths {
        let mut n = decode_uri_or_path(rp).replace('\\', "/");
        let low_n = n.to_ascii_lowercase();
        if n.is_empty()
            || n.len() > 180
            || low_n.contains(".system_generated")
            || low_n.contains("/temp/")
            || low_n.ends_with("/brain")
        {
            continue;
        }
        for spfx in &strip_prefixes {
            if low_n == *spfx {
                n.clear();
                break;
            }
            if low_n.starts_with(spfx.as_str()) && low_n.as_bytes().get(spfx.len()) == Some(&b'/') {
                n = n[spfx.len() + 1..].to_owned();
                break;
            }
        }
        if !n.is_empty() && (n.contains('/') || n.contains('.')) {
            *fp_counts.entry(n).or_insert(0) += 1;
        }
    }
    for part in &all_parts {
        for cap in rx.rel_file.captures_iter(part) {
            let fp = &cap[1];
            if !fp.starts_with("http") && !fp.to_ascii_lowercase().contains("brain/") {
                *fp_counts.entry(fp.to_owned()).or_insert(0) += 1;
            }
        }
    }
    let file_paths: Vec<String> = maint_core::select_top_k_unstable_by(fp_counts, 12, |a, b| {
        b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0))
    })
    .into_iter()
    .map(|(k, _)| k)
    .collect();

    // Symbols
    let mut sym_counts: HashMap<String, usize> = HashMap::new();
    for part in &all_parts {
        for m in rx.symbol_err.find_iter(part) {
            *sym_counts.entry(m.as_str().to_owned()).or_insert(0) += 1;
        }
    }
    let symbols: Vec<String> = maint_core::select_top_k_unstable_by(sym_counts, 12, |a, b| {
        b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0))
    })
    .into_iter()
    .map(|(k, _)| k)
    .collect();

    // Kind classification (single-pass ASCII-CI Aho-Corasick without allocating joined blobs)
    let hdr_ac = kind_header_ac();
    let mut kind_mask = hdr_ac.fold_overlapping(title.as_bytes(), 0u8, |acc, bit| acc | bit);
    for h in headings.iter().take(6) {
        kind_mask = hdr_ac.fold_overlapping(h.as_bytes(), kind_mask, |acc, bit| acc | bit);
    }
    for u in user_msgs.iter().take(2) {
        kind_mask = hdr_ac.fold_overlapping(u.as_bytes(), kind_mask, |acc, bit| acc | bit);
    }
    let kind_hint = if (kind_mask & (1 << 0)) != 0 {
        "architecture"
    } else if (kind_mask & (1 << 1)) != 0 {
        "convention"
    } else if (kind_mask & (1 << 2)) != 0 {
        "pitfall"
    } else if (kind_mask & (1 << 3)) != 0 {
        "build_fix"
    } else if (kind_mask & (1 << 4)) != 0 {
        "decision"
    } else {
        let b_ac = kind_body_ac();
        let body_mask = all_parts.iter().fold(0u8, |acc, part| {
            b_ac.fold_overlapping(part.as_bytes(), acc, |m, bit| m | bit)
        });
        if (body_mask & 0b11) == 0b11 {
            "build_fix"
        } else {
            "note"
        }
    }
    .to_owned();

    // Conclusions
    let mut conclusions: Vec<String> = Vec::new();
    let c_start = assistant_msgs.len().saturating_sub(5);
    let mut used_chars = 0usize;
    for am in assistant_msgs[c_start..].iter().rev() {
        let cleaned = redact_secret_text(am, 1400, false);
        let clen = cleaned.chars().count();
        if clen < 40 {
            continue;
        }
        if used_chars + clen > 2400 && !conclusions.is_empty() {
            break;
        }
        used_chars += clen;
        conclusions.push(cleaned);
    }
    conclusions.reverse();

    // Signal score 0..100
    let mut score: i32 = 0;
    let ws_low_s = workspace.to_ascii_lowercase();
    let has_code_ws = !workspace.is_empty()
        && workspace != "(no-workspace)"
        && !ws_low_s.starts_with("(worktree:")
        && workspace.len() > 3
        && (workspace.contains('\\') || workspace.contains('/'));
    if has_code_ws {
        score += 25;
    }
    if user_msgs.len() >= 3 {
        score += 10;
    } else if !user_msgs.is_empty() {
        score += 5;
    }
    if used_chars >= 600 {
        score += 20;
    } else if used_chars >= 220 {
        score += 12;
    }
    let repo_files_cnt = file_paths
        .iter()
        .filter(|f| !f.to_ascii_lowercase().starts_with("users/"))
        .count();
    if repo_files_cnt >= 3 {
        score += 20;
    } else if repo_files_cnt >= 1 {
        score += 10;
    }
    if symbols.len() >= 2 {
        score += 15;
    } else if !symbols.is_empty() || commands.len() >= 2 {
        score += 8;
    }
    if headings.len() >= 2 {
        score += 10;
    } else if !headings.is_empty() {
        score += 5;
    }
    let hit_noise = if noise_keywords.is_empty() {
        static DEFAULT_NOISE_MATCHER: std::sync::OnceLock<
            Option<maint_core::AcPatternMatcher<()>>,
        > = std::sync::OnceLock::new();
        DEFAULT_NOISE_MATCHER
            .get_or_init(|| {
                let kws: Vec<&str> = maint_core::config::default_agent_catalog_doc()
                    .default_noise_keywords
                    .iter()
                    .map(|k| k.trim())
                    .filter(|k| !k.is_empty())
                    .collect();
                if kws.is_empty() {
                    None
                } else {
                    maint_core::AcPatternMatcher::build_ascii_ci(kws.into_iter().map(|k| (k, ())))
                }
            })
            .as_ref()
            .is_some_and(|ac| all_parts.iter().any(|p| ac.is_match(p.as_bytes())))
    } else {
        maint_core::AcPatternMatcher::build_ascii_ci(
            noise_keywords
                .iter()
                .map(|k| k.trim())
                .filter(|k| !k.is_empty())
                .map(|k| (k, ())),
        )
        .is_some_and(|ac| all_parts.iter().any(|p| ac.is_match(p.as_bytes())))
    };
    if hit_noise {
        score = (score - 60).max(0);
    }

    EngineeringArtifacts {
        headings,
        file_paths,
        symbols,
        commands: commands
            .iter()
            .take(8)
            .map(|c| redact_secret_text(c, 160, true))
            .collect(),
        kind_hint,
        signal_score: score.min(100) as u32,
        conclusions,
        errors_count: errors.len(),
        errors_sample: errors
            .iter()
            .take(3)
            .map(|e| redact_secret_text(e, 200, true))
            .collect(),
    }
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct SubagentDescriptorMeta {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub type_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role_label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub state: String,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub spawn_step_index: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct ChildSubagentRollupItem {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role_label: String,
    pub signal_score: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conclusions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DistilledTokens {
    #[serde(rename = "in")]
    pub in_tok: i64,
    #[serde(rename = "out")]
    pub out_tok: i64,
    pub cache: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DistilledDigest {
    pub schema: u32,
    pub agent: String,
    pub id: String,
    pub title: String,
    pub role: String,
    #[serde(rename = "parentId")]
    pub parent_id: String,
    pub workspace: String,
    #[serde(rename = "lastModifiedTs")]
    pub last_modified_ts: f64,
    #[serde(rename = "stepCount")]
    pub step_count: usize,
    #[serde(rename = "transcriptLines")]
    pub transcript_lines: usize,
    pub requests: i64,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub models: Vec<String>,
    pub tokens: DistilledTokens,
    #[serde(
        rename = "topTools",
        skip_serializing_if = "BTreeMap::is_empty",
        default
    )]
    pub top_tools: BTreeMap<String, usize>,
    pub headings: Vec<String>,
    #[serde(rename = "filePaths")]
    pub file_paths: Vec<String>,
    pub symbols: Vec<String>,
    pub commands: Vec<String>,
    #[serde(rename = "kindHint")]
    pub kind_hint: String,
    #[serde(rename = "signalScore")]
    pub signal_score: u32,
    #[serde(rename = "userHead")]
    pub user_head: Vec<String>,
    pub conclusions: Vec<String>,
    pub dialogue: Vec<CompactTurn>,
    #[serde(rename = "errorsCount")]
    pub errors_count: usize,
    #[serde(rename = "errorsSample")]
    pub errors_sample: Vec<String>,
    #[serde(
        rename = "subagentMeta",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub subagent_meta: Option<SubagentDescriptorMeta>,
    #[serde(
        rename = "subagentRollups",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub subagent_rollups: Vec<ChildSubagentRollupItem>,
}

/// Write compacted V3 dialogue digest atomically as `<out>.json.gz`.
pub fn write_distilled_gz(digest: &DistilledDigest, out_gz: &Path) -> Result<()> {
    if let Some(parent) = out_gz.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let tmp_path = out_gz.with_extension("tmp");
    {
        let f = File::create(&tmp_path)?;
        let bw = BufWriter::with_capacity(maint_core::config::catalog::DEFAULT_IO_BUF_BYTES, f);
        let mut gz = GzEncoder::new(bw, Compression::new(6));
        serde_json::to_writer(&mut gz, digest)?;
        gz.flush()?;
        let bw = gz.finish()?;
        let f = bw
            .into_inner()
            .map_err(|e| std::io::Error::new(e.error().kind(), e.to_string()))?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp_path, out_gz)?;
    Ok(())
}

/// Read and decode a distilled `.json.gz` capsule back into `DistilledDigest`.
pub fn read_distilled_gz(in_gz: &Path) -> Result<DistilledDigest> {
    let f = File::open(in_gz)?;
    let dec = GzDecoder::new(BufReader::with_capacity(
        maint_core::config::catalog::DEFAULT_IO_BUF_BYTES,
        f,
    ));
    let reader = BufReader::with_capacity(maint_core::config::catalog::DEFAULT_IO_BUF_BYTES, dec);
    let parsed: DistilledDigest = serde_json::from_reader(reader)?;
    Ok(parsed)
}
