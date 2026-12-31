use maint_core::config::Policy;
use std::fs;
use std::path::Path;

#[doc(hidden)]
pub struct LzxPolicyMatcher<'a> {
    policy: &'a Policy,
    home_low: String,
    blocked_sub_ac: Option<maint_core::AcPatternMatcher<()>>,
    agent_sub_ac: Option<maint_core::AcPatternMatcher<()>>,
    blocked_trie: maint_core::PathPrefixTrie,
    adapter_trie: maint_core::PathPrefixTrie,
    adapter_paths: Vec<(String, String)>,
}

fn push_normalized_prefix_and_canon(out: &mut Vec<String>, p: &Path) {
    let n = maint_core::config::normalize_win_path(p).to_ascii_lowercase();
    if !n.is_empty() && !out.iter().any(|existing| existing == &n) {
        out.push(n);
    }
    if let Ok(canon) = fs::canonicalize(p) {
        let cn = maint_core::config::normalize_win_path(&canon).to_ascii_lowercase();
        if !cn.is_empty() && !out.iter().any(|existing| existing == &cn) {
            out.push(cn);
        }
    }
}

fn collect_blocked_toolchain_prefixes_with_env(
    dev_root: Option<&Path>,
    home: &Path,
    cargo_home: Option<&Path>,
    rustup_home: Option<&Path>,
    nuget_packages: Option<&Path>,
) -> Vec<String> {
    let dirs = maint_observe::clean_catalog::resolve_toolchain_store_dirs_with_env(
        home,
        dev_root,
        cargo_home,
        rustup_home,
        nuget_packages,
    );
    let mut out = Vec::new();
    for p in dirs.cargo {
        push_normalized_prefix_and_canon(&mut out, &p.join("bin"));
    }
    for p in dirs.rustup {
        push_normalized_prefix_and_canon(&mut out, &p.join("toolchains"));
    }
    for p in dirs.nuget {
        push_normalized_prefix_and_canon(&mut out, &p);
    }
    out
}

impl<'a> LzxPolicyMatcher<'a> {
    pub(crate) fn new(policy: &'a Policy, main_dir: &Path, home: &Path) -> Self {
        let dev_root = policy.resolved_dev_drive();
        let cargo_env = std::env::var_os("CARGO_HOME").map(std::path::PathBuf::from);
        let rustup_env = std::env::var_os("RUSTUP_HOME").map(std::path::PathBuf::from);
        let nuget_env = std::env::var_os("NUGET_PACKAGES").map(std::path::PathBuf::from);
        Self::new_with_env(
            policy,
            main_dir,
            home,
            dev_root.as_deref(),
            cargo_env.as_deref(),
            rustup_env.as_deref(),
            nuget_env.as_deref(),
        )
    }

    pub fn new_with_env(
        policy: &'a Policy,
        main_dir: &Path,
        home: &Path,
        dev_root: Option<&Path>,
        cargo_home: Option<&Path>,
        rustup_home: Option<&Path>,
        nuget_packages: Option<&Path>,
    ) -> Self {
        let home_low = maint_core::config::normalize_win_path(home).to_ascii_lowercase();
        let mut blocked_prefixes_raw = collect_blocked_toolchain_prefixes_with_env(
            dev_root,
            home,
            cargo_home,
            rustup_home,
            nuget_packages,
        );
        if let Ok(plane) = maint_core::global_config_plane_pool().snapshot_for(main_dir)
            && plane.network.profile.enabled
        {
            let ps =
                maint_core::config::normalize_win_path(&plane.network.resolved_proxy_setup_dir());
            if !ps.is_empty() {
                blocked_prefixes_raw.push(ps);
            }
        }
        let blocked_trie = maint_core::PathPrefixTrie::compile(&blocked_prefixes_raw);

        let blocked_sub_ac = maint_core::AcPatternMatcher::build_ascii_ci(
            maint_core::platform_ports()
                .profile
                .compression_blocked_substrings()
                .iter()
                .copied()
                .chain(
                    policy
                        .autogc
                        .lzx_blocked_substrings_extra
                        .iter()
                        .map(|s| s.trim()),
                )
                .filter(|s| !s.is_empty())
                .map(|s| (s, ())),
        );
        let cat_doc = maint_core::cached_agent_catalog(main_dir)
            .map(|a| (*a).clone())
            .unwrap_or_else(|_| {
                maint_core::config::session_cfg::default_agent_catalog_doc().clone()
            });
        let agent_dot_dirs = maint_core::config::catalog::collect_agent_dot_dirs(&cat_doc);
        let agent_sub_ac = maint_core::AcPatternMatcher::build_ascii_ci(
            agent_dot_dirs.iter().map(|s| (s.as_str(), ())),
        );

        let mut adapter_paths = Vec::new();
        let mut adapter_raw_paths = Vec::new();
        let effective_adapters = {
            let roam_dir = maint_core::host_user_dirs().config_dir;
            maint_observe::discovery::resolve_effective_adapters_for_home(
                Some(policy),
                home,
                &roam_dir,
                Some(main_dir),
            )
        };
        for ad in &effective_adapters {
            if !ad.enabled {
                continue;
            }
            for sp_raw in ad.archive_dirs.iter().chain(ad.store_paths.iter()) {
                let resolved = maint_core::expand_home_and_env(sp_raw, home);
                let sp = maint_core::config::normalize_win_path(&resolved).to_ascii_lowercase();
                if !sp.is_empty() {
                    adapter_raw_paths.push(sp.clone());
                    adapter_paths.push((sp, ad.id.clone()));
                }
            }
        }
        let adapter_trie = maint_core::PathPrefixTrie::compile(&adapter_raw_paths);

        Self {
            policy,
            home_low,
            blocked_sub_ac,
            agent_sub_ac,
            blocked_trie,
            adapter_trie,
            adapter_paths,
        }
    }

    fn matches_dir_prefix(norm_low: &str, dir_low: &str) -> bool {
        norm_low == dir_low
            || (norm_low.len() > dir_low.len()
                && norm_low.starts_with(dir_low)
                && norm_low.as_bytes()[dir_low.len()] == b'\\')
    }

    pub fn is_blocked(&self, path: &Path) -> bool {
        let norm = maint_core::config::normalize_win_path(path).to_ascii_lowercase();
        if norm.is_empty() {
            return true;
        }
        if self
            .blocked_sub_ac
            .as_ref()
            .is_some_and(|ac| ac.is_match(norm.as_bytes()))
        {
            return true;
        }
        if self.blocked_trie.non_empty_prefix_count() > 0
            && self.blocked_trie.contains_or_is_descendant(path)
        {
            return true;
        }
        if path.extension().and_then(|s| s.to_str()).is_some_and(|e| {
            e.eq_ignore_ascii_case("exe")
                || e.eq_ignore_ascii_case("dll")
                || e.eq_ignore_ascii_case("sys")
        }) {
            return true;
        }
        let in_adapter_store = self.adapter_trie.non_empty_prefix_count() > 0
            && self.adapter_trie.contains_or_is_descendant(path);
        let in_agent_session_store = in_adapter_store
            || self
                .agent_sub_ac
                .as_ref()
                .is_some_and(|ac| ac.is_match(norm.as_bytes()));
        if in_agent_session_store {
            return !self.home_low.is_empty()
                && !Self::matches_dir_prefix(&norm, &self.home_low)
                && self.policy.is_protected_path(path);
        }
        self.policy.is_protected_path(path)
    }

    pub(super) fn classify_source(&self, raw: &str) -> String {
        let norm = maint_core::config::normalize_win_path(Path::new(raw)).to_ascii_lowercase();
        for (sp, id) in &self.adapter_paths {
            if Self::matches_dir_prefix(&norm, sp) {
                return id.clone();
            }
        }
        "otherAgents".to_owned()
    }
}

#[doc(hidden)]
pub fn is_system_blocked_for_lzx(policy: &Policy, home: &Path, path: &Path) -> bool {
    LzxPolicyMatcher::new(policy, home, home).is_blocked(path)
}

#[doc(hidden)]
pub fn classify_lzx_source_with_policy(policy: &Policy, home: &Path, raw: &str) -> String {
    LzxPolicyMatcher::new(policy, home, home).classify_source(raw)
}
