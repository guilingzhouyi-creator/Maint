use std::path::{Path, PathBuf};

/// Canonical resolved toolchain store roots across `CARGO_HOME`/`RUSTUP_HOME`/`NUGET_PACKAGES`,
/// `<dev_root>`, and `%USERPROFILE%`.
#[derive(Debug, Clone, Default)]
pub(crate) struct ToolchainStoreDirs {
    pub cargo: Vec<PathBuf>,
    pub rustup: Vec<PathBuf>,
    pub nuget: Vec<PathBuf>,
}

#[must_use]
pub(crate) fn resolve_toolchain_store_dirs_with_env(
    home: &Path,
    dev_root: Option<&Path>,
    cargo_home: Option<&Path>,
    rustup_home: Option<&Path>,
    nuget_packages: Option<&Path>,
) -> ToolchainStoreDirs {
    let mut dirs = ToolchainStoreDirs::default();
    if let Some(ch) = cargo_home.filter(|p| !p.as_os_str().is_empty()) {
        dirs.cargo.push(ch.to_path_buf());
    }
    if let Some(rh) = rustup_home.filter(|p| !p.as_os_str().is_empty()) {
        dirs.rustup.push(rh.to_path_buf());
    }
    if let Some(np) = nuget_packages.filter(|p| !p.as_os_str().is_empty()) {
        dirs.nuget.push(np.to_path_buf());
    }
    if let Some(dr) = dev_root.filter(|p| !p.as_os_str().is_empty()) {
        dirs.cargo.push(dr.join("cargo"));
        dirs.rustup.push(dr.join("rustup"));
        dirs.nuget.push(dr.join("nuget"));
    }
    if !home.as_os_str().is_empty() {
        dirs.cargo.push(home.join(".cargo"));
        dirs.rustup.push(home.join(".rustup"));
        dirs.nuget.push(home.join(".nuget"));
    }
    dirs
}

fn insert_root_and_canon(roots: &mut maint_core::FastHashSet<String>, p: &Path) {
    let norm = maint_core::config::normalize_win_path(p).to_ascii_lowercase();
    if !norm.is_empty() {
        roots.insert(norm);
    }
    if let Ok(canon) = std::fs::canonicalize(p) {
        let cn = maint_core::config::normalize_win_path(&canon).to_ascii_lowercase();
        if !cn.is_empty() {
            roots.insert(cn);
        }
    }
}

#[must_use]
pub(crate) fn resolve_toolchain_store_roots_with_env(
    home: &Path,
    dev_root: Option<&Path>,
    cargo_home: Option<&Path>,
    rustup_home: Option<&Path>,
    nuget_packages: Option<&Path>,
) -> maint_core::FastHashSet<String> {
    let dirs = resolve_toolchain_store_dirs_with_env(
        home,
        dev_root,
        cargo_home,
        rustup_home,
        nuget_packages,
    );
    let mut roots = maint_core::FastHashSet::default();
    for p in dirs
        .cargo
        .iter()
        .chain(dirs.rustup.iter())
        .chain(dirs.nuget.iter())
    {
        insert_root_and_canon(&mut roots, p);
    }
    roots
}

#[cfg(feature = "full-scanners")]
#[must_use]
pub(crate) fn discover_rustup_tmp_roots_with_env(
    home: &Path,
    dev_root: Option<&Path>,
    rustup_home_env: Option<&Path>,
) -> Vec<PathBuf> {
    let dirs = resolve_toolchain_store_dirs_with_env(home, dev_root, None, rustup_home_env, None);
    let mut seen: maint_core::FastHashSet<String> = maint_core::FastHashSet::default();
    let mut out = Vec::new();
    for base in dirs.rustup {
        let p = base.join("tmp");
        if !p.is_dir() {
            continue;
        }
        let key = std::fs::canonicalize(&p)
            .map(|c| maint_core::config::normalize_win_path(&c).to_ascii_lowercase())
            .unwrap_or_else(|_| maint_core::config::normalize_win_path(&p).to_ascii_lowercase());
        if seen.insert(key) {
            out.push(p);
        }
    }
    out
}
