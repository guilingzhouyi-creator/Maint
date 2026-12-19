use serde::Serialize;
use std::collections::{BTreeMap, HashSet};

/// Resolve executables in `PATH` without spawning `where.exe` (skips empty stubs & Store Python aliases).
#[must_use]
pub fn find_path_executables(commands: &[&str]) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = commands
        .iter()
        .map(|&cmd| (cmd.to_owned(), Vec::new()))
        .collect();
    if commands.is_empty() {
        return out;
    }

    let raw_path = std::env::var("PATH").unwrap_or_default();
    let mut path_dirs = Vec::new();
    let mut seen_dirs = HashSet::new();
    for seg in raw_path.split(';') {
        let clean = seg.trim().trim_matches('"').trim_end_matches('\\');
        if clean.is_empty() {
            continue;
        }
        if seen_dirs.insert(clean.to_ascii_lowercase()) {
            path_dirs.push(clean.to_owned());
        }
    }

    let raw_ext = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_owned());
    let exts: Vec<String> = raw_ext
        .split(';')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let mut targets: std::collections::HashMap<String, (usize, usize)> =
        std::collections::HashMap::with_capacity(commands.len() * exts.len().max(1));
    for (cmd_idx, &cmd) in commands.iter().enumerate() {
        let cmd_low = cmd.to_ascii_lowercase();
        for (ext_idx, ext) in exts.iter().enumerate() {
            targets
                .entry(format!("{cmd_low}{ext}"))
                .or_insert((cmd_idx, ext_idx));
        }
    }

    let mut per_cmd_hits: Vec<Vec<String>> = vec![Vec::new(); commands.len()];
    for dir in &path_dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        let dir_low = dir.to_ascii_lowercase();
        let is_windows_apps = dir_low.ends_with(r"\microsoft\windowsapps")
            || dir_low.contains(r"\microsoft\windowsapps\");
        let mut best_in_dir: Vec<Option<(usize, String)>> = vec![None; commands.len()];

        for entry in entries.flatten() {
            let fname = entry.file_name();
            let fname_low = fname.to_string_lossy().to_ascii_lowercase();
            let Some(&(cmd_idx, ext_idx)) = targets.get(&fname_low) else {
                continue;
            };
            if best_in_dir[cmd_idx]
                .as_ref()
                .is_some_and(|(cur_ext, _)| *cur_ext <= ext_idx)
            {
                continue;
            }
            if is_windows_apps && fname_low.starts_with("python") {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_file() && meta.len() > 0 {
                let full_path = entry.path().to_string_lossy().into_owned();
                best_in_dir[cmd_idx] = Some((ext_idx, full_path));
            }
        }

        for (cmd_idx, hit) in best_in_dir.into_iter().enumerate() {
            if let Some((_, full_path)) = hit {
                per_cmd_hits[cmd_idx].push(full_path);
            }
        }
    }

    for (cmd_idx, &cmd) in commands.iter().enumerate() {
        out.insert(cmd.to_owned(), std::mem::take(&mut per_cmd_hits[cmd_idx]));
    }
    out
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PathCollisionGroup {
    pub command: String,
    pub active_path: String,
    pub shadowed_paths: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PathShadowAudit {
    pub path_dirs_scanned: usize,
    pub collision_count: usize,
    pub groups: Vec<PathCollisionGroup>,
}

/// Pure-Rust `PATH` precedence probe finding CLI/runtime commands shadowed by multiple distinct installations.
#[must_use]
pub fn scan_path_executable_collisions(max_groups: usize) -> PathShadowAudit {
    scan_path_executable_collisions_with(
        maint_core::config::catalog::DEFAULT_PATH_FOCUS_CMDS,
        max_groups,
    )
}

/// Parameterized `PATH` executable precedence collision probe prioritizing an arbitrary `focus_cmds` list.
#[must_use]
pub fn scan_path_executable_collisions_with(
    focus_cmds: &[&str],
    max_groups: usize,
) -> PathShadowAudit {
    let raw_path = std::env::var("PATH").unwrap_or_default();
    let mut dirs = Vec::new();
    let mut seen_dirs = HashSet::new();
    for seg in raw_path.split(';') {
        let clean = seg.trim().trim_matches('"').trim_end_matches('\\');
        if clean.is_empty() {
            continue;
        }
        if seen_dirs.insert(clean.to_ascii_lowercase()) {
            dirs.push(clean.to_owned());
        }
    }

    let focus_set: HashSet<String> = focus_cmds.iter().map(|s| s.to_ascii_lowercase()).collect();

    let win_dir_low = crate::os_env::cached_system_root()
        .to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase();
    let mut by_stem: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for dir in &dirs {
        let dir_low = dir.to_ascii_lowercase();
        if dir_low.contains(r"\microsoft\windowsapps") || dir_low.contains(r"\system32\downlevel") {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        let in_win = dir_low.starts_with(&win_dir_low);
        let mut seen_in_dir: maint_core::FastHashSet<String> = Default::default();
        for ent in entries.flatten() {
            let fname_os = ent.file_name();
            let Some(fname) = fname_os.to_str() else {
                continue;
            };
            let Some((stem, ext)) = fname.rsplit_once('.') else {
                continue;
            };
            if !(ext.eq_ignore_ascii_case("exe")
                || ext.eq_ignore_ascii_case("cmd")
                || ext.eq_ignore_ascii_case("bat")
                || ext.eq_ignore_ascii_case("com"))
            {
                continue;
            }
            let stem_low = stem.to_ascii_lowercase();
            if in_win && !focus_set.contains(stem_low.as_str()) {
                continue;
            }
            if seen_in_dir.insert(stem_low.clone())
                && let Ok(meta) = ent.metadata()
                && meta.is_file()
                && meta.len() > 0
            {
                by_stem
                    .entry(stem_low)
                    .or_default()
                    .push(ent.path().to_string_lossy().into_owned());
            }
        }
    }

    let cands = by_stem.into_iter().filter_map(|(cmd, hits)| {
        (hits.len() >= 2).then(|| {
            let mut it = hits.into_iter();
            let active = it.next().unwrap_or_default();
            let shadowed: Vec<String> = it.collect();
            PathCollisionGroup {
                command: cmd,
                active_path: active,
                shadowed_paths: shadowed,
            }
        })
    });
    let collision_count_all: Vec<PathCollisionGroup> = cands.collect();
    let collision_count = collision_count_all.len();
    let groups = maint_core::select_top_k_unstable_by(collision_count_all, max_groups, |a, b| {
        usize::from(!focus_set.contains(a.command.as_str()))
            .cmp(&usize::from(!focus_set.contains(b.command.as_str())))
            .then_with(|| b.shadowed_paths.len().cmp(&a.shadowed_paths.len()))
            .then_with(|| a.command.cmp(&b.command))
    });

    PathShadowAudit {
        path_dirs_scanned: dirs.len(),
        collision_count,
        groups,
    }
}

/// Parse UTF-16LE (default `wsl.exe --list --quiet`) or UTF-8 stdout into clean distro names.
#[must_use]
pub fn parse_wsl_distro_list(raw: &[u8]) -> Vec<String> {
    let text = if raw.len() >= 2 && ((raw[0] == 0xFF && raw[1] == 0xFE) || raw.contains(&0)) {
        let slice = if raw.starts_with(&[0xFF, 0xFE]) {
            &raw[2..]
        } else {
            raw
        };
        let u16s: Vec<u16> = slice
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else {
        crate::os_env::decode_win_cli_bytes(raw)
    };
    text.lines()
        .map(|l| maint_core::strip_utf8_bom(l.trim()))
        .filter(|l| !l.is_empty() && !l.contains(char::is_whitespace) && !l.contains(':'))
        .map(ToOwned::to_owned)
        .collect()
}

/// Probe installed WSL distributions via `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss\*`
/// without spawning `wsl.exe`, ordering `DefaultDistribution` first when present.
#[must_use]
pub fn discover_wsl_distros() -> Vec<String> {
    let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    let Ok(lxss) = hkcu.open_subkey(crate::constants::REG_LXSS_SUBKEY) else {
        return Vec::new();
    };
    let default_guid: String = lxss
        .get_value::<String, _>("DefaultDistribution")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let mut default_name: Option<String> = None;
    let mut others: Vec<String> = Vec::new();
    for sub in lxss.enum_keys().flatten() {
        let Ok(sk) = lxss.open_subkey(&sub) else {
            continue;
        };
        let Ok(name) = sk.get_value::<String, _>("DistributionName") else {
            continue;
        };
        let trimmed = name.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !default_guid.is_empty() && sub.trim().eq_ignore_ascii_case(&default_guid) {
            default_name = Some(trimmed.to_owned());
        } else if !others.iter().any(|existing| existing == trimmed) {
            others.push(trimmed.to_owned());
        }
    }
    others.sort();
    let mut out = Vec::with_capacity(others.len() + usize::from(default_name.is_some()));
    if let Some(def) = default_name {
        others.retain(|n| n != &def);
        out.push(def);
    }
    out.extend(others);
    out
}

/// Enumerate custom WSL2 distribution install paths (`ext4.vhdx`) via `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss\*`.
#[must_use]
pub fn list_wsl_distro_vhdx_paths() -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    let Ok(lxss) = hkcu.open_subkey(crate::constants::REG_LXSS_SUBKEY) else {
        return out;
    };
    for sub in lxss.enum_keys().flatten() {
        let Ok(sk) = lxss.open_subkey(&sub) else {
            continue;
        };
        let Ok(base) = sk.get_value::<String, _>("BasePath") else {
            continue;
        };
        let tr = base
            .trim()
            .trim_start_matches(crate::constants::NT_EXTENDED_PREFIX);
        if tr.is_empty() {
            continue;
        }
        let p = std::path::PathBuf::from(tr).join(crate::constants::FILE_WSL_EXT4_VHDX);
        if p.is_file() && !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// Resolve `"auto"` or empty WSL distro name against discovered installations.
#[must_use]
pub fn resolve_wsl_distro(configured: &str) -> Option<String> {
    let trimmed = configured.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        discover_wsl_distros().into_iter().next()
    } else {
        Some(trimmed.to_owned())
    }
}
