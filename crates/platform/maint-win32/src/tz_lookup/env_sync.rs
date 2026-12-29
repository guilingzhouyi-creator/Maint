use super::icu_bridge::{query_current_windows_tz, set_windows_tz, windows_tz_to_iana};

/// Pre-entry baseline snapshot capturing user OS timezone, Locale, GeoId, `HKCU\Environment\TZ`, and WSL timezone.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct EnvTzBaseline {
    pub schema: u8,
    pub override_active: bool,
    pub original_win_tz: String,
    pub original_locale_name: String,
    pub original_s_language: String,
    pub original_locale_hex: String,
    pub original_s_country: Option<String>,
    pub original_geo_nation: Option<String>,
    pub original_env_tz: Option<String>,
    pub original_wslenv_had_tz: bool,
    pub original_wsl_tz: Option<String>,
    pub managed_exit_iana: Option<String>,
    pub managed_exit_country: Option<String>,
    pub captured_utc: String,
    pub updated_utc: String,
}

/// Cross-IL timezone synchronization request file written by `maintd-user` for `maintd-sys`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct TzSyncRequest {
    pub schema: u8,
    pub target_win_tz: String,
    pub target_iana: String,
    pub reason: String,
    pub requested_utc: String,
    pub applied_utc: Option<String>,
    pub applied_ok: Option<bool>,
}

fn file_len_mtime_sig(path: &std::path::Path) -> Option<(u64, u128)> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    Some((meta.len(), mtime_ns))
}

/// Read persisted [`EnvTzBaseline`] from disk (`None` if absent/unreadable), cached by `(len, mtime)`.
#[must_use]
pub fn read_env_tz_baseline(path: &std::path::Path) -> Option<EnvTzBaseline> {
    type Cache = std::sync::Mutex<Option<(std::path::PathBuf, (u64, u128), EnvTzBaseline)>>;
    static CACHE: std::sync::OnceLock<Cache> = std::sync::OnceLock::new();
    let sig = file_len_mtime_sig(path)?;
    let mtx = CACHE.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(guard) = mtx.lock()
        && let Some((ref cached_p, cached_sig, ref val)) = *guard
        && cached_sig == sig
        && cached_p == path
    {
        return Some(val.clone());
    }
    let parsed: EnvTzBaseline = maint_core::sync::read_json_no_bom(path).ok()?;
    if let Ok(mut guard) = mtx.lock() {
        *guard = Some((path.to_path_buf(), sig, parsed.clone()));
    }
    Some(parsed)
}

/// Atomically persist [`EnvTzBaseline`] to disk.
pub fn write_env_tz_baseline(
    path: &std::path::Path,
    st: &EnvTzBaseline,
) -> maint_core::error::Result<()> {
    let mut txt = maint_core::to_pretty_json(st).map_err(maint_core::MaintError::from)?;
    txt.push('\n');
    maint_core::sync::write_atomic_utf8(path, &txt)
}

/// Read persisted [`TzSyncRequest`] from disk (`None` if absent/unreadable).
#[must_use]
pub fn read_tz_sync_request(path: &std::path::Path) -> Option<TzSyncRequest> {
    maint_core::sync::read_json_no_bom(path).ok()
}

/// Atomically persist [`TzSyncRequest`] to disk.
pub fn write_tz_sync_request(
    path: &std::path::Path,
    req: &TzSyncRequest,
) -> maint_core::error::Result<()> {
    let mut txt = maint_core::to_pretty_json(req).map_err(maint_core::MaintError::from)?;
    txt.push('\n');
    maint_core::sync::write_atomic_utf8(path, &txt)
}

/// Read current `HKCU\Environment\TZ` value (`None` when unset or empty).
#[must_use]
pub fn read_hkcu_env_tz() -> Option<String> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let env_k = hkcu
        .open_subkey_with_flags(crate::constants::REG_HKCU_ENVIRONMENT_SUBKEY, KEY_READ)
        .ok()?;
    env_k
        .get_value::<String, _>("TZ")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Compute the next `WSLENV` string when adding (`TZ/u`) or removing (`TZ`/`TZ/u`),
/// returning `Some(new_val)` (possibly empty if nothing remains) only if it changed.
#[doc(hidden)]
pub fn update_wslenv_tz_list(cur: &str, add_tz: bool) -> Option<String> {
    if add_tz {
        let mut parts: Vec<&str> = cur.split(':').filter(|s| !s.is_empty()).collect();
        if parts.iter().any(|p| p == &"TZ/u" || p == &"TZ") {
            return None;
        }
        parts.push("TZ/u");
        Some(parts.join(":"))
    } else {
        let parts: Vec<&str> = cur
            .split(':')
            .filter(|s| !s.is_empty() && *s != "TZ/u" && *s != "TZ")
            .collect();
        let next = parts.join(":");
        (next != cur).then_some(next)
    }
}

/// Set or delete `HKCU\Environment\TZ` (and optionally add/remove `TZ` in `WSLENV`) without redundant writes.
/// Returns `true` when registry state actually changed.
pub fn apply_hkcu_env_tz(target_iana: Option<&str>, manage_wslenv: bool, dry_run: bool) -> bool {
    use crate::reg_helpers::{reg_del_if_present, reg_set_str_if_diff};
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let flags = if dry_run {
        KEY_READ
    } else {
        KEY_READ | KEY_WRITE
    };
    let Ok(env_k) =
        hkcu.open_subkey_with_flags(crate::constants::REG_HKCU_ENVIRONMENT_SUBKEY, flags)
    else {
        return false;
    };
    let mut changed = false;
    match target_iana.map(str::trim).filter(|s| !s.is_empty()) {
        Some(want_tz) => {
            if dry_run {
                changed |= env_k
                    .get_value::<String, _>("TZ")
                    .ok()
                    .as_deref()
                    .map(str::trim)
                    != Some(want_tz);
            } else {
                changed |= reg_set_str_if_diff(&env_k, "TZ", want_tz);
            }
            if manage_wslenv {
                let cur_wsl = env_k.get_value::<String, _>("WSLENV").unwrap_or_default();
                if let Some(want_wsl) = update_wslenv_tz_list(&cur_wsl, true)
                    && (dry_run || env_k.set_value("WSLENV", &want_wsl).is_ok())
                {
                    changed = true;
                }
            }
        }
        None => {
            let cur_tz = env_k.get_value::<String, _>("TZ").ok();
            if cur_tz.is_some() && (dry_run || reg_del_if_present(&env_k, "TZ")) {
                changed = true;
            }
            if manage_wslenv
                && let Ok(cur_wsl) = env_k.get_value::<String, _>("WSLENV")
                && let Some(want_wsl) = update_wslenv_tz_list(&cur_wsl, false)
            {
                let ok = if dry_run {
                    true
                } else if want_wsl.is_empty() {
                    env_k.delete_value("WSLENV").is_ok()
                } else {
                    env_k.set_value("WSLENV", &want_wsl).is_ok()
                };
                if ok {
                    changed = true;
                }
            }
        }
    }
    if changed && !dry_run {
        crate::network_win::broadcast_setting_change("Environment");
    }
    changed
}

/// Capture live user International + Geo registry baseline fields alongside `WinTZ` and `TZ` env.
#[must_use]
pub fn snapshot_current_env_tz_baseline(wsl_tz: Option<String>) -> EnvTzBaseline {
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let mut b = EnvTzBaseline {
        schema: 1,
        override_active: false,
        original_win_tz: query_current_windows_tz(),
        original_env_tz: read_hkcu_env_tz(),
        original_wsl_tz: wsl_tz,
        captured_utc: maint_core::now_iso_utc(),
        updated_utc: maint_core::now_iso_utc(),
        ..Default::default()
    };
    if let Ok(env_k) =
        hkcu.open_subkey_with_flags(crate::constants::REG_HKCU_ENVIRONMENT_SUBKEY, KEY_READ)
    {
        let cur_wsl = env_k.get_value::<String, _>("WSLENV").unwrap_or_default();
        b.original_wslenv_had_tz = cur_wsl.split(':').any(|p| p == "TZ" || p == "TZ/u");
    }
    if let Ok(intl) =
        hkcu.open_subkey_with_flags(crate::constants::REG_INTERNATIONAL_SUBKEY, KEY_READ)
    {
        b.original_locale_name = intl
            .get_value::<String, _>("LocaleName")
            .unwrap_or_default();
        b.original_s_language = intl.get_value::<String, _>("sLanguage").unwrap_or_default();
        b.original_locale_hex = intl.get_value::<String, _>("Locale").unwrap_or_default();
        b.original_s_country = intl.get_value::<String, _>("sCountry").ok();
    }
    if let Ok(geo) =
        hkcu.open_subkey_with_flags(crate::constants::REG_INTERNATIONAL_GEO_SUBKEY, KEY_READ)
    {
        b.original_geo_nation = geo.get_value::<String, _>("Nation").ok();
    }
    b
}

/// Apply International (`LocaleName`, `sLanguage`, `Locale`, optional `sCountry`) and `Geo\Nation` updates.
pub fn apply_locale_and_geo(
    locale: &maint_core::config::LocaleTriplet,
    s_country: Option<&str>,
    geo_nation: Option<&str>,
) -> bool {
    use crate::reg_helpers::reg_set_str_if_diff;
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let mut changed = false;
    if let Ok(intl) = hkcu.open_subkey_with_flags(
        crate::constants::REG_INTERNATIONAL_SUBKEY,
        KEY_READ | KEY_WRITE,
    ) {
        if !locale.locale_name.trim().is_empty() {
            changed |= reg_set_str_if_diff(&intl, "LocaleName", &locale.locale_name);
        }
        if !locale.s_language.trim().is_empty() {
            changed |= reg_set_str_if_diff(&intl, "sLanguage", &locale.s_language);
        }
        if !locale.locale_hex.trim().is_empty() {
            changed |= reg_set_str_if_diff(&intl, "Locale", &locale.locale_hex);
        }
        if let Some(sc) = s_country.map(str::trim).filter(|s| !s.is_empty()) {
            changed |= reg_set_str_if_diff(&intl, "sCountry", sc);
        }
    }
    if let Some(nat) = geo_nation.map(str::trim).filter(|s| !s.is_empty())
        && let Ok((geo, _)) = hkcu.create_subkey_with_flags(
            crate::constants::REG_INTERNATIONAL_GEO_SUBKEY,
            KEY_READ | KEY_WRITE,
        )
    {
        changed |= reg_set_str_if_diff(&geo, "Nation", nat);
    }
    if changed {
        crate::network_win::broadcast_setting_change("intl");
    }
    changed
}

/// Restore user OS TZ, `International` + `Geo\Nation`, `HKCU\Environment\TZ`, and optionally signal `maintd-sys`
/// strictly from a persisted [`EnvTzBaseline`]. Returns `Ok(true)` if any restoration mutation occurred.
pub fn restore_env_tz_from_baseline(
    baseline_path: &std::path::Path,
    tz_sync_req_path: Option<&std::path::Path>,
    sys_tz_sync_event: Option<&str>,
) -> maint_core::error::Result<bool> {
    let Some(mut bl) = read_env_tz_baseline(baseline_path) else {
        return Ok(false);
    };
    if !bl.override_active {
        return Ok(false);
    }
    let mut changed = false;
    if !bl.original_win_tz.trim().is_empty() {
        let cur_tz = query_current_windows_tz();
        if !cur_tz.eq_ignore_ascii_case(&bl.original_win_tz) {
            if set_windows_tz(&bl.original_win_tz) {
                changed = true;
            } else if let Some(req_p) = tz_sync_req_path {
                let _ = write_tz_sync_request(
                    req_p,
                    &TzSyncRequest {
                        schema: 1,
                        target_win_tz: bl.original_win_tz.clone(),
                        target_iana: windows_tz_to_iana(&bl.original_win_tz).unwrap_or_default(),
                        reason: "baseline_restore".to_owned(),
                        requested_utc: maint_core::now_iso_utc(),
                        applied_utc: None,
                        applied_ok: None,
                    },
                );
                if let Some(ev_name) = sys_tz_sync_event {
                    let _ = crate::sync::NamedEvent::signal_existing(ev_name);
                }
                changed = true;
            }
        }
    }
    let loc = maint_core::config::LocaleTriplet {
        locale_name: bl.original_locale_name.clone(),
        s_language: bl.original_s_language.clone(),
        locale_hex: bl.original_locale_hex.clone(),
    };
    changed |= apply_locale_and_geo(
        &loc,
        bl.original_s_country.as_deref(),
        bl.original_geo_nation.as_deref(),
    );
    changed |= apply_hkcu_env_tz(
        bl.original_env_tz.as_deref(),
        !bl.original_wslenv_had_tz,
        false,
    );
    bl.override_active = false;
    bl.managed_exit_iana = None;
    bl.managed_exit_country = None;
    bl.updated_utc = maint_core::now_iso_utc();
    write_env_tz_baseline(baseline_path, &bl)?;
    Ok(changed)
}
