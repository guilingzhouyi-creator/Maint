//! Read-only system storage auditors for Windows Installer (`%WINDIR%\Installer`)
//! and Windows DriverStore (`DriverStore\FileRepository` redundant OEM INFs).

use crate::constants::{REG_PNP_CLASSES_SUBKEY, WIN_REL_INF_DIR, WIN_REL_INSTALLER_DIR};
use crate::filesystem_ntfs::{get_dir_stats_kernel_simple, list_top_level_entries_win32};
use crate::os_env::{decode_win_cli_bytes, to_wide_nul};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::SetupGetInfDriverStoreLocationW;
use windows_sys::Win32::System::ApplicationInstallationAndServicing::{
    MsiEnumPatchesExW, MsiEnumProductsExW, MsiGetPatchInfoExW, MsiGetProductInfoExW,
    INSTALLPROPERTY_LOCALPACKAGE, MSIINSTALLCONTEXT, MSIINSTALLCONTEXT_ALL, MSIPATCHSTATE_ALL,
};
use winreg::enums::HKEY_LOCAL_MACHINE;
use winreg::RegKey;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OrphanedMsiItem {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub kind: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MsiAuditReport {
    pub installer_dir: PathBuf,
    pub registered_package_count: usize,
    pub total_installer_bytes: u64,
    pub orphan_total_bytes: u64,
    pub orphans: Vec<OrphanedMsiItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StaleDriverPkg {
    pub published_name: String,
    pub original_name: String,
    pub provider: String,
    pub version_str: String,
    pub driver_store_dir: Option<PathBuf>,
    pub estimated_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DriverStoreAuditReport {
    pub enumerated_drivers: usize,
    pub active_inf_count: usize,
    pub total_stale_bytes: u64,
    pub stale_packages: Vec<StaleDriverPkg>,
}

fn wide_z_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// Enumerate all active Windows Installer `LocalPackage` paths via `msi.dll` (`MsiEnumProductsExW` + `MsiEnumPatchesExW`).
#[must_use]
pub fn collect_registered_msi_packages() -> HashSet<String> {
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_MORE_DATA};

    let mut out = HashSet::with_capacity(256);
    let mut prod_code = [0u16; 40];
    let mut ctx: MSIINSTALLCONTEXT = 0;
    let mut sid_buf = [0u16; 256];
    let mut val_buf: Vec<u16> = vec![0u16; 520];
    let everyone_sid: [u16; 8] = [
        b's' as u16,
        b'-' as u16,
        b'1' as u16,
        b'-' as u16,
        b'1' as u16,
        b'-' as u16,
        b'0' as u16,
        0,
    ];

    let mut query_product_info = |pc: *const u16, sid_ptr: *const u16, ictx: MSIINSTALLCONTEXT| {
        loop {
            let mut vlen = val_buf.len() as u32;
            // SAFETY: `pc` is NUL-terminated GUID returned by `MsiEnumProductsExW`; `val_buf` holds `vlen` u16 elements.
            let rc = unsafe {
                MsiGetProductInfoExW(
                    pc,
                    sid_ptr,
                    ictx,
                    INSTALLPROPERTY_LOCALPACKAGE,
                    val_buf.as_mut_ptr(),
                    &mut vlen,
                )
            };
            if rc == ERROR_MORE_DATA {
                let need = (vlen as usize).saturating_add(2);
                if need > val_buf.len() && need <= 32_768 {
                    val_buf.resize(need, 0);
                    continue;
                }
                break;
            }
            if rc == 0 {
                let p = wide_z_to_string(&val_buf[..vlen.min(val_buf.len() as u32) as usize]);
                if !p.is_empty() {
                    if let Some(leaf) = Path::new(&p).file_name().and_then(|s| s.to_str()) {
                        out.insert(leaf.to_ascii_lowercase());
                    }
                    out.insert(p.to_ascii_lowercase());
                }
            }
            break;
        }
    };

    for use_everyone in [true, false] {
        let mut idx = 0u32;
        let query_sid = if use_everyone {
            everyone_sid.as_ptr()
        } else {
            std::ptr::null()
        };
        let mut hit_denied = false;
        loop {
            let mut sid_len = sid_buf.len() as u32;
            // SAFETY: enumerates MSI contexts (`MSIINSTALLCONTEXT_ALL`), output buffers bounds-checked.
            let rc = unsafe {
                MsiEnumProductsExW(
                    std::ptr::null(),
                    query_sid,
                    MSIINSTALLCONTEXT_ALL as u32,
                    idx,
                    prod_code.as_mut_ptr(),
                    &mut ctx,
                    sid_buf.as_mut_ptr(),
                    &mut sid_len,
                )
            };
            if rc == ERROR_ACCESS_DENIED && use_everyone {
                hit_denied = true;
                break;
            }
            if rc != 0 {
                break;
            }
            let sid_ptr = if sid_len > 0 {
                sid_buf.as_ptr()
            } else {
                std::ptr::null()
            };
            query_product_info(prod_code.as_ptr(), sid_ptr, ctx);
            idx += 1;
        }
        if !hit_denied && (!use_everyone || idx > 0) {
            break;
        }
    }

    let mut patch_code = [0u16; 40];
    let mut target_prod = [0u16; 40];
    for use_everyone in [true, false] {
        let mut p_idx = 0u32;
        let query_sid = if use_everyone {
            everyone_sid.as_ptr()
        } else {
            std::ptr::null()
        };
        let mut hit_denied = false;
        loop {
            let mut sid_len = sid_buf.len() as u32;
            // SAFETY: enumerates MSI patches across contexts (`MSIPATCHSTATE_ALL`).
            let rc = unsafe {
                MsiEnumPatchesExW(
                    std::ptr::null(),
                    query_sid,
                    MSIINSTALLCONTEXT_ALL as u32,
                    MSIPATCHSTATE_ALL as u32,
                    p_idx,
                    patch_code.as_mut_ptr(),
                    target_prod.as_mut_ptr(),
                    &mut ctx,
                    sid_buf.as_mut_ptr(),
                    &mut sid_len,
                )
            };
            if rc == ERROR_ACCESS_DENIED && use_everyone {
                hit_denied = true;
                break;
            }
            if rc != 0 {
                break;
            }
            let sid_ptr = if sid_len > 0 {
                sid_buf.as_ptr()
            } else {
                std::ptr::null()
            };
            loop {
                let mut vlen = val_buf.len() as u32;
                // SAFETY: `patch_code` & `target_prod` NUL-terminated GUIDs returned above.
                let prc = unsafe {
                    MsiGetPatchInfoExW(
                        patch_code.as_ptr(),
                        target_prod.as_ptr(),
                        sid_ptr,
                        ctx,
                        INSTALLPROPERTY_LOCALPACKAGE,
                        val_buf.as_mut_ptr(),
                        &mut vlen,
                    )
                };
                if prc == ERROR_MORE_DATA {
                    let need = (vlen as usize).saturating_add(2);
                    if need > val_buf.len() && need <= 32_768 {
                        val_buf.resize(need, 0);
                        continue;
                    }
                    break;
                }
                if prc == 0 {
                    let p = wide_z_to_string(&val_buf[..vlen.min(val_buf.len() as u32) as usize]);
                    if !p.is_empty() {
                        if let Some(leaf) = Path::new(&p).file_name().and_then(|s| s.to_str()) {
                            out.insert(leaf.to_ascii_lowercase());
                        }
                        out.insert(p.to_ascii_lowercase());
                    }
                }
                break;
            }
            p_idx += 1;
        }
        if !hit_denied && (!use_everyone || p_idx > 0) {
            break;
        }
    }
    out
}

/// Pure helper computing orphaned `.msi`/`.msp` packages by comparing physical files against `registered_low`.
#[must_use]
pub fn diff_orphaned_msi_files(
    disk_files: &[(PathBuf, u64)],
    registered_low: &HashSet<String>,
) -> Vec<OrphanedMsiItem> {
    if registered_low.is_empty() {
        return Vec::new();
    }
    let mut orphans = Vec::new();
    for (p, sz) in disk_files {
        let Some(ext) = p.extension().and_then(|s| s.to_str()) else {
            continue;
        };
        if !ext.eq_ignore_ascii_case("msi") && !ext.eq_ignore_ascii_case("msp") {
            continue;
        }
        let full_low = p.to_string_lossy().to_ascii_lowercase();
        let leaf_low = p
            .file_name()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if !registered_low.contains(&full_low) && !registered_low.contains(&leaf_low) {
            orphans.push(OrphanedMsiItem {
                path: p.clone(),
                size_bytes: *sz,
                kind: ext.to_ascii_lowercase(),
            });
        }
    }
    orphans.sort_by_key(|x| std::cmp::Reverse(x.size_bytes));
    orphans
}

/// Read-only audit of `%WINDIR%\Installer` orphaned `.msi`/`.msp` files (`PatchCleaner`-aligned).
#[must_use]
pub fn scan_orphaned_msi_packages(win_dir: &Path) -> MsiAuditReport {
    let installer_dir = win_dir.join(WIN_REL_INSTALLER_DIR);
    let mut rep = MsiAuditReport {
        installer_dir: installer_dir.clone(),
        ..Default::default()
    };
    if !installer_dir.is_dir() {
        return rep;
    }
    let registered = collect_registered_msi_packages();
    rep.registered_package_count = registered.len();
    if registered.is_empty() {
        return rep;
    }
    let mut disk_files = Vec::new();
    for ent in list_top_level_entries_win32(&installer_dir) {
        if !ent.is_dir {
            rep.total_installer_bytes = rep.total_installer_bytes.saturating_add(ent.logical_bytes);
            disk_files.push((installer_dir.join(ent.name), ent.logical_bytes));
        }
    }
    rep.orphans = diff_orphaned_msi_files(&disk_files, &registered);
    rep.orphan_total_bytes = rep.orphans.iter().map(|o| o.size_bytes).sum();
    rep
}

/// Collect bound driver `InfPath` leaf names (`oem*.inf`) across all PnP class instances in HKLM Registry (`<3 ms`). // typos:ignore
#[must_use]
pub fn collect_active_class_inf_names() -> HashSet<String> {
    let mut active = HashSet::with_capacity(128);
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(classes) = hklm.open_subkey(REG_PNP_CLASSES_SUBKEY) else {
        return active;
    };
    for cls_name in classes.enum_keys().flatten() {
        let Ok(cls_key) = classes.open_subkey(&cls_name) else {
            continue;
        };
        for inst_name in cls_key.enum_keys().flatten() {
            let Ok(inst_key) = cls_key.open_subkey(&inst_name) else {
                continue;
            };
            if let Ok(inf) = inst_key.get_value::<String, _>("InfPath") {
                let clean = inf.trim().to_ascii_lowercase();
                if !clean.is_empty() {
                    active.insert(clean);
                }
            }
        }
    }
    active
}

#[derive(Debug, Clone, Default)]
struct ParsedPnpDriver {
    published_name: String,
    original_name: String,
    provider: String,
    version_str: String,
}

fn parse_version_tuple(raw: &str) -> (u64, u64, u64, u64, u64) {
    let mut ver_parts = (0u64, 0u64, 0u64, 0u64);
    let mut date_key = 0u64;
    for tok in raw.split_whitespace() {
        if tok.contains('/') {
            let nums: Vec<u64> = tok
                .split('/')
                .filter_map(|s| s.parse::<u64>().ok())
                .collect();
            if nums.len() == 3 {
                date_key = nums[2] * 10_000 + nums[0] * 100 + nums[1];
            }
        } else if tok.contains('.') {
            let nums: Vec<u64> = tok
                .split('.')
                .filter_map(|s| s.parse::<u64>().ok())
                .collect();
            if !nums.is_empty() {
                ver_parts = (
                    nums.first().copied().unwrap_or(0),
                    nums.get(1).copied().unwrap_or(0),
                    nums.get(2).copied().unwrap_or(0),
                    nums.get(3).copied().unwrap_or(0),
                );
            }
        }
    }
    (ver_parts.0, ver_parts.1, ver_parts.2, ver_parts.3, date_key)
}

fn parse_oem_num(pub_inf: &str) -> u32 {
    let low = pub_inf.trim().to_ascii_lowercase();
    low.strip_prefix("oem")
        .and_then(|s| s.strip_suffix(".inf"))
        .and_then(|n| n.parse::<u32>().ok())
        .unwrap_or(0)
}

fn parse_driver_db_original_inf(subkey_name: &str) -> Option<String> {
    let low = subkey_name.trim().to_ascii_lowercase();
    if let Some(pos) = low.find(".inf_") {
        return Some(subkey_name[..pos + 4].to_owned());
    }
    if low.ends_with(".inf") {
        return Some(subkey_name.trim().to_owned());
    }
    None
}

/// Locale-independent registry fallback enumerating `HKLM\SYSTEM\DriverDatabase\DriverPackages`
/// + `%WINDIR%\INF\oem*.inf` `[Version]` extraction (zero `pnputil.exe` subprocess text scraping).
fn enum_driver_database_packages(sys_root: &Path) -> Vec<(ParsedPnpDriver, Option<PathBuf>)> {
    use winreg::enums::KEY_READ;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(pkgs) =
        hklm.open_subkey_with_flags(crate::constants::REG_DRIVER_PACKAGES_SUBKEY, KEY_READ)
    else {
        return Vec::new();
    };
    let inf_dir = sys_root.join(WIN_REL_INF_DIR);
    let mut out = Vec::new();
    for subkey_name in pkgs.enum_keys().flatten() {
        let Some(orig_inf) = parse_driver_db_original_inf(&subkey_name) else {
            continue;
        };
        let Ok(sub) = pkgs.open_subkey_with_flags(&subkey_name, KEY_READ) else {
            continue;
        };
        let pub_name = sub
            .get_value::<String, _>("InfName")
            .unwrap_or_default()
            .trim()
            .to_owned();
        if parse_oem_num(&pub_name) == 0 {
            continue;
        }
        let inf_path = inf_dir.join(&pub_name);
        let (inf_provider, version_str) = std::fs::read(&inf_path)
            .map(|raw| parse_oem_inf_metadata(&decode_inf_bytes(&raw)))
            .unwrap_or_default();
        let provider = sub
            .get_value::<String, _>("Provider")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or(inf_provider);
        let pkg_dir = query_inf_store_location_only(&inf_path)
            .and_then(|p| p.parent().map(Path::to_path_buf));
        out.push((
            ParsedPnpDriver {
                published_name: pub_name,
                original_name: orig_inf,
                provider,
                version_str,
            },
            pkg_dir,
        ));
    }
    out
}

fn find_stale_from_parsed_drivers(
    all: Vec<ParsedPnpDriver>,
    active_infs_low: &HashSet<String>,
) -> Vec<StaleDriverPkg> {
    let mut groups: BTreeMap<(String, String), Vec<ParsedPnpDriver>> = BTreeMap::new();
    for drv in all {
        groups
            .entry((
                drv.original_name.to_ascii_lowercase(),
                drv.provider.to_ascii_lowercase(),
            ))
            .or_default()
            .push(drv);
    }

    let mut stale = Vec::new();
    for (_key, mut list) in groups {
        if list.len() < 2 {
            continue;
        }
        list.sort_by(|a, b| {
            let ka = (
                parse_version_tuple(&a.version_str),
                parse_oem_num(&a.published_name),
            );
            let kb = (
                parse_version_tuple(&b.version_str),
                parse_oem_num(&b.published_name),
            );
            kb.cmp(&ka)
        });
        for old in list.into_iter().skip(1) {
            let pub_low = old.published_name.to_ascii_lowercase();
            if parse_oem_num(&pub_low) == 0 || active_infs_low.contains(&pub_low) {
                continue;
            }
            stale.push(StaleDriverPkg {
                published_name: old.published_name,
                original_name: old.original_name,
                provider: old.provider,
                version_str: old.version_str,
                driver_store_dir: None,
                estimated_bytes: 0,
            });
        }
    }
    stale
}

fn decode_inf_bytes(raw: &[u8]) -> String {
    if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
        let u16s: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else if raw.len() >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
        let u16s: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else {
        decode_win_cli_bytes(raw)
    }
}

fn parse_oem_inf_metadata(text: &str) -> (String, String) {
    let mut section = String::new();
    let mut provider_raw = String::new();
    let mut driver_ver = String::new();
    let mut strings: BTreeMap<String, String> = BTreeMap::new();

    for raw_line in text.lines() {
        let no_comment = raw_line.split(';').next().unwrap_or("").trim();
        if no_comment.is_empty() {
            continue;
        }
        if no_comment.starts_with('[') && no_comment.ends_with(']') {
            section = no_comment[1..no_comment.len() - 1]
                .trim()
                .to_ascii_lowercase();
            continue;
        }
        let Some((lhs, rhs)) = no_comment.split_once('=') else {
            continue;
        };
        let key = lhs.trim().to_ascii_lowercase();
        let val = rhs.trim().trim_matches('"').trim().to_owned();
        if section == "version" {
            if key == "provider" && provider_raw.is_empty() {
                provider_raw = val;
            } else if key == "driverver" && driver_ver.is_empty() {
                driver_ver = val.replace(',', " ");
            }
        } else if section == "strings" || section.starts_with("strings.") {
            strings.entry(key).or_insert(val);
        }
    }

    let provider =
        if provider_raw.starts_with('%') && provider_raw.ends_with('%') && provider_raw.len() > 2 {
            let token = provider_raw[1..provider_raw.len() - 1].to_ascii_lowercase();
            strings.get(&token).cloned().unwrap_or(provider_raw)
        } else {
            provider_raw
        };
    (provider, driver_ver)
}

fn query_inf_store_location_only(inf_path: &Path) -> Option<PathBuf> {
    let wide_inf = to_wide_nul(inf_path);
    let mut buf = [0u16; 520];
    let mut req = 0u32;
    // SAFETY: NUL-terminated INF path, initialized mutable UTF-16 output buffer.
    let ok = unsafe {
        SetupGetInfDriverStoreLocationW(
            wide_inf.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut req,
        ) != 0
    };
    if !ok {
        return None;
    }
    let inf_store = wide_z_to_string(&buf);
    (!inf_store.is_empty()).then(|| PathBuf::from(inf_store))
}

fn scan_oem_infs_native(sys_root: &Path) -> Vec<(ParsedPnpDriver, Option<PathBuf>)> {
    let inf_dir = sys_root.join("INF");
    let Ok(rd) = std::fs::read_dir(&inf_dir) else {
        return Vec::new();
    };
    let mut oem_files: Vec<(String, PathBuf)> = rd
        .flatten()
        .filter_map(|ent| {
            let name = ent.file_name().to_string_lossy().into_owned();
            if parse_oem_num(&name) > 0 {
                let p = ent.path();
                if p.is_file() {
                    return Some((name, p));
                }
            }
            None
        })
        .collect();
    if oem_files.is_empty() {
        return Vec::new();
    }
    let worker_n = 4usize.min(oem_files.len()).max(1);
    let chunk_sz = oem_files.len().div_ceil(worker_n);
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_n);
        for chunk in oem_files.chunks_mut(chunk_sz) {
            handles.push(scope.spawn(move || {
                let mut local = Vec::with_capacity(chunk.len());
                for (pub_name, inf_path) in chunk.iter() {
                    let Some(store_inf) = query_inf_store_location_only(inf_path) else {
                        continue;
                    };
                    let orig = store_inf
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_owned();
                    if orig.is_empty() {
                        continue;
                    }
                    let (provider, version_str) = std::fs::read(inf_path)
                        .map(|raw| parse_oem_inf_metadata(&decode_inf_bytes(&raw)))
                        .unwrap_or_default();
                    let pkg_dir = store_inf.parent().map(Path::to_path_buf);
                    local.push((
                        ParsedPnpDriver {
                            published_name: pub_name.clone(),
                            original_name: orig,
                            provider,
                            version_str,
                        },
                        pkg_dir,
                    ));
                }
                local
            }));
        }
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_default())
            .collect()
    })
}

/// Resolve `%WINDIR%\System32\DriverStore\FileRepository\<pkg>` folder via `SetupGetInfDriverStoreLocationW` and measure bytes.
#[must_use]
pub fn query_driver_store_pkg_folder(published_inf_name: &str) -> Option<(PathBuf, u64)> {
    let inf_path = crate::os_env::cached_system_root()
        .join(WIN_REL_INF_DIR)
        .join(published_inf_name);
    let inf_store = query_inf_store_location_only(&inf_path)?;
    let pkg_dir = inf_store.parent()?.to_path_buf();
    if !pkg_dir.is_dir() {
        return None;
    }
    let sz = get_dir_stats_kernel_simple(&pkg_dir, false).logical_bytes;
    Some((pkg_dir, sz))
}

/// Read-only audit of redundant old third-party DriverStore packages (`oem*.inf`),
/// using locale-independent Win32 SetupAPI + `DriverDatabase` registry enumeration (zero `pnputil.exe` subprocesses).
#[must_use]
pub fn scan_stale_driver_packages() -> DriverStoreAuditReport {
    let active = collect_active_class_inf_names();
    let mut rep = DriverStoreAuditReport {
        active_inf_count: active.len(),
        ..Default::default()
    };
    let sys_root = crate::os_env::cached_system_root();
    let mut rows = scan_oem_infs_native(sys_root);
    if rows.is_empty() {
        rows = enum_driver_database_packages(sys_root);
    }
    if rows.is_empty() {
        return rep;
    }
    rep.enumerated_drivers = rows.len();
    let mut dir_by_pub: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut parsed = Vec::with_capacity(rows.len());
    for (drv, dir_opt) in rows {
        if let Some(d) = dir_opt {
            dir_by_pub.insert(drv.published_name.to_ascii_lowercase(), d);
        }
        parsed.push(drv);
    }
    let mut stale = find_stale_from_parsed_drivers(parsed, &active);
    let worker_n = 4usize.min(stale.len().max(1));
    let chunk_sz = stale.len().div_ceil(worker_n).max(1);
    std::thread::scope(|scope| {
        for chunk in stale.chunks_mut(chunk_sz) {
            let dir_ref = &dir_by_pub;
            scope.spawn(move || {
                for item in chunk {
                    if let Some(dir) = dir_ref.get(&item.published_name.to_ascii_lowercase()) {
                        if dir.is_dir() {
                            item.estimated_bytes =
                                get_dir_stats_kernel_simple(dir, false).logical_bytes;
                            item.driver_store_dir = Some(dir.clone());
                        }
                    }
                }
            });
        }
    });
    rep.total_stale_bytes = stale.iter().map(|s| s.estimated_bytes).sum();
    stale.sort_by_key(|s| std::cmp::Reverse(s.estimated_bytes));
    rep.stale_packages = stale;
    rep
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_orphaned_msi_files_excludes_registered_and_keeps_unreferenced() {
        let mut reg = HashSet::new();
        reg.insert(r"c:\windows\installer\11111.msi".to_owned());
        reg.insert("22222.msp".to_owned());
        let disk = vec![
            (PathBuf::from(r"C:\Windows\Installer\11111.msi"), 1_000_000),
            (PathBuf::from(r"C:\Windows\Installer\22222.msp"), 2_000_000),
            (PathBuf::from(r"C:\Windows\Installer\dead9.msi"), 9_500_000),
            (PathBuf::from(r"C:\Windows\Installer\notes.txt"), 500),
        ];
        let orphans = diff_orphaned_msi_files(&disk, &reg);
        assert_eq!(orphans.len(), 1);
        assert_eq!(
            orphans[0].path,
            PathBuf::from(r"C:\Windows\Installer\dead9.msi")
        );
        assert_eq!(orphans[0].kind, "msi");
        assert_eq!(orphans[0].size_bytes, 9_500_000);
    }

    #[test]
    fn driver_db_subkey_and_stale_filter_retains_newest_and_active_infs() {
        assert_eq!(
            parse_driver_db_original_inf("nv_dispig.inf_amd64_8b9f12a34c5d"),
            Some("nv_dispig.inf".to_owned())
        );
        let sample = vec![
            ParsedPnpDriver {
                published_name: "oem57.inf".to_owned(),
                original_name: "acpivpc.inf".to_owned(),
                provider: "Lenovo".to_owned(),
                version_str: "05/19/2026 15.11.30.14".to_owned(),
            },
            ParsedPnpDriver {
                published_name: "oem54.inf".to_owned(),
                original_name: "acpivpc.inf".to_owned(),
                provider: "Lenovo".to_owned(),
                version_str: "08/14/2025 15.11.30.11".to_owned(),
            },
            ParsedPnpDriver {
                published_name: "oem12.inf".to_owned(),
                original_name: "nv_dispig.inf".to_owned(),
                provider: "NVIDIA".to_owned(),
                version_str: "01/10/2025 32.0.15.6636".to_owned(),
            },
            ParsedPnpDriver {
                published_name: "oem19.inf".to_owned(),
                original_name: "nv_dispig.inf".to_owned(),
                provider: "NVIDIA".to_owned(),
                version_str: "03/01/2026 32.0.15.7216".to_owned(),
            },
        ];
        let mut active = HashSet::new();
        active.insert("oem12.inf".to_owned()); // Active bound older NV driver must NEVER be flagged.
        let stale = find_stale_from_parsed_drivers(sample, &active);
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].published_name, "oem54.inf");
    }
}
