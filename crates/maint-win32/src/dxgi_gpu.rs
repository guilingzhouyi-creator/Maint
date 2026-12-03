use crate::constants::REG_DISPLAY_CLASS_SUBKEY;
use crate::wmi_storage::{query_video_controllers, VideoAdapterStatus};
use std::collections::BTreeMap;
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, IDXGIFactory1, DXGI_ADAPTER_FLAG_SOFTWARE,
};
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;

fn read_registry_gpu_drivers() -> BTreeMap<String, String> {
    let mut drivers = BTreeMap::new();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(cls) = hklm.open_subkey_with_flags(REG_DISPLAY_CLASS_SUBKEY, KEY_READ) else {
        return drivers;
    };
    for sub in cls.enum_keys().flatten() {
        if !sub.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(k) = cls.open_subkey_with_flags(&sub, KEY_READ) else {
            continue;
        };
        if let (Ok(desc), Ok(ver)) = (
            k.get_value::<String, _>("DriverDesc"),
            k.get_value::<String, _>("DriverVersion"),
        ) {
            let clean_desc = desc.trim().to_ascii_lowercase();
            let clean_ver = ver.trim().to_owned();
            if !clean_desc.is_empty() && !clean_ver.is_empty() {
                drivers.insert(clean_desc, clean_ver);
            }
        }
    }
    drivers
}

fn wide_slice_to_string(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end]).trim().to_owned()
}

/// Fast DXGI 1.1 hardware adapter enumeration paired with display-class Registry driver versions (<2 ms, no WMI).
/// Falls back to `query_video_controllers()` (WMI) only if DXGI enumeration returns zero hardware adapters.
#[must_use]
pub fn query_video_adapters_fast() -> Vec<VideoAdapterStatus> {
    let mut out = Vec::new();
    let drivers = read_registry_gpu_drivers();
    // SAFETY: `CreateDXGIFactory1` creates a read-only DXGI factory COM interface for adapter enumeration.
    let factory_res: windows::core::Result<IDXGIFactory1> = unsafe { CreateDXGIFactory1() };
    if let Ok(factory) = factory_res {
        let mut idx = 0u32;
        loop {
            // SAFETY: enumerates adapter index sequentially until DXGI_ERROR_NOT_FOUND.
            let Ok(adapter) = (unsafe { factory.EnumAdapters1(idx) }) else {
                break;
            };
            idx += 1;
            let Ok(desc) = (unsafe { adapter.GetDesc1() }) else {
                continue;
            };
            if (desc.Flags & (DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32)) != 0 {
                continue;
            }
            let name = wide_slice_to_string(&desc.Description);
            if name.is_empty() {
                continue;
            }
            let low = name.to_ascii_lowercase();
            let driver = drivers
                .get(&low)
                .cloned()
                .or_else(|| {
                    drivers
                        .iter()
                        .find(|(k, _)| k.contains(&low) || low.contains(k.as_str()))
                        .map(|(_, v)| v.clone())
                })
                .unwrap_or_default();
            let vram_mb = (desc.DedicatedVideoMemory as f64 / 1_048_576.0).round() as u64;
            out.push(VideoAdapterStatus {
                name,
                driver,
                status: "OK".to_owned(),
                vram_mb,
            });
        }
    }
    if out.is_empty() {
        return query_video_controllers();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_video_adapters_fast_returns_sane_list_without_panicking() {
        let adapters = query_video_adapters_fast();
        for a in &adapters {
            assert!(!a.name.trim().is_empty());
        }
    }
}
