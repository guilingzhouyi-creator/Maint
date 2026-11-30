use std::net::IpAddr;

use maint_core::error::{MaintError, Result};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    SetInterfaceDnsSettings, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1,
    DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_HANDLE,
    SC_MANAGER_CONNECT, SERVICE_CHANGE_CONFIG, SERVICE_DEMAND_START, SERVICE_NO_CHANGE,
};

#[link(name = "dnsapi", kind = "raw-dylib")]
unsafe extern "system" {
    fn DnsFlushResolverCache() -> i32;
}

struct ScHandleGuard(SC_HANDLE);

impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: owns valid Service Control Manager or service handle.
            unsafe { CloseServiceHandle(self.0) };
        }
    }
}

fn to_wide_z(s: &str) -> Vec<u16> {
    let mut w: Vec<u16> = s.encode_utf16().collect();
    w.push(0);
    w
}

/// Parse a `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` or unbraced UUID string into `windows_sys::core::GUID`.
#[must_use]
pub fn parse_guid(raw: &str) -> Option<GUID> {
    let trimmed = raw.trim().trim_start_matches('{').trim_end_matches('}');
    let mut parts = trimmed.split('-');
    let p1 = parts.next()?;
    let p2 = parts.next()?;
    let p3 = parts.next()?;
    let p4 = parts.next()?;
    let p5 = parts.next()?;
    if parts.next().is_some()
        || p1.len() != 8
        || p2.len() != 4
        || p3.len() != 4
        || p4.len() != 4
        || p5.len() != 12
    {
        return None;
    }
    let data1 = u32::from_str_radix(p1, 16).ok()?;
    let data2 = u16::from_str_radix(p2, 16).ok()?;
    let data3 = u16::from_str_radix(p3, 16).ok()?;
    let mut data4 = [0u8; 8];
    for (idx, chunk) in [0usize, 2].into_iter().enumerate() {
        data4[idx] = u8::from_str_radix(&p4[chunk..chunk + 2], 16).ok()?;
    }
    for (idx, chunk) in (0usize..12).step_by(2).enumerate() {
        data4[2 + idx] = u8::from_str_radix(&p5[chunk..chunk + 2], 16).ok()?;
    }
    Some(GUID {
        data1,
        data2,
        data3,
        data4,
    })
}

/// Partition an adapter's raw DNS server strings into `(ipv4, ipv6)` vectors, stripping IPv6 zone suffixes.
#[must_use]
pub fn adapter_dns_by_family(dns_servers: &[String]) -> (Vec<String>, Vec<String>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for raw in dns_servers {
        let addr_str = raw.split('%').next().unwrap_or(raw).trim();
        let Ok(ip) = addr_str.parse::<IpAddr>() else {
            continue;
        };
        match ip {
            IpAddr::V4(_) => v4.push(ip.to_string()),
            IpAddr::V6(_) => v6.push(ip.to_string()),
        }
    }
    (v4, v6)
}

/// Configure static DNS servers on an interface (or clear back to DHCP when `servers` is empty) via IPHelper `SetInterfaceDnsSettings`.
pub fn set_interface_dns_servers(guid_str: &str, ipv6: bool, servers: &[String]) -> Result<()> {
    let guid = parse_guid(guid_str).ok_or_else(|| {
        MaintError::InvalidConfig(format!(
            "set_interface_dns_servers: invalid adapter GUID `{guid_str}`"
        ))
    })?;
    let joined = servers
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(",");
    let mut wide = if joined.is_empty() {
        Vec::new()
    } else {
        to_wide_z(&joined)
    };
    let flags = DNS_SETTING_NAMESERVER | if ipv6 { DNS_SETTING_IPV6 } else { 0 };
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: u64::from(flags),
        Domain: std::ptr::null_mut(),
        NameServer: if wide.is_empty() {
            std::ptr::null_mut()
        } else {
            wide.as_mut_ptr()
        },
        SearchList: std::ptr::null_mut(),
        RegistrationEnabled: 0,
        RegisterAdapterName: 0,
        EnableLLMNR: 0,
        QueryAdapterName: 0,
        ProfileNameServer: std::ptr::null_mut(),
    };
    // SAFETY: `settings.Version == DNS_INTERFACE_SETTINGS_VERSION1` and `NameServer` points to NUL-terminated UTF-16 buffer or null.
    let rc = unsafe { SetInterfaceDnsSettings(guid, &settings) };
    if rc != 0 {
        return Err(MaintError::Win32 {
            api: "SetInterfaceDnsSettings",
            code: rc,
            detail: format!("{guid_str} (ipv6={ipv6})"),
        });
    }
    Ok(())
}

/// Set a Windows service's startup type to `SERVICE_DEMAND_START` (`Manual`) natively via SCM `ChangeServiceConfigW`.
pub fn set_service_demand_start(service_name: &str) -> Result<()> {
    // SAFETY: opens local active SCM database handle with connect permission.
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        // SAFETY: reads error code immediately after `OpenSCManagerW`.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "OpenSCManagerW",
            code,
            detail: service_name.to_owned(),
        });
    }
    let _scm_guard = ScHandleGuard(scm);
    let wide = to_wide_z(service_name);
    // SAFETY: `wide` is valid NUL-terminated service name string.
    let svc = unsafe { OpenServiceW(scm, wide.as_ptr(), SERVICE_CHANGE_CONFIG) };
    if svc.is_null() {
        // SAFETY: reads error code immediately after `OpenServiceW`.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "OpenServiceW",
            code,
            detail: service_name.to_owned(),
        });
    }
    let _svc_guard = ScHandleGuard(svc);
    // SAFETY: changes only `dwStartType` to `SERVICE_DEMAND_START`; all other parameters use `SERVICE_NO_CHANGE` / null.
    let ok = unsafe {
        ChangeServiceConfigW(
            svc,
            SERVICE_NO_CHANGE,
            SERVICE_DEMAND_START,
            SERVICE_NO_CHANGE,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if ok == 0 {
        // SAFETY: reads error code immediately after `ChangeServiceConfigW`.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "ChangeServiceConfigW",
            code,
            detail: service_name.to_owned(),
        });
    }
    Ok(())
}

/// Flush the Windows DNS client resolver cache directly via `dnsapi.dll::DnsFlushResolverCache`.
pub fn flush_dns_resolver_cache() -> Result<()> {
    // SAFETY: undocumented-header but standard OS-exported parameterless function in `dnsapi.dll` (`BOOL`).
    let ok = unsafe { DnsFlushResolverCache() };
    if ok == 0 {
        // SAFETY: reads Win32 error if cache flush failed.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "DnsFlushResolverCache",
            code,
            detail: "DNS cache flush failed".to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_guid_handles_braced_unbraced_and_invalid() {
        let g = parse_guid("{6BA7B810-9DAD-11D1-80B4-00C04FD430C8}");
        assert_eq!(
            g.map(|v| (v.data1, v.data2, v.data3, v.data4)),
            Some((
                0x6BA7_B810,
                0x9DAD,
                0x11D1,
                [0x80, 0xB4, 0x00, 0xC0, 0x4F, 0xD4, 0x30, 0xC8]
            ))
        );
        assert!(parse_guid("6ba7b810-9dad-11d1-80b4-00c04fd430c8").is_some());
        assert!(parse_guid("not-a-guid").is_none());
    }

    #[test]
    fn adapter_dns_by_family_partitions_v4_and_v6_with_zones() {
        let raw = vec![
            "223.5.5.5".to_owned(),
            "fe80::1%12".to_owned(),
            "invalid".to_owned(),
            "1.1.1.1".to_owned(),
        ];
        let (v4, v6) = adapter_dns_by_family(&raw);
        assert_eq!(v4, vec!["223.5.5.5", "1.1.1.1"]);
        assert_eq!(v6, vec!["fe80::1"]);
    }
}
