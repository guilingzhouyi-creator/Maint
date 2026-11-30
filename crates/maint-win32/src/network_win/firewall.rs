use windows::core::{BSTR, HRESULT};
use windows::Win32::NetworkManagement::WindowsFirewall::{INetFwPolicy2, NetFwPolicy2};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_MULTITHREADED,
};

const RPC_E_CHANGED_MODE_HR: HRESULT = HRESULT(0x8001_0106u32 as i32);

struct ComGuard(bool);
impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: balances successful `CoInitializeEx` on this thread.
            unsafe { CoUninitialize() };
        }
    }
}

fn with_fw_policy2<F>(f: F) -> bool
where
    F: FnOnce(&INetFwPolicy2) -> windows::core::Result<()>,
{
    // SAFETY: initializes COM apartment safely and frees when guard drops.
    let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    if hr.is_err() && hr != RPC_E_CHANGED_MODE_HR {
        return false;
    }
    let _guard = ComGuard(hr.is_ok());
    // SAFETY: creates local `NetFwPolicy2` COM instance to inspect/update Windows Firewall rules.
    let Ok(policy) =
        (unsafe { CoCreateInstance::<_, INetFwPolicy2>(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) })
    else {
        return false;
    };
    f(&policy).is_ok()
}

/// Remove a Windows Firewall rule by exact name natively via `INetFwPolicy2::Rules::Remove`.
pub fn delete_firewall_rule(rule_name: &str) -> bool {
    let trimmed = rule_name.trim();
    if trimmed.is_empty() {
        return false;
    }
    with_fw_policy2(|policy| unsafe {
        let rules = policy.Rules()?;
        let b_name = BSTR::from(trimmed);
        rules.Remove(&b_name)
    })
}

/// Update an existing Windows Firewall rule's `RemoteAddresses` list via `INetFwPolicy2::Rules::Item`.
pub fn set_firewall_rule_remote_addresses(rule_name: &str, remote_addrs: &str) -> bool {
    let trimmed = rule_name.trim();
    let addrs = remote_addrs.trim();
    if trimmed.is_empty() || addrs.is_empty() {
        return false;
    }
    with_fw_policy2(|policy| unsafe {
        let rules = policy.Rules()?;
        let b_name = BSTR::from(trimmed);
        let rule = rules.Item(&b_name)?;
        let b_addrs = BSTR::from(addrs);
        rule.SetRemoteAddresses(&b_addrs)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_empty_rule_name_returns_false_safely() {
        assert!(!delete_firewall_rule("   "));
        assert!(!set_firewall_rule_remote_addresses("", "127.0.0.1"));
        assert!(!set_firewall_rule_remote_addresses("SomeRule", ""));
    }
}
