use crate::os_env::ComGuard;
use windows::core::BSTR;
use windows::Win32::NetworkManagement::WindowsFirewall::{INetFwPolicy2, NetFwPolicy2};
use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};

fn with_fw_policy2<F>(f: F) -> bool
where
    F: FnOnce(&INetFwPolicy2) -> windows::core::Result<()>,
{
    let Ok(_guard) = ComGuard::init_multithreaded() else {
        return false;
    };
    // SAFETY: creates local `NetFwPolicy2` COM instance to inspect/update Windows Firewall rules.
    let Ok(policy) = (unsafe {
        CoCreateInstance::<_, INetFwPolicy2>(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)
    }) else {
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
    // SAFETY: `with_fw_policy2` supplies initialized COM `INetFwPolicy2` interface for `Rules::Remove`.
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
    // SAFETY: `with_fw_policy2` supplies initialized COM `INetFwPolicy2` interface for `Rules::Item`/`SetRemoteAddresses`.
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
