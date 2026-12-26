#![cfg(windows)]

use maint_core::{
    RegistryHive, RegistryValueSnapshot, ServiceStartMode, StateRestoreStatus, StateUndoEntry,
};
use maint_win32::{
    query_service_start_mode, replay_state_undo_entry, restore_registry_value,
    restore_service_start_mode, snapshot_registry_value,
};
use winreg::RegKey;
use winreg::enums::HKEY_CURRENT_USER;

struct TempHkcuKey(String);

impl Drop for TempHkcuKey {
    fn drop(&mut self) {
        let _ = RegKey::predef(HKEY_CURRENT_USER).delete_subkey_all(&self.0);
    }
}

#[test]
fn hkcu_registry_undo_roundtrip_and_idempotency() {
    let subkey = format!(r"Software\MaintTestUndo\p2_{}", std::process::id());
    let _cleanup = TempHkcuKey(subkey.clone());
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);

    let snap = snapshot_registry_value(RegistryHive::CurrentUser, &subkey, "Setting");
    assert!(matches!(snap, Ok(RegistryValueSnapshot::Absent)));

    let created = hkcu.create_subkey(&subkey);
    assert!(created.is_ok());
    let Ok((key, _)) = created else { return };
    assert!(key.set_value("Setting", &42u32).is_ok());

    let before_exp = RegistryValueSnapshot::ExpandSz("%LOCALAPPDATA%\\Test".to_owned());
    let r1 = restore_registry_value(RegistryHive::CurrentUser, &subkey, "ExpandVal", &before_exp);
    assert!(matches!(r1, Ok(StateRestoreStatus::Restored)));
    let r2 = restore_registry_value(RegistryHive::CurrentUser, &subkey, "ExpandVal", &before_exp);
    assert!(matches!(r2, Ok(StateRestoreStatus::AlreadyRestored)));
    let round = snapshot_registry_value(RegistryHive::CurrentUser, &subkey, "ExpandVal");
    assert!(matches!(round, Ok(ref v) if v == &before_exp));

    let entry = StateUndoEntry::Registry {
        hive: RegistryHive::CurrentUser,
        subkey,
        value_name: "Setting".to_owned(),
        old_value: RegistryValueSnapshot::Absent,
    };
    assert!(matches!(
        replay_state_undo_entry(&entry),
        Ok(StateRestoreStatus::Restored)
    ));
    assert!(matches!(
        replay_state_undo_entry(&entry),
        Ok(StateRestoreStatus::AlreadyRestored)
    ));
}

#[test]
fn missing_service_queries_none_and_skips_idempotently() {
    let missing = "MaintNonExistentTestSvc_9F3A";
    let q = query_service_start_mode(missing);
    assert!(matches!(q, Ok(None)), "{q:?}");
    let r = restore_service_start_mode(missing, ServiceStartMode::Demand);
    assert!(matches!(r, Ok(StateRestoreStatus::AbsentSkipped)), "{r:?}");
}
