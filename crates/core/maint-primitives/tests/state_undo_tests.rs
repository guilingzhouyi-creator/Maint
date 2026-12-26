use maint_primitives::{
    RegistryHive, RegistryValueSnapshot, ServiceStartMode, StateUndoEntry, push_oldest_wins,
};

#[test]
fn push_oldest_wins_deduplicates_case_insensitively() {
    let mut log = Vec::new();
    let first = StateUndoEntry::Registry {
        hive: RegistryHive::CurrentUser,
        subkey: r"Software\Example".to_owned(),
        value_name: "Mode".to_owned(),
        old_value: RegistryValueSnapshot::Dword(1),
    };
    let second = StateUndoEntry::Registry {
        hive: RegistryHive::CurrentUser,
        subkey: r"software\example".to_owned(),
        value_name: "mode".to_owned(),
        old_value: RegistryValueSnapshot::Dword(2),
    };
    assert_eq!(push_oldest_wins(&mut log, first.clone()), Ok(true));
    assert_eq!(push_oldest_wins(&mut log, second), Ok(false));
    assert_eq!(log.len(), 1);
    assert_eq!(log[0], first);
}

#[test]
fn validation_rejects_bad_entries_and_non_standard_services() {
    let bad_svc = StateUndoEntry::ServiceStart {
        service_name: "BootDrv".to_owned(),
        old_mode: ServiceStartMode::Other(0),
    };
    assert!(bad_svc.validate().is_err());

    let bad_reg = StateUndoEntry::Registry {
        hive: RegistryHive::LocalMachine,
        subkey: r"Software\Bad".to_owned(),
        value_name: "Bad\nName".to_owned(),
        old_value: RegistryValueSnapshot::Absent,
    };
    assert!(bad_reg.validate().is_err());
    assert!(bad_reg.requires_elevation());

    let json = serde_json::to_string(&StateUndoEntry::Registry {
        hive: RegistryHive::CurrentUser,
        subkey: r"Software\Maint".to_owned(),
        value_name: "Path".to_owned(),
        old_value: RegistryValueSnapshot::ExpandSz("%LOCALAPPDATA%\\Maint".to_owned()),
    });
    assert!(json.is_ok());
}
