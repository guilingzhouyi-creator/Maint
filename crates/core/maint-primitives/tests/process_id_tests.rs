use maint_primitives::{NT_EPOCH_DIFF_100NS, NtBirthTicks, ProcessInstanceId};

#[test]
fn nt_birth_ticks_epoch_and_validity() {
    assert!(!NtBirthTicks::UNKNOWN.is_valid());
    assert_eq!(NtBirthTicks::UNKNOWN.to_unix_ms(), 0);
    assert_eq!(NtBirthTicks(NT_EPOCH_DIFF_100NS).to_unix_ms(), 0);
    assert_eq!(
        NtBirthTicks(NT_EPOCH_DIFF_100NS + 12_345_678).to_unix_ms(),
        1234
    );

    let from_parts = NtBirthTicks::from_filetime_parts(0xDEAD_BEEF, 0x01DB_0001);
    assert_eq!(from_parts.0, (0x01DB_0001u64 << 32) | 0xDEAD_BEEF);
    assert!(from_parts.is_valid());
}

#[test]
fn process_instance_id_gates_kernel_and_unknown_birth() {
    assert!(!ProcessInstanceId::new(0, NtBirthTicks(1)).is_actionable_user_process());
    assert!(!ProcessInstanceId::new(4, NtBirthTicks(1)).is_actionable_user_process());
    assert!(!ProcessInstanceId::new(1234, NtBirthTicks::UNKNOWN).is_actionable_user_process());
    assert!(ProcessInstanceId::new(1234, NtBirthTicks(123)).is_actionable_user_process());
}
