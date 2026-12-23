//! Thin bare-metal ELF64 `_start` shim forwarding to zero-unsafe `os_sysd_bin::run_sysd`.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]
#![deny(unsafe_code)]

#[cfg(target_os = "none")]
// ALLOW_REASON: Edition 2024 bare-metal ELF64 `_start` linker symbol export (zero unsafe blocks) and `REV001_UNSAFE_SAFETY` alignment.
#[allow(unsafe_code, clippy::unnecessary_safety_comment)]
// SAFETY: Single unique ELF64 `_start` entry symbol matching `x86_64-sysd.ld`; no other symbol named `_start`.
#[unsafe(no_mangle)]
pub extern "sysv64" fn _start(portal_va: u64) -> ! {
    os_sysd_bin::run_sysd(portal_va)
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic_halt(_info: &core::panic::PanicInfo<'_>) -> ! {
    os_user_rt::sys_exit_console(os_abi::KERN_USER_EXIT_PORTAL_ERR)
}

#[cfg(not(target_os = "none"))]
fn main() {
    let mut state = os_sysd_bin::SysdRuntimeState::new();
    assert!(state.init_default().is_ok());
    let mut reply = os_abi::ConsoleIpcReply::empty();
    let mut typed_table = os_abi::ConsoleTypedTableReply::empty();
    let req = os_abi::ConsoleIpcRequest {
        req_seq: 1,
        domain_id: os_abi::constants::DOMAIN_CONSOLE,
        operation_id: os_abi::constants::OP_CONSOLE_STATUS,
        ..os_abi::ConsoleIpcRequest::empty()
    };
    let peer = os_abi::operation_abi::AuthenticatedPeer {
        caller_pid: 2,
        caller_domain_id: os_abi::constants::DOMAIN_CONSOLE,
        caller_realm: os_abi::operation_abi::ProcessRealm::UserSession as u8,
        session_id: 1,
        session_max_tier: 2,
        session_rights_mask: os_abi::constants::KERN_CAP_RIGHT_ALL,
        ..os_abi::operation_abi::AuthenticatedPeer::default()
    };
    let _ = state.dispatch_request(
        &req,
        peer,
        os_abi::fast_status::KernelFastStatusSnapshot::EMPTY,
        10,
        &[],
        &mut typed_table,
        &mut reply,
    );
    assert!(typed_table.validate(1).is_ok());
    assert!(typed_table.table.row_count >= 1);
}
