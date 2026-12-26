//! Thin bare-metal ELF64 `_start` shim forwarding to zero-unsafe `os_storaged_bin::run_storaged`.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]
#![deny(unsafe_code)]

#[cfg(target_os = "none")]
// ALLOW_REASON: Edition 2024 bare-metal ELF64 `_start` linker symbol export (zero unsafe blocks) and `REV001_UNSAFE_SAFETY` alignment.
#[allow(unsafe_code, clippy::unnecessary_safety_comment)]
// SAFETY: Single unique ELF64 `_start` entry symbol matching `x86_64-storaged.ld`; no other symbol named `_start`.
#[unsafe(no_mangle)]
pub extern "sysv64" fn _start(portal_va: u64) -> ! {
    os_storaged_bin::run_storaged(portal_va)
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic_halt(_info: &core::panic::PanicInfo<'_>) -> ! {
    os_user_rt::sys_exit_console(os_abi::KERN_USER_EXIT_PORTAL_ERR)
}

#[cfg(not(target_os = "none"))]
fn main() {
    let mut svc = os_storaged_bin::StorageDaemonService::ZERO;
    svc.init_zeroed(os_storaged_bin::STORAGED_DEFAULT_POOL_UUID);
    assert!(svc.health_digest().catalog_epoch >= 1);
}
