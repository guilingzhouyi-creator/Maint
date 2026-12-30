//! Thin bare-metal ELF64 `_start` shim forwarding to zero-unsafe `os_devmgrd_bin::run_devmgrd`.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]
#![deny(unsafe_code)]

#[cfg(target_os = "none")]
// ALLOW_REASON: Edition 2024 bare-metal ELF64 `_start` linker symbol export (zero unsafe blocks) and `REV001_UNSAFE_SAFETY` alignment.
#[allow(unsafe_code, clippy::unnecessary_safety_comment)]
// SAFETY: Single unique ELF64 `_start` entry symbol matching `x86_64-devmgrd.ld`; no other symbol named `_start`.
#[unsafe(no_mangle)]
pub extern "sysv64" fn _start(portal_va: u64) -> ! {
    os_devmgrd_bin::run_devmgrd(portal_va)
}

os_user_rt::define_baremetal_panic_handler!();

#[cfg(not(target_os = "none"))]
fn main() {
    let svc = os_devmgrd_bin::DevmgrDaemonService::ZERO;
    assert_eq!(svc.health_digest().discovered_devs, 0);
}
