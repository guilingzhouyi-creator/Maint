//! Thin bare-metal ELF64 `_start` shim forwarding to zero-unsafe `os_explorer_bin::run_explorer`.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]
#![deny(unsafe_code)]

#[cfg(target_os = "none")]
// ALLOW_REASON: Edition 2024 bare-metal ELF64 `_start` linker symbol export (zero unsafe blocks/ops) and `REV001_UNSAFE_SAFETY` alignment.
#[allow(unsafe_code, clippy::unnecessary_safety_comment)]
// SAFETY: Unique bare-metal ELF64 `_start` symbol required by `x86_64-explorer.ld` entry point.
#[unsafe(no_mangle)]
pub extern "sysv64" fn _start(portal_va: u64) -> ! {
    os_explorer_bin::run_explorer(portal_va)
}

os_user_rt::define_baremetal_panic_handler!();

#[cfg(not(target_os = "none"))]
fn main() {
    let app = os_explorer_bin::ExplorerApp::new_zero();
    assert_eq!(app.entry_count(), 0);
}
