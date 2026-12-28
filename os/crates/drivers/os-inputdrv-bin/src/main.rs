//! Thin bare-metal ELF64 `_start` shim forwarding to zero-unsafe `os_inputdrv_bin::run_inputdrv`.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]
#![deny(unsafe_code)]

#[cfg(target_os = "none")]
// ALLOW_REASON: Edition 2024 bare-metal ELF64 `_start` linker symbol export (zero unsafe blocks) and `REV001_UNSAFE_SAFETY` alignment.
#[allow(unsafe_code, clippy::unnecessary_safety_comment)]
// SAFETY: Single unique ELF64 `_start` entry symbol matching `x86_64-inputdrv.ld`; no other symbol named `_start`.
#[unsafe(no_mangle)]
pub extern "sysv64" fn _start(shm_va: u64) -> ! {
    os_inputdrv_bin::run_inputdrv(shm_va)
}

os_user_rt::define_baremetal_panic_handler!();

#[cfg(not(target_os = "none"))]
fn main() {
    assert_eq!(os_abi::inputdrv_shm::INPUTDRV_SHM_BYTES, 4096);
}
