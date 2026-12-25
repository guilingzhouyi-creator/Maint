//! Thin bare-metal ELF64 `_start` entry shim forwarding to zero-unsafe `os_desktop_bin::run_desktop_shell`.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]
#![deny(unsafe_code)]

#[cfg(target_os = "none")]
// ALLOW_REASON: Edition 2024 `#[unsafe(no_mangle)]` exports bare-metal `_start` with explicit safety rationale.
#[allow(unsafe_code, clippy::unnecessary_safety_comment)]
// SAFETY: Unique bare-metal ELF64 `_start` entry symbol required by `x86_64-user.ld`.
#[unsafe(no_mangle)]
pub extern "sysv64" fn _start(portal_va: u64) -> ! {
    os_desktop_bin::run_desktop_shell(portal_va)
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic_halt(_info: &core::panic::PanicInfo<'_>) -> ! {
    os_user_rt::sys_exit_console(os_abi::KERN_USER_EXIT_PORTAL_ERR)
}

#[cfg(not(target_os = "none"))]
fn main() {
    let app = os_desktop_bin::DesktopShellApp::new_for_resolution(1920, 1080);
    assert!(app.bottom_bar_visible());
    assert!(!app.quick_menu_open());
}
