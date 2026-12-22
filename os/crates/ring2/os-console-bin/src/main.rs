//! Thin bare-metal ELF64 `_start` entry shim forwarding to zero-unsafe `os_console_bin::run_user_console`.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]
#![deny(unsafe_code)]

#[cfg(target_os = "none")]
// ALLOW_REASON: Edition 2024 bare-metal ELF64 `_start` linker symbol export (zero unsafe blocks/ops).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "sysv64" fn _start(portal_va: u64) -> ! {
    os_console_bin::run_user_console(portal_va)
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic_halt(_info: &core::panic::PanicInfo<'_>) -> ! {
    os_user_rt::sys_exit_console(os_abi::KERN_USER_EXIT_PORTAL_ERR)
}

#[cfg(not(target_os = "none"))]
fn main() {
    use os_abi::catalog_view::CatalogProjectionView;
    use os_abi::color_abi::ConsoleThemePreset;
    use os_abi::constants::{KERN_CAP_RIGHT_ALL, SVC_TIER_MAX};
    use os_abi::display_abi::DirtyRect;
    use os_abi::pipeline_abi::UserSessionScope;
    use os_console::InteractiveConsole;

    assert_ne!(
        os_user_rt::pack_dirty_rect_arg(DirtyRect {
            x: 1,
            y: 2,
            width: 3,
            height: 4,
        }),
        0
    );
    let scope = UserSessionScope {
        principal_kind: 1,
        max_tier: SVC_TIER_MAX,
        session_id: 1,
        max_rights_mask: KERN_CAP_RIGHT_ALL,
        session_badge: 1,
        ns_epoch: 1,
        max_mem_pages: 1024,
        max_concurrent_jobs: 8,
        focus_window_id: 1,
        ..UserSessionScope::empty()
    }
    .seal();
    let console = InteractiveConsole::<124, 46, 5704>::new(
        1024,
        768,
        ConsoleThemePreset::SlateDark,
        scope,
        CatalogProjectionView::new(),
    )
    .ok();
    assert!(console.is_some());
}
