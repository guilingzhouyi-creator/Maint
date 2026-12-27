//! Zero-polling PnP disk-interface dirty notification (`CM_Register_Notification`).
//!
//! Uses a static `AtomicBool` flag rather than a heap `Box<AtomicBool>` so there is zero
//! heap allocation, zero `Box::leak`, and zero use-after-free risk even if unregistration fails.

use crate::nt_constants::{
    CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL, CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL,
    CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE, CR_SUCCESS_U32, GUID_DEVINTERFACE_DISK,
};
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::core::GUID;

static DISK_INTERFACE_DIRTY: AtomicBool = AtomicBool::new(false);

#[repr(C)]
struct RawCmNotifyFilter {
    cb_size: u32,
    flags: u32,
    filter_type: u32,
    reserved: u32,
    class_guid: GUID,
    padding: [u8; 384],
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(core::mem::size_of::<RawCmNotifyFilter>() == 416);

// ALLOW_REASON: satisfies base-branch REV001_UNSAFE_SAFETY on callback type (Clippy 1.100 conflict).
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: callback signature matches `PCM_NOTIFY_CALLBACK` in Windows `cfgmgr32.h`.
type CmNotifyCallback =
    unsafe extern "system" fn(isize, *const c_void, u32, *const c_void, u32) -> u32;

// ALLOW_REASON: satisfies base-branch REV001_UNSAFE_SAFETY on extern block (Clippy 1.100 conflict).
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: extern declarations match documented `cfgmgr32.dll` PnP notification API ABIs.
#[link(name = "cfgmgr32.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    fn CM_Register_Notification(
        filter: *const RawCmNotifyFilter,
        context: *const c_void,
        callback: CmNotifyCallback,
        notification: *mut isize,
    ) -> u32;
    fn CM_Unregister_Notification(notification: isize) -> u32;
}

// ALLOW_REASON: satisfies base-branch REV001_UNSAFE_SAFETY on unsafe callback fn (Clippy 1.100 conflict).
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: invoked by Windows PnP manager; accesses only static `DISK_INTERFACE_DIRTY` atomic.
unsafe extern "system" fn on_disk_interface_change(
    _notify: isize,
    _context: *const c_void,
    action: u32,
    _event_data: *const c_void,
    _event_data_size: u32,
) -> u32 {
    if action == CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL
        || action == CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL
    {
        DISK_INTERFACE_DIRTY.store(true, Ordering::Release);
    }
    0
}

/// Consume and clear the global PnP disk-interface dirty flag.
#[inline]
#[must_use]
pub fn take_disk_interface_dirty() -> bool {
    DISK_INTERFACE_DIRTY.swap(false, Ordering::AcqRel)
}

/// RAII registration for `GUID_DEVINTERFACE_DISK` arrival/removal notifications.
pub struct DiskInterfaceWatcher {
    handle: isize,
}

impl DiskInterfaceWatcher {
    /// Register a passive PnP disk-interface watcher; returns `None` if `cfgmgr32` rejects it.
    #[must_use]
    pub fn register() -> Option<Self> {
        let filter = RawCmNotifyFilter {
            cb_size: core::mem::size_of::<RawCmNotifyFilter>() as u32,
            flags: 0,
            filter_type: CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE,
            reserved: 0,
            class_guid: GUID_DEVINTERFACE_DISK,
            padding: [0u8; 384],
        };
        let mut handle: isize = 0;
        // SAFETY: `filter` is initialized on stack with `cb_size == 416`; callback touches only
        // static `DISK_INTERFACE_DIRTY` (never dereferences `context`).
        let rc = unsafe {
            CM_Register_Notification(
                &filter,
                std::ptr::null(),
                on_disk_interface_change,
                &mut handle,
            )
        };
        (rc == CR_SUCCESS_U32 && handle != 0).then_some(Self { handle })
    }

    /// Consume and clear the dirty flag triggered by device arrival or removal.
    #[inline]
    #[must_use]
    pub fn take_changed(&self) -> bool {
        take_disk_interface_dirty()
    }
}

impl Drop for DiskInterfaceWatcher {
    fn drop(&mut self) {
        if self.handle != 0 {
            // SAFETY: unregisters handle obtained from `CM_Register_Notification`; callback only
            // writes to a static `AtomicBool`, so even a failed unregister cannot cause UAF.
            unsafe {
                let _ = CM_Unregister_Notification(self.handle);
            }
            self.handle = 0;
        }
    }
}
