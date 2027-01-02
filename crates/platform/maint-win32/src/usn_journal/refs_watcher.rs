use std::collections::BTreeSet;
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};

/// Asynchronous Win32 `ReadDirectoryChangesExW` (`ReadDirectoryNotifyExtendedInformation`, fallback `ReadDirectoryChangesW`)
/// watcher giving ReFS / Dev Drive volumes incremental dirty-prefix awareness with zero-syscall attribute/reparse filtering.
pub struct RefsDirWatcher {
    root: std::path::PathBuf,
    dir_handle: HANDLE,
    event_handle: HANDLE,
    overlapped: std::pin::Pin<Box<windows_sys::Win32::System::IO::OVERLAPPED>>,
    buffer: std::pin::Pin<Box<[u32]>>,
    pending_read: bool,
    extended_mode: bool,
}

// Win32 `ReadDirectoryChangesExW` signature resolved dynamically from `kernel32.dll`.
type ReadDirectoryChangesExFn = unsafe extern "system" fn(
    HANDLE,
    *mut core::ffi::c_void,
    u32,
    i32,
    u32,
    *mut u32,
    *mut windows_sys::Win32::System::IO::OVERLAPPED,
    windows_sys::Win32::System::IO::LPOVERLAPPED_COMPLETION_ROUTINE,
    windows_sys::Win32::Storage::FileSystem::READ_DIRECTORY_NOTIFY_INFORMATION_CLASS,
) -> i32;

pub(crate) fn resolve_read_dir_changes_ex() -> Option<ReadDirectoryChangesExFn> {
    use std::sync::OnceLock;
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    static FN: OnceLock<Option<ReadDirectoryChangesExFn>> = OnceLock::new();
    *FN.get_or_init(|| {
        let k32 = crate::os_env::to_wide_nul("kernel32.dll");
        // SAFETY: `kernel32.dll` stays resident for process lifetime.
        let hmod = unsafe { GetModuleHandleW(k32.as_ptr()) };
        if hmod.is_null() {
            return None;
        }
        // SAFETY: NUL-terminated ASCII proc name; signature matches `ReadDirectoryChangesExW`.
        let proc_ptr = unsafe { GetProcAddress(hmod, c"ReadDirectoryChangesExW".as_ptr().cast()) }?;
        // SAFETY: non-null proc pointer resolved from `kernel32!ReadDirectoryChangesExW`.
        Some(unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, ReadDirectoryChangesExFn>(
                proc_ptr,
            )
        })
    })
}

// SAFETY: handles are kernel objects synchronized solely by single owner `&mut self` (never shared across threads).
unsafe impl Send for RefsDirWatcher {}

impl RefsDirWatcher {
    /// Open an asynchronous recursive directory watcher (`ReadDirectoryChangesExW` / `ReadDirectoryChangesW`) on `root`.
    #[must_use]
    pub fn start(root: &std::path::Path) -> Option<Self> {
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY};
        use windows_sys::Win32::System::Threading::CreateEventW;

        if !root.is_dir() {
            return None;
        }
        let wide = crate::filesystem_ntfs::to_extended_wide(root);
        // SAFETY: directory handle opened with `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED` for async directory notifications.
        let dir_handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        };
        if dir_handle == INVALID_HANDLE_VALUE || dir_handle.is_null() {
            return None;
        }
        // SAFETY: unnamed manual-reset event (`bManualReset = 1`) for `OVERLAPPED` completion polling.
        let event_handle = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if event_handle.is_null() {
            crate::handles::close_raw_handle(dir_handle);
            return None;
        }
        let mut overlapped = Box::pin(windows_sys::Win32::System::IO::OVERLAPPED::default());
        overlapped.hEvent = event_handle;
        let mut watcher = Self {
            root: root.to_path_buf(),
            dir_handle,
            event_handle,
            overlapped,
            buffer: std::pin::Pin::from(vec![0u32; 8_192].into_boxed_slice()),
            pending_read: false,
            extended_mode: resolve_read_dir_changes_ex().is_some(),
        };
        if !watcher.arm_read() {
            return None;
        }
        Some(watcher)
    }

    #[must_use]
    pub fn root(&self) -> &std::path::Path {
        &self.root
    }

    /// Raw Win32 manual-reset `OVERLAPPED` event handle (`HANDLE as isize`) for zero-poll waiting.
    #[must_use]
    pub fn event_handle_raw(&self) -> isize {
        self.event_handle as isize
    }

    fn arm_read(&mut self) -> bool {
        use windows_sys::Win32::Foundation::{ERROR_IO_PENDING, GetLastError};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME,
            FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE, ReadDirectoryChangesW,
            ReadDirectoryNotifyExtendedInformation,
        };
        use windows_sys::Win32::System::Threading::ResetEvent;

        if self.pending_read {
            return true;
        }
        // SAFETY: `self.event_handle` is a live manual-reset event owned by this watcher.
        unsafe {
            let _ = ResetEvent(self.event_handle);
        }
        *self.overlapped = windows_sys::Win32::System::IO::OVERLAPPED {
            hEvent: self.event_handle,
            ..Default::default()
        };
        let buf_bytes = (self.buffer.len() * std::mem::size_of::<u32>()) as u32;
        let mut bytes_ret = 0u32;
        let filter = FILE_NOTIFY_CHANGE_FILE_NAME
            | FILE_NOTIFY_CHANGE_DIR_NAME
            | FILE_NOTIFY_CHANGE_LAST_WRITE
            | FILE_NOTIFY_CHANGE_SIZE;
        let ok = if self.extended_mode {
            if let Some(ex_fn) = resolve_read_dir_changes_ex() {
                // SAFETY: `self.buffer` and `self.overlapped` are heap-pinned for IO lifetime.
                let rc = unsafe {
                    ex_fn(
                        self.dir_handle,
                        self.buffer.as_mut_ptr().cast(),
                        buf_bytes,
                        1,
                        filter,
                        &mut bytes_ret,
                        &raw mut *self.overlapped,
                        None,
                        ReadDirectoryNotifyExtendedInformation,
                    )
                };
                if rc == 0 {
                    // SAFETY: capture error immediately after `ReadDirectoryChangesExW` returns 0.
                    let err = unsafe { GetLastError() };
                    if err != ERROR_IO_PENDING && matches!(err, 1 | 50 | 87) {
                        self.extended_mode = false;
                        // SAFETY: fallback to legacy `ReadDirectoryChangesW` on unsupported FS/OS.
                        unsafe {
                            ReadDirectoryChangesW(
                                self.dir_handle,
                                self.buffer.as_mut_ptr().cast(),
                                buf_bytes,
                                1,
                                filter,
                                &mut bytes_ret,
                                &raw mut *self.overlapped,
                                None,
                            )
                        }
                    } else {
                        rc
                    }
                } else {
                    rc
                }
            } else {
                self.extended_mode = false;
                0
            }
        } else {
            // SAFETY: `self.buffer` and `self.overlapped` are heap-pinned for IO lifetime.
            unsafe {
                ReadDirectoryChangesW(
                    self.dir_handle,
                    self.buffer.as_mut_ptr().cast(),
                    buf_bytes,
                    1,
                    filter,
                    &mut bytes_ret,
                    &raw mut *self.overlapped,
                    None,
                )
            }
        };
        if ok != 0 {
            self.pending_read = true;
            return true;
        }
        // SAFETY: capture error immediately after `ReadDirectoryChangesW` returns 0.
        let err = unsafe { GetLastError() };
        if err == ERROR_IO_PENDING {
            self.pending_read = true;
            true
        } else {
            false
        }
    }

    fn decode_notify_rel_name(
        view: &[u8],
        fn_off: usize,
        fn_bytes: usize,
    ) -> maint_core::CompactName {
        let wchar_cnt = fn_bytes / 2;
        let name_ptr = view.as_ptr().wrapping_add(fn_off);
        if (name_ptr as usize).is_multiple_of(2) {
            // SAFETY: even UTF-16 slice bounded inside `view` and 2-byte aligned.
            let wslice = unsafe { std::slice::from_raw_parts(name_ptr.cast::<u16>(), wchar_cnt) };
            crate::simd_utf16::utf16_decode_compact(wslice)
        } else {
            let mut scratch = [0u16; 260];
            let take = wchar_cnt.min(scratch.len());
            for (i, slot) in scratch[..take].iter_mut().enumerate() {
                *slot = u16::from_le_bytes([view[fn_off + i * 2], view[fn_off + i * 2 + 1]]);
            }
            crate::simd_utf16::utf16_decode_compact(&scratch[..take])
        }
    }

    /// Non-blocking poll draining changed relative parent directory paths (`root\sub`), re-arming automatically.
    pub fn poll_dirty_prefixes(&mut self, max_items: usize) -> Vec<String> {
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ACTION_MODIFIED, FILE_ATTRIBUTE_DIRECTORY, FILE_NOTIFY_EXTENDED_INFORMATION,
            FILE_NOTIFY_INFORMATION,
        };
        use windows_sys::Win32::System::IO::GetOverlappedResult;
        use windows_sys::Win32::System::Threading::WaitForSingleObject;

        if !self.pending_read && !self.arm_read() {
            return Vec::new();
        }
        // SAFETY: zero-timeout poll on manual-reset OVERLAPPED event.
        let signalled = unsafe { WaitForSingleObject(self.event_handle, 0) } == WAIT_OBJECT_0;
        if !signalled {
            return Vec::new();
        }
        let mut transferred = 0u32;
        // SAFETY: `self.overlapped` completed (event signalled); wait=0 completes immediately.
        let ok = unsafe {
            GetOverlappedResult(
                self.dir_handle,
                &raw const *self.overlapped,
                &mut transferred,
                0,
            )
        };
        self.pending_read = false;

        let mut dirs = BTreeSet::new();
        if ok != 0 && transferred > 0 {
            let max_bytes =
                (transferred as usize).min(self.buffer.len() * std::mem::size_of::<u32>());
            // SAFETY: `self.buffer` filled up to `max_bytes` by kernel IO completion.
            let view =
                unsafe { std::slice::from_raw_parts(self.buffer.as_ptr().cast::<u8>(), max_bytes) };
            let mut off = 0usize;
            if self.extended_mode {
                while off + std::mem::offset_of!(FILE_NOTIFY_EXTENDED_INFORMATION, FileName)
                    <= max_bytes
                {
                    // SAFETY: header bounds verified above; `read_unaligned` prevents alignment UB.
                    let info = unsafe {
                        std::ptr::read_unaligned(
                            view.as_ptr()
                                .add(off)
                                .cast::<FILE_NOTIFY_EXTENDED_INFORMATION>(),
                        )
                    };
                    // SAFETY: `ReparsePointTag` is a plain `u32` union field populated when `FILE_ATTRIBUTE_REPARSE_POINT` is set.
                    let reparse_tag = unsafe { info.Anonymous.ReparsePointTag };
                    let skip_cloud_or_link = crate::constants::is_link_or_cloud_dehydrated(
                        info.FileAttributes,
                        reparse_tag,
                    );
                    let pure_dir_mtime_noise = (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                        != 0
                        && info.Action == FILE_ACTION_MODIFIED;
                    let fn_off =
                        off + std::mem::offset_of!(FILE_NOTIFY_EXTENDED_INFORMATION, FileName);
                    let fn_bytes = info.FileNameLength as usize;
                    if !skip_cloud_or_link
                        && !pure_dir_mtime_noise
                        && fn_off + fn_bytes <= max_bytes
                        && fn_bytes >= 2
                    {
                        let rel_compact = Self::decode_notify_rel_name(view, fn_off, fn_bytes);
                        let full = self.root.join(rel_compact.as_str());
                        let dir_str = full
                            .parent()
                            .unwrap_or(&self.root)
                            .to_string_lossy()
                            .into_owned();
                        dirs.insert(dir_str);
                        if dirs.len() >= max_items.max(1) {
                            break;
                        }
                    }
                    if info.NextEntryOffset == 0 {
                        break;
                    }
                    off = off.saturating_add(info.NextEntryOffset as usize);
                }
            } else {
                while off + std::mem::offset_of!(FILE_NOTIFY_INFORMATION, FileName) <= max_bytes {
                    // SAFETY: header bounds verified above; `read_unaligned` prevents alignment UB.
                    let info = unsafe {
                        std::ptr::read_unaligned(
                            view.as_ptr().add(off).cast::<FILE_NOTIFY_INFORMATION>(),
                        )
                    };
                    let fn_off = off + std::mem::offset_of!(FILE_NOTIFY_INFORMATION, FileName);
                    let fn_bytes = info.FileNameLength as usize;
                    if fn_off + fn_bytes <= max_bytes && fn_bytes >= 2 {
                        let rel_compact = Self::decode_notify_rel_name(view, fn_off, fn_bytes);
                        let full = self.root.join(rel_compact.as_str());
                        let dir_str = full
                            .parent()
                            .unwrap_or(&self.root)
                            .to_string_lossy()
                            .into_owned();
                        dirs.insert(dir_str);
                        if dirs.len() >= max_items.max(1) {
                            break;
                        }
                    }
                    if info.NextEntryOffset == 0 {
                        break;
                    }
                    off = off.saturating_add(info.NextEntryOffset as usize);
                }
            }
        } else if ok == 0 {
            dirs.insert(self.root.to_string_lossy().into_owned());
        }
        let _ = self.arm_read();
        dirs.into_iter().collect()
    }
}

impl Drop for RefsDirWatcher {
    fn drop(&mut self) {
        use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult};
        if self.pending_read {
            // SAFETY: cancel pending overlapped ReadDirectoryChangesW before pinned buffers drop.
            unsafe {
                let _ = CancelIoEx(self.dir_handle, &raw const *self.overlapped);
                let mut ignored = 0u32;
                let _ = GetOverlappedResult(
                    self.dir_handle,
                    &raw const *self.overlapped,
                    &mut ignored,
                    1,
                );
            }
        }
        crate::handles::close_raw_handle(self.event_handle);
        crate::handles::close_raw_handle(self.dir_handle);
    }
}
