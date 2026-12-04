pub use maint_core::math::round_n;
pub use maint_core::{BoundedTopK, CompactName, FastHashMap};
use std::collections::HashMap;
use windows_sys::Wdk::System::SystemInformation::{
    NtQuerySystemInformation, SystemProcessInformation,
};
use windows_sys::Wdk::System::Threading::{
    NtQueryInformationProcess, ProcessCommandLineInformation,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, HANDLE, STILL_ACTIVE, UNICODE_STRING,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX};
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, GetGuiResources, GetProcessHandleCount, GetProcessIoCounters,
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, TerminateProcess, GR_GDIOBJECTS,
    GR_USEROBJECTS, IO_COUNTERS, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
};
use windows_sys::Win32::System::WindowsProgramming::SYSTEM_PROCESS_INFORMATION;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowThreadProcessId, IsWindowVisible,
};

#[derive(Debug, Clone, Default)]
pub struct WinProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub name_lower: String,
    pub private_mb: f64,
    pub working_set_mb: f64,
    pub peak_ws_mb: f64,
    pub handle_count: u32,
    pub threads: u32,
    pub create_filetime_100ns: u64,
    pub cpu_total_ms: f64,
    pub io_read_bytes: u64,
    pub io_write_bytes: u64,
    pub page_faults: u32,
    pub gdi_objects: u32,
    pub user_objects: u32,
    pub exe_path: String,
}

#[derive(Debug, Clone, Default)]
pub struct WinProcessName {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub name_lower: String,
}

/// Cache-friendly Structure-of-Arrays (SoA) Windows process table populated in a single
/// `NtQuerySystemInformation` pass with inline [`CompactName`] (`22 B`) avoiding per-process heap allocations.
#[derive(Debug, Clone, Default)]
pub struct ProcessTableSoA {
    pub pids: Vec<u32>,
    pub ppids: Vec<u32>,
    pub names: Vec<CompactName>,
    pub names_lower: Vec<CompactName>,
    pub private_kb: Vec<u32>,
    pub working_set_kb: Vec<u32>,
    pub peak_ws_kb: Vec<u32>,
    pub handle_counts: Vec<u32>,
    pub threads: Vec<u32>,
    pub page_faults: Vec<u32>,
    pub create_filetime_100ns: Vec<u64>,
    pub cpu_total_ms: Vec<f32>,
    pub io_read_bytes: Vec<u64>,
    pub io_write_bytes: Vec<u64>,
}

impl ProcessTableSoA {
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            pids: Vec::with_capacity(cap),
            ppids: Vec::with_capacity(cap),
            names: Vec::with_capacity(cap),
            names_lower: Vec::with_capacity(cap),
            private_kb: Vec::with_capacity(cap),
            working_set_kb: Vec::with_capacity(cap),
            peak_ws_kb: Vec::with_capacity(cap),
            handle_counts: Vec::with_capacity(cap),
            threads: Vec::with_capacity(cap),
            page_faults: Vec::with_capacity(cap),
            create_filetime_100ns: Vec::with_capacity(cap),
            cpu_total_ms: Vec::with_capacity(cap),
            io_read_bytes: Vec::with_capacity(cap),
            io_write_bytes: Vec::with_capacity(cap),
        }
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.pids.len()
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pids.is_empty()
    }

    pub fn clear(&mut self) {
        self.pids.clear();
        self.ppids.clear();
        self.names.clear();
        self.names_lower.clear();
        self.private_kb.clear();
        self.working_set_kb.clear();
        self.peak_ws_kb.clear();
        self.handle_counts.clear();
        self.threads.clear();
        self.page_faults.clear();
        self.create_filetime_100ns.clear();
        self.cpu_total_ms.clear();
        self.io_read_bytes.clear();
        self.io_write_bytes.clear();
    }

    /// Re-populate this SoA table in place without reallocating its column vectors.
    pub fn refresh_from_kernel(&mut self) {
        self.clear();
        for_each_nt_process_record(
            None,
            |pid, ppid, name, name_lower, spi, create_ft, cpu_ms| {
                let (io_r, io_w) = spi_io_transfer_bytes(spi);
                self.pids.push(pid);
                self.ppids.push(ppid);
                self.names.push(name);
                self.names_lower.push(name_lower);
                self.private_kb
                    .push((spi.PrivatePageCount / 1024).min(u32::MAX as usize) as u32);
                self.working_set_kb
                    .push((spi.WorkingSetSize / 1024).min(u32::MAX as usize) as u32);
                self.peak_ws_kb
                    .push((spi.PeakWorkingSetSize / 1024).min(u32::MAX as usize) as u32);
                self.handle_counts.push(spi.HandleCount);
                self.threads.push(spi.NumberOfThreads);
                self.page_faults.push(spi.Reserved4);
                self.create_filetime_100ns.push(create_ft);
                self.cpu_total_ms.push(cpu_ms as f32);
                self.io_read_bytes.push(io_r);
                self.io_write_bytes.push(io_w);
            },
        );
    }

    #[must_use]
    pub fn total_private_mb(&self) -> f64 {
        let sum_kb: u64 = self.private_kb.iter().map(|&k| u64::from(k)).sum();
        round_n(sum_kb as f64 / 1024.0, 1)
    }

    #[must_use]
    pub fn total_handles(&self) -> u64 {
        self.handle_counts.iter().map(|&h| u64::from(h)).sum()
    }

    /// Index rows by PID for O(1) lookup without copying the table into AoS records.
    #[must_use]
    pub fn build_pid_index(&self) -> HashMap<u32, usize> {
        let mut idx = HashMap::with_capacity(self.pids.len());
        for (i, &pid) in self.pids.iter().enumerate() {
            idx.insert(pid, i);
        }
        idx
    }

    /// Materialize AoS [`WinProcessInfo`] records on demand for legacy consumers.
    #[must_use]
    pub fn to_win_process_infos(&self) -> Vec<WinProcessInfo> {
        let mut out = Vec::with_capacity(self.len());
        for i in 0..self.len() {
            out.push(WinProcessInfo {
                pid: self.pids[i],
                ppid: self.ppids[i],
                name: self.names[i].as_str().to_owned(),
                name_lower: self.names_lower[i].as_str().to_owned(),
                private_mb: round_n(f64::from(self.private_kb[i]) / 1024.0, 1),
                working_set_mb: round_n(f64::from(self.working_set_kb[i]) / 1024.0, 1),
                peak_ws_mb: round_n(f64::from(self.peak_ws_kb[i]) / 1024.0, 1),
                handle_count: self.handle_counts[i],
                threads: self.threads[i],
                create_filetime_100ns: self.create_filetime_100ns[i],
                cpu_total_ms: f64::from(self.cpu_total_ms[i]),
                io_read_bytes: self.io_read_bytes.get(i).copied().unwrap_or(0),
                io_write_bytes: self.io_write_bytes.get(i).copied().unwrap_or(0),
                page_faults: self.page_faults[i],
                gdi_objects: 0,
                user_objects: 0,
                exe_path: String::new(),
            });
        }
        out
    }

    /// Convert SoA table into `WinProcessInfo` records attaching cumulative I/O transfer bytes from `io_bytes_t1`.
    #[must_use]
    pub fn to_win_process_infos_with_io(
        &self,
        io_bytes_t1: &HashMap<u32, u64>,
    ) -> Vec<WinProcessInfo> {
        let mut out = self.to_win_process_infos();
        for p in &mut out {
            if let Some(&tot) = io_bytes_t1.get(&p.pid) {
                p.io_read_bytes = tot;
            }
        }
        out
    }
}

#[inline]
fn query_exe_path_from_handle(h: HANDLE, path_buf: &mut [u16]) -> Option<String> {
    let mut plen = path_buf.len() as u32;
    // SAFETY: `h` valid process handle, `path_buf` mutable slice of `plen` elements.
    if unsafe { QueryFullProcessImageNameW(h, 0, path_buf.as_mut_ptr(), &mut plen) } != 0 {
        Some(String::from_utf16_lossy(&path_buf[..plen as usize]))
    } else {
        None
    }
}

/// Lazily query the full executable image path for a single `pid` via `QueryFullProcessImageNameW`.
#[must_use]
pub fn query_pid_exe_path(pid: u32) -> Option<String> {
    if pid <= 4 {
        return None;
    }
    // SAFETY: `PROCESS_QUERY_LIMITED_INFORMATION` works without VM read rights on Win8.1+.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return None;
    }
    let mut path_buf = [0u16; 1024];
    let res = query_exe_path_from_handle(h, &mut path_buf);
    // SAFETY: handle opened above is always closed before return.
    unsafe {
        let _ = CloseHandle(h);
    }
    res
}

/// Lightweight ToolHelp process enumeration returning PID, PPID, and executable name without `NtQuerySystemInformation`.
#[must_use]
pub fn snapshot_process_names() -> Vec<WinProcessName> {
    let mut out = Vec::with_capacity(384);
    // SAFETY: read-only ToolHelp snapshot closed before return.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if !snap.is_null() && snap != (-1isize as HANDLE) {
        let mut pe = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        // SAFETY: `pe.dwSize` initialized; `snap` valid.
        if unsafe { Process32FirstW(snap, &mut pe) } != 0 {
            loop {
                let end = pe
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(pe.szExeFile.len());
                let name = String::from_utf16_lossy(&pe.szExeFile[..end]);
                out.push(WinProcessName {
                    pid: pe.th32ProcessID,
                    ppid: pe.th32ParentProcessID,
                    name_lower: name.to_ascii_lowercase(),
                    name,
                });
                if unsafe { Process32NextW(snap, &mut pe) } == 0 {
                    break;
                }
            }
        }
        // SAFETY: valid handle returned by `CreateToolhelp32Snapshot`.
        unsafe {
            let _ = CloseHandle(snap);
        }
    }
    out
}

fn compile_ascii_ci_patterns(cfg_names: &[String], exact_fallback: &[&str]) -> (Vec<String>, bool) {
    if cfg_names.is_empty() {
        return (
            exact_fallback
                .iter()
                .map(|s| (*s).to_ascii_lowercase())
                .collect(),
            true,
        );
    }
    let pats = cfg_names
        .iter()
        .map(|n| n.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    (pats, false)
}

#[inline]
fn exe_matches_ci(name_lower: &str, pats: &[String], exact_only: bool) -> bool {
    if exact_only {
        pats.iter().any(|p| name_lower == p)
    } else {
        pats.iter().any(|p| name_lower.contains(p.as_str()))
    }
}

fn for_each_toolhelp_exe_lower(mut visitor: impl FnMut(u32, &str) -> bool) {
    // SAFETY: read-only ToolHelp snapshot closed before return.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == (-1isize as HANDLE) {
        return;
    }
    let mut pe = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut raw_stack = [0u8; 260];
    let mut lower_stack = [0u8; 260];
    // SAFETY: `pe.dwSize` initialized; `snap` valid.
    if unsafe { Process32FirstW(snap, &mut pe) } != 0 {
        loop {
            let end = pe
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(pe.szExeFile.len());
            let wslice = &pe.szExeFile[..end];
            let keep_going = if let Some(n) = crate::simd_utf16::utf16_ascii_lower_to_stack(
                wslice,
                &mut raw_stack,
                &mut lower_stack,
            ) {
                std::str::from_utf8(&lower_stack[..n])
                    .map_or(true, |low| visitor(pe.th32ProcessID, low))
            } else {
                let low = String::from_utf16_lossy(wslice).to_ascii_lowercase();
                visitor(pe.th32ProcessID, &low)
            };
            if !keep_going || unsafe { Process32NextW(snap, &mut pe) } == 0 {
                break;
            }
        }
    }
    // SAFETY: valid handle returned by `CreateToolhelp32Snapshot`.
    unsafe {
        let _ = CloseHandle(snap);
    }
}

/// Zero-heap-per-process ToolHelp matcher checking two process-name pattern groups in one OS snapshot.
/// Returns `(any_first_matched, second_group_pids)`.
#[must_use]
pub fn match_process_names_dual_ci(
    first_cfg: &[String],
    first_exact_fallback: &[&str],
    second_cfg: &[String],
    second_exact_fallback: &[&str],
) -> (bool, Vec<u32>) {
    let (first_pats, first_exact) = compile_ascii_ci_patterns(first_cfg, first_exact_fallback);
    let (second_pats, second_exact) = compile_ascii_ci_patterns(second_cfg, second_exact_fallback);
    let mut first_hit = false;
    let mut second_pids = Vec::new();
    for_each_toolhelp_exe_lower(|pid, low_str| {
        if !first_hit && exe_matches_ci(low_str, &first_pats, first_exact) {
            first_hit = true;
        }
        if exe_matches_ci(low_str, &second_pats, second_exact) {
            second_pids.push(pid);
        }
        true
    });
    (first_hit, second_pids)
}

/// Zero-heap-per-process ToolHelp matcher returning PIDs whose executable matches `cfg_names` (or `exact_fallback`).
#[must_use]
pub fn find_matching_process_pids_ci(cfg_names: &[String], exact_fallback: &[&str]) -> Vec<u32> {
    let (pats, exact_only) = compile_ascii_ci_patterns(cfg_names, exact_fallback);
    if pats.is_empty() {
        return Vec::new();
    }
    let mut pids = Vec::new();
    for_each_toolhelp_exe_lower(|pid, low_str| {
        if exe_matches_ci(low_str, &pats, exact_only) {
            pids.push(pid);
        }
        true
    });
    pids
}

/// Extract cumulative `(ReadTransferCount, WriteTransferCount)` directly from `SYSTEM_PROCESS_INFORMATION::Reserved7`.
#[inline]
fn spi_io_transfer_bytes(spi: &SYSTEM_PROCESS_INFORMATION) -> (u64, u64) {
    (
        spi.Reserved7[3].max(0) as u64,
        spi.Reserved7[4].max(0) as u64,
    )
}

/// O(1) Win32 liveness check for a single `pid` via `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `GetExitCodeProcess`.
#[must_use]
pub fn is_pid_alive_fast(target_pid: u32) -> bool {
    if target_pid <= 4 {
        return false;
    }
    // SAFETY: `PROCESS_QUERY_LIMITED_INFORMATION` requests minimal status rights; handle is closed immediately.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, target_pid) };
    if h.is_null() {
        // SAFETY: `GetLastError` inspected immediately after failed `OpenProcess`.
        return unsafe { GetLastError() } == ERROR_ACCESS_DENIED;
    }
    let mut exit_code = 0u32;
    // SAFETY: `h` valid process handle; `exit_code` stack-allocated `u32`.
    let ok = unsafe { GetExitCodeProcess(h, &mut exit_code) };
    // SAFETY: closes handle opened above.
    unsafe {
        let _ = CloseHandle(h);
    }
    ok != 0 && exit_code == STILL_ACTIVE as u32
}

/// Zero-heap-per-process ToolHelp predicate returning whether any process matches `cfg_names` (or `exact_fallback`).
#[must_use]
pub fn any_process_matches_ci(cfg_names: &[String], exact_fallback: &[&str]) -> bool {
    let (pats, exact_only) = compile_ascii_ci_patterns(cfg_names, exact_fallback);
    if pats.is_empty() {
        return false;
    }
    let mut hit = false;
    for_each_toolhelp_exe_lower(|_pid, low_str| {
        if exe_matches_ci(low_str, &pats, exact_only) {
            hit = true;
            return false;
        }
        true
    });
    hit
}

/// Fast single-pass kernel (primary) + ToolHelp (fallback) snapshot covering Protected/System processes plus I/O & paths.
pub fn snapshot_processes(include_io_and_paths: bool) -> Vec<WinProcessInfo> {
    let mut out = query_nt_processes(None);
    if out.is_empty() {
        let ppid_map = collect_toolhelp_ppid_map();
        out = query_nt_processes(Some(&ppid_map));
        if out.is_empty() {
            for (&pid, &(ppid, ref nm)) in &ppid_map {
                out.push(WinProcessInfo {
                    pid,
                    ppid,
                    name: nm.clone(),
                    name_lower: nm.to_ascii_lowercase(),
                    private_mb: 0.0,
                    working_set_mb: 0.0,
                    peak_ws_mb: 0.0,
                    handle_count: 0,
                    threads: 0,
                    create_filetime_100ns: 0,
                    cpu_total_ms: 0.0,
                    io_read_bytes: 0,
                    io_write_bytes: 0,
                    page_faults: 0,
                    gdi_objects: 0,
                    user_objects: 0,
                    exe_path: String::new(),
                });
            }
        }
    }

    if include_io_and_paths {
        let mut path_buf = [0u16; 512];
        for p in &mut out {
            if p.pid <= 4 {
                continue;
            }
            // SAFETY: requests query-limited info only (no write/VM rights).
            let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, p.pid) };
            if h.is_null() {
                continue;
            }
            if p.io_read_bytes == 0 && p.io_write_bytes == 0 {
                let mut io = IO_COUNTERS::default();
                // SAFETY: `h` is open valid process handle, `io` is stack-allocated.
                if unsafe { GetProcessIoCounters(h, &mut io) } != 0 {
                    p.io_read_bytes = io.ReadTransferCount;
                    p.io_write_bytes = io.WriteTransferCount;
                }
            }
            if let Some(exe) = query_exe_path_from_handle(h, &mut path_buf) {
                p.exe_path = exe;
            }
            // Fill CPU/memory if NtQuery fell back.
            if p.cpu_total_ms <= 0.0 {
                let (mut ct, mut et, mut kt, mut ut) = unsafe {
                    (
                        std::mem::zeroed(),
                        std::mem::zeroed(),
                        std::mem::zeroed(),
                        std::mem::zeroed(),
                    )
                };
                // SAFETY: `h` valid, all FILETIME out pointers initialized on stack.
                if unsafe { GetProcessTimes(h, &mut ct, &mut et, &mut kt, &mut ut) } != 0 {
                    let k100 = ((kt.dwHighDateTime as u64) << 32) | (kt.dwLowDateTime as u64);
                    let u100 = ((ut.dwHighDateTime as u64) << 32) | (ut.dwLowDateTime as u64);
                    p.cpu_total_ms = (k100 + u100) as f64 / 10_000.0;
                    if p.create_filetime_100ns == 0 {
                        p.create_filetime_100ns =
                            ((ct.dwHighDateTime as u64) << 32) | (ct.dwLowDateTime as u64);
                    }
                }
            }
            if p.private_mb <= 0.0 {
                let mut pmc = PROCESS_MEMORY_COUNTERS_EX {
                    cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
                    ..Default::default()
                };
                // SAFETY: `pmc.cb` equals `PROCESS_MEMORY_COUNTERS_EX` size.
                if unsafe {
                    GetProcessMemoryInfo(
                        h,
                        (&mut pmc as *mut PROCESS_MEMORY_COUNTERS_EX).cast(),
                        pmc.cb,
                    )
                } != 0
                {
                    p.private_mb = round_n(pmc.PrivateUsage as f64 / 1_048_576.0, 1);
                    p.working_set_mb = round_n(pmc.WorkingSetSize as f64 / 1_048_576.0, 1);
                    p.peak_ws_mb = round_n(pmc.PeakWorkingSetSize as f64 / 1_048_576.0, 1);
                    p.page_faults = pmc.PageFaultCount;
                }
            }
            if p.handle_count == 0 {
                let mut hc = 0u32;
                // SAFETY: `h` valid handle, `hc` stack pointer.
                if unsafe { GetProcessHandleCount(h, &mut hc) } != 0 {
                    p.handle_count = hc;
                }
            }
            // SAFETY: read-only GDI/USER object counts on limited query handle.
            unsafe {
                p.gdi_objects = GetGuiResources(h, GR_GDIOBJECTS);
                p.user_objects = GetGuiResources(h, GR_USEROBJECTS);
            }
            // SAFETY: closes handle acquired from `OpenProcess`.
            unsafe {
                let _ = CloseHandle(h);
            }
        }
    }
    out
}

fn collect_toolhelp_ppid_map() -> HashMap<u32, (u32, String)> {
    let mut ppid_map: HashMap<u32, (u32, String)> = HashMap::with_capacity(384);
    // SAFETY: snapshot read-only process list; closed at end of block.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if !snap.is_null() && snap != (-1isize as HANDLE) {
        let mut pe = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        // SAFETY: `pe.dwSize` set to struct size; `snap` valid.
        if unsafe { Process32FirstW(snap, &mut pe) } != 0 {
            loop {
                let end = pe
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(pe.szExeFile.len());
                let nm = String::from_utf16_lossy(&pe.szExeFile[..end]);
                ppid_map.insert(pe.th32ProcessID, (pe.th32ParentProcessID, nm));
                // SAFETY: `pe` continues iteration on valid snapshot.
                if unsafe { Process32NextW(snap, &mut pe) } == 0 {
                    break;
                }
            }
        }
        // SAFETY: valid handle returned by `CreateToolhelp32Snapshot`.
        unsafe {
            let _ = CloseHandle(snap);
        }
    }
    ppid_map
}

fn decode_spi_names_compact(
    spi: &SYSTEM_PROCESS_INFORMATION,
    buf_base: usize,
    buf_len: usize,
    pid: u32,
    fallback: &str,
) -> (CompactName, CompactName) {
    if !spi.ImageName.Buffer.is_null() && spi.ImageName.Length >= 2 {
        let bptr = spi.ImageName.Buffer as usize;
        let wchar_cnt = (spi.ImageName.Length as usize) / 2;
        if bptr >= buf_base && bptr + wchar_cnt * 2 <= buf_base + buf_len {
            // SAFETY: `ImageName.Buffer` points inside live `buf` within checked bounds.
            let slice = unsafe { std::slice::from_raw_parts(spi.ImageName.Buffer, wchar_cnt) };
            let mut raw_buf = [0u8; 64];
            let mut low_buf = [0u8; 64];
            if let Some(n) =
                crate::simd_utf16::utf16_ascii_lower_to_stack(slice, &mut raw_buf, &mut low_buf)
            {
                let raw_s = std::str::from_utf8(&raw_buf[..n]).unwrap_or("");
                let low_s = std::str::from_utf8(&low_buf[..n]).unwrap_or("");
                let stem_s = if low_s.ends_with(".exe") {
                    raw_s.get(..raw_s.len() - 4).unwrap_or(raw_s)
                } else {
                    raw_s
                };
                return (
                    CompactName::from_str_slice(stem_s),
                    CompactName::from_str_slice(low_s),
                );
            }
            let (nm, low) = crate::simd_utf16::utf16_decode_with_lower(slice);
            let stem = if low.ends_with(".exe") {
                nm.get(..nm.len() - 4).unwrap_or(&nm)
            } else {
                &nm
            };
            return (CompactName::from_str_slice(stem), CompactName::from(low));
        }
    } else if pid == 0 {
        return (
            CompactName::from_str_slice("Idle"),
            CompactName::from_str_slice("idle"),
        );
    }
    let stem = fallback.strip_suffix(".exe").unwrap_or(fallback);
    (
        CompactName::from_str_slice(stem),
        CompactName::from(fallback.to_ascii_lowercase()),
    )
}

fn for_each_nt_process_record(
    ppid_map: Option<&HashMap<u32, (u32, String)>>,
    mut on_rec: impl FnMut(u32, u32, CompactName, CompactName, &SYSTEM_PROCESS_INFORMATION, u64, f64),
) {
    let mut u64_buf = maint_core::global_aligned_u64_pool().acquire();
    const INIT_U64S: usize = 65_536;
    if u64_buf.len() < INIT_U64S {
        u64_buf.resize(INIT_U64S, 0);
    }
    let mut ret_len = 0u32;
    loop {
        let cap_bytes = u64_buf.len() * std::mem::size_of::<u64>();
        // SAFETY: `u64_buf` holds `cap_bytes` writable bytes; `SystemProcessInformation` writes linked records.
        let status = unsafe {
            NtQuerySystemInformation(
                SystemProcessInformation,
                u64_buf.as_mut_ptr().cast(),
                cap_bytes as u32,
                &mut ret_len,
            )
        };
        if status == crate::constants::NT_STATUS_SUCCESS {
            break;
        }
        if status == crate::constants::NT_STATUS_INFO_LENGTH_MISMATCH
            && (ret_len as usize) > cap_bytes
        {
            let need_u64 = ((ret_len as usize) + 65_536).div_ceil(std::mem::size_of::<u64>());
            u64_buf.resize(need_u64, 0);
            continue;
        }
        return;
    }

    let valid_bytes = if (ret_len as usize) > 0 {
        (ret_len as usize).min(u64_buf.len() * std::mem::size_of::<u64>())
    } else {
        u64_buf.len() * std::mem::size_of::<u64>()
    };
    // SAFETY: `u64_buf` is initialized for at least `valid_bytes` bytes.
    let buf = unsafe { std::slice::from_raw_parts(u64_buf.as_ptr().cast::<u8>(), valid_bytes) };
    let base_ptr = buf.as_ptr() as usize;
    let mut off = 0usize;
    while off + std::mem::size_of::<SYSTEM_PROCESS_INFORMATION>() <= buf.len() {
        // SAFETY: alignment and bounds verified above.
        let spi = unsafe {
            std::ptr::read_unaligned(buf.as_ptr().add(off).cast::<SYSTEM_PROCESS_INFORMATION>())
        };
        let pid = spi.UniqueProcessId as usize as u32;
        let (ppid, fallback_name) = ppid_map
            .and_then(|m| m.get(&pid))
            .map_or((spi.Reserved2 as usize as u32, ""), |(p, n)| {
                (*p, n.as_str())
            });
        let (name, name_lower) =
            decode_spi_names_compact(&spi, base_ptr, buf.len(), pid, fallback_name);

        let create_ft = i64::from_le_bytes([
            spi.Reserved1[24],
            spi.Reserved1[25],
            spi.Reserved1[26],
            spi.Reserved1[27],
            spi.Reserved1[28],
            spi.Reserved1[29],
            spi.Reserved1[30],
            spi.Reserved1[31],
        ])
        .max(0) as u64;
        let user_100 = i64::from_le_bytes([
            spi.Reserved1[32],
            spi.Reserved1[33],
            spi.Reserved1[34],
            spi.Reserved1[35],
            spi.Reserved1[36],
            spi.Reserved1[37],
            spi.Reserved1[38],
            spi.Reserved1[39],
        ])
        .max(0);
        let kern_100 = i64::from_le_bytes([
            spi.Reserved1[40],
            spi.Reserved1[41],
            spi.Reserved1[42],
            spi.Reserved1[43],
            spi.Reserved1[44],
            spi.Reserved1[45],
            spi.Reserved1[46],
            spi.Reserved1[47],
        ])
        .max(0);
        let cpu_ms = (user_100 + kern_100) as f64 / 10_000.0;
        on_rec(pid, ppid, name, name_lower, &spi, create_ft, cpu_ms);

        if spi.NextEntryOffset == 0 {
            break;
        }
        off = off.saturating_add(spi.NextEntryOffset as usize);
    }
}

/// Single-pass zero-string-alloc kernel process table stored in columnar [`ProcessTableSoA`] layout.
#[must_use]
pub fn snapshot_processes_soa() -> ProcessTableSoA {
    let mut table = ProcessTableSoA::with_capacity(384);
    table.refresh_from_kernel();
    table
}

fn query_nt_processes(ppid_map: Option<&HashMap<u32, (u32, String)>>) -> Vec<WinProcessInfo> {
    let mut result = Vec::with_capacity(384);
    for_each_nt_process_record(
        ppid_map,
        |pid, ppid, name, name_lower, spi, create_ft, cpu_ms| {
            let (io_read_bytes, io_write_bytes) = spi_io_transfer_bytes(spi);
            result.push(WinProcessInfo {
                pid,
                ppid,
                name_lower: name_lower.as_str().to_owned(),
                name: name.as_str().to_owned(),
                private_mb: round_n(spi.PrivatePageCount as f64 / 1_048_576.0, 1),
                working_set_mb: round_n(spi.WorkingSetSize as f64 / 1_048_576.0, 1),
                peak_ws_mb: round_n(spi.PeakWorkingSetSize as f64 / 1_048_576.0, 1),
                handle_count: spi.HandleCount,
                threads: spi.NumberOfThreads,
                create_filetime_100ns: create_ft,
                cpu_total_ms: cpu_ms,
                io_read_bytes,
                io_write_bytes,
                page_faults: spi.Reserved4,
                gdi_objects: 0,
                user_objects: 0,
                exe_path: String::new(),
            });
        },
    );
    result
}

/// Enumerate PIDs owning at least one visible top-level window (fast `MainWindowHandle != 0` equivalent).
#[must_use]
pub fn query_visible_window_pids() -> std::collections::HashSet<u32> {
    let mut set = std::collections::HashSet::with_capacity(64);
    unsafe extern "system" fn enum_cb(
        hwnd: windows_sys::Win32::Foundation::HWND,
        lparam: windows_sys::Win32::Foundation::LPARAM,
    ) -> i32 {
        // SAFETY: callback lparam passes non-null `&mut HashSet<u32>` owned by stack frame above.
        unsafe {
            if IsWindowVisible(hwnd) != 0 {
                let mut pid = 0u32;
                let _ = GetWindowThreadProcessId(hwnd, &mut pid);
                if pid > 4 {
                    let set_ref = &mut *(lparam as *mut std::collections::HashSet<u32>);
                    set_ref.insert(pid);
                }
            }
        }
        1
    }
    // SAFETY: `set` lives on stack for entire synchronous `EnumWindows` execution.
    unsafe {
        let _ = EnumWindows(
            Some(enum_cb),
            (&mut set as *mut std::collections::HashSet<u32>) as isize,
        );
    }
    set
}

/// Lazily retrieve a process's command line via `NtQueryInformationProcess(ProcessCommandLineInformation)`.
#[must_use]
pub fn query_process_command_line(pid: u32) -> Option<String> {
    if pid <= 4 {
        return None;
    }
    // SAFETY: `PROCESS_QUERY_LIMITED_INFORMATION` works without VM read rights on Win8.1+.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return None;
    }
    let mut aligned = maint_core::global_aligned_u64_pool().acquire();
    const INIT_U64S: usize = 1024; // 8 KiB
    if aligned.len() < INIT_U64S {
        aligned.resize(INIT_U64S, 0);
    }
    let mut ret_len = 0u32;
    let query_len = (aligned.len() * 8).min(65_536) as u32;
    // SAFETY: `h` valid handle; 8-byte aligned `aligned` buffer holds `UNICODE_STRING` + command line.
    let mut status = unsafe {
        NtQueryInformationProcess(
            h,
            ProcessCommandLineInformation,
            aligned.as_mut_ptr().cast(),
            query_len,
            &mut ret_len,
        )
    };
    const STATUS_INFO_LENGTH_MISMATCH_I32: i32 = 0xC000_0004_u32 as i32;
    const STATUS_BUFFER_OVERFLOW_I32: i32 = 0x8000_0005_u32 as i32;
    const STATUS_BUFFER_TOO_SMALL_I32: i32 = 0xC000_0023_u32 as i32;
    if matches!(
        status,
        STATUS_INFO_LENGTH_MISMATCH_I32 | STATUS_BUFFER_OVERFLOW_I32 | STATUS_BUFFER_TOO_SMALL_I32
    ) && (ret_len as usize) > aligned.len() * 8
        && ret_len <= 131_072
    {
        let need_u64s = ((ret_len as usize) + 64).div_ceil(8);
        aligned.resize(need_u64s, 0);
        let retry_len = (aligned.len() * 8) as u32;
        // SAFETY: resized 8-byte aligned buffer for >8 KiB command lines.
        status = unsafe {
            NtQueryInformationProcess(
                h,
                ProcessCommandLineInformation,
                aligned.as_mut_ptr().cast(),
                retry_len,
                &mut ret_len,
            )
        };
    }
    // SAFETY: always close handle after final query.
    unsafe {
        let _ = CloseHandle(h);
    }
    let min_hdr = std::mem::size_of::<UNICODE_STRING>() as u32;
    if status != 0 || ret_len < min_hdr {
        return None;
    }
    // SAFETY: `aligned` is 8-byte aligned and spans at least `size_of::<UNICODE_STRING>()` bytes.
    let hdr = unsafe { std::ptr::read_unaligned(aligned.as_ptr().cast::<UNICODE_STRING>()) };
    let base = aligned.as_ptr() as usize;
    let buf_ptr = hdr.Buffer as usize;
    let wchars = (hdr.Length as usize) / 2;
    if buf_ptr >= base && buf_ptr.saturating_add(wchars * 2) <= base + aligned.len() * 8 {
        // SAFETY: validated `hdr.Buffer` lies entirely inside `aligned`.
        let slice = unsafe { std::slice::from_raw_parts(hdr.Buffer, wchars) };
        Some(String::from_utf16_lossy(slice))
    } else {
        None
    }
}

/// Force-terminate a single process PID (best-effort, returns true on TerminateProcess success).
#[must_use]
pub fn terminate_process_pid(pid: u32) -> bool {
    if pid <= 4 {
        return false;
    }
    // SAFETY: requests terminate right only; closed before return.
    let h = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
    if h.is_null() {
        return false;
    }
    // SAFETY: `h` valid `PROCESS_TERMINATE` handle.
    unsafe {
        let ok = TerminateProcess(h, 1) != 0;
        let _ = CloseHandle(h);
        ok
    }
}

/// Single-syscall NT kernel snapshot of cumulative per-PID I/O transfer bytes (`ReadTransferCount + WriteTransferCount`).
#[must_use]
pub fn snapshot_process_io_bytes() -> FastHashMap<u32, u64> {
    let mut map = FastHashMap::with_capacity_and_hasher(384, Default::default());
    for_each_nt_process_record(None, |pid, _ppid, _name, _low, spi, _cft, _cpu| {
        if pid > 4 {
            let (r, w) = spi_io_transfer_bytes(spi);
            map.insert(pid, r.saturating_add(w));
        }
    });
    map
}

/// Compute top 3 per-process delta I/O transfer rates (`Name#pid:XX.XMBs`) across an elapsed sample interval.
#[must_use]
pub fn compute_top_io_rates(
    pre_bytes: &FastHashMap<u32, u64>,
    procs: &[WinProcessInfo],
    elapsed_sec: f64,
) -> Vec<String> {
    let dt = elapsed_sec.max(0.05);
    let mut rates: BoundedTopK<(f64, u32, &str)> = BoundedTopK::new(3);
    for p in procs {
        let Some(prev) = pre_bytes.get(&p.pid).copied() else {
            continue;
        };
        let cur = p.io_read_bytes.saturating_add(p.io_write_bytes);
        let delta = cur.saturating_sub(prev);
        let mb_sec = round_n((delta as f64 / 1_048_576.0) / dt, 1);
        if mb_sec >= 0.1 {
            rates.push_by(
                (mb_sec, p.pid, maint_core::strip_exe_suffix(&p.name)),
                |a, b| a.0.total_cmp(&b.0).then_with(|| b.1.cmp(&a.1)),
            );
        }
    }
    rates
        .into_sorted_vec()
        .into_iter()
        .map(|(rate, pid, name)| format!("{name}#{pid}:{rate}MBs"))
        .collect()
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ProcPerfBaseline {
    pub cpu_total_ms: f64,
    pub page_faults: u32,
    pub io_bytes: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ProcActivity {
    pub cpu_pct: f64,
    pub io_mb_sec: f64,
    pub faults_per_sec: f64,
}

#[derive(Debug, Clone, Default)]
pub struct ProcPerfRates {
    pub top_io3: Vec<String>,
    pub top_cpu3: Vec<String>,
    pub top_faults3: Vec<String>,
    pub top_gui3: Vec<String>,
    pub io_bytes_map: FastHashMap<u32, u64>,
    pub activity_by_pid: FastHashMap<u32, ProcActivity>,
}

/// Single-pass NT kernel baseline for CPU ms, page faults, and cumulative I/O transfer bytes (zero ToolHelp/handle opens).
#[must_use]
pub fn snapshot_proc_perf_baseline() -> FastHashMap<u32, ProcPerfBaseline> {
    let mut out = FastHashMap::with_capacity_and_hasher(384, Default::default());
    for_each_nt_process_record(None, |pid, _ppid, _name, _low, spi, _cft, cpu_ms| {
        if pid <= 4 {
            return;
        }
        let (r, w) = spi_io_transfer_bytes(spi);
        out.insert(
            pid,
            ProcPerfBaseline {
                cpu_total_ms: cpu_ms,
                page_faults: spi.Reserved4,
                io_bytes: r.saturating_add(w),
            },
        );
    });
    out
}

struct PerfSampleRow<'a> {
    pid: u32,
    name: &'a str,
    cpu_total_ms: f64,
    page_faults: u32,
    io_total_bytes: u64,
    gdi_objects: u32,
    user_objects: u32,
}

fn compute_proc_perf_deltas_iter<'a>(
    pre: &FastHashMap<u32, ProcPerfBaseline>,
    rows: impl Iterator<Item = PerfSampleRow<'a>>,
    procs_len: usize,
    elapsed_sec: f64,
    logical_cores: u32,
) -> ProcPerfRates {
    let dt = elapsed_sec.max(0.05);
    let cores = f64::from(logical_cores.max(1));
    let mut io_rates = BoundedTopK::<(f64, u32, &str)>::new(3);
    let mut cpu_rates = BoundedTopK::<(f64, u32, &str)>::new(3);
    let mut fault_rates = BoundedTopK::<(f64, u32, &str)>::new(3);
    let mut gui_ranks = BoundedTopK::<(u32, u32, u32, u32, &str)>::new(3);
    let mut io_bytes_map = FastHashMap::with_capacity_and_hasher(pre.len(), Default::default());
    let mut activity_by_pid = FastHashMap::with_capacity_and_hasher(procs_len, Default::default());

    for (&pid, b) in pre {
        io_bytes_map.insert(pid, b.io_bytes);
    }

    let cmp_rate = |a: &(f64, u32, &str), b: &(f64, u32, &str)| {
        a.0.total_cmp(&b.0).then_with(|| b.1.cmp(&a.1))
    };

    for p in rows {
        if p.pid <= 4 {
            continue;
        }
        let stem = maint_core::strip_exe_suffix(p.name);
        let gui_tot = p.gdi_objects.saturating_add(p.user_objects);
        if gui_tot >= 300 {
            gui_ranks.push_by(
                (gui_tot, p.gdi_objects, p.user_objects, p.pid, stem),
                |a, b| a.0.cmp(&b.0).then_with(|| b.3.cmp(&a.3)),
            );
        }
        let Some(prev) = pre.get(&p.pid) else {
            continue;
        };
        let d_io = p.io_total_bytes.saturating_sub(prev.io_bytes);
        let mb_sec = round_n((d_io as f64 / 1_048_576.0) / dt, 1);
        if mb_sec >= 0.1 {
            io_rates.push_by((mb_sec, p.pid, stem), cmp_rate);
        }
        let cpu_pct = if p.cpu_total_ms > prev.cpu_total_ms {
            let pct = round_n(
                ((p.cpu_total_ms - prev.cpu_total_ms) / (dt * 1000.0 * cores) * 100.0)
                    .clamp(0.0, 100.0),
                1,
            );
            if pct >= 0.5 {
                cpu_rates.push_by((pct, p.pid, stem), cmp_rate);
            }
            pct
        } else {
            0.0
        };
        let fps = if p.page_faults > prev.page_faults {
            let f = round_n(f64::from(p.page_faults - prev.page_faults) / dt, 0);
            if f >= 100.0 {
                fault_rates.push_by((f, p.pid, stem), cmp_rate);
            }
            f
        } else {
            0.0
        };
        activity_by_pid.insert(
            p.pid,
            ProcActivity {
                cpu_pct,
                io_mb_sec: mb_sec,
                faults_per_sec: fps,
            },
        );
    }

    ProcPerfRates {
        top_io3: io_rates
            .into_sorted_vec()
            .into_iter()
            .map(|(r, pid, nm)| format!("{nm}#{pid}:{r}MBs"))
            .collect(),
        top_cpu3: cpu_rates
            .into_sorted_vec()
            .into_iter()
            .map(|(r, pid, nm)| format!("{nm}#{pid}:{r}%"))
            .collect(),
        top_faults3: fault_rates
            .into_sorted_vec()
            .into_iter()
            .map(|(r, pid, nm)| format!("{nm}#{pid}:{r}/s"))
            .collect(),
        top_gui3: gui_ranks
            .into_sorted_vec()
            .into_iter()
            .map(|(_, gdi, usr, pid, nm)| format!("{nm}#{pid}:G{gdi}+U{usr}"))
            .collect(),
        io_bytes_map,
        activity_by_pid,
    }
}

/// Compute top CPU%, page-faults/sec, I/O MB/s directly from [`ProcessTableSoA`] without AoS conversion.
#[must_use]
pub fn compute_proc_perf_deltas_soa(
    pre: &FastHashMap<u32, ProcPerfBaseline>,
    procs: &ProcessTableSoA,
    io_t1: &FastHashMap<u32, u64>,
    elapsed_sec: f64,
    logical_cores: u32,
) -> ProcPerfRates {
    let rows = (0..procs.len()).map(|i| {
        let pid = procs.pids[i];
        let io_total = if io_t1.is_empty() {
            procs
                .io_read_bytes
                .get(i)
                .copied()
                .unwrap_or(0)
                .saturating_add(procs.io_write_bytes.get(i).copied().unwrap_or(0))
        } else {
            io_t1.get(&pid).copied().unwrap_or(0)
        };
        PerfSampleRow {
            pid,
            name: procs.names[i].as_str(),
            cpu_total_ms: f64::from(procs.cpu_total_ms[i]),
            page_faults: procs.page_faults[i],
            io_total_bytes: io_total,
            gdi_objects: 0,
            user_objects: 0,
        }
    });
    compute_proc_perf_deltas_iter(pre, rows, procs.len(), elapsed_sec, logical_cores)
}

/// Compute top CPU%, page-faults/sec, I/O MB/s, and GUI (GDI+USER) object holders from two snapshots.
#[must_use]
pub fn compute_proc_perf_deltas(
    pre: &FastHashMap<u32, ProcPerfBaseline>,
    procs: &[WinProcessInfo],
    elapsed_sec: f64,
    logical_cores: u32,
) -> ProcPerfRates {
    let rows = procs.iter().map(|p| PerfSampleRow {
        pid: p.pid,
        name: &p.name,
        cpu_total_ms: p.cpu_total_ms,
        page_faults: p.page_faults,
        io_total_bytes: p.io_read_bytes.saturating_add(p.io_write_bytes),
        gdi_objects: p.gdi_objects,
        user_objects: p.user_objects,
    });
    compute_proc_perf_deltas_iter(pre, rows, procs.len(), elapsed_sec, logical_cores)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_table_soa_captures_live_processes_with_inline_names() {
        let soa = snapshot_processes_soa();
        assert!(!soa.is_empty());
        assert_eq!(soa.pids.len(), soa.names.len());
        assert_eq!(soa.pids.len(), soa.private_kb.len());
        assert!(soa.pids.contains(&std::process::id()));
        assert!(soa.total_private_mb() > 0.0);
        let infos = soa.to_win_process_infos();
        assert_eq!(infos.len(), soa.len());
        let idx = soa.build_pid_index();
        let my_pid = std::process::id();
        assert!(idx.contains_key(&my_pid));
        if let Some(&row_i) = idx.get(&my_pid) {
            // Verify SYSTEM_PROCESS_INFORMATION::Reserved7[3..=4] agrees closely with GetProcessIoCounters.
            let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, my_pid) };
            if !h.is_null() {
                let mut io = IO_COUNTERS::default();
                let ok = unsafe { GetProcessIoCounters(h, &mut io) };
                unsafe {
                    let _ = CloseHandle(h);
                }
                if ok != 0 {
                    assert!(soa.io_read_bytes[row_i] <= io.ReadTransferCount + 1_048_576);
                    assert!(soa.io_write_bytes[row_i] <= io.WriteTransferCount + 1_048_576);
                }
            }
        }
        let exe = query_pid_exe_path(std::process::id());
        assert!(exe.is_some());
        assert!(is_pid_alive_fast(std::process::id()));
        assert!(!is_pid_alive_fast(u32::MAX - 1));
    }
}
