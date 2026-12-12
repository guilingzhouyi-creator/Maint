use crate::error::Result;
use crate::utc_time::UtcTimestamp;
use std::path::Path;

/// Named synchronization lock abstraction decoupling core logic from OS mutex primitives.
pub trait LockPort: Send + Sync {
    fn with_lock(
        &self,
        name: &str,
        timeout_ms: u32,
        action: &mut dyn FnMut() -> Result<()>,
    ) -> Result<()>;
}

/// Monotonic/wall-clock UTC source enabling deterministic replay in tests.
pub trait ClockPort: Send + Sync {
    fn now_utc(&self) -> UtcTimestamp;
}

/// Directory entry metadata exposed through [`FileSystemPort`] without leaking OS specifics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntryMeta {
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub modified_utc: UtcTimestamp,
    /// Optional physical on-disk footprint when available from kernel enumeration.
    pub physical_bytes: Option<u64>,
    /// Raw OS file attributes bitmask (`0` when synthesized in tests/POSIX).
    pub file_attributes: u32,
    /// 128-bit volume-local file identifier (`0` when unavailable).
    pub file_id_128: u128,
}

impl DirEntryMeta {
    #[must_use]
    pub fn simple(name: String, is_dir: bool, size_bytes: u64, modified_utc: UtcTimestamp) -> Self {
        Self {
            name,
            is_dir,
            size_bytes,
            modified_utc,
            physical_bytes: None,
            file_attributes: 0,
            file_id_128: 0,
        }
    }
}

/// Read-only filesystem metadata probe abstraction for testable cleaners and scanners.
pub trait FileSystemPort: Send + Sync {
    fn exists(&self, path: &Path) -> bool;
    fn is_dir(&self, path: &Path) -> bool;
    fn is_file(&self, path: &Path) -> bool;
    fn read_to_string(&self, path: &Path) -> Result<String>;
    fn read_dir_entries(&self, path: &Path) -> Result<Vec<DirEntryMeta>>;
}

/// Live OS filesystem adapter implementing [`FileSystemPort`].
#[derive(Debug, Default, Clone, Copy)]
pub struct StdFileSystemPort;

impl FileSystemPort for StdFileSystemPort {
    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn is_dir(&self, path: &Path) -> bool {
        path.is_dir()
    }

    fn is_file(&self, path: &Path) -> bool {
        path.is_file()
    }

    fn read_to_string(&self, path: &Path) -> Result<String> {
        std::fs::read_to_string(path).map_err(|source| crate::error::MaintError::IoPath {
            path: path.to_path_buf(),
            source,
        })
    }

    fn read_dir_entries(&self, path: &Path) -> Result<Vec<DirEntryMeta>> {
        let rd = std::fs::read_dir(path).map_err(|source| crate::error::MaintError::IoPath {
            path: path.to_path_buf(),
            source,
        })?;
        let mut out = Vec::new();
        for ent in rd.flatten() {
            #[cfg(windows)]
            let meta_res = ent.metadata();
            #[cfg(not(windows))]
            let meta_res = std::fs::symlink_metadata(ent.path());
            let Ok(meta) = meta_res else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            #[cfg(windows)]
            let file_attributes = {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                let attrs = meta.file_attributes();
                // Skip NTFS Junctions & reparse points (`is_symlink()` alone returns false for Junctions on Windows).
                if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    continue;
                }
                attrs
            };
            #[cfg(not(windows))]
            let file_attributes = 0_u32;
            let modified_utc = meta
                .modified()
                .ok()
                .map(UtcTimestamp::from)
                .unwrap_or_else(UtcTimestamp::now);
            out.push(DirEntryMeta {
                name: ent.file_name().to_string_lossy().into_owned(),
                is_dir: meta.is_dir(),
                size_bytes: meta.len(),
                modified_utc,
                physical_bytes: None,
                file_attributes,
                file_id_128: 0,
            });
        }
        Ok(out)
    }
}

/// Default lock-free adapter for headless / single-process unit contexts.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopLockPort;

impl LockPort for NoopLockPort {
    fn with_lock(
        &self,
        _name: &str,
        _timeout_ms: u32,
        action: &mut dyn FnMut() -> Result<()>,
    ) -> Result<()> {
        action()
    }
}

/// Default wall-clock adapter backed by `UtcTimestamp::now()`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClockPort;

impl ClockPort for SystemClockPort {
    fn now_utc(&self) -> UtcTimestamp {
        UtcTimestamp::now()
    }
}

/// Metadata entry yielded by [`KernelPathProbePort::walk_tree`].
#[derive(Debug, Clone, Copy)]
pub struct KernelEntryInfo<'a> {
    pub path: &'a Path,
    pub name: &'a str,
    pub is_dir: bool,
    pub is_compressed: bool,
    pub size_bytes: u64,
    pub physical_bytes: u64,
    pub modified_utc: Option<UtcTimestamp>,
}

/// Directory footprint summary returned by [`KernelPathProbePort::get_dir_stats`].
#[derive(Debug, Clone, Copy, Default)]
pub struct KernelDirStats {
    pub file_count: u64,
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    pub max_write_ft: u64,
}

/// Physical file footprint summary returned by [`KernelPathProbePort::stat_file_physical`].
#[derive(Debug, Clone, Copy, Default)]
pub struct KernelFileStat {
    pub logical: u64,
    pub physical: u64,
    pub is_compressed: bool,
    pub mtime_secs: f64,
}

/// Platform-injected kernel filesystem/process helpers decoupling `maint-sessions` from OS-specific crates.
pub trait KernelPathProbePort: Send + Sync {
    fn is_file_locked(&self, path: &Path) -> bool;
    fn sqlite_has_active_sidecar(&self, db_path: &Path) -> bool;
    fn stat_file_physical(&self, path: &Path) -> KernelFileStat;
    fn get_dir_stats(&self, root: &Path, compute_physical: bool) -> KernelDirStats;
    fn filetime_to_utc(&self, filetime: u64) -> Option<UtcTimestamp>;
    fn decode_cli_bytes(&self, bytes: &[u8]) -> String;
    fn run_command_capture_bounded(
        &self,
        program: &str,
        args: &[&str],
        timeout_ms: u32,
        max_bytes: usize,
    ) -> Option<(bool, Vec<u8>)>;
    fn walk_tree(
        &self,
        root: &Path,
        include_files: bool,
        max_depth: Option<u32>,
        visitor: &mut dyn FnMut(&KernelEntryInfo<'_>),
    );
}

/// Portable std-only fallback [`KernelPathProbePort`] (active on Linux/tests when no Win32 port is registered).
#[derive(Debug, Default, Clone, Copy)]
pub struct StdKernelPathProbePort;

impl KernelPathProbePort for StdKernelPathProbePort {
    fn is_file_locked(&self, _path: &Path) -> bool {
        false
    }

    fn sqlite_has_active_sidecar(&self, db_path: &Path) -> bool {
        let is_db = db_path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| {
                ext.eq_ignore_ascii_case("db")
                    || ext.eq_ignore_ascii_case("sqlite")
                    || ext.eq_ignore_ascii_case("sqlite3")
            });
        if !is_db {
            return false;
        }
        let Some(fname) = db_path.file_name().and_then(|s| s.to_str()) else {
            return false;
        };
        let parent = db_path.parent().unwrap_or_else(|| Path::new("."));
        ["-wal", "-shm", "-journal"].iter().any(|suffix| {
            let p = parent.join(format!("{fname}{suffix}"));
            std::fs::metadata(p).is_ok_and(|m| m.len() > 0)
        })
    }

    fn stat_file_physical(&self, path: &Path) -> KernelFileStat {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return KernelFileStat::default();
        };
        let mtime_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0.0, |d| d.as_secs_f64());
        KernelFileStat {
            logical: meta.len(),
            physical: meta.len(),
            is_compressed: false,
            mtime_secs,
        }
    }

    fn get_dir_stats(&self, root: &Path, _compute_physical: bool) -> KernelDirStats {
        let mut out = KernelDirStats::default();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                let Ok(meta) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    stack.push(p);
                } else {
                    out.file_count = out.file_count.saturating_add(1);
                    out.logical_bytes = out.logical_bytes.saturating_add(meta.len());
                    out.physical_bytes = out.physical_bytes.saturating_add(meta.len());
                }
            }
        }
        out
    }

    fn filetime_to_utc(&self, filetime: u64) -> Option<UtcTimestamp> {
        const TICKS_PER_SEC: i64 = 10_000_000;
        const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
        if filetime == 0 {
            return None;
        }
        let ticks = i64::try_from(filetime).ok()?;
        let secs = ticks / TICKS_PER_SEC - EPOCH_DIFF_SECS;
        let nanos = u32::try_from((ticks % TICKS_PER_SEC) * 100).unwrap_or(0);
        UtcTimestamp::from_timestamp(secs, nanos)
    }

    fn decode_cli_bytes(&self, bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    fn run_command_capture_bounded(
        &self,
        _program: &str,
        _args: &[&str],
        _timeout_ms: u32,
        _max_bytes: usize,
    ) -> Option<(bool, Vec<u8>)> {
        None
    }

    fn walk_tree(
        &self,
        root: &Path,
        include_files: bool,
        max_depth: Option<u32>,
        visitor: &mut dyn FnMut(&KernelEntryInfo<'_>),
    ) {
        let mut stack = vec![(root.to_path_buf(), 0_u32)];
        while let Some((dir, depth)) = stack.pop() {
            if max_depth.is_some_and(|lim| depth >= lim) {
                continue;
            }
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                let Ok(meta) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                let name = ent.file_name().to_string_lossy().into_owned();
                let is_dir = meta.is_dir();
                let mtime = meta.modified().ok().map(UtcTimestamp::from);
                if is_dir {
                    visitor(&KernelEntryInfo {
                        path: &p,
                        name: &name,
                        is_dir: true,
                        is_compressed: false,
                        size_bytes: 0,
                        physical_bytes: 0,
                        modified_utc: mtime,
                    });
                    stack.push((p, depth.saturating_add(1)));
                } else if include_files {
                    visitor(&KernelEntryInfo {
                        path: &p,
                        name: &name,
                        is_dir: false,
                        is_compressed: false,
                        size_bytes: meta.len(),
                        physical_bytes: meta.len(),
                        modified_utc: mtime,
                    });
                }
            }
        }
    }
}

static KERNEL_PROBE_PORT: std::sync::OnceLock<&'static dyn KernelPathProbePort> =
    std::sync::OnceLock::new();
static STD_KERNEL_PROBE_PORT: StdKernelPathProbePort = StdKernelPathProbePort;

/// Register a platform-native [`KernelPathProbePort`] (e.g. `maint_win32::Win32KernelProbePort`) once at startup.
pub fn register_kernel_probe_port(port: &'static dyn KernelPathProbePort) {
    let _ = KERNEL_PROBE_PORT.set(port);
}

/// Access the active [`KernelPathProbePort`] (falls back cleanly to [`StdKernelPathProbePort`]).
#[must_use]
pub fn kernel_probe_port() -> &'static dyn KernelPathProbePort {
    KERNEL_PROBE_PORT
        .get()
        .copied()
        .unwrap_or(&STD_KERNEL_PROBE_PORT)
}

/// Reusable deterministic test doubles available across workspace crates.
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Mutex, MutexGuard};

    fn lock_unpoisoned<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[derive(Debug, Clone)]
    pub struct FixedClockPort {
        now: UtcTimestamp,
    }

    impl FixedClockPort {
        #[must_use]
        pub fn new(now: UtcTimestamp) -> Self {
            Self { now }
        }
    }

    impl ClockPort for FixedClockPort {
        fn now_utc(&self) -> UtcTimestamp {
            self.now
        }
    }

    #[derive(Debug, Default)]
    pub struct FakeFileSystem {
        files: Mutex<HashMap<String, String>>,
        dirs: Mutex<HashMap<String, Vec<DirEntryMeta>>>,
    }

    impl FakeFileSystem {
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        pub fn insert_file(&self, path: impl AsRef<Path>, content: impl Into<String>) {
            let key = path
                .as_ref()
                .to_string_lossy()
                .replace('/', "\\")
                .to_ascii_lowercase();
            lock_unpoisoned(&self.files).insert(key, content.into());
        }

        pub fn insert_dir_entry(
            &self,
            parent: impl AsRef<Path>,
            name: &str,
            is_dir: bool,
            size_bytes: u64,
            modified_utc: UtcTimestamp,
        ) {
            let key = parent
                .as_ref()
                .to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase();
            lock_unpoisoned(&self.dirs)
                .entry(key)
                .or_default()
                .push(DirEntryMeta::simple(
                    name.to_owned(),
                    is_dir,
                    size_bytes,
                    modified_utc,
                ));
        }
    }

    impl FileSystemPort for FakeFileSystem {
        fn exists(&self, path: &Path) -> bool {
            self.is_file(path) || self.is_dir(path)
        }

        fn is_dir(&self, path: &Path) -> bool {
            let trimmed = path
                .to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase();
            if lock_unpoisoned(&self.dirs).contains_key(&trimmed) {
                return true;
            }
            let key = format!("{trimmed}\\");
            lock_unpoisoned(&self.files)
                .keys()
                .any(|k| k.starts_with(&key))
        }

        fn is_file(&self, path: &Path) -> bool {
            let key = path
                .to_string_lossy()
                .replace('/', "\\")
                .to_ascii_lowercase();
            lock_unpoisoned(&self.files).contains_key(&key)
        }

        fn read_to_string(&self, path: &Path) -> Result<String> {
            let key = path
                .to_string_lossy()
                .replace('/', "\\")
                .to_ascii_lowercase();
            lock_unpoisoned(&self.files)
                .get(&key)
                .cloned()
                .ok_or_else(|| crate::error::MaintError::IoPath {
                    path: path.to_path_buf(),
                    source: std::io::Error::new(std::io::ErrorKind::NotFound, "mock missing"),
                })
        }

        fn read_dir_entries(&self, path: &Path) -> Result<Vec<DirEntryMeta>> {
            let key = path
                .to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase();
            Ok(lock_unpoisoned(&self.dirs)
                .get(&key)
                .cloned()
                .unwrap_or_default())
        }
    }

    #[derive(Debug, Clone)]
    enum FakeRegVal {
        Str(String),
        U32(u32),
        U64(u64),
    }

    #[derive(Debug, Default)]
    pub struct FakeRegistry {
        values: Mutex<HashMap<(String, String), FakeRegVal>>,
    }

    impl FakeRegistry {
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        pub fn set_str(&self, key: &str, name: &str, val: &str) {
            lock_unpoisoned(&self.values).insert(
                (key.to_ascii_lowercase(), name.to_owned()),
                FakeRegVal::Str(val.to_owned()),
            );
        }

        pub fn set_u32(&self, key: &str, name: &str, val: u32) {
            lock_unpoisoned(&self.values).insert(
                (key.to_ascii_lowercase(), name.to_owned()),
                FakeRegVal::U32(val),
            );
        }

        pub fn set_u64(&self, key: &str, name: &str, val: u64) {
            lock_unpoisoned(&self.values).insert(
                (key.to_ascii_lowercase(), name.to_owned()),
                FakeRegVal::U64(val),
            );
        }

        #[must_use]
        pub fn get_str(&self, key: &str, name: &str) -> Option<String> {
            match lock_unpoisoned(&self.values).get(&(key.to_ascii_lowercase(), name.to_owned())) {
                Some(FakeRegVal::Str(s)) => Some(s.clone()),
                _ => None,
            }
        }

        #[must_use]
        pub fn get_u32(&self, key: &str, name: &str) -> Option<u32> {
            match lock_unpoisoned(&self.values).get(&(key.to_ascii_lowercase(), name.to_owned())) {
                Some(FakeRegVal::U32(n)) => Some(*n),
                _ => None,
            }
        }

        #[must_use]
        pub fn get_u64(&self, key: &str, name: &str) -> Option<u64> {
            match lock_unpoisoned(&self.values).get(&(key.to_ascii_lowercase(), name.to_owned())) {
                Some(FakeRegVal::U64(n)) => Some(*n),
                _ => None,
            }
        }
    }
}
