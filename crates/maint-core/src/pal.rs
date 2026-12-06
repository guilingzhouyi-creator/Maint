use crate::error::Result;
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;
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

/// Typed convenience wrapper over [`LockPort::with_lock`] returning arbitrary values.
pub fn with_lock_port<T, F>(
    lock: &dyn LockPort,
    name: &str,
    timeout_ms: u32,
    mut action: F,
) -> Result<T>
where
    F: FnMut() -> Result<T>,
{
    let mut slot: Option<T> = None;
    lock.with_lock(name, timeout_ms, &mut || {
        slot = Some(action()?);
        Ok(())
    })?;
    slot.ok_or_else(|| {
        crate::error::MaintError::InvalidConfig(format!(
            "lock callback completed without output for `{name}`"
        ))
    })
}

/// Token / privilege inspection port.
pub trait PrivilegePort: Send + Sync {
    fn is_elevated(&self) -> bool;
}

/// Monotonic/wall-clock UTC source enabling deterministic replay in tests.
pub trait ClockPort: Send + Sync {
    fn now_utc(&self) -> DateTime<Utc>;
}

/// Command execution output captured via OS or test doubles.
#[derive(Debug, Clone, Default)]
pub struct CommandOutput {
    pub status_code: i32,
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Process runner abstraction decoupling analytics/probes from direct `std::process::Command`.
pub trait ProcessPort: Send + Sync {
    fn run_capture(&self, program: &str, args: &[&str]) -> Result<CommandOutput>;
}

/// Lightweight HTTP response for capability probes and health checks.
#[derive(Debug, Clone, Default)]
pub struct PalHttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Outbound HTTP client abstraction for DoH / inference health endpoints.
pub trait HttpPort: Send + Sync {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: Option<&BTreeMap<String, String>>,
        body: Option<&[u8]>,
        timeout_ms: u32,
    ) -> Result<PalHttpResponse>;
}

/// Directory entry metadata exposed through [`FileSystemPort`] without leaking OS specifics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntryMeta {
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub modified_utc: DateTime<Utc>,
    /// Optional physical on-disk footprint when available from kernel enumeration.
    pub physical_bytes: Option<u64>,
    /// Raw OS file attributes bitmask (`0` when synthesized in tests/POSIX).
    pub file_attributes: u32,
    /// 128-bit volume-local file identifier (`0` when unavailable).
    pub file_id_128: u128,
}

impl DirEntryMeta {
    #[must_use]
    pub fn simple(
        name: String,
        is_dir: bool,
        size_bytes: u64,
        modified_utc: DateTime<Utc>,
    ) -> Self {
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
                .map(DateTime::<Utc>::from)
                .unwrap_or_else(Utc::now);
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

/// Default unprivileged token adapter for non-elevated/offline execution contexts.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnprivilegedPort;

impl PrivilegePort for UnprivilegedPort {
    fn is_elevated(&self) -> bool {
        false
    }
}

/// Default wall-clock adapter backed by `chrono::Utc::now()`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClockPort;

impl ClockPort for SystemClockPort {
    fn now_utc(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Reusable deterministic test doubles available across workspace crates.
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use super::*;
    use parking_lot::Mutex;
    use std::collections::HashMap;

    #[derive(Debug, Clone)]
    pub struct FixedClockPort {
        now: DateTime<Utc>,
    }

    impl FixedClockPort {
        #[must_use]
        pub fn new(now: DateTime<Utc>) -> Self {
            Self { now }
        }
    }

    impl ClockPort for FixedClockPort {
        fn now_utc(&self) -> DateTime<Utc> {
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
            self.files.lock().insert(key, content.into());
        }

        pub fn insert_dir_entry(
            &self,
            parent: impl AsRef<Path>,
            name: &str,
            is_dir: bool,
            size_bytes: u64,
            modified_utc: DateTime<Utc>,
        ) {
            let key = parent
                .as_ref()
                .to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase();
            self.dirs
                .lock()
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
            if self.dirs.lock().contains_key(&trimmed) {
                return true;
            }
            let key = format!("{trimmed}\\");
            self.files.lock().keys().any(|k| k.starts_with(&key))
        }

        fn is_file(&self, path: &Path) -> bool {
            let key = path
                .to_string_lossy()
                .replace('/', "\\")
                .to_ascii_lowercase();
            self.files.lock().contains_key(&key)
        }

        fn read_to_string(&self, path: &Path) -> Result<String> {
            let key = path
                .to_string_lossy()
                .replace('/', "\\")
                .to_ascii_lowercase();
            self.files
                .lock()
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
            Ok(self.dirs.lock().get(&key).cloned().unwrap_or_default())
        }
    }

    #[derive(Debug, Default)]
    pub struct FakePrivilegePort {
        elevated: bool,
    }

    impl FakePrivilegePort {
        #[must_use]
        pub fn new(elevated: bool) -> Self {
            Self { elevated }
        }
    }

    impl PrivilegePort for FakePrivilegePort {
        fn is_elevated(&self) -> bool {
            self.elevated
        }
    }

    #[derive(Debug, Default)]
    pub struct FakeProcessPort {
        responses: Mutex<HashMap<String, std::collections::VecDeque<CommandOutput>>>,
        invocations: Mutex<Vec<Vec<String>>>,
    }

    impl FakeProcessPort {
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        pub fn push_response(&self, program: &str, out: CommandOutput) {
            self.responses
                .lock()
                .entry(program.to_ascii_lowercase())
                .or_default()
                .push_back(out);
        }

        #[must_use]
        pub fn recorded_invocations(&self) -> Vec<Vec<String>> {
            self.invocations.lock().clone()
        }
    }

    impl ProcessPort for FakeProcessPort {
        fn run_capture(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
            let mut row = Vec::with_capacity(args.len() + 1);
            row.push(program.to_owned());
            row.extend(args.iter().map(|s| (*s).to_owned()));
            self.invocations.lock().push(row);
            Ok(self
                .responses
                .lock()
                .get_mut(&program.to_ascii_lowercase())
                .and_then(std::collections::VecDeque::pop_front)
                .unwrap_or_default())
        }
    }

    #[derive(Debug, Default)]
    pub struct FakeHttpPort {
        routes: Mutex<HashMap<(String, String), PalHttpResponse>>,
    }

    impl FakeHttpPort {
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        pub fn insert_response(&self, method: &str, url: &str, resp: PalHttpResponse) {
            self.routes
                .lock()
                .insert((method.to_ascii_uppercase(), url.to_owned()), resp);
        }
    }

    impl HttpPort for FakeHttpPort {
        fn request(
            &self,
            method: &str,
            url: &str,
            _headers: Option<&BTreeMap<String, String>>,
            _body: Option<&[u8]>,
            _timeout_ms: u32,
        ) -> Result<PalHttpResponse> {
            self.routes
                .lock()
                .get(&(method.to_ascii_uppercase(), url.to_owned()))
                .cloned()
                .ok_or_else(|| {
                    crate::error::MaintError::InvalidConfig(format!("unmocked HTTP {method} {url}"))
                })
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
            self.values.lock().insert(
                (key.to_ascii_lowercase(), name.to_owned()),
                FakeRegVal::Str(val.to_owned()),
            );
        }

        pub fn set_u32(&self, key: &str, name: &str, val: u32) {
            self.values.lock().insert(
                (key.to_ascii_lowercase(), name.to_owned()),
                FakeRegVal::U32(val),
            );
        }

        pub fn set_u64(&self, key: &str, name: &str, val: u64) {
            self.values.lock().insert(
                (key.to_ascii_lowercase(), name.to_owned()),
                FakeRegVal::U64(val),
            );
        }

        #[must_use]
        pub fn get_str(&self, key: &str, name: &str) -> Option<String> {
            match self
                .values
                .lock()
                .get(&(key.to_ascii_lowercase(), name.to_owned()))
            {
                Some(FakeRegVal::Str(s)) => Some(s.clone()),
                _ => None,
            }
        }

        #[must_use]
        pub fn get_u32(&self, key: &str, name: &str) -> Option<u32> {
            match self
                .values
                .lock()
                .get(&(key.to_ascii_lowercase(), name.to_owned()))
            {
                Some(FakeRegVal::U32(n)) => Some(*n),
                _ => None,
            }
        }

        #[must_use]
        pub fn get_u64(&self, key: &str, name: &str) -> Option<u64> {
            match self
                .values
                .lock()
                .get(&(key.to_ascii_lowercase(), name.to_owned()))
            {
                Some(FakeRegVal::U64(n)) => Some(*n),
                _ => None,
            }
        }
    }
}
