//! OS-neutral portable path fixtures (`WindowsDrive`, `PosixRoot`, `UniformUri`) for cross-platform DST & contract tests.

/// Addressing mode for parameterized portable path / namespace fixtures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortableFixtureMode {
    /// Traditional Windows drive-letter rooted namespace (`X:\...`).
    WindowsDrive,
    /// Traditional POSIX root-slash namespace (`/...`).
    PosixRoot,
    /// Non-POSIX global uniform capability URI namespace (`kern.obj://...`).
    UniformUri,
}

impl PortableFixtureMode {
    /// All supported addressing modes for exhaustive parameterized testing.
    pub const ALL: [Self; 3] = [Self::WindowsDrive, Self::PosixRoot, Self::UniformUri];

    /// Construct a deterministic neutral synthetic root path under this addressing mode.
    #[must_use]
    pub fn synthetic_root(self, tenant: &str, subpath: &str) -> String {
        let clean_sub = subpath.trim_start_matches(['/', '\\']);
        match self {
            Self::WindowsDrive => {
                let win_sub = clean_sub.replace('/', "\\");
                if win_sub.is_empty() {
                    format!("Z:\\{tenant}")
                } else {
                    format!("Z:\\{tenant}\\{win_sub}")
                }
            }
            Self::PosixRoot => {
                let posix_sub = clean_sub.replace('\\', "/");
                if posix_sub.is_empty() {
                    format!("/var/lib/{tenant}")
                } else {
                    format!("/var/lib/{tenant}/{posix_sub}")
                }
            }
            Self::UniformUri => {
                let uri_sub = clean_sub.replace('\\', "/");
                if uri_sub.is_empty() {
                    format!("kern.obj://{tenant}")
                } else {
                    format!("kern.obj://{tenant}/{uri_sub}")
                }
            }
        }
    }

    /// Separator expected by this addressing mode.
    #[must_use]
    pub const fn separator(self) -> char {
        match self {
            Self::WindowsDrive => '\\',
            Self::PosixRoot | Self::UniformUri => '/',
        }
    }
}
