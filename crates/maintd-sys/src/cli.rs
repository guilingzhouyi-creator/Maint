use maint_core::config::expand_env_vars;
use maint_core::discovery::resolve_maint_home;
use maint_win32::os_env::is_current_process_admin;
#[cfg(feature = "testing")]
use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Default)]
pub(crate) struct Args {
    #[cfg(feature = "testing")]
    pub self_test: bool,
    pub once: bool,
    pub root_dir: Option<PathBuf>,
    pub main_dir: Option<PathBuf>,
    pub skip_doh: bool,
    /// Windowless High-IL DoH wake/nudge entrypoint for Scheduled Tasks (`\DNS-DoH-Guard`).
    pub bg_doh_nudge: bool,
}

impl Args {
    pub fn try_parse_from<I, T>(iter: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = T>,
        T: Into<String>,
    {
        let mut out = Self::default();
        let mut it = iter.into_iter().map(Into::into);
        let _prog = it.next();
        while let Some(arg) = it.next() {
            match arg.as_str() {
                #[cfg(feature = "testing")]
                "--self-test" => out.self_test = true,
                "--once" => out.once = true,
                "--skip-doh" => out.skip_doh = true,
                "--bg-doh-nudge" => out.bg_doh_nudge = true,
                "--root-dir" => {
                    let v = it
                        .next()
                        .ok_or_else(|| "missing --root-dir value".to_owned())?;
                    out.root_dir = Some(PathBuf::from(v));
                }
                "--home" => {
                    let v = it.next().ok_or_else(|| format!("missing {arg} value"))?;
                    out.main_dir = Some(PathBuf::from(v));
                }
                "-V" | "--version" => {
                    return Err(format!("maintd-sys {}", env!("CARGO_PKG_VERSION")))
                }
                "-h" | "--help" => {
                    return Err("maintd-sys [--once] [--skip-doh] [--bg-doh-nudge] [--root-dir PATH] [--home PATH]".to_owned());
                }
                other => return Err(format!("unknown flag: {other}")),
            }
        }
        Ok(out)
    }

    pub fn parse_cli() -> Self {
        let raw: Vec<String> = std::env::args().collect();
        match Self::try_parse_from(raw.iter().cloned()) {
            Ok(a) => a,
            Err(msg) => {
                if raw
                    .iter()
                    .any(|a| matches!(a.as_str(), "-V" | "--version" | "-h" | "--help"))
                {
                    println!("{msg}");
                    std::process::exit(0);
                }
                eprintln!("{msg}");
                std::process::exit(2);
            }
        }
    }
}

#[cfg(feature = "testing")]
#[derive(Debug, Serialize)]
pub(crate) struct SelfTestResult {
    pub ok: bool,
    pub is_admin: bool,
    pub root_dir: String,
    pub ports_valid: bool,
    pub bridge_exe_present: bool,
    pub bridge_profile_present: bool,
    pub windivert_state: String,
    pub supervisor_mutex_held: bool,
}

pub(crate) fn resolve_proxy_root(
    cli_root: Option<PathBuf>,
    network: &maint_core::config::NetworkConfig,
) -> PathBuf {
    cli_root.unwrap_or_else(|| PathBuf::from(expand_env_vars(&network.profile.proxy_root)))
}

pub(crate) fn resolve_main_dir(cli_main: Option<PathBuf>) -> PathBuf {
    resolve_maint_home(cli_main.as_deref(), std::env::current_exe().ok().as_deref()).main_dir
}

#[cfg(feature = "testing")]
pub(crate) fn verify_admin_or_exit(self_test: bool) -> bool {
    self_test || is_current_process_admin()
}

#[cfg(not(feature = "testing"))]
pub(crate) fn verify_admin_or_exit() -> bool {
    is_current_process_admin()
}

#[cfg(test)]
mod tests {
    use super::*;
    use maint_core::config::NetworkConfig;
    use std::path::Path;

    #[test]
    fn sys_args_parse_and_resolve_proxy_root() {
        let parsed = Args::try_parse_from([
            "maintd-sys.exe",
            "--once",
            "--skip-doh",
            "--bg-doh-nudge",
            "--home",
            r"C:\Maint",
            "--root-dir",
            r"C:\Proxy",
        ]);
        assert!(parsed.is_ok());
        if let Ok(a) = parsed {
            assert!(a.once);
            assert!(a.skip_doh);
            assert!(a.bg_doh_nudge);
            assert_eq!(a.main_dir.as_deref(), Some(Path::new(r"C:\Maint")));
            assert_eq!(a.root_dir.as_deref(), Some(Path::new(r"C:\Proxy")));
        }

        assert!(Args::try_parse_from(["maintd-sys.exe", "-V"])
            .err()
            .is_some_and(|e| e.contains("maintd-sys")));
        assert!(Args::try_parse_from(["maintd-sys.exe", "-h"])
            .err()
            .is_some_and(|e| e.contains("--bg-doh-nudge")));
        assert!(Args::try_parse_from(["maintd-sys.exe", "--root-dir"]).is_err());
        assert!(Args::try_parse_from(["maintd-sys.exe", "--invalid"]).is_err());

        let mut net = NetworkConfig::default();
        net.profile.proxy_root = r"C:\FallbackProxy".to_owned();
        assert_eq!(
            resolve_proxy_root(Some(PathBuf::from(r"C:\Override")), &net),
            PathBuf::from(r"C:\Override")
        );
        assert_eq!(
            resolve_proxy_root(None, &net),
            PathBuf::from(r"C:\FallbackProxy")
        );
    }
}
