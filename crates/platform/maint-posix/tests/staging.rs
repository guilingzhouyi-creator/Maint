#![cfg(target_os = "linux")]

use maint_core::sync::sweep_stale_sync_artifacts_in as sweep;
use std::{
    fs,
    os::unix::fs::symlink,
    time::{Duration, SystemTime},
};

#[test]
fn pinned_sweep_checks_ancestors_types_names_and_age() -> std::io::Result<()> {
    maint_posix::init_posix_pal_ports();
    let tmp = tempfile::tempdir()?;
    let parent = tmp.path().join("root");
    let dir = parent.join("stage");
    fs::create_dir_all(&dir)?;
    let wait = Duration::from_secs(3600);
    let live = dir.join("live.tmp-sync");
    fs::write(&live, b"keep")?;
    let old = dir.join("expired.TmP-SyNc");
    fs::write(&old, [])?;
    fs::File::open(&old)?.set_modified(SystemTime::UNIX_EPOCH)?;
    let future = dir.join("next.tmp-sync");
    fs::write(&future, [])?;
    fs::File::open(&future)?.set_modified(SystemTime::now() + wait)?;
    let backup = dir.join("blob.OLD-sync");
    fs::write(&backup, [])?;
    fs::create_dir(dir.join("child.old-sync"))?;
    fs::write(dir.join("near.old-sync!"), [])?;
    let alias = tmp.path().join("alias");
    symlink(&parent, &alias)?;
    symlink(&live, dir.join("redirect.old-sync"))?;
    symlink(&dir, tmp.path().join("leaf"))?;
    if sweep(&alias.join("stage"), Duration::ZERO) != 0
        || sweep(&tmp.path().join("leaf"), Duration::ZERO) != 0
    {
        return Err(std::io::Error::other("sweep traversed a directory link"));
    }
    if sweep(&dir, wait) != 2 || old.exists() || backup.exists() || sweep(&dir, wait) != 0 {
        return Err(std::io::Error::other("stale sweep did not converge"));
    }
    if fs::read(&live)? != b"keep"
        || !future.is_file()
        || !dir.join("near.old-sync!").is_file()
        || !dir.join("child.old-sync").is_dir()
        || !dir.join("redirect.old-sync").is_symlink()
    {
        return Err(std::io::Error::other("sweep changed a protected entry"));
    }
    Ok(())
}
