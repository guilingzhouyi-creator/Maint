//! Pin each directory component without following links. Names stay borrowed
//! from getdents and both metadata and deletion use the same parent descriptor.
use maint_core::sync::StageSweep;
use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, RawDir, openat, statat, unlinkat};
use std::{
    os::fd::OwnedFd,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn open_directory(dir: &Path) -> Option<OwnedFd> {
    let mut parts = dir.components().peekable();
    let mut parent = None;
    while let Some(part) = parts.next() {
        let access = if parts.peek().is_some() {
            OFlags::PATH
        } else {
            OFlags::RDONLY
        };
        let flags = access | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::DIRECTORY;
        let base = parent.as_ref().map_or(CWD, std::os::fd::AsFd::as_fd);
        parent = Some(openat(base, part.as_os_str(), flags, Mode::empty()).ok()?);
    }
    parent
}

fn modified(meta: &rustix::fs::Stat) -> Option<SystemTime> {
    let seconds = meta.st_mtime;
    let delta = Duration::from_secs(seconds.unsigned_abs());
    let time = if seconds < 0 {
        UNIX_EPOCH.checked_sub(delta)
    } else {
        UNIX_EPOCH.checked_add(delta)
    }?;
    time.checked_add(Duration::new(0, u32::try_from(meta.st_mtime_nsec).ok()?))
}

pub(super) fn sweep(dir: &Path, policy: &StageSweep) -> usize {
    let Some(fd) = open_directory(dir) else {
        return 0;
    };
    const DIRECTORY_BUFFER_BYTES: usize = 64 * 1024;
    // Keep the larger getdents buffer off the caller stack. A failed
    // reservation leaves the staging directory untouched.
    let mut buffer = Vec::<u8>::new();
    if buffer.try_reserve_exact(DIRECTORY_BUFFER_BYTES).is_err() {
        return 0;
    }
    let mut entries = RawDir::new(&fd, buffer.spare_capacity_mut());
    let mut removed = 0;
    while let Some(Ok(entry)) = entries.next() {
        let name = entry.file_name();
        let Some(cutoff) = policy.select(name.to_bytes()) else {
            continue;
        };
        // d_type is a rejection hint only. Unknown and regular entries
        // both require a fresh no-follow sample before deletion.
        if !matches!(entry.file_type(), FileType::RegularFile | FileType::Unknown) {
            continue;
        }
        let Ok(meta) = statat(&fd, name, AtFlags::SYMLINK_NOFOLLOW) else {
            continue;
        };
        if FileType::from_raw_mode(meta.st_mode) == FileType::RegularFile
            && cutoff.permits(modified(&meta))
            && unlinkat(&fd, name, AtFlags::empty()).is_ok()
        {
            removed += 1;
        }
    }
    removed
}
