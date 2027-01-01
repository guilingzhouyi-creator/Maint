#![cfg(target_os = "linux")]

use maint_core::{FsVolumePort, pal::cache::Changes};
use maint_posix::PosixFsVolumePort;
use std::{fs, io, time::SystemTime};

#[test]
fn distinct_unit_limit_is_independent_of_event_limit() -> io::Result<()> {
    let home = tempfile::tempdir()?;
    let mut watch = PosixFsVolumePort
        .directory_watch(home.path())
        .ok_or_else(|| io::Error::other("missing local inotify watch"))?;
    let mut files = Vec::new();
    for i in 0..257 {
        let dir = home.path().join(i.to_string());
        fs::create_dir(&dir)?;
        let path = dir.join("leaf");
        fs::write(&path, [0])?;
        if !watch.include(&dir, Some(1000 - i)) {
            return Err(io::Error::other("could not watch test directory"));
        }
        files.push(path);
    }
    let signal = |i: usize| fs::File::open(&files[i])?.set_modified(SystemTime::UNIX_EPOCH);
    for i in 0..256 {
        signal(i)?;
    }
    signal(0)?;
    signal(1)?;
    if !matches!(watch.changes(), Changes::Units(ids) if ids == (745..=1000).collect::<Vec<_>>()) {
        return Err(io::Error::other("expected 256 distinct sorted IDs"));
    }
    for i in 0..257 {
        signal(i)?;
    }
    if !matches!(watch.changes(), Changes::Reset) {
        return Err(io::Error::other("excess distinct units must invalidate"));
    }
    // A reset invalidates the watch, so start a new one for the drain limit.
    let mut watch = PosixFsVolumePort
        .directory_watch(home.path())
        .ok_or_else(|| io::Error::other("missing local inotify watch"))?;
    for i in 0..2 {
        if !watch.include(&home.path().join(i.to_string()), Some(i)) {
            return Err(io::Error::other("could not watch test directory"));
        }
    }
    for i in 0..1024 {
        signal(i % 2)?;
    }
    if !matches!(watch.changes(), Changes::Reset) {
        return Err(io::Error::other("excess events must invalidate"));
    }
    Ok(())
}
