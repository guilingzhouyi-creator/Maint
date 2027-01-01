//! Nonblocking inotify and a bounded snapshot of same-user local file handles.
use maint_core::pal::cache::{ActivityBudget, Changes, DirectoryWatch, FileActivity, FileKey};
use rustix::fs::inotify::{self, CreateFlags, Reader, WatchFlags as Flags};
use std::{
    mem::MaybeUninit,
    os::{fd::OwnedFd, unix::fs::MetadataExt},
    path::Path,
    time::Instant,
};

struct Watch(OwnedFd, maint_core::FastHashMap<i32, Option<usize>>);

pub(super) fn watch() -> Option<Box<dyn DirectoryWatch>> {
    let fd = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK).ok()?;
    Some(Box::new(Watch(fd, Default::default())))
}

impl DirectoryWatch for Watch {
    fn include(&mut self, directory: &Path, unit: Option<usize>) -> bool {
        let mask = Flags::ONLYDIR
            | Flags::DONT_FOLLOW
            | Flags::CREATE
            | Flags::DELETE
            | Flags::ATTRIB
            | Flags::CLOSE_WRITE
            | Flags::MODIFY
            | Flags::MOVE
            | Flags::MOVE_SELF
            | Flags::DELETE_SELF;
        inotify::add_watch(&self.0, directory, mask)
            .is_ok_and(|wd| self.1.insert(wd, unit).is_none())
    }
    fn changes(&mut self) -> Changes {
        use inotify::ReadFlags as Event;
        let mut bytes = [MaybeUninit::uninit(); 4096];
        let mut reader = Reader::new(&self.0, &mut bytes);
        let mut units = Vec::new();
        // Never infer an incremental update from topology changes or lost events.
        let safe = Event::MODIFY | Event::CLOSE_WRITE | Event::ATTRIB;
        // Bound both the drain time and the sort buffer independently. A
        // burst of writes to one watched unit typically needs a single ID.
        const EVENT_LIMIT: usize = 1024;
        const RUN_LIMIT: usize = 256;
        for _ in 0..EVENT_LIMIT {
            match reader.next() {
                Err(rustix::io::Errno::AGAIN) if units.is_empty() => return Changes::Quiet,
                Err(rustix::io::Errno::AGAIN) => {
                    units.sort_unstable();
                    units.dedup();
                    return Changes::Units(units);
                }
                Ok(e) if safe.contains(e.events()) && e.file_name().is_some() => {
                    let Some(Some(id)) = self.1.get(&e.wd()) else {
                        return Changes::Reset;
                    };
                    if units.last() != Some(id) {
                        if units.len() == RUN_LIMIT {
                            return Changes::Reset;
                        }
                        units.push(*id);
                    }
                }
                _ => return Changes::Reset,
            }
        }
        Changes::Reset
    }
    fn unchanged(&mut self) -> bool {
        let mut bytes = [MaybeUninit::uninit(); 512];
        matches!(
            Reader::new(&self.0, &mut bytes).next(),
            Err(rustix::io::Errno::AGAIN)
        )
    }
}

struct OpenFiles(maint_core::FastHashSet<FileKey>);
impl FileActivity for OpenFiles {
    fn busy(&self, _path: &Path, key: FileKey) -> Option<bool> {
        Some(self.0.contains(&key))
    }
}

pub(super) fn activity(budget: ActivityBudget) -> Option<Box<dyn FileActivity>> {
    let mut files = maint_core::FastHashSet::default();
    let uid = std::fs::metadata("/proc/self").ok()?.uid();
    let mut left = budget.max_entries;
    let mut charge = || {
        left = left.checked_sub(1)?;
        (Instant::now() < budget.deadline).then_some(())
    };
    for proc in std::fs::read_dir("/proc").ok()? {
        charge()?;
        let proc = proc.ok()?;
        if !proc
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit)
        {
            continue;
        }
        let Ok(meta) = proc.metadata() else { continue };
        if meta.uid() != uid {
            continue;
        }
        let Ok(fds) = std::fs::read_dir(proc.path().join("fd")) else {
            continue;
        };
        for entry in fds {
            charge()?;
            let Ok(fd) = entry else { continue };
            if let Ok(meta) = std::fs::metadata(fd.path())
                && meta.is_file()
            {
                files.insert(FileKey {
                    volume: meta.dev(),
                    index: meta.ino(),
                });
            }
        }
    }
    Some(Box::new(OpenFiles(files)))
}
