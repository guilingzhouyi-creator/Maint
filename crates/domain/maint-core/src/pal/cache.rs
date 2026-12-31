//! File-system observations used by the read-only cache probe.
use std::{path::Path, time::Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct FileKey {
    pub volume: u64,
    pub index: u64,
}

pub struct FileLinks {
    pub key: FileKey,
    pub count: u64,
}

pub enum Changes {
    Quiet,
    Units(Vec<usize>),
    Reset,
}

/// A lost watch or unreadable event queue always invalidates the root.
pub trait DirectoryWatch: Send {
    fn include(&mut self, directory: &Path, unit: Option<usize>) -> bool;
    fn changes(&mut self) -> Changes {
        if self.unchanged() {
            Changes::Quiet
        } else {
            Changes::Reset
        }
    }
    fn unchanged(&mut self) -> bool;
}

/// Only a positive match is evidence of use. No process identifiers leave the adapter.
pub trait FileActivity: Send {
    fn busy(&self, path: &Path, key: FileKey) -> Option<bool>;
}

pub struct ActivityBudget {
    pub deadline: Instant,
    pub max_entries: usize,
}
