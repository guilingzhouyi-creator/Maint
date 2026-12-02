use crate::error::Result;
use crate::sync::{path_mutex_name, write_atomic_utf8};
use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

/// Write at most `max_rows` trailing JSONL lines atomically (0 means uncapped).
pub fn write_capped_lines(path: &Path, lines: &[String], max_rows: usize) -> Result<usize> {
    let slice = if max_rows > 0 && lines.len() > max_rows {
        &lines[lines.len() - max_rows..]
    } else {
        lines
    };
    let body = if slice.is_empty() {
        String::new()
    } else {
        format!("{}\n", slice.join("\n"))
    };
    write_atomic_utf8(path, &body)?;
    Ok(slice.len())
}

/// Thread/process-safe bounded JSONL rolling store for append-mostly records and snapshots.
#[derive(Debug, Clone)]
pub struct RollingStore<T> {
    path: PathBuf,
    max_rows: usize,
    _marker: PhantomData<T>,
}

impl<T> RollingStore<T>
where
    T: Serialize + DeserializeOwned,
{
    /// Construct a rolling store backed by `path`, keeping at most `max_rows` items (0 = uncapped).
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, max_rows: usize) -> Self {
        Self {
            path: path.into(),
            max_rows,
            _marker: PhantomData,
        }
    }

    /// Backing JSONL file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Synchronization key derived cleanly from the backing file path.
    #[must_use]
    pub fn lock_key(&self) -> String {
        path_mutex_name(&self.path.to_string_lossy())
    }

    /// Parse all valid JSONL entries in order, tolerating UTF-8 BOM and blank/corrupt lines.
    #[must_use]
    pub fn read_all(&self) -> Vec<T> {
        let Ok(raw) = fs::read_to_string(&self.path) else {
            return Vec::new();
        };
        crate::sync::strip_utf8_bom(&raw)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .filter_map(|l| serde_json::from_str::<T>(l).ok())
            .collect()
    }

    /// Read up to the most recent `limit` parsed entries.
    #[must_use]
    pub fn read_tail(&self, limit: usize) -> Vec<T> {
        let mut all = self.read_all();
        if limit == 0 {
            all.clear();
            return all;
        }
        if all.len() > limit {
            all = all.split_off(all.len() - limit);
        }
        all
    }

    /// Atomically replace file contents with `items`, retaining only the newest `max_rows`.
    pub fn write_capped(&self, items: &[T]) -> Result<usize> {
        let slice = if self.max_rows > 0 && items.len() > self.max_rows {
            &items[items.len() - self.max_rows..]
        } else {
            items
        };
        let mut lines = Vec::with_capacity(slice.len());
        for item in slice {
            lines.push(serde_json::to_string(item)?);
        }
        write_capped_lines(&self.path, &lines, self.max_rows)
    }

    /// Append a single item using O(1) append when below `max_rows`, or atomic cap-trim rewrite when full.
    pub fn append_capped(&self, item: &T) -> Result<usize> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::create_dir_all(parent)?;
            }
        }
        let line = serde_json::to_string(item)?;
        if !self.path.is_file() {
            write_atomic_utf8(&self.path, &format!("{line}\n"))?;
            return Ok(1);
        }
        if let Ok(mut f) = File::open(&self.path) {
            let len = f.metadata().map(|m| m.len()).unwrap_or(0);
            if len > 0 {
                let mut last_byte = [0u8; 1];
                let ends_lf = f.seek(SeekFrom::End(-1)).is_ok()
                    && f.read_exact(&mut last_byte).is_ok()
                    && last_byte[0] == b'\n';
                if ends_lf && f.seek(SeekFrom::Start(0)).is_ok() {
                    let mut lf_count = 0usize;
                    let mut buf = crate::pool::global_io_buffer_pool().acquire();
                    while let Ok(n) = f.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        lf_count += buf[..n].iter().filter(|&&b| b == b'\n').count();
                    }
                    if lf_count > 0 && (self.max_rows == 0 || lf_count < self.max_rows) {
                        drop(f);
                        let mut af = OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(&self.path)?;
                        af.write_all(format!("{line}\n").as_bytes())?;
                        return Ok(lf_count + 1);
                    }
                }
            }
        }
        let raw_content = fs::read_to_string(&self.path).unwrap_or_default();
        let mut raw_lines: Vec<String> = crate::sync::strip_utf8_bom(&raw_content)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(ToOwned::to_owned)
            .collect();
        raw_lines.push(line);
        write_capped_lines(&self.path, &raw_lines, self.max_rows)
    }

    /// Drop items older than `cutoff_utc` (returning count removed) and rewrite atomically if changed.
    pub fn prune_by_age<F>(&self, cutoff_utc: DateTime<Utc>, extract_ts: F) -> Result<usize>
    where
        F: Fn(&T) -> Option<DateTime<Utc>>,
    {
        if !self.path.is_file() {
            return Ok(0);
        }
        let items = self.read_all();
        let before = items.len();
        let kept: Vec<T> = items
            .into_iter()
            .filter(|it| extract_ts(it).is_none_or(|ts| ts >= cutoff_utc))
            .collect();
        let removed = before.saturating_sub(kept.len());
        if removed > 0 {
            let _ = self.write_capped(&kept)?;
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct SampleRow {
        id: u32,
        ts: DateTime<Utc>,
    }

    #[test]
    fn rolling_store_append_tail_and_prune_work() {
        let dir = tempfile::tempdir().ok();
        assert!(dir.is_some());
        let Some(td) = dir else { return };
        let path = td.path().join("rolling.jsonl");
        let store = RollingStore::<SampleRow>::new(&path, 3);
        let now = Utc::now();

        for id in 1..=5 {
            let ts = if id <= 2 {
                now - Duration::days(10)
            } else {
                now
            };
            assert!(store.append_capped(&SampleRow { id, ts }).is_ok());
        }
        let all = store.read_all();
        assert_eq!(all.iter().map(|r| r.id).collect::<Vec<_>>(), vec![3, 4, 5]);
        assert_eq!(
            store.read_tail(2).iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![4, 5]
        );

        let store2 = RollingStore::<SampleRow>::new(td.path().join("age.jsonl"), 10);
        assert!(store2
            .write_capped(&[
                SampleRow {
                    id: 1,
                    ts: now - Duration::days(5)
                },
                SampleRow { id: 2, ts: now },
            ])
            .is_ok());
        let removed = store2.prune_by_age(now - Duration::days(1), |r| Some(r.ts));
        assert_eq!(removed.ok(), Some(1));
        assert_eq!(
            store2.read_all().iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![2]
        );
    }
}
