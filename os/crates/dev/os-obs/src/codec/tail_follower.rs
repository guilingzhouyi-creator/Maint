//! Pinned-EOF live tail follower for growing `GOS1` files with truncation/rotation recovery.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::codec::stream_reader::{DecodedGos1, Gos1StreamDecoder, StreamDecodeStats};

/// Non-blocking incremental follower that tracks a growing `.gos1` stream without re-reading
/// processed bytes, and cleanly resets if the underlying file is truncated or rotated.
pub struct Gos1TailFollower {
    path: PathBuf,
    file_pos: u64,
    rotations: u64,
    decoder: Gos1StreamDecoder,
    scratch: Vec<u8>,
}

impl Gos1TailFollower {
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            file_pos: 0,
            rotations: 0,
            decoder: Gos1StreamDecoder::default(),
            scratch: vec![0u8; 64 * 1024],
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub const fn file_pos(&self) -> u64 {
        self.file_pos
    }

    #[must_use]
    pub const fn rotations(&self) -> u64 {
        self.rotations
    }

    #[must_use]
    pub const fn stats(&self) -> StreamDecodeStats {
        self.decoder.stats
    }

    /// Poll newly appended bytes (non-blocking) and invoke `on_frame` for every newly complete frame.
    /// Returns the number of newly decoded frames in this poll cycle.
    pub fn poll_once(&mut self, mut on_frame: impl FnMut(DecodedGos1)) -> io::Result<usize> {
        let meta = match std::fs::metadata(&self.path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e),
        };
        let len = meta.len();
        if len < self.file_pos {
            // File truncated or rotated: reset cleanly to byte 0.
            self.file_pos = 0;
            self.rotations += 1;
            self.decoder.reset(0);
        }
        if len == self.file_pos {
            return Ok(0);
        }
        let mut f = File::open(&self.path)?;
        f.seek(SeekFrom::Start(self.file_pos))?;
        let mut decoded_now = 0usize;
        loop {
            let n = f.read(&mut self.scratch)?;
            if n == 0 {
                break;
            }
            self.file_pos += n as u64;
            self.decoder.feed_bytes(&self.scratch[..n], |rec| {
                decoded_now += 1;
                on_frame(rec);
            });
        }
        Ok(decoded_now)
    }
}
