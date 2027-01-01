//! High-throughput streaming `GOS1` binary decoder (`>= 1M-2M` frames/sec, `0` per-frame heap).

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use os_abi::gos1::{GOS1_MAX_FRAME_BYTES, Gos1DecodeErr, Gos1Frame, Gos1ScanStep, scan_next_gos1};

/// One decoded `GOS1` frame paired with its exact file byte offset and wire length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedGos1 {
    pub file_offset: u64,
    pub frame_len: u8,
    pub frame: Gos1Frame,
}

/// Cumulative stream decoder statistics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StreamDecodeStats {
    pub frames_ok: u64,
    pub preamble_bytes_skipped: u64,
    pub corrupt_bytes_skipped: u64,
    pub bad_header_drops: u64,
    pub crc_mismatch_drops: u64,
    pub trailing_incomplete_bytes: u64,
    pub bytes_processed: u64,
}

#[inline]
fn is_ascii_uefi_preamble(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|&b| matches!(b, 0x09 | 0x0A | 0x0D | 0x1B | 0x20..=0x7E))
}

/// Streaming ring-shifted 64 KiB reader decoding `GOS1` frames with exact byte offsets and
/// automatic Castagnoli CRC32C resynchronization on corruption.
pub struct Gos1StreamDecoder {
    buf: Vec<u8>,
    pos: usize,
    filled: usize,
    buf_base_offset: u64,
    pub stats: StreamDecodeStats,
}

impl Default for Gos1StreamDecoder {
    fn default() -> Self {
        Self::with_capacity(64 * 1024)
    }
}

impl Gos1StreamDecoder {
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        let cap = cap.max(GOS1_MAX_FRAME_BYTES * 8);
        Self {
            buf: vec![0u8; cap],
            pos: 0,
            filled: 0,
            buf_base_offset: 0,
            stats: StreamDecodeStats::default(),
        }
    }

    pub fn reset(&mut self, file_offset: u64) {
        self.pos = 0;
        self.filled = 0;
        self.buf_base_offset = file_offset;
        self.stats = StreamDecodeStats::default();
    }

    #[must_use]
    pub const fn buffered_len(&self) -> usize {
        self.filled - self.pos
    }

    #[must_use]
    pub const fn current_offset(&self) -> u64 {
        self.buf_base_offset + (self.pos as u64)
    }

    fn compact(&mut self) {
        if self.pos == 0 {
            return;
        }
        let rem = self.filled - self.pos;
        if rem > 0 {
            self.buf.copy_within(self.pos..self.filled, 0);
        }
        self.buf_base_offset = self.buf_base_offset.wrapping_add(self.pos as u64);
        self.pos = 0;
        self.filled = rem;
    }

    /// Feed an arbitrary byte slice and invoke `on_frame` for every CRC-verified `GOS1` frame.
    pub fn feed_bytes(&mut self, mut chunk: &[u8], mut on_frame: impl FnMut(DecodedGos1)) {
        while !chunk.is_empty() {
            if self.filled == self.buf.len() {
                self.compact();
                if self.filled == self.buf.len() {
                    // Defensive guard: never deadlock even if buffer filled with non-matching tail.
                    let drop = self.filled.saturating_sub(3);
                    self.pos = drop;
                    self.stats.corrupt_bytes_skipped += drop as u64;
                    self.compact();
                }
            }
            let space = self.buf.len() - self.filled;
            let take = space.min(chunk.len());
            self.buf[self.filled..self.filled + take].copy_from_slice(&chunk[..take]);
            self.filled += take;
            self.stats.bytes_processed += take as u64;
            chunk = &chunk[take..];
            self.drain_buffered(&mut on_frame);
        }
    }

    /// Drain all currently complete frames from the internal buffer.
    pub fn drain_buffered(&mut self, mut on_frame: impl FnMut(DecodedGos1)) {
        loop {
            let slice = &self.buf[self.pos..self.filled];
            if slice.is_empty() {
                break;
            }
            match scan_next_gos1(slice) {
                Gos1ScanStep::Frame {
                    frame,
                    consumed,
                    skipped_corrupt,
                } => {
                    let frame_off =
                        self.buf_base_offset + (self.pos as u64) + (skipped_corrupt as u64);
                    let frame_len = (consumed - skipped_corrupt) as u8;
                    if skipped_corrupt > 0 {
                        if self.stats.frames_ok == 0
                            && is_ascii_uefi_preamble(&slice[..skipped_corrupt])
                        {
                            self.stats.preamble_bytes_skipped += skipped_corrupt as u64;
                        } else {
                            self.stats.corrupt_bytes_skipped += skipped_corrupt as u64;
                        }
                    }
                    self.pos += consumed;
                    self.stats.frames_ok += 1;
                    on_frame(DecodedGos1 {
                        file_offset: frame_off,
                        frame_len,
                        frame,
                    });
                }
                Gos1ScanStep::Corrupt { consumed, reason } => {
                    self.pos += consumed.max(1);
                    self.stats.corrupt_bytes_skipped += consumed.max(1) as u64;
                    match reason {
                        Gos1DecodeErr::BadHeader => self.stats.bad_header_drops += 1,
                        Gos1DecodeErr::CrcMismatch => self.stats.crc_mismatch_drops += 1,
                    }
                }
                Gos1ScanStep::Incomplete { skipped_corrupt } => {
                    if skipped_corrupt > 0 {
                        if self.stats.frames_ok == 0
                            && is_ascii_uefi_preamble(&slice[..skipped_corrupt])
                        {
                            self.stats.preamble_bytes_skipped += skipped_corrupt as u64;
                        } else {
                            self.stats.corrupt_bytes_skipped += skipped_corrupt as u64;
                        }
                        self.pos += skipped_corrupt;
                    }
                    break;
                }
            }
        }
        if self.pos == self.filled {
            self.buf_base_offset = self.buf_base_offset.wrapping_add(self.pos as u64);
            self.pos = 0;
            self.filled = 0;
        }
    }

    /// Mark EOF so any remaining partial bytes are recorded in `trailing_incomplete_bytes`.
    pub fn finish_eof(&mut self) {
        self.stats.trailing_incomplete_bytes = self.buffered_len() as u64;
    }

    /// Decode an entire `Read` source in 64 KiB chunks.
    pub fn decode_reader<R: Read>(
        &mut self,
        reader: &mut R,
        mut on_frame: impl FnMut(DecodedGos1),
    ) -> io::Result<StreamDecodeStats> {
        let mut scratch = vec![0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut scratch)?;
            if n == 0 {
                break;
            }
            self.feed_bytes(&scratch[..n], &mut on_frame);
        }
        self.finish_eof();
        Ok(self.stats)
    }

    /// Decode an entire `.gos1` file from disk.
    pub fn decode_file(
        path: &Path,
        on_frame: impl FnMut(DecodedGos1),
    ) -> io::Result<StreamDecodeStats> {
        let mut f = File::open(path)?;
        let mut dec = Self::default();
        dec.decode_reader(&mut f, on_frame)
    }
}
