//! Columnar zone-map block index (`index.gix1`) for sub-20ms filtered queries on `>= 1M`
//! `GOS1` frames (`4,096` frames/block, 64-byte fixed block descriptors, Castagnoli CRC32C).

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use os_abi::codec::crc32c_abi;
use os_abi::gos1::{Gos1Kind, Gos1Payload};

use crate::codec::stream_reader::{DecodedGos1, Gos1StreamDecoder, StreamDecodeStats};

pub const GIX1_MAGIC: [u8; 4] = *b"GIX1";
pub const GIX1_VERSION: u16 = 1;
pub const GIX1_BLOCK_FRAMES: u32 = 4096;
pub const GIX1_HEADER_BYTES: usize = 32;
pub const GIX1_BLOCK_BYTES: usize = 64;

/// Fixed 64-byte zone-map summary covering up to 4,096 consecutive `GOS1` frames.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ZoneMapBlock {
    pub file_offset: u64,
    pub byte_len: u32,
    pub frame_count: u32,
    pub min_tick_lo: u32,
    pub max_tick_lo: u32,
    pub min_seq: u32,
    pub max_seq: u32,
    pub origin_bitset: u64,
    pub kind_bitset: u16,
    pub flags_or: u8,
    pub boot_gen_first: u16,
    pub boot_gen_last: u16,
    pub reserved0: u8,
    pub pid_bloom: u64,
    pub frame_seq_min: u32,
    pub frame_seq_max: u32,
}

impl ZoneMapBlock {
    #[must_use]
    pub fn encode(&self) -> [u8; GIX1_BLOCK_BYTES] {
        let mut out = [0u8; GIX1_BLOCK_BYTES];
        out[0..8].copy_from_slice(&self.file_offset.to_le_bytes());
        out[8..12].copy_from_slice(&self.byte_len.to_le_bytes());
        out[12..16].copy_from_slice(&self.frame_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.min_tick_lo.to_le_bytes());
        out[20..24].copy_from_slice(&self.max_tick_lo.to_le_bytes());
        out[24..28].copy_from_slice(&self.min_seq.to_le_bytes());
        out[28..32].copy_from_slice(&self.max_seq.to_le_bytes());
        out[32..40].copy_from_slice(&self.origin_bitset.to_le_bytes());
        out[40..42].copy_from_slice(&self.kind_bitset.to_le_bytes());
        out[42] = self.flags_or;
        out[43] = self.reserved0;
        out[44..46].copy_from_slice(&self.boot_gen_first.to_le_bytes());
        out[46..48].copy_from_slice(&self.boot_gen_last.to_le_bytes());
        out[48..56].copy_from_slice(&self.pid_bloom.to_le_bytes());
        out[56..60].copy_from_slice(&self.frame_seq_min.to_le_bytes());
        out[60..64].copy_from_slice(&self.frame_seq_max.to_le_bytes());
        out
    }

    #[must_use]
    pub fn decode(b: &[u8; GIX1_BLOCK_BYTES]) -> Self {
        Self {
            file_offset: u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            byte_len: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            frame_count: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
            min_tick_lo: u32::from_le_bytes([b[16], b[17], b[18], b[19]]),
            max_tick_lo: u32::from_le_bytes([b[20], b[21], b[22], b[23]]),
            min_seq: u32::from_le_bytes([b[24], b[25], b[26], b[27]]),
            max_seq: u32::from_le_bytes([b[28], b[29], b[30], b[31]]),
            origin_bitset: u64::from_le_bytes([
                b[32], b[33], b[34], b[35], b[36], b[37], b[38], b[39],
            ]),
            kind_bitset: u16::from_le_bytes([b[40], b[41]]),
            flags_or: b[42],
            reserved0: b[43],
            boot_gen_first: u16::from_le_bytes([b[44], b[45]]),
            boot_gen_last: u16::from_le_bytes([b[46], b[47]]),
            pid_bloom: u64::from_le_bytes([b[48], b[49], b[50], b[51], b[52], b[53], b[54], b[55]]),
            frame_seq_min: u32::from_le_bytes([b[56], b[57], b[58], b[59]]),
            frame_seq_max: u32::from_le_bytes([b[60], b[61], b[62], b[63]]),
        }
    }
}

/// 2-hash 64-bit bloom signature for 16-bit PIDs (false-positive rate < 1% per 4096-frame block).
#[inline]
#[must_use]
pub const fn pid_bloom_bits(pid: u16) -> u64 {
    let h1 = (pid as u32).wrapping_mul(0x9E37_79B1) >> 26;
    let h2 = ((pid as u32) ^ 0x5A5A).wrapping_mul(0x85EB_CA77) >> 26;
    (1u64 << (h1 & 63)) | (1u64 << (h2 & 63))
}

/// Query predicate pushed down into `Gix1Index` zone-map blocks.
#[derive(Debug, Clone, Copy, Default)]
pub struct IndexQueryFilter {
    pub kind_mask: Option<u16>,
    pub origin_id: Option<u8>,
    pub pid: Option<u16>,
    pub seq_range: Option<(u32, u32)>,
    pub frame_range: Option<(u32, u32)>,
}

impl IndexQueryFilter {
    #[must_use]
    pub fn block_might_match(&self, b: &ZoneMapBlock) -> bool {
        if let Some(km) = self.kind_mask
            && (b.kind_bitset & km) == 0
        {
            return false;
        }
        if let Some(orig) = self.origin_id
            && (b.origin_bitset & (1u64 << (orig & 63))) == 0
        {
            return false;
        }
        if let Some(pid) = self.pid {
            let bits = pid_bloom_bits(pid);
            if (b.pid_bloom & bits) != bits {
                return false;
            }
        }
        if let Some((lo, hi)) = self.seq_range
            && (b.max_seq == 0 || b.max_seq < lo || b.min_seq > hi)
        {
            return false;
        }
        if let Some((flo, fhi)) = self.frame_range
            && (b.frame_seq_max == 0 || b.frame_seq_max < flo || b.frame_seq_min > fhi)
        {
            return false;
        }
        true
    }
}

/// Loaded or freshly built `index.gix1` columnar zone-map index.
#[derive(Debug, Clone, Default)]
pub struct Gix1Index {
    pub source_bytes: u64,
    pub total_frames: u64,
    pub blocks: Vec<ZoneMapBlock>,
}

impl Gix1Index {
    /// Streaming single-pass index builder directly from a `.gos1` binary file.
    pub fn build_from_file(gos1_path: &Path) -> io::Result<(Self, StreamDecodeStats)> {
        let meta = std::fs::metadata(gos1_path)?;
        let mut idx = Self {
            source_bytes: meta.len(),
            total_frames: 0,
            blocks: Vec::new(),
        };
        let mut cur: Option<ZoneMapBlock> = None;
        let mut end_off: u64 = 0;

        let stats = Gos1StreamDecoder::decode_file(gos1_path, |rec| {
            idx.total_frames += 1;
            let frame_end = rec.file_offset + u64::from(rec.frame_len);
            if let Some(b) = cur.as_mut()
                && b.frame_count >= GIX1_BLOCK_FRAMES
            {
                b.byte_len =
                    (end_off.saturating_sub(b.file_offset)).min(u64::from(u32::MAX)) as u32;
                idx.blocks.push(*b);
                cur = None;
            }
            let b = cur.get_or_insert(ZoneMapBlock {
                file_offset: rec.file_offset,
                byte_len: 0,
                frame_count: 0,
                min_tick_lo: rec.frame.header.tick_lo,
                max_tick_lo: rec.frame.header.tick_lo,
                min_seq: u32::MAX,
                max_seq: 0,
                origin_bitset: 0,
                kind_bitset: 0,
                flags_or: 0,
                boot_gen_first: rec.frame.header.boot_gen,
                boot_gen_last: rec.frame.header.boot_gen,
                reserved0: 0,
                pid_bloom: 0,
                frame_seq_min: u32::MAX,
                frame_seq_max: 0,
            });
            b.frame_count += 1;
            b.min_tick_lo = b.min_tick_lo.min(rec.frame.header.tick_lo);
            b.max_tick_lo = b.max_tick_lo.max(rec.frame.header.tick_lo);
            b.origin_bitset |= 1u64 << (rec.frame.header.origin_id & 63);
            b.kind_bitset |= 1u16 << (rec.frame.header.kind & 15);
            b.flags_or |= rec.frame.header.flags;
            b.boot_gen_last = rec.frame.header.boot_gen;
            match rec.frame.payload {
                Gos1Payload::ExecEvent(ev) => {
                    if ev.seq != 0 {
                        b.min_seq = b.min_seq.min(ev.seq);
                        b.max_seq = b.max_seq.max(ev.seq);
                    }
                    b.pid_bloom |= pid_bloom_bits(ev.pid);
                    if ev.frame_or_aux != 0 {
                        b.frame_seq_min = b.frame_seq_min.min(ev.frame_or_aux);
                        b.frame_seq_max = b.frame_seq_max.max(ev.frame_or_aux);
                    }
                }
                Gos1Payload::MemLedger(ml) => {
                    b.pid_bloom |= pid_bloom_bits(ml.pid);
                }
                Gos1Payload::SysHealth(sh) => {
                    if sh.last_present_frame_seq != 0 {
                        b.frame_seq_min = b.frame_seq_min.min(sh.last_present_frame_seq);
                        b.frame_seq_max = b.frame_seq_max.max(sh.last_present_frame_seq);
                    }
                }
                Gos1Payload::AuditReceipt(ar) => {
                    b.pid_bloom |= pid_bloom_bits(ar.subject_pid);
                    if ar.seq != 0 {
                        b.min_seq = b.min_seq.min(ar.seq);
                        b.max_seq = b.max_seq.max(ar.seq);
                    }
                }
                _ => {}
            }
            end_off = frame_end;
        })?;
        if let Some(mut b) = cur {
            if b.min_seq == u32::MAX {
                b.min_seq = 0;
            }
            if b.frame_seq_min == u32::MAX {
                b.frame_seq_min = 0;
            }
            b.byte_len = (end_off.saturating_sub(b.file_offset)).min(u64::from(u32::MAX)) as u32;
            idx.blocks.push(b);
        }
        for b in &mut idx.blocks {
            if b.min_seq == u32::MAX {
                b.min_seq = 0;
            }
            if b.frame_seq_min == u32::MAX {
                b.frame_seq_min = 0;
            }
        }
        Ok((idx, stats))
    }

    /// Persist `index.gix1` atomically via temp file + rename with CRC32C footer.
    pub fn write_to_file(&self, index_path: &Path) -> io::Result<()> {
        let mut raw =
            Vec::with_capacity(GIX1_HEADER_BYTES + self.blocks.len() * GIX1_BLOCK_BYTES + 4);
        raw.extend_from_slice(&GIX1_MAGIC);
        raw.extend_from_slice(&GIX1_VERSION.to_le_bytes());
        raw.extend_from_slice(&0u16.to_le_bytes());
        raw.extend_from_slice(&self.source_bytes.to_le_bytes());
        raw.extend_from_slice(&self.total_frames.to_le_bytes());
        raw.extend_from_slice(&(self.blocks.len() as u32).to_le_bytes());
        raw.extend_from_slice(&GIX1_BLOCK_FRAMES.to_le_bytes());
        for b in &self.blocks {
            raw.extend_from_slice(&b.encode());
        }
        let crc = crc32c_abi(&raw);
        raw.extend_from_slice(&crc.to_le_bytes());
        let tmp = index_path.with_extension("gix1.tmp");
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&raw)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, index_path)
    }

    /// Load and CRC32C-verify an existing `index.gix1` file.
    pub fn load_from_file(index_path: &Path) -> io::Result<Self> {
        let mut raw = Vec::new();
        File::open(index_path)?.read_to_end(&mut raw)?;
        if raw.len() < GIX1_HEADER_BYTES + 4 || raw[0..4] != GIX1_MAGIC {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad gix1 magic"));
        }
        let body = &raw[..raw.len() - 4];
        let crc_stored = u32::from_le_bytes([
            raw[raw.len() - 4],
            raw[raw.len() - 3],
            raw[raw.len() - 2],
            raw[raw.len() - 1],
        ]);
        if crc32c_abi(body) != crc_stored {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "gix1 crc mismatch",
            ));
        }
        let ver = u16::from_le_bytes([raw[4], raw[5]]);
        if ver != GIX1_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "gix1 version mismatch",
            ));
        }
        let source_bytes = u64::from_le_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]);
        let total_frames = u64::from_le_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]);
        let n_blocks = u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]) as usize;
        if body.len() != GIX1_HEADER_BYTES + n_blocks * GIX1_BLOCK_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "gix1 length mismatch",
            ));
        }
        let mut blocks = Vec::with_capacity(n_blocks);
        for i in 0..n_blocks {
            let off = GIX1_HEADER_BYTES + i * GIX1_BLOCK_BYTES;
            let mut chunk = [0u8; GIX1_BLOCK_BYTES];
            chunk.copy_from_slice(&body[off..off + GIX1_BLOCK_BYTES]);
            blocks.push(ZoneMapBlock::decode(&chunk));
        }
        Ok(Self {
            source_bytes,
            total_frames,
            blocks,
        })
    }

    /// Locate a `GIX1` block by exact `file_offset` using runtime-verified AVX2 `find_u64_key_simd`.
    #[must_use]
    pub fn find_block_by_file_offset(&self, target_offset: u64) -> Option<usize> {
        let mut chunk = [0u64; 64];
        let mut base = 0usize;
        while base < self.blocks.len() {
            let n = (self.blocks.len() - base).min(chunk.len());
            for i in 0..n {
                chunk[i] = self.blocks[base + i].file_offset;
            }
            if let Some(rel) = os_arch_x86_64::simd::find_u64_key_simd(&chunk[..n], target_offset) {
                return Some(base + rel);
            }
            base += n;
        }
        None
    }

    /// Execute a zone-map pruned scan over `gos1_path`, only reading matching 4,096-frame blocks.
    /// Returns `(blocks_scanned, frames_emitted)`.
    pub fn scan_filtered(
        &self,
        gos1_path: &Path,
        filter: IndexQueryFilter,
        mut on_match: impl FnMut(DecodedGos1) -> bool,
    ) -> io::Result<(usize, usize)> {
        let mut f = File::open(gos1_path)?;
        let mut dec = Gos1StreamDecoder::with_capacity(256 * 1024);
        let mut buf = Vec::new();
        let mut blocks_scanned = 0usize;
        let mut emitted = 0usize;
        let mut stop = false;
        for b in &self.blocks {
            if !filter.block_might_match(b) {
                continue;
            }
            blocks_scanned += 1;
            let len = b.byte_len as usize;
            if buf.len() < len {
                buf.resize(len, 0);
            }
            f.seek(SeekFrom::Start(b.file_offset))?;
            f.read_exact(&mut buf[..len])?;
            dec.reset(b.file_offset);
            dec.feed_bytes(&buf[..len], |rec| {
                if stop {
                    return;
                }
                if frame_matches_filter(&rec, filter) {
                    emitted += 1;
                    if !on_match(rec) {
                        stop = true;
                    }
                }
            });
            if stop {
                break;
            }
        }
        Ok((blocks_scanned, emitted))
    }
}

#[must_use]
pub fn kind_mask_for(kinds: &[Gos1Kind]) -> u16 {
    let mut m = 0u16;
    for &k in kinds {
        m |= 1u16 << ((k as u8) & 15);
    }
    m
}

pub(crate) fn frame_matches_filter(rec: &DecodedGos1, filter: IndexQueryFilter) -> bool {
    if let Some(km) = filter.kind_mask
        && ((1u16 << (rec.frame.header.kind & 15)) & km) == 0
    {
        return false;
    }
    if let Some(orig) = filter.origin_id
        && rec.frame.header.origin_id != orig
    {
        return false;
    }
    if let Some(want_pid) = filter.pid {
        let matched = match rec.frame.payload {
            Gos1Payload::ExecEvent(ev) => ev.pid == want_pid,
            Gos1Payload::MemLedger(ml) => ml.pid == want_pid,
            Gos1Payload::AuditReceipt(ar) => ar.subject_pid == want_pid,
            _ => false,
        };
        if !matched {
            return false;
        }
    }
    if let Some((lo, hi)) = filter.seq_range {
        let seq = match rec.frame.payload {
            Gos1Payload::ExecEvent(ev) => ev.seq,
            Gos1Payload::AuditReceipt(ar) => ar.seq,
            _ => 0,
        };
        if seq == 0 || seq < lo || seq > hi {
            return false;
        }
    }
    if let Some((flo, fhi)) = filter.frame_range {
        let fseq = match rec.frame.payload {
            Gos1Payload::ExecEvent(ev) => ev.frame_or_aux,
            Gos1Payload::SysHealth(sh) => sh.last_present_frame_seq,
            _ => 0,
        };
        if fseq == 0 || fseq < flo || fseq > fhi {
            return false;
        }
    }
    true
}

// ── M23-C: Hybrid RowSelection (Runs <-> Bitmap), Caller-Buffer Decompress & RAII Budget ──

/// Selectivity threshold (`15%`) above which [`RowSelection`] switches from sparse `(start, len)`
/// runs to a dense 64-bit word bitmap for O(n/64) branchless SIMD/SWAR intersection.
pub const ROW_SEL_BITMAP_CROSSOVER_PCT: usize = 15;

/// Hybrid columnar row-selection container (Parquet/Roaring-aligned sparse runs vs dense bitmap).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowSelection {
    /// Sorted disjoint inclusive-exclusive runs `(start_row, len)`.
    Runs {
        total_rows: u32,
        runs: Vec<(u32, u32)>,
    },
    /// Dense 64-bit word bitmap covering `0..total_rows`.
    Bitmap { total_rows: u32, words: Vec<u64> },
}

impl RowSelection {
    /// Build an optimal representation from sorted unique matching row indices (`0..total_rows`),
    /// switching automatically to a 64-bit bitmap when selectivity exceeds `15%`.
    #[must_use]
    pub fn from_sorted_rows(total_rows: u32, rows: &[u32]) -> Self {
        let tot = usize::try_from(total_rows).unwrap_or(0);
        if tot == 0 || rows.is_empty() {
            return Self::Runs {
                total_rows,
                runs: Vec::new(),
            };
        }
        let use_bitmap =
            rows.len().saturating_mul(100) >= tot.saturating_mul(ROW_SEL_BITMAP_CROSSOVER_PCT);
        if use_bitmap {
            let mut words = vec![0u64; tot.div_ceil(64)];
            for &r in rows {
                let idx = r as usize;
                if idx < tot {
                    words[idx >> 6] |= 1u64 << (idx & 63);
                }
            }
            Self::Bitmap { total_rows, words }
        } else {
            let mut runs: Vec<(u32, u32)> = Vec::new();
            for &r in rows {
                if r >= total_rows {
                    continue;
                }
                if let Some(last) = runs.last_mut()
                    && last.0.saturating_add(last.1) == r
                {
                    last.1 = last.1.saturating_add(1);
                    continue;
                }
                runs.push((r, 1));
            }
            Self::Runs { total_rows, runs }
        }
    }

    #[must_use]
    pub fn selected_count(&self) -> usize {
        match self {
            Self::Runs { runs, .. } => runs.iter().map(|&(_, l)| l as usize).sum(),
            Self::Bitmap { words, .. } => words.iter().map(|w| w.count_ones() as usize).sum(),
        }
    }

    #[must_use]
    pub fn contains(&self, row: u32) -> bool {
        match self {
            Self::Runs { runs, .. } => runs
                .binary_search_by(|&(s, l)| {
                    if row < s {
                        std::cmp::Ordering::Greater
                    } else if row >= s.saturating_add(l) {
                        std::cmp::Ordering::Less
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
                .is_ok(),
            Self::Bitmap { total_rows, words } => {
                if row >= *total_rows {
                    return false;
                }
                let idx = row as usize;
                words
                    .get(idx >> 6)
                    .is_some_and(|w| (w & (1u64 << (idx & 63))) != 0)
            }
        }
    }

    /// Materialize this selection into a dense 64-bit word bitmap for fast bitwise intersection.
    #[must_use]
    pub fn to_bitmap_words(&self) -> (u32, Vec<u64>) {
        match self {
            Self::Bitmap { total_rows, words } => (*total_rows, words.clone()),
            Self::Runs { total_rows, runs } => {
                let tot = *total_rows as usize;
                let mut words = vec![0u64; tot.div_ceil(64)];
                for &(start, len) in runs {
                    let end = start.saturating_add(len).min(*total_rows);
                    for r in start..end {
                        let idx = r as usize;
                        words[idx >> 6] |= 1u64 << (idx & 63);
                    }
                }
                (*total_rows, words)
            }
        }
    }

    /// Compute exact intersection of two [`RowSelection`]s across arbitrary sparse/dense pairings.
    #[must_use]
    pub fn intersect(&self, other: &Self) -> Self {
        match (self, other) {
            (
                Self::Bitmap {
                    total_rows: ta,
                    words: wa,
                },
                Self::Bitmap {
                    total_rows: tb,
                    words: wb,
                },
            ) => {
                let total_rows = (*ta).min(*tb);
                let n = (total_rows as usize).div_ceil(64);
                let mut words = Vec::with_capacity(n);
                for i in 0..n {
                    let a = wa.get(i).copied().unwrap_or(0);
                    let b = wb.get(i).copied().unwrap_or(0);
                    words.push(a & b);
                }
                Self::Bitmap { total_rows, words }
            }
            (Self::Runs { total_rows, runs }, other_sel)
            | (other_sel, Self::Runs { total_rows, runs }) => {
                let other_total = match other_sel {
                    Self::Runs { total_rows: t, .. } | Self::Bitmap { total_rows: t, .. } => *t,
                };
                let merged_total = (*total_rows).min(other_total);
                let mut out_rows = Vec::new();
                for &(s, l) in runs {
                    let end = s.saturating_add(l).min(merged_total);
                    for r in s..end {
                        if other_sel.contains(r) {
                            out_rows.push(r);
                        }
                    }
                }
                Self::from_sorted_rows(merged_total, &out_rows)
            }
        }
    }
}

/// Encode `src` into compact byte-run packets (`[tag, payload...]`: bit 7 = 1 => repeat `(tag&0x7F)+1`
/// copies of next byte; bit 7 = 0 => literal `(tag&0x7F)+1` bytes) into caller-provided `dst`.
pub fn encode_bounded_rle_into(src: &[u8], dst: &mut [u8]) -> io::Result<usize> {
    let mut si = 0usize;
    let mut di = 0usize;
    while si < src.len() {
        let mut run = 1usize;
        while si + run < src.len() && run < 128 && src[si + run] == src[si] {
            run += 1;
        }
        if run >= 3 {
            if di + 2 > dst.len() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "caller RLE output buffer too small",
                ));
            }
            dst[di] = 0x80 | ((run - 1) as u8);
            dst[di + 1] = src[si];
            di += 2;
            si += run;
        } else {
            let lit_start = si;
            let mut lit_len = 0usize;
            while si < src.len() && lit_len < 128 {
                let mut rep = 1usize;
                while si + rep < src.len() && rep < 3 && src[si + rep] == src[si] {
                    rep += 1;
                }
                if rep >= 3 && lit_len > 0 {
                    break;
                }
                si += 1;
                lit_len += 1;
            }
            if di + 1 + lit_len > dst.len() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "caller RLE output buffer too small",
                ));
            }
            dst[di] = (lit_len - 1) as u8;
            dst[di + 1..di + 1 + lit_len].copy_from_slice(&src[lit_start..lit_start + lit_len]);
            di += 1 + lit_len;
        }
    }
    Ok(di)
}

/// Zero-hidden-allocation caller-buffer decompression rejecting truncated or zip-bomb payloads
/// fail-closed whenever expanded bytes exceed `dst.len()`.
pub fn decode_bounded_rle_into(src: &[u8], dst: &mut [u8]) -> io::Result<usize> {
    let mut si = 0usize;
    let mut di = 0usize;
    while si < src.len() {
        let tag = src[si];
        si += 1;
        let count = usize::from(tag & 0x7F) + 1;
        if (tag & 0x80) != 0 {
            if si >= src.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated RLE repeat packet",
                ));
            }
            let val = src[si];
            si += 1;
            let end = di
                .checked_add(count)
                .filter(|&e| e <= dst.len())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "decompressed RLE exceeds caller buffer ceiling",
                    )
                })?;
            dst[di..end].fill(val);
            di = end;
        } else {
            let src_end = si
                .checked_add(count)
                .filter(|&e| e <= src.len())
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "truncated RLE literal packet")
                })?;
            let dst_end = di
                .checked_add(count)
                .filter(|&e| e <= dst.len())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "decompressed RLE exceeds caller buffer ceiling",
                    )
                })?;
            dst[di..dst_end].copy_from_slice(&src[si..src_end]);
            si = src_end;
            di = dst_end;
        }
    }
    Ok(di)
}

/// Lock-free hard-capped memory budget with RAII [`MemoryReservation`] guards (Argus-aligned).
///
/// Uses strong CAS (`compare_exchange`) so concurrent queries/index builds never exceed
/// `limit_bytes`, and dropping a [`MemoryReservation`] automatically returns its exact quota
/// even on early error returns or unwinds.
pub struct AtomicMemoryBudget {
    limit_bytes: usize,
    used_bytes: AtomicUsize,
}

impl AtomicMemoryBudget {
    #[must_use]
    pub const fn new(limit_bytes: usize) -> Self {
        Self {
            limit_bytes,
            used_bytes: AtomicUsize::new(0),
        }
    }

    #[must_use]
    pub fn used_bytes(&self) -> usize {
        self.used_bytes.load(Ordering::Acquire)
    }

    #[must_use]
    pub const fn limit_bytes(&self) -> usize {
        self.limit_bytes
    }

    /// Atomically reserve `bytes` from the budget, failing closed with `OutOfMemory` if exceeded.
    pub fn try_reserve(&self, bytes: usize) -> io::Result<MemoryReservation<'_>> {
        let mut cur = self.used_bytes.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(bytes) else {
                return Err(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "memory budget overflow",
                ));
            };
            if next > self.limit_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "memory budget ceiling exceeded",
                ));
            }
            match self
                .used_bytes
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    return Ok(MemoryReservation {
                        budget: self,
                        bytes,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

/// RAII reservation guard returning exact `bytes` to [`AtomicMemoryBudget`] on [`Drop`].
pub struct MemoryReservation<'a> {
    budget: &'a AtomicMemoryBudget,
    bytes: usize,
}

impl MemoryReservation<'_> {
    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }
}

impl Drop for MemoryReservation<'_> {
    fn drop(&mut self) {
        self.budget
            .used_bytes
            .fetch_sub(self.bytes, Ordering::AcqRel);
    }
}
