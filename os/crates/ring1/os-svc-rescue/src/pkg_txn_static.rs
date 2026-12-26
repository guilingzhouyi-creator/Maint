//! Zero-heap, `#![forbid(unsafe_code)]`, `.bss`-safe Ring 1 immutable package transaction store
//! (`ZeroAllocPkgStore`) and 72-hour model-free disk-growth attribution ledger
//! (`ZeroAllocGrowthLedger`) for bare-metal offline rescue without `extern crate alloc`.

use os_abi::error::KernelErrorCode;
use os_abi::utf8::copy_fixed_utf8;

/// Fixed-width ASCII/UTF-8 package/version label (`32 B`, zero heap).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FixedLabel32 {
    pub bytes: [u8; 32],
    pub len: u8,
}

impl FixedLabel32 {
    pub const EMPTY: Self = Self {
        bytes: [0; 32],
        len: 0,
    };

    #[must_use]
    pub fn from_str_trunc(s: &str) -> Self {
        let (bytes, len) = copy_fixed_utf8::<32>(s);
        Self { bytes, len }
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len).min(32)]
    }
}

/// Zero-heap package install descriptor (`<= 8` blobs, `<= 4` runtime deps).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticPkgSpec<'a> {
    pub pkg_name: &'a str,
    pub version: &'a str,
    pub content_digest: [u8; 32],
    pub blob_hashes: &'a [([u8; 32], u64)],
    pub runtime_deps: &'a [(&'a str, &'a str)],
}

/// Verifiable zero-heap uninstall report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StaticUninstallReport {
    pub reclaimed_blobs: usize,
    pub reclaimed_physical_bytes: u64,
    pub retained_shared_blobs: usize,
}

/// Zero-heap SoA shared-blob + multi-version package transaction store (`.bss`-safe).
#[derive(Debug, Clone)]
pub struct ZeroAllocPkgStore<const MAX_PKGS: usize = 16, const MAX_BLOBS: usize = 64> {
    blob_active_mask: u64,
    blob_digest: [[u8; 32]; MAX_BLOBS],
    blob_bytes: [u64; MAX_BLOBS],
    blob_refcount: [u32; MAX_BLOBS],
    pkg_active_mask: u32,
    pkg_name: [FixedLabel32; MAX_PKGS],
    pkg_version: [FixedLabel32; MAX_PKGS],
    pkg_digest: [[u8; 32]; MAX_PKGS],
    pkg_blobs: [[u16; 8]; MAX_PKGS],
    pkg_blob_cnt: [u8; MAX_PKGS],
    pkg_deps: [[u16; 4]; MAX_PKGS],
    pkg_dep_cnt: [u8; MAX_PKGS],
    pkg_is_active_ver: [bool; MAX_PKGS],
    generation: u64,
}

impl<const MAX_PKGS: usize, const MAX_BLOBS: usize> Default
    for ZeroAllocPkgStore<MAX_PKGS, MAX_BLOBS>
{
    fn default() -> Self {
        Self::new_zero()
    }
}

impl<const MAX_PKGS: usize, const MAX_BLOBS: usize> ZeroAllocPkgStore<MAX_PKGS, MAX_BLOBS> {
    #[must_use]
    pub const fn new_zero() -> Self {
        assert!(MAX_PKGS <= 32 && MAX_BLOBS <= 64);
        Self {
            blob_active_mask: 0,
            blob_digest: [[0; 32]; MAX_BLOBS],
            blob_bytes: [0; MAX_BLOBS],
            blob_refcount: [0; MAX_BLOBS],
            pkg_active_mask: 0,
            pkg_name: [FixedLabel32::EMPTY; MAX_PKGS],
            pkg_version: [FixedLabel32::EMPTY; MAX_PKGS],
            pkg_digest: [[0; 32]; MAX_PKGS],
            pkg_blobs: [[u16::MAX; 8]; MAX_PKGS],
            pkg_blob_cnt: [0; MAX_PKGS],
            pkg_deps: [[u16::MAX; 4]; MAX_PKGS],
            pkg_dep_cnt: [0; MAX_PKGS],
            pkg_is_active_ver: [false; MAX_PKGS],
            generation: 0,
        }
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    fn find_pkg(&self, name: &[u8], ver: &[u8]) -> Option<usize> {
        let mut m = self.pkg_active_mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            if i < MAX_PKGS
                && self.pkg_name[i].as_bytes() == name
                && self.pkg_version[i].as_bytes() == ver
            {
                return Some(i);
            }
        }
        None
    }

    fn find_blob(&self, digest: &[u8; 32]) -> Option<usize> {
        let mut m = self.blob_active_mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            if i < MAX_BLOBS && self.blob_digest[i] == *digest {
                return Some(i);
            }
        }
        None
    }

    fn alloc_blob_slot(&self) -> Option<usize> {
        let valid = if MAX_BLOBS == 64 {
            u64::MAX
        } else {
            (1u64 << MAX_BLOBS) - 1
        };
        let free = (!self.blob_active_mask) & valid;
        (free != 0).then(|| free.trailing_zeros() as usize)
    }

    fn alloc_pkg_slot(&self) -> Option<usize> {
        let valid = if MAX_PKGS == 32 {
            u32::MAX
        } else {
            (1u32 << MAX_PKGS) - 1
        };
        let free = (!self.pkg_active_mask) & valid;
        (free != 0).then(|| free.trailing_zeros() as usize)
    }

    pub fn install_version(
        &mut self,
        spec: &StaticPkgSpec<'_>,
        activate: bool,
    ) -> Result<u64, KernelErrorCode> {
        if spec.pkg_name.is_empty()
            || spec.version.is_empty()
            || spec.blob_hashes.is_empty()
            || spec.blob_hashes.len() > 8
            || spec.runtime_deps.len() > 4
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let pname = FixedLabel32::from_str_trunc(spec.pkg_name);
        let pver = FixedLabel32::from_str_trunc(spec.version);
        if self.find_pkg(pname.as_bytes(), pver.as_bytes()).is_some() {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let pslot = self
            .alloc_pkg_slot()
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        let mut dep_slots = [u16::MAX; 4];
        for (di, &(dn, dv)) in spec.runtime_deps.iter().enumerate() {
            let Some(found) = self.find_pkg(dn.as_bytes(), dv.as_bytes()) else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            dep_slots[di] = found as u16;
        }
        // Pre-validate blob sizes and capacity before mutating refcounts.
        let mut need_new = 0usize;
        for &(dig, bytes) in spec.blob_hashes {
            if bytes == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.find_blob(&dig).is_none() {
                need_new += 1;
            }
        }
        if (self.blob_active_mask.count_ones() as usize) + need_new > MAX_BLOBS {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let mut bslots = [u16::MAX; 8];
        for (bi, &(dig, bytes)) in spec.blob_hashes.iter().enumerate() {
            let bidx = if let Some(existing) = self.find_blob(&dig) {
                self.blob_refcount[existing] = self.blob_refcount[existing].saturating_add(1);
                existing
            } else {
                let s = self
                    .alloc_blob_slot()
                    .ok_or(KernelErrorCode::QuotaExceeded)?;
                self.blob_active_mask |= 1u64 << s;
                self.blob_digest[s] = dig;
                self.blob_bytes[s] = bytes;
                self.blob_refcount[s] = 1;
                s
            };
            bslots[bi] = bidx as u16;
        }
        if activate {
            let mut m = self.pkg_active_mask;
            while m != 0 {
                let i = m.trailing_zeros() as usize;
                m &= m - 1;
                if self.pkg_name[i].as_bytes() == pname.as_bytes() {
                    self.pkg_is_active_ver[i] = false;
                }
            }
        }
        self.pkg_active_mask |= 1u32 << pslot;
        self.pkg_name[pslot] = pname;
        self.pkg_version[pslot] = pver;
        self.pkg_digest[pslot] = spec.content_digest;
        self.pkg_blobs[pslot] = bslots;
        self.pkg_blob_cnt[pslot] = spec.blob_hashes.len() as u8;
        self.pkg_deps[pslot] = dep_slots;
        self.pkg_dep_cnt[pslot] = spec.runtime_deps.len() as u8;
        self.pkg_is_active_ver[pslot] = activate;
        self.generation = self.generation.saturating_add(1);
        Ok(self.generation)
    }

    pub fn uninstall_version(
        &mut self,
        pkg_name: &str,
        version: &str,
    ) -> Result<StaticUninstallReport, KernelErrorCode> {
        let pslot = self
            .find_pkg(pkg_name.as_bytes(), version.as_bytes())
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        if self.pkg_is_active_ver[pslot] {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let mut m = self.pkg_active_mask;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            if i != pslot {
                let dc = usize::from(self.pkg_dep_cnt[i]).min(4);
                if self.pkg_deps[i][..dc].contains(&(pslot as u16)) {
                    return Err(KernelErrorCode::ProviderConflict);
                }
            }
        }
        let mut rep = StaticUninstallReport::default();
        let bc = usize::from(self.pkg_blob_cnt[pslot]).min(8);
        for &bidx_u16 in &self.pkg_blobs[pslot][..bc] {
            let bidx = usize::from(bidx_u16);
            if bidx < MAX_BLOBS && (self.blob_active_mask & (1u64 << bidx)) != 0 {
                self.blob_refcount[bidx] = self.blob_refcount[bidx].saturating_sub(1);
                if self.blob_refcount[bidx] == 0 {
                    rep.reclaimed_blobs += 1;
                    rep.reclaimed_physical_bytes = rep
                        .reclaimed_physical_bytes
                        .saturating_add(self.blob_bytes[bidx]);
                    self.blob_active_mask &= !(1u64 << bidx);
                    self.blob_bytes[bidx] = 0;
                } else {
                    rep.retained_shared_blobs += 1;
                }
            }
        }
        self.pkg_active_mask &= !(1u32 << pslot);
        self.pkg_is_active_ver[pslot] = false;
        self.generation = self.generation.saturating_add(1);
        Ok(rep)
    }
}

/// Zero-heap ring ledger attributing 72h disk growth across domains (`0` heap, `.bss`-safe).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StaticGrowthSample {
    pub epoch_secs: u64,
    pub domain_id: u16,
    pub delta_bytes: i64,
}

#[derive(Debug, Clone)]
pub struct ZeroAllocGrowthLedger<const CAP: usize = 64> {
    samples: [StaticGrowthSample; CAP],
    head: u16,
    len: u16,
}

impl<const CAP: usize> Default for ZeroAllocGrowthLedger<CAP> {
    fn default() -> Self {
        Self::new_zero()
    }
}

impl<const CAP: usize> ZeroAllocGrowthLedger<CAP> {
    pub const WINDOW_72H_SECS: u64 = 72 * 3600;

    #[must_use]
    pub const fn new_zero() -> Self {
        Self {
            samples: [StaticGrowthSample {
                epoch_secs: 0,
                domain_id: 0,
                delta_bytes: 0,
            }; CAP],
            head: 0,
            len: 0,
        }
    }

    pub fn record(&mut self, sample: StaticGrowthSample) {
        if CAP == 0 {
            return;
        }
        let idx = usize::from(self.head) % CAP;
        self.samples[idx] = sample;
        self.head = ((idx + 1) % CAP) as u16;
        if usize::from(self.len) < CAP {
            self.len += 1;
        }
    }

    /// Aggregate net growth per domain over `[now - 72h, now]` into caller-owned `out` (sorted desc).
    pub fn top_growers_72h(&self, now_epoch_secs: u64, out: &mut [(u16, i64)]) -> usize {
        let cutoff = now_epoch_secs.saturating_sub(Self::WINDOW_72H_SECS);
        let mut count = 0usize;
        let n = usize::from(self.len).min(CAP);
        for s in self.samples.iter().take(n) {
            if s.epoch_secs < cutoff || s.epoch_secs > now_epoch_secs {
                continue;
            }
            if let Some(slot) = out[..count].iter_mut().find(|(d, _)| *d == s.domain_id) {
                slot.1 = slot.1.saturating_add(s.delta_bytes);
            } else if count < out.len() {
                out[count] = (s.domain_id, s.delta_bytes);
                count += 1;
            }
        }
        // Bounded insertion sort descending by delta_bytes, tie-broken by domain_id asc.
        for i in 1..count {
            let mut j = i;
            while j > 0
                && (out[j].1 > out[j - 1].1
                    || (out[j].1 == out[j - 1].1 && out[j].0 < out[j - 1].0))
            {
                out.swap(j, j - 1);
                j -= 1;
            }
        }
        count
    }
}
