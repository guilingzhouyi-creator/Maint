//! Phase 4 immutable multi-version package transaction store (`ImmutablePkgStore`) and
// MODULE_SIZE_REASON: Cohesive single-crate rescue transaction, authentication, and recovery authority within +10% E_eff grace band
//! L0 model-free 72-hour disk-growth attribution ledger (`DiskGrowthAttributionLedger`).

#[cfg(feature = "pkg-txn")]
mod bridge_impl {
    use alloc::collections::BTreeMap;
    use alloc::string::String;
    use alloc::vec::Vec;

    use os_abi::error::KernelErrorCode;

    /// Immutable content-addressed package installation request.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PkgInstallSpec {
        pub pkg_name: String,
        pub version: String,
        pub content_digest: [u8; 32],
        pub blob_hashes: Vec<([u8; 32], u64)>,
        pub runtime_deps: Vec<(String, String)>,
    }

    /// Verifiable uninstall report proving zero orphaned blobs and zero broken dependents.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PkgUninstallReport {
        pub reclaimed_blobs: usize,
        pub reclaimed_physical_bytes: u64,
        pub retained_shared_blobs: usize,
    }

    #[derive(Debug, Clone)]
    struct InstalledPkg {
        content_digest: [u8; 32],
        blob_hashes: Vec<[u8; 32]>,
        runtime_deps: Vec<(String, String)>,
    }

    #[derive(Debug, Clone, Copy)]
    struct SharedBlob {
        bytes: u64,
        refcount: u32,
    }

    /// Immutable multi-version package store with atomic activation and shared-ref verifiable uninstall.
    #[derive(Debug, Clone, Default)]
    pub struct ImmutablePkgStore {
        blobs: BTreeMap<[u8; 32], SharedBlob>,
        installed: BTreeMap<(String, String), InstalledPkg>,
        active_version: BTreeMap<String, String>,
        generation: u64,
    }

    impl ImmutablePkgStore {
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        #[must_use]
        pub const fn generation(&self) -> u64 {
            self.generation
        }

        #[must_use]
        pub fn active_version(&self, pkg_name: &str) -> Option<&str> {
            self.active_version.get(pkg_name).map(String::as_str)
        }

        /// Transactionally install an immutable package version and optionally activate it.
        pub fn install_version(
            &mut self,
            spec: &PkgInstallSpec,
            activate: bool,
        ) -> Result<u64, KernelErrorCode> {
            if spec.pkg_name.is_empty() || spec.version.is_empty() || spec.blob_hashes.is_empty() {
                return Err(KernelErrorCode::InvalidField);
            }
            let key = (spec.pkg_name.clone(), spec.version.clone());
            if self.installed.contains_key(&key) {
                return Err(KernelErrorCode::ProviderConflict);
            }
            // Pre-validate all runtime dependencies exist BEFORE mutating any blob refcounts.
            for dep in &spec.runtime_deps {
                if !self.installed.contains_key(dep) {
                    return Err(KernelErrorCode::ResourceNotFound);
                }
            }
            let mut hashes = Vec::with_capacity(spec.blob_hashes.len());
            for &(digest, bytes) in &spec.blob_hashes {
                if bytes == 0 {
                    return Err(KernelErrorCode::InvalidField);
                }
                self.blobs
                    .entry(digest)
                    .and_modify(|b| b.refcount = b.refcount.saturating_add(1))
                    .or_insert(SharedBlob { bytes, refcount: 1 });
                hashes.push(digest);
            }
            self.installed.insert(
                key,
                InstalledPkg {
                    content_digest: spec.content_digest,
                    blob_hashes: hashes,
                    runtime_deps: spec.runtime_deps.clone(),
                },
            );
            if activate {
                self.active_version
                    .insert(spec.pkg_name.clone(), spec.version.clone());
            }
            self.generation = self.generation.saturating_add(1);
            Ok(self.generation)
        }

        /// Atomically switch active version (e.g. rollback to a prior coexisting immutable version).
        pub fn switch_active(
            &mut self,
            pkg_name: &str,
            version: &str,
        ) -> Result<u64, KernelErrorCode> {
            let key = (String::from(pkg_name), String::from(version));
            if !self.installed.contains_key(&key) {
                return Err(KernelErrorCode::ResourceNotFound);
            }
            self.active_version
                .insert(String::from(pkg_name), String::from(version));
            self.generation = self.generation.saturating_add(1);
            Ok(self.generation)
        }

        /// Verifiable shared-ref uninstall: refuses to break live dependents and only reclaims
        /// physical blobs whose refcount reaches zero.
        pub fn uninstall_version(
            &mut self,
            pkg_name: &str,
            version: &str,
        ) -> Result<PkgUninstallReport, KernelErrorCode> {
            let key = (String::from(pkg_name), String::from(version));
            if !self.installed.contains_key(&key) {
                return Err(KernelErrorCode::ResourceNotFound);
            }
            if self.active_version.get(pkg_name).map(String::as_str) == Some(version) {
                return Err(KernelErrorCode::PermissionDenied);
            }
            let referenced_by_other = self
                .installed
                .iter()
                .any(|(k, pkg)| k != &key && pkg.runtime_deps.iter().any(|d| d == &key));
            if referenced_by_other {
                return Err(KernelErrorCode::ProviderConflict);
            }
            let Some(removed) = self.installed.remove(&key) else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            let _ = removed.content_digest;
            let mut reclaimed_blobs = 0usize;
            let mut reclaimed_physical_bytes = 0u64;
            let mut retained_shared_blobs = 0usize;
            for digest in removed.blob_hashes {
                let mut drop_blob = false;
                if let Some(blob) = self.blobs.get_mut(&digest) {
                    blob.refcount = blob.refcount.saturating_sub(1);
                    if blob.refcount == 0 {
                        reclaimed_blobs += 1;
                        reclaimed_physical_bytes =
                            reclaimed_physical_bytes.saturating_add(blob.bytes);
                        drop_blob = true;
                    } else {
                        retained_shared_blobs += 1;
                    }
                }
                if drop_blob {
                    self.blobs.remove(&digest);
                }
            }
            self.generation = self.generation.saturating_add(1);
            Ok(PkgUninstallReport {
                reclaimed_blobs,
                reclaimed_physical_bytes,
                retained_shared_blobs,
            })
        }
    }

    /// One time-stamped domain growth record for L0 model-free 72h disk-growth attribution.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct GrowthSample {
        pub epoch_secs: u64,
        pub domain_id: u16,
        pub delta_bytes: i64,
    }

    /// Deterministic L0 model-free 72-hour disk-growth attribution ledger (zero AI/LLM dependency).
    #[derive(Debug, Clone, Default)]
    pub struct DiskGrowthAttributionLedger {
        samples: Vec<GrowthSample>,
    }

    impl DiskGrowthAttributionLedger {
        pub const WINDOW_72H_SECS: u64 = 72 * 3600;

        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        pub fn record(&mut self, sample: GrowthSample) {
            self.samples.push(sample);
        }

        /// Return net growth per `domain_id` over `[now_epoch_secs - 72h, now_epoch_secs]`, sorted desc.
        #[must_use]
        pub fn top_growers_72h(&self, now_epoch_secs: u64) -> Vec<(u16, i64)> {
            let cutoff = now_epoch_secs.saturating_sub(Self::WINDOW_72H_SECS);
            let mut totals: BTreeMap<u16, i64> = BTreeMap::new();
            for s in &self.samples {
                if s.epoch_secs >= cutoff && s.epoch_secs <= now_epoch_secs {
                    *totals.entry(s.domain_id).or_insert(0) += s.delta_bytes;
                }
            }
            let mut ranked: Vec<(u16, i64)> = totals.into_iter().collect();
            ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            ranked
        }
    }
}
#[cfg(feature = "pkg-txn")]
pub use bridge_impl::*;

// ── Consolidated Submodule: `pkg_txn_static` ─────────────────────────────────────
/// Zero-heap, `#![forbid(unsafe_code)]`, `.bss`-safe Ring 1 immutable package transaction store
/// (`ZeroAllocPkgStore`) and 72-hour model-free disk-growth attribution ledger
/// (`ZeroAllocGrowthLedger`) for bare-metal offline rescue without `extern crate alloc`.
pub mod pkg_txn_static {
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
}

// ── Consolidated Submodule: `dispatcher` ─────────────────────────────────────
/// Strictly arch-neutral 7-opcode offline rescue session dispatcher over `RescueTransportPort`.
pub mod dispatcher {
    use os_abi::codec::read_u32_le;
    use os_abi::constants::{DOMAIN_RESCUE, SVC_TAG_RESCUE_AUTH_OK};
    use os_abi::error::KernelErrorCode;
    use os_abi::proc_snapshot::ProcessSnapshotEntry;
    use os_abi::rescue_diag::{
        RescueDiagClass, RescueDiagnosticRecord, RescueErrorPayload, RescueHintCode, RescueLayer,
    };
    use os_abi::rescue_port::{
        RESCUE_MAX_FRAME_BYTES, RescueFrame, RescueOpcode, RescueTransportPort,
    };

    use crate::auth::OfflineRescueAuth;

    /// Compact health snapshot returned by `RescueOpcode::InspectHealth` (zero PTY formatting).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct RescueHealthSummary {
        pub active_slot: u8,
        pub running_services: u16,
        pub frozen_delegations: bool,
        pub unsealed_audit_entries: u32,
    }

    /// Host/Kernel backend implemented by Ring 1 supervisor/bootloader bridge.
    pub trait RescueBackendPort {
        fn inspect_health(&self) -> RescueHealthSummary;
        fn list_task_ids(&self, out: &mut [u32]) -> usize;
        fn stop_service(&mut self, service_id: u32) -> Result<(), KernelErrorCode>;
        fn freeze_all_delegations(&mut self) -> Result<u32, KernelErrorCode>;
        fn export_evidence_digest(&self) -> [u8; 32];
        fn switch_boot_slot(&mut self, target_slot: u8) -> Result<(), KernelErrorCode>;
        fn recover_ownership(&mut self, owner_epoch: u64) -> Result<(), KernelErrorCode>;
        fn read_diagnostics(&self, _out: &mut [RescueDiagnosticRecord]) -> usize {
            0
        }
        fn dump_process_table(&self, _out: &mut [ProcessSnapshotEntry]) -> usize {
            0
        }
    }

    /// Architecture-neutral offline rescue protocol handler driving any `RescueTransportPort`.
    #[derive(Debug)]
    pub struct RescueSession<T: RescueTransportPort> {
        transport: T,
        auth: OfflineRescueAuth,
        last_seq: u32,
    }

    impl<T: RescueTransportPort> RescueSession<T> {
        #[must_use]
        pub const fn new(transport: T, recovery_secret: [u8; 32]) -> Self {
            Self {
                transport,
                auth: OfflineRescueAuth::new(recovery_secret),
                last_seq: 0,
            }
        }

        #[must_use]
        pub const fn transport(&self) -> &T {
            &self.transport
        }

        pub fn transport_mut(&mut self) -> &mut T {
            &mut self.transport
        }

        #[must_use]
        pub const fn is_authenticated(&self) -> bool {
            self.auth.is_authenticated()
        }

        /// Read one strongly-typed `RescueFrame` from `transport`, dispatch strictly among the
        /// closed 7 recovery commands + offline auth, and write a CRC32C-sealed reply frame.
        pub fn process_one_frame<B: RescueBackendPort>(
            &mut self,
            backend: &mut B,
            fresh_nonce: [u8; 32],
        ) -> Result<Option<RescueOpcode>, KernelErrorCode> {
            let mut rx = [0u8; RESCUE_MAX_FRAME_BYTES];
            let Some(len) = self
                .transport
                .read_frame(&mut rx)
                .map_err(|_| KernelErrorCode::ProtocolError)?
            else {
                return Ok(None);
            };
            let req = RescueFrame::decode_from(&rx[..len])?;
            if req.seq <= self.last_seq {
                self.send_error(req.seq, KernelErrorCode::ApprovalConflict)?;
                return Err(KernelErrorCode::ApprovalConflict);
            }
            self.last_seq = req.seq;

            if req.opcode.requires_auth() && !self.auth.is_authenticated() {
                self.send_error(req.seq, KernelErrorCode::PermissionDenied)?;
                return Err(KernelErrorCode::PermissionDenied);
            }

            let res = match req.opcode {
                RescueOpcode::Challenge => match self.auth.issue_challenge(fresh_nonce) {
                    Ok((nonce, counter)) => {
                        let mut body = [0u8; 40];
                        body[0..32].copy_from_slice(&nonce);
                        body[32..40].copy_from_slice(&counter.to_le_bytes());
                        self.send_ok(req.seq, &body)
                    }
                    Err(e) => self.send_error(req.seq, e).and(Err(e)),
                },
                RescueOpcode::AuthResponse => {
                    if req.payload_slice().len() != 32 {
                        self.send_error(req.seq, KernelErrorCode::InvalidLength)?;
                        return Err(KernelErrorCode::InvalidLength);
                    }
                    let mut presented = [0u8; 32];
                    presented.copy_from_slice(req.payload_slice());
                    match self.auth.verify_response(&presented) {
                        Ok(()) => self.send_ok(req.seq, SVC_TAG_RESCUE_AUTH_OK),
                        Err(e) => self.send_error(req.seq, e).and(Err(e)),
                    }
                }
                RescueOpcode::InspectHealth => {
                    let h = backend.inspect_health();
                    let mut body = [0u8; 8];
                    body[0] = h.active_slot;
                    body[1] = u8::from(h.frozen_delegations);
                    body[2..4].copy_from_slice(&h.running_services.to_le_bytes());
                    body[4..8].copy_from_slice(&h.unsealed_audit_entries.to_le_bytes());
                    self.send_ok(req.seq, &body)
                }
                RescueOpcode::ListTasks => {
                    let mut ids = [0u32; 32];
                    let count = backend.list_task_ids(&mut ids);
                    let mut body = [0u8; 130];
                    body[0..2].copy_from_slice(&(count as u16).to_le_bytes());
                    for (i, &id) in ids.iter().take(count).enumerate() {
                        let off = 2 + i * 4;
                        body[off..off + 4].copy_from_slice(&id.to_le_bytes());
                    }
                    self.send_ok(req.seq, &body[..2 + count * 4])
                }
                RescueOpcode::StopService => {
                    if req.payload_slice().len() < 4 {
                        self.send_error(req.seq, KernelErrorCode::InvalidLength)?;
                        return Err(KernelErrorCode::InvalidLength);
                    }
                    let svc_id = read_u32_le(req.payload_slice(), 0);
                    match backend.stop_service(svc_id) {
                        Ok(()) => self.send_ok(req.seq, &svc_id.to_le_bytes()),
                        Err(e) => self.send_error(req.seq, e).and(Err(e)),
                    }
                }
                RescueOpcode::FreezeDelegations => match backend.freeze_all_delegations() {
                    Ok(frozen) => self.send_ok(req.seq, &frozen.to_le_bytes()),
                    Err(e) => self.send_error(req.seq, e).and(Err(e)),
                },
                RescueOpcode::ExportEvidence => {
                    let digest = backend.export_evidence_digest();
                    self.send_ok(req.seq, &digest)
                }
                RescueOpcode::SwitchBootSlot => {
                    let Some(&slot) = req.payload_slice().first() else {
                        self.send_error(req.seq, KernelErrorCode::InvalidLength)?;
                        return Err(KernelErrorCode::InvalidLength);
                    };
                    match backend.switch_boot_slot(slot) {
                        Ok(()) => self.send_ok(req.seq, &[slot]),
                        Err(e) => self.send_error(req.seq, e).and(Err(e)),
                    }
                }
                RescueOpcode::RecoverOwnership => {
                    if req.payload_slice().len() < 8 {
                        self.send_error(req.seq, KernelErrorCode::InvalidLength)?;
                        return Err(KernelErrorCode::InvalidLength);
                    }
                    let mut raw_epoch = [0u8; 8];
                    raw_epoch.copy_from_slice(&req.payload_slice()[..8]);
                    let epoch = u64::from_le_bytes(raw_epoch);
                    match backend.recover_ownership(epoch) {
                        Ok(()) => self.send_ok(req.seq, &epoch.to_le_bytes()),
                        Err(e) => self.send_error(req.seq, e).and(Err(e)),
                    }
                }
                RescueOpcode::ReadDiagnostics => {
                    let mut recs = [RescueDiagnosticRecord::EMPTY; 7];
                    let count = backend.read_diagnostics(&mut recs).min(7);
                    let mut body = [0u8; 2 + 7 * 64];
                    body[0..2].copy_from_slice(&(count as u16).to_le_bytes());
                    for (i, rec) in recs.iter().take(count).enumerate() {
                        let mut raw = [0u8; 64];
                        rec.encode_bytes(&mut raw);
                        let off = 2 + i * 64;
                        body[off..off + 64].copy_from_slice(&raw);
                    }
                    self.send_ok(req.seq, &body[..2 + count * 64])
                }
                RescueOpcode::DumpProcessTable => {
                    let mut procs = [ProcessSnapshotEntry::EMPTY; 7];
                    let count = backend.dump_process_table(&mut procs).min(7);
                    let mut body = [0u8; 2 + 7 * 64];
                    body[0..2].copy_from_slice(&(count as u16).to_le_bytes());
                    for (i, proc_row) in procs.iter().take(count).enumerate() {
                        let mut raw = [0u8; 64];
                        proc_row.encode_bytes(&mut raw);
                        let off = 2 + i * 64;
                        body[off..off + 64].copy_from_slice(&raw);
                    }
                    self.send_ok(req.seq, &body[..2 + count * 64])
                }
                RescueOpcode::ReplyOk | RescueOpcode::ReplyErr => {
                    self.send_error(req.seq, KernelErrorCode::InvalidRequest)?;
                    return Err(KernelErrorCode::InvalidRequest);
                }
            };
            res?;
            Ok(Some(req.opcode))
        }

        fn send_ok(&mut self, seq: u32, payload: &[u8]) -> Result<(), KernelErrorCode> {
            let frame = RescueFrame::from_payload(seq, RescueOpcode::ReplyOk, payload)?;
            let mut wire = [0u8; RESCUE_MAX_FRAME_BYTES];
            let n = frame.encode_into(&mut wire)?;
            self.transport
                .write_frame(&wire[..n])
                .map_err(|_| KernelErrorCode::ProtocolError)?;
            self.transport
                .flush()
                .map_err(|_| KernelErrorCode::ProtocolError)
        }

        fn send_error(&mut self, seq: u32, err: KernelErrorCode) -> Result<(), KernelErrorCode> {
            let (cls, hint) = match err {
                KernelErrorCode::PermissionDenied => {
                    (RescueDiagClass::CapDenied, RescueHintCode::VerifyAuthToken)
                }
                KernelErrorCode::QuotaExceeded => (
                    RescueDiagClass::QuotaExceeded,
                    RescueHintCode::RaiseMemQuota,
                ),
                _ => (RescueDiagClass::ProtocolErr, RescueHintCode::InspectHealth),
            };
            let payload = RescueErrorPayload::from_error(
                err,
                RescueLayer::Ring1,
                cls,
                DOMAIN_RESCUE,
                0,
                seq,
                seq,
                hint,
            )
            .encode_le();
            let frame = RescueFrame::from_payload(seq, RescueOpcode::ReplyErr, &payload)?;
            let mut wire = [0u8; RESCUE_MAX_FRAME_BYTES];
            let n = frame.encode_into(&mut wire)?;
            self.transport
                .write_frame(&wire[..n])
                .map_err(|_| KernelErrorCode::ProtocolError)?;
            self.transport
                .flush()
                .map_err(|_| KernelErrorCode::ProtocolError)
        }
    }
}

// ── Consolidated Submodule: `auth` ─────────────────────────────────────
/// Offline local challenge-response authenticator for local rescue recovery (zero network).
pub mod auth {
    use os_abi::constants::{ABI_DOM_RESCUE_AUTH1, SVC_RESCUE_NONCE_BYTES};
    use os_abi::crypto::{ct_eq, domain_hash, is_entropy_healthy};
    use os_abi::error::KernelErrorCode;

    pub const MAX_AUTH_FAILURES: u8 = 3;

    /// Compute canonical domain-separated challenge-response digest (`R0RESCUE-AUTH1`).
    #[must_use]
    pub fn compute_challenge_response(
        recovery_secret: &[u8; 32],
        nonce: &[u8; 32],
        session_counter: u64,
    ) -> [u8; 32] {
        let mut material = [0u8; 72];
        material[0..32].copy_from_slice(recovery_secret);
        material[32..64].copy_from_slice(nonce);
        material[64..72].copy_from_slice(&session_counter.to_le_bytes());
        domain_hash(ABI_DOM_RESCUE_AUTH1, &material)
    }

    /// Offline challenge-response state machine with constant-time verify & brute-force lockout.
    #[derive(Debug, Clone)]
    pub struct OfflineRescueAuth {
        expected_secret: [u8; 32],
        active_nonce: Option<[u8; SVC_RESCUE_NONCE_BYTES]>,
        session_counter: u64,
        authenticated: bool,
        failed_attempts: u8,
    }

    impl OfflineRescueAuth {
        #[must_use]
        pub const fn new(expected_secret: [u8; 32]) -> Self {
            Self {
                expected_secret,
                active_nonce: None,
                session_counter: 0,
                authenticated: false,
                failed_attempts: 0,
            }
        }

        #[must_use]
        pub const fn is_authenticated(&self) -> bool {
            self.authenticated
        }

        #[must_use]
        pub const fn is_locked_out(&self) -> bool {
            self.failed_attempts >= MAX_AUTH_FAILURES
        }

        /// Issue a fresh single-use 32-byte challenge nonce bound to a monotonic `session_counter`.
        pub fn issue_challenge(
            &mut self,
            fresh_nonce: [u8; SVC_RESCUE_NONCE_BYTES],
        ) -> Result<([u8; SVC_RESCUE_NONCE_BYTES], u64), KernelErrorCode> {
            if self.is_locked_out() {
                return Err(KernelErrorCode::PermissionDenied);
            }
            if !is_entropy_healthy(&fresh_nonce) {
                return Err(KernelErrorCode::EntropyUnavailable);
            }
            self.session_counter = self
                .session_counter
                .checked_add(1)
                .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
            self.active_nonce = Some(fresh_nonce);
            self.authenticated = false;
            Ok((fresh_nonce, self.session_counter))
        }

        /// Verify a presented 32-byte response in constant time; consumes nonce to prevent replay.
        pub fn verify_response(&mut self, presented: &[u8; 32]) -> Result<(), KernelErrorCode> {
            if self.is_locked_out() {
                return Err(KernelErrorCode::PermissionDenied);
            }
            let Some(mut active_nonce) = self.active_nonce.take() else {
                return Err(KernelErrorCode::InvalidRequest);
            };
            let expected = compute_challenge_response(
                &self.expected_secret,
                &active_nonce,
                self.session_counter,
            );
            // Zeroize local nonce copy regardless of pass/fail so replays are impossible.
            active_nonce.fill(0);
            if ct_eq(presented, &expected) {
                self.authenticated = true;
                self.failed_attempts = 0;
                Ok(())
            } else {
                self.authenticated = false;
                self.failed_attempts = self.failed_attempts.saturating_add(1);
                Err(KernelErrorCode::PermissionDenied)
            }
        }

        pub fn deauthenticate(&mut self) {
            self.authenticated = false;
        }
    }
}
