//! Zero-syscall lock-free Ring 0 -> Ring 1/2 read-only fast status page (`KernelFastStatus`)
//! and asymmetric 4 KiB SHM memory-domain permission descriptors (`#![no_std]`, `#![forbid(unsafe_code)]`).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::constants::{KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE};

/// Authoritative Ring 1 session mode projected into Domain A `KernelFastStatus`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SessionModeKind {
    #[default]
    SelfcheckDirect = 0,
    DesktopSession = 1,
    SystemConsoleOnly = 2,
    Halting = 3,
}

impl SessionModeKind {
    #[inline(always)]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::DesktopSession,
            2 => Self::SystemConsoleOnly,
            3 => Self::Halting,
            _ => Self::SelfcheckDirect,
        }
    }
}

/// Bitmask flags for `KernelFastStatusSnapshot::session_flags` (published by Ring 1 via Domain B -> Domain A).
pub const SESSION_FLAG_DESKTOP_ALIVE: u8 = 1 << 0;
pub const SESSION_FLAG_BOTTOM_BAR_VISIBLE: u8 = 1 << 1;
pub const SESSION_FLAG_CONSOLE_FULLSCREEN: u8 = 1 << 2;
pub const SESSION_FLAG_QUICK_MENU_OPEN: u8 = 1 << 3;
pub const SESSION_FLAG_DEV_PROFILE_ACTIVE: u8 = 1 << 4;
pub const SESSION_FLAG_COMPACT_AGENT_OUTPUT: u8 = 1 << 5;

/// Immutable snapshot returned by [`KernelFastStatus::read_consistent`].
///
/// Single authoritative Domain A Ring 0 -> Ring 1/2 status & telemetry snapshot (zero CRC32C,
/// zero syscall, lock-free 128 B Seqlock).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KernelFastStatusSnapshot {
    pub policy_epoch: u64,
    pub mem_committed_pages: u64,
    pub mem_total_pages: u64,
    pub mem_free_pages: u64,
    pub ipc_switches: u64,
    pub ticks_executed: u64,
    pub async_completed: u64,
    pub attached_domains_mask: u32,
    pub snapshot_seq: u32,
    pub req_seq: u32,
    pub last_op_id: u32,
    pub active_procs: u16,
    pub active_timers: u16,
    pub devices_discovered: u16,
    pub devices_online: u16,
    pub fw_nodes_verified: u16,
    pub runnable_rt: u16,
    pub runnable_fair: u16,
    pub async_pending: u16,
    pub fb_width: u16,
    pub fb_height: u16,
    pub theme_preset_id: u16,
    pub online_cpus: u8,
    pub disks_online: u8,
    pub storage_epoch: u8,
    pub freshness: u8,
    pub provider_ready_flags: u8,
    pub locale_ready: bool,
    /// Authoritative session mode (`SessionModeKind`), flags, and scaling mirror from Ring 1.
    pub session_mode: u8,
    pub session_flags: u8,
    pub menu_hotkey_mode: u8,
    pub active_console_count: u8,
    pub focused_pid: u16,
    pub desktop_pid: u16,
    pub canvas_ratio_permille: u16,
    pub window_w_permille: u16,
    pub window_h_permille: u16,
    pub ui_scale_x100: u16,
}

impl KernelFastStatusSnapshot {
    /// All-zero initializer for `.bss` (`SHT_NOBITS`) placement; runtime uses `EMPTY` / `read_consistent`.
    pub const ZERO: Self = Self {
        policy_epoch: 0,
        mem_committed_pages: 0,
        mem_total_pages: 0,
        mem_free_pages: 0,
        ipc_switches: 0,
        ticks_executed: 0,
        async_completed: 0,
        attached_domains_mask: 0,
        snapshot_seq: 0,
        req_seq: 0,
        last_op_id: 0,
        active_procs: 0,
        active_timers: 0,
        devices_discovered: 0,
        devices_online: 0,
        fw_nodes_verified: 0,
        runnable_rt: 0,
        runnable_fair: 0,
        async_pending: 0,
        fb_width: 0,
        fb_height: 0,
        theme_preset_id: 0,
        online_cpus: 0,
        disks_online: 0,
        storage_epoch: 0,
        freshness: 0,
        provider_ready_flags: 0,
        locale_ready: false,
        session_mode: 0,
        session_flags: 0,
        menu_hotkey_mode: 0,
        active_console_count: 0,
        focused_pid: 0,
        desktop_pid: 0,
        canvas_ratio_permille: 0,
        window_w_permille: 0,
        window_h_permille: 0,
        ui_scale_x100: 0,
    };

    #[inline(always)]
    #[must_use]
    pub const fn desktop_alive(&self) -> bool {
        (self.session_flags & SESSION_FLAG_DESKTOP_ALIVE) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn bottom_bar_visible(&self) -> bool {
        (self.session_flags & SESSION_FLAG_BOTTOM_BAR_VISIBLE) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn dev_profile_active(&self) -> bool {
        (self.session_flags & SESSION_FLAG_DEV_PROFILE_ACTIVE) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn compact_agent_output(&self) -> bool {
        (self.session_flags & SESSION_FLAG_COMPACT_AGENT_OUTPUT) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn scale_metrics(&self) -> crate::display_scale::DisplayScaleMetrics {
        crate::display_scale::DisplayScaleMetrics {
            fb_width: self.fb_width,
            fb_height: self.fb_height,
            canvas_ratio_permille: self.canvas_ratio_permille,
            window_w_permille: self.window_w_permille,
            window_h_permille: self.window_h_permille,
            ui_scale_x100: self.ui_scale_x100,
        }
        .normalized()
    }

    pub const EMPTY: Self = Self {
        policy_epoch: 1,
        online_cpus: 1,
        ..Self::ZERO
    };
}

/// 128-byte (2-cache-line) atomic seqlock status & telemetry block published by Ring 0 on SHM
/// Page 0 (`Domain A`: Ring 0 RW via HHDM, Ring 1 RO, Ring 2 RO) for zero-syscall reads.
#[repr(C, align(64))]
pub struct KernelFastStatus {
    // Cache line 0 (64 B): hot status-bar counters + 6 qwords; Cache line 1 (64 B): 8 qwords.
    seq: AtomicU32,
    flags_and_counts: AtomicU32,
    procs_and_timers: AtomicU32,
    devices_packed: AtomicU32,
    words: [AtomicU64; 14],
}

const _: () = {
    assert!(core::mem::size_of::<KernelFastStatus>() == 128);
    assert!(core::mem::align_of::<KernelFastStatus>() == 64);
};

impl Default for KernelFastStatus {
    fn default() -> Self {
        Self::new()
    }
}

impl KernelFastStatus {
    #[must_use]
    pub const fn new() -> Self {
        let words = [
            AtomicU64::new(1),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
        ];
        Self {
            seq: AtomicU32::new(0),
            flags_and_counts: AtomicU32::new(0),
            procs_and_timers: AtomicU32::new(0),
            devices_packed: AtomicU32::new(0),
            words,
        }
    }

    /// Begin a single-writer seqlock update for header words (`flags`, `pt`, `dv`), returning odd seq.
    #[inline]
    pub fn begin_raw_publish(&self, flags: u32, pt: u32, dv: u32) -> u32 {
        let odd = (self.seq.load(Ordering::Relaxed) & !1u32).wrapping_add(1);
        self.seq.store(odd, Ordering::Release);
        self.flags_and_counts.store(flags, Ordering::Relaxed);
        self.procs_and_timers.store(pt, Ordering::Relaxed);
        self.devices_packed.store(dv, Ordering::Relaxed);
        odd
    }

    /// Store one raw 64-bit fast-status payload word directly (`idx < 13`, zero stack staging).
    #[inline(always)]
    pub fn store_word(&self, idx: usize, val: u64) {
        if idx < 13 {
            self.words[idx].store(val, Ordering::Relaxed);
        }
    }

    /// Finish a single-writer seqlock update, advancing `seq` to the even committed generation.
    #[inline(always)]
    pub fn finish_raw_publish(&self, odd: u32) {
        self.seq.store(odd.wrapping_add(1), Ordering::Release);
    }

    /// Ring 0 compact single-writer seqlock publication from pre-packed raw words (zero 128 B stack copy).
    #[cfg_attr(target_os = "none", cold, inline(never))]
    pub fn publish_raw_words(&self, flags: u32, pt: u32, dv: u32, q: &[u64; 13]) {
        let odd = self.begin_raw_publish(flags, pt, dv);
        let mut i = 0usize;
        while i < 13 {
            self.words[i].store(q[i], Ordering::Relaxed);
            i += 1;
        }
        self.finish_raw_publish(odd);
    }

    /// Ring 0 single-writer seqlock publication (odd while writing, even when consistent).
    pub fn publish(&self, s: &KernelFastStatusSnapshot) {
        let flags = u32::from(s.locale_ready)
            | ((u32::from(s.freshness) & 0x07) << 1)
            | ((u32::from(s.provider_ready_flags) & 0x0F) << 4)
            | (u32::from(s.online_cpus) << 8)
            | (u32::from(s.disks_online) << 16)
            | (u32::from(s.storage_epoch) << 24);
        let pt = u32::from(s.active_procs) | (u32::from(s.active_timers) << 16);
        let dv = u32::from(s.devices_discovered) | (u32::from(s.devices_online) << 16);
        let q = [
            s.policy_epoch,
            s.mem_committed_pages,
            s.mem_total_pages,
            s.mem_free_pages,
            s.ipc_switches,
            s.ticks_executed,
            u64::from(s.fw_nodes_verified)
                | (u64::from(s.runnable_rt) << 16)
                | (u64::from(s.runnable_fair) << 32)
                | (u64::from(s.async_pending) << 48),
            u64::from(s.fb_width)
                | (u64::from(s.fb_height) << 16)
                | (u64::from(s.theme_preset_id) << 32),
            u64::from(s.attached_domains_mask) | (u64::from(s.snapshot_seq) << 32),
            u64::from(s.req_seq) | (u64::from(s.last_op_id) << 32),
            s.async_completed,
            u64::from(s.session_mode)
                | (u64::from(s.session_flags) << 8)
                | (u64::from(s.menu_hotkey_mode) << 16)
                | (u64::from(s.active_console_count) << 24)
                | (u64::from(s.focused_pid) << 32)
                | (u64::from(s.desktop_pid) << 48),
            u64::from(s.canvas_ratio_permille)
                | (u64::from(s.window_w_permille) << 16)
                | (u64::from(s.window_h_permille) << 32)
                | (u64::from(s.ui_scale_x100) << 48),
        ];
        self.publish_raw_words(flags, pt, dv, &q);
    }

    /// Update only the 2 atomic session & viewport-scaling words in Domain A (0 stack staging).
    #[inline]
    pub fn publish_session_words(&self, sess_word: u64, scale_word: u64) {
        self.words[11].store(sess_word, Ordering::Relaxed);
        self.words[12].store(scale_word, Ordering::Release);
    }

    /// Current monotonic seqlock sequence (even when quiescent, odd during Ring 0 write).
    #[inline]
    #[must_use]
    pub fn sequence(&self) -> u32 {
        self.seq.load(Ordering::Acquire)
    }

    /// Zero-syscall bounded seqlock reader usable from hardware-RO Ring 1/Ring 2 pages.
    #[must_use]
    pub fn read_consistent(&self) -> Option<KernelFastStatusSnapshot> {
        for _ in 0..4 {
            let s0 = self.seq.load(Ordering::Acquire);
            if (s0 & 1) != 0 {
                core::hint::spin_loop();
                continue;
            }
            let flags = self.flags_and_counts.load(Ordering::Relaxed);
            let pt = self.procs_and_timers.load(Ordering::Relaxed);
            let dv = self.devices_packed.load(Ordering::Relaxed);
            let mut w = [0u64; 13];
            let mut i = 0usize;
            while i < 13 {
                w[i] = self.words[i].load(Ordering::Relaxed);
                i += 1;
            }
            let (sf, dt, ds, ro, sess, scale) = (w[6], w[7], w[8], w[9], w[11], w[12]);
            let snap = KernelFastStatusSnapshot {
                policy_epoch: w[0],
                mem_committed_pages: w[1],
                mem_total_pages: w[2],
                mem_free_pages: w[3],
                ipc_switches: w[4],
                ticks_executed: w[5],
                async_completed: w[10],
                attached_domains_mask: (ds & 0xFFFF_FFFF) as u32,
                snapshot_seq: (ds >> 32) as u32,
                req_seq: (ro & 0xFFFF_FFFF) as u32,
                last_op_id: (ro >> 32) as u32,
                active_procs: (pt & 0xFFFF) as u16,
                active_timers: (pt >> 16) as u16,
                devices_discovered: (dv & 0xFFFF) as u16,
                devices_online: (dv >> 16) as u16,
                fw_nodes_verified: (sf & 0xFFFF) as u16,
                runnable_rt: ((sf >> 16) & 0xFFFF) as u16,
                runnable_fair: ((sf >> 32) & 0xFFFF) as u16,
                async_pending: ((sf >> 48) & 0xFFFF) as u16,
                fb_width: (dt & 0xFFFF) as u16,
                fb_height: ((dt >> 16) & 0xFFFF) as u16,
                theme_preset_id: ((dt >> 32) & 0xFFFF) as u16,
                online_cpus: ((flags >> 8) & 0xFF) as u8,
                disks_online: ((flags >> 16) & 0xFF) as u8,
                storage_epoch: ((flags >> 24) & 0xFF) as u8,
                freshness: ((flags >> 1) & 0x07) as u8,
                provider_ready_flags: ((flags >> 4) & 0x0F) as u8,
                locale_ready: (flags & 1) != 0,
                session_mode: (sess & 0xFF) as u8,
                session_flags: ((sess >> 8) & 0xFF) as u8,
                menu_hotkey_mode: ((sess >> 16) & 0xFF) as u8,
                active_console_count: ((sess >> 24) & 0xFF) as u8,
                focused_pid: ((sess >> 32) & 0xFFFF) as u16,
                desktop_pid: ((sess >> 48) & 0xFFFF) as u16,
                canvas_ratio_permille: (scale & 0xFFFF) as u16,
                window_w_permille: ((scale >> 16) & 0xFFFF) as u16,
                window_h_permille: ((scale >> 32) & 0xFFFF) as u16,
                ui_scale_x100: ((scale >> 48) & 0xFFFF) as u16,
            };
            let s1 = self.seq.load(Ordering::Acquire);
            if s0 == s1 {
                return Some(snap);
            }
        }
        None
    }
}

/// Hardware 4 KiB page-domain descriptor for asymmetric Ring 1 / Ring 2 PTE mapping of the
/// 64 KiB `ConsoleShmPortal` control window (`0 = UNMAPPED`, `READ = RO+NX`, `READ|WRITE = RW+NX`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShmDomainPageSlice {
    pub page_offset: u8,
    pub page_count: u8,
    pub ring1_perms: u8,
    pub ring2_perms: u8,
}

const RO: u8 = KERN_PAGE_PERM_READ;
const RW: u8 = KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE;

/// SSOT asymmetric 4 KiB PTE layout covering all 16 control pages (`0..65536`) of `ConsoleShmPortal`.
pub const CONSOLE_SHM_CONTROL_DOMAINS: [ShmDomainPageSlice; 6] = [
    ShmDomainPageSlice {
        page_offset: 0,
        page_count: 1,
        ring1_perms: RO,
        ring2_perms: RO,
    },
    ShmDomainPageSlice {
        page_offset: 1,
        page_count: 1,
        ring1_perms: RW,
        ring2_perms: 0,
    },
    ShmDomainPageSlice {
        page_offset: 2,
        page_count: 1,
        ring1_perms: RO,
        ring2_perms: RO,
    },
    ShmDomainPageSlice {
        page_offset: 3,
        page_count: 1,
        ring1_perms: RW,
        ring2_perms: RW,
    },
    ShmDomainPageSlice {
        page_offset: 4,
        page_count: 1,
        ring1_perms: RO,
        ring2_perms: RW,
    },
    ShmDomainPageSlice {
        page_offset: 5,
        page_count: 11,
        ring1_perms: RW,
        ring2_perms: RO,
    },
];

const _: () = {
    let mut covered = 0usize;
    let mut i = 0usize;
    while i < CONSOLE_SHM_CONTROL_DOMAINS.len() {
        let d = CONSOLE_SHM_CONTROL_DOMAINS[i];
        assert!(d.page_offset as usize == covered);
        assert!(d.page_count > 0);
        covered += d.page_count as usize;
        i += 1;
    }
    assert!(covered == 16);
};

// ── Consolidated Submodule: `page_grant` ─────────────────────────────────────
/// Strict V2 untyped and page grant descriptors (64 B / 128 B, CRC32C sealed).
pub mod page_grant {
    use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
    use crate::constants::{
        ABI_PAGE_GRANT_MAGIC, ABI_PAGE_SHIFT_1G, ABI_PAGE_SHIFT_2M, ABI_PAGE_SHIFT_4K,
        ABI_PAGE_SHIFT_64K, ABI_UNTYPED_MAGIC, ABI_VERSION, KERN_PAGE_PERM_ALL,
        KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_WRITE,
    };
    use crate::error::KernelErrorCode;
    /// 64 B untyped memory descriptor (physical base never exposed to Ring 1).
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct UntypedDesc {
        pub magic: u32,
        pub abi_version: u16,
        pub flags: u16,
        pub cap_id: u32,
        pub generation: u32,
        pub owner_domain_id: u32,
        pub size_shift: u8,
        pub reserved0: [u8; 3],
        pub free_offset: u64,
        pub region_id: u64,
        pub revocation_epoch: u64,
        pub size_bytes: u64,
        pub untyped_crc32c: u32,
        pub reserved1: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<UntypedDesc>() == 64);
        assert!(core::mem::align_of::<UntypedDesc>() == 8);
        assert!(core::mem::offset_of!(UntypedDesc, untyped_crc32c) == 56);
    };

    impl UntypedDesc {
        #[must_use]
        pub fn to_le_bytes(&self) -> [u8; 64] {
            let mut out = [0u8; 64];
            let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
            let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
            let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
            let _ = write_bytes(&mut out, 8, &self.cap_id.to_le_bytes());
            let _ = write_bytes(&mut out, 12, &self.generation.to_le_bytes());
            let _ = write_bytes(&mut out, 16, &self.owner_domain_id.to_le_bytes());
            let _ = write_bytes(&mut out, 20, &[self.size_shift]);
            let _ = write_bytes(&mut out, 21, &self.reserved0);
            let _ = write_bytes(&mut out, 24, &self.free_offset.to_le_bytes());
            let _ = write_bytes(&mut out, 32, &self.region_id.to_le_bytes());
            let _ = write_bytes(&mut out, 40, &self.revocation_epoch.to_le_bytes());
            let _ = write_bytes(&mut out, 48, &self.size_bytes.to_le_bytes());
            let crc = crc32c_abi(&out[..56]);
            let _ = write_bytes(&mut out, 56, &crc.to_le_bytes());
            out
        }

        #[must_use]
        pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
            let mut reserved0 = [0u8; 3];
            let _ = write_bytes(&mut reserved0, 0, &buf[21..24]);
            Self {
                magic: read_u32_le(buf, 0),
                abi_version: read_u16_le(buf, 4),
                flags: read_u16_le(buf, 6),
                cap_id: read_u32_le(buf, 8),
                generation: read_u32_le(buf, 12),
                owner_domain_id: read_u32_le(buf, 16),
                size_shift: *buf.get(20).unwrap_or(&0),
                reserved0,
                free_offset: read_u64_le(buf, 24),
                region_id: read_u64_le(buf, 32),
                revocation_epoch: read_u64_le(buf, 40),
                size_bytes: read_u64_le(buf, 48),
                untyped_crc32c: read_u32_le(buf, 56),
                reserved1: read_u32_le(buf, 60),
            }
        }

        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_UNTYPED_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if self.cap_id == 0 || self.generation == 0 || self.region_id == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.reserved0.iter().any(|b| *b != 0) || self.reserved1 != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            if self.flags != 0 {
                return Err(KernelErrorCode::UnknownFlag);
            }
            if self.size_shift < ABI_PAGE_SHIFT_4K || self.size_shift > 36 {
                return Err(KernelErrorCode::InvalidField);
            }
            let expected = 1u64.checked_shl(u32::from(self.size_shift));
            if expected != Some(self.size_bytes) || self.size_bytes == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.free_offset > self.size_bytes {
                return Err(KernelErrorCode::InvalidField);
            }
            let bytes = self.to_le_bytes();
            if crc32c_abi(&bytes[..56]) != self.untyped_crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }

    /// 128 B zero-copy page grant descriptor (uses Frame capability, no raw phys address).
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PageGrantDesc {
        pub magic: u32,
        pub abi_version: u16,
        pub flags: u16,
        pub grant_id: u32,
        pub frame_cap_id: u32,
        pub frame_cap_generation: u32,
        pub owner_domain_id: u32,
        pub vaddr_or_iova: u64,
        pub page_count: u32,
        pub page_shift: u8,
        pub perms: u8,
        pub reserved0: u16,
        pub expires_tick: u64,
        pub uri_sha256_prefix: u64,
        pub memory_tier: u8,
        pub reserved1: [u8; 3],
        pub reserved2: u32,
        pub reserved3: [u8; 60],
        pub grant_crc32c: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<PageGrantDesc>() == 128);
        assert!(core::mem::align_of::<PageGrantDesc>() == 8);
        assert!(core::mem::offset_of!(PageGrantDesc, grant_crc32c) == 124);
    };

    impl PageGrantDesc {
        #[must_use]
        pub fn to_le_bytes(&self) -> [u8; 128] {
            let mut out = [0u8; 128];
            let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
            let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
            let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
            let _ = write_bytes(&mut out, 8, &self.grant_id.to_le_bytes());
            let _ = write_bytes(&mut out, 12, &self.frame_cap_id.to_le_bytes());
            let _ = write_bytes(&mut out, 16, &self.frame_cap_generation.to_le_bytes());
            let _ = write_bytes(&mut out, 20, &self.owner_domain_id.to_le_bytes());
            let _ = write_bytes(&mut out, 24, &self.vaddr_or_iova.to_le_bytes());
            let _ = write_bytes(&mut out, 32, &self.page_count.to_le_bytes());
            let _ = write_bytes(&mut out, 36, &[self.page_shift, self.perms]);
            let _ = write_bytes(&mut out, 38, &self.reserved0.to_le_bytes());
            let _ = write_bytes(&mut out, 40, &self.expires_tick.to_le_bytes());
            let _ = write_bytes(&mut out, 48, &self.uri_sha256_prefix.to_le_bytes());
            let _ = write_bytes(&mut out, 56, &[self.memory_tier]);
            let _ = write_bytes(&mut out, 57, &self.reserved1);
            let _ = write_bytes(&mut out, 60, &self.reserved2.to_le_bytes());
            let _ = write_bytes(&mut out, 64, &self.reserved3);
            let crc = crc32c_abi(&out[..124]);
            let _ = write_bytes(&mut out, 124, &crc.to_le_bytes());
            out
        }

        #[must_use]
        pub fn from_le_bytes(buf: &[u8; 128]) -> Self {
            let mut reserved1 = [0u8; 3];
            let _ = write_bytes(&mut reserved1, 0, &buf[57..60]);
            let mut reserved3 = [0u8; 60];
            let _ = write_bytes(&mut reserved3, 0, &buf[64..124]);
            Self {
                magic: read_u32_le(buf, 0),
                abi_version: read_u16_le(buf, 4),
                flags: read_u16_le(buf, 6),
                grant_id: read_u32_le(buf, 8),
                frame_cap_id: read_u32_le(buf, 12),
                frame_cap_generation: read_u32_le(buf, 16),
                owner_domain_id: read_u32_le(buf, 20),
                vaddr_or_iova: read_u64_le(buf, 24),
                page_count: read_u32_le(buf, 32),
                page_shift: *buf.get(36).unwrap_or(&0),
                perms: *buf.get(37).unwrap_or(&0),
                reserved0: read_u16_le(buf, 38),
                expires_tick: read_u64_le(buf, 40),
                uri_sha256_prefix: read_u64_le(buf, 48),
                memory_tier: *buf.get(56).unwrap_or(&0),
                reserved1,
                reserved2: read_u32_le(buf, 60),
                reserved3,
                grant_crc32c: read_u32_le(buf, 124),
            }
        }

        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_PAGE_GRANT_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if self.grant_id == 0
                || self.frame_cap_id == 0
                || self.frame_cap_generation == 0
                || self.page_count == 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.flags != 0
                || self.reserved0 != 0
                || self.reserved2 != 0
                || self.reserved1.iter().any(|b| *b != 0)
                || self.reserved3.iter().any(|b| *b != 0)
            {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            if !matches!(
                self.page_shift,
                ABI_PAGE_SHIFT_4K | ABI_PAGE_SHIFT_64K | ABI_PAGE_SHIFT_2M | ABI_PAGE_SHIFT_1G
            ) {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.perms == 0 || (self.perms & !KERN_PAGE_PERM_ALL) != 0 {
                return Err(KernelErrorCode::InvalidRights);
            }
            if (self.perms & KERN_PAGE_PERM_WRITE) != 0 && (self.perms & KERN_PAGE_PERM_EXEC) != 0 {
                return Err(KernelErrorCode::PermissionDenied);
            }
            let bytes = self.to_le_bytes();
            if crc32c_abi(&bytes[..124]) != self.grant_crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }
}
