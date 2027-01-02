//! Lock-free 64-byte Ring 1 -> Ring 2 client control & viewport geometry mailbox
//! (`ClientControlMailbox` at `KERN_CONSOLE_SHM_CLIENT_MAILBOX_OFF` in Domain C2 Page 3).
//!
//! Enables zero-syscall delivery of exposed-damage invalidation, `Win+X` quick-menu toggles,
//! desktop config syncs, and dynamic scaled window geometry to each isolated Ring 2 client.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};

use crate::appearance_abi::{
    COMP_CAP_BAND_STAGING, ConfigProvenance, EffectiveAppearanceSnapshot, SurfaceAppearanceSpec,
};
use crate::constants::KERN_CONSOLE_SHM_CLIENT_MAILBOX_OFF;
use crate::display_abi::DirtyRect;

/// Event bits atomically OR'd into `ClientControlMailbox::pending_events`.
pub const MAILBOX_EVENT_EXPOSE_DAMAGE: u32 = 1 << 0;
pub const MAILBOX_EVENT_TOGGLE_QUICK_MENU: u32 = 1 << 1;
pub const MAILBOX_EVENT_CONFIG_SYNC: u32 = 1 << 2;
pub const MAILBOX_EVENT_FOCUS_CHANGED: u32 = 1 << 3;
pub const MAILBOX_EVENT_WINDOW_RESIZED: u32 = 1 << 4;
/// Ring 1 High-pressure advisory asking Ring 2 clients to trim/archive transient caches.
pub const MAILBOX_EVENT_MEM_TRIM: u32 = 1 << 5;
/// Ring 1 appearance / compositor capability / PolicyLocked change notification.
pub const MAILBOX_EVENT_APPEARANCE_SYNC: u32 = 1 << 6;

/// Flags packed in `ClientControlMailbox::window_flags_and_scale` low 16 bits.
pub const MAILBOX_WIN_FLAG_WINDOWED: u16 = 1 << 0;
pub const MAILBOX_WIN_FLAG_FOCUSED: u16 = 1 << 1;
pub const MAILBOX_WIN_FLAG_BAR_VISIBLE: u16 = 1 << 2;

/// Absolute Ring 1 -> Ring 2 shell state bits packed in `ClientControlMailbox::reserved[2]` low 32 bits.
pub const SHELL_STATE_QUICK_MENU_OPEN: u32 = 1 << 0;
/// Hardware cursor plane (`VirtIO-GPU` / `COMPD`) is active; Ring 2 MUST exit software cursor drawing.
pub const SHELL_STATE_HW_CURSOR_ACTIVE: u32 = 1 << 1;
/// Public system notification toast overlay is active.
pub const SHELL_STATE_TOAST_VISIBLE: u32 = 1 << 2;

/// Decoded absolute shell state mirrored in `ClientControlMailbox::reserved[2]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClientShellState {
    pub quick_menu_open: bool,
    pub hw_cursor_active: bool,
    pub toast_visible: bool,
    pub menu_state_epoch: u32,
}

impl ClientShellState {
    pub const ZERO: Self = Self {
        quick_menu_open: false,
        hw_cursor_active: false,
        toast_visible: false,
        menu_state_epoch: 0,
    };

    #[inline(always)]
    #[must_use]
    pub const fn from_raw(word: u64) -> Self {
        let flags = word as u32;
        Self {
            quick_menu_open: (flags & SHELL_STATE_QUICK_MENU_OPEN) != 0,
            hw_cursor_active: (flags & SHELL_STATE_HW_CURSOR_ACTIVE) != 0,
            toast_visible: (flags & SHELL_STATE_TOAST_VISIBLE) != 0,
            menu_state_epoch: (word >> 32) as u32,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn to_raw(self) -> u64 {
        let flags = (if self.quick_menu_open {
            SHELL_STATE_QUICK_MENU_OPEN
        } else {
            0
        }) | (if self.hw_cursor_active {
            SHELL_STATE_HW_CURSOR_ACTIVE
        } else {
            0
        }) | (if self.toast_visible {
            SHELL_STATE_TOAST_VISIBLE
        } else {
            0
        });
        (flags as u64) | ((self.menu_state_epoch as u64) << 32)
    }
}

/// Checked viewport & shell-state snapshot returned by [`ClientControlMailbox::read_viewport_stable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClientViewportChecked {
    pub snap: ClientViewportSnapshot,
    pub geom_epoch: u32,
    pub stable: bool,
    pub shell_state: ClientShellState,
}

/// Named viewport geometry & child-session snapshot read from [`ClientControlMailbox`]
/// (replaces error-prone positional tuples so `active_child_pid` can never be misread).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClientViewportSnapshot {
    pub rect: DirtyRect,
    pub win_flags: u16,
    pub ui_scale_x100: u16,
    pub active_child_pid: u16,
    pub client_pid: u16,
    pub instance_gen: u32,
}

/// 64-byte lock-free Domain C2 control mailbox (`R0:RW | R1:RW | R2:RW`, private per client).
#[repr(C, align(64))]
pub struct ClientControlMailbox {
    pending_events: AtomicU32,
    geom_epoch: AtomicU32,
    /// Packed `DirtyRect` of exposed screen region (`x | y<<16 | w<<32 | h<<48`).
    expose_rect_packed: AtomicU64,
    /// Packed `DirtyRect` of granted client viewport (`x | y<<16 | w<<32 | h<<48`).
    window_rect_packed: AtomicU64,
    /// Low 16 bits = `MAILBOX_WIN_FLAG_*`, high 16 bits = `ui_scale_x100` (`100` or `200`).
    window_flags_and_scale: AtomicU32,
    /// Active child window PID mirrored for Desktop bottom-bar task pill (`0` if none).
    active_child_pid: AtomicU32,
    /// Monotonic client instance generation stamped at spawn.
    instance_generation: AtomicU32,
    /// Client's own PID stamped at spawn.
    client_pid: AtomicU32,
    reserved: [AtomicU64; 3],
}

const _: () = {
    assert!(core::mem::size_of::<ClientControlMailbox>() == 64);
    assert!(core::mem::align_of::<ClientControlMailbox>() == 64);
    assert!(
        KERN_CONSOLE_SHM_CLIENT_MAILBOX_OFF + core::mem::size_of::<ClientControlMailbox>()
            <= 16_384
    );
};

#[inline(always)]
const fn pack_rect(r: DirtyRect) -> u64 {
    (r.x as u64) | ((r.y as u64) << 16) | ((r.width as u64) << 32) | ((r.height as u64) << 48)
}

#[inline(always)]
const fn unpack_rect(raw: u64) -> DirtyRect {
    DirtyRect {
        x: (raw & 0xFFFF) as u16,
        y: ((raw >> 16) & 0xFFFF) as u16,
        width: ((raw >> 32) & 0xFFFF) as u16,
        height: ((raw >> 48) & 0xFFFF) as u16,
    }
}

impl Default for ClientControlMailbox {
    fn default() -> Self {
        Self::new_zeroed()
    }
}

impl ClientControlMailbox {
    #[must_use]
    pub const fn new_zeroed() -> Self {
        Self {
            pending_events: AtomicU32::new(0),
            geom_epoch: AtomicU32::new(0),
            expose_rect_packed: AtomicU64::new(0),
            window_rect_packed: AtomicU64::new(0),
            window_flags_and_scale: AtomicU32::new(0),
            active_child_pid: AtomicU32::new(0),
            instance_generation: AtomicU32::new(0),
            client_pid: AtomicU32::new(0),
            reserved: [const { AtomicU64::new(0) }; 3],
        }
    }

    /// Initialize static identity and pre-packed viewport geometry at spawn time (seqlock writer).
    #[inline]
    pub fn init_viewport_raw(
        &self,
        client_pid: u16,
        instance_gen: u32,
        packed_rect: u64,
        win_flags_and_scale: u32,
    ) {
        let e = self.geom_epoch.load(Ordering::Relaxed);
        let odd = e | 1;
        self.geom_epoch.store(odd, Ordering::Relaxed);
        fence(Ordering::Release);
        self.client_pid
            .store(u32::from(client_pid), Ordering::Relaxed);
        self.instance_generation
            .store(instance_gen, Ordering::Relaxed);
        self.window_rect_packed
            .store(packed_rect, Ordering::Relaxed);
        self.window_flags_and_scale
            .store(win_flags_and_scale, Ordering::Relaxed);
        self.geom_epoch
            .store(odd.wrapping_add(1), Ordering::Release);
    }

    /// Initialize static identity and initial viewport geometry at spawn time (seqlock writer).
    pub fn init_viewport(
        &self,
        client_pid: u16,
        instance_gen: u32,
        win_rect: DirtyRect,
        win_flags: u16,
        ui_scale_x100: u16,
    ) {
        self.init_viewport_raw(
            client_pid,
            instance_gen,
            pack_rect(win_rect),
            u32::from(win_flags) | (u32::from(ui_scale_x100) << 16),
        );
    }

    /// Ring 1 updates viewport/focus/bar flags and optional active child window PID (seqlock writer).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn update_window_state(
        &self,
        win_rect: DirtyRect,
        win_flags: u16,
        ui_scale_x100: u16,
        active_child_pid: u16,
    ) {
        let e = self.geom_epoch.load(Ordering::Relaxed);
        let odd = e | 1;
        self.geom_epoch.store(odd, Ordering::Relaxed);
        fence(Ordering::Release);
        self.window_rect_packed
            .store(pack_rect(win_rect), Ordering::Relaxed);
        self.window_flags_and_scale.store(
            u32::from(win_flags) | (u32::from(ui_scale_x100) << 16),
            Ordering::Relaxed,
        );
        self.active_child_pid
            .store(u32::from(active_child_pid), Ordering::Relaxed);
        self.geom_epoch
            .store(odd.wrapping_add(1), Ordering::Release);
    }

    /// Ring 1 posts an event bitmask and optional exposed damage rect (unioned with any pending).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn post_event(&self, event_bits: u32, expose: Option<DirtyRect>) {
        if let Some(r) = expose
            && !r.is_empty()
        {
            let prev = unpack_rect(self.expose_rect_packed.load(Ordering::Acquire));
            let merged = prev.union(r);
            self.expose_rect_packed
                .store(pack_rect(merged), Ordering::Release);
        }
        self.pending_events.fetch_or(event_bits, Ordering::Release);
    }

    /// Ring 2 atomically drains pending control events & exposed damage rect (zero syscalls).
    #[must_use]
    pub fn consume_events(&self) -> (u32, DirtyRect) {
        let bits = self.pending_events.swap(0, Ordering::AcqRel);
        if bits == 0 {
            return (0, DirtyRect::default());
        }
        let rect = if (bits & MAILBOX_EVENT_EXPOSE_DAMAGE) != 0 {
            unpack_rect(self.expose_rect_packed.swap(0, Ordering::AcqRel))
        } else {
            DirtyRect::default()
        };
        (bits, rect)
    }

    /// Ring 2 tear-free bounded seqlock read returning snapshot and even `geom_epoch`.
    /// Returns `None` if writer remained active across 8 bounded retries.
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub fn read_viewport_checked(&self) -> Option<(ClientViewportSnapshot, u32)> {
        let mut attempt = 0u32;
        while attempt < 8 {
            let e1 = self.geom_epoch.load(Ordering::Acquire);
            if (e1 & 1) != 0 {
                attempt += 1;
                core::hint::spin_loop();
                continue;
            }
            let rect = unpack_rect(self.window_rect_packed.load(Ordering::Relaxed));
            let fs = self.window_flags_and_scale.load(Ordering::Relaxed);
            let active_child_pid = self.active_child_pid.load(Ordering::Relaxed) as u16;
            let client_pid = self.client_pid.load(Ordering::Relaxed) as u16;
            let instance_gen = self.instance_generation.load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            let e2 = self.geom_epoch.load(Ordering::Relaxed);
            if e1 == e2 {
                return Some((
                    ClientViewportSnapshot {
                        rect,
                        win_flags: (fs & 0xFFFF) as u16,
                        ui_scale_x100: (fs >> 16) as u16,
                        active_child_pid,
                        client_pid,
                        instance_gen,
                    },
                    e1,
                ));
            }
            attempt += 1;
        }
        None
    }

    /// Ring 2 tear-free seqlock read returning the latest consistent snapshot, or `fallback`
    /// (last-known-good) on sustained write contention so callers never observe spurious zeros.
    #[must_use]
    pub fn read_viewport_or(&self, fallback: ClientViewportSnapshot) -> ClientViewportSnapshot {
        self.read_viewport_checked()
            .map_or(fallback, |(snap, _)| snap)
    }

    /// Ring 2 tear-free seqlock read returning snapshot, even `geom_epoch`, stability flag, and
    /// absolute shell state (`reserved[2]`), preserving LKG `(fallback, fallback_epoch)` on contention.
    #[inline]
    #[must_use]
    pub fn read_viewport_stable(
        &self,
        fallback: ClientViewportSnapshot,
        fallback_epoch: u32,
    ) -> ClientViewportChecked {
        let shell_state = self.read_shell_state();
        let (snap, geom_epoch, stable) = match self.read_viewport_checked() {
            Some((s, ep)) => (s, ep, true),
            None => (fallback, fallback_epoch, false),
        };
        ClientViewportChecked {
            snap,
            geom_epoch,
            stable,
            shell_state,
        }
    }

    /// Ring 1 atomically publishes absolute shell state (`SHELL_STATE_*` + `menu_state_epoch`).
    #[inline]
    pub fn publish_shell_state(&self, flags: u32, menu_state_epoch: u32) {
        let word = u64::from(flags) | (u64::from(menu_state_epoch) << 32);
        self.reserved[2].store(word, Ordering::Release);
    }

    /// Ring 2 lock-free raw load of the absolute shell state word (`reserved[2]`).
    #[inline(always)]
    #[must_use]
    pub fn read_shell_state_raw(&self) -> u64 {
        self.reserved[2].load(Ordering::Acquire)
    }

    /// Ring 2 lock-free read of the absolute shell state word (`reserved[2]`).
    #[inline(always)]
    #[must_use]
    pub fn read_shell_state(&self) -> ClientShellState {
        ClientShellState::from_raw(self.read_shell_state_raw())
    }

    /// Ring 2 reads current viewport geometry as a strongly typed [`ClientViewportSnapshot`]
    /// using bounded seqlock verification (prefer [`Self::read_viewport_or`] in live loops).
    #[must_use]
    pub fn read_viewport(&self) -> ClientViewportSnapshot {
        self.read_viewport_or(ClientViewportSnapshot::default())
    }

    /// Ring 1 atomically publishes a pre-packed `SET1` appearance word + metadata (zero re-pack).
    #[inline(never)]
    pub fn publish_appearance_raw(
        &self,
        raw_word: u64,
        compositor_caps: u32,
        settings_epoch: u16,
        theme_preset_id: u8,
        provenance: ConfigProvenance,
    ) {
        let caps_meta = u64::from(compositor_caps)
            | (u64::from(settings_epoch) << 32)
            | (u64::from(theme_preset_id) << 48)
            | (u64::from(provenance as u8) << 56);
        let word = if raw_word == 0 {
            SurfaceAppearanceSpec::DEFAULT_MAILBOX_WORD
        } else {
            raw_word
        };
        self.reserved[1].store(caps_meta, Ordering::Relaxed);
        self.reserved[0].store(word, Ordering::Release);
    }

    /// Ring 1 atomically publishes live [`EffectiveAppearanceSnapshot`] into Domain C2 (0 syscalls).
    pub fn publish_appearance(&self, snap: EffectiveAppearanceSnapshot) {
        self.publish_appearance_raw(
            snap.spec.pack_mailbox_word(),
            snap.compositor_caps,
            snap.settings_epoch,
            snap.theme_preset_id,
            snap.provenance,
        );
    }

    /// Ring 2 lock-free raw `(appearance_word, caps_meta_word)` read for zero-overhead band framing.
    #[inline(always)]
    #[must_use]
    pub fn read_appearance_raw(&self) -> (u64, u64) {
        let w = self.reserved[0].load(Ordering::Acquire);
        let m = self.reserved[1].load(Ordering::Relaxed);
        (w, m)
    }

    /// Decode `(appearance_word, caps_meta_word)` into [`EffectiveAppearanceSnapshot`].
    #[must_use]
    pub const fn decode_appearance_raw(word: u64, meta: u64) -> EffectiveAppearanceSnapshot {
        if (word & (1u64 << 63)) == 0 {
            return EffectiveAppearanceSnapshot::DEFAULT_NEUTRAL;
        }
        let caps = (meta & 0xFFFF_FFFF) as u32;
        EffectiveAppearanceSnapshot {
            spec: SurfaceAppearanceSpec::unpack_mailbox_word(word),
            compositor_caps: if caps == 0 {
                COMP_CAP_BAND_STAGING
            } else {
                caps
            },
            settings_epoch: ((meta >> 32) & 0xFFFF) as u16,
            theme_preset_id: ((meta >> 48) & 0xFF) as u8,
            provenance: ConfigProvenance::from_u8(((meta >> 56) & 0xFF) as u8),
        }
    }

    /// Ring 2 lock-free read of the current [`EffectiveAppearanceSnapshot`] from Domain C2.
    #[must_use]
    pub fn read_appearance(&self) -> EffectiveAppearanceSnapshot {
        let (w, m) = self.read_appearance_raw();
        Self::decode_appearance_raw(w, m)
    }
}

// ── Consolidated Submodule: `upcall_abi` ─────────────────────────────────────
/// Unified Ring 0 -> Ring 1 zero-copy upcall event ring ABI (`#![no_std]`,
/// `#![forbid(unsafe_code)]`, zero heap, 64 B cache-line-aligned descriptors).
///
/// Consolidates asynchronous kernel->service notifications (process exit, fault, hotplug/unplug,
/// IRQ, watchdog, memory pressure, cap revocation) into one CRC32C-sealed bounded channel.
pub mod upcall_abi {
    use crate::codec::{Crc32cHasher, crc32c_words14_seeded};
    use crate::constants::{ABI_UPCALL_EVENT_MAGIC, ABI_VERSION};
    use crate::error::KernelErrorCode;
    use crate::fixed_ring::FixedRing;

    const UPCALL_MAGIC_CRC_SEED: u32 =
        Crc32cHasher::const_seed(&ABI_UPCALL_EVENT_MAGIC.to_le_bytes());

    /// Canonical Ring 0 -> Ring 1 asynchronous upcall event kinds.
    #[repr(u16)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum KernelUpcallKind {
        #[default]
        ProcExited = 1,
        DomainFault = 2,
        DeviceHotplug = 3,
        DeviceUnplug = 4,
        IrqTriggered = 5,
        WatchdogAlert = 6,
        MemoryPressure = 7,
        CapRevoked = 8,
        SecurityViolation = 9,
        GlobalHotkey = 10,
        PointerClick = 11,
    }

    impl KernelUpcallKind {
        #[inline(always)]
        #[must_use]
        pub const fn from_u16(raw: u16) -> Option<Self> {
            match raw {
                1 => Some(Self::ProcExited),
                2 => Some(Self::DomainFault),
                3 => Some(Self::DeviceHotplug),
                4 => Some(Self::DeviceUnplug),
                5 => Some(Self::IrqTriggered),
                6 => Some(Self::WatchdogAlert),
                7 => Some(Self::MemoryPressure),
                8 => Some(Self::CapRevoked),
                9 => Some(Self::SecurityViolation),
                10 => Some(Self::GlobalHotkey),
                11 => Some(Self::PointerClick),
                _ => None,
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn bit(self) -> u16 {
            1u16 << ((self as u16) - 1)
        }
    }

    /// 64-byte cache-line-aligned CRC32C-sealed Ring 0 -> Ring 1 upcall event.
    #[repr(C, align(64))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct KernelUpcallEvent {
        pub magic: u32,
        pub abi_version: u16,
        pub kind: u16,
        pub flags: u16,
        pub severity: u16,
        pub target_domain_id: u32,
        pub source_domain_id: u32,
        pub subject_id: u32,
        pub detail_code: u32,
        pub epoch: u32,
        pub seq: u64,
        pub tick: u64,
        pub payload_word0: u64,
        pub payload_word1: u32,
        pub crc32c: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<KernelUpcallEvent>() == 64);
        assert!(core::mem::align_of::<KernelUpcallEvent>() == 64);
        assert!(core::mem::offset_of!(KernelUpcallEvent, crc32c) == 60);
    };

    impl KernelUpcallEvent {
        #[must_use]
        pub const fn empty() -> Self {
            Self {
                magic: 0,
                abi_version: 0,
                kind: 0,
                flags: 0,
                severity: 0,
                target_domain_id: 0,
                source_domain_id: 0,
                subject_id: 0,
                detail_code: 0,
                epoch: 0,
                seq: 0,
                tick: 0,
                payload_word0: 0,
                payload_word1: 0,
                crc32c: 0,
            }
        }

        #[inline(always)]
        const fn compute_crc_with_valid_magic(&self) -> u32 {
            crc32c_words14_seeded(
                UPCALL_MAGIC_CRC_SEED,
                [
                    (self.abi_version as u32) | ((self.kind as u32) << 16),
                    (self.flags as u32) | ((self.severity as u32) << 16),
                    self.target_domain_id,
                    self.source_domain_id,
                    self.subject_id,
                    self.detail_code,
                    self.epoch,
                    self.seq as u32,
                    (self.seq >> 32) as u32,
                    self.tick as u32,
                    (self.tick >> 32) as u32,
                    self.payload_word0 as u32,
                    (self.payload_word0 >> 32) as u32,
                    self.payload_word1,
                ],
            )
        }

        #[inline]
        #[must_use]
        pub const fn seal(mut self) -> Self {
            self.magic = ABI_UPCALL_EVENT_MAGIC;
            self.abi_version = ABI_VERSION;
            self.crc32c = self.compute_crc_with_valid_magic();
            self
        }

        #[cfg_attr(not(target_os = "none"), inline)]
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_UPCALL_EVENT_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if KernelUpcallKind::from_u16(self.kind).is_none() || self.target_domain_id == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.compute_crc_with_valid_magic() != self.crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }

    /// Zero-heap, power-of-two Ring 0 -> Ring 1 upcall ring with explicit overflow accounting.
    #[repr(C, align(64))]
    #[derive(Debug, Clone)]
    pub struct UpcallRing<const CAP: usize = 64> {
        next_seq: u64,
        dropped_overflow: u64,
        ring: FixedRing<KernelUpcallEvent, CAP>,
    }

    impl<const CAP: usize> Default for UpcallRing<CAP> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const CAP: usize> UpcallRing<CAP> {
        const CHECK_CAP: () = {
            assert!(CAP > 0 && CAP.is_power_of_two() && CAP <= 256);
        };

        #[must_use]
        pub const fn new() -> Self {
            let () = Self::CHECK_CAP;
            Self {
                next_seq: 1,
                dropped_overflow: 0,
                ring: FixedRing::new_filled(KernelUpcallEvent::empty()),
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn len(&self) -> usize {
            self.ring.len()
        }

        #[inline(always)]
        #[must_use]
        pub const fn is_empty(&self) -> bool {
            self.ring.is_empty()
        }

        #[inline(always)]
        #[must_use]
        pub const fn dropped_overflow(&self) -> u64 {
            self.dropped_overflow
        }

        /// Push and seal an upcall event with monotonic sequence number; fails closed on full ring.
        pub fn push(&mut self, mut ev: KernelUpcallEvent) -> Result<u64, KernelErrorCode> {
            if KernelUpcallKind::from_u16(ev.kind).is_none() || ev.target_domain_id == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.ring.is_full() {
                self.dropped_overflow = self.dropped_overflow.saturating_add(1);
                return Err(KernelErrorCode::BackpressureFull);
            }
            let seq = self.next_seq;
            self.next_seq = self
                .next_seq
                .checked_add(1)
                .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
            ev.seq = seq;
            let sealed = ev.seal();
            let _ = self.ring.push(sealed);
            Ok(seq)
        }

        /// Pop oldest upcall event unconditionally.
        #[inline]
        pub fn pop(&mut self) -> Option<KernelUpcallEvent> {
            self.ring.pop()
        }

        /// Drain up to `out.len()` events targeting `target_domain_id` matching `kind_mask`,
        /// preserving non-matching events for other Ring 1 domains in FIFO order.
        pub fn drain_for_domain(
            &mut self,
            target_domain_id: u32,
            kind_mask: u16,
            out: &mut [KernelUpcallEvent],
        ) -> usize {
            if self.ring.is_empty() || out.is_empty() {
                return 0;
            }
            let initial = self.ring.len();
            let mut drained = 0usize;
            let mut i = 0usize;
            while i < initial {
                let Some(ev) = self.ring.pop() else {
                    break;
                };
                let kind_ok = KernelUpcallKind::from_u16(ev.kind)
                    .map(|k| (kind_mask & k.bit()) != 0)
                    .unwrap_or(false);
                if ev.target_domain_id == target_domain_id && kind_ok && drained < out.len() {
                    out[drained] = ev;
                    drained += 1;
                } else {
                    let _ = self.ring.push(ev);
                }
                i += 1;
            }
            drained
        }
    }
}

// ── Consolidated Submodule: `pipe_stage_abi` ─────────────────────────────────────
/// Wire-only Plan 9 typed pipeline stage descriptors (`PipeStageSpec`, `PipeStageList`).
///
/// Lives in `os-abi` so Ring 2 `os-console` can parse `|>` pipelines into strongly-typed ABI
/// stages with ZERO dependency on Ring 1 `os-svc-bus` execution engines.
pub mod pipe_stage_abi {
    use crate::constants::{IDL_MAX_TABLE_COLS, PIPE_MAX_STAGES};
    use crate::error::KernelErrorCode;
    use crate::idl::copy_fixed_ascii;
    use crate::pipeline_abi::{PipeCmpOp, PipeStageOpKind};
    use crate::units::ByteFormatStyle;

    pub const MAX_SELECT_COLS: usize = IDL_MAX_TABLE_COLS;

    /// One strongly-typed Plan 9 pipeline stage wire descriptor (`0` heap).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum PipeStageSpec {
        Empty,
        FilterWhere {
            col: [u8; 16],
            col_len: u8,
            cmp: PipeCmpOp,
            val_text: [u8; 32],
            val_len: u8,
            val_u64: Option<u64>,
        },
        ProjectSelect {
            cols: [[u8; 16]; MAX_SELECT_COLS],
            col_lens: [u8; MAX_SELECT_COLS],
            col_count: u8,
        },
        SortBy {
            col: [u8; 16],
            col_len: u8,
            descending: bool,
        },
        LimitHead {
            max_rows: u8,
        },
        CountAgg,
        PlumbTee {
            rule_id: u32,
            event_kind: u16,
        },
        FormatUnits {
            style: ByteFormatStyle,
        },
    }

    impl PipeStageSpec {
        #[must_use]
        pub const fn op_kind(&self) -> Option<PipeStageOpKind> {
            match self {
                Self::Empty => None,
                Self::FilterWhere { .. } => Some(PipeStageOpKind::FilterWhere),
                Self::ProjectSelect { .. } => Some(PipeStageOpKind::ProjectSelect),
                Self::SortBy { .. } => Some(PipeStageOpKind::SortBy),
                Self::LimitHead { .. } => Some(PipeStageOpKind::LimitHead),
                Self::CountAgg => Some(PipeStageOpKind::CountAgg),
                Self::PlumbTee { .. } => Some(PipeStageOpKind::PlumbTee),
                Self::FormatUnits { .. } => Some(PipeStageOpKind::FormatUnits),
            }
        }

        #[must_use]
        pub const fn filter_where(
            col_name: &str,
            cmp: PipeCmpOp,
            val_str: &str,
            val_u64: Option<u64>,
        ) -> Self {
            let (col, col_len) = copy_fixed_ascii::<16>(col_name);
            let (val_text, val_len) = copy_fixed_ascii::<32>(val_str);
            Self::FilterWhere {
                col,
                col_len,
                cmp,
                val_text,
                val_len,
                val_u64,
            }
        }

        #[must_use]
        pub const fn sort_by(col_name: &str, descending: bool) -> Self {
            let (col, col_len) = copy_fixed_ascii::<16>(col_name);
            Self::SortBy {
                col,
                col_len,
                descending,
            }
        }

        #[must_use]
        pub const fn project_select(col_names: &[&str]) -> Self {
            let mut cols = [[0u8; 16]; MAX_SELECT_COLS];
            let mut col_lens = [0u8; MAX_SELECT_COLS];
            let count = if col_names.len() < MAX_SELECT_COLS {
                col_names.len()
            } else {
                MAX_SELECT_COLS
            };
            let mut i = 0usize;
            while i < count {
                let (b, l) = copy_fixed_ascii::<16>(col_names[i]);
                cols[i] = b;
                col_lens[i] = l;
                i += 1;
            }
            Self::ProjectSelect {
                cols,
                col_lens,
                col_count: count as u8,
            }
        }
    }

    /// Bounded zero-heap wire list of parsed Plan 9 pipeline stages (`<= PIPE_MAX_STAGES`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PipeStageList {
        pub stages: [PipeStageSpec; PIPE_MAX_STAGES],
        pub stage_count: u8,
    }

    impl Default for PipeStageList {
        fn default() -> Self {
            Self::new()
        }
    }

    impl PipeStageList {
        #[must_use]
        pub const fn new() -> Self {
            Self {
                stages: [PipeStageSpec::Empty; PIPE_MAX_STAGES],
                stage_count: 0,
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn stage_count(&self) -> usize {
            self.stage_count as usize
        }

        #[inline(always)]
        #[must_use]
        pub const fn is_empty(&self) -> bool {
            self.stage_count == 0
        }

        #[must_use]
        pub fn as_slice(&self) -> &[PipeStageSpec] {
            let end = usize::from(self.stage_count).min(PIPE_MAX_STAGES);
            &self.stages[..end]
        }

        pub fn push_stage(&mut self, stage: PipeStageSpec) -> Result<(), KernelErrorCode> {
            if matches!(stage, PipeStageSpec::Empty) {
                return Err(KernelErrorCode::InvalidField);
            }
            let idx = usize::from(self.stage_count);
            if idx >= PIPE_MAX_STAGES {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            self.stages[idx] = stage;
            self.stage_count += 1;
            Ok(())
        }

        /// Resolve the last `FormatUnits` presentation modifier in this pipeline (defaults to `DualIec`).
        #[must_use]
        pub const fn active_byte_format(&self) -> ByteFormatStyle {
            let mut style = ByteFormatStyle::DualIec;
            let end = if (self.stage_count as usize) < PIPE_MAX_STAGES {
                self.stage_count as usize
            } else {
                PIPE_MAX_STAGES
            };
            let mut i = 0usize;
            while i < end {
                if let PipeStageSpec::FormatUnits { style: s } = self.stages[i] {
                    style = s;
                }
                i += 1;
            }
            style
        }

        /// True iff this pipeline requests Token-compact AI-Agent output (`|> format compact` / `|> compact`).
        #[inline(always)]
        #[must_use]
        pub const fn is_compact_output(&self) -> bool {
            matches!(self.active_byte_format(), ByteFormatStyle::Compact)
        }
    }
}
