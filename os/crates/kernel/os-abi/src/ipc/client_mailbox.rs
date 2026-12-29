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
