//! Lock-free 64-byte Ring 1 -> Ring 2 client control & viewport geometry mailbox
//! (`ClientControlMailbox` at `KERN_CONSOLE_SHM_CLIENT_MAILBOX_OFF` in Domain C2 Page 3).
//!
//! Enables zero-syscall delivery of exposed-damage invalidation, `Win+X` quick-menu toggles,
//! desktop config syncs, and dynamic scaled window geometry to each isolated Ring 2 client.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::constants::KERN_CONSOLE_SHM_CLIENT_MAILBOX_OFF;
use crate::display_abi::DirtyRect;

/// Event bits atomically OR'd into `ClientControlMailbox::pending_events`.
pub const MAILBOX_EVENT_EXPOSE_DAMAGE: u32 = 1 << 0;
pub const MAILBOX_EVENT_TOGGLE_QUICK_MENU: u32 = 1 << 1;
pub const MAILBOX_EVENT_CONFIG_SYNC: u32 = 1 << 2;
pub const MAILBOX_EVENT_FOCUS_CHANGED: u32 = 1 << 3;
pub const MAILBOX_EVENT_WINDOW_RESIZED: u32 = 1 << 4;

/// Flags packed in `ClientControlMailbox::window_flags_and_scale` low 16 bits.
pub const MAILBOX_WIN_FLAG_WINDOWED: u16 = 1 << 0;
pub const MAILBOX_WIN_FLAG_FOCUSED: u16 = 1 << 1;
pub const MAILBOX_WIN_FLAG_BAR_VISIBLE: u16 = 1 << 2;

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

    /// Initialize static identity and initial viewport geometry at spawn time.
    pub fn init_viewport(
        &self,
        client_pid: u16,
        instance_gen: u32,
        win_rect: DirtyRect,
        win_flags: u16,
        ui_scale_x100: u16,
    ) {
        self.client_pid
            .store(u32::from(client_pid), Ordering::Relaxed);
        self.instance_generation
            .store(instance_gen, Ordering::Relaxed);
        self.window_rect_packed
            .store(pack_rect(win_rect), Ordering::Relaxed);
        self.window_flags_and_scale.store(
            u32::from(win_flags) | (u32::from(ui_scale_x100) << 16),
            Ordering::Relaxed,
        );
        self.geom_epoch.fetch_add(1, Ordering::Release);
    }

    /// Ring 1 updates viewport/focus/bar flags and optional active child window PID.
    pub fn update_window_state(
        &self,
        win_rect: DirtyRect,
        win_flags: u16,
        ui_scale_x100: u16,
        active_child_pid: u16,
    ) {
        self.window_rect_packed
            .store(pack_rect(win_rect), Ordering::Relaxed);
        self.window_flags_and_scale.store(
            u32::from(win_flags) | (u32::from(ui_scale_x100) << 16),
            Ordering::Relaxed,
        );
        self.active_child_pid
            .store(u32::from(active_child_pid), Ordering::Relaxed);
        self.geom_epoch.fetch_add(1, Ordering::Release);
    }

    /// Ring 1 posts an event bitmask and optional exposed damage rect (unioned with any pending).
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

    /// Ring 2 reads current viewport geometry as a strongly typed [`ClientViewportSnapshot`].
    #[must_use]
    pub fn read_viewport(&self) -> ClientViewportSnapshot {
        let _ep = self.geom_epoch.load(Ordering::Acquire);
        let rect = unpack_rect(self.window_rect_packed.load(Ordering::Relaxed));
        let fs = self.window_flags_and_scale.load(Ordering::Relaxed);
        let active_child_pid = self.active_child_pid.load(Ordering::Relaxed) as u16;
        let client_pid = self.client_pid.load(Ordering::Relaxed) as u16;
        let instance_gen = self.instance_generation.load(Ordering::Relaxed);
        ClientViewportSnapshot {
            rect,
            win_flags: (fs & 0xFFFF) as u16,
            ui_scale_x100: (fs >> 16) as u16,
            active_child_pid,
            client_pid,
            instance_gen,
        }
    }
}
