//! Redacted bounded Ring 2 console command-head history and ANSI control-character escaper.

use os_abi::error::KernelErrorCode;
use os_abi::fixed_ring::FixedRing;

/// Escape ASCII control / ESC sequences so Ring 2 UI rendering never suffers ANSI terminal injection.
pub fn escape_control_chars(input: &[u8], out: &mut [u8]) -> Result<usize, KernelErrorCode> {
    let mut pos = 0usize;
    for &b in input {
        if b < 0x20 || b == 0x7F {
            if pos + 4 > out.len() {
                return Err(KernelErrorCode::BufferTooSmall);
            }
            out[pos] = b'\\';
            out[pos + 1] = b'x';
            pos = os_abi::ascii_fmt::write_hex_byte_upper(out, pos + 2, b);
        } else {
            if pos >= out.len() {
                return Err(KernelErrorCode::BufferTooSmall);
            }
            out[pos] = b;
            pos += 1;
        }
    }
    Ok(pos)
}

#[derive(Debug, Clone, Copy)]
struct HistorySlot {
    head: [u8; 48],
    len: u8,
}

impl HistorySlot {
    const fn empty() -> Self {
        Self {
            head: [0u8; 48],
            len: 0,
        }
    }
}

/// Bounded redacted command-head history cleared automatically on session/catalog epoch transitions.
#[derive(Debug, Clone)]
pub struct ConsoleHistory<const N: usize = 16> {
    ring: FixedRing<HistorySlot, N>,
    bound_session_badge: u64,
    bound_catalog_epoch: u64,
}

impl<const N: usize> Default for ConsoleHistory<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ConsoleHistory<N> {
    #[inline(always)]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ring: FixedRing::new_filled(HistorySlot::empty()),
            bound_session_badge: 0,
            bound_catalog_epoch: 0,
        }
    }

    pub fn clear(&mut self) {
        self.ring.clear_scrub(HistorySlot::empty());
    }

    /// Reconcile history against active `(session_badge, catalog_epoch)` and wipe on switch.
    pub fn sync_context(&mut self, session_badge: u64, catalog_epoch: u64) -> bool {
        if self.bound_session_badge != session_badge || self.bound_catalog_epoch != catalog_epoch {
            self.clear();
            self.bound_session_badge = session_badge;
            self.bound_catalog_epoch = catalog_epoch;
            return true;
        }
        false
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.ring.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn record_redacted_head(&mut self, command_head: &str) {
        let bytes = command_head.as_bytes();
        let copy_len = bytes.len().min(48);
        let mut slot = HistorySlot::empty();
        slot.head[..copy_len].copy_from_slice(&bytes[..copy_len]);
        slot.len = copy_len as u8;
        let _ = self.ring.push_overwrite(slot);
    }

    #[must_use]
    pub fn get(&self, index: usize) -> Option<&str> {
        let slot = self.ring.get(index)?;
        let n = usize::from(slot.len).min(48);
        core::str::from_utf8(&slot.head[..n]).ok()
    }
}
