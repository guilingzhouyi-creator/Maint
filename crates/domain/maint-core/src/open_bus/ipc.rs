//! Portable byte framing and resource limits for local bus control messages.

pub const CONTROL_SCHEMA: &str = "maint.pipe.ctrl.v1";
pub const MAX_CONTROL_BYTES: usize = 32 * 1024;
pub const MAX_FILTERS: usize = super::MAX_EVENT_FILTERS;
pub const MAX_REPLAY_ITEMS: usize = 256;

#[derive(Default)]
pub struct ControlBuffer(Vec<u8>);

impl ControlBuffer {
    pub fn clear(&mut self) {
        self.0.clear();
    }

    /// Decode UTF-8 only at LF boundaries. False requires disconnect, never
    /// treating a suffix of an oversized or malformed command as a new one.
    #[must_use]
    pub fn feed(&mut self, chunk: &[u8], mut emit: impl FnMut(&str)) -> bool {
        for part in chunk.split_inclusive(|&b| b == b'\n') {
            let complete = part.ends_with(b"\n");
            let data = part.strip_suffix(b"\n").unwrap_or(part);
            if data.len() > MAX_CONTROL_BYTES - self.0.len() {
                return false;
            }
            self.0.extend_from_slice(data);
            if complete {
                let Ok(line) = std::str::from_utf8(&self.0) else {
                    return false;
                };
                let line = line.trim();
                if !line.is_empty() {
                    emit(line);
                }
                self.0.clear();
            }
        }
        true
    }
}
