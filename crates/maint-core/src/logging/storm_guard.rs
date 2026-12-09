use crate::arena::FastHashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

struct StormSlot {
    window_start: Instant,
    last_seen: Instant,
    suppressed: u64,
}

#[derive(Default)]
pub(super) struct LogStormGuard {
    slots: FastHashMap<String, StormSlot>,
}

impl LogStormGuard {
    pub(super) fn check(
        &mut self,
        key: String,
        window_secs: u64,
        max_slots: usize,
    ) -> (bool, Option<u64>) {
        if window_secs == 0 {
            return (true, None);
        }
        let now = Instant::now();
        let window = Duration::from_secs(window_secs);
        if let Some(slot) = self.slots.get_mut(&key) {
            slot.last_seen = now;
            if now.duration_since(slot.window_start) < window {
                slot.suppressed = slot.suppressed.saturating_add(1);
                return (false, None);
            }
            let prev = slot.suppressed;
            slot.window_start = now;
            slot.suppressed = 0;
            return (true, (prev > 0).then_some(prev));
        }
        let cap = max_slots.clamp(8, 1024);
        if self.slots.len() >= cap {
            self.slots
                .retain(|_, v| now.duration_since(v.window_start) < window);
            // LRU eviction of oldest-seen entry instead of clearing the entire active window map.
            while self.slots.len() >= cap {
                let oldest = self
                    .slots
                    .iter()
                    .min_by_key(|(_, v)| v.last_seen)
                    .map(|(k, _)| k.clone());
                let Some(victim) = oldest else {
                    break;
                };
                self.slots.remove(&victim);
            }
        }
        self.slots.insert(
            key,
            StormSlot {
                window_start: now,
                last_seen: now,
                suppressed: 0,
            },
        );
        (true, None)
    }
}

fn storm_guard() -> &'static Mutex<LogStormGuard> {
    static GUARD: OnceLock<Mutex<LogStormGuard>> = OnceLock::new();
    GUARD.get_or_init(|| Mutex::new(LogStormGuard::default()))
}

pub(super) fn check_storm_dedup(
    key: String,
    window_secs: u64,
    max_slots: usize,
) -> (bool, Option<u64>) {
    let mut guard = storm_guard().lock().unwrap_or_else(|e| e.into_inner());
    guard.check(key, window_secs, max_slots)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storm_guard_evicts_lru_without_wiping_active_slots() {
        let mut g = LogStormGuard::default();
        for i in 0..8 {
            let (allow, _) = g.check(format!("k-{i}"), 60, 8);
            assert!(allow);
        }
        // Hit k-1..k-7 again so k-0 becomes LRU victim; burst must stay suppressed after k-8 inserts.
        assert_eq!(g.check("k-7".to_owned(), 60, 8), (false, None));
        let (allow_new, _) = g.check("k-8".to_owned(), 60, 8);
        assert!(allow_new);
        assert_eq!(g.slots.len(), 8);
        assert!(!g.slots.contains_key("k-0"));
        assert!(g.slots.contains_key("k-7"));
        assert_eq!(g.check("k-7".to_owned(), 60, 8), (false, None));
    }
}
