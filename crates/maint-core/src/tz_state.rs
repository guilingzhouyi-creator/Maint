//! OS-agnostic outbound exit identity, GeoIP response parsing, and timezone-switch hysteresis state machine.

use serde_json::Value;
use std::collections::{HashSet, VecDeque};

/// Deduplicate a semicolon-delimited list while preserving order.
#[must_use]
pub fn dedup_semicolon_list(raw: &str) -> String {
    let mut seen: HashSet<&str> = HashSet::new();
    let mut out = Vec::new();
    for part in raw.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        if seen.insert(part) {
            out.push(part);
        }
    }
    out.join(";")
}

/// Verified outbound exit identity returned by GeoIP probes across HTTP/SOCKS5/Direct transports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitInfo {
    pub ip: String,
    pub iana: String,
    pub country_code: Option<String>,
}

/// Parse common JSON GeoIP payloads (`ipwho.is`, `ip-api.com`, `ipapi.co`, `ipinfo.io`) into [`ExitInfo`].
#[must_use]
pub fn parse_geoip_json(body: &[u8]) -> Option<ExitInfo> {
    let v: Value = serde_json::from_slice(body).ok()?;
    if let Some(st) = v.get("status").and_then(Value::as_str) {
        if st != "success" {
            return None;
        }
    }
    if v.get("success").and_then(Value::as_bool) == Some(false) {
        return None;
    }
    // INTEROP_EXTERNAL: external GeoIP providers use `query` (ip-api) or `ip` (ipwho.is/ipapi.co).
    let ip = v
        .get("query")
        .or_else(|| v.get("ip"))
        .and_then(Value::as_str)?
        .trim();
    // INTEROP_EXTERNAL: GeoIP `timezone` may be a string or `{"id": "..."}`.
    let iana = v
        .get("timezone")
        .and_then(|tz| tz.as_str().or_else(|| tz.get("id").and_then(Value::as_str)))?
        .trim();
    if ip.is_empty() || iana.is_empty() {
        return None;
    }
    // INTEROP_EXTERNAL: GeoIP country code differs across ip-api/ipwho.is/ipapi.co.
    let country_code = v
        .get("countryCode")
        .or_else(|| v.get("country_code"))
        .or_else(|| v.get("country"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_alphabetic()))
        .map(str::to_ascii_uppercase);
    Some(ExitInfo {
        ip: ip.to_owned(),
        iana: iana.to_owned(),
        country_code,
    })
}

/// Hysteresis + sliding-window circuit breaker state preventing rapid timezone/locale flapping on node switches.
#[derive(Debug, Clone)]
pub struct TzSwitchStabilizer {
    stabilize_sec: u64,
    min_confirm_hits: u32,
    flap_max_switches: u32,
    flap_window_sec: u64,
    flap_cooldown_sec: u64,
    active_iana: Option<String>,
    pending_iana: Option<String>,
    pending_since_epoch: u64,
    pending_hits: u32,
    switch_timestamps: VecDeque<u64>,
    circuit_open_until_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TzSwitchDecision {
    SameAsActive,
    Stabilizing {
        target_iana: String,
        hits: u32,
        required_hits: u32,
        remaining_sec: u64,
    },
    CircuitOpen {
        target_iana: String,
        cooldown_remaining_sec: u64,
    },
    Commit(ExitInfo),
}

impl TzSwitchStabilizer {
    #[must_use]
    pub fn new(
        stabilize_sec: u64,
        min_confirm_hits: u32,
        flap_max_switches: u32,
        flap_window_sec: u64,
        flap_cooldown_sec: u64,
    ) -> Self {
        Self {
            stabilize_sec,
            min_confirm_hits: min_confirm_hits.max(1),
            flap_max_switches: flap_max_switches.max(1),
            flap_window_sec: flap_window_sec.max(10),
            flap_cooldown_sec: flap_cooldown_sec.max(10),
            active_iana: None,
            pending_iana: None,
            pending_since_epoch: 0,
            pending_hits: 0,
            switch_timestamps: VecDeque::new(),
            circuit_open_until_epoch: 0,
        }
    }

    pub fn update_tuning(
        &mut self,
        stabilize_sec: u64,
        min_confirm_hits: u32,
        flap_max_switches: u32,
        flap_window_sec: u64,
        flap_cooldown_sec: u64,
    ) {
        self.stabilize_sec = stabilize_sec;
        self.min_confirm_hits = min_confirm_hits.max(1);
        self.flap_max_switches = flap_max_switches.max(1);
        self.flap_window_sec = flap_window_sec.max(10);
        self.flap_cooldown_sec = flap_cooldown_sec.max(10);
    }

    pub fn reset(&mut self) {
        self.active_iana = None;
        self.pending_iana = None;
        self.pending_since_epoch = 0;
        self.pending_hits = 0;
    }

    #[must_use]
    pub fn active_iana(&self) -> Option<&str> {
        self.active_iana.as_deref()
    }

    pub fn observe(&mut self, now_epoch: u64, exit: &ExitInfo) -> TzSwitchDecision {
        let target = exit.iana.trim();
        let cutoff = now_epoch.saturating_sub(self.flap_window_sec);
        while self
            .switch_timestamps
            .front()
            .is_some_and(|&ts| ts < cutoff)
        {
            self.switch_timestamps.pop_front();
        }
        if self
            .active_iana
            .as_deref()
            .is_some_and(|cur| cur.eq_ignore_ascii_case(target))
        {
            self.pending_iana = None;
            self.pending_hits = 0;
            return TzSwitchDecision::SameAsActive;
        }
        if now_epoch < self.circuit_open_until_epoch {
            self.pending_iana = None;
            self.pending_hits = 0;
            return TzSwitchDecision::CircuitOpen {
                target_iana: target.to_owned(),
                cooldown_remaining_sec: self.circuit_open_until_epoch - now_epoch,
            };
        }
        if self
            .pending_iana
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case(target))
        {
            self.pending_hits = self.pending_hits.saturating_add(1);
        } else {
            self.pending_iana = Some(target.to_owned());
            self.pending_since_epoch = now_epoch;
            self.pending_hits = 1;
        }
        let elapsed = now_epoch.saturating_sub(self.pending_since_epoch);
        if self.pending_hits < self.min_confirm_hits || elapsed < self.stabilize_sec {
            return TzSwitchDecision::Stabilizing {
                target_iana: target.to_owned(),
                hits: self.pending_hits,
                required_hits: self.min_confirm_hits,
                remaining_sec: self.stabilize_sec.saturating_sub(elapsed),
            };
        }
        if self.active_iana.is_some() {
            if self.switch_timestamps.len() >= self.flap_max_switches as usize {
                self.circuit_open_until_epoch = now_epoch.saturating_add(self.flap_cooldown_sec);
                self.pending_iana = None;
                self.pending_hits = 0;
                return TzSwitchDecision::CircuitOpen {
                    target_iana: target.to_owned(),
                    cooldown_remaining_sec: self.flap_cooldown_sec,
                };
            }
            self.switch_timestamps.push_back(now_epoch);
        }
        self.active_iana = Some(target.to_owned());
        self.pending_iana = None;
        self.pending_hits = 0;
        TzSwitchDecision::Commit(exit.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_geoip_and_stabilizer_circuit_breaker() {
        let parsed = parse_geoip_json(
            br#"{"status":"success","query":"1.2.3.4","timezone":"Asia/Tokyo","countryCode":"jp"}"#,
        );
        assert_eq!(
            parsed,
            Some(ExitInfo {
                ip: "1.2.3.4".to_owned(),
                iana: "Asia/Tokyo".to_owned(),
                country_code: Some("JP".to_owned()),
            })
        );
        assert_eq!(dedup_semicolon_list("a; b ;a;;c"), "a;b;c");

        let mut stab = TzSwitchStabilizer::new(10, 2, 2, 120, 60);
        let jp = ExitInfo {
            ip: "1.1.1.1".to_owned(),
            iana: "Asia/Tokyo".to_owned(),
            country_code: Some("JP".to_owned()),
        };
        assert!(matches!(
            stab.observe(100, &jp),
            TzSwitchDecision::Stabilizing { hits: 1, .. }
        ));
        assert_eq!(stab.observe(115, &jp), TzSwitchDecision::Commit(jp.clone()));
        assert_eq!(stab.observe(120, &jp), TzSwitchDecision::SameAsActive);
    }
}
