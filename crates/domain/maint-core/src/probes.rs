//! Portable, read-only probe identifiers and exact physical memory counters.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysicalMemory {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

impl PhysicalMemory {
    pub fn checked(total_bytes: u64, available_bytes: u64) -> std::io::Result<Self> {
        if total_bytes == 0 || available_bytes > total_bytes {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        Ok(Self {
            total_bytes,
            available_bytes,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    Memory,
    Uptime,
    LogsHealth,
    Digest,
    NetworkEnvelope,
}

impl Probe {
    pub const ALL: [Self; 5] = [
        Self::Memory,
        Self::Uptime,
        Self::LogsHealth,
        Self::Digest,
        Self::NetworkEnvelope,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Uptime => "uptime",
            Self::LogsHealth => "logs_health",
            Self::Digest => "digest",
            Self::NetworkEnvelope => "network_envelope",
        }
    }
}

#[derive(serde::Serialize)]
pub struct ProbeDescriptor {
    name: &'static str,
    unit: &'static str,
    source: &'static str,
}

impl Probe {
    pub fn descriptor(self, telemetry: bool) -> Option<ProbeDescriptor> {
        let (unit, source) = match self {
            Self::Digest | Self::LogsHealth | Self::NetworkEnvelope if !telemetry => return None,
            Self::Digest => ("snapshot", "cache"),
            Self::LogsHealth => ("bytes", "metadata"),
            Self::NetworkEnvelope => ("ms", "cache"),
            _ if !crate::platform_ports().host_telemetry.supports_probe(self) => return None,
            Self::Memory => ("bytes", "host"),
            Self::Uptime => ("seconds", "host"),
        };
        Some(ProbeDescriptor {
            name: self.name(),
            unit,
            source,
        })
    }
}

/// Bounded per-task cadence, independent of persistent digest refresh.
pub const MAX_SAMPLES: u64 = 8;
pub const INTERVAL_MS: std::ops::RangeInclusive<u64> = 50..=1000;
pub const REPLAY_FRAMES: usize = 6;
