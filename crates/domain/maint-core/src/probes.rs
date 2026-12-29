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
}

impl Probe {
    pub const ALL: [Self; 4] = [Self::Memory, Self::Uptime, Self::LogsHealth, Self::Digest];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Uptime => "uptime",
            Self::LogsHealth => "logs_health",
            Self::Digest => "digest",
        }
    }
}
