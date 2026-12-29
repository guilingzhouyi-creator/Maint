/// Linux reports these two counters in KiB despite the literal kB suffix.
pub fn parse_physical_memory(text: &str) -> std::io::Result<maint_core::probes::PhysicalMemory> {
    use std::io::ErrorKind::InvalidData;
    let (mut total, mut available) = (None, None);
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let slot = match key {
            "MemTotal" => &mut total,
            "MemAvailable" => &mut available,
            _ => continue,
        };
        let mut parts = value.split_ascii_whitespace();
        let number = parts.next().ok_or(InvalidData)?;
        if slot.is_some()
            || !number.bytes().all(|c| c.is_ascii_digit())
            || parts.next() != Some("kB")
            || parts.next().is_some()
        {
            return Err(InvalidData.into());
        }
        *slot = Some(
            number
                .parse::<u64>()
                .ok()
                .and_then(|n| n.checked_mul(1024))
                .ok_or(InvalidData)?,
        );
    }
    maint_core::probes::PhysicalMemory::checked(
        total.ok_or(InvalidData)?,
        available.ok_or(InvalidData)?,
    )
}

pub fn parse_uptime_seconds(text: &str) -> std::io::Result<u64> {
    use std::io::ErrorKind::InvalidData;
    let token = text.split_ascii_whitespace().next().ok_or(InvalidData)?;
    let seconds = if let Some((whole, fraction)) = token.split_once('.') {
        if fraction.is_empty() || !fraction.bytes().all(|b| b.is_ascii_digit()) {
            return Err(InvalidData.into());
        }
        whole
    } else {
        token
    };
    if !seconds.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InvalidData.into());
    }
    seconds.parse().map_err(|_| InvalidData.into())
}
