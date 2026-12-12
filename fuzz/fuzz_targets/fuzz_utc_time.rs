#![no_main]

use libfuzzer_sys::fuzz_target;
use maint_core::{parse_rfc3339, CivilDate, UtcTimestamp};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = parse_rfc3339(&text);
    let _ = CivilDate::parse_ymd(&text);
    if data.len() >= 8 {
        let mut secs_bytes = [0u8; 8];
        secs_bytes.copy_from_slice(&data[..8]);
        let secs = i64::from_le_bytes(secs_bytes);
        let ts = UtcTimestamp::from_secs(secs);
        let _ = ts.to_rfc3339();
        let _ = ts.civil_utc();
    }
});
