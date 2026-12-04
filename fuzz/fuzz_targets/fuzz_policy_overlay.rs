#![no_main]

use libfuzzer_sys::fuzz_target;
use maint_core::config::merge_json_overlay;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    if let Ok(overlay) = serde_json::from_slice::<Value>(data) {
        let mut base = serde_json::json!({
            "version": "2.0",
            "system_drive": "C:"
        });
        merge_json_overlay(&mut base, overlay);
    }
});
