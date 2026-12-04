#![no_main]

use libfuzzer_sys::fuzz_target;
use maint_core::redaction::redact_text;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = redact_text(&text);
});
