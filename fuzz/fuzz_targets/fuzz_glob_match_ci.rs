#![no_main]

use libfuzzer_sys::fuzz_target;
use maint_core::rules::glob_match_ci;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Some((pat, hay)) = s.split_once('\0') {
            let _ = glob_match_ci(pat, hay);
        } else {
            let _ = glob_match_ci(s, "SampleFile.log");
        }
    }
});
