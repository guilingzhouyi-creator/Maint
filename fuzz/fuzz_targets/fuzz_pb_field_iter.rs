#![no_main]

use libfuzzer_sys::fuzz_target;
use maint_analytics::sessions_antigravity::brain::check_pb_pinned;
use maint_analytics::sessions_antigravity::protobuf_db::parse_agy_step_pb;

fuzz_target!(|data: &[u8]| {
    let _ = parse_agy_step_pb(data, true);
    let _ = check_pb_pinned(data);
});
