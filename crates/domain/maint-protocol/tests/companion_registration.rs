use maint_protocol::validate_clustered_action_args;
use serde_json::json;

#[test]
fn registration_and_runtime_bounds_match_the_advertised_shape() {
    let valid =
        |action, args| validate_clustered_action_args("maint_extensions", action, &args).is_ok();
    let mut spec = json!({"id":"service","start_command":"/opt/worker","network_stack_id":"direct","isolation":{"use_job_object":false}});
    assert!(valid("upsert_companion", json!({"companion":spec})));
    let mut typo = spec.clone();
    typo["isolation"]["memory_limit"] = json!(16);
    assert!(!valid("upsert_companion", json!({"companion":typo})));
    let mut zero = spec.clone();
    zero["readiness_ports"] = json!([0]);
    assert!(!valid("upsert_companion", json!({"companion":zero})));
    spec["exe"] = json!("retired");
    assert!(!valid("upsert_companion", json!({"companion":spec})));
    assert!(!valid(
        "upsert_companion",
        json!({"companion":{"id":"worker","start_command":"missing-dependency"}})
    ));
    assert!(!valid(
        "sync_companion",
        json!({"waitSec":61,"id":"service"})
    ));
    assert!(valid(
        "sync_companion",
        json!({"waitSec":60,"id":"service"})
    ));
    assert!(!valid("stop_companion", json!({"id":false})));
    assert!(!valid("stop_companion", json!({})));
    assert!(!valid("companion_logs", json!({"lines":501})));
    assert!(!valid("list_companions", json!({"noLiveness":"yes"})));
}
