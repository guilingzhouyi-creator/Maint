use maint_core::canonical_tool_output_schema;
use serde_json::Value;

pub(super) fn out_schema_maintain() -> Value {
    canonical_tool_output_schema("maint_maintain")
}

pub(super) fn out_schema_zones() -> Value {
    canonical_tool_output_schema("maint_zones")
}

pub(super) fn out_schema_apply_plan() -> Value {
    canonical_tool_output_schema("maint_apply_plan")
}

pub(super) fn out_schema_rollback_plan() -> Value {
    canonical_tool_output_schema("maint_rollback_plan")
}

pub(super) fn out_schema_net_config() -> Value {
    canonical_tool_output_schema("maint_net_config")
}

pub(super) fn out_schema_inspect() -> Value {
    canonical_tool_output_schema("maint_inspect")
}

pub(super) fn out_schema_tasks() -> Value {
    canonical_tool_output_schema("maint_tasks")
}

pub(super) fn out_schema_extensions() -> Value {
    canonical_tool_output_schema("maint_extensions")
}
