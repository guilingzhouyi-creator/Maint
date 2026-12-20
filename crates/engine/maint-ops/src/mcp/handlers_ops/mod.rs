mod distill;
mod remediate;
mod sessions_provider;
mod telemetry;
mod telemetry_types;

pub(in crate::mcp) use remediate::handle_remediate_action;
pub(in crate::mcp) use telemetry::handle_maint_reports;
