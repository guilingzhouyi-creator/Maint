use crate::protocol::{CliOutputFormat, print_value};
use maint_core::{ExecutionContext, MaintError, NdjsonWriterSink};
use maint_ops::mcp::McpControlBackend;
use maint_protocol::{McpBackendEngine, McpToolCallErr};
use serde_json::Value;
use std::path::Path;

pub(super) fn run(
    args: &Value,
    home: &Path,
    output: &Path,
    stream: bool,
    format: Option<CliOutputFormat>,
) -> anyhow::Result<i32> {
    let mut backend = McpControlBackend::new(home, output, None, None);
    let op = maint_core::new_op_id("inventory");
    let stdout = std::io::stdout();
    let mut sink = stream.then(|| NdjsonWriterSink::new(stdout.lock(), op.clone()));
    let mut ctx = ExecutionContext::enter(
        None,
        Some(&op),
        None,
        Default::default(),
        sink.as_mut().map(|s| s as &mut dyn maint_core::StreamSink),
    );
    let result = backend.call_tool_with_ctx(&mut ctx, "maint_observe", args);
    drop(ctx);
    let (page, _) = result.map_err(|e| match e {
        McpToolCallErr::Protocol(_, message) => MaintError::InvalidConfig(message),
        McpToolCallErr::Envelope(err) => MaintError::InvalidConfig(err.message),
    })?;
    if let Some(mut sink) = sink {
        sink.flush()?;
    } else {
        print_value(&page, format.or(Some(CliOutputFormat::Jsonl)))?;
    }
    Ok(0)
}
