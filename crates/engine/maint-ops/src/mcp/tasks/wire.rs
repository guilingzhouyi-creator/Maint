use serde::Serialize;
use serde_json::Value;
#[derive(Serialize)]
pub(super) struct TaskMeta<'a> {
    pub(super) tool: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct TaskWire<'a> {
    pub(super) task_id: &'a str,
    pub(super) status: &'a str,
    pub(super) status_message: &'a str,
    pub(super) created_at: &'a str,
    pub(super) last_updated_at: &'a str,
    pub(super) ttl: u64,
    pub(super) poll_interval: u64,
    #[serde(rename = "_meta")]
    pub(super) meta: TaskMeta<'a>,
}

#[derive(Serialize)]
pub(super) struct TaskEnvelope {
    pub(super) task: Value,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RelatedTaskRef<'a> {
    pub(super) task_id: &'a str,
}

#[derive(Serialize)]
pub(super) struct RelatedTaskMeta<'a> {
    #[serde(rename = "io.modelcontextprotocol/related-task")]
    pub(super) related_task: RelatedTaskRef<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct TasksPage {
    pub(super) tasks: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) next_cursor: Option<String>,
}
