use serde::Serialize;
#[cfg(windows)]
use serde_json::Value;

#[cfg(windows)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DohNudgeReply {
    pub(super) nudged: bool,
    pub(super) admin: bool,
    pub(super) fallback_applied: bool,
}

#[cfg(windows)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DohStatusReply {
    pub(super) supervisor_alive: bool,
    pub(super) dns_health: Value,
}

#[cfg(not(windows))]
#[derive(Serialize)]
pub(super) struct DohUnsupportedReply {
    pub(super) ok: bool,
    pub(super) supported: bool,
    pub(super) platform: &'static str,
    pub(super) reason: &'static str,
}

#[cfg(windows)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct WslPortProxyCleanupReply {
    pub(super) port: u16,
    pub(super) elevated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) clean_or_removed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) changed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) delegated_to_sys_hot_reload: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) manual_fallback: Option<&'static str>,
}
