//! Unified multi-phase health probe model (`Startup` / `Readiness` / `Liveness`)
//! shared across OS-agnostic logic and Win32 runtime adapters.

use crate::error::{MaintError, Result};
use crate::rules::is_valid_registry_id;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProbePhaseRole {
    Startup,
    Readiness,
    #[default]
    Liveness,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProbeTargetKind {
    ListenSocket {
        port: u16,
    },
    TcpConnect {
        host: String,
        port: u16,
        timeout_ms: u64,
    },
    ProcessAlive {
        image: String,
    },
    HttpJson {
        url: String,
        method: String,
        bearer_token_env: String,
        env_file: String,
        expected_status: u16,
        json_equals: BTreeMap<String, serde_json::Value>,
        timeout_ms: u64,
        allow_non_loopback: bool,
    },
    CommandExit {
        command: String,
        arguments: String,
        working_dir: String,
        expected_codes: Vec<i32>,
    },
}

impl crate::config::compact_de::FromJsonVal for ProbeTargetKind {
    fn from_json_val(val: serde_json::Value) -> std::result::Result<Self, String> {
        use crate::config::compact_de::{expect_obj_map, take_req_field};
        let mut map = expect_obj_map(val)?;
        let kind: String = take_req_field(&mut map, "kind")?;
        match kind.as_str() {
            "listen_socket" => Ok(Self::ListenSocket {
                port: take_req_field(&mut map, "port")?,
            }),
            "tcp_connect" => Ok(Self::TcpConnect {
                host: take_req_field(&mut map, "host")?,
                port: take_req_field(&mut map, "port")?,
                timeout_ms: take_req_field(&mut map, "timeout_ms")?,
            }),
            "process_alive" => Ok(Self::ProcessAlive {
                image: take_req_field(&mut map, "image")?,
            }),
            "http_json" => Ok(Self::HttpJson {
                url: take_req_field(&mut map, "url")?,
                method: take_req_field(&mut map, "method")?,
                bearer_token_env: take_req_field(&mut map, "bearer_token_env")?,
                env_file: take_req_field(&mut map, "env_file")?,
                expected_status: take_req_field(&mut map, "expected_status")?,
                json_equals: take_req_field(&mut map, "json_equals")?,
                timeout_ms: take_req_field(&mut map, "timeout_ms")?,
                allow_non_loopback: take_req_field(&mut map, "allow_non_loopback")?,
            }),
            "command_exit" => Ok(Self::CommandExit {
                command: take_req_field(&mut map, "command")?,
                arguments: take_req_field(&mut map, "arguments")?,
                working_dir: take_req_field(&mut map, "working_dir")?,
                expected_codes: take_req_field(&mut map, "expected_codes")?,
            }),
            other => Err(format!("unknown ProbeTargetKind `{other}`")),
        }
    }
}

impl<'de> Deserialize<'de> for ProbeTargetKind {
    fn deserialize<D: serde::de::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        crate::config::compact_de::deserialize_obj_with(deserializer, |map| {
            <Self as crate::config::compact_de::FromJsonVal>::from_json_val(
                serde_json::Value::Object(map),
            )
        })
    }
}

impl Default for ProbeTargetKind {
    fn default() -> Self {
        Self::ListenSocket { port: 0 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ProbeSpec {
    pub id: String,
    pub role: ProbePhaseRole,
    pub target: ProbeTargetKind,
    pub interval_sec: u64,
    pub unhealthy_threshold: u32,
    pub recovery_cooldown_sec: u64,
}

impl Default for ProbeSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            role: ProbePhaseRole::Liveness,
            target: ProbeTargetKind::default(),
            interval_sec: 30,
            unhealthy_threshold: 2,
            recovery_cooldown_sec: 120,
        }
    }
}

impl ProbeSpec {
    pub fn validate(&self, owner_ctx: &str) -> Result<()> {
        if !is_valid_registry_id(&self.id) {
            return Err(MaintError::InvalidConfig(format!(
                "{owner_ctx}: invalid probe id `{}`",
                self.id
            )));
        }
        match &self.target {
            ProbeTargetKind::ListenSocket { port } if *port == 0 => {
                return Err(MaintError::InvalidConfig(format!(
                    "{owner_ctx}.probes[`{}`]: port must be > 0",
                    self.id
                )));
            }
            ProbeTargetKind::TcpConnect { host, port, .. } => {
                if host.trim().is_empty() || *port == 0 {
                    return Err(MaintError::InvalidConfig(format!(
                        "{owner_ctx}.probes[`{}`]: tcp_connect requires non-empty host and port > 0",
                        self.id
                    )));
                }
            }
            ProbeTargetKind::ProcessAlive { image } if image.trim().is_empty() => {
                return Err(MaintError::InvalidConfig(format!(
                    "{owner_ctx}.probes[`{}`]: process_alive requires non-empty image",
                    self.id
                )));
            }
            ProbeTargetKind::HttpJson { url, env_file, .. } => {
                let low = url.trim().to_ascii_lowercase();
                if !(low.starts_with("http://") || low.starts_with("https://")) {
                    return Err(MaintError::InvalidConfig(format!(
                        "{owner_ctx}.probes[`{}`]: http_json url must start with http:// or https://",
                        self.id
                    )));
                }
                if env_file.contains("..") || env_file.contains(['\r', '\n', '\0']) {
                    return Err(MaintError::InvalidConfig(format!(
                        "{owner_ctx}.probes[`{}`]: unsafe env_file",
                        self.id
                    )));
                }
            }
            ProbeTargetKind::CommandExit { command, .. }
                if command.trim().is_empty()
                    || command.contains("..")
                    || command.contains(['\r', '\n', '\0']) =>
            {
                return Err(MaintError::InvalidConfig(format!(
                    "{owner_ctx}.probes[`{}`]: invalid command_exit target",
                    self.id
                )));
            }
            _ => {}
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProbeVerdict {
    pub id: String,
    pub role: ProbePhaseRole,
    pub ok: bool,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    pub elapsed_ms: u64,
}

/// Port implemented by `maint-win32` (live OS probes) and `pal::testing` (offline unit tests).
pub trait ProbeRunner {
    fn run_probe(&self, id: &str, role: ProbePhaseRole, target: &ProbeTargetKind) -> ProbeVerdict;
}

/// Evaluate startup/readiness/liveness probe pipeline without OS coupling.
#[derive(Debug, Clone, Default)]
pub struct ProbePipelineState {
    pub startup_completed: bool,
    pub consecutive_failures: BTreeMap<String, u32>,
    pub last_verdicts: BTreeMap<String, bool>,
}

impl ProbePipelineState {
    /// Record one probe verdict; returns `true` if unhealthy threshold is reached.
    pub fn record(&mut self, spec: &ProbeSpec, ok: bool) -> bool {
        self.last_verdicts.insert(spec.id.clone(), ok);
        if ok {
            self.consecutive_failures.insert(spec.id.clone(), 0);
            if spec.role == ProbePhaseRole::Startup {
                self.startup_completed = true;
            }
            false
        } else {
            let entry = self
                .consecutive_failures
                .entry(spec.id.clone())
                .or_insert(0);
            *entry = entry.saturating_add(1);
            *entry >= spec.unhealthy_threshold.max(1)
        }
    }
}
