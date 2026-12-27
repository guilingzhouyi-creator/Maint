//! OS-agnostic reversible state-undo entries for registry values and service start modes.
//!
//! Enforces oldest-original-value-wins deduplication and strict validation before writing
//! rollback receipts, forbidding silent truncation or unknown boot/system driver mutations.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Supported Windows registry root hives for reversible state undo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryHive {
    CurrentUser,
    LocalMachine,
}

impl RegistryHive {
    #[inline]
    #[must_use]
    pub const fn as_short_str(self) -> &'static str {
        match self {
            Self::CurrentUser => "hkcu",
            Self::LocalMachine => "hklm",
        }
    }

    #[inline]
    #[must_use]
    pub const fn requires_elevation(self) -> bool {
        matches!(self, Self::LocalMachine)
    }
}

/// Snapshot of a single Windows registry value prior to mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum RegistryValueSnapshot {
    /// Subkey or value did not exist prior to mutation (undo deletes it if present).
    Absent,
    Sz(String),
    ExpandSz(String),
    Dword(u32),
    Qword(u64),
}

impl<'de> Deserialize<'de> for RegistryValueSnapshot {
    fn deserialize<D: serde::de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct DataVal(Option<String>, Option<u64>);
        impl<'de> Deserialize<'de> for DataVal {
            fn deserialize<D2: serde::de::Deserializer<'de>>(d: D2) -> Result<Self, D2::Error> {
                struct AnyVis;
                impl<'de> serde::de::Visitor<'de> for AnyVis {
                    type Value = DataVal;
                    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                        f.write_str("registry value data")
                    }
                    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                        Ok(DataVal(Some(v.to_owned()), None))
                    }
                    fn visit_string<E: serde::de::Error>(
                        self,
                        v: String,
                    ) -> Result<Self::Value, E> {
                        Ok(DataVal(Some(v), None))
                    }
                    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                        Ok(DataVal(None, Some(v)))
                    }
                    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                        Ok(DataVal(None, u64::try_from(v).ok()))
                    }
                    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                        Ok(DataVal(None, None))
                    }
                    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                        Ok(DataVal(None, None))
                    }
                }
                d.deserialize_any(AnyVis)
            }
        }
        struct Vis;
        impl<'de> serde::de::Visitor<'de> for Vis {
            type Value = RegistryValueSnapshot;
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("RegistryValueSnapshot object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut ty: Option<String> = None;
                let mut s_val: Option<String> = None;
                let mut u_val: Option<u64> = None;
                while let Some(k) = map.next_key::<String>()? {
                    match k.as_str() {
                        "type" => ty = Some(map.next_value()?),
                        "data" => {
                            let DataVal(sv, uv) = map.next_value()?;
                            if sv.is_some() {
                                s_val = sv;
                            }
                            if uv.is_some() {
                                u_val = uv;
                            }
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                match ty
                    .as_deref()
                    .ok_or_else(|| serde::de::Error::missing_field("type"))?
                {
                    "absent" => Ok(RegistryValueSnapshot::Absent),
                    "sz" => Ok(RegistryValueSnapshot::Sz(
                        s_val.ok_or_else(|| serde::de::Error::missing_field("data"))?,
                    )),
                    "expand_sz" => Ok(RegistryValueSnapshot::ExpandSz(
                        s_val.ok_or_else(|| serde::de::Error::missing_field("data"))?,
                    )),
                    "dword" => {
                        let n = u_val.ok_or_else(|| serde::de::Error::missing_field("data"))?;
                        Ok(RegistryValueSnapshot::Dword(
                            u32::try_from(n)
                                .map_err(|_| serde::de::Error::custom("dword range"))?,
                        ))
                    }
                    "qword" => Ok(RegistryValueSnapshot::Qword(
                        u_val.ok_or_else(|| serde::de::Error::missing_field("data"))?,
                    )),
                    other => Err(serde::de::Error::custom(format!(
                        "unknown RegistryValueSnapshot `{other}`"
                    ))),
                }
            }
        }
        deserializer.deserialize_map(Vis)
    }
}

/// Windows service startup mode captured before mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceStartMode {
    Auto,
    DelayedAuto,
    Demand,
    Disabled,
    /// Boot/System/unknown start types are preserved read-only and refused on write-back.
    Other(u32),
}

impl ServiceStartMode {
    #[inline]
    #[must_use]
    pub const fn is_mutable_user_mode(self) -> bool {
        matches!(
            self,
            Self::Auto | Self::DelayedAuto | Self::Demand | Self::Disabled
        )
    }
}

/// Typed, validated reversible state-undo record attached to remediation rollback receipts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StateUndoEntry {
    Registry {
        hive: RegistryHive,
        subkey: String,
        value_name: String,
        old_value: RegistryValueSnapshot,
    },
    ServiceStart {
        service_name: String,
        old_mode: ServiceStartMode,
    },
}

impl<'de> Deserialize<'de> for StateUndoEntry {
    fn deserialize<D: serde::de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Vis;
        impl<'de> serde::de::Visitor<'de> for Vis {
            type Value = StateUndoEntry;
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("StateUndoEntry object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut kind: Option<String> = None;
                let mut hive: Option<RegistryHive> = None;
                let mut subkey: Option<String> = None;
                let mut value_name: Option<String> = None;
                let mut old_value: Option<RegistryValueSnapshot> = None;
                let mut service_name: Option<String> = None;
                let mut old_mode: Option<ServiceStartMode> = None;
                while let Some(k) = map.next_key::<String>()? {
                    match k.as_str() {
                        "kind" => kind = Some(map.next_value()?),
                        "hive" => hive = Some(map.next_value()?),
                        "subkey" => subkey = Some(map.next_value()?),
                        "value_name" => value_name = Some(map.next_value()?),
                        "old_value" => old_value = Some(map.next_value()?),
                        "service_name" => service_name = Some(map.next_value()?),
                        "old_mode" => old_mode = Some(map.next_value()?),
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                match kind
                    .as_deref()
                    .ok_or_else(|| serde::de::Error::missing_field("kind"))?
                {
                    "registry" => Ok(StateUndoEntry::Registry {
                        hive: hive.ok_or_else(|| serde::de::Error::missing_field("hive"))?,
                        subkey: subkey.ok_or_else(|| serde::de::Error::missing_field("subkey"))?,
                        value_name: value_name
                            .ok_or_else(|| serde::de::Error::missing_field("value_name"))?,
                        old_value: old_value
                            .ok_or_else(|| serde::de::Error::missing_field("old_value"))?,
                    }),
                    "service_start" => Ok(StateUndoEntry::ServiceStart {
                        service_name: service_name
                            .ok_or_else(|| serde::de::Error::missing_field("service_name"))?,
                        old_mode: old_mode
                            .ok_or_else(|| serde::de::Error::missing_field("old_mode"))?,
                    }),
                    other => Err(serde::de::Error::custom(format!(
                        "unknown StateUndoEntry `{other}`"
                    ))),
                }
            }
        }
        deserializer.deserialize_map(Vis)
    }
}

/// Outcome of replaying a single [`StateUndoEntry`] idempotently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateRestoreStatus {
    /// Original state was written back.
    Restored,
    /// Target already matched the recorded original state (no mutation required).
    AlreadyRestored,
    /// Target service does not exist on this system (e.g. stripped OS build); skipped idempotently.
    AbsentSkipped,
}

fn has_forbidden_ctl(s: &str) -> bool {
    s.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
}

impl StateUndoEntry {
    /// Validate invariants before persisting or replaying this undo entry.
    pub fn validate(&self) -> Result<(), &'static str> {
        match self {
            Self::Registry {
                subkey,
                value_name,
                old_value,
                ..
            } => {
                if subkey.trim().is_empty() || has_forbidden_ctl(subkey) {
                    return Err("invalid registry subkey in state undo entry");
                }
                if value_name.trim().is_empty() || has_forbidden_ctl(value_name) {
                    return Err("invalid registry value_name in state undo entry");
                }
                if let RegistryValueSnapshot::Sz(s) | RegistryValueSnapshot::ExpandSz(s) = old_value
                    && s.bytes().any(|b| b == 0)
                {
                    return Err("registry string snapshot contains embedded NUL");
                }
                Ok(())
            }
            Self::ServiceStart {
                service_name,
                old_mode,
            } => {
                if service_name.trim().is_empty() || has_forbidden_ctl(service_name) {
                    return Err("invalid service_name in state undo entry");
                }
                if !old_mode.is_mutable_user_mode() {
                    return Err("refusing non-standard or boot/system service start mode");
                }
                Ok(())
            }
        }
    }

    /// Canonical ASCII-lowercased target key used to enforce oldest-original-value-wins deduplication.
    #[must_use]
    pub fn target_key(&self) -> (u8, String) {
        match self {
            Self::Registry {
                hive,
                subkey,
                value_name,
                ..
            } => {
                let mut key = format!(
                    "{}\\{}\\{}",
                    hive.as_short_str(),
                    subkey.trim(),
                    value_name.trim()
                );
                key.make_ascii_lowercase();
                (0, key)
            }
            Self::ServiceStart { service_name, .. } => {
                let mut key = service_name.trim().to_owned();
                key.make_ascii_lowercase();
                (1, key)
            }
        }
    }

    /// True when replaying this entry requires elevated system privileges (`HKLM` or SCM service config).
    #[inline]
    #[must_use]
    pub const fn requires_elevation(&self) -> bool {
        match self {
            Self::Registry { hive, .. } => hive.requires_elevation(),
            Self::ServiceStart { .. } => true,
        }
    }
}

/// Record `entry` into `log` only if its target has not yet been snapshotted (oldest original value wins).
///
/// Returns `Ok(true)` when appended, `Ok(false)` when an earlier snapshot for the same target is preserved.
pub fn push_oldest_wins(
    log: &mut Vec<StateUndoEntry>,
    entry: StateUndoEntry,
) -> Result<bool, &'static str> {
    entry.validate()?;
    let target = entry.target_key();
    if log.iter().any(|existing| existing.target_key() == target) {
        return Ok(false);
    }
    log.push(entry);
    Ok(true)
}
