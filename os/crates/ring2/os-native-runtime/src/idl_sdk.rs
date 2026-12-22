//! Native OS IDL & capability-minimal declarative `AppManifest` (zero ambient FS/network).

use os_abi::constants::{KERN_CAP_RIGHT_READ, KERN_CAP_RIGHT_WRITE, SVC_TIER_T1_REVERSIBLE};
use os_abi::error::KernelErrorCode;

/// Single explicit capability requested by an installed native application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppCapabilityDecl {
    pub domain_id: u16,
    pub uri_prefix: String,
    pub rights_mask: u32,
    pub max_tier: u8,
}

/// Declarative zero-ambient native app manifest (zero shell/PTY, zero ambient network).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppManifest {
    pub app_id: String,
    pub version: String,
    pub requires_network_egress: bool,
    pub allow_subprocesses: bool,
    pub capabilities: Vec<AppCapabilityDecl>,
    pub declared_native_ops: Vec<u32>,
}

impl AppManifest {
    /// Fail-closed manifest verification enforcing Zero-PTY and explicit non-empty capability scopes.
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.app_id.trim().is_empty()
            || self.version.trim().is_empty()
            || self.capabilities.is_empty()
            || self.declared_native_ops.is_empty()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.allow_subprocesses {
            return Err(KernelErrorCode::PermissionDenied);
        }
        for cap in &self.capabilities {
            if cap.domain_id == 0
                || cap.uri_prefix.trim().is_empty()
                || cap.uri_prefix.contains("..")
                || cap.rights_mask == 0
            {
                return Err(KernelErrorCode::InvalidPolicy);
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn grants_uri(&self, uri: &str, required_rights: u32) -> bool {
        self.capabilities.iter().any(|c| {
            uri.starts_with(&c.uri_prefix) && (c.rights_mask & required_rights) == required_rights
        })
    }
}

/// Reference native app manifest (Photo Album): strictly scoped to `kern.storage://photos`,
/// zero network egress, zero ambient filesystem access, zero MCP dependency.
#[must_use]
pub fn photo_album_reference_manifest() -> AppManifest {
    AppManifest {
        app_id: "org.nativeos.photo_album".to_owned(),
        version: "1.0.0".to_owned(),
        requires_network_egress: false,
        allow_subprocesses: false,
        capabilities: vec![
            AppCapabilityDecl {
                domain_id: os_abi::constants::DOMAIN_STORAGE,
                uri_prefix: "kern.storage://photos/library".to_owned(),
                rights_mask: KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE,
                max_tier: SVC_TIER_T1_REVERSIBLE,
            },
            AppCapabilityDecl {
                domain_id: os_abi::constants::DOMAIN_STORAGE,
                uri_prefix: "kern.storage://photos/thumbnails".to_owned(),
                rights_mask: KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE,
                max_tier: SVC_TIER_T1_REVERSIBLE,
            },
        ],
        declared_native_ops: vec![
            os_abi::constants::OP_STORAGE_LIST,
            os_abi::constants::OP_STORAGE_OPEN,
            os_abi::constants::OP_STORAGE_READ,
            os_abi::constants::OP_STORAGE_WRITE_NEW_VERSION,
        ],
    }
}
