//! Open zero-heap Ring 1 Service, Query, Handler, and T2 Action Executor port family
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero hardcoded dispatch tables).

use os_abi::constants::IDL_MSG_FLAG_PREVIEW;
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlCell, IdlColumnDesc, IdlResultTable};
use os_abi::operation_abi::{AuthenticatedPeer, ProcessRealm};

use crate::idl_registry::IdlSchemaRegistry;
use crate::route_table::RouteTable;
pub use crate::route_table::{WorkspaceDepSpec, WorkspaceManifest};

/// Compact zero-heap outcome of executing one Ring 1 service operation or T2 action.
/// Structured tables are written directly into caller-owned `&mut IdlResultTable` (zero 7.8 KB copy).
// ALLOW_REASON: `#![no_std]` zero-heap 128 B inline reply status cannot be boxed; TableWritten has 0 payload.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceDispatchOutcome {
    /// Structured zero-heap table written into the caller-supplied `out_table`.
    TableWritten,
    /// Short bounded ASCII status line (`buf[..len]`, preview/blocked/informational).
    Message { buf: [u8; 128], len: u8 },
    /// Short bounded ASCII status line with machine `REPLY_FLAG_ACTION_COMMITTED` confirmation.
    CommittedMessage { buf: [u8; 128], len: u8 },
}

impl ServiceDispatchOutcome {
    #[must_use]
    pub const fn message(text: &str) -> Self {
        Self::message_bytes(text.as_bytes())
    }

    #[must_use]
    pub const fn message_bytes(bytes: &[u8]) -> Self {
        let (buf, len) = copy_outcome_bytes(bytes);
        Self::Message { buf, len }
    }

    #[must_use]
    pub const fn committed_message_bytes(bytes: &[u8]) -> Self {
        let (buf, len) = copy_outcome_bytes(bytes);
        Self::CommittedMessage { buf, len }
    }
}

const fn copy_outcome_bytes(bytes: &[u8]) -> ([u8; 128], u8) {
    let mut buf = [0u8; 128];
    let len = if bytes.len() < buf.len() {
        bytes.len()
    } else {
        buf.len()
    };
    let mut i = 0usize;
    while i < len {
        buf[i] = bytes[i];
        i += 1;
    }
    (buf, len as u8)
}

/// Read-only context supplied to a [`QueryProviderPort`] invocation.
#[derive(Debug, Clone, Copy)]
pub struct QueryContext<'a> {
    pub operation_id: u32,
    pub peer: AuthenticatedPeer,
    pub now_tick: u64,
    pub policy_epoch: u64,
    pub wire_args: &'a [u8],
}

/// Mutable invocation context supplied to a [`ServiceHandlerPort`].
#[derive(Debug, Clone, Copy)]
pub struct HandlerContext<'a> {
    pub domain_id: u16,
    pub operation_id: u32,
    pub req_seq: u32,
    pub request_flags: u16,
    pub peer: AuthenticatedPeer,
    pub now_tick: u64,
    pub policy_epoch: u64,
    pub wire_args: &'a [u8],
}

impl HandlerContext<'_> {
    #[inline]
    #[must_use]
    pub const fn is_preview(&self) -> bool {
        (self.request_flags & IDL_MSG_FLAG_PREVIEW) != 0
    }
}

/// Verified approval permit binding supplied to a [`T2ActionExecutorPort`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovedActionBinding<'a> {
    pub approval_id: u64,
    pub session_id: u32,
    pub domain_id: u16,
    pub operation_id: u32,
    pub policy_epoch: u64,
    pub caller_realm: ProcessRealm,
    pub wire_args: &'a [u8],
}

/// Open Ring 1 domain/service self-registration port.
pub trait Ring1ServicePort {
    fn domain_id(&self) -> u16;
    fn service_name(&self) -> &'static str;
    fn register_contracts<const CAP: usize>(
        &self,
        registry: &mut IdlSchemaRegistry<CAP>,
    ) -> Result<usize, KernelErrorCode>;
}

/// Open read-only structured table query provider port.
pub trait QueryProviderPort {
    fn domain_id(&self) -> u16;
    fn query(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode>;
}

/// Open T0/T1 Ring 1 operation handler port.
pub trait ServiceHandlerPort {
    fn domain_id(&self) -> u16;
    fn handle(
        &mut self,
        ctx: &HandlerContext<'_>,
        out_table: &mut IdlResultTable,
    ) -> Result<Option<ServiceDispatchOutcome>, KernelErrorCode>;
}

/// Open post-approval T2 elevated action executor port.
pub trait T2ActionExecutorPort {
    fn domain_id(&self) -> u16;
    fn operation_id(&self) -> u32;
    fn execute_approved(
        &mut self,
        binding: &ApprovedActionBinding<'_>,
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode>;
}

/// Helper building a canonical 3-column `METRIC | VALUE | DOMAIN` table.
#[must_use]
pub fn init_kv_table(title: &str) -> IdlResultTable {
    let mut t = IdlResultTable::new(title);
    let _ = t.add_column(IdlColumnDesc::new("METRIC", 22));
    let _ = t.add_column(IdlColumnDesc::new("VALUE", 16));
    let _ = t.add_column(IdlColumnDesc::new("DOMAIN", 14));
    t
}

/// Fill a caller-owned `out` table with the capability-scoped `console.help` / `idl.list` table
/// (eliminates a 7.8 KiB by-value stack return copy on Ring 1's bounded stack).
pub fn build_scoped_idl_list_table_into<const CAP: usize>(
    registry: &IdlSchemaRegistry<CAP>,
    principal_max_tier: u8,
    held_rights_mask: u32,
    out: &mut IdlResultTable,
) {
    out.reset_with_title_bytes(b"CAPABILITY-SCOPED NATIVE IDL COMMANDS");
    let _ = out.add_column(IdlColumnDesc::new("VERB", 24));
    let _ = out.add_column(IdlColumnDesc::new("TIER", 5));
    let _ = out.add_column(IdlColumnDesc::new("DOMAIN", 7));
    let _ = out.add_column(IdlColumnDesc::new("SUMMARY", 32));
    registry.for_each_scoped(principal_max_tier, held_rights_mask, "", |c| {
        let tier = match c.required_tier {
            0 => "T0",
            1 => "T1",
            _ => "T2",
        };
        out.push_row(&[
            IdlCell::text(c.name_str()),
            IdlCell::text(tier),
            IdlCell::U64(u64::from(c.domain_id)),
            IdlCell::text(c.summary_str()),
        ])
        .is_ok()
    });
}

/// Helper building the capability-scoped `console.help` / `idl.list` table from [`IdlSchemaRegistry`].
#[must_use]
pub fn build_scoped_idl_list_table<const CAP: usize>(
    registry: &IdlSchemaRegistry<CAP>,
    principal_max_tier: u8,
    held_rights_mask: u32,
) -> IdlResultTable {
    let mut t = IdlResultTable::new("");
    build_scoped_idl_list_table_into(registry, principal_max_tier, held_rights_mask, &mut t);
    t
}

/// Zero-heap dynamic routing registry for [`QueryProviderPort`] entries (`CAP <= 64`).
#[derive(Debug, Clone)]
pub struct QueryProviderRegistry<const CAP: usize = 32>(RouteTable<CAP>);

impl<const CAP: usize> Default for QueryProviderRegistry<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> QueryProviderRegistry<CAP> {
    pub const ZERO: Self = Self(RouteTable::ZERO);

    pub fn init_zeroed(&mut self) {
        self.0.init_zeroed();
    }

    #[must_use]
    pub const fn new() -> Self {
        Self(RouteTable::new())
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.len() == 0
    }

    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.0.epoch()
    }

    pub fn register(
        &mut self,
        domain_id: u16,
        operation_id: u32,
        provider_index: usize,
    ) -> Result<usize, KernelErrorCode> {
        self.0.register(domain_id, operation_id, provider_index)
    }

    pub fn unregister_domain(&mut self, domain_id: u16) -> usize {
        self.0.unregister_domain(domain_id)
    }

    #[must_use]
    pub fn resolve(&self, domain_id: u16, operation_id: u32) -> Option<usize> {
        self.0.resolve(domain_id, operation_id)
    }

    pub fn dispatch_resolved(
        &self,
        pidx: usize,
        ctx: &QueryContext<'_>,
        providers: &[&dyn QueryProviderPort],
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        let Some(provider) = providers.get(pidx) else {
            return Err(KernelErrorCode::ToolNotFound);
        };
        provider.query(ctx, out)
    }

    pub fn dispatch(
        &self,
        domain_id: u16,
        ctx: &QueryContext<'_>,
        providers: &[&dyn QueryProviderPort],
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        let Some(pidx) = self.resolve(domain_id, ctx.operation_id) else {
            return Ok(false);
        };
        self.dispatch_resolved(pidx, ctx, providers, out)
    }
}

/// Zero-heap dynamic routing registry for [`ServiceHandlerPort`] entries (`CAP <= 64`).
/// Unknown operations strictly return `Err(KernelErrorCode::ToolNotFound)` (zero fake `"OK"`).
#[derive(Debug, Clone)]
pub struct ServiceHandlerRegistry<const CAP: usize = 32>(RouteTable<CAP>);

impl<const CAP: usize> Default for ServiceHandlerRegistry<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> ServiceHandlerRegistry<CAP> {
    pub const ZERO: Self = Self(RouteTable::ZERO);

    pub fn init_zeroed(&mut self) {
        self.0.init_zeroed();
    }

    #[must_use]
    pub const fn new() -> Self {
        Self(RouteTable::new())
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.len() == 0
    }

    pub fn register(
        &mut self,
        domain_id: u16,
        operation_id: u32,
        handler_index: usize,
    ) -> Result<usize, KernelErrorCode> {
        self.0.register(domain_id, operation_id, handler_index)
    }

    pub fn unregister_domain(&mut self, domain_id: u16) -> usize {
        self.0.unregister_domain(domain_id)
    }

    #[must_use]
    pub fn resolve(&self, domain_id: u16, operation_id: u32) -> Option<usize> {
        self.0.resolve(domain_id, operation_id)
    }

    pub fn dispatch(
        &self,
        ctx: &HandlerContext<'_>,
        handlers: &mut [&mut dyn ServiceHandlerPort],
        out_table: &mut IdlResultTable,
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
        let Some(hidx) = self.resolve(ctx.domain_id, ctx.operation_id) else {
            return Err(KernelErrorCode::ToolNotFound);
        };
        let Some(handler) = handlers.get_mut(hidx) else {
            return Err(KernelErrorCode::ToolNotFound);
        };
        handler
            .handle(ctx, out_table)?
            .ok_or(KernelErrorCode::ToolNotFound)
    }
}

/// Zero-heap dynamic routing registry for [`T2ActionExecutorPort`] entries (`CAP <= 32`).
#[derive(Debug, Clone)]
pub struct T2ActionExecutorRegistry<const CAP: usize = 16>(RouteTable<CAP>);

impl<const CAP: usize> Default for T2ActionExecutorRegistry<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> T2ActionExecutorRegistry<CAP> {
    pub const ZERO: Self = Self(RouteTable::ZERO);

    pub fn init_zeroed(&mut self) {
        self.0.init_zeroed();
    }

    #[must_use]
    pub const fn new() -> Self {
        Self(RouteTable::new())
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.len() == 0
    }

    pub fn register(
        &mut self,
        domain_id: u16,
        operation_id: u32,
        executor_index: usize,
    ) -> Result<usize, KernelErrorCode> {
        self.0.register(domain_id, operation_id, executor_index)
    }

    pub fn unregister_domain(&mut self, domain_id: u16) -> usize {
        self.0.unregister_domain(domain_id)
    }

    #[must_use]
    pub fn has_route(&self, domain_id: u16, operation_id: u32) -> bool {
        self.0.resolve(domain_id, operation_id).is_some()
    }

    pub fn dispatch(
        &self,
        binding: &ApprovedActionBinding<'_>,
        executors: &mut [&mut dyn T2ActionExecutorPort],
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
        let Some(eidx) = self.0.resolve(binding.domain_id, binding.operation_id) else {
            return Err(KernelErrorCode::ToolNotFound);
        };
        let Some(exec) = executors.get_mut(eidx) else {
            return Err(KernelErrorCode::ToolNotFound);
        };
        exec.execute_approved(binding)
    }
}
