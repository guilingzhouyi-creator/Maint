//! Wire call parameter validation for [`IdlSchemaRegistry`] (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap).

use os_abi::constants::{
    IDL_CONTRACT_REQUIRES_APPROVAL, IDL_MAX_PARAMS, IDL_PARAM_HAS_BOUNDS, IDL_PARAM_REQUIRED,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlFieldValue, IdlMessageHeader, IdlOpContract, IdlWireReader};
use os_abi::native_bus::NativeCapRef;

use crate::idl_registry::IdlSchemaRegistry;

impl<const CAP: usize> IdlSchemaRegistry<CAP> {
    /// Pure monotonic-upgrade invariant check shared by `upgrade_contract` and bounded Kani proofs:
    /// requires strictly greater `contract_version`, never lowers `required_tier`, never relaxes
    /// `required_cap_rights`, never strips `IDL_CONTRACT_REQUIRES_APPROVAL`, never widens
    /// `effect_mask` bits, and preserves wire `prim_type` on existing `field_id` parameter slots.
    pub const fn verify_upgrade_monotonic(
        old: &IdlOpContract,
        next: &IdlOpContract,
    ) -> Result<(), KernelErrorCode> {
        if next.contract_version <= old.contract_version {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        if next.required_tier < old.required_tier
            || (next.effect_mask.0 & !old.effect_mask.0) != 0
            || (old.required_cap_rights & !next.required_cap_rights) != 0
            || ((old.contract_flags & IDL_CONTRACT_REQUIRES_APPROVAL) != 0
                && (next.contract_flags & IDL_CONTRACT_REQUIRES_APPROVAL) == 0)
        {
            return Err(KernelErrorCode::PolicyDowngradeDenied);
        }
        let old_n = old.param_count as usize;
        let next_n = next.param_count as usize;
        let mut i = 0usize;
        while i < old_n && i < IDL_MAX_PARAMS {
            let op = &old.params[i];
            let mut j = 0usize;
            while j < next_n && j < IDL_MAX_PARAMS {
                let np = &next.params[j];
                if np.field_id == op.field_id && np.prim_type as u8 != op.prim_type as u8 {
                    return Err(KernelErrorCode::InvalidField);
                }
                j += 1;
            }
            i += 1;
        }
        Ok(())
    }

    /// Validate an incoming binary IDL wire call against its registered [`IdlOpContract`]:
    /// verifies header CRC/framing, schema fingerprint, unknown/duplicate fields, types, bounds,
    /// and required params.
    pub fn validate_wire_call(
        &self,
        header: &IdlMessageHeader,
        payload: &[u8],
        handles: &[NativeCapRef],
    ) -> Result<&IdlOpContract, KernelErrorCode> {
        let contract = self
            .lookup_by_id(header.domain_id, header.operation_id)
            .ok_or(KernelErrorCode::ToolNotFound)?;
        if header.schema_fingerprint != contract.schema_fingerprint() {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        let reader = IdlWireReader::new(header, payload, handles)?;
        self.validate_reader_against_contract(reader, contract)
    }

    /// Zero-redundant-CRC payload validator for already-authenticated intra-process Ring 1 requests
    /// (skips synthesizing, sealing, and re-verifying a temporary `IdlMessageHeader`).
    pub fn validate_authenticated_payload(
        &self,
        domain_id: u16,
        operation_id: u32,
        schema_fingerprint: u64,
        payload: &[u8],
    ) -> Result<&IdlOpContract, KernelErrorCode> {
        let contract = self
            .lookup_by_id(domain_id, operation_id)
            .ok_or(KernelErrorCode::ToolNotFound)?;
        if schema_fingerprint != contract.schema_fingerprint() {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        self.validate_reader_against_contract(
            IdlWireReader::from_verified_payload(payload),
            contract,
        )
    }

    fn validate_reader_against_contract<'a>(
        &self,
        mut reader: IdlWireReader<'_>,
        contract: &'a IdlOpContract,
    ) -> Result<&'a IdlOpContract, KernelErrorCode> {
        let params = contract.active_params();
        let mut seen_mask = 0u16;
        while let Some(field) = reader.next_field()? {
            let Some((p_idx, spec)) = params
                .iter()
                .enumerate()
                .find(|(_, p)| p.field_id == field.field_id)
            else {
                return Err(KernelErrorCode::InvalidField);
            };
            let bit = 1u16 << p_idx;
            if (seen_mask & bit) != 0 {
                return Err(KernelErrorCode::InvalidRequest);
            }
            seen_mask |= bit;
            if field.prim_type != spec.prim_type {
                return Err(KernelErrorCode::InvalidField);
            }
            if (spec.param_flags & IDL_PARAM_HAS_BOUNDS) != 0 {
                let numeric = match field.value {
                    IdlFieldValue::U64(v)
                    | IdlFieldValue::DurationSecs(v)
                    | IdlFieldValue::ByteSize(v) => Some(v),
                    _ => None,
                };
                if let Some(v) = numeric
                    && (v < spec.min_val || (spec.max_val != 0 && v > spec.max_val))
                {
                    return Err(KernelErrorCode::Overrun);
                }
            }
            if let IdlFieldValue::Utf8(s) = field.value
                && s.len() > usize::from(spec.max_inline_len)
            {
                return Err(KernelErrorCode::InvalidLength);
            }
        }
        if params.iter().enumerate().any(|(i, s)| {
            (s.param_flags & IDL_PARAM_REQUIRED) != 0 && (seen_mask & (1u16 << i)) == 0
        }) {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(contract)
    }
}
