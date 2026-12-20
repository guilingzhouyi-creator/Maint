use super::com_helpers::{
    VariantGuard, connect_wmi_namespace, get_prop_i64, get_prop_opt_i64, init_com_security_guard,
    parse_mp_preference_exclusion_items, read_prop_bstr_vec,
};
use super::{DefenderPreferenceWmi, MmAgentStatus};
use maint_core::error::{MaintError, Result};
use windows::Win32::System::Ole::{SafeArrayCreateVector, SafeArrayPutElement};
use windows::Win32::System::Variant::{VARIANT, VT_ARRAY, VT_BSTR, VT_UI1, VT_UNKNOWN};
use windows::Win32::System::Wmi::{
    IWbemClassObject, WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY,
};
use windows::core::{BSTR, Interface, PCWSTR};

/// Read-only fallback querying `root\Microsoft\Windows\Defender::MSFT_MpPreference` for fields readable in Medium IL.
#[must_use]
pub fn query_defender_preference_wmi() -> Option<DefenderPreferenceWmi> {
    let _com = init_com_security_guard();
    let svc = connect_wmi_namespace(r"root\Microsoft\Windows\Defender").ok()?;
    let wql = BSTR::from("WQL");
    let q = BSTR::from(
        "SELECT DisableRealtimeMonitoring, EnableDevDriveProtection, ScanAvgCPULoadFactor, ExclusionPath, ExclusionProcess FROM MSFT_MpPreference",
    );
    // SAFETY: read-only Defender WMI query with bounded single-instance fetch.
    let enm = unsafe {
        svc.ExecQuery(
            &wql,
            &q,
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            None,
        )
    }
    .ok()?;
    let mut objs: [Option<IWbemClassObject>; 1] = [None];
    let mut ret = 0u32;
    // SAFETY: fetches first `MSFT_MpPreference` instance if accessible with bounded timeout.
    let ok = unsafe {
        enm.Next(crate::constants::WMI_NEXT_TIMEOUT_MS, &mut objs, &mut ret)
            .is_ok()
            && ret > 0
    };
    if !ok {
        return None;
    }
    let obj = objs[0].as_ref()?;
    let rtp_enabled = get_prop_opt_i64(obj, "DisableRealtimeMonitoring").map(|v| v == 0);
    let dev_drive_protection = get_prop_opt_i64(obj, "EnableDevDriveProtection").map(|v| v != 0);
    let scan_avg_cpu_factor =
        get_prop_opt_i64(obj, "ScanAvgCPULoadFactor").and_then(|v| u32::try_from(v.max(0)).ok());
    let exclusion_paths_count = read_prop_bstr_vec(obj, "ExclusionPath")
        .and_then(|v| parse_mp_preference_exclusion_items(&v));
    let exclusion_procs_count = read_prop_bstr_vec(obj, "ExclusionProcess")
        .and_then(|v| parse_mp_preference_exclusion_items(&v));
    Some(DefenderPreferenceWmi {
        rtp_enabled,
        dev_drive_protection,
        scan_avg_cpu_factor,
        exclusion_paths_count,
        exclusion_procs_count,
    })
}

/// Configure Windows Defender path exclusions (`Add`) and CPU scan cap (`Set`) natively via `MSFT_MpPreference` WMI.
pub fn configure_defender_exclusions_and_cpu(exclusions: &[String], cpu_factor: u8) -> Result<()> {
    let _com = init_com_security_guard();
    let svc = connect_wmi_namespace(r"root\Microsoft\Windows\Defender")?;
    let cls_name = BSTR::from("MSFT_MpPreference");
    let mut cls_opt: Option<IWbemClassObject> = None;
    // SAFETY: queries Defender `MSFT_MpPreference` class schema from open WMI namespace.
    unsafe {
        svc.GetObject(
            &cls_name,
            Default::default(),
            None,
            Some(&mut cls_opt),
            None,
        )
    }
    .map_err(|e| MaintError::Win32 {
        api: "IWbemServices::GetObject(MSFT_MpPreference)",
        code: e.code().0 as u32,
        detail: e.to_string(),
    })?;
    let cls = cls_opt.ok_or_else(|| MaintError::Win32 {
        api: "IWbemServices::GetObject(MSFT_MpPreference)",
        code: 0,
        detail: "missing MSFT_MpPreference class object".to_owned(),
    })?;

    if !exclusions.is_empty() {
        let m_add: Vec<u16> = "Add".encode_utf16().chain(std::iter::once(0)).collect();
        let mut in_sig: Option<IWbemClassObject> = None;
        // SAFETY: reads parameter signature of `MSFT_MpPreference::Add`.
        unsafe { cls.GetMethod(PCWSTR(m_add.as_ptr()), 0, &mut in_sig, std::ptr::null_mut()) }
            .map_err(|e| MaintError::Win32 {
                api: "MSFT_MpPreference::GetMethod(Add)",
                code: e.code().0 as u32,
                detail: e.to_string(),
            })?;
        if let Some(sig) = in_sig {
            // SAFETY: spawns method input instance from signature.
            let in_inst = unsafe { sig.SpawnInstance(0) }.map_err(|e| MaintError::Win32 {
                api: "MSFT_MpPreference::Add::SpawnInstance",
                code: e.code().0 as u32,
                detail: e.to_string(),
            })?;
            // SAFETY: allocates 1D SAFEARRAY of `BSTR`; wrapped immediately into `VariantGuard`.
            let psa = unsafe { SafeArrayCreateVector(VT_BSTR, 0, exclusions.len() as u32) };
            if psa.is_null() {
                return Err(MaintError::Win32 {
                    api: "SafeArrayCreateVector",
                    code: 0,
                    detail: "allocated null SAFEARRAY".to_owned(),
                });
            }
            let mut arr_var = VARIANT::default();
            // SAFETY: initialize `VARIANT` fields cleanly; `VariantGuard` destroys `psa`.
            unsafe {
                let inner = &mut *arr_var.Anonymous.Anonymous;
                inner.vt = windows::Win32::System::Variant::VARENUM(VT_ARRAY.0 | VT_BSTR.0);
                inner.Anonymous.parray = psa;
            }
            let _var_guard = VariantGuard(arr_var);
            for (idx, item) in exclusions.iter().enumerate() {
                let b = BSTR::from(item.as_str());
                let i = idx as i32;
                // SAFETY: `SafeArrayPutElement` copies the supplied BSTR string internally for `VT_BSTR`.
                unsafe { SafeArrayPutElement(psa, &i, b.as_ptr().cast()) }.map_err(|e| {
                    MaintError::Win32 {
                        api: "SafeArrayPutElement",
                        code: e.code().0 as u32,
                        detail: e.to_string(),
                    }
                })?;
            }
            let prop_excl: Vec<u16> = "ExclusionPath"
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            // SAFETY: writes `ExclusionPath` string-array VARIANT onto WMI method instance.
            unsafe { in_inst.Put(PCWSTR(prop_excl.as_ptr()), 0, &_var_guard.0, 0) }.map_err(
                |e| MaintError::Win32 {
                    api: "IWbemClassObject::Put(ExclusionPath)",
                    code: e.code().0 as u32,
                    detail: e.to_string(),
                },
            )?;
            // SAFETY: invokes `MSFT_MpPreference::Add` synchronously.
            unsafe {
                svc.ExecMethod(
                    &cls_name,
                    &BSTR::from("Add"),
                    Default::default(),
                    None,
                    &in_inst,
                    None,
                    None,
                )
            }
            .map_err(|e| MaintError::Win32 {
                api: "ExecMethod(MSFT_MpPreference::Add)",
                code: e.code().0 as u32,
                detail: e.to_string(),
            })?;
        }
    }

    let m_set: Vec<u16> = "Set".encode_utf16().chain(std::iter::once(0)).collect();
    let mut set_sig: Option<IWbemClassObject> = None;
    // SAFETY: reads parameter signature of `MSFT_MpPreference::Set`.
    unsafe {
        cls.GetMethod(
            PCWSTR(m_set.as_ptr()),
            0,
            &mut set_sig,
            std::ptr::null_mut(),
        )
    }
    .map_err(|e| MaintError::Win32 {
        api: "MSFT_MpPreference::GetMethod(Set)",
        code: e.code().0 as u32,
        detail: e.to_string(),
    })?;
    if let Some(sig) = set_sig {
        // SAFETY: spawns method input instance from signature.
        let in_inst = unsafe { sig.SpawnInstance(0) }.map_err(|e| MaintError::Win32 {
            api: "MSFT_MpPreference::Set::SpawnInstance",
            code: e.code().0 as u32,
            detail: e.to_string(),
        })?;
        let mut cpu_var = VARIANT::default();
        // SAFETY: `VT_UI1` (`u8`) scalar value without heap allocation.
        unsafe {
            let inner = &mut *cpu_var.Anonymous.Anonymous;
            inner.vt = VT_UI1;
            inner.Anonymous.bVal = maint_core::config::catalog::LIMIT_DEFENDER_CPU_PCT
                .clamp(u32::from(cpu_factor)) as u8;
        }
        let prop_cpu: Vec<u16> = "ScanAvgCPULoadFactor"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: assigns `ScanAvgCPULoadFactor` parameter cleanly.
        unsafe { in_inst.Put(PCWSTR(prop_cpu.as_ptr()), 0, &cpu_var, 0) }.map_err(|e| {
            MaintError::Win32 {
                api: "IWbemClassObject::Put(ScanAvgCPULoadFactor)",
                code: e.code().0 as u32,
                detail: e.to_string(),
            }
        })?;
        // SAFETY: invokes `MSFT_MpPreference::Set` synchronously.
        unsafe {
            svc.ExecMethod(
                &cls_name,
                &BSTR::from("Set"),
                Default::default(),
                None,
                &in_inst,
                None,
                None,
            )
        }
        .map_err(|e| MaintError::Win32 {
            api: "ExecMethod(MSFT_MpPreference::Set)",
            code: e.code().0 as u32,
            detail: e.to_string(),
        })?;
    }
    Ok(())
}

/// Query Windows Memory Management Agent state directly via `Root\Microsoft\Windows\PS_MMAgent::Get`.
#[must_use]
pub fn query_mmagent_status() -> Option<MmAgentStatus> {
    let _com = init_com_security_guard();
    let svc = connect_wmi_namespace(r"Root\Microsoft\Windows\PS_MMAgent").ok()?;
    let cls = BSTR::from("PS_MMAgent");
    let method = BSTR::from("Get");
    let mut out_params: Option<IWbemClassObject> = None;
    // SAFETY: calls parameterless read-only CIM method `PS_MMAgent::Get`.
    unsafe {
        svc.ExecMethod(
            &cls,
            &method,
            Default::default(),
            None,
            None,
            Some(&mut out_params),
            None,
        )
    }
    .ok()?;
    let out_obj = out_params?;
    let prop: Vec<u16> = "cmdletOutput"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut v = VARIANT::default();
    // SAFETY: reads `cmdletOutput` embedded CIM object from `Get` output instance.
    let get_ok = unsafe {
        out_obj
            .Get(PCWSTR(prop.as_ptr()), 0, &mut v, None, None)
            .is_ok()
    };
    if !get_ok {
        return None;
    }
    let _guard = VariantGuard(v);
    // SAFETY: checks `VT_UNKNOWN` union field cleanly and casts embedded `IWbemClassObject`.
    let inst: IWbemClassObject = unsafe {
        let inner = &*(_guard.0.Anonymous.Anonymous);
        if inner.vt != VT_UNKNOWN {
            return None;
        }
        inner.Anonymous.punkVal.as_ref()?.cast().ok()?
    };
    Some(MmAgentStatus {
        memory_compression: get_prop_i64(&inst, "MemoryCompression", 0) != 0,
        page_combining: get_prop_i64(&inst, "PageCombining", 0) != 0,
        application_launch_prefetching: get_prop_i64(&inst, "ApplicationLaunchPrefetching", 0) != 0,
        operation_api: get_prop_i64(&inst, "OperationAPI", 0) != 0,
        max_operation_api_files: get_prop_i64(&inst, "MaxOperationAPIFiles", 0).max(0) as u64,
    })
}
