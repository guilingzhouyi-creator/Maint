//! Hardware/driver, firmware, governance/settings, and input domain IDL contract descriptors
//! split from `core_services_sys.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`, `<= 450` lines).

use os_abi::constants::{
    DOMAIN_DEVMGR, DOMAIN_FIRMWARE, DOMAIN_GOV, DOMAIN_INPUT, IDL_EFFECT_WRITE_EPHEMERAL,
    IDL_PARAM_HAS_BOUNDS, IDL_PARAM_REQUIRED, OP_DEVMGR_BIND, OP_DEVMGR_DEV_INSPECT,
    OP_DEVMGR_DRV_LIST, OP_DEVMGR_PROBE, OP_DEVMGR_QUARANTINE, OP_DEVMGR_TREE,
    OP_FW_TELEMETRY_READ, OP_GOV_APPROVAL_DECIDE, OP_GOV_APPROVAL_LIST, OP_GOV_AUDIT_TAIL,
    OP_GOV_DIAG_LOG, OP_GOV_INSPECT, OP_GOV_NOTIFY_DISMISS, OP_GOV_NOTIFY_LIST,
    OP_GOV_SETTINGS_APPEARANCE, OP_GOV_SETTINGS_GET, OP_GOV_SETTINGS_RESET, OP_GOV_SETTINGS_SET,
    OP_GOV_SETTINGS_UX, OP_INPUT_DEVICE_STAT,
};
use os_abi::idl::IdlPrimitiveType as T;
use os_abi::native_bus::NativeOpKind;

use crate::core_services::{CoreDomainDescriptor, ro};
use crate::core_services_sys::{F_PERSIST_T1, F_SESS_T1, ParamDef, param_spec, t1};

const BND: u8 = IDL_PARAM_HAS_BOUNDS;
const REQ: u8 = IDL_PARAM_REQUIRED;

const P_DEV_LIST: &[ParamDef] = &[
    param_spec(1, "bus", T::BoundedUtf8, 0, 0, 16),
    param_spec(2, "bound", T::Bool, 0, 0, 1),
];
const P_DEV_TREE: &[ParamDef] = &[param_spec(1, "bus", T::BoundedUtf8, 0, 0, 16)];
const P_UID_REQ: &[ParamDef] = &[param_spec(1, "uid", T::U32, REQ | BND, 1, u32::MAX as u64)];
const P_DRV_LIST: &[ParamDef] = &[param_spec(1, "cluster", T::BoundedUtf8, 0, 0, 16)];
const P_FW_LIST: &[ParamDef] = &[param_spec(1, "sig", T::BoundedUtf8, 0, 0, 8)];
const P_GOV_INSPECT: &[ParamDef] = &[param_spec(1, "section", T::BoundedUtf8, 0, 0, 16)];
const P_AUDIT_TAIL: &[ParamDef] = &[param_spec(1, "limit", T::U16, BND, 1, 16)];
const P_PERSIST_OPT: &[ParamDef] = &[param_spec(1, "persist", T::Bool, 0, 0, 1)];
const P_APPROVAL_DECIDE: &[ParamDef] = &[
    param_spec(1, "id", T::U64, REQ | BND, 1, u64::MAX),
    param_spec(2, "decision", T::BoundedUtf8, REQ, 0, 12),
];
const P_NOTIFY_DISMISS: &[ParamDef] = &[param_spec(1, "id", T::U64, BND, 0, u32::MAX as u64)];
const P_DIAG_LOG: &[ParamDef] = &[
    param_spec(1, "level", T::BoundedUtf8, 0, 0, 12),
    param_spec(2, "ring", T::BoundedUtf8, 0, 0, 8),
    param_spec(3, "source", T::BoundedUtf8, 0, 0, 12),
];
const P_SETTINGS_SET: &[ParamDef] = &[
    param_spec(1, "theme", T::BoundedUtf8, 0, 0, 16),
    param_spec(2, "hotkey", T::BoundedUtf8, 0, 0, 16),
    param_spec(3, "profile", T::BoundedUtf8, 0, 0, 8),
    param_spec(4, "canvas-ratio", T::U16, BND, 500, 1000),
    param_spec(5, "compact", T::BoundedUtf8, 0, 0, 8),
    param_spec(6, "persist", T::Bool, 0, 0, 1),
];
const P_SETTINGS_APPEARANCE: &[ParamDef] = &[
    param_spec(1, "opacity", T::U16, BND, 500, 1000),
    param_spec(2, "material", T::BoundedUtf8, 0, 0, 16),
    param_spec(3, "blur", T::U8, BND, 0, 4),
    param_spec(4, "corner-radius", T::U8, BND, 0, 12),
    param_spec(5, "cursor", T::BoundedUtf8, 0, 0, 16),
    param_spec(6, "persist", T::Bool, 0, 0, 1),
];
const P_SETTINGS_UX: &[ParamDef] = &[
    param_spec(1, "padding", T::BoundedUtf8, 0, 0, 12),
    param_spec(2, "line-height", T::U16, BND, 1000, 1500),
    param_spec(3, "scrollbar", T::BoundedUtf8, 0, 0, 12),
    param_spec(4, "units", T::BoundedUtf8, 0, 0, 12),
    param_spec(5, "motion", T::BoundedUtf8, 0, 0, 12),
    param_spec(6, "persist", T::Bool, 0, 0, 1),
];

pub const DEVMGR_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_DEVMGR,
    service_name: "ring1.devmgr",
    ops: &[
        ro("dev.list", "Hardware device inventory", DOMAIN_DEVMGR, OP_DEVMGR_PROBE, NativeOpKind::Read, P_DEV_LIST)
            .with_hints("\x01pcie|acpi|virtio|fw|usb|all\x1FBus\x02true|false\x1FBound"),
        ro("dev.tree", "Device driver binding tree", DOMAIN_DEVMGR, OP_DEVMGR_TREE, NativeOpKind::Read, P_DEV_TREE)
            .with_hints("\x01pcie|acpi|virtio|fw|usb|all\x1FBus"),
        ro("dev.inspect", "Inspect device BAR/IRQ/IOMMU", DOMAIN_DEVMGR, OP_DEVMGR_DEV_INSPECT, NativeOpKind::Read, P_UID_REQ)
            .with_hints("\x01\x1FUID"),
        ro("drv.list", "List 6-cluster drivers", DOMAIN_DEVMGR, OP_DEVMGR_DRV_LIST, NativeOpKind::Read, P_DRV_LIST)
            .with_hints("\x01all|boot_core|input_hid|display_gpu|storage_block|platform_bus|accel_net\x1FCluster"),
        t1("drv.bind", "Bind driver by UID", DOMAIN_DEVMGR, OP_DEVMGR_BIND, IDL_EFFECT_WRITE_EPHEMERAL as u8, F_SESS_T1, P_UID_REQ, "\x01\x1FUID"),
        t1("drv.quarantine", "Quarantine driver by UID", DOMAIN_DEVMGR, OP_DEVMGR_QUARANTINE, IDL_EFFECT_WRITE_EPHEMERAL as u8, F_SESS_T1, P_UID_REQ, "\x01\x1FUID")
            .dev_only(),
    ],
};

pub const FIRMWARE_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_FIRMWARE,
    service_name: "drv.firmware",
    ops: &[ro(
        "fw.list",
        "ACPI/SMBIOS/TPM2 nodes",
        DOMAIN_FIRMWARE,
        OP_FW_TELEMETRY_READ,
        NativeOpKind::Read,
        P_FW_LIST,
    )
    .with_hints("\x01APIC|MCFG|DMAR|SRAT|FACP|HPET\x1FSig")
    .dev_only()],
};

pub const GOV_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_GOV,
    service_name: "ring1.governance",
    ops: &[
        ro(
            "gov.policy.inspect",
            "Governance policy & ceilings",
            DOMAIN_GOV,
            OP_GOV_INSPECT,
            NativeOpKind::Read,
            P_GOV_INSPECT,
        )
        .with_hints("\x01all|tiers|budget|audit|isolation\x1FSection")
        .dev_only(),
        ro(
            "audit.tail",
            "Governance audit receipts",
            DOMAIN_GOV,
            OP_GOV_AUDIT_TAIL,
            NativeOpKind::Read,
            P_AUDIT_TAIL,
        )
        .with_hints("\x01\x1FLimit"),
        ro(
            "settings.get",
            "Read system settings",
            DOMAIN_GOV,
            OP_GOV_SETTINGS_GET,
            NativeOpKind::Read,
            &[],
        )
        .no_gui_recommend(),
        t1(
            "settings.set",
            "Update settings & profile",
            DOMAIN_GOV,
            OP_GOV_SETTINGS_SET,
            F_PERSIST_T1,
            F_SESS_T1,
            P_SETTINGS_SET,
            "\x01slate-dark|midnight|high-contrast|obsidian-glass|claude-dark\x02both|super+x|alt+x\x03prod|dev\x05on|off\x06true|false",
        )
        .no_gui_recommend(),
        t1(
            "settings.appearance",
            "Surface appearance",
            DOMAIN_GOV,
            OP_GOV_SETTINGS_APPEARANCE,
            F_PERSIST_T1,
            F_SESS_T1,
            P_SETTINGS_APPEARANCE,
            "\x02solid|tinted|acrylic|liquid-glass\x05bar|block|underline|bar-smooth|block-smooth|underline-smooth",
        )
        .no_gui_recommend(),
        t1(
            "settings.ux",
            "Console UX & motion",
            DOMAIN_GOV,
            OP_GOV_SETTINGS_UX,
            F_PERSIST_T1,
            F_SESS_T1,
            P_SETTINGS_UX,
            "\x01compact|default|spacious\x03auto|visible|hidden\x04dual|compact|raw\x05reduced|snappy|gentle|bouncy",
        )
        .no_gui_recommend(),
        t1(
            "settings.reset",
            "Reset settings to defaults",
            DOMAIN_GOV,
            OP_GOV_SETTINGS_RESET,
            F_PERSIST_T1,
            F_SESS_T1,
            P_PERSIST_OPT,
            "\x01true|false\x1FPersist",
        )
        .no_gui_recommend(),
        ro(
            "approval.list",
            "List async T2 approvals",
            DOMAIN_GOV,
            OP_GOV_APPROVAL_LIST,
            NativeOpKind::Read,
            &[],
        ),
        t1(
            "approval.decide",
            "Decide async T2 approval",
            DOMAIN_GOV,
            OP_GOV_APPROVAL_DECIDE,
            IDL_EFFECT_WRITE_EPHEMERAL as u8,
            F_SESS_T1,
            P_APPROVAL_DECIDE,
            "\x01\x1FID\x02approve|deny\x1FAct",
        ),
        ro(
            "notify.list",
            "List public notifications",
            DOMAIN_GOV,
            OP_GOV_NOTIFY_LIST,
            NativeOpKind::Read,
            &[],
        ),
        t1(
            "notify.dismiss",
            "Dismiss notifications",
            DOMAIN_GOV,
            OP_GOV_NOTIFY_DISMISS,
            IDL_EFFECT_WRITE_EPHEMERAL as u8,
            F_SESS_T1,
            P_NOTIFY_DISMISS,
            "\x01\x1FID",
        ),
        ro(
            "diag.log",
            "Inspect 4-ring diag logs",
            DOMAIN_GOV,
            OP_GOV_DIAG_LOG,
            NativeOpKind::Read,
            P_DIAG_LOG,
        )
        .with_hints(
            "\x01anomaly|all\x1FSev\x02all|R0|R1|R2|DRV\x1FRing\x03live|persisted|dag|dag-persisted|trace\x1FSrc",
        ),
    ],
};

pub const INPUT_SERVICE_DESC: CoreDomainDescriptor = CoreDomainDescriptor {
    domain_id: DOMAIN_INPUT,
    service_name: "ring1.input",
    ops: &[ro(
        "input.status",
        "Input transports & hotkeys",
        DOMAIN_INPUT,
        OP_INPUT_DEVICE_STAT,
        NativeOpKind::Read,
        &[],
    )
    .dev_only()],
};
