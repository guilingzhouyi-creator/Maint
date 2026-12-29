use super::{
    ConstVal, GenericOp, MIME_APPLICATION_JSON, MediaContent, PropType, SchemaKind, SimpleResponse,
    json_ref_content, prop, simple_get_op,
};
use crate::openapi_schema::{EnumStringSchema, TrafficField, TrafficVariant};
use maint_core::open_bus::{NETWORK_SAMPLE_SCHEMA, NETWORK_TRAFFIC_SCHEMA};
use std::collections::BTreeMap;

const DELTA_FIELDS: [&str; 3] = ["intervalNs", "rxDeltaBytes", "txDeltaBytes"];

fn states(values: &'static [&'static str]) -> TrafficField {
    TrafficField::States(EnumStringSchema {
        schema_type: "string",
        values,
    })
}

fn variants() -> [TrafficVariant; 2] {
    let mut no_delta = BTreeMap::from([("state", states(&["baseline", "gap", "counterDecrease"]))]);
    no_delta.extend(DELTA_FIELDS.map(|field| (field, TrafficField::Disallow(false))));
    [
        TrafficVariant {
            properties: BTreeMap::from([("state", states(&["delta"]))]),
            required: &DELTA_FIELDS,
        },
        TrafficVariant {
            properties: no_delta,
            required: &[],
        },
    ]
}

fn octets() -> TrafficField {
    TrafficField::Octets {
        kind: "string",
        pattern: r"^(0|[1-9][0-9]{0,19})$",
    }
}

pub(super) fn traffic_op(
    timed: bool,
    operation_id: &'static str,
    summary: &'static str,
) -> GenericOp<'static> {
    let mut op = simple_get_op(operation_id, summary, MIME_APPLICATION_JSON, Vec::new());
    let id = if timed {
        NETWORK_SAMPLE_SCHEMA
    } else {
        NETWORK_TRAFFIC_SCHEMA
    };
    let bytes = || {
        if timed {
            octets()
        } else {
            TrafficField::Scalar(prop("integer"))
        }
    };
    let mut properties = BTreeMap::from([
        (
            "ok",
            TrafficField::Scalar(PropType {
                prop_type: "boolean",
                const_val: Some(ConstVal::Bool(true)),
            }),
        ),
        (
            "schemaVersion",
            TrafficField::Scalar(PropType {
                prop_type: "string",
                const_val: Some(ConstVal::Str(id)),
            }),
        ),
        ("rxBytes", bytes()),
        ("txBytes", bytes()),
    ]);
    let required: &'static [&'static str] = if timed {
        properties.extend([
            (
                "state",
                states(&["baseline", "gap", "counterDecrease", "delta"]),
            ),
            ("capturedAtUtc", TrafficField::Scalar(prop("string"))),
            ("ageNs", TrafficField::Scalar(prop("integer"))),
            ("probeDurationNs", TrafficField::Scalar(prop("integer"))),
            ("reused", TrafficField::Scalar(prop("boolean"))),
            ("intervalNs", TrafficField::Scalar(prop("integer"))),
            ("rxDeltaBytes", octets()),
            ("txDeltaBytes", octets()),
        ]);
        &[
            "ok",
            "schemaVersion",
            "rxBytes",
            "txBytes",
            "capturedAtUtc",
            "probeDurationNs",
            "ageNs",
            "reused",
            "state",
        ]
    } else {
        &["ok", "schemaVersion", "rxBytes", "txBytes"]
    };
    let schema = SchemaKind::Traffic(crate::openapi_schema::TrafficSchema {
        schema_type: "object",
        required,
        properties,
        variants: timed.then(variants),
    });
    op.responses.insert(
        "200",
        SimpleResponse::with_content(
            if timed { "Decimal octets. Only state delta includes intervalNs, rxDeltaBytes and txDeltaBytes. Other states are baseline, gap and counterDecrease." }
            else { "Non-loopback byte counters, including virtual interfaces" },
            BTreeMap::from([(MIME_APPLICATION_JSON, MediaContent::Complete { schema })]),
        ),
    );
    for (status, description) in [
        ("403", "Forbidden host, origin, audience or probe policy"),
        ("429", "Traffic sampling rate exceeded"),
        ("501", "Network counters unsupported on the active platform"),
        (
            "503",
            "Telemetry disabled, probe busy or sample unavailable",
        ),
    ] {
        op.responses.insert(
            status,
            SimpleResponse::with_content(
                description,
                json_ref_content("#/components/schemas/MaintErrorEnvelope"),
            ),
        );
    }
    op
}
