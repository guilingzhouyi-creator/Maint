//! Pipeline stage (`PipeStage`) and typed column/operator/flag (`PipeArg`) completion helpers
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use os_abi::ascii_fmt::copy_ascii_at;
use os_abi::utf8::str_from_fixed;

use crate::completion::schema_complete::{CompletionKind, CompletionPlan};

pub(crate) const PIPE_STAGES: &[(&str, &str)] = &[
    ("where", "Filter table rows by typed field predicate"),
    ("select", "Project a subset of named table columns"),
    ("sort", "Order rows ascending/descending by column"),
    ("limit", "Cap emitted rows to first N entries"),
    ("count", "Reduce table to a single row-count metric"),
    (
        "human",
        "Format Bytes/Duration cells as human units [--si|--dual]",
    ),
    (
        "raw",
        "Display exact raw byte/second integers without scaling",
    ),
    (
        "compact",
        "Render zero-padding TSV/KV compact output for AI agents",
    ),
    ("format", "Set output style (compact|human|raw|dual)"),
    ("plumb", "Forward typed output row into plumber route"),
];

const PIPE_COLS: &[(&str, &str)] = &[
    ("pid", "Process identifier"),
    ("name", "Object or process name"),
    ("ring", "Privilege ring (0/1/2/dr)"),
    ("state", "Live lifecycle state"),
    ("bus", "Hardware bus kind"),
    ("cluster", "Driver classification cluster"),
    ("tier", "Isolation or governance tier"),
    ("uid", "Stable device/object UID"),
    ("domain", "Service domain identifier"),
    ("size", "Byte size / memory commit"),
    ("metric", "Telemetry metric key"),
    ("value", "Telemetry metric value"),
];

const PIPE_OPS: &[(&str, &str)] = &[
    ("==", "Exact typed equality"),
    ("!=", "Not equal"),
    (">", "Strictly greater than"),
    (">=", "Greater than or equal"),
    ("<", "Strictly less than"),
    ("<=", "Less than or equal"),
    ("contains", "Substring match"),
    ("prefix", "Prefix match"),
];

const HUMAN_FLAGS: &[(&str, &str)] = &[
    ("--si", "Use decimal SI units (kB/MB/GB)"),
    ("--dual", "Show human unit + raw bytes"),
];

const FORMAT_STYLES: &[(&str, &str)] = &[
    ("compact", "Zero-padding TSV/KV output for AI agents"),
    ("human", "Human IEC units (KiB/MiB/GiB)"),
    ("raw", "Exact unscaled byte/second integers"),
    ("dual", "Human unit plus raw byte count"),
];

#[inline(never)]
pub(crate) fn complete_static_list_into(
    kind: CompletionKind,
    tag: &str,
    items: &[(&str, &str)],
    replace_start: usize,
    prefix: &str,
    plan: &mut CompletionPlan,
) {
    plan.reset();
    plan.kind = kind;
    plan.replace_start = replace_start as u16;
    plan.unique_append_space = true;
    for &(op, desc) in items {
        if op.starts_with(prefix) {
            let mut mbuf = [0u8; 64];
            let mut mp = copy_ascii_at(&mut mbuf, 0, tag);
            mp = copy_ascii_at(&mut mbuf, mp, desc);
            plan.push_candidate(op, prefix.len(), str_from_fixed(&mbuf, mp));
        }
    }
}

#[inline(never)]
pub(crate) fn complete_pipeline_tail_into(
    input: &str,
    bytes: &[u8],
    toks: &[(usize, usize)],
    pi: usize,
    trailing_space: bool,
    plan: &mut CompletionPlan,
) {
    let tok_n = toks.len();
    let after_pipe = tok_n - 1 - pi;
    if after_pipe == 0 && trailing_space {
        complete_static_list_into(
            CompletionKind::PipeStage,
            "[PIPE] ",
            PIPE_STAGES,
            bytes.len(),
            "",
            plan,
        );
        return;
    }
    if after_pipe == 1 && !trailing_space {
        let (off, len) = toks[pi + 1];
        complete_static_list_into(
            CompletionKind::PipeStage,
            "[PIPE] ",
            PIPE_STAGES,
            off,
            &input[off..off + len],
            plan,
        );
        return;
    }
    if after_pipe >= 1 {
        let (soff, slen) = toks[pi + 1];
        let stage = &bytes[soff..soff + slen];
        let (rep, pfx, arg_pos) = if trailing_space {
            (bytes.len(), "", after_pipe - 1)
        } else {
            let (off, len) = toks[tok_n - 1];
            (off, &input[off..off + len], after_pipe - 2)
        };
        if stage.eq_ignore_ascii_case(b"human") {
            complete_static_list_into(
                CompletionKind::PipeArg,
                "[OPT] ",
                HUMAN_FLAGS,
                rep,
                pfx,
                plan,
            );
        } else if stage.eq_ignore_ascii_case(b"format") {
            complete_static_list_into(
                CompletionKind::PipeArg,
                "[FMT] ",
                FORMAT_STYLES,
                rep,
                pfx,
                plan,
            );
        } else if stage.eq_ignore_ascii_case(b"where") && arg_pos == 1 {
            complete_static_list_into(CompletionKind::PipeArg, "[OP] ", PIPE_OPS, rep, pfx, plan);
        } else if (stage.eq_ignore_ascii_case(b"where") && arg_pos == 0)
            || stage.eq_ignore_ascii_case(b"select")
            || stage.eq_ignore_ascii_case(b"sort")
        {
            complete_static_list_into(CompletionKind::PipeArg, "[COL] ", PIPE_COLS, rep, pfx, plan);
        }
    }
}
