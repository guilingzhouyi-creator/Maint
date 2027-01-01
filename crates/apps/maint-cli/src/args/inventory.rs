//! Native inventory syntax translates to the same read-only arguments as MCP.
use super::Cmd;
use crate::parser::{ArgSpec, CliParseError, CmdSpec, ParsedArgs};
use serde_json::Value;

const ROOT: ArgSpec = ArgSpec::val(
    "root-index",
    "INDEX",
    "Configured code_roots index (default 0)",
);
const LIMIT: ArgSpec = ArgSpec::val("limit", "ROWS", "Rows per page (1..500)");
const CURSOR: ArgSpec = ArgSpec::val(
    "cursor",
    "TOKEN",
    "Recheck the previous page digest and continue",
);
const BLOCK: ArgSpec = ArgSpec::val("chunk-size", "ROWS", "Rows per stream block (1..64)");
const COLUMNS: ArgSpec = ArgSpec::flag("columnar", "Return named columns and compact row arrays");

pub(super) const SPEC: CmdSpec = CmdSpec {
    name: "inventory",
    about: "Read-only inventories using the configured observation profile",
    args: &[],
    subcommands: &[
        CmdSpec {
            name: "caches",
            about: "Inspect project caches without retaining snapshots",
            args: &[
                ROOT,
                LIMIT,
                CURSOR,
                BLOCK,
                COLUMNS,
                ArgSpec::csv("rules", "IDS", "Restrict inspection to configured rule IDs"),
                ArgSpec::flag("describe", "List rules without traversing any root"),
            ],
            subcommands: &[],
        },
        CmdSpec {
            name: "git",
            about: "Inspect Git branches and worktrees",
            args: &[
                ROOT,
                LIMIT,
                CURSOR,
                BLOCK,
                COLUMNS,
                ArgSpec::flag("include-caches", "Attach project cache totals"),
            ],
            subcommands: &[],
        },
    ],
};

pub(super) fn parse(sub: &str, a: &ParsedArgs) -> Result<Cmd, CliParseError> {
    let mut args = Value::Object(Default::default());
    args["action"] = "inspect".into();
    match sub {
        "caches" => {
            args["target"] = "project_caches".into();
            args["cacheMode"] = if a.flag("describe") {
                "rules"
            } else {
                "stateless"
            }
            .into();
            let ids = a.vec("rules");
            if !ids.is_empty() {
                args["ruleIds"] = ids.into();
            }
        }
        "git" => {
            args["target"] = "git_repositories".into();
            if a.flag("include-caches") {
                args["includeCaches"] = true.into();
            }
        }
        _ => return Err(CliParseError::error("inventory requires caches or git")),
    }
    for (name, key) in [
        ("root-index", "rootIndex"),
        ("limit", "limit"),
        ("chunk-size", "chunkSize"),
    ] {
        if let Some(value) = a.opt_parse::<usize>(name)? {
            args[key] = value.into();
        }
    }
    if let Some(cursor) = a.opt_str("cursor") {
        args["pageCursor"] = cursor.into();
    }
    if a.flag("columnar") {
        args["columnar"] = true.into();
    }
    maint_protocol::mcp_contract::project_cache::parse(&args).map_err(CliParseError::error)?;
    Ok(Cmd::Inventory(args))
}
