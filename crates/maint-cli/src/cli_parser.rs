use crate::protocol::CliOutputFormat;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

/// Error or display exit signal produced by zero-dep table-driven CLI parsing.
#[derive(Debug, Clone)]
pub(crate) struct CliParseError {
    message: String,
    exit_zero: bool,
}

impl CliParseError {
    pub(crate) fn display_exit_zero(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            exit_zero: true,
        }
    }

    pub(crate) fn error(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            exit_zero: false,
        }
    }

    #[must_use]
    pub(crate) fn use_stderr(&self) -> bool {
        !self.exit_zero
    }

    pub(crate) fn print(&self) {
        if self.exit_zero {
            println!("{}", self.message);
        } else {
            eprintln!("error: {}", self.message);
        }
    }
}

impl fmt::Display for CliParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArgKind {
    Flag,
    Val,
    Csv,
    MultiVal,
    Pos { required: bool },
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ArgSpec {
    pub(crate) name: &'static str,
    pub(crate) kind: ArgKind,
    pub(crate) value_hint: &'static str,
    pub(crate) possible_values: &'static [&'static str],
}

impl ArgSpec {
    pub(crate) const fn flag(name: &'static str) -> Self {
        Self {
            name,
            kind: ArgKind::Flag,
            value_hint: "",
            possible_values: &[],
        }
    }

    pub(crate) const fn val(name: &'static str, value_hint: &'static str) -> Self {
        Self {
            name,
            kind: ArgKind::Val,
            value_hint,
            possible_values: &[],
        }
    }

    pub(crate) const fn enum_val(
        name: &'static str,
        possible_values: &'static [&'static str],
    ) -> Self {
        Self {
            name,
            kind: ArgKind::Val,
            value_hint: "",
            possible_values,
        }
    }

    pub(crate) const fn csv(name: &'static str, value_hint: &'static str) -> Self {
        Self {
            name,
            kind: ArgKind::Csv,
            value_hint,
            possible_values: &[],
        }
    }

    pub(crate) const fn multi(name: &'static str, value_hint: &'static str) -> Self {
        Self {
            name,
            kind: ArgKind::MultiVal,
            value_hint,
            possible_values: &[],
        }
    }

    pub(crate) const fn pos(name: &'static str, required: bool) -> Self {
        Self {
            name,
            kind: ArgKind::Pos { required },
            value_hint: "",
            possible_values: &[],
        }
    }

    #[must_use]
    pub(crate) fn schema_spec(&self) -> String {
        match self.kind {
            ArgKind::Flag => format!("--{}", self.name),
            ArgKind::Val | ArgKind::Csv | ArgKind::MultiVal => {
                if !self.possible_values.is_empty() {
                    format!("--{} <{}>", self.name, self.possible_values.join("|"))
                } else {
                    let hint = if self.value_hint.is_empty() {
                        "VAL"
                    } else {
                        self.value_hint
                    };
                    format!("--{} <{hint}>", self.name)
                }
            }
            ArgKind::Pos { required } => {
                if required {
                    format!("<{}>", self.name)
                } else {
                    format!("[{}]", self.name)
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct CmdSpec {
    pub(crate) name: &'static str,
    pub(crate) about: &'static str,
    pub(crate) args: &'static [ArgSpec],
    pub(crate) subcommands: &'static [CmdSpec],
}

#[derive(Debug, Default)]
pub(crate) struct CliGlobals {
    pub(crate) main_dir: Option<PathBuf>,
    pub(crate) out_dir: Option<PathBuf>,
    pub(crate) format: Option<CliOutputFormat>,
    pub(crate) agent_summary: bool,
    pub(crate) stream: bool,
    pub(crate) dry_run: bool,
    pub(crate) approve: bool,
    pub(crate) quiet: bool,
}

#[derive(Debug, Default)]
pub(crate) struct ParsedArgs {
    flags: Vec<&'static str>,
    values: Vec<(&'static str, String)>,
    positionals: Vec<String>,
}

impl ParsedArgs {
    #[must_use]
    pub(crate) fn flag(&self, name: &str) -> bool {
        self.flags.contains(&name)
    }

    #[must_use]
    pub(crate) fn opt_str_ref(&self, name: &str) -> Option<&str> {
        self.values
            .iter()
            .rev()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.as_str())
    }

    #[must_use]
    pub(crate) fn opt_str(&self, name: &str) -> Option<String> {
        self.opt_str_ref(name).map(ToOwned::to_owned)
    }

    pub(crate) fn req_str(&self, name: &str) -> Result<String, CliParseError> {
        self.opt_str_ref(name)
            .map(ToOwned::to_owned)
            .ok_or_else(|| CliParseError::error(format!("missing required argument '--{name}'")))
    }

    #[must_use]
    pub(crate) fn str_or(&self, name: &str, default: &str) -> String {
        self.opt_str_ref(name).unwrap_or(default).to_owned()
    }

    #[must_use]
    pub(crate) fn opt_path(&self, name: &str) -> Option<PathBuf> {
        self.opt_str_ref(name).map(PathBuf::from)
    }

    pub(crate) fn req_path(&self, name: &str) -> Result<PathBuf, CliParseError> {
        self.opt_path(name)
            .ok_or_else(|| CliParseError::error(format!("missing required argument '--{name}'")))
    }

    #[must_use]
    pub(crate) fn vec(&self, name: &str) -> Vec<String> {
        self.values
            .iter()
            .filter(|(k, _)| *k == name)
            .map(|(_, v)| v.clone())
            .collect()
    }

    #[must_use]
    pub(crate) fn vec_paths(&self, name: &str) -> Vec<PathBuf> {
        self.values
            .iter()
            .filter(|(k, _)| *k == name)
            .map(|(_, v)| PathBuf::from(v))
            .collect()
    }

    pub(crate) fn opt_parse<T: FromStr>(&self, name: &str) -> Result<Option<T>, CliParseError>
    where
        T::Err: fmt::Display,
    {
        match self.opt_str_ref(name) {
            Some(raw) => raw.parse::<T>().map(Some).map_err(|e| {
                CliParseError::error(format!("invalid value '{raw}' for '--{name}': {e}"))
            }),
            None => Ok(None),
        }
    }

    pub(crate) fn parse_or<T: FromStr>(&self, name: &str, default: T) -> Result<T, CliParseError>
    where
        T::Err: fmt::Display,
    {
        Ok(self.opt_parse::<T>(name)?.unwrap_or(default))
    }

    pub(crate) fn opt_enum<T: Copy>(
        &self,
        name: &str,
        parse_fn: fn(&str) -> Option<T>,
    ) -> Result<Option<T>, CliParseError> {
        match self.opt_str_ref(name) {
            Some(raw) => parse_fn(raw).map(Some).ok_or_else(|| {
                CliParseError::error(format!("invalid value '{raw}' for '--{name}'"))
            }),
            None => Ok(None),
        }
    }

    pub(crate) fn enum_or<T: Copy>(
        &self,
        name: &str,
        default: T,
        parse_fn: fn(&str) -> Option<T>,
    ) -> Result<T, CliParseError> {
        Ok(self.opt_enum(name, parse_fn)?.unwrap_or(default))
    }

    #[must_use]
    pub(crate) fn opt_pos(&self, idx: usize) -> Option<String> {
        self.positionals.get(idx).cloned()
    }

    pub(crate) fn req_pos(&self, idx: usize, label: &str) -> Result<String, CliParseError> {
        self.positionals
            .get(idx)
            .cloned()
            .ok_or_else(|| CliParseError::error(format!("missing required positional <{label}>")))
    }
}

fn find_cmd<'a>(cmds: &'a [CmdSpec], name: &str) -> Option<&'a CmdSpec> {
    cmds.iter().find(|c| c.name == name)
}

fn format_root_help(global_specs: &[ArgSpec], root_cmds: &[CmdSpec]) -> String {
    let mut out = String::from(
        "Unified Rust PC Maintenance & Network Governance CLI\n\nUsage: maint [OPTIONS] <COMMAND>\n\nCommands:\n",
    );
    for c in root_cmds {
        out.push_str(&format!("  {:<16} {}\n", c.name, c.about));
    }
    out.push_str("\nOptions:\n");
    for a in global_specs {
        out.push_str(&format!("  {}\n", a.schema_spec()));
    }
    out.push_str("  -h, --help       Print help\n  -V, --version    Print version");
    out
}

fn format_cmd_help(path: &[&str], spec: &CmdSpec, global_specs: &[ArgSpec]) -> String {
    let mut out = String::new();
    if !spec.about.is_empty() {
        out.push_str(spec.about);
        out.push_str("\n\n");
    }
    out.push_str(&format!("Usage: maint {}", path.join(" ")));
    if !spec.subcommands.is_empty() {
        out.push_str(" <COMMAND>");
    }
    if !spec.args.is_empty() {
        out.push_str(" [ARGS]");
    }
    out.push('\n');
    if !spec.subcommands.is_empty() {
        out.push_str("\nCommands:\n");
        for sub in spec.subcommands {
            out.push_str(&format!("  {:<18} {}\n", sub.name, sub.about));
        }
    }
    if !spec.args.is_empty() {
        out.push_str("\nArguments:\n");
        for a in spec.args {
            out.push_str(&format!("  {}\n", a.schema_spec()));
        }
    }
    out.push_str("\nGlobal Options:\n");
    for a in global_specs {
        out.push_str(&format!("  {}\n", a.schema_spec()));
    }
    out.push_str("  -h, --help       Print help");
    out
}

fn split_long_opt(tok: &str) -> (&str, Option<&str>) {
    match tok.strip_prefix("--") {
        Some(rest) => match rest.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (rest, None),
        },
        None => ("", None),
    }
}

fn consume_global_flag(
    key: &str,
    inline: Option<&str>,
    tokens: &[String],
    idx: &mut usize,
    globals: &mut CliGlobals,
) -> Result<bool, CliParseError> {
    let take_val = |inline: Option<&str>, idx: &mut usize| -> Result<String, CliParseError> {
        if let Some(v) = inline {
            return Ok(v.to_owned());
        }
        let next_idx = *idx + 1;
        let Some(next) = tokens.get(next_idx) else {
            return Err(CliParseError::error(format!(
                "argument '--{key}' requires a value"
            )));
        };
        *idx = next_idx;
        Ok(next.clone())
    };

    match key {
        "home" => {
            globals.main_dir = Some(PathBuf::from(take_val(inline, idx)?));
            Ok(true)
        }
        "out-dir" => {
            globals.out_dir = Some(PathBuf::from(take_val(inline, idx)?));
            Ok(true)
        }
        "format" => {
            let raw = take_val(inline, idx)?;
            let fmt = CliOutputFormat::parse_cli_str(&raw).ok_or_else(|| {
                CliParseError::error(format!(
                    "invalid value '{raw}' for '--format' (expected json, jsonl, md, human)"
                ))
            })?;
            globals.format = Some(fmt);
            Ok(true)
        }
        "agent-summary" => {
            if inline.is_some() {
                return Err(CliParseError::error(
                    "flag '--agent-summary' takes no value",
                ));
            }
            globals.agent_summary = true;
            Ok(true)
        }
        "stream" => {
            if inline.is_some() {
                return Err(CliParseError::error("flag '--stream' takes no value"));
            }
            globals.stream = true;
            Ok(true)
        }
        "dry-run" => {
            if inline.is_some() {
                return Err(CliParseError::error("flag '--dry-run' takes no value"));
            }
            globals.dry_run = true;
            Ok(true)
        }
        "approve" => {
            if inline.is_some() {
                return Err(CliParseError::error("flag '--approve' takes no value"));
            }
            globals.approve = true;
            Ok(true)
        }
        "quiet" => {
            if inline.is_some() {
                return Err(CliParseError::error("flag '--quiet' takes no value"));
            }
            globals.quiet = true;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn extract_globals(
    raw_args: &[String],
    globals: &mut CliGlobals,
) -> Result<Vec<String>, CliParseError> {
    let mut rest = Vec::with_capacity(raw_args.len());
    let mut i = 1usize;
    let mut after_dashdash = false;
    while i < raw_args.len() {
        let tok = &raw_args[i];
        if after_dashdash {
            rest.push(tok.clone());
            i += 1;
            continue;
        }
        if tok == "--" {
            after_dashdash = true;
            rest.push(tok.clone());
            i += 1;
            continue;
        }
        if tok.starts_with("--") {
            let (key, inline) = split_long_opt(tok);
            if consume_global_flag(key, inline, raw_args, &mut i, globals)? {
                i += 1;
                continue;
            }
        }
        rest.push(tok.clone());
        i += 1;
    }
    Ok(rest)
}

fn parse_leaf_args(tail: &[String], specs: &[ArgSpec]) -> Result<ParsedArgs, CliParseError> {
    let mut out = ParsedArgs::default();
    let max_pos = specs
        .iter()
        .filter(|s| matches!(s.kind, ArgKind::Pos { .. }))
        .count();
    let mut i = 0usize;
    let mut after_dashdash = false;
    while i < tail.len() {
        let tok = &tail[i];
        if after_dashdash || !tok.starts_with('-') || tok == "-" {
            if out.positionals.len() >= max_pos {
                return Err(CliParseError::error(format!(
                    "unexpected positional argument '{tok}'"
                )));
            }
            out.positionals.push(tok.clone());
            i += 1;
            continue;
        }
        if tok == "--" {
            after_dashdash = true;
            i += 1;
            continue;
        }
        if !tok.starts_with("--") {
            return Err(CliParseError::error(format!("unexpected argument '{tok}'")));
        }
        let (key, inline) = split_long_opt(tok);
        let Some(spec) = specs
            .iter()
            .find(|s| s.name == key && !matches!(s.kind, ArgKind::Pos { .. }))
        else {
            return Err(CliParseError::error(format!(
                "unexpected argument '--{key}'"
            )));
        };
        match spec.kind {
            ArgKind::Flag => {
                if inline.is_some() {
                    return Err(CliParseError::error(format!(
                        "flag '--{key}' takes no value"
                    )));
                }
                out.flags.push(spec.name);
            }
            ArgKind::Val | ArgKind::Csv | ArgKind::MultiVal => {
                let raw = if let Some(v) = inline {
                    v.to_owned()
                } else {
                    i += 1;
                    let Some(next) = tail.get(i) else {
                        return Err(CliParseError::error(format!(
                            "argument '--{key}' requires a value"
                        )));
                    };
                    next.clone()
                };
                if !spec.possible_values.is_empty()
                    && !spec
                        .possible_values
                        .iter()
                        .any(|pv| pv.eq_ignore_ascii_case(&raw))
                {
                    return Err(CliParseError::error(format!(
                        "invalid value '{raw}' for '--{key}' (expected {})",
                        spec.possible_values.join(", ")
                    )));
                }
                if spec.kind == ArgKind::Csv {
                    for part in raw.split(',') {
                        out.values.push((spec.name, part.to_owned()));
                    }
                } else {
                    out.values.push((spec.name, raw));
                }
            }
            ArgKind::Pos { .. } => {}
        }
        i += 1;
    }
    Ok(out)
}

pub(crate) fn parse_cli_tokens(
    raw_args: &[String],
    global_specs: &[ArgSpec],
    root_cmds: &[CmdSpec],
) -> Result<(CliGlobals, &'static str, Option<&'static str>, ParsedArgs), CliParseError> {
    let mut globals = CliGlobals::default();
    let rest = extract_globals(raw_args, &mut globals)?;
    let Some(first) = rest.first() else {
        return Err(CliParseError::error(format_root_help(
            global_specs,
            root_cmds,
        )));
    };
    if first == "-V" || first == "--version" {
        return Err(CliParseError::display_exit_zero(format!(
            "maint {}",
            env!("CARGO_PKG_VERSION")
        )));
    }
    if first == "-h" || first == "--help" {
        return Err(CliParseError::display_exit_zero(format_root_help(
            global_specs,
            root_cmds,
        )));
    }
    if first == "help" {
        if let Some(sub) = rest.get(1) {
            let Some(cmd_spec) = find_cmd(root_cmds, sub) else {
                return Err(CliParseError::error(format!(
                    "unrecognized subcommand '{sub}'"
                )));
            };
            return Err(CliParseError::display_exit_zero(format_cmd_help(
                &[cmd_spec.name],
                cmd_spec,
                global_specs,
            )));
        }
        return Err(CliParseError::display_exit_zero(format_root_help(
            global_specs,
            root_cmds,
        )));
    }

    let Some(cmd_spec) = find_cmd(root_cmds, first) else {
        return Err(CliParseError::error(format!(
            "unrecognized subcommand '{first}'"
        )));
    };

    if !cmd_spec.subcommands.is_empty() {
        let Some(second) = rest.get(1) else {
            return Err(CliParseError::error(format_cmd_help(
                &[cmd_spec.name],
                cmd_spec,
                global_specs,
            )));
        };
        if second == "-h" || second == "--help" || second == "help" {
            return Err(CliParseError::display_exit_zero(format_cmd_help(
                &[cmd_spec.name],
                cmd_spec,
                global_specs,
            )));
        }
        let Some(sub_spec) = find_cmd(cmd_spec.subcommands, second) else {
            return Err(CliParseError::error(format!(
                "unrecognized subcommand '{} {second}'",
                cmd_spec.name
            )));
        };
        let tail = &rest[2..];
        if tail.iter().any(|t| t == "-h" || t == "--help") {
            return Err(CliParseError::display_exit_zero(format_cmd_help(
                &[cmd_spec.name, sub_spec.name],
                sub_spec,
                global_specs,
            )));
        }
        let parsed = parse_leaf_args(tail, sub_spec.args)?;
        return Ok((globals, cmd_spec.name, Some(sub_spec.name), parsed));
    }

    let tail = &rest[1..];
    if tail.iter().any(|t| t == "-h" || t == "--help") {
        return Err(CliParseError::display_exit_zero(format_cmd_help(
            &[cmd_spec.name],
            cmd_spec,
            global_specs,
        )));
    }
    let parsed = parse_leaf_args(tail, cmd_spec.args)?;
    Ok((globals, cmd_spec.name, None, parsed))
}
