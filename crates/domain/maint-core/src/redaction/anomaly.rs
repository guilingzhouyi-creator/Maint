use aho_corasick::AhoCorasick;
use std::sync::OnceLock;

struct AnomalyDomainMatchers {
    comp_ac: Option<AhoCorasick>,
    msg_ac: Option<AhoCorasick>,
}

const COMP_DOMAIN_SPECS: &[(&str, u8)] = &[
    ("distill", 0),
    ("agent", 0),
    ("mem", 1),
    ("boot", 1),
    ("governor", 1),
    ("cpu", 2),
    ("gpu", 3),
    ("disk", 4),
    ("clean", 4),
    ("gc", 4),
    ("net", 5),
    ("proxy", 5),
    ("dns", 5),
    ("doh", 5),
    ("tz", 5),
    ("uac", 6),
    ("elev", 6),
    ("audit", 8),
    ("config", 9),
    ("maintd-", 10),
];

const MSG_DOMAIN_SPECS: &[(&str, u8)] = &[
    ("inference_server", 0),
    ("CON-MEM", 1),
    ("Ghost", 1),
    ("NonPaged", 1),
    ("coreBoot", 1),
    ("DupSev", 1),
    ("privMb", 1),
    ("dPriv=", 1),
    ("monotonic growth", 1),
    ("standbyGb", 1),
    ("msMpPrivMb", 1),
    ("vramResMb", 1),
    ("runtime_mem_spike", 1),
    ("proc_leak_suspect", 1),
    ("standby_cache_thrash", 1),
    ("msmpeng_high_mem", 1),
    ("CON-CPU", 2),
    ("dpcStorm", 2),
    ("throttled", 2),
    ("CON-GPU", 3),
    ("VRAM", 3),
    ("SharedSpill", 3),
    ("CON-DISK", 4),
    ("vhdx", 4),
    ("CON-PORT", 5),
    ("CASCADE", 5),
    ("curlrc", 5),
    ("TZ_FLAP", 5),
    ("TOOLCHAIN_TZ", 5),
    ("SYS_TZ_SYNC", 5),
    ("TZ_BASELINE", 5),
    ("tz_", 5),
    ("proxy_runtime", 5),
    ("GeoIP", 5),
    ("timezone", 5),
    ("portproxy", 5),
    ("CON-ELEV", 6),
    ("UAC_", 6),
    ("companion=", 7),
    ("ext-task:", 7),
    ("third_party", 7),
    ("config_reloaded", 9),
    ("hot_reload", 9),
    ("gen=", 9),
    ("daemon_", 10),
];

fn anomaly_matchers() -> &'static AnomalyDomainMatchers {
    static MATCHERS: OnceLock<AnomalyDomainMatchers> = OnceLock::new();
    MATCHERS.get_or_init(|| {
        let comp_pats: Vec<&str> = COMP_DOMAIN_SPECS.iter().map(|&(p, _)| p).collect();
        let msg_pats: Vec<&str> = MSG_DOMAIN_SPECS.iter().map(|&(p, _)| p).collect();
        AnomalyDomainMatchers {
            comp_ac: AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .build(&comp_pats)
                .ok(),
            msg_ac: AhoCorasick::builder().build(&msg_pats).ok(),
        }
    })
}

/// Exact parity with `Get-MaintAnomalyDomain` using zero-allocation static Aho-Corasick bitmask scan.
#[must_use]
pub fn anomaly_domain(component: &str, message: &str) -> &'static str {
    let m = anomaly_matchers();
    let mut comp_mask = 0u16;
    if let Some(ref ac) = m.comp_ac {
        for mat in ac.find_iter(component) {
            comp_mask |= 1u16 << COMP_DOMAIN_SPECS[mat.pattern().as_usize()].1;
        }
    }
    let mut msg_mask = 0u16;
    if let Some(ref ac) = m.msg_ac {
        for mat in ac.find_iter(message) {
            msg_mask |= 1u16 << MSG_DOMAIN_SPECS[mat.pattern().as_usize()].1;
        }
    }
    let combined = comp_mask | msg_mask;
    if (combined & (1 << 0)) != 0 {
        return "AGENT";
    }
    if (combined & (1 << 1)) != 0 {
        return "MEM";
    }
    if (combined & (1 << 2)) != 0 {
        return "CPU";
    }
    if (combined & (1 << 3)) != 0 {
        return "GPU";
    }
    if (combined & (1 << 4)) != 0 {
        return "DISK";
    }
    if (combined & (1 << 5)) != 0 {
        return "NET";
    }
    if (combined & (1 << 6)) != 0 {
        return "UAC";
    }
    if (combined & (1 << 7)) != 0 || crate::logging::is_third_party_component(component) {
        return "EXT";
    }
    if (combined & (1 << 8)) != 0 {
        return "AUDIT";
    }
    if (combined & (1 << 9)) != 0 {
        return "CONFIG";
    }
    if (combined & (1 << 10)) != 0 {
        return "DAEMON";
    }
    "OTHER"
}

/// Classify anomaly domain while checking policy-configured `domain_classifier_overrides` first.
#[must_use]
pub fn anomaly_domain_with_rules(
    component: &str,
    message: &str,
    overrides: &[crate::config::DomainClassifierRuleSpec],
) -> String {
    if overrides.is_empty() {
        return anomaly_domain(component, message).to_owned();
    }
    for rule in overrides {
        let pat_raw = rule.pattern.trim();
        let dom = rule.domain.trim();
        if pat_raw.is_empty() || dom.is_empty() {
            continue;
        }
        let scope = rule.scope.trim();
        let matched = if scope.eq_ignore_ascii_case("component") {
            crate::sync::contains_ignore_ascii_case(component, pat_raw)
        } else if scope.eq_ignore_ascii_case("message") {
            crate::sync::contains_ignore_ascii_case(message, pat_raw)
        } else {
            crate::sync::contains_ignore_ascii_case(component, pat_raw)
                || crate::sync::contains_ignore_ascii_case(message, pat_raw)
        };
        if matched {
            return dom.to_ascii_uppercase();
        }
    }
    anomaly_domain(component, message).to_owned()
}

#[must_use]
pub fn domain_hint_cmd(domain: &str) -> String {
    domain_hint_cmd_with_rules(domain, &[])
}

/// Resolve CLI diagnostic hint command for `domain`, honoring declarative `hint_cmd` overrides on custom rules first.
#[must_use]
pub fn domain_hint_cmd_with_rules(
    domain: &str,
    rules: &[crate::config::DomainClassifierRuleSpec],
) -> String {
    let exe = crate::discovery::maint_exe_display();
    if let Some(custom) = rules.iter().find_map(|r| {
        if r.domain.trim().eq_ignore_ascii_case(domain) {
            r.hint_cmd
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        } else {
            None
        }
    }) {
        return format!("\"{exe}\" {custom}");
    }
    let suffix = match domain {
        "MEM" => "report logs --domain MEM --agent-summary",
        "CPU" | "GPU" => "audit --scope Quick --no-wsl --agent-summary",
        "DISK" => "audit --scope Full --agent-summary",
        "NET" => "audit --scope Network --agent-summary",
        "UAC" => "audit --scope Security --no-wsl --agent-summary",
        "AGENT" => "report logs --domain AGENT --agent-summary",
        "EXT" => "report logs --scope third_party --agent-summary",
        "CONFIG" => "config doctor --format json",
        "DAEMON" => "daemon status --format json",
        _ => "report logs --hours 24 --agent-summary",
    };
    format!("\"{exe}\" {suffix}")
}
