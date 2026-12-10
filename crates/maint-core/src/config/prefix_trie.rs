//! O(depth) component-wise prefix trie for `policy.protected_prefixes` checks.

use crate::config::{expand_env_vars, normalize_win_path};
use crate::FastHashMap;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

fn prefix_trie_epoch_ms() -> u64 {
    static BASE: OnceLock<Instant> = OnceLock::new();
    let base = BASE.get_or_init(Instant::now);
    base.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}

#[derive(Debug, Default, Clone)]
struct TrieNode {
    terminal: bool,
    children: FastHashMap<String, TrieNode>,
}

/// Case-insensitive (ASCII-folded) component prefix trie compiled from `Policy.protected_prefixes`.
#[derive(Debug, Default, Clone)]
pub struct PathPrefixTrie {
    root: TrieNode,
    fingerprint: u64,
    non_empty_prefixes: usize,
    watched_env_keys: Vec<String>,
    raw_ptr: usize,
    raw_len: usize,
    last_env_ok_ms: Arc<AtomicU64>,
}

fn fnv1a_extend(mut hash: u64, bytes: &[u8]) -> u64 {
    const FNV_PRIME: u64 = 1_099_511_628_211;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash ^= 0xff;
    hash.wrapping_mul(FNV_PRIME)
}

fn extract_env_keys(raw_prefixes: &[String]) -> Vec<String> {
    let mut keys = BTreeSet::new();
    for raw in raw_prefixes {
        let bytes = raw.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                if let Some(rel_end) = raw[i + 1..].find('%') {
                    let end = i + 1 + rel_end;
                    let key = &raw[i + 1..end];
                    if !key.is_empty() && !key.contains(['\\', '/', ' ']) {
                        keys.insert(key.to_ascii_uppercase());
                        i = end + 1;
                        continue;
                    }
                }
            }
            if let Some(ch) = raw[i..].chars().next() {
                i += ch.len_utf8();
            } else {
                break;
            }
        }
    }
    keys.into_iter().collect()
}

pub(crate) fn compute_prefixes_fingerprint(
    raw_prefixes: &[String],
    watched_env_keys: &[String],
) -> u64 {
    let mut h = 14_695_981_039_346_656_037_u64;
    for p in raw_prefixes {
        h = fnv1a_extend(h, p.as_bytes());
    }
    for k in watched_env_keys {
        h = fnv1a_extend(h, k.as_bytes());
        if let Ok(v) = std::env::var(k) {
            h = fnv1a_extend(h, v.as_bytes());
        }
    }
    h
}

impl PathPrefixTrie {
    /// Compile a component trie from raw `protected_prefixes` entries, expanding `%VAR%` placeholders once.
    #[must_use]
    pub fn compile(raw_prefixes: &[String]) -> Self {
        let watched_env_keys = extract_env_keys(raw_prefixes);
        let fingerprint = compute_prefixes_fingerprint(raw_prefixes, &watched_env_keys);
        let mut root = TrieNode::default();
        let mut non_empty_prefixes = 0usize;

        for raw in raw_prefixes {
            let expanded = expand_env_vars(raw);
            let norm = normalize_win_path(Path::new(&expanded)).to_ascii_lowercase();
            if norm.is_empty() {
                continue;
            }
            let mut segs = norm.split('\\').filter(|s| !s.is_empty()).peekable();
            if segs.peek().is_none() {
                continue;
            }
            non_empty_prefixes += 1;
            let mut cur = &mut root;
            for seg in segs {
                cur = cur.children.entry(seg.to_owned()).or_default();
            }
            cur.terminal = true;
        }

        Self {
            root,
            fingerprint,
            non_empty_prefixes,
            watched_env_keys,
            raw_ptr: raw_prefixes.as_ptr() as usize,
            raw_len: raw_prefixes.len(),
            last_env_ok_ms: Arc::new(AtomicU64::new(prefix_trie_epoch_ms())),
        }
    }

    #[must_use]
    pub fn matches_current(&self, raw_prefixes: &[String]) -> bool {
        let same_slice =
            self.raw_ptr == raw_prefixes.as_ptr() as usize && self.raw_len == raw_prefixes.len();
        if same_slice {
            if self.watched_env_keys.is_empty() {
                return true;
            }
            let now_ms = prefix_trie_epoch_ms();
            let last_ms = self.last_env_ok_ms.load(Ordering::Relaxed);
            if now_ms.saturating_sub(last_ms) < 2_000 {
                return true;
            }
            if compute_prefixes_fingerprint(raw_prefixes, &self.watched_env_keys)
                == self.fingerprint
            {
                self.last_env_ok_ms.store(now_ms, Ordering::Relaxed);
                return true;
            }
            return false;
        }
        compute_prefixes_fingerprint(raw_prefixes, &self.watched_env_keys) == self.fingerprint
    }

    #[must_use]
    pub const fn non_empty_prefix_count(&self) -> usize {
        self.non_empty_prefixes
    }

    fn normalize_str_view(raw: &str) -> &str {
        raw.strip_prefix(r"\\?\")
            .or_else(|| raw.strip_prefix("//?/"))
            .unwrap_or(raw)
    }

    fn lookup_child<'a>(node: &'a TrieNode, seg: &str) -> Option<&'a TrieNode> {
        // Zero-allocation ASCII lowercase folding for components up to 160 UTF-8 bytes.
        let b = seg.as_bytes();
        if b.len() <= 160 {
            let mut buf = [0u8; 160];
            for (dst, &src) in buf.iter_mut().zip(b.iter()) {
                *dst = src.to_ascii_lowercase();
            }
            if let Ok(folded) = std::str::from_utf8(&buf[..b.len()]) {
                return node.children.get(folded);
            }
        }
        node.children.get(&seg.to_ascii_lowercase())
    }

    /// Return `true` when `candidate` equals or sits inside any registered protected prefix.
    #[must_use]
    pub fn contains_or_is_descendant(&self, candidate: &Path) -> bool {
        let lossy = candidate.to_string_lossy();
        let trimmed = Self::normalize_str_view(&lossy).trim_matches(['\\', '/']);
        if trimmed.is_empty() {
            return true;
        }
        let mut cur = &self.root;
        let mut had_seg = false;
        for seg in trimmed.split(['\\', '/']).filter(|s| !s.is_empty()) {
            had_seg = true;
            if cur.terminal {
                return true;
            }
            let Some(next) = Self::lookup_child(cur, seg) else {
                return false;
            };
            cur = next;
        }
        had_seg && cur.terminal
    }

    /// Return `true` when `candidate` is an ancestor of (or equal to) any protected prefix.
    #[must_use]
    pub fn is_ancestor_or_equal(&self, candidate: &Path) -> bool {
        let lossy = candidate.to_string_lossy();
        let trimmed = Self::normalize_str_view(&lossy).trim_matches(['\\', '/']);
        if trimmed.is_empty() {
            return true;
        }
        let mut cur = &self.root;
        for seg in trimmed.split(['\\', '/']).filter(|s| !s.is_empty()) {
            let Some(next) = Self::lookup_child(cur, seg) else {
                return false;
            };
            cur = next;
        }
        cur.terminal || !cur.children.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn linear_is_protected(prefixes: &[String], candidate: &Path) -> bool {
        let norm_target = normalize_win_path(candidate);
        if norm_target.is_empty() {
            return true;
        }
        let target_lower = norm_target.to_ascii_lowercase();
        for raw_pref in prefixes {
            let expanded = expand_env_vars(raw_pref);
            let norm_pref = normalize_win_path(Path::new(&expanded)).to_ascii_lowercase();
            if norm_pref.is_empty() {
                continue;
            }
            if target_lower == norm_pref {
                return true;
            }
            let with_sep = if norm_pref.ends_with('\\') {
                norm_pref
            } else {
                format!("{norm_pref}\\")
            };
            if target_lower.starts_with(&with_sep) {
                return true;
            }
        }
        false
    }

    #[test]
    fn prefix_trie_matches_linear_semantics_across_unicode_and_case() {
        let prefixes = vec![
            r"R:\CODE".to_owned(),
            r"C:\Maintenance".to_owned(),
            r"%LOCALAPPDATA%\Packages".to_owned(),
            r"C:\定期保养手册-给AI助手执行.md".to_owned(),
        ];
        let trie = PathPrefixTrie::compile(&prefixes);
        let probes = [
            r"R:\code",
            r"R:/CODE/pc-maintenance-rs/src/main.rs",
            r"R:\cargo-build\abc",
            r"C:\Maintenance\bin\maint.exe",
            r"c:\maintenance_other\foo",
            r"C:\定期保养手册-给AI助手执行.md",
            r"\\?\R:\CODE\praxis",
        ];
        for p in probes {
            let path = Path::new(p);
            assert_eq!(
                trie.contains_or_is_descendant(path),
                linear_is_protected(&prefixes, path),
                "parity mismatch on {p}"
            );
        }
        assert!(trie.is_ancestor_or_equal(Path::new(r"R:\")));
        assert!(trie.is_ancestor_or_equal(Path::new(r"C:\Maintenance")));
        assert!(!trie.is_ancestor_or_equal(Path::new(r"R:\cargo-build")));
    }
}
