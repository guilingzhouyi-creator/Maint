use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::hash::{BuildHasherDefault, Hash, Hasher};
use std::marker::PhantomData;
use std::ops::Deref;
use std::path::{Path, PathBuf};

/// Stack-prioritized UTF-8 string storing up to `N` bytes inline without heap allocation (`N <= 255`).
/// Ideal for process names, rule IDs, and path leaves in tight SoA/AoS loops.
#[derive(Clone)]
pub struct InlineText<const N: usize = 22> {
    inner: InlineTextRepr<N>,
}

/// Compact 24-byte stack-matching inline name type (`22 B` inline capacity).
pub type CompactName = InlineText<22>;

#[derive(Clone)]
enum InlineTextRepr<const N: usize> {
    Inline { len: u8, buf: [u8; N] },
    Heap(Box<str>),
}

impl<const N: usize> InlineText<N> {
    const ASSERT_CAP: () = assert!(N > 0 && N <= u8::MAX as usize);

    #[must_use]
    pub fn from_str_slice(s: &str) -> Self {
        let () = Self::ASSERT_CAP;
        if s.len() <= N {
            let mut buf = [0u8; N];
            buf[..s.len()].copy_from_slice(s.as_bytes());
            Self {
                inner: InlineTextRepr::Inline {
                    len: s.len() as u8,
                    buf,
                },
            }
        } else {
            Self {
                inner: InlineTextRepr::Heap(s.into()),
            }
        }
    }

    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        match &self.inner {
            InlineTextRepr::Inline { len, buf } => {
                let n = (*len as usize).min(N);
                std::str::from_utf8(&buf[..n]).unwrap_or("")
            }
            InlineTextRepr::Heap(b) => b,
        }
    }

    #[inline]
    #[must_use]
    pub fn is_inline(&self) -> bool {
        matches!(self.inner, InlineTextRepr::Inline { .. })
    }
}

impl<const N: usize> Default for InlineText<N> {
    fn default() -> Self {
        Self::from_str_slice("")
    }
}

impl<const N: usize> Deref for InlineText<N> {
    type Target = str;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl<const N: usize> AsRef<str> for InlineText<N> {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl<const N: usize> std::borrow::Borrow<str> for InlineText<N> {
    #[inline]
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl<const N: usize> From<&str> for InlineText<N> {
    #[inline]
    fn from(s: &str) -> Self {
        Self::from_str_slice(s)
    }
}

impl<const N: usize> From<String> for InlineText<N> {
    fn from(s: String) -> Self {
        let () = Self::ASSERT_CAP;
        if s.len() <= N {
            Self::from_str_slice(&s)
        } else {
            Self {
                inner: InlineTextRepr::Heap(s.into_boxed_str()),
            }
        }
    }
}

impl<const N: usize> fmt::Debug for InlineText<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl<const N: usize> fmt::Display for InlineText<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<const N: usize, const M: usize> PartialEq<InlineText<M>> for InlineText<N> {
    #[inline]
    fn eq(&self, other: &InlineText<M>) -> bool {
        self.as_str() == other.as_str()
    }
}

impl<const N: usize> Eq for InlineText<N> {}

impl<const N: usize> PartialOrd for InlineText<N> {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<const N: usize> Ord for InlineText<N> {
    #[inline]
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl<const N: usize> Hash for InlineText<N> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl<const N: usize> Serialize for InlineText<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de, const N: usize> Deserialize<'de> for InlineText<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct InlineVisitor<const K: usize>;
        impl<const K: usize> serde::de::Visitor<'_> for InlineVisitor<K> {
            type Value = InlineText<K>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a UTF-8 string")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(InlineText::from_str_slice(v))
            }

            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(InlineText::from(v))
            }
        }
        deserializer.deserialize_string(InlineVisitor::<N>)
    }
}

/// Compact handle indexing an interned UTF-8 slice inside [`StringInterner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SymId(pub u32);

#[inline]
fn fast_hash_bytes(bytes: &[u8]) -> u64 {
    const K1: u64 = 0x9e37_79b9_7f4a_7c15;
    const K2: u64 = 0xbf58_476d_1ce4_e5b9;
    let mut h = (bytes.len() as u64).wrapping_mul(K1) ^ 0x517c_c1b7_2722_0a95;
    let (chunks, rem) = bytes.as_chunks::<8>();
    for c in chunks {
        let w = u64::from_le_bytes(*c);
        h = (h ^ w).wrapping_mul(K2);
        h = h.rotate_left(27);
    }
    if !rem.is_empty() {
        let mut tail = 0u64;
        for (i, &b) in rem.iter().enumerate() {
            tail |= u64::from(b) << (i * 8);
        }
        h = (h ^ tail).wrapping_mul(K1);
    }
    h ^ (h >> 31)
}

/// Zero-overhead identity/mix hasher for pre-hashed `u64` keys and `(u32, u32)` node pairs.
#[derive(Default)]
struct U64PassHasher(u64);

impl Hasher for U64PassHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.0 = fast_hash_bytes(bytes);
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.0 = (self.0 << 32) | u64::from(i);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = i;
    }
}

type U64PassBuild = BuildHasherDefault<U64PassHasher>;

/// Fast, zero-dependency non-cryptographic hasher tuned for PIDs, FileIds, and short keys in internal hash tables.
#[derive(Default)]
pub struct FastHasher(u64);

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        let mut x = self.0.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        x ^= x >> 30;
        x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x ^ (x >> 27)
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.0 ^= fast_hash_bytes(bytes);
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.0 = self.0.rotate_left(5).wrapping_add(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = self.0.rotate_left(7) ^ i;
    }

    #[inline]
    fn write_u128(&mut self, i: u128) {
        let lo = i as u64;
        let hi = (i >> 64) as u64;
        self.0 = (self.0.rotate_left(13) ^ lo).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ hi;
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.write_u64(i as u64);
    }
}

pub type FastBuildHasher = BuildHasherDefault<FastHasher>;
pub type FastHashMap<K, V> = HashMap<K, V, FastBuildHasher>;
pub type FastHashSet<K> = HashSet<K, FastBuildHasher>;

/// Zero-unsafe contiguous arena string interner backed by a single backing `String` slab.
#[derive(Debug, Default)]
pub struct StringInterner {
    buf: String,
    spans: Vec<(u32, u32)>,
    next_in_bucket: Vec<u32>,
    buckets: HashMap<u64, u32, U64PassBuild>,
}

impl StringInterner {
    #[must_use]
    pub fn with_capacity(bytes_hint: usize, symbols_hint: usize) -> Self {
        Self {
            buf: String::with_capacity(bytes_hint),
            spans: Vec::with_capacity(symbols_hint),
            next_in_bucket: Vec::with_capacity(symbols_hint),
            buckets: HashMap::with_capacity_and_hasher(symbols_hint, U64PassBuild::default()),
        }
    }

    pub fn intern(&mut self, s: &str) -> SymId {
        let hash = fast_hash_bytes(s.as_bytes());
        let mut cur = self.buckets.get(&hash).copied().unwrap_or(u32::MAX);
        while cur != u32::MAX {
            if let Some(&(start, len)) = self.spans.get(cur as usize) {
                let st = start as usize;
                let en = st + (len as usize);
                if self.buf.as_bytes().get(st..en) == Some(s.as_bytes()) {
                    return SymId(cur);
                }
            }
            cur = self
                .next_in_bucket
                .get(cur as usize)
                .copied()
                .unwrap_or(u32::MAX);
        }

        let id = self.spans.len() as u32;
        let start = self.buf.len() as u32;
        let len = s.len() as u32;
        self.buf.push_str(s);
        self.spans.push((start, len));
        let prev_head = self.buckets.insert(hash, id).unwrap_or(u32::MAX);
        self.next_in_bucket.push(prev_head);
        SymId(id)
    }

    #[inline]
    #[must_use]
    pub fn resolve(&self, id: SymId) -> &str {
        let Some(&(start, len)) = self.spans.get(id.0 as usize) else {
            return "";
        };
        let st = start as usize;
        let en = st.saturating_add(len as usize);
        self.buf.get(st..en).unwrap_or("")
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.spans.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    #[must_use]
    pub fn arena_bytes(&self) -> usize {
        self.buf.len()
    }
}

/// Compact handle identifying a node inside [`PathTrieArena`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PathNodeId(pub u32);

#[derive(Debug, Clone, Copy)]
struct PathNode {
    parent: u32,
    seg: SymId,
}

/// Prefix-compressed file path arena (`8 B` per path node + deduplicated directory segments).
#[derive(Debug, Default)]
pub struct PathTrieArena {
    interner: StringInterner,
    nodes: Vec<PathNode>,
    children: HashMap<(u32, u32), PathNodeId, U64PassBuild>,
}

impl PathTrieArena {
    #[must_use]
    pub fn with_capacity(paths_hint: usize) -> Self {
        Self {
            interner: StringInterner::with_capacity(paths_hint.saturating_mul(16), paths_hint),
            nodes: Vec::with_capacity(paths_hint),
            children: HashMap::with_capacity_and_hasher(paths_hint, U64PassBuild::default()),
        }
    }

    pub fn push_child(&mut self, parent: Option<PathNodeId>, segment: &str) -> PathNodeId {
        let parent_raw = parent.map_or(u32::MAX, |p| p.0);
        let sym = self.interner.intern(segment);
        if let Some(&existing) = self.children.get(&(parent_raw, sym.0)) {
            return existing;
        }
        let id = PathNodeId(self.nodes.len() as u32);
        self.nodes.push(PathNode {
            parent: parent_raw,
            seg: sym,
        });
        self.children.insert((parent_raw, sym.0), id);
        id
    }

    /// Insert a full or relative path under optional `base`, splitting cleanly on Windows/POSIX separators.
    pub fn push_path(&mut self, base: Option<PathNodeId>, path: &Path) -> PathNodeId {
        let raw = path.to_string_lossy();
        self.push_path_str(base, &raw)
    }

    /// Zero-`PathBuf` string-slice path insertion under optional `base`, splitting cleanly on separators.
    pub fn push_path_str(&mut self, base: Option<PathNodeId>, raw: &str) -> PathNodeId {
        let trimmed = raw.strip_prefix(r"\\?\").unwrap_or(raw);
        let mut cur = base;
        if let Some(unc) = trimmed.strip_prefix(r"\\") {
            let mut first = true;
            for part in unc.split(['\\', '/']).filter(|p| !p.is_empty()) {
                cur = if first {
                    first = false;
                    Some(self.push_child(cur, &format!(r"\\{part}")))
                } else {
                    Some(self.push_child(cur, part))
                };
            }
        } else {
            for part in trimmed.split(['\\', '/']).filter(|p| !p.is_empty()) {
                cur = Some(self.push_child(cur, part));
            }
        }
        cur.unwrap_or_else(|| self.push_child(base, ""))
    }

    /// Materialize the reconstructed Windows path string into caller-owned `out` (`out` cleared first).
    pub fn materialize_into(&self, id: PathNodeId, out: &mut String, scratch: &mut Vec<SymId>) {
        out.clear();
        scratch.clear();
        let mut cur = id.0;
        let mut hops = 0usize;
        while cur != u32::MAX && hops < 512 {
            let Some(node) = self.nodes.get(cur as usize) else {
                break;
            };
            scratch.push(node.seg);
            cur = node.parent;
            hops += 1;
        }
        for (i, sym) in scratch.iter().rev().enumerate() {
            if i > 0 {
                out.push('\\');
            }
            out.push_str(self.interner.resolve(*sym));
        }
        if scratch.len() == 1 && out.ends_with(':') {
            out.push('\\');
        }
    }

    #[must_use]
    pub fn materialize_pathbuf(&self, id: PathNodeId) -> PathBuf {
        let mut s = String::with_capacity(96);
        let mut scratch = Vec::with_capacity(16);
        self.materialize_into(id, &mut s, &mut scratch);
        PathBuf::from(s)
    }

    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    #[must_use]
    pub fn symbol_count(&self) -> usize {
        self.interner.len()
    }

    /// Return `(parent_id, segment_str)` for `id`, enabling zero-allocation parent inspection.
    #[inline]
    #[must_use]
    pub fn node_info(&self, id: PathNodeId) -> Option<(Option<PathNodeId>, &str)> {
        let node = self.nodes.get(id.0 as usize)?;
        let parent = (node.parent != u32::MAX).then_some(PathNodeId(node.parent));
        Some((parent, self.interner.resolve(node.seg)))
    }
}

/// Partition items by computed key `K`, keeping only collision buckets (`len >= 2`) via unstable sort + `chunk_by`.
/// Avoids heap-heavy `HashMap<K, Vec<T>>` allocations during size/hash grouping.
pub fn partition_duplicates_by<T, K: Ord>(
    items: Vec<T>,
    mut key_fn: impl FnMut(&T) -> Option<K>,
) -> Vec<(K, Vec<T>)> {
    let mut keyed: Vec<(K, T)> = Vec::with_capacity(items.len());
    for item in items {
        if let Some(k) = key_fn(&item) {
            keyed.push((k, item));
        }
    }
    group_sorted_collisions(keyed)
}

/// Group already-keyed `(K, T)` records into duplicate buckets (`len >= 2`).
pub fn group_sorted_collisions<T, K: Ord>(mut keyed: Vec<(K, T)>) -> Vec<(K, Vec<T>)> {
    if keyed.len() < 2 {
        return Vec::new();
    }
    keyed.sort_unstable_by(|a, b| a.0.cmp(&b.0));

    let mut out = Vec::new();
    let mut it = keyed.into_iter();
    let Some((mut cur_key, first_val)) = it.next() else {
        return out;
    };
    let mut cur_bucket = vec![first_val];
    for (k, v) in it {
        if k == cur_key {
            cur_bucket.push(v);
        } else {
            if cur_bucket.len() >= 2 {
                out.push((cur_key, std::mem::take(&mut cur_bucket)));
            } else {
                cur_bucket.clear();
            }
            cur_key = k;
            cur_bucket.push(v);
        }
    }
    if cur_bucket.len() >= 2 {
        out.push((cur_key, cur_bucket));
    }
    out
}

/// Zero-sized typestate marker: target has not passed path/lock safety validation yet.
#[derive(Debug, Clone, Copy)]
pub struct Unchecked;

/// Zero-sized typestate marker: target passed `protected_prefixes` / safelist validation.
#[derive(Debug, Clone, Copy)]
pub struct Validated;

/// Compile-time state-enforced action wrapper guaranteeing mutating executors receive only `Validated` targets.
#[derive(Debug, Clone)]
pub struct GuardedTarget<S, T> {
    payload: T,
    _state: PhantomData<S>,
}

impl<T> GuardedTarget<Unchecked, T> {
    #[must_use]
    pub fn new(payload: T) -> Self {
        Self {
            payload,
            _state: PhantomData,
        }
    }

    pub fn validate_with<E>(
        self,
        check: impl FnOnce(&T) -> Result<(), E>,
    ) -> Result<GuardedTarget<Validated, T>, E> {
        check(&self.payload)?;
        Ok(GuardedTarget {
            payload: self.payload,
            _state: PhantomData,
        })
    }
}

impl<T> GuardedTarget<Validated, T> {
    #[must_use]
    pub fn into_inner(self) -> T {
        self.payload
    }

    #[must_use]
    pub fn as_inner(&self) -> &T {
        &self.payload
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_text_keeps_short_strings_off_heap_and_spills_cleanly() {
        let short = CompactName::from_str_slice("svchost");
        assert!(short.is_inline());
        assert_eq!(short.as_str(), "svchost");
        assert_eq!(std::mem::size_of::<CompactName>(), 24);

        let exact_22 = CompactName::from_str_slice("abcdefghijklmnopqrstuv");
        assert!(exact_22.is_inline());
        assert_eq!(exact_22.len(), 22);

        let long = CompactName::from_str_slice("rust-analyzer-proc-macro-srv.exe");
        assert!(!long.is_inline());
        assert_eq!(long.as_str(), "rust-analyzer-proc-macro-srv.exe");
        assert!(short != long);
    }

    #[test]
    fn path_trie_arena_compresses_shared_prefixes_and_reconstructs_exact_paths() {
        let mut arena = PathTrieArena::with_capacity(8);
        let p1 = arena.push_path(None, Path::new(r"R:\CODE\pc-maintenance-rs\Cargo.toml"));
        let p2 = arena.push_path(None, Path::new(r"R:\CODE\pc-maintenance-rs\Cargo.lock"));
        let p3 = arena.push_path(None, Path::new(r"\\?\C:\Windows\System32\cmd.exe"));
        let sym_before = arena.symbol_count();
        let p4 = arena.push_path(None, Path::new(r"R:\CODE\pc-maintenance-rs\Cargo.toml"));
        assert_eq!(p1, p4);
        assert_eq!(arena.symbol_count(), sym_before);
        assert_ne!(p1, p2);
        assert_eq!(
            arena.materialize_pathbuf(p1),
            PathBuf::from(r"R:\CODE\pc-maintenance-rs\Cargo.toml")
        );
        assert_eq!(
            arena.materialize_pathbuf(p2),
            PathBuf::from(r"R:\CODE\pc-maintenance-rs\Cargo.lock")
        );
        assert_eq!(
            arena.materialize_pathbuf(p3),
            PathBuf::from(r"C:\Windows\System32\cmd.exe")
        );
    }

    #[test]
    fn partition_duplicates_drops_singletons_and_typestate_blocks_unchecked() {
        let groups = partition_duplicates_by(vec![10u64, 20, 10, 30, 20, 10], |x| Some(*x));
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0], (10, vec![10, 10, 10]));
        assert_eq!(groups[1], (20, vec![20, 20]));

        let bad = GuardedTarget::new("C:\\Windows").validate_with(|_| Err("protected"));
        assert!(bad.is_err());

        let good = GuardedTarget::new("R:\\tmp\\cache").validate_with(|p| {
            if p.starts_with("R:\\tmp") {
                Ok(())
            } else {
                Err("blocked")
            }
        });
        assert_eq!(good.map(|g| g.into_inner()), Ok("R:\\tmp\\cache"));
    }
}
