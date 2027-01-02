//! Keep ranking data and compact policy indices in a bounded window. Only winners acquire
//! owned rule strings and evidence lists for the report.
use super::{
    Candidate, ProjectCacheProbe,
    walk::{Total, Walker},
};
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, VecDeque},
    mem::size_of,
};

// Both indices are resolved once per artifact against this scan's immutable
// policy (at most 64 rules, each with at most 16 markers).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Evidence {
    rule: u8,
    marker: u8,
}
impl Evidence {
    pub fn resolve(cfg: &ProjectCacheProbe, rule: usize, marker: &str) -> Option<Self> {
        let pos = cfg
            .rules
            .get(rule)?
            .markers
            .iter()
            .position(|m| m == marker)?;
        Some(Self {
            rule: rule.try_into().ok()?,
            marker: pos.try_into().ok()?,
        })
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Slot {
    // Same ordering as Candidate. Each unit has a unique relative path.
    score: (u64, u64, u64),
    path: String,
    evidence: Evidence,
    files: u64,
    unit: usize,
}

pub(super) struct Window {
    limit: usize,
    // Sibling names arrive sorted. As long as the ranking keys also
    // increase, dropping the front replaces a sift through the heap.
    ordered: VecDeque<Reverse<Slot>>,
    heap: BinaryHeap<Reverse<Slot>>,
}

impl Window {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            ordered: VecDeque::new(),
            heap: BinaryHeap::new(),
        }
    }

    #[inline]
    pub fn offer(
        &mut self,
        walker: &mut Walker<'_, '_>,
        total: Total,
        relative: &str,
        evidence: Evidence,
        unit: usize,
    ) {
        // Link accounting is uniform for the entire scan. Keep its presence
        // bit on Walker and restore it only when materializing a winner.
        let score = (total.bytes, total.unique.unwrap_or_default(), total.days);
        if self.heap.len() == self.limit && self.heap.peek().is_some_and(|s| s.0.score > score) {
            return;
        }
        self.retain(walker, score, total.files, relative, evidence, unit);
    }

    fn retain(
        &mut self,
        walker: &mut Walker<'_, '_>,
        score: (u64, u64, u64),
        files: u64,
        relative: &str,
        evidence: Evidence,
        unit: usize,
    ) {
        let normalized;
        let path = if std::path::MAIN_SEPARATOR == '/' {
            relative
        } else {
            normalized = relative.replace(std::path::MAIN_SEPARATOR, "/");
            &normalized
        };
        let slot = |path| {
            Reverse(Slot {
                score,
                path,
                evidence,
                files,
                unit,
            })
        };
        let insertion = 2 * size_of::<Slot>() + path.len();
        let replace = |head: &mut Reverse<Slot>| {
            let mut name = std::mem::take(&mut head.0.path);
            name.clear();
            name.reserve_exact(path.len());
            name.push_str(path);
            *head = slot(name);
        };
        if self.heap.is_empty() && self.limit > 1 {
            let rows = &mut self.ordered;
            if rows
                .back()
                .is_none_or(|s| (score, path) > (s.0.score, s.0.path.as_str()))
            {
                if rows.len() < self.limit {
                    if walker.charge(insertion) {
                        rows.push_back(slot(path.to_owned()));
                    }
                } else if let Some(head) = rows.front_mut()
                    && walker.charge(path.len().saturating_sub(head.0.path.capacity()))
                {
                    replace(head);
                    rows.rotate_left(1);
                }
                return;
            }
            // On the first inversion, transfer the same allocation once.
            // The heap accepts the retained rows in any order.
            self.heap = BinaryHeap::from(Vec::from(std::mem::take(rows)));
        }
        if self.heap.len() < self.limit {
            if walker.charge(insertion) {
                self.heap.push(slot(path.to_owned()));
            }
        } else if let Some(mut head) = self.heap.peek_mut() {
            if (score, path) <= (head.0.score, head.0.path.as_str()) {
                return;
            }
            if walker.charge(path.len().saturating_sub(head.0.path.capacity())) {
                replace(&mut head);
            }
        }
    }

    pub fn finish(self, cfg: &ProjectCacheProbe, walker: &mut Walker<'_, '_>) -> Vec<Candidate> {
        let mut items = Vec::new();
        let len = self.heap.len() + self.ordered.len();
        if !walker.charge(len * size_of::<Candidate>()) {
            return items;
        }
        items.reserve_exact(len);
        let sorted = if self.ordered.is_empty() {
            self.heap.into_sorted_vec()
        } else {
            let mut rows = Vec::from(self.ordered);
            rows.reverse();
            rows
        };
        for Reverse(s) in sorted {
            let rule = &cfg.rules[usize::from(s.evidence.rule)];
            let marker = &rule.markers[usize::from(s.evidence.marker)];
            if !walker.charge(
                rule.id.len() + marker.len() + super::report::evidence_bytes(&rule.evidence_files),
            ) {
                break;
            }
            items.push(Candidate {
                logical_bytes: s.score.0,
                unique_bytes: walker.check_links.then_some(s.score.1),
                idle_days: s.score.2,
                path: s.path,
                rule_id: rule.id.clone(),
                marker: marker.clone(),
                evidence_files: rule.evidence_files.clone(),
                files: s.files,
                unit: s.unit,
            });
        }
        items
    }
}
