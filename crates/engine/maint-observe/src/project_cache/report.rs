use serde::Serialize;
#[derive(Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Skipped {
    pub missing_evidence: usize,
    pub guarded: usize,
    pub recent: usize,
    pub below_minimum: usize,
    #[serde(skip_serializing_if = "zero")]
    pub oversized: usize,
    pub incomplete: usize,
    pub excluded: usize,
    pub links: usize,
    #[serde(skip_serializing_if = "zero")]
    pub active: usize,
    #[serde(skip_serializing_if = "zero")]
    pub shared: usize,
    #[serde(skip_serializing_if = "zero")]
    pub dependency: usize,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub read_only: bool,
    pub root_index: usize,
    pub complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped_by: Option<&'static str>,
    pub entries_visited: usize,
    pub directories_read: usize,
    pub matched_projects: usize,
    pub eligible_count: usize,
    pub truncated: bool,
    pub elapsed_micros: u64,
    pub budget_bytes: usize,
    pub skipped: Skipped,
    pub items: Vec<Candidate>,
}

#[derive(Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub struct Candidate {
    pub logical_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_bytes: Option<u64>,
    pub idle_days: u64,
    pub path: String,
    pub rule_id: String,
    pub marker: String,
    pub evidence_files: Vec<String>,
    pub files: u64,
    #[serde(skip)]
    pub(super) unit: usize,
}

fn zero(n: &usize) -> bool {
    *n == 0
}

impl Candidate {
    /// Watch ordinals are local to one traversal and never part of wire equality.
    pub fn same_evidence(&self, other: &Self) -> bool {
        self.path == other.path
            && self.files == other.files
            && self.marker == other.marker
            && self.logical_bytes == other.logical_bytes
            && self.unique_bytes == other.unique_bytes
            && self.idle_days == other.idle_days
            && self.rule_id == other.rule_id
            && self.evidence_files == other.evidence_files
    }

    pub(super) fn charge_bytes(&self) -> usize {
        std::mem::size_of::<Self>() * 2
            + self.path.len()
            + self.rule_id.len()
            + self.marker.len()
            + evidence_bytes(&self.evidence_files)
    }
}

pub(super) fn evidence_bytes(names: &[String]) -> usize {
    names
        .iter()
        .map(|s| s.len() + std::mem::size_of::<String>())
        .sum()
}
