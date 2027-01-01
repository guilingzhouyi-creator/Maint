//! Sparse index for matching the UTF-16 directory entries used by native scans.
//! Bucket selection is only a prefilter. Every match verifies the entire name.
use maint_core::FastHashMap;

// A single integer hash avoids hashing three separate scalar fields.
type Bucket = u64;
fn bucket(len: usize, first: u16, last: u16) -> Bucket {
    ((len as u64) << 32) | (u64::from(fold(first)) << 16) | u64::from(fold(last))
}
type Rows<'a> = FastHashMap<Bucket, Vec<(&'a str, usize)>>;

#[derive(Default)]
pub struct MarkerIndex<'a> {
    names: Rows<'a>,
    extensions: Rows<'a>,
}
fn fold(w: u16) -> u16 {
    if w <= 127 {
        u16::from((w as u8).to_ascii_lowercase())
    } else {
        w
    }
}
fn insert<'a>(rows: &mut Rows<'a>, name: &'a str, id: usize) {
    if name.is_empty() || !name.is_ascii() {
        return;
    }
    let bytes = name.as_bytes();
    rows.entry(bucket(
        bytes.len(),
        bytes[0].into(),
        bytes[bytes.len() - 1].into(),
    ))
    .or_default()
    .push((name, id));
}
fn lookup(rows: &Rows<'_>, name: &[u16], hits: &mut Vec<usize>) {
    let (Some(&first), Some(&last)) = (name.first(), name.last()) else {
        return;
    };
    if let Some(bucket) = rows.get(&bucket(name.len(), first, last)) {
        for &(marker, id) in bucket {
            if name.len() == marker.len()
                && name
                    .iter()
                    .zip(marker.bytes())
                    .all(|(&w, b)| w <= 127 && (w as u8).eq_ignore_ascii_case(&b))
            {
                hits.push(id);
            }
        }
    }
}
impl<'a> MarkerIndex<'a> {
    pub fn add_name(&mut self, marker: &'a str, id: usize) {
        insert(&mut self.names, marker, id)
    }
    pub fn add_extension(&mut self, ext: &'a str, id: usize) {
        insert(&mut self.extensions, ext, id)
    }
    /// Preserve catalog order, including distinct rules with identical names.
    pub fn resolve(&self, name: &[u16], hits: &mut Vec<usize>) {
        hits.clear();
        lookup(&self.names, name, hits);
        if !self.extensions.is_empty() {
            for (i, &ch) in name.iter().enumerate().skip(1) {
                if ch == u16::from(b'.') {
                    lookup(&self.extensions, &name[i + 1..], hits)
                }
            }
        }
        if hits.len() > 1 {
            hits.sort_unstable();
            hits.dedup();
        }
    }
}
