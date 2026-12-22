//! Two-pass zero-heap viewport column width allocator (`<= 8` columns, `#![no_std]`).

/// Two-pass zero-heap viewport column width allocator (`<= 8` columns).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewportColumnLayout {
    pub col_count: usize,
    pub widths: [usize; 8],
    pub starts: [usize; 8],
}

impl ViewportColumnLayout {
    /// Allocate widths across `viewport_cols` using natural column widths and elastic expansion/shrinking.
    #[must_use]
    pub fn compute(
        viewport_cols: usize,
        gap: usize,
        min_w: &[usize],
        nat_w: &[usize],
        elastic_mask: u8,
    ) -> Self {
        let n = min_w.len().min(nat_w.len()).min(8);
        let mut widths = [0usize; 8];
        let mut starts = [0usize; 8];
        if n == 0 {
            return Self {
                col_count: 0,
                widths,
                starts,
            };
        }
        let total_gaps = gap.saturating_mul(n.saturating_sub(1));
        let budget = viewport_cols.saturating_sub(total_gaps).max(n);
        let mut used = 0usize;
        for i in 0..n {
            let w = nat_w[i].max(min_w[i]).max(2);
            widths[i] = w;
            used = used.saturating_add(w);
        }
        let effective_mask = if elastic_mask != 0 {
            elastic_mask
        } else {
            1u8 << (n - 1)
        };
        if used < budget {
            let mut rem = budget - used;
            let mut e_cnt = 0usize;
            for i in 0..n {
                if (effective_mask & (1u8 << i)) != 0 {
                    e_cnt += 1;
                }
            }
            if let Some(share) = rem.checked_div(e_cnt) {
                for (i, w) in widths.iter_mut().enumerate().take(n) {
                    if (effective_mask & (1u8 << i)) != 0 {
                        let add = if e_cnt == 1 { rem } else { share };
                        *w = w.saturating_add(add);
                        rem = rem.saturating_sub(add);
                        e_cnt -= 1;
                    }
                }
            }
        } else if used > budget {
            let mut over = used - budget;
            while over > 0 {
                let mut best = None;
                let mut best_slack = 0usize;
                for i in 0..n {
                    if (effective_mask & (1u8 << i)) != 0 {
                        let slack = widths[i].saturating_sub(min_w[i].max(4));
                        if slack > best_slack {
                            best_slack = slack;
                            best = Some(i);
                        }
                    }
                }
                let Some(idx) = best else {
                    break;
                };
                let cut = over.min(best_slack);
                widths[idx] -= cut;
                over -= cut;
            }
            while over > 0 {
                let mut best = None;
                let mut best_w = 4usize;
                for (i, &w) in widths.iter().enumerate().take(n) {
                    if w > best_w {
                        best_w = w;
                        best = Some(i);
                    }
                }
                let Some(idx) = best else {
                    break;
                };
                widths[idx] -= 1;
                over -= 1;
            }
        }
        let mut cursor = 0usize;
        for i in 0..n {
            starts[i] = cursor;
            cursor = cursor.saturating_add(widths[i]).saturating_add(gap);
        }
        Self {
            col_count: n,
            widths,
            starts,
        }
    }
}
