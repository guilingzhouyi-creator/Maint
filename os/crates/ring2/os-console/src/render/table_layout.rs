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
            for elastic_only in [true, false] {
                while over > 0 {
                    let mut best = None;
                    let mut best_slack = 0usize;
                    for i in 0..n {
                        if elastic_only && (effective_mask & (1u8 << i)) == 0 {
                            continue;
                        }
                        let floor = if elastic_only { min_w[i].max(4) } else { 4 };
                        let slack = widths[i].saturating_sub(floor);
                        if slack > best_slack {
                            best_slack = slack;
                            best = Some(i);
                        }
                    }
                    let Some(idx) = best else {
                        break;
                    };
                    let cut = if elastic_only {
                        over.min(best_slack)
                    } else {
                        1
                    };
                    widths[idx] -= cut;
                    over -= cut;
                }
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

    /// Compact 3-column KV table allocator (`METRIC / VALUE / DOMAIN`), capping column drift so
    /// wide terminals stay tightly scanable without giant mid-row voids or narrow clipping.
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub fn compute_kv_three_col(
        viewport_cols: usize,
        gap: usize,
        min_w: [usize; 3],
        nat_w: [usize; 3],
    ) -> Self {
        let max_table_w = viewport_cols.min(os_gfx_raster::COMMAND_TABLE_MAX_COLS);
        let eff_budget = max_table_w.saturating_sub(gap.saturating_mul(2)).max(6);
        let mut w = [
            nat_w[0].max(min_w[0]).max(4).saturating_add(2).min(28),
            nat_w[1].max(min_w[1]).max(4).saturating_add(2).min(32),
            nat_w[2].max(min_w[2]).clamp(4, 24),
        ];
        let sum = w[0].saturating_add(w[1]).saturating_add(w[2]);
        if sum > eff_budget {
            let mut over = sum - eff_budget;
            for i in (0..3).rev() {
                let cut = over.min(w[i].saturating_sub(min_w[i].max(4)));
                w[i] -= cut;
                over -= cut;
            }
        } else if sum < eff_budget && eff_budget - sum <= 20 {
            let rem = eff_budget - sum;
            let add1 = (rem / 2).min(8);
            w[1] = w[1].saturating_add(add1);
            w[2] = w[2].saturating_add(rem.saturating_sub(add1).min(8));
        }
        let s1 = w[0].saturating_add(gap);
        let s2 = s1.saturating_add(w[1]).saturating_add(gap);
        Self {
            col_count: 3,
            widths: [w[0], w[1], w[2], 0, 0, 0, 0, 0],
            starts: [0, s1, s2, 0, 0, 0, 0, 0],
        }
    }
}
