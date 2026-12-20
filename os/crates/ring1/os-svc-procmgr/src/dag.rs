//! Zero-allocation 64-node bitset dependency DAG (`BitDependencyDag<N>`)
//! with O(1) bitmask readiness checks and Kahn's topological cycle rejection.

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::error::KernelErrorCode;

/// Fixed-capacity bitset dependency graph (`1 <= N <= 64`, 0 heap, O(1) readiness & reverse lookup).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct BitDependencyDag<const N: usize = 64> {
    present_mask: u64,
    deps: [u64; N],
    rdeps: [u64; N],
}

impl<const N: usize> Default for BitDependencyDag<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> BitDependencyDag<N> {
    const VALID_MASK: u64 = {
        assert!(N > 0 && N <= 64);
        valid_mask_u64(N)
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            present_mask: 0,
            deps: [0u64; N],
            rdeps: [0u64; N],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn node_count(&self) -> usize {
        self.present_mask.count_ones() as usize
    }

    /// True iff any node reachable from `idx` along reverse edges (`rdeps`) intersects `target_mask`.
    #[inline]
    fn reaches_any(&self, idx: usize, target_mask: u64) -> bool {
        let mut frontier = self.rdeps[idx] & self.present_mask;
        if frontier == 0 {
            return false;
        }
        let mut visited = frontier;
        while frontier != 0 {
            if (frontier & target_mask) != 0 {
                return true;
            }
            let mut next = 0u64;
            let mut scan = frontier;
            while scan != 0 {
                let u = scan.trailing_zeros() as usize;
                scan &= scan - 1;
                next |= self.rdeps[u] & self.present_mask & !visited;
            }
            visited |= next;
            frontier = next;
        }
        false
    }

    /// Register node `idx` with hard dependency bitmask `dep_mask`; rejects self-loops & cycles fail-closed.
    pub fn set_node(&mut self, idx: usize, dep_mask: u64) -> Result<(), KernelErrorCode> {
        if idx >= N || (dep_mask & !Self::VALID_MASK) != 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let bit = 1u64 << idx;
        if (dep_mask & bit) != 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        if dep_mask != 0 && self.reaches_any(idx, dep_mask) {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let prev_deps = self.deps[idx];
        let mut removed = prev_deps & !dep_mask;
        while removed != 0 {
            let u = removed.trailing_zeros() as usize;
            removed &= removed - 1;
            self.rdeps[u] &= !bit;
        }
        let mut added = dep_mask & !prev_deps;
        while added != 0 {
            let u = added.trailing_zeros() as usize;
            added &= added - 1;
            self.rdeps[u] |= bit;
        }
        self.present_mask |= bit;
        self.deps[idx] = dep_mask;
        Ok(())
    }

    /// Remove a bitmask of nodes in one pass, maintaining forward and reverse adjacency bitmaps.
    #[inline]
    pub fn remove_nodes_mask(&mut self, mut remove_mask: u64) {
        remove_mask &= self.present_mask;
        if remove_mask == 0 {
            return;
        }
        self.present_mask &= !remove_mask;
        let keep_present = self.present_mask;
        let mut scan = remove_mask;
        if keep_present == 0 {
            while scan != 0 {
                let idx = scan.trailing_zeros() as usize;
                scan &= scan - 1;
                let bit = 1u64 << idx;
                let mut dep_parents = self.deps[idx] & !remove_mask;
                while dep_parents != 0 {
                    let u = dep_parents.trailing_zeros() as usize;
                    dep_parents &= dep_parents - 1;
                    self.rdeps[u] &= !bit;
                }
                self.deps[idx] = 0;
                self.rdeps[idx] = 0;
            }
            return;
        }
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            let bit = 1u64 << idx;
            let mut dep_parents = self.deps[idx] & !remove_mask;
            while dep_parents != 0 {
                let u = dep_parents.trailing_zeros() as usize;
                dep_parents &= dep_parents - 1;
                self.rdeps[u] &= !bit;
            }
            let mut dep_children = self.rdeps[idx] & keep_present;
            while dep_children != 0 {
                let v = dep_children.trailing_zeros() as usize;
                dep_children &= dep_children - 1;
                self.deps[v] &= !bit;
            }
            self.deps[idx] = 0;
            self.rdeps[idx] = 0;
        }
    }

    /// Remove node `idx` and clear incoming dependency bits referencing it.
    pub fn remove_node(&mut self, idx: usize) -> Result<(), KernelErrorCode> {
        if idx >= N {
            return Err(KernelErrorCode::InvalidField);
        }
        self.remove_nodes_mask(1u64 << idx);
        Ok(())
    }

    #[inline(always)]
    #[must_use]
    pub const fn deps_of(&self, idx: usize) -> u64 {
        if idx < N { self.deps[idx] } else { 0 }
    }

    /// O(1) single-instruction check: true iff every hard dependency of `idx` is set in `ready_mask`.
    #[inline(always)]
    #[must_use]
    pub const fn is_ready(&self, idx: usize, ready_mask: u64) -> bool {
        if idx >= N || ((self.present_mask >> idx) & 1) == 0 {
            return false;
        }
        let need = self.deps[idx];
        (ready_mask & need) == need
    }

    /// Compute the bitmask of all nodes present in the DAG whose dependencies are satisfied by `ready_mask`.
    #[inline]
    #[must_use]
    pub fn runnable_mask(&self, ready_mask: u64) -> u64 {
        let mut out = 0u64;
        let mut mask = self.present_mask & !ready_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let need = self.deps[idx];
            if (ready_mask & need) == need {
                out |= 1u64 << idx;
            }
        }
        out
    }

    /// Return bitmask of present nodes depending directly on `failed_idx` in O(1).
    #[inline(always)]
    #[must_use]
    pub const fn direct_dependents(&self, failed_idx: usize) -> u64 {
        if failed_idx >= N {
            0
        } else {
            self.rdeps[failed_idx] & self.present_mask
        }
    }

    /// Zero-alloc Kahn's topological sweep: returns `true` iff any cycle exists among present nodes.
    #[must_use]
    pub fn has_cycle(&self) -> bool {
        let mut remaining = self.present_mask;
        while remaining != 0 {
            let mut progressed = false;
            let mut scan = remaining;
            while scan != 0 {
                let idx = scan.trailing_zeros() as usize;
                scan &= scan - 1;
                if (self.deps[idx] & remaining) == 0 {
                    remaining &= !(1u64 << idx);
                    progressed = true;
                }
            }
            if !progressed {
                return true;
            }
        }
        false
    }
}
