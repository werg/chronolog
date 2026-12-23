//! A list whose every level is one flat row in memory, for a ledger's own state: no pointers, and all nodes of a level are hashed side
//! by side. It makes the same roots as a list in a `Store`.

use crate::{hash, keys, layout, Digest, Error, Result, EMPTY};
use alloc::vec::Vec;

/// One inner node that a change touched. A child that is the same in `old` and `new` is the untouched sibling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Touched {
    /// Steps above the items: 1 for the parents of items.
    pub level: u32,
    pub index: u64,
    pub old: [Digest; 2],
    pub new: [Digest; 2],
    pub before: Digest,
    pub after: Digest,
}

/// The touched nodes from the bottom up, each level from left to right. When the list outgrows its depth, the old root goes on as the
/// leftmost node of its level, and the levels above it are new: there `old` has the empty parts they would have had.
pub type Trace = Vec<Touched>;

#[derive(Clone, Debug)]
pub struct DenseList {
    /// `rows[0]` are the items; the last row is the root alone. Rows end where the list ends.
    rows: Vec<Vec<Digest>>,
    empties: Vec<Digest>,
}

impl Default for DenseList {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl DenseList {
    pub fn new(items: Vec<Digest>) -> Self {
        let depth = layout::depth(items.len() as u64);
        let empties = layout::empties(depth);
        let mut rows = alloc::vec![items];
        for level in 0..depth as usize {
            rows.push(hash::level(&keys::LIST_INNER, &rows[level], &empties[level]));
        }
        Self { rows, empties }
    }

    pub fn len(&self) -> u64 {
        self.rows[0].len() as u64
    }
    pub fn is_empty(&self) -> bool {
        self.rows[0].is_empty()
    }
    pub fn depth(&self) -> u32 {
        self.rows.len() as u32 - 1
    }
    pub fn get(&self, index: u64) -> Option<&Digest> {
        self.rows[0].get(usize::try_from(index).ok()?)
    }
    /// The root of the items, before `layout::top` closes it with the count.
    pub fn root(&self) -> Digest {
        self.rows.last().unwrap().first().copied().unwrap_or(EMPTY)
    }
    /// The siblings of item `index` from the bottom up, empty parts included.
    pub fn path(&self, index: u64) -> Vec<Digest> {
        (0..self.depth() as usize).map(|l| usize::try_from((index >> l) ^ 1).map_or(self.empties[l], |i| self.at(l, i))).collect()
    }

    fn at(&self, level: usize, index: usize) -> Digest {
        self.rows[level].get(index).copied().unwrap_or(self.empties[level])
    }

    /// Sets items, all at once. The list grows by items right after its end, in any order but without a gap. One item twice is refused.
    pub fn update_many(&mut self, changes: &[(u64, Digest)]) -> Result<Trace> {
        let mut sorted = changes.to_vec();
        sorted.sort_unstable_by_key(|c| c.0);
        if sorted.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err(Error::Edit("one item is changed twice"));
        }
        let before = self.len();
        let first_new = sorted.partition_point(|c| c.0 < before);
        if sorted[first_new..].iter().enumerate().any(|(i, c)| c.0 != before + i as u64) {
            return Err(Error::Edit("a new item is missing"));
        }
        let count = before + (sorted.len() - first_new) as u64;
        let depth = layout::depth(count);
        while self.empties.len() <= depth as usize {
            let last = *self.empties.last().unwrap();
            self.empties.push(hash::pair(&keys::LIST_INNER, &last, &last));
        }
        while self.rows.len() <= depth as usize {
            self.rows.push(Vec::new());
        }
        // What stood at each touched place of the level below, and what stands there now
        let mut touched: Vec<(u64, Digest, Digest)> = sorted.iter().map(|&(i, d)| (i, self.at(0, i as usize), d)).collect();
        set(&mut self.rows[0], &touched);
        let mut trace = Vec::new();
        for level in 1..=depth {
            let below = level as usize - 1;
            let start = trace.len();
            let mut i = 0;
            while i < touched.len() {
                let index = touched[i].0 >> 1;
                let left = index as usize * 2;
                let mut old = [self.at(below, left), self.at(below, left + 1)];
                let new = old;
                while i < touched.len() && touched[i].0 >> 1 == index {
                    old[(touched[i].0 & 1) as usize] = touched[i].1;
                    i += 1;
                }
                trace.push(Touched { level, index, old, new, before: EMPTY, after: EMPTY });
            }
            let fresh = &mut trace[start..];
            let blocks: Vec<hash::Block> = fresh.iter().flat_map(|t| [hash::join(&t.old[0], &t.old[1]), hash::join(&t.new[0], &t.new[1])]).collect();
            hash::nodes(&keys::LIST_INNER, &blocks, |i, digest| {
                if i & 1 == 0 { fresh[i / 2].before = *digest } else { fresh[i / 2].after = *digest }
            });
            touched = fresh.iter().map(|t| (t.index, t.before, t.after)).collect();
            set(&mut self.rows[level as usize], &touched);
        }
        Ok(trace)
    }
}

/// Writes the new digests into a row, which they may lengthen by those right after its end.
fn set(row: &mut Vec<Digest>, touched: &[(u64, Digest, Digest)]) {
    for (index, _, new) in touched {
        match row.get_mut(*index as usize) {
            Some(old) => *old = *new,
            None => row.push(*new),
        }
    }
}
