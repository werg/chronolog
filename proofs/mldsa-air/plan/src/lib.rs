//! The canonical chunking of a statement's checks into ML-DSA-65 batch proofs (`chronolog-mldsa-air`).
//! No dependencies, so a zkVM guest can use it without Plonky3.
//!
//! The authenticate guest commits one statement digest per chunk (`layout::chunk_digests`), so the
//! guest and the prover must cut the checks identically. Both call [`chunk_plan`] on the checks'
//! `tr` values (H(pk)), in committed order.
//!
//! The rule:
//! - a maximal run of two or more consecutive checks under the same key becomes single-key chunks
//!   of at most `caps.single_key` checks each, which prove the key-derived work (tr, ExpandA, t1)
//!   once;
//! - a run of one check (a key that occurs once in a row) joins the current all-distinct chunk.
//!   That chunk holds at most `caps.distinct` checks and closes at every single-key run.
//!
//! Chunks are contiguous ranges, so committing the checks sorted by `tr` (ties in fact order) puts
//! each author's checks into one run and gets the most out of deduplication.

/// One chunk: checks `start..start + len` of the statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chunk {
    pub start: usize,
    pub len: usize,
    /// Every check in the chunk is under one key (a single-key proof shape).
    pub single_key: bool,
}

/// The largest batch with pinned verifying keys (`chronolog-mldsa-air`'s `vk::MAX_N`).
pub const MAX_CHUNK: usize = 16;

/// The largest chunk of each shape a prover runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    pub single_key: usize,
    pub distinct: usize,
}

impl Caps {
    /// Hidden data (zk-b2): each shape's largest batch whose Keccak table has at most 16384 rows,
    /// which proves in about 3.6 GB. The cap is 3 for distinct keys (599 permutations) and 13 for
    /// one key, which pays ExpandA and tr once (about 165 + 37·n permutations).
    pub const ZK: Caps = Caps { single_key: 13, distinct: 3 };
    /// Public data (public-b1, rate 1/2, about 4× less memory per row): 13 distinct keys
    /// (65536 Keccak rows, 95% full) and 16 under one key.
    pub const PUBLIC: Caps = Caps { single_key: 16, distinct: 13 };
}

/// Cuts checks with these `tr` values (in committed order) into chunks.
pub fn chunk_plan(trs: &[[u8; 64]], caps: Caps) -> Vec<Chunk> {
    assert!(caps.single_key >= 1 && caps.distinct >= 1);
    let mut out = Vec::new();
    // The open all-distinct chunk: (start, len).
    let mut open: Option<(usize, usize)> = None;
    let flush = |open: &mut Option<(usize, usize)>, out: &mut Vec<Chunk>| {
        if let Some((start, len)) = open.take() {
            out.push(Chunk { start, len, single_key: false });
        }
    };
    let mut i = 0;
    while i < trs.len() {
        let mut j = i + 1;
        while j < trs.len() && trs[j] == trs[i] {
            j += 1;
        }
        if j - i == 1 {
            let (start, len) = open.get_or_insert((i, 0));
            debug_assert_eq!(*start + *len, i);
            *len += 1;
            if *len == caps.distinct {
                flush(&mut open, &mut out);
            }
        } else {
            flush(&mut open, &mut out);
            let mut s = i;
            while s < j {
                let len = caps.single_key.min(j - s);
                out.push(Chunk { start: s, len, single_key: len > 1 });
                s += len;
            }
        }
        i = j;
    }
    flush(&mut open, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trs(keys: &[u8]) -> Vec<[u8; 64]> {
        keys.iter().map(|&k| [k; 64]).collect()
    }
    fn shape(plan: &[Chunk]) -> Vec<(usize, usize, bool)> {
        plan.iter().map(|c| (c.start, c.len, c.single_key)).collect()
    }

    #[test]
    fn cuts_runs_and_packs_singletons() {
        let caps = Caps { single_key: 4, distinct: 3 };
        assert_eq!(chunk_plan(&[], caps), vec![]);
        // Singletons pack by three; a run closes the open chunk.
        assert_eq!(
            shape(&chunk_plan(&trs(&[1, 2, 3, 4, 5, 5, 6]), caps)),
            vec![(0, 3, false), (3, 1, false), (4, 2, true), (6, 1, false)]
        );
        // A long run splits at the cap; a leftover single check is an ordinary one-check chunk.
        assert_eq!(
            shape(&chunk_plan(&trs(&[7; 9]), caps)),
            vec![(0, 4, true), (4, 4, true), (8, 1, false)]
        );
        // The same key apart is not a run.
        assert_eq!(shape(&chunk_plan(&trs(&[1, 2, 1]), caps)), vec![(0, 3, false)]);
        // Chunks tile the checks in order.
        let keys = [3, 3, 3, 1, 2, 2, 9, 8, 7, 6, 6, 6, 6, 6, 5];
        let plan = chunk_plan(&trs(&keys), caps);
        let mut next = 0;
        for c in &plan {
            assert_eq!(c.start, next);
            assert!(c.len >= 1 && c.len <= if c.single_key { caps.single_key } else { caps.distinct });
            if c.single_key {
                assert!(keys[c.start..c.start + c.len].iter().all(|&k| k == keys[c.start]));
            }
            next += c.len;
        }
        assert_eq!(next, keys.len());
    }

    #[test]
    fn default_caps_fit_the_pinned_keys() {
        for caps in [Caps::ZK, Caps::PUBLIC] {
            assert!(caps.single_key <= MAX_CHUNK && caps.distinct <= MAX_CHUNK);
        }
    }
}
