//! Chunks of a file that is known by its BLAKE3 hash. BLAKE3 hashes chunks of 1,024 bytes and brings two at a time together, so the hashes beside the way up are enough to check any of them.
//!
//! What doesn't fit says nothing about what one wanted to know: whoever gave it hasn't given the file's content. So all that goes wrong here is [`Missing`], which is never a verdict on a proof.

use blake3::hazmat::{
    ChainingValue, HasherExt, Mode, merge_subtrees_non_root, merge_subtrees_root,
};

pub use crate::lower::open::CHUNK;

/// Not the content that the hash names. It may be there elsewhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Missing;

/// Rising numbers of chunks, below `total`.
fn in_order(wanted: &[u32], total: u32) -> bool {
    wanted.is_sorted_by(|a, b| a < b) && wanted.last().is_none_or(|l| *l < total)
}
/// Where a part of a tree divides: the left side is the largest power of two that leaves something for the right one.
fn left(n: u32) -> u32 {
    n.div_ceil(2).next_power_of_two()
}
fn leaf(at: u32, chunk: &[u8]) -> ChainingValue {
    let mut h = blake3::Hasher::new();
    h.set_input_offset(at as u64 * CHUNK as u64).update(chunk);
    h.finalize_non_root()
}

/// These chunks of a file, and then the hashes that go with them, in the order in which [`check`] wants them.
pub fn supply(file: &[u8], wanted: &[u32]) -> Vec<u8> {
    fn beside(file: &[u8], from: u32, n: u32, wanted: &[u32], out: &mut Vec<u8>) {
        if wanted.is_empty() {
            let bytes = &file[from as usize * CHUNK..][..n as usize * CHUNK];
            out.extend(leaf(from, bytes));
        } else if n > 1 {
            let half = left(n);
            let (l, r) = wanted.split_at(wanted.partition_point(|w| *w < from + half));
            beside(file, from, half, l, out);
            beside(file, from + half, n - half, r, out);
        }
    }
    assert!(!file.is_empty() && file.len().is_multiple_of(CHUNK));
    let total = (file.len() / CHUNK) as u32;
    assert!(in_order(wanted, total) && !wanted.is_empty());
    let chunks = wanted.iter().map(|w| &file[*w as usize * CHUNK..][..CHUNK]);
    let mut out = chunks.collect::<Vec<_>>().concat();
    beside(file, 0, total, wanted, &mut out);
    out
}

/// Takes from `supplied` what [`supply`] gives of a file with this hash and so many chunks: the chunks, if it is that.
pub fn check<'a>(
    hash: &[u8; 32],
    total: u32,
    wanted: &[u32],
    supplied: &mut &'a [u8],
) -> Result<Vec<&'a [u8]>, Missing> {
    fn up<'a>(
        from: u32,
        n: u32,
        wanted: &[u32],
        chunks: &[&[u8]],
        beside: &mut &'a [u8],
    ) -> Result<ChainingValue, Missing> {
        if wanted.is_empty() {
            let (hash, rest) = beside.split_first_chunk().ok_or(Missing)?;
            *beside = rest;
            return Ok(*hash);
        }
        if n == 1 {
            return Ok(leaf(from, chunks[0]));
        }
        let [l, r] = halves(from, n, wanted, chunks, beside)?;
        Ok(merge_subtrees_non_root(&l, &r, Mode::Hash))
    }
    fn halves<'a>(
        from: u32,
        n: u32,
        wanted: &[u32],
        chunks: &[&[u8]],
        beside: &mut &'a [u8],
    ) -> Result<[ChainingValue; 2], Missing> {
        let half = left(n);
        let at = wanted.partition_point(|w| *w < from + half);
        let ((wl, wr), (cl, cr)) = (wanted.split_at(at), chunks.split_at(at));
        let l = up(from, half, wl, cl, beside)?;
        Ok([l, up(from + half, n - half, wr, cr, beside)?])
    }
    if wanted.is_empty() || !in_order(wanted, total) {
        return Err(Missing);
    }
    let (chunks, mut rest) = supplied
        .split_at_checked(wanted.len() * CHUNK)
        .ok_or(Missing)?;
    let chunks: Vec<&[u8]> = chunks.chunks(CHUNK).collect();
    let found = if total == 1 {
        blake3::hash(chunks[0])
    } else {
        let [l, r] = halves(0, total, wanted, &chunks, &mut rest)?;
        merge_subtrees_root(&l, &r, Mode::Hash)
    };
    if found != *hash {
        return Err(Missing);
    }
    *supplied = rest;
    Ok(chunks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, SeedableRng, rngs::StdRng};

    fn file(n: u32) -> Vec<u8> {
        (0..n * CHUNK as u32 / 4)
            .flat_map(|i| i.wrapping_mul(0x9e37_79b9).to_le_bytes())
            .collect()
    }

    #[test]
    fn chunks_of_a_file_are_known_by_its_hash() {
        let mut rng = StdRng::seed_from_u64(3);
        for total in (1..40).chain([63, 64, 65, 200, 1023]) {
            let file = file(total);
            let hash = *blake3::hash(&file).as_bytes();
            for some in [1, 3, 17] {
                let wanted: Vec<u32> = (0..total)
                    .filter(|i| some == 1 || *i == total / 2 || rng.next_u32() % some == 0)
                    .collect();
                let mut given = supply(&file, &wanted);
                given.push(9);
                let mut rest = &given[..];
                let chunks = check(&hash, total, &wanted, &mut rest).unwrap();
                assert!(
                    chunks
                        .iter()
                        .zip(&wanted)
                        .all(|(c, w)| **c == file[*w as usize * CHUNK..][..CHUNK])
                );
                assert_eq!(rest, [9]);
            }
        }
    }

    #[test]
    fn nothing_else_is_taken_for_them() {
        let (total, wanted) = (77, [0, 5, 6, 40, 76]);
        let file = file(total);
        let hash = *blake3::hash(&file).as_bytes();
        let given = supply(&file, &wanted);
        let no = |total, wanted: &[u32], given: &[u8]| {
            assert_eq!(check(&hash, total, wanted, &mut &given[..]), Err(Missing))
        };
        assert!(check(&hash, total, &wanted, &mut &given[..]).is_ok());
        // Every bit of what is given counts
        for at in (0..given.len())
            .step_by(97)
            .chain(given.len() - 40..given.len())
        {
            let mut other = given.clone();
            other[at] ^= 1;
            no(total, &wanted, &other);
        }
        no(total, &wanted, &given[..given.len() - 1]);
        no(total, &wanted, &[]);
        // A chunk under another number, in another order, twice, beyond the end, or of a file of another length
        for other in [
            [1, 5, 6, 40, 76],
            [0, 5, 7, 40, 76],
            [5, 0, 6, 40, 76],
            [0, 5, 5, 40, 76],
            [0, 5, 6, 40, 77],
        ] {
            no(total, &other, &given);
        }
        for other in [76, 78, 128] {
            no(other, &wanted, &given);
        }
        let mut swapped = given.clone();
        swapped[CHUNK..3 * CHUNK].rotate_left(CHUNK);
        no(total, &wanted, &swapped);
        no(total, &[], &given);
        // Two hashes in place of a chunk: a leaf isn't a node
        let two = [leaf(0, &file[..CHUNK]), leaf(1, &file[CHUNK..2 * CHUNK])].concat();
        let both = *blake3::hash(&file[..2 * CHUNK]).as_bytes();
        assert_eq!(check(&both, 1, &[0], &mut &two[..]), Err(Missing));
    }
}
