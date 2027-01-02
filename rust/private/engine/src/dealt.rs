//! How an owner deals to a drawn group, and what each seat makes of its part. The numbers alone: who may read which bytes is sealed outside (packages/derivations/src/split/drawn-dealing.ts).
//!
//! Seats 1 to `t` get a key in place of their shares. They are random, so a key says them all. The shares of the seats above follow from these and from what is hidden: 40 bytes for each
//! word, and as many for 64 bits.
use crate::ring::{embed, Elem};
use crate::seat::Shares;
use crate::word::Bits;
use alloc::vec::Vec;
use chronolog_shares::dealing::{deal, dealing_rows, read_shares, seeded, share_bytes, stream, Key, Lane, SHARE_BYTES};

const SEEDS: &[u8] = b"chronolog-group-seeds/v1";

/// That of the words, and that of the bits: a seed serves one kind of word.
fn seeds(key: &Key) -> [Key; 2] {
    let raw = stream(key, SEEDS, 8);
    let seed = |from: usize| {
        let mut out = [0; 32];
        for (to, w) in out.chunks_exact_mut(8).zip(&raw[from..]) {
            to.copy_from_slice(&w.to_le_bytes());
        }
        out
    };
    [seed(0), seed(4)]
}

/// For each seat above `t`, in order, its shares of `words` and of `bits` (one in each byte). `keys` are those of seats 1 to `t`. **They serve once:** with the same ones for other numbers any two
/// dealings show how these differ.
pub fn dealt(t: u8, n: u8, words: &[u64], bits: &[u8], keys: &[Key]) -> Option<Vec<Vec<u8>>> {
    if t == 0 || keys.len() != t as usize || bits.iter().any(|b| *b > 1) {
        return None;
    }
    let lanes: Vec<Bits> = bits.chunks(64).map(|c| Bits { lanes: c.iter().enumerate().fold(0, |lane, (i, b)| lane | u64::from(*b) << i) }).collect();
    let seeds: Vec<[Key; 2]> = keys.iter().map(seeds).collect();
    let (a, b) = (above(t, n, words, seeds.iter().map(|s| &s[0]))?, above(t, n, &lanes, seeds.iter().map(|s| &s[1]))?);
    Some(a.iter().zip(&b).map(|(words, lanes)| [share_bytes(words), share_bytes(lanes)].concat()).collect())
}
fn above<'a, W: Lane>(t: u8, n: u8, hidden: &[W], seeds: impl Iterator<Item = &'a Key>) -> Option<Vec<Vec<Elem<W>>>> {
    let rows = dealing_rows::<W>(t, n)?;
    let known: Vec<Vec<Elem<W>>> = seeds.map(|seed| seeded(seed, hidden.len())).collect::<Option<_>>()?;
    let mut out: Vec<Vec<Elem<W>>> = rows.iter().map(|_| Vec::with_capacity(hidden.len())).collect();
    for (i, w) in hidden.iter().enumerate() {
        let values: Vec<Elem<W>> = core::iter::once(embed(*w)).chain(known.iter().map(|shares| shares[i])).collect();
        for (seat, share) in out.iter_mut().zip(deal(&rows, &values)?) {
            seat.push(share);
        }
    }
    Some(out)
}

/// A seat's shares of so many words and bits, from its key if it is one of the first `t`, or from what `dealt` gave for it. No text is both: shares are never 32 bytes.
pub fn held(text: &[u8], words: usize, bits: usize) -> Option<Shares<Elem<u64>>> {
    let count = bits.div_ceil(64);
    let (words, lanes) = if let Ok(key) = <&Key>::try_from(text) {
        let [a, b] = seeds(key);
        (seeded(&a, words)?, seeded::<Bits>(&b, count)?)
    } else {
        let (a, b) = text.split_at_checked(words.checked_mul(SHARE_BYTES)?)?;
        (read_shares(a)?, read_shares::<Bits>(b)?)
    };
    if lanes.len() != count {
        return None;
    }
    Shares::from_lanes(words, &lanes, bits)
}
