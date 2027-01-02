//! New shares for a new group, from `2t + 1` seats of the old one (§6.6). Nobody puts a word together on the way, and an old share and a new one say nothing to each other.
//!
//! Each holder deals each of its shares as if it were the word. With that it deals 64 random words and 64 times 0, for bits too, and the sums of all holders' hide what the two
//! checks open: that the new shares are of words, and that each holder dealt its own share (`chronolog_shares::dealing::Renewal`). One honest holder is enough for that.
//!
//! **A renewal that fails names nobody.** The old shares stay good, so the group can try again with other holders. Who gave up a seat erases its shares only after the new group
//! said that its checks passed.
use crate::life::Dealt;
use crate::ring::{self, Elem};
use crate::word::Bits;
use alloc::vec::Vec;
use chronolog_engine::Shares;
use chronolog_shares::dealing::{deal, dealing_rows, lines, nothing_over, picks, read_shares, right, share_bytes, stream, Key, Lane, Opener, Renewal, LINES, SHARE_BYTES};

const DEAL: &[u8] = b"chronolog-life-renew/v1";

/// Random elements, for one purpose each.
fn random<W: Lane>(seed: &Key, purpose: u8, count: usize) -> Vec<Elem<W>> {
    let raw = stream(seed, &[DEAL, &[0, purpose]].concat(), 5 * count);
    raw.chunks_exact(5).map(|c| Elem { c0: W::of(c[0]), c1: W::of(c[1]), c2: W::of(c[2]), c3: W::of(c[3]), c4: W::of(c[4]) }).collect()
}
/// A seat's shares of bits, in lanes of 64.
fn in_lanes(bits: &[u8]) -> Vec<Elem<Bits>> {
    let lane = |bits: &[u8]| {
        let at = |c: u8| Bits { lanes: bits.iter().enumerate().fold(0, |sum, (i, b)| sum | u64::from((b >> c) & 1) << i) };
        Elem { c0: at(0), c1: at(1), c2: at(2), c3: at(3), c4: at(4) }
    };
    bits.chunks(64).map(lane).collect()
}

/// One holder's part: a message for each seat of the new group, which has `n` seats and degree `t`. `seed` is a new one from the device's source of random numbers.
pub fn hand_over(held: &Dealt, t: u8, n: u8, seed: &Key) -> Option<Vec<Vec<u8>>> {
    let mut out: Vec<Vec<u8>> = (0..n).map(|_| Vec::new()).collect();
    hand(&held.words, t, n, seed, 0, &mut out)?;
    hand(&in_lanes(&held.bits), t, n, seed, 2, &mut out)?;
    Some(out)
}
fn hand<W: Lane>(held: &[Elem<W>], t: u8, n: u8, seed: &Key, purpose: u8, out: &mut [Vec<u8>]) -> Option<()> {
    let rows = dealing_rows::<W>(t, n)?;
    // After the shares come words that nobody knows, and then as many times 0
    let mut values = held.to_vec();
    values.extend(random::<W>(seed, purpose, LINES).iter().map(|e| ring::embed(e.c0)));
    values.extend((0..LINES).map(|_| ring::zero()));
    let masks = random::<W>(seed, purpose + 1, values.len() * t as usize);
    let mut all: Vec<Vec<Elem<W>>> = (0..n).map(|_| Vec::with_capacity(values.len())).collect();
    for (value, mask) in values.iter().zip(masks.chunks_exact(t as usize)) {
        let from = [&[*value][..], mask].concat();
        for (to, share) in all.iter_mut().zip(mask.iter().copied().chain(deal(&rows, &from)?)) {
            to.push(share);
        }
    }
    out.iter_mut().zip(all).for_each(|(out, shares)| out.extend(share_bytes(&shares)));
    Some(())
}

/// What a new seat shows of the check: its shares of the lines, of words and of bits, and of what has to be 0.
#[derive(Clone)]
pub struct Checks {
    words: [Vec<Elem<u64>>; 2],
    lanes: [Vec<Elem<Bits>>; 2],
}
/// A new seat that got its messages.
pub struct Heir {
    words: Half<u64>,
    lanes: Half<Bits>,
    bits: usize,
}
struct Half<W> {
    shares: Vec<Elem<W>>,
    covers: Vec<Elem<W>>,
    excesses: Vec<Elem<W>>,
    zeros: Vec<Elem<W>>,
}
impl<W: Lane> Half<W> {
    /// `dealt`: what each holder dealt to this seat, in their order.
    fn new(renewal: &Renewal<W>, dealt: &[Vec<Elem<W>>], count: usize) -> Option<Half<W>> {
        let column = |i: usize| dealt.iter().map(|d| d[i]).collect::<Vec<_>>();
        let summed = |from: usize| (from..from + LINES).map(|i| column(i).iter().fold(ring::zero(), |sum, e| ring::add(&sum, e))).collect();
        let shares = (0..count).map(|i| renewal.share(&column(i))).collect::<Option<_>>()?;
        let excesses = (0..count).map(|i| renewal.excesses(&column(i))).collect::<Option<Vec<_>>>()?.concat();
        Some(Half { shares, covers: summed(count), excesses, zeros: summed(count + LINES) })
    }
    fn shows(&self, closing: &Key, dealing: &Key) -> Option<[Vec<Elem<W>>; 2]> {
        let all = picks(closing, dealing, self.shares.len() + self.excesses.len());
        let (first, second) = all.split_at(self.shares.len());
        Some([lines(first, &self.shares, &self.covers)?, lines(second, &self.excesses, &self.zeros)?])
    }
}
impl Heir {
    /// `holders`: the old numbers of at least `2t + 1` seats, `t` the old degree, and `got` their messages to this seat in the same order. So many words and bits were dealt.
    /// None if somebody sent what is no such message.
    pub fn new(holders: &[u8], t: u8, got: &[Vec<u8>], words: usize, bits: usize) -> Option<Heir> {
        let lanes = bits.div_ceil(64);
        let cut = SHARE_BYTES * (words + 2 * LINES);
        if got.len() != holders.len() || got.iter().any(|m| m.len() != cut + SHARE_BYTES * (lanes + 2 * LINES)) {
            return None;
        }
        let of_words = got.iter().map(|m| read_shares(&m[..cut])).collect::<Option<Vec<_>>>()?;
        let of_lanes = got.iter().map(|m| read_shares(&m[cut..])).collect::<Option<Vec<_>>>()?;
        Some(Heir { words: Half::new(&Renewal::new(holders, t)?, &of_words, words)?, lanes: Half::new(&Renewal::new(holders, t)?, &of_lanes, lanes)?, bits })
    }
    /// What it shows to the others of the new group, sealed. `dealing` is a hash of all holders' messages, and `closing` something that was unknown when they were final.
    pub fn shows(&self, closing: &Key, dealing: &Key) -> Option<Checks> {
        Some(Checks { words: self.words.shows(closing, dealing)?, lanes: self.lanes.shows(closing, dealing)? })
    }
    /// The new shares, if all that the new seats `1` to `all.len()` showed is right. `t` is the new degree, and there are at least `2t + 1` of them: with fewer a wrong line
    /// could be made to fit.
    pub fn takes(self, t: u8, all: &[Checks]) -> Option<Dealt> {
        if all.len() < 2 * t as usize + 1 {
            return None;
        }
        let seats: Vec<u8> = (1..=all.len() as u8).collect();
        let (words, lanes) = (Opener::<u64>::new(&seats, t)?, Opener::<Bits>::new(&seats, t)?);
        let of = |which: usize| -> (Vec<_>, Vec<_>) { all.iter().map(|c| (c.words[which].clone(), c.lanes[which].clone())).unzip() };
        let ((w, b), (no_w, no_b)) = (of(0), of(1));
        if !(right(&words, &w) && right(&lanes, &b) && nothing_over(&words, &no_w) && nothing_over(&lanes, &no_b)) {
            return None;
        }
        let Shares { words, bits } = Shares::from_lanes(self.words.shares, &self.lanes.shares, self.bits)?;
        Some(Dealt { words, bits })
    }
}
