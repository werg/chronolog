//! `rep3-v1`: three seats, of which one may cheat (Araki and others 2016). A word is the sum of three parts, and the seat at place `p` has parts `p` and `p + 1`.
//! Part `p` of every random number comes from a key that the seats `p` and `p - 1` have in common.
use crate::line::{add_word, agree, greet, put, Kind, Line, Reader, Stop};
use crate::rep3::Pair;
use crate::ring::{self, Elem};
use crate::scheme::{End, Entered, Got, Round, Scheme};
use crate::seat::Shares;
use crate::steps;
use crate::tower::Big;
use crate::word::{Bits, Word};
use alloc::vec;
use alloc::vec::Vec;
use chronolog_shares::dealing::{stream, Key};
use sha2::{Digest, Sha256};

const MASKS: &[u8] = b"chronolog-engine-masks/v1";
const COIN: &[u8] = b"chronolog-engine-coin/v1";

/// A key, and how often it was used.
struct Tap {
    key: Key,
    calls: u64,
}
impl Tap {
    fn draw(&mut self, count: usize) -> Vec<u64> {
        let tag = [MASKS, &[0], &self.calls.to_be_bytes()].concat();
        self.calls += 1;
        stream(&self.key, &tag, count)
    }
}

pub(crate) struct Three {
    line: Line,
    me: usize,
    own: Tap,
    next: Tap,
    seen: Sha256,
}

fn pieces<W: Kind>(b: &Big<W>) -> impl Iterator<Item = W> + '_ {
    b.parts.iter().flat_map(|e| [e.c0, e.c1, e.c2, e.c3, e.c4])
}
/// From 45 words.
fn whole<W: Kind>(w: &[W]) -> Big<W> {
    Big { parts: core::array::from_fn(|i| Elem { c0: w[5 * i], c1: w[5 * i + 1], c2: w[5 * i + 2], c3: w[5 * i + 3], c4: w[5 * i + 4] }) }
}
fn times<W: Kind>(l: &Big<W>, w: &W) -> Big<W> {
    Big { parts: core::array::from_fn(|i| ring::scale(&l.parts[i], w)) }
}

impl Three {
    pub async fn start(line: Line, me: usize, context: &Key, seed: &Key) -> Result<Three, Stop> {
        let keys = greet(&line, 3, me, context, seed).await?;
        let (own, next) = (Tap { key: keys[(me + 2) % 3], calls: 0 }, Tap { key: keys[(me + 1) % 3], calls: 0 });
        Ok(Three { line, me, own, next, seen: Sha256::new() })
    }
    fn random<W: Kind>(&mut self, count: usize) -> Vec<Pair<W>> {
        self.own.draw(count).into_iter().zip(self.next.draw(count)).map(|(a, b)| Pair { own: W::of(a), next: W::of(b) }).collect()
    }
    fn large_random<W: Kind>(&mut self) -> Pair<Big<W>> {
        let all = self.random::<W>(45);
        let part = |f: fn(&Pair<W>) -> W| whole(&all.iter().map(f).collect::<Vec<_>>());
        Pair { own: part(|p| p.own), next: part(|p| p.next) }
    }
    /// The next seat has parts `me + 1` and `me + 2`, so it lacks this seat's first. The one before lacks the second.
    fn both<W: Kind>(&self, out: &mut [Vec<u8>], all: &[Pair<W>]) {
        for p in all {
            put(&mut out[(self.me + 1) % 3], &p.own, 64);
            put(&mut out[(self.me + 2) % 3], &p.next, 64);
        }
    }
    fn told<W: Kind>(&self, readers: &mut [Reader<'_>], all: &[Pair<W>]) -> Result<Vec<Option<W>>, Stop> {
        all.iter().map(|p| Ok(steps::told(p, &readers[(self.me + 1) % 3].word::<W>(64)?, &readers[(self.me + 2) % 3].word(64)?))).collect()
    }
    /// Opens to each seat, from both of the others.
    async fn reveal(&mut self, words: &[Pair<u64>], lanes: &[Pair<Bits>]) -> Result<(Vec<u64>, Vec<Bits>), Stop> {
        let mut out = vec![Vec::new(); 3];
        self.both(&mut out, words);
        self.both(&mut out, lanes);
        let inn = self.line.swap(out).await;
        let mut readers = Reader::all(&inn);
        let (w, b) = (self.told(&mut readers, words)?, self.told(&mut readers, lanes)?);
        Reader::ends(&readers)?;
        let (w, b): (Option<Vec<_>>, Option<Vec<_>>) = (w.into_iter().collect(), b.into_iter().collect());
        Ok((w.ok_or(Stop::Check)?, b.ok_or(Stop::Check)?))
    }
}

impl Scheme for Three {
    type Share<W: Kind> = Pair<W>;
    type Local<W: Kind> = W;
    type Large<W: Kind> = Pair<Big<W>>;

    fn none<W: Kind>() -> Pair<W> {
        Pair { own: W::zero(), next: W::zero() }
    }
    /// All of it is part 1.
    fn known(&self, w: u64) -> Pair<u64> {
        Pair { own: if self.me == 0 { w } else { 0 }, next: if self.me == 2 { w } else { 0 } }
    }
    fn plus<W: Kind>(a: &Pair<W>, b: &Pair<W>) -> Pair<W> {
        Pair { own: a.own.plus(&b.own), next: a.next.plus(&b.next) }
    }
    fn by<W: Kind>(a: &Pair<W>, w: &W) -> Pair<W> {
        Pair { own: a.own.times(w), next: a.next.times(w) }
    }
    fn cut(a: &Pair<u64>, bits: u8) -> Pair<u64> {
        Pair { own: a.own & crate::line::low(bits), next: a.next & crate::line::low(bits) }
    }
    fn no_term<W: Kind>() -> W {
        W::zero()
    }
    fn term<W: Kind>(sum: &W, x: &Pair<W>, y: &Pair<W>) -> W {
        sum.plus(&steps::term(x, y))
    }

    fn one_bit(&self) -> u8 {
        [1, 0, 2][self.me]
    }
    fn gather(into: &mut Pair<Bits>, bit: u8, lane: usize) {
        into.own.lanes |= u64::from(bit & 1) << lane;
        into.next.lanes |= u64::from((bit >> 1) & 1) << lane;
    }
    fn scatter(from: &Pair<Bits>, lane: usize) -> u8 {
        ((from.own.lanes >> lane) & 1) as u8 | (((from.next.lanes >> lane) & 1) as u8) << 1
    }
    fn part_bit(&self, of: &Pair<u64>, part: u8, place: u8) -> u8 {
        let at = |here: bool, w: u64, to: u8| if here { (((w >> place) & 1) as u8) << to } else { 0 };
        at(self.me == part as usize, of.own, 0) | at((self.me + 1) % 3 == part as usize, of.next, 1)
    }
    fn part_word(&self, of: u8, part: u8) -> Pair<u64> {
        let at = |here: bool, bit: u8| if here { u64::from(bit & 1) } else { 0 };
        Pair { own: at(self.me == part as usize, of), next: at((self.me + 1) % 3 == part as usize, of >> 1) }
    }

    fn grow<W: Kind>(x: &Pair<W>, l: &Big<W>) -> Pair<Big<W>> {
        Pair { own: times(l, &x.own), next: times(l, &x.next) }
    }
    fn nothing<W: Kind>() -> Pair<Big<W>> {
        Pair { own: Big::zero(), next: Big::zero() }
    }
    fn near<W: Kind>(a: &Pair<Big<W>>, b: &Pair<Big<W>>, l: &Big<W>) -> Pair<Big<W>> {
        Pair { own: steps::near(&a.own, &b.own, l), next: steps::near(&a.next, &b.next, l) }
    }
    fn without<W: Kind>(&self, a: &Pair<Big<W>>, known: &Big<W>) -> Pair<Big<W>> {
        let at = |here: bool, w: &Big<W>| if here { w.minus(known) } else { *w };
        Pair { own: at(self.me == 0, &a.own), next: at(self.me == 2, &a.next) }
    }
    fn wide<W: Kind>(x: &[Pair<Big<W>>], y: &[Pair<Big<W>>]) -> Vec<W> {
        let mut sum = Big::zero();
        for (x, y) in x.iter().zip(y) {
            add_word(&mut sum, &steps::term(x, y));
        }
        pieces(&sum).collect()
    }
    fn large<W: Kind>(all: &[Pair<W>]) -> Option<Pair<Big<W>>> {
        let part = |f: fn(&Pair<W>) -> W| whole(&all.iter().map(f).collect::<Vec<_>>());
        (all.len() == 45).then(|| Pair { own: part(|p| p.own), next: part(|p| p.next) })
    }

    fn random_words(&mut self, _: u8) -> Result<Pair<Big<u64>>, Stop> {
        Ok(self.large_random())
    }
    fn random_lanes(&mut self) -> Result<Pair<Big<Bits>>, Stop> {
        Ok(self.large_random())
    }

    /// With two honest seats nobody can say which of the three lied.
    const COVERED: bool = false;
    /// Each part is with two seats already.
    async fn enter(&mut self, inputs: Shares<Pair<u64>>, _: &[u8]) -> Result<Entered<Self>, Stop> {
        Ok(Entered { inputs, zero_words: Vec::new(), zero_lanes: Vec::new() })
    }
    fn skip(&mut self) -> bool {
        false
    }
    fn passed(&mut self) {}

    /// Each seat sends its part of each product to the seat before it, and nothing else. Nobody is sent anything twice.
    async fn round(&mut self, r: Round<Self>) -> Result<Got<Self>, Stop> {
        if !(r.opens.is_empty() && r.blends.is_empty()) {
            return Err(Stop::Broken);
        }
        let (words, lanes) = (self.random::<u64>(r.words.len()), self.random::<Bits>(r.lanes.len()));
        let words: Vec<_> = r.words.iter().zip(&words).map(|((t, bits), m)| (steps::masked(t, &m.own, &m.next), *bits)).collect();
        let lanes: Vec<_> = r.lanes.iter().zip(&lanes).map(|((t, bits), m)| (steps::masked(t, &m.own, &m.next), *bits)).collect();
        let mut out = vec![Vec::new(); 3];
        let before = &mut out[(self.me + 2) % 3];
        words.iter().for_each(|(w, bits)| put(before, w, *bits));
        lanes.iter().for_each(|(w, bits)| put(before, w, *bits));
        let inn = self.line.swap(out).await;
        let mut readers = Reader::all(&inn);
        let next = &mut readers[(self.me + 1) % 3];
        let words: Vec<_> = words.iter().map(|(own, bits)| Ok(Pair { own: *own, next: next.word(*bits)? })).collect::<Result<_, Stop>>()?;
        let lanes: Vec<_> = lanes.iter().map(|(own, bits)| Ok(Pair { own: *own, next: next.word(*bits)? })).collect::<Result<_, Stop>>()?;
        Reader::ends(&readers)?;
        Ok(Got::of(words.clone(), lanes.clone(), words, lanes))
    }
    async fn coin(&mut self) -> Result<Key, Stop> {
        let hidden = self.random::<u64>(4);
        let (words, _) = self.reveal(&hidden, &[]).await?;
        let mut hash = Sha256::new().chain_update(COIN).chain_update([0]);
        words.iter().for_each(|w| hash.update(w.to_le_bytes()));
        Ok(hash.finalize().into())
    }
    /// Each seat gets the part that it lacks from the seat before it alone.
    async fn show(&mut self, words: &[(Pair<Big<u64>>, u8)], lanes: &[Pair<Big<Bits>>]) -> Result<(Vec<Big<u64>>, Vec<Big<Bits>>), Stop> {
        let mut out = vec![Vec::new(); 3];
        let next = &mut out[(self.me + 1) % 3];
        words.iter().for_each(|(p, bits)| pieces(&p.own).for_each(|w| put(next, &w, *bits)));
        lanes.iter().for_each(|p| pieces(&p.own).for_each(|w| put(next, &w, 64)));
        let inn = self.line.swap(out).await;
        let mut readers = Reader::all(&inn);
        let before = &mut readers[(self.me + 2) % 3];
        let words = words.iter().map(|(p, bits)| lacking(before, p, *bits)).collect::<Result<Vec<_>, _>>()?;
        let lanes = lanes.iter().map(|p| lacking(before, p, 64)).collect::<Result<Vec<_>, _>>()?;
        Reader::ends(&readers)?;
        words.iter().for_each(|b| pieces(b).for_each(|w| self.seen.update(w.to_le_bytes())));
        lanes.iter().for_each(|b| pieces(b).for_each(|w| self.seen.update(w.lanes.to_le_bytes())));
        Ok((words, lanes))
    }
    async fn vanish(&mut self, words: Option<End<Pair<Big<u64>>, u64>>, lanes: Option<End<Pair<Big<Bits>>, Bits>>) -> Result<(), Stop> {
        fn all<W: Kind>(end: Option<End<Pair<Big<W>>, W>>) -> Vec<Pair<W>> {
            end.map(|end| Three::near(&end.shown, &end.opened, &Big::one())).iter().flat_map(|p| pieces(&p.own).zip(pieces(&p.next)).map(|(own, next)| Pair { own, next }).collect::<Vec<_>>()).collect()
        }
        let (w, b) = self.reveal(&all(words), &all(lanes)).await?;
        if w.iter().all(|w| *w == 0) && b.iter().all(|b| b.lanes == 0) {
            Ok(())
        } else {
            Err(Stop::Check)
        }
    }
    async fn agree(&mut self) -> Result<(), Stop> {
        agree(&self.line, 3, self.me, &self.seen).await
    }
}

/// An element, cut to the bits that count: what two seats have above them may differ.
fn lacking<W: Kind>(before: &mut Reader<'_>, p: &Pair<Big<W>>, bits: u8) -> Result<Big<W>, Stop> {
    let mut all = Vec::with_capacity(45);
    for (a, b) in pieces(&p.own).zip(pieces(&p.next)) {
        all.push(W::of(a.plus(&b).plus(&before.word(bits)?).raw() & crate::line::low(bits)));
    }
    Ok(whole(&all))
}
