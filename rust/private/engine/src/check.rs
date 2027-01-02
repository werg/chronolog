//! The check (docs/PRIVATE_COMPUTE_PHASE2-4.md §5.3 (5)). All sums of products since the last one become one sum with random factors from the ring of degree 45. It is
//! folded in two again and again, until one product is left. Its factors are shown under a mask. At the end one element is opened that has to be 0: in it is that product,
//! and everything that was opened since the last check.
//!
//! - **Why a wrong one is found:** if a claim is wrong by a number that isn't 0, the sum is right for at most one in `2^45` of its factor's values. If the sum is wrong, a
//!   fold makes it right for at most two in `2^45 - 1`. And the last element is 0 though something in it is wrong for at most one in `2^45` (`sum_rarely` and `fold_rarely`
//!   in proof/EngineMath.lean). Together that is less than `(2f + 4) / (2^45 - 1)` for `f` folds and the one with the mask.
//! - **Why it shows nothing:** the mask is one more product, `rho sigma`. It was fixed before any factor was known, so nobody can use it to make a wrong sum right, and
//!   it makes both factors that are shown uniform (`last_hides`).
//! - **Words of fewer bits:** sums modulo different powers of 2 can't be folded together, since a drawn seat's share modulo `2^8` is no share modulo `2^64`. So each width
//!   has a proof of its own, `w` bits wide. What has to be 0 can be added up: times `2^(64 - w)` it is a claim modulo `2^64`.
use crate::line::{Kind, Stop};
use crate::plan::folds;
use crate::scheme::{End, Round, Scheme};
use crate::tower::{embed, mul, Big};
use crate::word::{Bits, Word};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use chronolog_shares::dealing::{stream, Key};

/// Sums of products modulo one power of 2, and what they are claimed to be.
pub(crate) struct Sums<S: Scheme, W: Kind> {
    x: Vec<S::Share<W>>,
    y: Vec<S::Share<W>>,
    z: Vec<S::Share<W>>,
    /// Where the products of each claim end.
    ends: Vec<usize>,
}
pub(crate) struct Claims<S: Scheme, W: Kind> {
    sums: BTreeMap<u8, Sums<S, W>>,
    /// What has to be 0, in so many of its lowest bits.
    pub zeros: Vec<(S::Share<W>, u8)>,
}
impl<S: Scheme, W: Kind> Claims<S, W> {
    pub fn new() -> Self {
        Claims { sums: BTreeMap::new(), zeros: Vec::new() }
    }
    pub fn push(&mut self, pairs: impl Iterator<Item = (S::Share<W>, S::Share<W>)>, sum: S::Share<W>, bits: u8) {
        let at = self.sums.entry(bits).or_insert_with(|| Sums { x: Vec::new(), y: Vec::new(), z: Vec::new(), ends: Vec::new() });
        for (x, y) in pairs {
            at.x.push(x);
            at.y.push(y);
        }
        at.z.push(sum);
        at.ends.push(at.x.len());
    }
}

const FACTORS: &[u8] = b"chronolog-engine-factors/v1";
const FOLD: &[u8] = b"chronolog-engine-fold/v1";
const LAST: &[u8] = b"chronolog-engine-last/v1";

/// One of the `2^45` elements whose 45 coefficients are 0 or 1. Two of them differ by a unit.
fn short<W: Kind>(raw: u64) -> Big<W> {
    let bit = |i: usize| if (raw >> i) & 1 == 1 { W::one() } else { W::zero() };
    Big { parts: core::array::from_fn(|i| crate::ring::Elem { c0: bit(5 * i), c1: bit(5 * i + 1), c2: bit(5 * i + 2), c3: bit(5 * i + 3), c4: bit(5 * i + 4) }) }
}
/// One of those that aren't 0. That the first 8 numbers are all 0 has a chance of `2^-360`.
fn fold_by<W: Kind>(key: &Key) -> Big<W> {
    let all = stream(key, FOLD, 8);
    short(all.iter().map(|r| r & ((1 << 45) - 1)).find(|r| *r != 0).unwrap_or(1))
}

struct Proof<S: Scheme, W: Kind> {
    bits: u8,
    x: Vec<S::Large<W>>,
    y: Vec<S::Large<W>>,
    /// Claimed: `x y + mu rho sigma`
    z: S::Large<W>,
    rho: S::Large<W>,
    sigma: S::Large<W>,
    mu: Big<W>,
}
impl<S: Scheme, W: Kind> Proof<S, W> {
    fn new(bits: u8, rho: S::Large<W>, sigma: S::Large<W>) -> Self {
        Proof { bits, x: Vec::new(), y: Vec::new(), z: S::nothing::<W>(), rho, sigma, mu: Big::one() }
    }
    fn cover(&mut self) -> Vec<S::Local<W>> {
        S::wide::<W>(&[self.rho], &[self.sigma])
    }
    fn begin(&mut self, sums: &Sums<S, W>, cover: &[S::Share<W>], key: &Key) -> Result<(), Stop> {
        self.z = S::large::<W>(cover).ok_or(Stop::Broken)?;
        let mut from = 0;
        for ((z, end), raw) in sums.z.iter().zip(&sums.ends).zip(stream(key, FACTORS, sums.z.len())) {
            let factor = short(raw);
            self.z = S::near::<W>(&self.z, &S::grow::<W>(z, &Big::one()), &factor);
            for (x, y) in sums.x[from..*end].iter().zip(&sums.y[from..*end]) {
                self.x.push(S::grow::<W>(x, &factor));
                self.y.push(S::grow::<W>(y, &Big::one()));
            }
            from = *end;
        }
        if self.x.is_empty() {
            self.x.push(S::nothing::<W>());
            self.y.push(S::nothing::<W>());
        }
        Ok(())
    }
    /// What a fold needs, `x0 y1` and `x1 y0`, or nothing if there is nothing left to fold.
    fn cross(&mut self) -> Vec<S::Local<W>> {
        if self.x.len() < 2 {
            return Vec::new();
        }
        if self.x.len() % 2 == 1 {
            self.x.push(S::nothing::<W>());
            self.y.push(S::nothing::<W>());
        }
        let half = self.x.len() / 2;
        let mut out = S::wide::<W>(&self.x[..half], &self.y[half..]);
        out.extend(S::wide::<W>(&self.x[half..], &self.y[..half]));
        out
    }
    fn fold(&mut self, got: &[S::Share<W>], key: &Key) -> Result<(), Stop> {
        if got.is_empty() {
            return Ok(());
        }
        let l = fold_by(key);
        let half = self.x.len() / 2;
        self.x = (0..half).map(|i| S::near::<W>(&self.x[i], &self.x[half + i], &l)).collect();
        self.y = (0..half).map(|i| S::near::<W>(&self.y[half + i], &self.y[i], &l)).collect();
        self.join(got, &l)?;
        self.mu = mul(&self.mu, &l);
        Ok(())
    }
    fn join(&mut self, got: &[S::Share<W>], l: &Big<W>) -> Result<(), Stop> {
        let (left, right) = got.split_at(got.len() / 2);
        let (left, right) = (S::large::<W>(left).ok_or(Stop::Broken)?, S::large::<W>(right).ok_or(Stop::Broken)?);
        self.z = S::near::<W>(&left, &S::near::<W>(&self.z, &right, l), l);
        Ok(())
    }
    /// The last fold, of the product that is left with the mask's: `x mu sigma` and `rho y`.
    fn last(&mut self) -> Vec<S::Local<W>> {
        self.sigma = S::near::<W>(&S::nothing::<W>(), &self.sigma, &self.mu);
        let mut out = S::wide::<W>(&self.x, &[self.sigma]);
        out.extend(S::wide::<W>(&[self.rho], &self.y));
        out
    }
    fn close(&mut self, got: &[S::Share<W>], key: &Key) -> Result<(), Stop> {
        let l = fold_by(key);
        self.join(got, &l)?;
        self.x[0] = S::near::<W>(&self.x[0], &self.rho, &l);
        self.y[0] = S::near::<W>(&self.sigma, &self.y[0], &l);
        Ok(())
    }
}

/// What the proofs of one kind of number send in a round, and how much of it is each one's.
fn all<S: Scheme, W: Kind>(proofs: &mut [Proof<S, W>], f: impl Fn(&mut Proof<S, W>) -> Vec<S::Local<W>>) -> (Vec<(S::Local<W>, u8)>, Vec<usize>) {
    let (mut out, mut counts) = (Vec::new(), Vec::new());
    for p in proofs {
        let mine = f(p);
        counts.push(mine.len());
        out.extend(mine.into_iter().map(|l| (l, p.bits)));
    }
    (out, counts)
}
/// Gives each proof its own of what came back.
fn each<S: Scheme, W: Kind>(
    proofs: &mut [Proof<S, W>],
    counts: &[usize],
    got: &[S::Share<W>],
    mut f: impl FnMut(usize, &mut Proof<S, W>, &[S::Share<W>]) -> Result<(), Stop>,
) -> Result<(), Stop> {
    let mut rest = got;
    for (i, (p, n)) in proofs.iter_mut().zip(counts).enumerate() {
        let (mine, others) = rest.split_at_checked(*n).ok_or(Stop::Broken)?;
        rest = others;
        f(i, p, mine)?;
    }
    Ok(())
}

/// The factors of what has to be 0 beside so many proofs. They don't depend on how many there are.
pub(crate) fn zero_factors<W: Kind>(key: &Key, proofs: usize, zeros: usize) -> Vec<Big<W>> {
    stream(key, LAST, 3 * proofs + zeros).split_off(3 * proofs).into_iter().map(short).collect()
}
/// All that has to be 0, with a random factor each: for each proof `x` and `y` without what was shown of them, and `z` without the product of what was shown. `cover` is added
/// as it is.
fn ends<S: Scheme, W: Kind>(
    s: &S,
    proofs: &[Proof<S, W>],
    shown: &[Big<W>],
    zeros: &[(S::Share<W>, u8)],
    cover: &[S::Share<W>],
    key: &Key,
) -> Option<End<S::Large<W>, W>> {
    if proofs.is_empty() && zeros.is_empty() {
        return None;
    }
    let mut end = End { shown: S::nothing::<W>(), opened: S::large::<W>(cover).unwrap_or(S::nothing::<W>()), by: Vec::with_capacity(proofs.len()) };
    for ((p, seen), f) in proofs.iter().zip(shown.chunks_exact(2)).zip(stream(key, LAST, 3 * proofs.len()).chunks_exact(3)) {
        let shade = grown(&W::shade(p.bits));
        let by = [0, 1, 2].map(|i| mul(&short(f[i]), &shade));
        for (held, seen, f) in [(&p.x[0], seen[0], by[0]), (&p.y[0], seen[1], by[1]), (&S::nothing::<W>(), mul(&seen[0], &seen[1]), by[2])] {
            end.shown = S::near::<W>(&end.shown, &s.without::<W>(held, &seen), &f);
        }
        end.opened = S::near::<W>(&end.opened, &p.z, &by[2]);
        end.by.push(by);
    }
    for ((zero, bits), f) in zeros.iter().zip(zero_factors(key, proofs.len(), zeros.len())) {
        end.opened = S::near::<W>(&end.opened, &S::grow::<W>(&S::by::<W>(zero, &W::shade(*bits)), &Big::one()), &f);
    }
    Some(end)
}
fn grown<W: Kind>(w: &W) -> Big<W> {
    embed(&crate::ring::embed(*w))
}

/// `Ok` if everything is as claimed and every seat says so. Nothing of a segment may leave the group before, and no random bit may be used.
pub(crate) async fn check<S: Scheme>(s: &mut S, words: Claims<S, u64>, lanes: Claims<S, Bits>) -> Result<(), Stop> {
    let kinds = [!(words.sums.is_empty() && words.zeros.is_empty()), !(lanes.sums.is_empty() && lanes.zeros.is_empty())];
    if kinds == [false; 2] || s.skip() {
        return Ok(());
    }
    let mut w = Vec::new();
    for bits in words.sums.keys() {
        w.push(Proof::<S, u64>::new(*bits, s.random_words(*bits)?, s.random_words(*bits)?));
    }
    let mut b = Vec::new();
    for bits in lanes.sums.keys() {
        b.push(Proof::<S, Bits>::new(*bits, s.random_lanes()?, s.random_lanes()?));
    }
    let (word_sums, lane_sums): (Vec<_>, Vec<_>) = (words.sums.values().collect(), lanes.sums.values().collect());
    let (mut shown_words, mut shown_lanes) = (Vec::new(), Vec::new());
    let (mut cover, mut lane_cover) = (Vec::new(), Vec::new());
    if S::COVERED || !(w.is_empty() && b.is_empty()) {
        // The masks' products are fixed before any factor is known
        let ((tw, nw), (tb, nb)) = (all(&mut w, Proof::<S, u64>::cover), all(&mut b, Proof::<S, Bits>::cover));
        let got = s.round(Round::<S> { covers: kinds, ..Round::<S>::of(tw, tb) }).await?;
        (cover, lane_cover) = (got.covers, got.lane_covers);
        if !(w.is_empty() && b.is_empty()) {
            let key = s.coin().await?;
            each(&mut w, &nw, &got.claims, |i, p, mine| p.begin(word_sums[i], mine, &key))?;
            each(&mut b, &nb, &got.lane_claims, |i, p, mine| p.begin(lane_sums[i], mine, &key))?;
        }
    }
    if !(w.is_empty() && b.is_empty()) {
        let longest = w.iter().map(|p| p.x.len()).chain(b.iter().map(|p| p.x.len())).max().unwrap_or(0);
        for _ in 0..folds(longest) {
            let ((tw, nw), (tb, nb)) = (all(&mut w, Proof::<S, u64>::cross), all(&mut b, Proof::<S, Bits>::cross));
            let got = s.round(Round::<S>::of(tw, tb)).await?;
            let key = s.coin().await?;
            each(&mut w, &nw, &got.claims, |_, p, mine| p.fold(mine, &key))?;
            each(&mut b, &nb, &got.lane_claims, |_, p, mine| p.fold(mine, &key))?;
        }
        let ((tw, nw), (tb, nb)) = (all(&mut w, Proof::<S, u64>::last), all(&mut b, Proof::<S, Bits>::last));
        let got = s.round(Round::<S>::of(tw, tb)).await?;
        let key = s.coin().await?;
        each(&mut w, &nw, &got.claims, |_, p, mine| p.close(mine, &key))?;
        each(&mut b, &nb, &got.lane_claims, |_, p, mine| p.close(mine, &key))?;
        let covered_words: Vec<_> = w.iter().flat_map(|p| [(p.x[0], p.bits), (p.y[0], p.bits)]).collect();
        let covered_lanes: Vec<_> = b.iter().flat_map(|p| [p.x[0], p.y[0]]).collect();
        (shown_words, shown_lanes) = s.show(&covered_words, &covered_lanes).await?;
    }
    let key = s.coin().await?;
    let left_words = ends(s, &w, &shown_words, &words.zeros, &cover, &key);
    let left_lanes = ends(s, &b, &shown_lanes, &lanes.zeros, &lane_cover, &key);
    s.vanish(left_words, left_lanes).await?;
    s.agree().await?;
    s.passed();
    Ok(())
}
