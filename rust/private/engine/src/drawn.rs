//! `gr32-v1`: `2t + 1` seats, of which `t` may cheat (Damgård and Nielsen 2007). A word is the value at 0 of a polynomial of degree `t` over `GR(2^64, 5)`, and a seat has
//! its value at its own point.
//!
//! **Exactly `2t + 1`:** then any values of the `t + 1` honest seats lie on one polynomial of degree `t`. Whatever a liar sends to whom, they hold shares of *some* word, and
//! no two of them ever send something that had to fit together (docs/PRIVATE_COMPUTE_PHASE2-4.md §2.4).
//!
//! **Given what was opened, each share is a sum** of what the dealers dealt to the seat, each times a number that everybody knows, and of what the owner dealt to it. So a run
//! can be gone through again with what one dealer dealt alone (`audit.rs`). `Link` is the only thing that is different then.
use crate::check::{check, Claims};
use crate::line::{elems, low, put_elem, Kind, Reader, Stop};
use crate::plan::{Need, SEGMENT};
use crate::ring::{self, Elem};
use crate::scheme::{End, Entered, Got, Round, Scheme};
use crate::seat::Shares;
use crate::shamir::{dot, weights};
use crate::steps;
use crate::tower::{self, Big};
use crate::word::{Bits, Word};
use alloc::vec;
use alloc::vec::Vec;
use chronolog_shares::dealing::{Key, Opener};
use sha2::{Digest, Sha256};

const DEAL: &[u8] = b"chronolog-engine-deal/v1";
const ZERO: &[u8] = b"chronolog-engine-zero/v1";
const COIN: &[u8] = b"chronolog-engine-coin/v1";

/// How many random words, and lanes of 64 random bits, an owner adds after its inputs, so that a seat which lied can be found (`audit.rs`).
pub const COVER: usize = 45;

// ---- What the seats' points give ----

/// For one kind of number. Nothing of it is secret.
pub(crate) struct Rows<W> {
    /// From all seats' shares to the value at 0, of a polynomial of degree up to `2t`.
    pub word: Vec<Elem<W>>,
    /// Number `j` has the points' `j`-th powers. Any `t + 1` columns have an inverse, so `t + 1` honest dealers make all `t + 1` sums uniform (`mixed`).
    mix: Vec<Vec<Elem<W>>>,
    /// Where this seat deals: from its own share and those of the `t` seats after it to each of the other `t`.
    deal: Vec<Vec<Elem<W>>>,
    /// What makes this seat's share, of all others', one of 0.
    zero: Vec<Elem<W>>,
    pub opener: Opener<W>,
}
impl<W: Kind> Rows<W> {
    fn new(seats: &[u8], t: usize, me: usize) -> Option<Rows<W>> {
        let n = seats.len();
        let word = weights::<W>(seats, n, 0)?;
        let mut mix = vec![vec![ring::one(); n]];
        for j in 0..t {
            let next = mix[j].iter().zip(seats).map(|(p, s)| ring::mul(p, &ring::point(*s))).collect();
            mix.push(next);
        }
        let around: Vec<u8> = (0..n).map(|j| seats[(me + j) % n]).collect();
        let deal = around[t + 1..].iter().map(|x| weights(&around, t + 1, *x)).collect::<Option<_>>()?;
        let mine = ring::sub(&ring::zero(), &ring::inverse(&word[me]));
        let zero = word.iter().map(|w| ring::mul(w, &mine)).collect();
        Some(Rows { word, mix, deal, zero, opener: Opener::new(seats, t as u8)? })
    }
}
pub(crate) struct Tables {
    pub n: usize,
    pub t: usize,
    pub me: usize,
    pub words: Rows<u64>,
    pub lanes: Rows<Bits>,
}
impl Tables {
    pub fn new(seats: &[u8], t: usize, me: usize) -> Option<Tables> {
        Some(Tables { n: seats.len(), t, me, words: Rows::new(seats, t, me)?, lanes: Rows::new(seats, t, me)? })
    }
}

// ---- What is dealt ahead ----

/// How much of one kind of number the run needs.
pub(crate) struct Wants {
    /// How many bits of each random number count, the widest first, so that each batch of `t + 1` is as wide as its first.
    mixed: Vec<u8>,
    alone: Vec<u8>,
    zeros: usize,
    zeros_alone: usize,
}
impl Wants {
    /// Of words, and of bits.
    pub fn of(need: &Need) -> [Wants; 2] {
        let mut mixed: Vec<u8> = need.bits.iter().chain(&need.words).copied().collect();
        mixed.sort_unstable_by(|a, b| b.cmp(a));
        [
            Wants { mixed, alone: need.alone.clone(), zeros: need.zeros, zeros_alone: need.zeros_alone },
            Wants { mixed: vec![64; need.lanes], alone: vec![64; need.lanes_alone], zeros: need.zero_lanes, zeros_alone: need.zero_lanes_alone },
        ]
    }
    /// The width of each number that a seat deals.
    pub fn widths(&self, t: usize) -> Vec<u8> {
        self.mixed.chunks(t + 1).map(|c| c[0]).chain(self.alone.iter().copied()).collect()
    }
    pub fn zeros(&self, t: usize) -> usize {
        self.zeros.div_ceil(t + 1) + self.zeros_alone
    }
}

/// What one dealer dealt to one seat.
pub(crate) struct Col<W> {
    pub random: Vec<Elem<W>>,
    pub zeros: Vec<Elem<W>>,
}
pub(crate) struct Column {
    pub words: Col<u64>,
    pub lanes: Col<Bits>,
}

/// Dealing, by the seat of these tables.
pub(crate) struct Hand<'a> {
    pub tables: &'a Tables,
    pub keys: &'a [Key],
    pub seed: &'a Key,
}
impl Hand<'_> {
    /// Nobody sends anything: each dealer's shares for the others come from common keys, and its own is what makes the value 0. First what this seat deals to each, then what
    /// each deals to it.
    pub fn zeros<W: Kind>(&self, rows: &Rows<W>, kind: u8, count: usize) -> (Vec<Vec<Elem<W>>>, Vec<Vec<Elem<W>>>) {
        let (n, me) = (self.tables.n, self.tables.me);
        let from = |key: &Key, dealer: usize| elems::<W>(key, &[ZERO, &[0, kind, dealer as u8]].concat(), count);
        let mut gave: Vec<Vec<_>> = (0..n).map(|j| if j == me { vec![ring::zero(); count] } else { from(&self.keys[j], me) }).collect();
        let mut own = vec![ring::zero(); count];
        for (_, (theirs, by)) in gave.iter().zip(&rows.zero).enumerate().filter(|(j, _)| *j != me) {
            own.iter_mut().zip(theirs).for_each(|(sum, z)| *sum = ring::add(sum, &ring::mul(by, z)));
        }
        let got = (0..n).map(|i| if i == me { own.clone() } else { from(&self.keys[i], i) }).collect();
        gave[me] = own;
        (gave, got)
    }
    /// This seat's random elements, as it deals them to each: its own share is from its seed, those of the next `t` seats from common keys, and the others' go into messages.
    pub fn deal<W: Kind>(&self, rows: &Rows<W>, kind: u8, widths: &[u8], out: &mut [Vec<u8>]) -> Result<Vec<Vec<Elem<W>>>, Stop> {
        let (n, t, me) = (self.tables.n, self.tables.t, self.tables.me);
        let tag = [DEAL, &[0, kind, me as u8]].concat();
        let mut gave = vec![Vec::new(); n];
        gave[me] = elems::<W>(self.seed, &tag, widths.len());
        for to in (1..=t).map(|j| (me + j) % n) {
            gave[to] = elems(&self.keys[to], &tag, widths.len());
        }
        for (b, bits) in widths.iter().enumerate() {
            let values: Vec<_> = (0..=t).map(|j| gave[(me + j) % n][b]).collect();
            for (j, row) in rows.deal.iter().enumerate() {
                let to = (me + t + 1 + j) % n;
                let share = dot(row, &values).ok_or(Stop::Broken)?;
                put_elem(&mut out[to], &share, *bits);
                gave[to].push(share);
            }
        }
        Ok(gave)
    }
    /// What each seat dealt to this one.
    pub fn dealt<W: Kind>(&self, own: &[Elem<W>], kind: u8, widths: &[u8], readers: &mut [Reader<'_>]) -> Result<Vec<Vec<Elem<W>>>, Stop> {
        let (n, t, me) = (self.tables.n, self.tables.t, self.tables.me);
        (0..n)
            .map(|i| {
                if i == me {
                    Ok(own.to_vec())
                } else if (me + n - i) % n <= t {
                    Ok(elems(&self.keys[i], &[DEAL, &[0, kind, i as u8]].concat(), widths.len()))
                } else {
                    widths.iter().map(|bits| readers[i].elem(*bits)).collect()
                }
            })
            .collect()
    }
}

/// Numbers of one kind, made ahead and not used yet.
struct Pool<W> {
    /// Shares of hidden random elements, by how many of their bits count.
    random: Vec<Vec<Elem<W>>>,
    alone: Vec<Vec<Elem<W>>>,
    /// Shares of 0 on polynomials of degree `2t`.
    zeros: Vec<Elem<W>>,
    zeros_alone: Vec<Elem<W>>,
}
fn added<W: Kind>(all: impl Iterator<Item = Elem<W>>) -> Elem<W> {
    all.fold(ring::zero(), |sum, e| ring::add(&sum, &e))
}
impl<W: Kind> Pool<W> {
    /// Sums of what all dealt: `t + 1` of each batch, or one. A dealer that isn't there dealt 0.
    fn filled(rows: &Rows<W>, wants: &Wants, t: usize, columns: &[Option<&Col<W>>]) -> Pool<W> {
        let sums = |of: fn(&Col<W>) -> &[Elem<W>], batches: usize, alone: usize| -> (Vec<Elem<W>>, Vec<Elem<W>>) {
            let dealt: Vec<Option<&[Elem<W>]>> = columns.iter().map(|c| c.map(of)).collect();
            let mixed = |b: usize, row: &Vec<Elem<W>>| added(dealt.iter().zip(row).filter_map(|(d, by)| d.map(|d| ring::mul(&d[b], by))));
            (
                (0..batches).flat_map(|b| rows.mix.iter().map(move |row| (b, row))).map(|(b, row)| mixed(b, row)).collect(),
                (batches..batches + alone).map(|b| added(dealt.iter().filter_map(|d| d.map(|d| d[b])))).collect(),
            )
        };
        let by_width = |widths: &[u8], all: Vec<Elem<W>>| {
            let mut out = vec![Vec::new(); 65];
            widths.iter().zip(all).for_each(|(bits, e)| out[*bits as usize].push(e));
            out
        };
        let (random, alone) = sums(|c| &c.random, wants.mixed.len().div_ceil(t + 1), wants.alone.len());
        let (zeros, zeros_alone) = sums(|c| &c.zeros, wants.zeros.div_ceil(t + 1), wants.zeros_alone);
        Pool { random: by_width(&wants.mixed, random), alone: by_width(&wants.alone, alone), zeros, zeros_alone }
    }
    fn take(&mut self, bits: u8) -> Result<Elem<W>, Stop> {
        self.random[bits as usize].pop().ok_or(Stop::Broken)
    }
    fn take_alone(&mut self, bits: u8) -> Result<Elem<W>, Stop> {
        self.alone[bits as usize].pop().ok_or(Stop::Broken)
    }
    fn zero(&mut self) -> Result<Elem<W>, Stop> {
        self.zeros.pop().ok_or(Stop::Broken)
    }
    fn large(&mut self, bits: u8) -> Result<Big<W>, Stop> {
        let all = (0..9).map(|_| self.take_alone(bits)).collect::<Result<Vec<_>, _>>()?;
        whole(&all).ok_or(Stop::Broken)
    }
    fn sizes(&self) -> Vec<usize> {
        self.random.iter().chain(&self.alone).chain([&self.zeros, &self.zeros_alone]).map(Vec::len).collect()
    }
    fn cut(&mut self, sizes: &[usize]) {
        self.random.iter_mut().chain(&mut self.alone).chain([&mut self.zeros, &mut self.zeros_alone]).zip(sizes).for_each(|(all, size)| all.truncate(*size));
    }
}
pub(crate) struct Pools {
    words: Pool<u64>,
    lanes: Pool<Bits>,
    /// Shares of hidden random bits, each as a word, by how many bits of it count.
    bits: Vec<Vec<Elem<u64>>>,
}
impl Pools {
    pub fn filled(tables: &Tables, wants: &[Wants; 2], columns: &[Option<&Column>]) -> Pools {
        let words: Vec<_> = columns.iter().map(|c| c.map(|c| &c.words)).collect();
        let lanes: Vec<_> = columns.iter().map(|c| c.map(|c| &c.lanes)).collect();
        Pools {
            words: Pool::filled(&tables.words, &wants[0], tables.t, &words),
            lanes: Pool::filled(&tables.lanes, &wants[1], tables.t, &lanes),
            bits: vec![Vec::new(); 65],
        }
    }
    /// How much there is, and back to where there was less. A check uses none of the random bits.
    pub fn sizes(&self) -> [Vec<usize>; 2] {
        [self.words.sizes(), self.lanes.sizes()]
    }
    pub fn cut(&mut self, sizes: &[Vec<usize>; 2]) {
        self.words.cut(&sizes[0]);
        self.lanes.cut(&sizes[1]);
    }
    fn take_bit(&mut self, bits: u8) -> Result<Elem<u64>, Stop> {
        self.bits[bits as usize].pop().ok_or(Stop::Broken)
    }
}

// ---- What is opened ----

/// A share that goes to the seat which opens it.
pub(crate) struct Up<W> {
    pub share: Elem<W>,
    /// What is taken from the number that was said. The rest is what the check is told.
    mask: Elem<W>,
    pub zero: Elem<W>,
    pub bits: u8,
    /// Whether the hidden number is a word. If anything else is said, the check has to fail.
    word: bool,
}
impl<W: Kind> Up<W> {
    fn product(product: &Elem<W>, mask: Elem<W>, zero: Elem<W>, bits: u8) -> Up<W> {
        Up { share: steps::sent(product, &mask, &zero), mask, zero, bits, word: false }
    }
    /// A share as it is. Without itself it has to be 0.
    fn plain(share: Elem<W>, bits: u8, word: bool) -> Up<W> {
        Up { share, mask: share, zero: ring::zero(), bits, word }
    }
    pub fn counts(&self, said: &Elem<W>) -> Elem<W> {
        if self.word {
            ring::embed(said.c0)
        } else {
            *said
        }
    }
    pub fn claim(&self, said: &Elem<W>) -> Elem<W> {
        steps::kept(&self.counts(said), &self.mask)
    }
}
pub(crate) struct Open<W> {
    pub said: Elem<W>,
    /// `Up::claim` of it, for a seat that computes.
    pub claim: Elem<W>,
}
pub(crate) type Opens = (Vec<Open<u64>>, Vec<Open<Bits>>);
pub(crate) type Elems = (Vec<Elem<u64>>, Vec<Elem<Bits>>);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shown {
    Coin,
    Factors,
    End,
}
/// How a seat hears from the others: `live.rs` from themselves, and `audit.rs` from what was written down.
pub(crate) trait Link {
    /// Two rounds: each number goes to one seat, in turn, which adds up and tells everybody.
    async fn open(&mut self, words: &[Up<u64>], lanes: &[Up<Bits>]) -> Result<Opens, Stop>;
    /// One round, to each seat from all others, and refused unless all shares lie on one polynomial of degree `t`. So many bits of each count.
    async fn reveal(&mut self, what: Shown, words: &[(Elem<u64>, u8)], lanes: &[(Elem<Bits>, u8)]) -> Result<Elems, Stop>;
    async fn vanish(&mut self, words: Option<End<Big<u64>, u64>>, lanes: Option<End<Big<Bits>, Bits>>) -> Result<(), Stop>;
    async fn agree(&mut self) -> Result<(), Stop>;
    fn skip(&mut self, pools: &mut Pools) -> bool;
    fn passed(&mut self, pools: &Pools);
}

pub(crate) struct Drawn<L> {
    pools: Pools,
    link: L,
    /// What the owner added. It goes into the first check after the inputs came in.
    cover: Option<(Big<u64>, Big<Bits>)>,
}

/// A bit's share from the word's: modulo 2.
fn packed(e: &Elem<u64>) -> u8 {
    [e.c0, e.c1, e.c2, e.c3, e.c4].iter().enumerate().fold(0, |sum, (i, c)| sum | ((c & 1) as u8) << i)
}
fn cut_elem<W: Kind>(e: &Elem<W>, bits: u8) -> Elem<W> {
    let cut = |w: &W| W::of(w.raw() & low(bits));
    Elem { c0: cut(&e.c0), c1: cut(&e.c1), c2: cut(&e.c2), c3: cut(&e.c3), c4: cut(&e.c4) }
}
fn gathered(into: &mut Elem<Bits>, bit: u8, lane: usize) {
    for (i, c) in [&mut into.c0, &mut into.c1, &mut into.c2, &mut into.c3, &mut into.c4].into_iter().enumerate() {
        c.lanes |= u64::from((bit >> i) & 1) << lane;
    }
}
pub(crate) fn whole<W: Kind>(pieces: &[Elem<W>]) -> Option<Big<W>> {
    Some(Big { parts: pieces.try_into().ok()? })
}

/// A seat's shares of the circuit's inputs, its bits in lanes of up to 64, and of what the owner added.
pub(crate) struct Given {
    pub words: Vec<Elem<u64>>,
    pub lanes: Vec<(Elem<Bits>, u8)>,
    pub cover: Option<(Big<u64>, Big<Bits>)>,
}
impl Given {
    /// Of `words` words the circuit has. What is over is the cover, or there is none (`seat.rs`).
    pub fn new(shares: &Shares<Elem<u64>>, words: usize) -> Option<Given> {
        let covered = shares.words.len() > words;
        let (words, more) = shares.words.split_at_checked(words)?;
        let (bits, more_bits) = shares.bits.split_at_checked(shares.bits.len().checked_sub(if covered { 64 * COVER } else { 0 })?)?;
        let in_lanes = |bits: &[u8]| -> Vec<(Elem<Bits>, u8)> {
            let lane = |bits: &[u8]| {
                let mut e = ring::zero();
                bits.iter().enumerate().for_each(|(i, b)| gathered(&mut e, *b, i));
                (e, bits.len() as u8)
            };
            bits.chunks(64).map(lane).collect()
        };
        let more_lanes: Vec<_> = in_lanes(more_bits).into_iter().map(|(e, _)| e).collect();
        let cover = if covered { Some((of_words(more)?, of_words(&more_lanes)?)) } else { None };
        Some(Given { words: words.to_vec(), lanes: in_lanes(bits), cover })
    }
}
/// One element of the ring of degree 45 from as many words.
fn of_words<W: Kind>(words: &[Elem<W>]) -> Option<Big<W>> {
    let small = |five: &[Elem<W>]| added(five.iter().enumerate().map(|(b, w)| ring::mul(w, &ring::point(1 << b))));
    whole(&words.chunks(5).map(small).collect::<Vec<_>>())
}
/// 32 bytes from a hidden number that was revealed.
pub(crate) fn coin(e: &Elem<u64>) -> Key {
    let mut hash = Sha256::new().chain_update(COIN).chain_update([0]);
    [e.c0, e.c1, e.c2, e.c3, e.c4].iter().for_each(|w| hash.update(w.to_le_bytes()));
    hash.finalize().into()
}

impl<L: Link> Drawn<L> {
    /// Makes the random bits, and checks them. None of what is made ahead depends on an input.
    pub async fn start(pools: Pools, link: L, bits: &[u8]) -> Result<Self, Stop> {
        let mut s = Drawn { pools, link, cover: None };
        s.make_bits(bits).await?;
        Ok(s)
    }
    /// Random bits. For a hidden random `u`, `q = u^2 + u` is opened. Its two solutions are `u` and `-1 - u`, and nobody knows which of them `steps::root` found. That is
    /// the bit. **They are checked before the first is used:** with a wrong `q`, the "bit" is none, and the word that it has to hide shows through.
    async fn make_bits(&mut self, widths: &[u8]) -> Result<(), Stop> {
        let mut hidden = Vec::with_capacity(widths.len());
        let mut up = Vec::with_capacity(widths.len());
        for bits in widths {
            let (u, zero) = (self.pools.words.take(*bits)?, self.pools.words.zero()?);
            // u^2 + u, where u is its own mask
            up.push(Up::product(&ring::mul(&u, &u), u, zero, *bits));
            hidden.push(u);
        }
        if up.is_empty() {
            return Ok(());
        }
        let (squares, _) = self.link.open(&up, &[]).await?;
        for ((widths, hidden), squares) in widths.chunks(SEGMENT).zip(hidden.chunks(SEGMENT)).zip(squares.chunks(SEGMENT)) {
            let mut claims = Claims::<Self, u64>::new();
            for ((bits, u), q) in widths.iter().zip(hidden).zip(squares) {
                claims.push(core::iter::once((*u, *u)), q.claim, *bits);
                // If there is none somebody lied, and the check says so
                let root = steps::root(&q.said).unwrap_or(steps::Root { v: ring::zero(), w: ring::zero() });
                self.pools.bits[*bits as usize].push(steps::random_bit(&root, u));
            }
            check::<Self>(self, claims, Claims::new()).await?;
        }
        Ok(())
    }
}

impl<L: Link> Scheme for Drawn<L> {
    type Share<W: Kind> = Elem<W>;
    type Local<W: Kind> = Elem<W>;
    type Large<W: Kind> = Big<W>;

    fn none<W: Kind>() -> Elem<W> {
        ring::zero()
    }
    fn known(&self, w: u64) -> Elem<u64> {
        ring::embed(w)
    }
    fn plus<W: Kind>(a: &Elem<W>, b: &Elem<W>) -> Elem<W> {
        ring::add(a, b)
    }
    fn by<W: Kind>(a: &Elem<W>, w: &W) -> Elem<W> {
        ring::scale(a, w)
    }
    fn cut(a: &Elem<u64>, bits: u8) -> Elem<u64> {
        cut_elem(a, bits)
    }
    fn no_term<W: Kind>() -> Elem<W> {
        ring::zero()
    }
    fn term<W: Kind>(sum: &Elem<W>, x: &Elem<W>, y: &Elem<W>) -> Elem<W> {
        ring::add(sum, &ring::mul(x, y))
    }

    fn one_bit(&self) -> u8 {
        1
    }
    fn gather(into: &mut Elem<Bits>, bit: u8, lane: usize) {
        gathered(into, bit, lane);
    }
    fn scatter(from: &Elem<Bits>, lane: usize) -> u8 {
        [&from.c0, &from.c1, &from.c2, &from.c3, &from.c4].iter().enumerate().fold(0, |sum, (i, c)| sum | (((c.lanes >> lane) & 1) as u8) << i)
    }
    /// The plan has none for drawn seats.
    fn part_bit(&self, _: &Elem<u64>, _: u8, _: u8) -> u8 {
        0
    }
    fn part_word(&self, _: u8, _: u8) -> Elem<u64> {
        ring::zero()
    }

    fn grow<W: Kind>(x: &Elem<W>, l: &Big<W>) -> Big<W> {
        tower::scale(l, x)
    }
    fn nothing<W: Kind>() -> Big<W> {
        Big::zero()
    }
    fn near<W: Kind>(a: &Big<W>, b: &Big<W>, l: &Big<W>) -> Big<W> {
        steps::near(a, b, l)
    }
    fn without<W: Kind>(&self, a: &Big<W>, known: &Big<W>) -> Big<W> {
        a.minus(known)
    }
    fn wide<W: Kind>(x: &[Big<W>], y: &[Big<W>]) -> Vec<Elem<W>> {
        let mut sum = Big::zero();
        for (x, y) in x.iter().zip(y) {
            sum = steps::near(&sum, x, y);
        }
        sum.parts.to_vec()
    }
    fn large<W: Kind>(pieces: &[Elem<W>]) -> Option<Big<W>> {
        whole(pieces)
    }

    fn random_words(&mut self, bits: u8) -> Result<Big<u64>, Stop> {
        self.pools.words.large(bits)
    }
    fn random_lanes(&mut self) -> Result<Big<Bits>, Stop> {
        self.pools.lanes.large(64)
    }

    const COVERED: bool = true;
    /// Each input is opened under a mask, and what was said without the mask is its share from then on. So a wrong share of the owner's word matters in one place, where the
    /// seats can look for it afterwards.
    async fn enter(&mut self, inputs: Shares<Elem<u64>>, widths: &[u8]) -> Result<Entered<Self>, Stop> {
        let given = Given::new(&inputs, widths.len()).ok_or(Stop::Broken)?;
        self.cover = given.cover;
        let (mut words, mut masks) = (Vec::with_capacity(widths.len()), Vec::with_capacity(widths.len()));
        for (x, bits) in given.words.iter().zip(widths) {
            let m = self.pools.words.take(*bits)?;
            words.push(Up::plain(ring::add(x, &m), *bits, false));
            masks.push(m);
        }
        let (mut lanes, mut lane_masks) = (Vec::with_capacity(given.lanes.len()), Vec::with_capacity(given.lanes.len()));
        for (x, bits) in &given.lanes {
            let m = self.pools.lanes.take(64)?;
            lanes.push(Up::plain(ring::add(x, &m), *bits, false));
            lane_masks.push(m);
        }
        if words.is_empty() && lanes.is_empty() {
            return Ok(Entered { inputs: Shares { words: Vec::new(), bits: Vec::new() }, zero_words: Vec::new(), zero_lanes: Vec::new() });
        }
        let (said, said_lanes) = self.link.open(&words, &lanes).await?;
        let mut bits = Vec::new();
        for ((open, m), up) in said_lanes.iter().zip(&lane_masks).zip(&lanes) {
            let e = steps::kept(&open.said, m);
            bits.extend((0..up.bits as usize).map(|i| Self::scatter(&e, i)));
        }
        Ok(Entered {
            inputs: Shares { words: said.iter().zip(&masks).map(|(open, m)| steps::kept(&open.said, m)).collect(), bits },
            zero_words: said.iter().zip(&words).map(|(open, up)| (open.claim, up.bits)).collect(),
            zero_lanes: said_lanes.iter().zip(&lanes).map(|(open, up)| (open.claim, up.bits)).collect(),
        })
    }
    fn skip(&mut self) -> bool {
        self.link.skip(&mut self.pools)
    }
    fn passed(&mut self) {
        self.link.passed(&self.pools);
    }

    async fn round(&mut self, r: Round<Self>) -> Result<Got<Self>, Stop> {
        let mut words = Vec::with_capacity(r.words.len() + r.opens.len());
        for (product, bits) in &r.words {
            words.push(Up::product(product, self.pools.words.take(*bits)?, self.pools.words.zero()?, *bits));
        }
        // A word of h bits under h random bits, modulo 2^h
        let mut hiding = Vec::with_capacity(r.opens.len());
        for (x, h) in &r.opens {
            let bits = (0..*h).map(|i| self.pools.take_bit(round8(h - i))).collect::<Result<Vec<_>, _>>()?;
            let share = bits.iter().enumerate().fold(*x, |sum, (i, b)| ring::add(&sum, &ring::scale(b, &(1 << i))));
            words.push(Up::plain(share, *h, true));
            hiding.push(bits);
        }
        let mut lanes = Vec::with_capacity(r.lanes.len());
        for (product, bits) in &r.lanes {
            lanes.push(Up::product(product, self.pools.lanes.take(64)?, self.pools.lanes.zero()?, *bits));
        }
        let mut turned = Vec::with_capacity(r.blends.len());
        for blends in r.blends.chunks(64) {
            let mut share = ring::zero();
            for (i, (bit, width)) in blends.iter().enumerate() {
                let b = self.pools.take_bit(*width)?;
                gathered(&mut share, bit ^ packed(&b), i);
                turned.push(b);
            }
            lanes.push(Up::plain(share, blends.len() as u8, true));
        }
        // Products of nothing. Their shares are as random as any, and 0
        let (covers, lane_covers) = (words.len(), lanes.len());
        let more = if r.covers == [false; 2] { None } else { self.cover.take() };
        let (more, more_lanes) = more.unwrap_or((Big::zero(), Big::zero()));
        if r.covers[0] {
            for more in &more.parts {
                let mask = ring::add(&self.pools.words.take_alone(64)?, more);
                words.push(Up::product(&ring::zero(), mask, self.pools.words.zeros_alone.pop().ok_or(Stop::Broken)?, 64));
            }
        }
        if r.covers[1] {
            for more in &more_lanes.parts {
                let mask = ring::add(&self.pools.lanes.take_alone(64)?, more);
                lanes.push(Up::product(&ring::zero(), mask, self.pools.lanes.zeros_alone.pop().ok_or(Stop::Broken)?, 64));
            }
        }

        let (said, said_lanes) = self.link.open(&words, &lanes).await?;

        fn share<W: Kind>(said: &[Open<W>], up: &[Up<W>]) -> Vec<Elem<W>> {
            said.iter().zip(up).map(|(open, up)| steps::kept(&open.said, &up.mask)).collect()
        }
        fn claims<W: Kind>(said: &[Open<W>]) -> Vec<Elem<W>> {
            said.iter().map(|open| open.claim).collect()
        }
        let (products, lane_products) = (r.words.len(), r.lanes.len());
        let mut got = Got::of(
            share(&said[..products], &words),
            share(&said_lanes[..lane_products], &lanes),
            claims(&said[..products]),
            claims(&said_lanes[..lane_products]),
        );
        got.covers = claims(&said[covers..]);
        got.lane_covers = claims(&said_lanes[lane_covers..]);
        for ((open, up), bits) in said[products..covers].iter().zip(&words[products..]).zip(&hiding) {
            got.zero_words.push((open.claim, up.bits));
            // x = m + !r + 1, bit by bit
            let known = |i: usize| ((open.said.c0 >> i) & 1) as u8;
            let mut out: Vec<u8> = bits.iter().enumerate().map(|(i, b)| (packed(b) ^ 1) & 0u8.wrapping_sub(known(i))).collect();
            out.extend(bits.iter().enumerate().map(|(i, b)| packed(b) ^ 1 ^ known(i)));
            got.opens.push(out);
        }
        for ((open, up), bits) in said_lanes[lane_products..lane_covers].iter().zip(&lanes[lane_products..]).zip(turned.chunks(64)) {
            got.zero_lanes.push((open.claim, up.bits));
            got.blends.extend(bits.iter().enumerate().map(|(i, b)| steps::blend(&((open.said.c0.lanes >> i) & 1), b)));
        }
        Ok(got)
    }
    async fn coin(&mut self) -> Result<Key, Stop> {
        let hidden = self.pools.words.take_alone(64)?;
        let (e, _) = self.link.reveal(Shown::Coin, &[(hidden, 64)], &[]).await?;
        Ok(coin(e.first().ok_or(Stop::Broken)?))
    }
    async fn show(&mut self, words: &[(Big<u64>, u8)], lanes: &[Big<Bits>]) -> Result<(Vec<Big<u64>>, Vec<Big<Bits>>), Stop> {
        let words: Vec<_> = words.iter().flat_map(|(b, bits)| b.parts.map(|share| (share, *bits))).collect();
        let lanes: Vec<_> = lanes.iter().flat_map(|b| b.parts.map(|share| (share, 64))).collect();
        let (w, b) = self.link.reveal(Shown::Factors, &words, &lanes).await?;
        let (w, b): (Option<Vec<_>>, Option<Vec<_>>) = (w.chunks(9).map(whole).collect(), b.chunks(9).map(whole).collect());
        Ok((w.ok_or(Stop::Broken)?, b.ok_or(Stop::Broken)?))
    }
    async fn vanish(&mut self, words: Option<End<Big<u64>, u64>>, lanes: Option<End<Big<Bits>, Bits>>) -> Result<(), Stop> {
        self.link.vanish(words, lanes).await
    }
    async fn agree(&mut self) -> Result<(), Stop> {
        self.link.agree().await
    }
}

/// Widths of random numbers and of hidden products are whole bytes.
pub(crate) fn round8(bits: u8) -> u8 {
    bits.div_ceil(8) * 8
}
