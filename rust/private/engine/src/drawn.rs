//! `gr32-v1`: `2t + 1` seats, of which `t` may cheat (Damgård and Nielsen 2007). A word is the value at 0 of a polynomial of degree `t` over `GR(2^64, 5)`, and a seat has
//! its value at its own point.
//!
//! **Exactly `2t + 1`:** then any values of the `t + 1` honest seats lie on one polynomial of degree `t`. Whatever a liar sends to whom, they hold shares of *some* word, and
//! no two of them ever send something that had to fit together (docs/PRIVATE_COMPUTE_PHASE2-4.md §2.4).
use crate::check::{check, Claims};
use crate::line::{agree, bytes_of, elems, greet, low, put, put_elem, Kind, Line, Reader, Stop};
use crate::plan::{Need, SEGMENT};
use crate::ring::{self, Elem};
use crate::scheme::{Got, Round, Scheme};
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

/// What the seats' points give, for one kind of number. Nothing of it is secret.
struct Rows<W> {
    /// From all seats' shares to the value at 0, of a polynomial of degree up to `2t`.
    word: Vec<Elem<W>>,
    /// Number `j` has the points' `j`-th powers. Any `t + 1` columns have an inverse, so `t + 1` honest dealers make all `t + 1` sums uniform (`mixed`).
    mix: Vec<Vec<Elem<W>>>,
    /// Where this seat deals: from its own share and those of the `t` seats after it to each of the other `t`.
    deal: Vec<Vec<Elem<W>>>,
    /// What makes this seat's share, of all others', one of 0.
    zero: Vec<Elem<W>>,
    opener: Opener<W>,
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

/// A share that goes to the seat which opens it.
struct Up<W> {
    share: Elem<W>,
    bits: u8,
    /// What comes back is a word, and not any element.
    word: bool,
}

pub(crate) struct Drawn {
    line: Line,
    me: usize,
    n: usize,
    t: usize,
    words: Rows<u64>,
    lanes: Rows<Bits>,
    keys: Vec<Key>,
    seen: Sha256,
    /// Who opens next.
    turn: usize,
    /// Shares of hidden random elements, by how many of their bits count.
    random: Vec<Vec<Elem<u64>>>,
    random_lanes: Vec<Elem<Bits>>,
    /// Shares of 0 on polynomials of degree `2t`.
    zeros: Vec<Elem<u64>>,
    zero_lanes: Vec<Elem<Bits>>,
    /// Shares of hidden random bits, each as a word, by how many bits of it count.
    bits: Vec<Vec<Elem<u64>>>,
}

/// A bit's share from the word's: modulo 2.
fn packed(e: &Elem<u64>) -> u8 {
    [e.c0, e.c1, e.c2, e.c3, e.c4].iter().enumerate().fold(0, |sum, (i, c)| sum | ((c & 1) as u8) << i)
}
fn cut_elem<W: Kind>(e: &Elem<W>, bits: u8) -> Elem<W> {
    let cut = |w: &W| W::of(w.raw() & low(bits));
    Elem { c0: cut(&e.c0), c1: cut(&e.c1), c2: cut(&e.c2), c3: cut(&e.c3), c4: cut(&e.c4) }
}

impl Drawn {
    /// Makes ahead all that the run needs, and checks it. None of it depends on an input.
    pub async fn start(line: Line, seats: &[u8], t: usize, me: usize, context: &Key, seed: &Key, need: &Need) -> Result<Drawn, Stop> {
        let n = seats.len();
        let (words, lanes) = (Rows::new(seats, t, me).ok_or(Stop::Broken)?, Rows::new(seats, t, me).ok_or(Stop::Broken)?);
        let keys = greet(&line, n, me, context, seed).await?;
        let mut s = Drawn {
            line,
            me,
            n,
            t,
            words,
            lanes,
            keys,
            seen: Sha256::new(),
            turn: 0,
            random: vec![Vec::new(); 65],
            random_lanes: Vec::new(),
            zeros: Vec::new(),
            zero_lanes: Vec::new(),
            bits: vec![Vec::new(); 65],
        };
        s.zeros = s.make_zeros(&s.words, 0, need.zeros);
        s.zero_lanes = s.make_zeros(&s.lanes, 1, need.zero_lanes);
        s.make_random(seed, need).await?;
        s.make_bits(&need.bits).await?;
        Ok(s)
    }

    /// Whether a dealer's shares for a seat come from their common key, in place of a message.
    fn seeded(&self, dealer: usize, seat: usize) -> bool {
        (seat + self.n - dealer) % self.n <= self.t
    }
    /// Sums of what all dealt, `t + 1` of each batch: `dealt[i]` are dealer `i`'s shares for this seat.
    fn mixed<W: Kind>(&self, rows: &Rows<W>, dealt: &[Vec<Elem<W>>], batches: usize) -> Vec<Elem<W>> {
        let mut out = Vec::with_capacity(batches * (self.t + 1));
        for b in 0..batches {
            let column: Vec<_> = dealt.iter().map(|d| d[b]).collect();
            out.extend(rows.mix.iter().filter_map(|row| dot(row, &column)));
        }
        out
    }
    /// Nobody sends anything: each dealer's shares for the others come from common keys, and its own is what makes the value 0.
    fn make_zeros<W: Kind>(&self, rows: &Rows<W>, kind: u8, count: usize) -> Vec<Elem<W>> {
        let batches = count.div_ceil(self.t + 1);
        let from = |key: &Key, dealer: usize| elems::<W>(key, &[ZERO, &[0, kind, dealer as u8]].concat(), batches);
        let mut own = vec![ring::zero(); batches];
        for j in (0..self.n).filter(|&j| j != self.me) {
            for (sum, z) in own.iter_mut().zip(from(&self.keys[j], self.me)) {
                *sum = ring::add(sum, &ring::mul(&rows.zero[j], &z));
            }
        }
        let dealt: Vec<Vec<_>> = (0..self.n).map(|i| if i == self.me { own.clone() } else { from(&self.keys[i], i) }).collect();
        self.mixed(rows, &dealt, batches)
    }
    /// Deals this seat's random elements: puts into the messages what no common key gives, and returns its own shares.
    fn deal<W: Kind>(&self, rows: &Rows<W>, kind: u8, seed: &Key, widths: &[u8], out: &mut [Vec<u8>]) -> Result<Vec<Elem<W>>, Stop> {
        let tag = [DEAL, &[0, kind, self.me as u8]].concat();
        let mut from = vec![elems::<W>(seed, &tag, widths.len())];
        from.extend((1..=self.t).map(|j| elems(&self.keys[(self.me + j) % self.n], &tag, widths.len())));
        for (b, bits) in widths.iter().enumerate() {
            let values: Vec<_> = from.iter().map(|f| f[b]).collect();
            for (j, row) in rows.deal.iter().enumerate() {
                put_elem(&mut out[(self.me + self.t + 1 + j) % self.n], &dot(row, &values).ok_or(Stop::Broken)?, *bits);
            }
        }
        Ok(from.swap_remove(0))
    }
    fn dealt<W: Kind>(&self, own: Vec<Elem<W>>, kind: u8, widths: &[u8], readers: &mut [Reader<'_>]) -> Result<Vec<Vec<Elem<W>>>, Stop> {
        let mut own = Some(own);
        (0..self.n)
            .map(|i| {
                if i == self.me {
                    own.take().ok_or(Stop::Broken)
                } else if self.seeded(i, self.me) {
                    Ok(elems(&self.keys[i], &[DEAL, &[0, kind, i as u8]].concat(), widths.len()))
                } else {
                    widths.iter().map(|bits| readers[i].elem(*bits)).collect()
                }
            })
            .collect()
    }
    /// One round. Each seat deals random elements, and sums of them are random if `t + 1` dealers are honest. What a liar deals only adds a number that it knows.
    async fn make_random(&mut self, seed: &Key, need: &Need) -> Result<(), Stop> {
        // The widest first, so that each batch is as wide as its first
        let mut wanted: Vec<u8> = need.bits.iter().chain(&need.words).copied().collect();
        wanted.sort_unstable_by(|a, b| b.cmp(a));
        let widths: Vec<u8> = wanted.chunks(self.t + 1).map(|c| c[0]).collect();
        let whole = vec![64; need.lanes.div_ceil(self.t + 1)];
        if widths.is_empty() && whole.is_empty() {
            return Ok(());
        }
        let mut out = vec![Vec::new(); self.n];
        let words = self.deal(&self.words, 0, seed, &widths, &mut out)?;
        let lanes = self.deal(&self.lanes, 1, seed, &whole, &mut out)?;
        let inn = self.line.swap(out).await;
        let mut readers = Reader::all(&inn);
        let words = self.dealt(words, 0, &widths, &mut readers)?;
        let lanes = self.dealt(lanes, 1, &whole, &mut readers)?;
        Reader::ends(&readers)?;
        let made = self.mixed(&self.words, &words, widths.len());
        for (bits, e) in wanted.iter().zip(made) {
            self.random[*bits as usize].push(e);
        }
        self.random_lanes = self.mixed(&self.lanes, &lanes, whole.len());
        Ok(())
    }
    /// Random bits. For a hidden random `u`, `q = u^2 + u` is opened. Its two solutions are `u` and `-1 - u`, and nobody knows which of them `steps::root` found. That is
    /// the bit. **They are checked before the first is used:** with a wrong `q`, the "bit" is none, and the word that it has to hide shows through.
    async fn make_bits(&mut self, widths: &[u8]) -> Result<(), Stop> {
        let mut hidden = Vec::with_capacity(widths.len());
        let mut up = Vec::with_capacity(widths.len());
        for bits in widths {
            let (u, zero) = (self.take(*bits)?, self.zeros.pop().ok_or(Stop::Broken)?);
            up.push(Up { share: steps::sent(&ring::mul(&u, &u), &u, &zero), bits: *bits, word: false });
            hidden.push(u);
        }
        if up.is_empty() {
            return Ok(());
        }
        let (squares, _) = self.opened(&up, &[]).await?;
        for ((widths, hidden), squares) in widths.chunks(SEGMENT).zip(hidden.chunks(SEGMENT)).zip(squares.chunks(SEGMENT)) {
            let mut claims = Claims::<Drawn, u64>::new();
            for ((bits, u), q) in widths.iter().zip(hidden).zip(squares) {
                claims.push(core::iter::once((*u, *u)), steps::kept(q, u), *bits);
                let root = steps::root(q).ok_or(Stop::Check)?;
                self.bits[*bits as usize].push(steps::random_bit(&root, u));
            }
            check::<Drawn>(self, claims, Claims::new()).await?;
        }
        Ok(())
    }
    fn take(&mut self, bits: u8) -> Result<Elem<u64>, Stop> {
        self.random[bits as usize].pop().ok_or(Stop::Broken)
    }
    fn take_bit(&mut self, bits: u8) -> Result<Elem<u64>, Stop> {
        self.bits[bits as usize].pop().ok_or(Stop::Broken)
    }

    /// Two rounds: each number goes to one seat, in turn, which adds up and tells everybody. It uses all `2t + 1` shares, and has none to compare them with.
    async fn opened(&mut self, words: &[Up<u64>], lanes: &[Up<Bits>]) -> Result<(Vec<Elem<u64>>, Vec<Elem<Bits>>), Stop> {
        let (n, me, turn) = (self.n, self.me, self.turn);
        let opens = |i: usize| (turn + i) % n;
        let count = words.len() + lanes.len();
        self.turn = opens(count);
        let mut out = vec![Vec::new(); n];
        words.iter().enumerate().for_each(|(i, u)| put_elem(&mut out[opens(i)], &u.share, u.bits));
        lanes.iter().enumerate().for_each(|(i, u)| put_elem(&mut out[opens(words.len() + i)], &u.share, u.bits));
        let mine = core::mem::take(&mut out[me]);
        let mut inn = self.line.swap(out).await;
        inn[me] = mine;
        let mut readers = Reader::all(&inn);
        let mut said = Vec::new();
        for (_, u) in words.iter().enumerate().filter(|(i, _)| opens(*i) == me) {
            say(&mut said, &self.words.word, &mut readers, u)?;
        }
        for (_, u) in lanes.iter().enumerate().filter(|(i, _)| opens(words.len() + *i) == me) {
            say(&mut said, &self.lanes.word, &mut readers, u)?;
        }
        Reader::ends(&readers)?;
        let mut out = vec![said.clone(); n];
        out[me] = Vec::new();
        let mut inn = self.line.swap(out).await;
        inn[me] = said;
        let mut readers = Reader::all(&inn);
        let words = words.iter().enumerate().map(|(i, u)| heard(&mut readers[opens(i)], u, &mut self.seen)).collect::<Result<_, _>>()?;
        let first = count - lanes.len();
        let lanes = lanes.iter().enumerate().map(|(i, u)| heard(&mut readers[opens(first + i)], u, &mut self.seen)).collect::<Result<_, _>>()?;
        Reader::ends(&readers)?;
        Ok((words, lanes))
    }
    /// One round, to each seat from all others, and refused unless all shares lie on one polynomial of degree `t`. The honest seats' alone say which one that is.
    async fn reveal(&mut self, words: &[Elem<u64>], lanes: &[Elem<Bits>]) -> Result<(Vec<Elem<u64>>, Vec<Elem<Bits>>), Stop> {
        let mut mine = Vec::new();
        words.iter().for_each(|e| put_elem(&mut mine, e, 64));
        lanes.iter().for_each(|e| put_elem(&mut mine, e, 64));
        let mut out = vec![mine.clone(); self.n];
        out[self.me] = Vec::new();
        let mut inn = self.line.swap(out).await;
        inn[self.me] = mine;
        let mut readers = Reader::all(&inn);
        let mut w = Vec::with_capacity(words.len());
        for _ in words {
            w.push(self.words.opener.open(&readers.iter_mut().map(|r| r.elem(64)).collect::<Result<Vec<_>, _>>()?));
        }
        let mut b = Vec::with_capacity(lanes.len());
        for _ in lanes {
            b.push(self.lanes.opener.open(&readers.iter_mut().map(|r| r.elem(64)).collect::<Result<Vec<_>, _>>()?));
        }
        Reader::ends(&readers)?;
        let (w, b): (Option<Vec<_>>, Option<Vec<_>>) = (w.into_iter().collect(), b.into_iter().collect());
        Ok((w.ok_or(Stop::Check)?, b.ok_or(Stop::Check)?))
    }
}

/// Opens one number and writes it down for everybody.
fn say<W: Kind>(said: &mut Vec<u8>, row: &[Elem<W>], readers: &mut [Reader<'_>], u: &Up<W>) -> Result<(), Stop> {
    let shares = readers.iter_mut().map(|r| r.elem(u.bits)).collect::<Result<Vec<_>, _>>()?;
    let value = dot(row, &shares).ok_or(Stop::Broken)?;
    if u.word {
        put(said, &value.c0, u.bits);
    } else {
        put_elem(said, &value, u.bits);
    }
    Ok(())
}
fn heard<W: Kind>(reader: &mut Reader<'_>, u: &Up<W>, seen: &mut Sha256) -> Result<Elem<W>, Stop> {
    let e: Elem<W> = if u.word { ring::embed(reader.word(u.bits)?) } else { reader.elem(u.bits)? };
    for w in [&e.c0, &e.c1, &e.c2, &e.c3, &e.c4] {
        seen.update(&w.raw().to_le_bytes()[..bytes_of(u.bits)]);
    }
    Ok(e)
}

impl Scheme for Drawn {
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
        for (i, c) in [&mut into.c0, &mut into.c1, &mut into.c2, &mut into.c3, &mut into.c4].into_iter().enumerate() {
            c.lanes |= u64::from((bit >> i) & 1) << lane;
        }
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
        Some(Big { parts: pieces.try_into().ok()? })
    }

    fn random_words(&mut self, bits: u8) -> Result<Big<u64>, Stop> {
        let all = (0..9).map(|_| self.take(bits)).collect::<Result<Vec<_>, _>>()?;
        Self::large(&all).ok_or(Stop::Broken)
    }
    fn random_lanes(&mut self) -> Result<Big<Bits>, Stop> {
        let all = (0..9).map(|_| self.random_lanes.pop()).collect::<Option<Vec<_>>>().ok_or(Stop::Broken)?;
        Self::large(&all).ok_or(Stop::Broken)
    }

    async fn round(&mut self, r: Round<Self>) -> Result<Got<Self>, Stop> {
        let mut words = Vec::with_capacity(r.words.len() + r.opens.len());
        let mut masks = Vec::with_capacity(r.words.len());
        for (product, bits) in &r.words {
            let (m, zero) = (self.take(*bits)?, self.zeros.pop().ok_or(Stop::Broken)?);
            words.push(Up { share: steps::sent(product, &m, &zero), bits: *bits, word: false });
            masks.push(m);
        }
        // A word of h bits under h random bits, modulo 2^h
        let mut hiding = Vec::with_capacity(r.opens.len());
        for (x, h) in &r.opens {
            let bits = (0..*h).map(|i| self.take_bit(round8(h - i))).collect::<Result<Vec<_>, _>>()?;
            let share = bits.iter().enumerate().fold(*x, |sum, (i, b)| ring::add(&sum, &ring::scale(b, &(1 << i))));
            words.push(Up { share, bits: *h, word: true });
            hiding.push(bits);
        }
        let mut lanes = Vec::with_capacity(r.lanes.len());
        let mut lane_masks = Vec::with_capacity(r.lanes.len());
        for (product, bits) in &r.lanes {
            let (m, zero) = (self.random_lanes.pop().ok_or(Stop::Broken)?, self.zero_lanes.pop().ok_or(Stop::Broken)?);
            lanes.push(Up { share: steps::sent(product, &m, &zero), bits: *bits, word: false });
            lane_masks.push(m);
        }
        let mut turned = Vec::with_capacity(r.blends.len());
        for blends in r.blends.chunks(64) {
            let mut share = Self::none::<Bits>();
            for (i, (bit, width)) in blends.iter().enumerate() {
                let b = self.take_bit(*width)?;
                Self::gather(&mut share, bit ^ packed(&b), i);
                turned.push(b);
            }
            lanes.push(Up { share, bits: blends.len() as u8, word: true });
        }

        let (said, said_lanes) = self.opened(&words, &lanes).await?;

        let mut got = Got { words: Vec::new(), lanes: Vec::new(), opens: Vec::new(), blends: Vec::new(), zero_words: Vec::new(), zero_lanes: Vec::new() };
        got.words = said.iter().zip(&masks).map(|(e, m)| steps::kept(e, m)).collect();
        for ((m, up), bits) in said[masks.len()..].iter().zip(&words[masks.len()..]).zip(&hiding) {
            got.zero_words.push((steps::kept(&up.share, m), up.bits));
            // x = m + !r + 1, bit by bit
            let known = |i: usize| ((m.c0 >> i) & 1) as u8;
            let mut out: Vec<u8> = bits.iter().enumerate().map(|(i, b)| (packed(b) ^ 1) & 0u8.wrapping_sub(known(i))).collect();
            out.extend(bits.iter().enumerate().map(|(i, b)| packed(b) ^ 1 ^ known(i)));
            got.opens.push(out);
        }
        got.lanes = said_lanes.iter().zip(&lane_masks).map(|(e, m)| steps::kept(e, m)).collect();
        for ((c, up), bits) in said_lanes[lane_masks.len()..].iter().zip(&lanes[lane_masks.len()..]).zip(turned.chunks(64)) {
            got.zero_lanes.push((steps::kept(&up.share, c), up.bits));
            got.blends.extend(bits.iter().enumerate().map(|(i, b)| steps::blend(&((c.c0.lanes >> i) & 1), b)));
        }
        Ok(got)
    }
    async fn coin(&mut self) -> Result<Key, Stop> {
        let hidden = self.take(64)?;
        let (e, _) = self.reveal(&[hidden], &[]).await?;
        let mut hash = Sha256::new().chain_update(COIN).chain_update([0]);
        [e[0].c0, e[0].c1, e[0].c2, e[0].c3, e[0].c4].iter().for_each(|w| hash.update(w.to_le_bytes()));
        Ok(hash.finalize().into())
    }
    async fn show(&mut self, words: &[(Big<u64>, u8)], lanes: &[Big<Bits>]) -> Result<(Vec<Big<u64>>, Vec<Big<Bits>>), Stop> {
        let words: Vec<_> = words.iter().flat_map(|(b, bits)| b.parts.map(|share| Up { share, bits: *bits, word: false })).collect();
        let lanes: Vec<_> = lanes.iter().flat_map(|b| b.parts.map(|share| Up { share, bits: 64, word: false })).collect();
        let (w, b) = self.opened(&words, &lanes).await?;
        let (w, b): (Option<Vec<_>>, Option<Vec<_>>) = (w.chunks(9).map(Self::large).collect(), b.chunks(9).map(Self::large).collect());
        Ok((w.ok_or(Stop::Broken)?, b.ok_or(Stop::Broken)?))
    }
    async fn vanish(&mut self, words: Option<Big<u64>>, lanes: Option<Big<Bits>>) -> Result<(), Stop> {
        let (words, lanes): (Vec<_>, Vec<_>) = (words.iter().flat_map(|b| b.parts).collect(), lanes.iter().flat_map(|b| b.parts).collect());
        let (w, b) = self.reveal(&words, &lanes).await?;
        if w.iter().all(|e| ring::same(e, &ring::zero())) && b.iter().all(|e| ring::same(e, &ring::zero())) {
            Ok(())
        } else {
            Err(Stop::Check)
        }
    }
    async fn agree(&mut self) -> Result<(), Stop> {
        agree(&self.line, self.n, self.me, &self.seen).await
    }
}

/// Widths of random numbers and of hidden products are whole bytes.
pub(crate) fn round8(bits: u8) -> u8 {
    bits.div_ceil(8) * 8
}
