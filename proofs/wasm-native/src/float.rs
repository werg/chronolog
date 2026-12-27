//! Floating point as rows of its own: one chip for sums, and one for products, quotients and roots, each for `f32` and `f64`. They give the bits of the reference (`softfloat.rs` of
//! `chronolog-wasm-compiler`): rounded to the nearest and to even between two, and every NaN is the canonical one.
//!
//! An `f32` is worked with as if it lay in an `f64`: its fraction at the top of the other's, and its exponent as it is. What the prover finds by itself (how far something is shifted, a quotient, a
//! root, single bits that follow from others) are words like any other, and a constraint says for each what it has to be. Nothing here costs more than a committed word, and a product as much as forty
//! of them, so shifts are chosen from eight at a time and small sums share a word.

use crate::chip::{Chip, Lin};
pub use crate::machine::floats::{product, sum};

/// One bit: a sum of bits of committed words, and 1 if it is the other way.
#[derive(Clone, Default)]
struct Bit {
    of: Vec<(Lin, usize)>,
    one: bool,
}

fn bit(x: &Lin, i: usize) -> Bit {
    Bit {
        of: vec![(x.clone(), i)],
        one: false,
    }
}
const ZERO: Bit = Bit {
    of: vec![],
    one: false,
};
const ONE: Bit = Bit {
    of: vec![],
    one: true,
};

impl Bit {
    /// This bit alone, at a place in a word.
    fn at(&self, place: usize) -> Lin {
        let mut out = Lin::constant((self.one as u64) << place);
        for (x, i) in &self.of {
            out = &out ^ &x.bit_at(*i, place);
        }
        out
    }
    /// Over the whole word.
    fn mask(&self) -> Lin {
        let mut out = Lin::constant(if self.one { u64::MAX } else { 0 });
        for (x, i) in &self.of {
            out = &out ^ &x.mask(*i);
        }
        out
    }
    fn when(&self, yes: bool) -> Bit {
        if yes { self.clone() } else { ZERO }
    }
}
impl std::ops::BitXor<&Bit> for &Bit {
    type Output = Bit;
    fn bitxor(self, other: &Bit) -> Bit {
        Bit {
            of: [&self.of[..], &other.of].concat(),
            one: self.one ^ other.one,
        }
    }
}
impl std::ops::Not for &Bit {
    type Output = Bit;
    fn not(self) -> Bit {
        self ^ &ONE
    }
}

/// A small number, the lowest bit first.
type Num = Vec<Bit>;

fn constant(k: u64, n: usize) -> Num {
    (0..n)
        .map(|i| if k >> i & 1 == 1 { ONE } else { ZERO })
        .collect()
}
fn xor(a: &Num, b: &Num) -> Num {
    a.iter().zip(b).map(|(a, b)| a ^ b).collect()
}
/// With zeros above.
fn wider(a: &Num, n: usize) -> Num {
    let more = std::iter::repeat_n(ZERO, n - a.len());
    a.iter().cloned().chain(more).collect()
}
fn not(a: &Num) -> Num {
    a.iter().map(|b| !b).collect()
}
fn place(a: &Num, from: usize) -> Lin {
    let bits = a.iter().enumerate();
    bits.fold(Lin::default(), |all, (i, b)| &all ^ &b.at(from + i))
}

/// One of several sums in a word: what it adds, and what comes in.
struct Add {
    from: usize,
    a: Num,
    b: Num,
    carry_in: Bit,
}
impl Add {
    fn new(from: usize, a: Num, b: Num, carry_in: Bit) -> Self {
        assert_eq!(a.len(), b.len());
        Self {
            from,
            a,
            b,
            carry_in,
        }
    }
    /// The sum, by the word of carries.
    fn sum(&self, carries: &Lin) -> Num {
        (0..self.a.len())
            .map(|i| {
                let into = match i {
                    0 => self.carry_in.clone(),
                    _ => bit(carries, self.from + i - 1),
                };
                &(&self.a[i] ^ &self.b[i]) ^ &into
            })
            .collect()
    }
    fn carry(&self, carries: &Lin) -> Bit {
        bit(carries, self.from + self.a.len() - 1)
    }
    /// Of a sum that has no carry: its highest bit, if neither operand has one there.
    fn top(&self, carries: &Lin) -> Bit {
        bit(carries, self.from + self.a.len() - 2)
    }
}
fn sums(all: &[&Add]) -> [Lin; 3] {
    let fold = |f: &dyn Fn(&Add) -> Lin| all.iter().fold(Lin::default(), |x, s| &x ^ &f(s));
    [
        fold(&|s| place(&s.a, s.from)),
        fold(&|s| place(&s.b, s.from)),
        fold(&|s| s.carry_in.at(s.from)),
    ]
}

/// Conjunctions of single bits, 64 to a constraint. What comes out was committed to before.
#[derive(Default)]
struct Bits {
    all: Vec<[Bit; 3]>,
}
impl Bits {
    /// `a & b == c`.
    fn and(&mut self, a: &Bit, b: &Bit, c: &Bit) {
        self.all.push([a.clone(), b.clone(), c.clone()]);
    }
    /// `a | b == c`.
    fn or(&mut self, a: &Bit, b: &Bit, c: &Bit) {
        self.and(&!a, &!b, &!c);
    }
    /// `a == b`, where `on`.
    fn equal_if(&mut self, on: &Bit, a: &Num, b: &Num) {
        assert_eq!(a.len(), b.len());
        for (a, b) in a.iter().zip(b) {
            self.and(on, &(a ^ b), &ZERO);
        }
    }
    fn into(self, c: &mut Chip) {
        for part in self.all.chunks(64) {
            let side = |k: usize| {
                let bits = part.iter().enumerate();
                bits.fold(Lin::default(), |x, (i, abc)| &x ^ &abc[k].at(i))
            };
            c.assert_and(&side(0), &side(1), &side(2));
        }
    }
}

/// Bits of a word that the prover finds, given out one after the other: first to the chip, and in the same order to whoever fills it.
struct Found<'a> {
    words: &'a [Lin],
    next: usize,
}
impl Found<'_> {
    fn bit(&mut self) -> Bit {
        let i = self.next;
        self.next += 1;
        bit(&self.words[i / 64], i % 64)
    }
    fn num(&mut self, n: usize) -> Num {
        (0..n).map(|_| self.bit()).collect()
    }
}
#[derive(Default)]
struct Finds {
    words: [u64; 2],
    next: usize,
}
impl Finds {
    fn num(&mut self, v: u64, n: usize) {
        for i in 0..n {
            self.words[self.next / 64] |= (v >> i & 1) << (self.next % 64);
            self.next += 1;
        }
    }
    fn bit(&mut self, v: bool) -> bool {
        self.num(v as u64, 1);
        v
    }
    fn digit(&mut self, v: u64) {
        self.num(v, 3);
        let [a, b, c] = [v & 1 == 1, v & 2 != 0, v & 4 != 0];
        [a && b, a && c, b && c, a && b && c]
            .into_iter()
            .for_each(|v| {
                self.bit(v);
            });
    }
}

/// Three bits of how far something is moved.
struct Digit {
    bits: Num,
    /// Products of these bits: which ones, and what they are.
    products: Vec<(usize, Bit)>,
}
impl Digit {
    fn new(found: &mut Found, bits: &mut Bits) -> Self {
        let b = found.num(3);
        let [ab, ac, bc, abc] = std::array::from_fn(|_| found.bit());
        bits.and(&b[0], &b[1], &ab);
        bits.and(&b[0], &b[2], &ac);
        bits.and(&b[1], &b[2], &bc);
        bits.and(&ab, &b[2], &abc);
        let single = (0..3).map(|i| (1 << i, b[i].clone()));
        let products = [(0, ONE), (3, ab), (5, ac), (6, bc), (7, abc)];
        Self {
            products: products.into_iter().chain(single).collect(),
            bits: b,
        }
    }
    /// What `of` is for this digit: a bit for each of its eight values.
    fn table(&self, of: impl Fn(usize) -> bool) -> Bit {
        let mut out = ZERO;
        for (which, product) in &self.products {
            let within = (0..8).filter(|v| v & !which == 0);
            if within.filter(|v| of(*v)).count() % 2 == 1 {
                out = &out ^ product;
            }
        }
        out
    }
    /// One of eight words.
    fn choose(&self, c: &mut Chip, word: &Lin, of: impl Fn(usize) -> Lin) {
        for v in 0..8 {
            let this = self.table(|x| x == v).mask();
            c.assert_and(&this, &(word ^ &of(v)), &Lin::default());
        }
    }
}

const fn below(n: usize) -> u64 {
    if n >= 64 { u64::MAX } else { (1 << n) - 1 }
}

/// Bits of an operand, which lies as an `f64` does.
struct Operand {
    x: Lin,
    y: Lin,
}
impl Operand {
    fn bit(&self, i: usize) -> Bit {
        &bit(&self.x, i) ^ &bit(&self.y, i)
    }
    fn exponent(&self) -> Num {
        (52..63).map(|i| self.bit(i)).chain([ZERO]).collect()
    }
    fn sign(&self) -> Bit {
        self.bit(63)
    }
    fn word(&self) -> Lin {
        &self.x ^ &self.y
    }
}
/// How an `f32` lies in an `f64`, its exponent as it is.
fn wide(x: &Lin) -> Lin {
    &x.shl(33).shr(4) ^ &bit(x, 31).at(63)
}
/// The fraction, moved up from bit 0 by `up`.
fn fraction(x: &Lin, up: isize) -> Lin {
    match up {
        12.. => x.shl(up as usize),
        _ => x.shl(12).shr((12 - up) as usize),
    }
}

/// `sum == a + b`, where all are committed or shifted once, and nothing is carried out: `a` and `b` moved down by as many bits as asked.
fn assert_sum(
    c: &mut Chip,
    sum: &Lin,
    a: impl Fn(usize) -> Lin,
    b: impl Fn(usize) -> Lin,
    out: &Lin,
) {
    let into = |n: usize| &(&sum.shr(n) ^ &a(n)) ^ &b(n);
    let (here, up) = (into(0), &into(1) ^ out);
    c.assert_and(&(&a(0) ^ &here), &(&b(0) ^ &here), &(&up ^ &here));
}
/// The result before its sign: infinity, NaN, zero or a number, by width.
struct Out {
    /// What is no number that was rounded, whether that is a NaN, and one of `f32`.
    special: Bit,
    nan: Bit,
    nan32: Bit,
    /// A number, as an `f32`; and 0 whatever was worked out.
    narrow: Bit,
    zero: Option<Bit>,
    to_f32: Bit,
}
impl Out {
    /// `others`: other words that it can be instead, and when. `sign` belongs to all that isn't among these.
    fn word(&self, c: &mut Chip, z: &Lin, sign: &Lin, others: &[(Bit, Lin)]) -> Lin {
        let nan64 = &self.nan ^ &self.nan32;
        let mut inf = Lin::default();
        for i in 23..63 {
            let (narrow, wide) = ((23..31).contains(&i), i >= 52);
            let there = &(&!&self.to_f32).when(wide) ^ &self.to_f32.when(narrow);
            inf = &inf ^ &there.at(i);
        }
        inf = &(&inf ^ &nan64.at(51)) ^ &self.nan32.at(22);
        let none = Lin::default();
        let mut choices = vec![
            (self.special.clone(), &inf ^ sign),
            (self.narrow.clone(), &z.shr(29) ^ sign),
        ];
        choices.extend(self.zero.iter().map(|zero| (zero.clone(), sign.clone())));
        choices.extend_from_slice(others);
        let wide = choices.iter().fold(ONE, |rest, (on, _)| &rest ^ on);
        choices.push((wide, z ^ sign));
        let choices: Vec<_> = choices.iter().map(|(on, v)| (on.mask(), v)).collect();
        let args = choices
            .iter()
            .flat_map(|(on, v)| [on.clone(), (*v).clone()]);
        let out = c.found(args.collect(), |x| {
            x.chunks(2).fold(0, |out, x| out | x[0] & x[1])
        });
        for (on, v) in &choices {
            c.assert_and(on, &(&out ^ *v), &none);
        }
        out
    }
}

/// Half of the last place, less one, moved down by `d`: 9 ones, or 38 for an f32.
fn half_less_one(to_f32: &Lin, d: usize) -> Lin {
    &Lin::constant(below(9) >> d) ^ &to_f32.sar(28).shr(26 + d)
}
/// `n`, which has its first bit at 62 (or an exponent of 0), rounded and put together with its exponent less one: the first bit is what makes it one more. `up` is added to `half`, moved down by as
/// many bits as asked: whether the last place is odd, but for what isn't in `n`. `lowest` is the lowest bit of `half`.
fn round(
    c: &mut Chip,
    n: &Lin,
    up: &Bit,
    half: impl Fn(usize) -> Lin,
    lowest: &Bit,
    exponent: &Num,
) -> Lin {
    let t = c.found(vec![n.clone(), half(0), up.at(0)], |x| x[0] + x[1] + x[2]);
    assert_sum(c, &t, |d| n.shr(d), &half, &Lin::default());
    c.assert_zero(&(&(&bit(&t, 0) ^ &bit(n, 0)) ^ &(up ^ lowest)).at(0));
    let e = |d: usize| place(exponent, 52 - d);
    let z = c.found(vec![t.shr(10), e(0)], |x| x[0].wrapping_add(x[1]));
    assert_sum(c, &z, |d| t.shr(10 + d), e, &Lin::default());
    c.assert_zero(&(&bit(&z, 0) ^ &bit(&t, 10)).at(0));
    z
}

fn number(bits: &[(Bit, u64)], n: usize) -> Num {
    let all = bits
        .iter()
        .map(|(b, k)| (0..n).map(|i| b.when(k >> i & 1 == 1)).collect());
    all.fold(constant(0, n), |x, y: Num| xor(&x, &y))
}
fn ones(x: &Lin, n: usize, from: usize) -> Num {
    (from..from + n).map(|i| bit(x, i)).collect()
}

/// `a + b`, or how `a` compares to `b`, by the flags of [`sum`]. `found` is what [`find_sum`] gives. The second word is what the constant says of where to go, if a comparison holds.
///
/// A comparison is the difference, before it is rounded: whether there is none, and its sign.
pub fn sum(c: &mut Chip, a: &Lin, b: &Lin, k: &Lin, found: &Lin) -> [Lin; 2] {
    let none = Lin::default();
    let flag = |f: u64| bit(k, f.trailing_zeros() as usize);
    let operands = [a.clone(), b.clone()];
    let (order, pick) = (flag(sum::ORDER), flag(sum::PICK));
    let directed = flag(sum::DIRECTED);
    let (to_f32, of_f32) = (flag(sum::TO_F32), flag(sum::OF_F32));
    let (promote, demote) = (flag(sum::PROMOTE), flag(sum::DEMOTE));
    let alone = &promote ^ &demote;
    let words = [found.clone()];
    let mut found = Found {
        words: &words,
        next: 0,
    };
    let mut bits = Bits::default();

    // Both as an f64 lies. Where there is one operand, the other is the least normal number of the result, with its sign and no first bit: what is below is moved to where that is
    let c1 = c.and(&of_f32.mask(), &(a ^ &wide(a)));
    let a = Operand {
        x: a.clone(),
        y: c1,
    };
    let sign = flag(sum::SUB).at(63);
    let choices = [
        (flag(sum::B_F32).mask(), b ^ &wide(b)),
        (promote.mask(), &(b ^ &bit(b, 31).at(63)) ^ (1 << 52)),
        (demote.mask(), &(b ^ &bit(b, 63).at(63)) ^ (897 << 52)),
    ];
    let args = choices.iter().flat_map(|(m, v)| [m.clone(), v.clone()]);
    let c2 = c.found(args.chain([sign.clone()]).collect(), |x| {
        x[0] & x[1] ^ x[2] & x[3] ^ x[4] & x[5] ^ x[6]
    });
    let mut rest = Lin::constant(u64::MAX);
    for (mask, v) in &choices {
        c.assert_and(mask, &(&(&c2 ^ &sign) ^ v), &none);
        rest = &rest ^ mask;
    }
    c.assert_and(&rest, &(&c2 ^ &sign), &none);
    let b = Operand {
        x: b.clone(),
        y: c2,
    };

    // The larger one first; of two that are as large, the one without a sign, so that nothing is +0
    let key = |x: &Operand| &(&x.word().shl(1) ^ &x.sign().at(0)) ^ 1;
    let borrows = c
        .add_carries(&key(&a), &(&key(&b) ^ u64::MAX), &Lin::constant(1))
        .1;
    let less = !&bit(&borrows, 63);
    let t = c.and(&less.mask(), &(&a.word() ^ &b.word()));
    let e = |x: &Operand| -> Num {
        let own = (0..11).map(|i| &x.bit(52 + i) ^ &bit(&t, 52 + i));
        own.chain([ZERO]).collect()
    };
    let (e1, e2) = (e(&a), e(&b));
    let big = |f: &dyn Fn(&Lin) -> Lin| &(&f(&a.x) ^ &f(&a.y)) ^ &f(&t);
    let small = |f: &dyn Fn(&Lin) -> Lin| &(&f(&b.x) ^ &f(&b.y)) ^ &f(&t);
    let (s1, s2) = (&a.sign() ^ &bit(&t, 63), &b.sign() ^ &bit(&t, 63));

    // Whether they are normal, whether they are infinite or no numbers, and how far apart they lie
    let top = number(&[(ONE, 1), (of_f32.clone(), 1792)], 12);
    let normal = |e: &Num, from| Add::new(from, e.clone(), constant(2047, 12), ZERO);
    let last = |e: &Num, from| Add::new(from, e.clone(), top.clone(), ZERO);
    let (n1, n2, m1, m2) = (
        normal(&e1, 0),
        normal(&e2, 12),
        last(&e1, 24),
        last(&e2, 36),
    );
    let least = |e: &Num, normal: &Bit| -> Num {
        let first = &e[0] ^ &!normal;
        [first].into_iter().chain(e[1..].iter().cloned()).collect()
    };
    let apart = |w: &Lin| {
        let (e1, e2) = (least(&e1, &n1.top(w)), least(&e2, &n2.top(w)));
        Add::new(48, e1, not(&e2), ONE)
    };
    let w1 = c.sums(&[0, 12, 24, 36, 48, 60], |w| {
        sums(&[&n1, &n2, &m1, &m2, &apart(w)])
    });
    let (n1, n2, m1, m2) = (n1.top(&w1), n2.top(&w1), m1.top(&w1), m2.top(&w1));
    let d = apart(&w1).sum(&w1);

    let [right, up] = [(); 2].map(|()| [(); 2].map(|()| Digit::new(&mut found, &mut bits)));
    let steps = |x: &[Digit; 2]| -> Num { x.iter().flat_map(|d| d.bits.clone()).collect() };
    let (right_by, up_by) = (steps(&right), steps(&up));

    // Too far apart to matter, but for whether there is something; and the exponent less one
    let far = Add::new(0, d.clone(), constant(4032, 12), ZERO);
    let other = number(&[(promote.clone(), 0x380), (flag(sum::NARROW), 0xc80)], 12);
    let moved = Add::new(12, least(&e1, &n1), other, ZERO);
    let less_up = |w: &Lin| Add::new(52, moved.sum(w), not(&wider(&up_by, 12)), ONE);
    // Between them, as sums of a single bit each: where else to go, if what is found at the end holds. That is the top bit of what is found, so that it can be over all these
    let starts: Vec<u32> = [0, 12].into_iter().chain(24..=48).chain([52]).collect();
    let holds = bit(&words[0], 63);
    let all = words[0].top();
    let w2 = c.sums(&starts, |w| {
        let [a, b, carry_in] = sums(&[&far, &moved, &less_up(w)]);
        let to = &k.shl(39).shr(16) ^ &k.bit_at(0, 23);
        [&a ^ &to, &(&b ^ &all.shl(24)) ^ &all.shl(48), carry_in]
    });
    let other_way = w2.shl(16).shr(40);
    let exponent = less_up(&w2).sum(&w2);
    c.assert_zero(&(&!&less_up(&w2).carry(&w2)).at(0));
    let far = far.carry(&w2);
    for i in 0..6 {
        bits.and(&far, &!&d[i], &(&right_by[i] ^ &d[i]));
    }

    // Who has a first bit
    let less_alone = found.bit();
    bits.and(&alone, &less, &less_alone);
    let (n1, n2) = (&n1 ^ &less_alone, &n2 ^ &(&alone ^ &less_alone));
    let minus = &s1 ^ &s2;
    // Infinities that are the same are equal, but have no difference
    let (without, no_sum) = (found.bit(), found.bit());
    bits.and(&minus, &!&order, &without);
    bits.and(&without, &m2, &no_sum);

    // The smaller one, moved down: nothing is lost by the first digit. The lowest bit says whether something was
    let first = |v: usize| &small(&|x| fraction(x, 9 - v as isize)) ^ &n2.at(61 - v);
    let y = c.found(vec![first(0), place(&right[0].bits.clone(), 0)], |x| {
        x[0] >> x[1]
    });
    right[0].choose(c, &y, first);
    let low = place(
        &(0..57).map(|p| right[1].table(|v| p <= 8 * v)).collect(),
        0,
    );
    let y2 = c.found(vec![y.clone(), place(&right[1].bits.clone(), 0)], |x| {
        x[0] >> (8 * x[1]) & !1
    });
    right[1].choose(c, &y2, |v| y.shr(8 * v + 1).shl(1));
    let lost = c.and(&y, &low);
    let ones64 = Lin::constant(u64::MAX);
    let lost = bit(&c.add_carries(&lost, &ones64, &none).1, 63);

    // Their sum or difference, first bit at 62 at most
    let x1 = |d: usize| &big(&|x| fraction(x, 9 - d as isize)) ^ &n1.at(61 - d);
    let x2 = |d: usize| {
        let sign = if d == 0 { none.clone() } else { minus.at(63) };
        &(&y2.shr(d) ^ &minus.mask()) ^ &sign
    };
    let s = c.found(vec![x1(0), x2(0), (&minus ^ &lost).at(0)], |x| {
        x[0].wrapping_add(x[1]).wrapping_add(x[2])
    });
    assert_sum(c, &s, x1, x2, &minus.at(63));
    c.assert_zero(&(&bit(&s, 0) ^ &lost).at(0));

    // Moved up until its first bit is at 62, or the exponent is the least
    let zero = !&bit(&c.add_carries(&s, &ones64, &none).1, 63);
    let y = c.found(vec![s.clone(), place(&up[1].bits.clone(), 0)], |x| {
        x[0] << (8 * x[1])
    });
    up[1].choose(c, &y, |v| s.shl(8 * v));
    let n = c.found(vec![y.clone(), place(&up[0].bits.clone(), 0)], |x| {
        x[0] << x[1]
    });
    up[0].choose(c, &n, |v| y.shl(v));
    let gone: Num = (0..8)
        .map(|p| up[0].table(|v| 7 - p <= v))
        .chain((8..64).map(|p| up[1].table(|v| p >= 64 - 8 * v)))
        .collect();
    c.assert_and(&(&s.shr(8).shl(8) ^ &y.shr(56)), &place(&gone, 0), &none);
    let e = found.num(12);
    for (e, exponent) in e.iter().zip(&exponent) {
        bits.and(exponent, &!&zero, e);
        bits.and(&!&bit(&n, 62), e, &ZERO);
    }

    // To even, or not at all: then nothing is added
    let up = [found.bit(), found.bit()];
    bits.and(&(&!&to_f32 ^ &directed), &bit(&n, 10), &up[0]);
    bits.and(&to_f32, &bit(&n, 39), &up[1]);
    let from = sum::DIRECTED.trailing_zeros() as usize;
    let half = |d: usize| &half_less_one(k, d) ^ &k.shl(55 - from).shr(55 + d);
    let z = round(c, &n, &(&up[0] ^ &up[1]), half, &!&directed, &e);

    // Infinite from here on; and a fraction, or two infinities that differ, are no number
    let limit = number(
        &[(ONE, 0x801), (to_f32.clone(), 0x700), (promote, 0x380)],
        12,
    );
    let over = Add::new(0, ones(&z, 12, 52), limit, ZERO);
    let some = |x: &Lin| x.shl(12);
    let w3 = c.sums(&[0, 12], |_| {
        let [a, b, _] = sums(&[&over]);
        [
            &a ^ &big(&some),
            &b ^ &Lin::constant(u64::MAX << 12),
            no_sum.at(12),
        ]
    });
    let [large, special, nan, no_number] = std::array::from_fn(|_| found.bit());
    bits.or(&m1, &over.carry(&w3), &large);
    bits.and(&large, &!&order, &special);
    bits.and(&m1, &bit(&w3, 63), &nan);
    bits.and(&pick, &nan, &no_number);
    let special = &special ^ &no_number;
    let picked = &pick ^ &no_number;
    let [narrow, nan32, sign, sign32] = std::array::from_fn(|_| found.bit());
    bits.and(&to_f32, &!&(&special ^ &picked), &narrow);
    bits.and(&to_f32, &nan, &nan32);
    bits.and(&s1, &!&nan, &sign);
    bits.and(&to_f32, &sign, &sign32);

    // How they compare. Zeros that differ have the sign of the first one, so the lesser of two goes by the sign alone
    let [less, equal, if_less, if_equal, first] = std::array::from_fn(|_| found.bit());
    bits.and(&sign, &!&zero, &less);
    bits.and(&zero, &!&nan, &equal);
    bits.and(&flag(sum::LESS), &less, &if_less);
    bits.and(&flag(sum::EQUAL), &equal, &if_equal);
    bits.and(&picked, &(&sign ^ &flag(sum::MAX)), &first);
    bits.into(c);
    let so = &(&if_less ^ &if_equal) ^ &flag(sum::NOT);
    c.assert_zero(&(&holds ^ &so).at(0));
    let out = Out {
        special,
        nan,
        nan32,
        narrow,
        zero: None,
        to_f32,
    };
    let sign = &(&sign ^ &sign32).at(63) ^ &sign32.at(31);
    let [a, b] = operands;
    let others = [
        (first.clone(), a),
        (&picked ^ &first, b),
        (&order ^ &pick, holds.at(0)),
    ];
    [out.word(c, &z, &sign, &others), other_way]
}

fn widened(x: u64) -> u64 {
    (x & 0x7fff_ffff) << 29 | (x >> 31 & 1) << 63
}
const FRACTION: u64 = (1 << 52) - 1;

/// What the row of a sum brings along beside its operands.
pub fn find_sum(a: u64, b: u64, k: u64) -> u64 {
    work_out(a, b, k).0
}
/// And what comes out if it isn't rounded.
fn work_out(a: u64, b: u64, k: u64) -> (u64, u64) {
    let on = |f: u64| k & f != 0;
    let alone = on(sum::PROMOTE | sum::DEMOTE);
    let a = if on(sum::OF_F32) { widened(a) } else { a };
    let b = if on(sum::PROMOTE) {
        (b >> 31 & 1) << 63 | 1 << 52
    } else if on(sum::DEMOTE) {
        b & 1 << 63 | 897 << 52
    } else if on(sum::B_F32) {
        widened(b)
    } else {
        b
    } ^ (on(sum::SUB) as u64) << 63;
    let key = |x: u64| x << 1 | (x >> 63 ^ 1);
    let less = key(a) < key(b);
    let (x, y) = if less { (b, a) } else { (a, b) };
    let last = if on(sum::OF_F32) { 255 } else { 2047 };
    let e = |x: u64| x >> 52 & 2047;
    let (m1, m2) = (e(x) >= last, e(y) >= last);
    let d = e(x).max(1) - e(y).max(1);
    let first = |x: u64, there: bool| ((e(x) != 0 && there) as u64) << 52 | x & FRACTION;
    let (f, g) = (
        first(x, !(alone && less)) << 9,
        first(y, !alone || less) << 9,
    );
    let minus = (x ^ y) >> 63 == 1;
    let by = d.min(63);
    // The lowest bit is among those that are lost
    let kept = g >> by & !1;
    let lost = kept << by != g;
    let s = if minus {
        f - kept - lost as u64 | lost as u64
    } else {
        f + kept | lost as u64
    };
    let moved = e(x).max(1) + if on(sum::PROMOTE) { 896 } else { 0 }
        - if on(sum::NARROW) { 896 } else { 0 };
    let up = if s == 0 {
        0
    } else {
        ((s.leading_zeros() - 1) as u64).min(moved)
    };
    let n = s << up;
    let exponent = if s == 0 { 0 } else { moved - up };

    let mut found = Finds::default();
    [by & 7, by >> 3, up & 7, up >> 3]
        .into_iter()
        .for_each(|v| found.digit(v));
    found.bit(alone && less);
    let without = found.bit(minus && !on(sum::ORDER));
    let no_sum = found.bit(without && m2);
    found.num(exponent, 12);
    let (narrow, directed) = (on(sum::TO_F32), on(sum::DIRECTED));
    found.bit(!narrow && !directed && n >> 10 & 1 == 1);
    found.bit(narrow && n >> 39 & 1 == 1);
    let z = if directed {
        n >> 10
    } else {
        rounded(n, narrow, |even| even)
    }
    .wrapping_add(exponent << 52);
    let limit = match () {
        _ if narrow => 255,
        _ if on(sum::PROMOTE) => 1151,
        _ => 2047,
    };
    let large = found.bit(m1 || z >> 52 >= limit);
    let special = found.bit(large && !on(sum::ORDER));
    let nan = found.bit(m1 && (x & FRACTION != 0 || no_sum));
    let no_number = found.bit(nan && on(sum::PICK));
    let picked = on(sum::PICK) && !nan;
    found.bit(narrow && !special && !no_number && !picked);
    found.bit(narrow && nan);
    let sign = found.bit(x >> 63 == 1 && !nan);
    found.bit(narrow && sign);
    let less = found.bit(sign && s != 0);
    let equal = found.bit(s == 0 && !nan);
    let if_less = found.bit(less && on(sum::LESS));
    let if_equal = found.bit(equal && on(sum::EQUAL));
    found.bit(picked && sign != on(sum::MAX));
    let to = match () {
        _ if nan => 0x7ff8 << 48,
        _ if special => 0x7ff << 52,
        _ => z,
    };
    let holds = if_less ^ if_equal ^ on(sum::NOT);
    (
        found.words[0] | (holds as u64) << 63,
        to | (sign as u64) << 63,
    )
}
/// `up`: what is added beside half of the last place less one, by whether the last place is odd.
fn rounded(n: u64, narrow: bool, up: impl Fn(bool) -> bool) -> u64 {
    let (half, place) = if narrow { (38, 39) } else { (9, 10) };
    (n + below(half) + up(n >> place & 1 == 1) as u64) >> 10
}

/// Moves a word up by six bits of `by`, the highest first. `start(d)` is the word, moved up by `d` (down where that is below 0). What is moved out at the top has to be zero.
fn move_up(c: &mut Chip, by: &Num, start: impl Fn(isize) -> Lin) -> Lin {
    let (mut x, mut gone, mut on) = (start(0), start(-32), place(&vec![by[5].clone(); 32], 0));
    let mut from = 32;
    for i in (0..6).rev() {
        let n = 1usize << i;
        let up = if i == 5 { start(32) } else { x.shl(n) };
        if i < 5 {
            // The top bits, beside those of the steps before
            gone = &gone ^ &x.shr(64 - n).shl(from);
            on = &on ^ &place(&vec![by[i].clone(); n], from);
            from += n;
        }
        let args = vec![by[i].mask(), x.clone(), up.clone()];
        let next = c.found(args, |x| x[0] & x[2] | !x[0] & x[1]);
        c.assert_and(&by[i].mask(), &(&x ^ &up), &(&next ^ &x));
        x = next;
    }
    c.assert_and(&gone, &on, &Lin::default());
    x
}

/// `a * b`, `a / b` or the root of `a`, by the flags of [`product`]. `found` is what [`find_product`] gives.
///
/// Both fractions are moved up until their first bit is at 63. A quotient or a root is found and not worked out: the next whole number from the true one on, so that its product with the divisor (or
/// with itself) is what was divided and a rest that is small enough. If there is a rest, the true one lies a little below.
pub fn product(c: &mut Chip, a: &Lin, b: &Lin, k: &Lin, found: &[Lin; 3]) -> Lin {
    let none = Lin::default();
    let ones64 = Lin::constant(u64::MAX);
    let flag = |f: u64| bit(k, f.trailing_zeros() as usize);
    let (to_f32, mul) = (flag(product::F32), flag(product::MUL));
    let (div, root) = (flag(product::DIV), flag(product::SQRT));
    let quotient = &found[2];
    let mut found = Found {
        words: &found[..2],
        next: 0,
    };
    let mut bits = Bits::default();

    let mut operand = |x: &Lin| {
        let y = c.and(&to_f32.mask(), &(x ^ &wide(x)));
        Operand { x: x.clone(), y }
    };
    let (a, b) = (operand(a), operand(b));
    let (up_a, up_b) = (found.num(6), found.num(6));
    let down = [(); 2].map(|()| Digit::new(&mut found, &mut bits));
    let down_by: Num = down.iter().flat_map(|d| d.bits.clone()).collect();
    let (e, other) = (found.num(12), found.num(16));
    let [below_all, zero_a, zero_b] = std::array::from_fn(|_| found.bit());
    let and = |bits: &mut Bits, found: &mut Found, a: &Bit, b: &Bit| {
        let c = found.bit();
        bits.and(a, b, &c);
        c
    };
    let or = |bits: &mut Bits, found: &mut Found, a: &Bit, b: &Bit| {
        let c = found.bit();
        bits.or(a, b, &c);
        c
    };

    // Whether they are normal, whether they are infinite or no numbers, and the exponent of the first
    let last = number(&[(ONE, 1), (to_f32.clone(), 1792)], 12);
    let (ea, eb) = (a.exponent(), b.exponent());
    let [n1, n2] =
        [(&ea, 0), (&eb, 12)].map(|(e, from)| Add::new(from, e.clone(), constant(2047, 12), ZERO));
    let [m1, m2] =
        [(&ea, 24), (&eb, 36)].map(|(e, from)| Add::new(from, e.clone(), last.clone(), ZERO));
    let least = |e: &Num, normal: Bit| -> Num {
        let mut out = wider(e, 16);
        out[0] = &out[0] ^ &!&normal;
        out
    };
    let less = |up: &Num, above: Num| -> Num { not(up).into_iter().chain(above).collect() };
    let first = |w: &Lin| {
        let above = ones(k, 10, 0);
        Add::new(48, least(&ea, n1.top(w)), less(&up_a, above), mul.clone())
    };
    let w1 = c.sums(&[0, 12, 24, 36, 48], |w| {
        sums(&[&n1, &n2, &m1, &m2, &first(w)])
    });
    let q1 = first(&w1).sum(&w1);
    let (n1, n2, max_a, max_b) = (n1.top(&w1), n2.top(&w1), m1.top(&w1), m2.top(&w1));

    // The exponent less one of the result, if nothing is moved for its first bit. Of a root, twice that
    let second = Add::new(
        0,
        least(&eb, n2.clone()),
        less(&up_b, constant(0x3ff, 10)),
        ONE,
    );
    let bias = number(
        &[(root.clone(), 127), (flag(product::WIDE_ROOT), 0x380)],
        16,
    );
    let third = Add::new(16, q1, xor(&other, &bias), mul.clone());
    let fourth = |w: &Lin| Add::new(32, third.sum(w), wider(&down_by, 16), ZERO);
    let w2 = c.sums(&[0, 16, 32, 48], |w| sums(&[&second, &third, &fourth(w)]));
    for (own, of) in other.iter().zip(second.sum(&w2)) {
        bits.and(&(&of ^ &div), &!&root, own);
    }
    let (base, moved) = (third.sum(&w2), fourth(&w2).sum(&w2));

    // What is infinite, zero, or no number by its operands alone
    let swap = and(&mut bits, &mut found, &div, &(&max_b ^ &zero_b));
    let (many, none_of) = (&max_b ^ &swap, &zero_b ^ &swap);
    let all52 = Lin::constant(u64::MAX << 12);
    let w4 = c.sums(&[0, 12], |_| {
        [fraction_of(&b, 12), all52.clone(), none.clone()]
    });
    // The other one comes with what is found out at the end, but says something only about `a`
    let some_a = found.bit();
    let na = and(&mut bits, &mut found, &max_a, &some_a);
    let nb = and(&mut bits, &mut found, &max_b, &bit(&w4, 63));
    let n3 = and(&mut bits, &mut found, &max_a, &none_of);
    let n4 = and(&mut bits, &mut found, &zero_a, &many);
    let negative = and(&mut bits, &mut found, &a.sign(), &!&zero_a);
    let n5 = and(&mut bits, &mut found, &root, &negative);
    let nan = or(&mut bits, &mut found, &na, &nb);
    let nan = or(&mut bits, &mut found, &nan, &(&n3 ^ &n4));
    let nan = or(&mut bits, &mut found, &nan, &n5);
    let inf = or(&mut bits, &mut found, &max_a, &many);
    let nothing = or(&mut bits, &mut found, &zero_a, &none_of);
    let known = or(&mut bits, &mut found, &inf, &nothing);

    // Both fractions, with their first bits at 63
    let x = move_up(c, &up_a, |d| {
        let first = (d <= 0).then(|| n1.at((62 + d) as usize));
        &fraction_of(&a, 10 + d) ^ &first.unwrap_or_default()
    });
    let y = move_up(c, &up_b, |d| {
        let first = (d <= 0).then(|| n2.at((63 + d) as usize));
        &fraction_of(&b, 11 + d) ^ &first.unwrap_or_default()
    });
    for (zero, x, whole) in [
        (&zero_a, &x, &fraction_of(&a, 10) ^ &n1.at(62)),
        (&zero_b, &y, &fraction_of(&b, 11) ^ &n2.at(63)),
    ] {
        c.assert_and(&zero.mask(), &whole, &none);
        c.assert_zero(&(&bit(x, 63) ^ &!zero).at(0));
    }

    // One of them by the other, or what was found by what it is to be multiplied with
    c.assert_and(&mul.mask(), &(quotient ^ &x), &none);
    let by = c.found(vec![root.mask(), quotient.clone(), y.clone()], |x| {
        x[0] & x[1] | !x[0] & x[2]
    });
    c.assert_and(&root.mask(), &(quotient ^ &y), &(&by ^ &y));
    let (lo, hi) = c.mul(quotient, &by);
    let divides = and(&mut bits, &mut found, &div, &!&known);
    let roots = and(&mut bits, &mut found, &root, &!&known);
    let odd = and(&mut bits, &mut found, &roots, &base[0]);
    c.assert_and(&(&divides ^ &odd).mask(), &(&hi ^ &x.shr(2)), &none);
    c.assert_and(&(&roots ^ &odd).mask(), &(&hi ^ &x.shr(3)), &none);
    // The rest: less than the divisor, or than twice the root
    let half = c.and(&root.mask(), &(&lo ^ &lo.shr(1)));
    let rest = &(&lo ^ &half) ^ u64::MAX;
    let fits = c.add_carries(&by, &rest, &none).1;
    bits.and(&(&divides ^ &roots), &!&bit(&fits, 63), &ZERO);
    let inexact = bit(&c.add_carries(&lo, &ones64, &none).1, 63);

    // Moved down until the first bit is at 62, or further, if the exponent would be too small. The first bits are lost
    let twice = quotient.shl(1);
    let whole = c.found(vec![mul.mask(), hi.clone(), twice.clone()], |x| {
        x[0] & x[1] | !x[0] & x[2]
    });
    c.assert_and(&mul.mask(), &(&hi ^ &twice), &(&whole ^ &twice));
    let n0 = c.found(vec![whole.clone(), place(&down[0].bits.clone(), 0)], |x| {
        x[0] >> x[1]
    });
    down[0].choose(c, &n0, |v| whole.shr(v));
    let n = c.found(vec![n0.clone(), place(&down[1].bits.clone(), 0)], |x| {
        x[0] >> (8 * x[1])
    });
    down[1].choose(c, &n, |v| n0.shr(8 * v));
    c.assert_zero(&bit(&n, 63).at(0));
    let gone: Num = (0..56)
        .map(|p| down[1].table(|v| p < 8 * v))
        .chain((0..8).map(|p| down[0].table(|v| p < v)))
        .collect();
    let lost = c.and(&(&n0.shl(8).shr(8) ^ &whole.shl(56)), &place(&gone, 0));
    let lost = bit(&c.add_carries(&lost, &ones64, &none).1, 63);
    for e in &e {
        bits.and(&!&bit(&n, 62), e, &ZERO);
    }
    // The exponent is what comes out, or 0 where that is below 0 by all that a word can be moved
    let own = and(&mut bits, &mut found, &!&below_all, &!&root);
    bits.equal_if(&own, &moved, &wider(&e, 16));
    bits.equal_if(&roots, &e, &base[1..13].to_vec());
    let above = and(&mut bits, &mut found, &below_all, &!&moved[15]);
    bits.and(&above, &!&known, &ZERO);
    bits.equal_if(&below_all, &down_by, &constant(63, 6));

    // To even. What was lost makes it more than a half, and a quotient's rest less
    let change = and(
        &mut bits,
        &mut found,
        &to_f32,
        &(&bit(&n, 10) ^ &bit(&n, 39)),
    );
    let even = and(&mut bits, &mut found, &(&bit(&n, 10) ^ &change), &!&inexact);
    let more = and(&mut bits, &mut found, &mul, &inexact);
    let up = or(&mut bits, &mut found, &lost, &(&even ^ &more));
    let z = round(c, &n, &up, |d| half_less_one(k, d), &ONE, &e);

    let limit = number(&[(ONE, 0x801), (to_f32.clone(), 0x700)], 12);
    let over = Add::new(0, ones(&z, 12, 52), limit, ZERO);
    let w3 = c.sums(&[0, 12], |_| {
        let [x, y, _] = sums(&[&over]);
        [&x ^ &fraction_of(&a, 12), &y ^ &all52, none.clone()]
    });
    c.assert_zero(&(&bit(&w3, 63) ^ &some_a).at(0));
    let special = or(&mut bits, &mut found, &inf, &nan);
    let over = and(&mut bits, &mut found, &over.carry(&w3), &!&known);
    let special = or(&mut bits, &mut found, &special, &over);
    let zero = and(&mut bits, &mut found, &nothing, &!&special);
    let narrow = and(&mut bits, &mut found, &to_f32, &!&(&special ^ &zero));
    let nan32 = and(&mut bits, &mut found, &to_f32, &nan);
    let other = and(&mut bits, &mut found, &b.sign(), &!&root);
    let sign = and(&mut bits, &mut found, &(&a.sign() ^ &other), &!&nan);
    let sign32 = and(&mut bits, &mut found, &to_f32, &sign);
    bits.into(c);
    let out = Out {
        special,
        nan,
        nan32,
        narrow,
        zero: Some(zero),
        to_f32,
    };
    let sign = &(&sign ^ &sign32).at(63) ^ &sign32.at(31);
    out.word(c, &z, &sign, &[])
}
fn fraction_of(x: &Operand, up: isize) -> Lin {
    &fraction(&x.x, up) ^ &fraction(&x.y, up)
}

/// What the row of a product brings along beside its operands.
pub fn find_product(a: u64, b: u64, k: u64) -> [u64; 3] {
    let on = |f: u64| k & f != 0;
    let (narrow, mul, div, root) = (
        on(product::F32),
        on(product::MUL),
        on(product::DIV),
        on(product::SQRT),
    );
    let [a, b] = [a, b].map(|x| if narrow { widened(x) } else { x });
    let e = |x: u64| x >> 52 & 2047;
    let part = |x: u64| ((e(x) != 0) as u64) << 52 | x & FRACTION;
    let (f, g) = (part(a), part(b));
    let (zero_a, zero_b) = (f == 0, g == 0);
    let up_a = if zero_a {
        1
    } else {
        f.leading_zeros() as u64 - 10
    };
    let up_b = if zero_b {
        0
    } else {
        g.leading_zeros() as u64 - 11
    };
    let (x, y) = (f << (10 + up_a), g << (11 + up_b));
    let last = if narrow { 255 } else { 2047 };
    let (max_a, max_b) = (e(a) >= last, e(b) >= last);
    let (many, none_of) = if div {
        (zero_b, max_b)
    } else {
        (max_b, zero_b)
    };
    let known = max_a || max_b || zero_a || zero_b;

    let low = |v: u64| v & 0xffff;
    let q1 = low(e(a).max(1) + (up_a ^ 63 | (k & 0x3ff) << 6) + mul as u64);
    let q2 = low(e(b).max(1).wrapping_sub(up_b));
    let other = match root {
        true => 0,
        _ if div => low(!q2),
        _ => q2,
    };
    let bias = match root {
        true if narrow => 127,
        true => 1023,
        _ => 0,
    };
    let base = low(q1 + (other ^ bias) + mul as u64);
    let quotient = match () {
        _ if mul => x,
        _ if known => 0,
        _ if div => (((x >> 2) as u128) << 64).div_ceil(y as u128) as u64,
        _ => {
            let of = ((x >> (3 - (base & 1))) as u128) << 64;
            let r = of.isqrt();
            (r + (r * r != of) as u128) as u64
        }
    };
    let by = if root { quotient } else { y };
    let all = quotient as u128 * by as u128;
    let (lo, hi) = (all as u64, (all >> 64) as u64);
    let whole = if mul { hi } else { quotient << 1 };
    let least = base as i16 as i64;
    let first = (whole >> 63) as i64;
    let (down, exponent, below_all) = match () {
        _ if known => (63, 0, true),
        _ if root => (first as u64, base >> 1, false),
        _ if least + first >= 0 => (first as u64, (least + first) as u64, false),
        _ if least >= -63 => (-least as u64, 0, false),
        _ => (63, 0, true),
    };
    let n = whole >> down;
    let lost = whole & below(usize::try_from(down).expect("at most 63")) != 0;

    let mut found = Finds::default();
    found.num(up_a, 6);
    found.num(up_b, 6);
    found.digit(down & 7);
    found.digit(down >> 3);
    found.num(exponent, 12);
    found.num(other, 16);
    for v in [below_all, zero_a, zero_b] {
        found.bit(v);
    }
    found.bit(div && max_b != zero_b);
    let some_a = found.bit(a & FRACTION != 0);
    let na = found.bit(max_a && some_a);
    let nb = found.bit(max_b && b & FRACTION != 0);
    let n3 = found.bit(max_a && none_of);
    let n4 = found.bit(zero_a && many);
    let negative = found.bit(a >> 63 == 1 && !zero_a);
    let n5 = found.bit(root && negative);
    let nan = found.bit(na || nb);
    let nan = found.bit(nan || n3 || n4);
    let nan = found.bit(nan || n5);
    let inf = found.bit(max_a || many);
    let nothing = found.bit(zero_a || none_of);
    found.bit(known);
    found.bit(div && !known);
    let roots = found.bit(root && !known);
    found.bit(roots && base & 1 == 1);
    found.bit(!below_all && !root);
    found.bit(below_all && low(base + down) >> 15 == 0);
    found.bit(narrow && (n >> 10 ^ n >> 39) & 1 == 1);
    let odd = n >> if narrow { 39 } else { 10 } & 1 == 1;
    let even = found.bit(odd && lo == 0);
    let more = found.bit(mul && lo != 0);
    let up = found.bit(lost || even || more);
    let z = rounded(n, narrow, |_| up) + (exponent << 52);
    let special = found.bit(inf || nan);
    let over = found.bit(z >> 52 >= last && !known);
    let special = found.bit(special || over);
    let zero = found.bit(nothing && !special);
    found.bit(narrow && !special && !zero);
    found.bit(narrow && nan);
    let other = found.bit(b >> 63 == 1 && !root);
    let sign = found.bit((a >> 63 == 1) != other && !nan);
    found.bit(narrow && sign);
    [found.words[0], found.words[1], quotient]
}

/// Whether a comparison holds, and so whether its row goes the other way.
pub fn holds(a: u64, b: u64, k: u64) -> bool {
    let of = |x: u64| {
        if k & sum::OF_F32 != 0 {
            f32::from_bits(x as u32) as f64
        } else {
            f64::from_bits(x)
        }
    };
    let (a, b) = (of(a), of(b));
    (k & sum::LESS != 0 && a < b || k & sum::EQUAL != 0 && a == b) != (k & sum::NOT != 0)
}

/// The sum itself, for whoever makes the rows. None of this has to be right for a proof to be: the constraints are.
pub fn sum_of(a: u64, b: u64, k: u64) -> u64 {
    let single = |x: u64| f32::from_bits(x as u32);
    let double = f64::from_bits;
    let to_f64 = |x: f64| {
        if x.is_nan() {
            0x7ff8 << 48
        } else {
            x.to_bits()
        }
    };
    let to_f32 = |x: f32| {
        if x.is_nan() {
            0x7fc0_0000
        } else {
            x.to_bits() as u64
        }
    };
    if k & sum::PICK != 0 {
        let less = |a: i64, b: i64| (a < b) != (a < 0 && b < 0) && a != b;
        let wide = k & sum::TO_F32 == 0;
        let nan = if wide {
            double(a).is_nan() || double(b).is_nan()
        } else {
            single(a).is_nan() || single(b).is_nan()
        };
        // By their bits, where -0 comes before +0
        let first = if wide {
            less(a as i64, b as i64)
        } else {
            less(a as i32 as i64, b as i32 as i64)
        };
        return match () {
            _ if nan && wide => 0x7ff8 << 48,
            _ if nan => 0x7fc0_0000,
            _ if first != (k & sum::MAX != 0) => a,
            _ => b,
        };
    }
    if k & sum::ORDER != 0 {
        return holds(a, b, k) as u64;
    }
    if k & sum::DIRECTED != 0 {
        return work_out(a, b, k).1;
    }
    match k & !sum::SUB {
        sum::TO_F64 => to_f64(single(a) as f64),
        sum::DOWN => to_f32(double(a) as f32),
        sum::F64_TO_F32 => {
            let (a, b) = (double(a), double(b));
            // The sum and what it lacks. With that in its last bit it is as good as the exact one for a number with half as many places
            let all = a + b;
            let more = all - a;
            let rest = (a - (all - more)) + (b - more);
            let mut bits = all.to_bits();
            if rest != 0.0 && rest.is_finite() && bits & 1 == 0 {
                bits = if (rest > 0.0) == (all > 0.0) {
                    bits + 1
                } else {
                    bits - 1
                };
            }
            to_f32(double(bits) as f32)
        }
        sum::F32 if k & sum::SUB != 0 => to_f32(single(a) - single(b)),
        sum::F32 => to_f32(single(a) + single(b)),
        _ if k & sum::SUB != 0 => to_f64(double(a) - double(b)),
        _ => to_f64(double(a) + double(b)),
    }
}
/// And the product, the quotient or the root.
pub fn product_of(a: u64, b: u64, k: u64) -> u64 {
    macro_rules! of {
        ($a:expr, $b:expr, $nan:expr) => {{
            let (a, b) = ($a, $b);
            let v = match () {
                _ if k & product::MUL != 0 => a * b,
                _ if k & product::DIV != 0 => a / b,
                _ => a.sqrt(),
            };
            if v.is_nan() { $nan } else { v.to_bits() as u64 }
        }};
    }
    if k & product::F32 != 0 {
        of!(
            f32::from_bits(a as u32),
            f32::from_bits(b as u32),
            0x7fc0_0000
        )
    } else {
        of!(f64::from_bits(a), f64::from_bits(b), 0x7ff8 << 48)
    }
}
