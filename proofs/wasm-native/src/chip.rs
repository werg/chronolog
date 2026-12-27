//! A chip: one kind of row, as constraints on 64-bit words.
//!
//! A chip is written once as straight-line code over [`Lin`], and that code gives both the constraints that the verifier knows and the way the prover fills every committed word from the row's
//! inputs. XOR and shifts cost nothing: a [`Lin`] is an XOR of shifted committed words. Only `and`, `add`, `mul` and what is committed cost something.
//!
//! What binds chips to each other are flushes: a chip pushes tuples of words to the bus and pulls others from it, and the bus argument ([`crate::bus`]) shows that all that was pushed was pulled.

use binius_core::{
    ValueTable, Word,
    constraint_system::{
        AndConstraint, BmulConstraint, Composition, ConstraintSystem, ImulConstraint, Shift,
        ShiftVariant, ShiftedValueIndex, ValueIndex, ValueVecLayout, ZeroConstraint,
    },
};
use binius_verifier::config::B128;
use rayon::prelude::*;

/// A committed word under at most two shifts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Term {
    pub word: u32,
    pub shifts: [Shift; 2],
}

/// An XOR of shifted committed words and a constant.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lin {
    pub terms: Vec<Term>,
    pub constant: u64,
}

impl Lin {
    pub fn constant(k: u64) -> Self {
        Self {
            terms: vec![],
            constant: k,
        }
    }

    fn word(word: u32) -> Self {
        Self {
            terms: vec![Term {
                word,
                shifts: [Shift::IDENTITY; 2],
            }],
            constant: 0,
        }
    }

    fn shifted(&self, variant: ShiftVariant, amount: usize) -> Self {
        if amount == 0 {
            return self.clone();
        }
        let outer = Shift::new(variant, amount);
        let mut out = Self::constant(outer.apply(Word(self.constant)).0);
        for t in &self.terms {
            let [first, second] = t.shifts;
            let shifts = if second.is_identity() {
                match Shift::compose(first, outer) {
                    Composition::Single(one) => [one, Shift::IDENTITY],
                    Composition::Zero => continue,
                    Composition::Pair => [first, outer],
                }
            } else {
                match Shift::compose(second, outer) {
                    Composition::Single(one) => [first, one],
                    Composition::Zero => continue,
                    Composition::Pair => panic!("a third shift: commit the word first"),
                }
            };
            out.toggle(Term {
                word: t.word,
                shifts,
            });
        }
        out
    }

    fn toggle(&mut self, t: Term) {
        match self.terms.iter().position(|x| *x == t) {
            Some(i) => {
                self.terms.swap_remove(i);
            }
            None => self.terms.push(t),
        }
    }

    pub fn shl(&self, n: usize) -> Self {
        self.shifted(ShiftVariant::Sll, n)
    }
    pub fn shr(&self, n: usize) -> Self {
        self.shifted(ShiftVariant::Slr, n)
    }
    /// Bits `from..from + n`, moved down.
    pub fn bits(&self, from: usize, n: usize) -> Self {
        self.shl(64 - from - n).shr(64 - n)
    }
    /// Bit `i` alone, moved to `place`. Of bits next to each other all but the ends cancel out, so a sum of them costs no more than one.
    pub fn bit_at(&self, i: usize, place: usize) -> Self {
        let upto = |i: usize, place: usize| self.shl(63 - i).shr(63 - place);
        let mut out = upto(i, place);
        if i > 0 && place > 0 {
            out = &out ^ &upto(i - 1, place - 1);
        }
        out
    }
    /// Bit `i`, over the whole word.
    pub fn mask(&self, i: usize) -> Self {
        self.shl(63 - i).top()
    }
    /// The top bit, over the whole word.
    pub fn top(&self) -> Self {
        self.shifted(ShiftVariant::Sar, 63)
    }
    pub fn rotr(&self, n: usize) -> Self {
        self.shifted(ShiftVariant::Rotr, n % 64)
    }
    /// The top bit comes in from above.
    pub fn sar(&self, n: usize) -> Self {
        self.shifted(ShiftVariant::Sar, n)
    }
    /// Shifts within the low and the high half.
    pub fn shl32(&self, n: usize) -> Self {
        self.shifted(ShiftVariant::Sll32, n)
    }
    pub fn shr32(&self, n: usize) -> Self {
        self.shifted(ShiftVariant::Srl32, n)
    }
    pub fn rotr32(&self, n: usize) -> Self {
        self.shifted(ShiftVariant::Rotr32, n)
    }
    pub fn sra32(&self, n: usize) -> Self {
        self.shifted(ShiftVariant::Sra32, n)
    }

    /// Of every row from `first` on. `words` has one column of `rows` words after the other.
    #[inline]
    fn eval_into(&self, words: *const u64, log_rows: usize, first: usize, out: &mut [u64]) {
        out.fill(self.constant);
        for t in &self.terms {
            // SAFETY: the caller owns these rows of every column, and columns are only written before they are read.
            let column = unsafe {
                std::slice::from_raw_parts(
                    words.add(((t.word as usize) << log_rows) + first),
                    out.len(),
                )
            };
            let [a, b] = t.shifts;
            if a.is_identity() {
                out.iter_mut().zip(column).for_each(|(o, x)| *o ^= x);
            } else if b.is_identity() {
                each_shifted(a, out, column);
            } else {
                out.iter_mut()
                    .zip(column)
                    .for_each(|(o, x)| *o ^= b.apply(a.apply(Word(*x))).0);
            }
        }
    }
}

#[inline]
fn each_shifted(s: Shift, out: &mut [u64], column: &[u64]) {
    let n = s.amount as u32;
    match s.variant {
        ShiftVariant::Sll => out.iter_mut().zip(column).for_each(|(o, x)| *o ^= x << n),
        ShiftVariant::Slr => out.iter_mut().zip(column).for_each(|(o, x)| *o ^= x >> n),
        ShiftVariant::Sar => out
            .iter_mut()
            .zip(column)
            .for_each(|(o, x)| *o ^= ((*x as i64) >> n) as u64),
        ShiftVariant::Rotr => out
            .iter_mut()
            .zip(column)
            .for_each(|(o, x)| *o ^= x.rotate_right(n)),
        _ => out
            .iter_mut()
            .zip(column)
            .for_each(|(o, x)| *o ^= s.apply(Word(*x)).0),
    }
}

impl std::ops::BitXor for &Lin {
    type Output = Lin;
    fn bitxor(self, other: &Lin) -> Lin {
        let mut out = self.clone();
        out.constant ^= other.constant;
        for t in &other.terms {
            out.toggle(*t);
        }
        out
    }
}
impl std::ops::BitXor<u64> for &Lin {
    type Output = Lin;
    fn bitxor(self, other: u64) -> Lin {
        Lin {
            constant: self.constant ^ other,
            ..self.clone()
        }
    }
}

/// How the prover gets a committed word.
#[derive(Clone, Debug)]
enum Fill {
    Input(usize),
    /// A sum that later needs more shifts than a term can have.
    Copy(Lin),
    And(Lin, Lin),
    /// The carries out of every bit of `a + b + carry_in`, or `a & b` where `arithmetic` is zero.
    Carries {
        a: Lin,
        b: Lin,
        carry_in: Lin,
        arithmetic: Option<Lin>,
    },
    /// The same for two sums of 32 bits, one in each half.
    Carries32(Lin, Lin),
    MulLow(Lin, Lin),
    MulHigh(Lin, Lin),
    /// The carries of several sums, one for each of these ranges of bits, of which nothing goes from one to the next. A sum may be of the one before it, so all are worked out as many times as they are.
    Sums {
        a: Lin,
        b: Lin,
        carry_in: Lin,
        ranges: Vec<(u32, u32)>,
    },
    /// Whatever fits, by the prover's own reckoning.
    Found(Vec<Lin>, fn(&[u64]) -> u64),
    /// Half of a product in GF(2^128). A number is two words, the lower one first.
    FieldLow([Lin; 4]),
    FieldHigh([Lin; 4]),
}

impl Fill {
    fn lins_mut(&mut self) -> Vec<&mut Lin> {
        match self {
            Fill::Input(_) => vec![],
            Fill::Copy(a) => vec![a],
            Fill::And(a, b) | Fill::Carries32(a, b) | Fill::MulLow(a, b) | Fill::MulHigh(a, b) => {
                vec![a, b]
            }
            Fill::Carries {
                a,
                b,
                carry_in,
                arithmetic,
            } => [a, b, carry_in].into_iter().chain(arithmetic).collect(),
            Fill::FieldLow(all) | Fill::FieldHigh(all) => all.iter_mut().collect(),
            Fill::Sums { a, b, carry_in, .. } => vec![a, b, carry_in],
            Fill::Found(from, _) => from.iter_mut().collect(),
        }
    }
}

/// A number of GF(2^128) from its two words.
pub fn field(lo: u64, hi: u64) -> B128 {
    B128::from(lo as u128 | (hi as u128) << 64)
}
/// And the words of a number.
pub fn halves(x: B128) -> [u64; 2] {
    let x = u128::from(x);
    [x as u64, (x >> 64) as u64]
}

/// Tuples that a row pushes to the bus or pulls from it.
#[derive(Clone, Debug)]
pub struct Flush {
    pub push: bool,
    /// The bus that is meant. Not zero: a tuple without a tag says nothing.
    pub tag: u64,
    /// One bit. Where it is 0 the tuple has no tag, and can only meet others without one.
    pub on: Lin,
    pub words: Vec<Lin>,
}

/// What a pinned word is called until `finish` says where it lies.
const PINNED: u32 = 1 << 24;

#[derive(Clone, Debug, Default)]
pub struct Chip {
    pub name: &'static str,
    fills: Vec<Fill>,
    /// Words that don't depend on a run: their columns are committed to by themselves, and whoever checks a proof has the root. They lie after all others, from a multiple of a power of two on that
    /// they fit into. What is between is nothing, and weighs nothing in any claim.
    n_pinned: usize,
    pinned_at: usize,
    pub n_inputs: usize,
    /// The inputs of a row that says nothing.
    idle: Vec<u64>,
    ands: Vec<[Lin; 3]>,
    zeros: Vec<Lin>,
    muls: Vec<[Lin; 4]>,
    /// Two factors and their product in GF(2^128).
    fields: Vec<[Lin; 6]>,
    pub flushes: Vec<Flush>,
}

impl Chip {
    pub fn new(name: &'static str) -> Self {
        Self {
            name,
            ..Default::default()
        }
    }

    fn commit(&mut self, fill: Fill) -> Lin {
        self.fills.push(fill);
        Lin::word(self.fills.len() as u32 - 1)
    }

    /// A word that the prover chooses. `idle` is what it is in a row that says nothing.
    pub fn input_or(&mut self, idle: u64) -> Lin {
        self.n_inputs += 1;
        self.idle.push(idle);
        self.commit(Fill::Input(self.n_inputs - 1))
    }
    pub fn input(&mut self) -> Lin {
        self.input_or(0)
    }

    /// A word that whoever checks a proof has pinned. A chip that has some needs `finish`.
    pub fn pinned(&mut self) -> Lin {
        assert_eq!(self.pinned_at, 0, "a finished chip");
        self.n_pinned += 1;
        Lin::word(PINNED + self.n_pinned as u32 - 1)
    }

    /// Says where the pinned words lie, when all words are there.
    pub fn finish(mut self) -> Self {
        assert!(self.pinned_at == 0 && self.n_pinned > 0 && !self.fills.is_empty());
        self.pinned_at = (self.fills.len()).next_multiple_of(self.n_pinned.next_power_of_two());
        let at = self.pinned_at as u32;
        let mut fills = std::mem::take(&mut self.fills);
        let mut flushes = std::mem::take(&mut self.flushes);
        let all = self.lins_mut();
        let all = all.chain(fills.iter_mut().flat_map(Fill::lins_mut));
        let all = all.chain(
            flushes
                .iter_mut()
                .flat_map(|f| f.words.iter_mut().chain([&mut f.on])),
        );
        for t in all.flat_map(|l| &mut l.terms).filter(|t| t.word >= PINNED) {
            t.word = t.word - PINNED + at;
        }
        (self.fills, self.flushes) = (fills, flushes);
        self
    }
    /// How many pinned words there are, and where they begin.
    pub fn pinned_words(&self) -> (usize, usize) {
        (self.n_pinned, self.pinned_at)
    }
    /// Whether it has products of integers.
    pub fn multiplies(&self) -> bool {
        !self.muls.is_empty()
    }
    /// Words that a proof commits to.
    pub fn n_committed(&self) -> usize {
        self.fills.len()
    }

    /// The same as `a`, as one word.
    pub fn word(&mut self, a: &Lin) -> Lin {
        let w = self.commit(Fill::Copy(a.clone()));
        self.assert_eq(a, &w);
        w
    }

    pub fn and(&mut self, a: &Lin, b: &Lin) -> Lin {
        let c = self.commit(Fill::And(a.clone(), b.clone()));
        self.ands.push([a.clone(), b.clone(), c.clone()]);
        c
    }

    /// `a & b == c`, without a new word.
    pub fn assert_and(&mut self, a: &Lin, b: &Lin, c: &Lin) {
        self.ands.push([a.clone(), b.clone(), c.clone()]);
    }

    pub fn assert_zero(&mut self, a: &Lin) {
        self.zeros.push(a.clone());
    }

    pub fn assert_eq(&mut self, a: &Lin, b: &Lin) {
        self.zeros.push(a ^ b);
    }

    /// `a + b + carry_in` (one bit), and the carries out of every bit.
    pub fn add_carries(&mut self, a: &Lin, b: &Lin, carry_in: &Lin) -> (Lin, Lin) {
        let c = self.commit(Fill::Carries {
            a: a.clone(),
            b: b.clone(),
            carry_in: carry_in.clone(),
            arithmetic: None,
        });
        let into = &c.shl(1) ^ carry_in;
        self.ands.push([a ^ &into, b ^ &into, &c ^ &into]);
        (&(a ^ b) ^ &into, c)
    }

    pub fn add(&mut self, a: &Lin, b: &Lin) -> Lin {
        self.add_carries(a, b, &Lin::default()).0
    }

    /// Two sums of 32 bits, one in each half. What the lower one carries out goes nowhere.
    pub fn add32(&mut self, a: &Lin, b: &Lin) -> Lin {
        let c = self.commit(Fill::Carries32(a.clone(), b.clone()));
        let into = c.shl32(1);
        self.ands.push([a ^ &into, b ^ &into, &c ^ &into]);
        &(a ^ b) ^ &into
    }

    /// With `arithmetic` all ones: the carries of `a + b + carry_in` and what they add to `a ^ b`. With 0: `a & b`, and 0.
    pub fn add_or_and(&mut self, a: &Lin, b: &Lin, carry_in: &Lin, arithmetic: &Lin) -> (Lin, Lin) {
        let c = self.commit(Fill::Carries {
            a: a.clone(),
            b: b.clone(),
            carry_in: carry_in.clone(),
            arithmetic: Some(arithmetic.clone()),
        });
        let into = &self.and(arithmetic, &c.shl(1)) ^ carry_in;
        self.ands.push([a ^ &into, b ^ &into, &c ^ &into]);
        (c, into)
    }

    /// Several sums in one word, each in a range of bits that begins at one of `starts` and ends where the next begins. `of` gives `a`, `b` and the carries in (bits at `starts`) by the word that this
    /// returns, which has the carries out of every bit: so a sum may be of the ones before it.
    pub fn sums(&mut self, starts: &[u32], of: impl FnOnce(&Lin) -> [Lin; 3]) -> Lin {
        assert!(starts[0] == 0 && starts.is_sorted());
        let c = Lin::word(self.fills.len() as u32);
        let [a, b, carry_in] = of(&c);
        let ends = starts[1..].iter().copied().chain([64]);
        let ranges: Vec<_> = starts.iter().copied().zip(ends).collect();
        let mut into = &c.shl(1) ^ &carry_in;
        for (start, _) in &ranges[1..] {
            // Not what the range below carries out
            into = &into ^ &c.bit_at(*start as usize - 1, *start as usize);
        }
        self.ands.push([&a ^ &into, &b ^ &into, &c ^ &into]);
        self.commit(Fill::Sums {
            a,
            b,
            carry_in,
            ranges,
        })
    }

    /// A word that the prover works out from others, and that constraints have to bind as if it were free.
    pub fn found(&mut self, from: Vec<Lin>, f: fn(&[u64]) -> u64) -> Lin {
        self.commit(Fill::Found(from, f))
    }

    pub fn mul(&mut self, a: &Lin, b: &Lin) -> (Lin, Lin) {
        let lo = self.commit(Fill::MulLow(a.clone(), b.clone()));
        let hi = self.commit(Fill::MulHigh(a.clone(), b.clone()));
        self.muls
            .push([a.clone(), b.clone(), lo.clone(), hi.clone()]);
        (lo, hi)
    }

    /// A product in GF(2^128).
    pub fn mul_field(&mut self, a: &[Lin; 2], b: &[Lin; 2]) -> [Lin; 2] {
        let all = [&a[0], &a[1], &b[0], &b[1]].map(Lin::clone);
        let lo = self.commit(Fill::FieldLow(all.clone()));
        let hi = self.commit(Fill::FieldHigh(all.clone()));
        let [a, b, c, d] = all;
        self.fields.push([a, b, c, d, lo.clone(), hi.clone()]);
        [lo, hi]
    }

    /// A word is 0 or all ones.
    pub fn assert_mask(&mut self, a: &Lin) {
        self.zeros.push(a ^ &a.top());
    }

    pub fn flush(&mut self, push: bool, tag: u64, on: &Lin, words: Vec<Lin>) {
        assert_ne!(tag, 0);
        self.flushes.push(Flush {
            push,
            tag,
            on: on.clone(),
            words,
        });
    }

    /// All words of a row, with the pinned ones.
    pub fn n_words(&self) -> usize {
        self.fills.len().max(self.pinned_at + self.n_pinned)
    }
    pub fn n_muls(&self) -> usize {
        self.muls.len()
    }
    pub fn n_ands(&self) -> usize {
        self.ands.len()
    }

    fn layout(&self) -> ValueVecLayout {
        ValueVecLayout {
            n_const: self.constants().len(),
            n_inout: 0,
            n_witness: 0,
            n_internal: self.n_words(),
            n_scratch: 0,
        }
    }

    fn lins_mut(&mut self) -> impl Iterator<Item = &mut Lin> {
        self.ands
            .iter_mut()
            .flatten()
            .chain(&mut self.zeros)
            .chain(self.muls.iter_mut().flatten())
            .chain(self.fields.iter_mut().flatten())
    }
    fn lins(&self) -> impl Iterator<Item = &Lin> {
        self.ands
            .iter()
            .flatten()
            .chain(&self.zeros)
            .chain(self.muls.iter().flatten())
            .chain(self.fields.iter().flatten())
    }

    fn constants(&self) -> Vec<Word> {
        let mut all: Vec<u64> = self
            .lins()
            .map(|l| l.constant)
            .filter(|k| *k != 0)
            .chain([u64::MAX])
            .collect();
        all.sort_unstable();
        all.dedup();
        all.into_iter().map(Word).collect()
    }

    pub fn constraint_system(&self) -> ConstraintSystem {
        let constants = self.constants();
        let operand = |l: &Lin| -> Vec<ShiftedValueIndex> {
            let mut out: Vec<_> = l
                .terms
                .iter()
                .map(|t| ShiftedValueIndex::new(ValueIndex::private(t.word), t.shifts))
                .collect();
            if l.constant != 0 {
                out.push(ShiftedValueIndex::plain(ValueIndex::constant(
                    constants.binary_search(&Word(l.constant)).unwrap() as u32,
                )));
            }
            out
        };
        let cs = ConstraintSystem {
            n_inout: 0,
            n_private: self.n_words(),
            zero_constraints: self
                .zeros
                .iter()
                .map(|l| ZeroConstraint([operand(l)]))
                .collect(),
            and_constraints: self
                .ands
                .iter()
                .map(|abc| AndConstraint(abc.each_ref().map(operand)))
                .collect(),
            imul_constraints: self
                .muls
                .iter()
                .map(|m| ImulConstraint(m.each_ref().map(operand)))
                .collect(),
            bmul_constraints: self
                .fields
                .iter()
                .map(|m| BmulConstraint(m.each_ref().map(operand)))
                .collect(),
            constants: constants.clone(),
        };
        cs.validate()
            .unwrap_or_else(|e| panic!("{}: {e}", self.name));
        cs
    }

    /// Fills `2^log_rows` rows. `inputs` has the inputs of one row after the other, and the rows after them say nothing.
    pub fn fill(&self, inputs: &[u64], log_rows: usize) -> Columns {
        self.fill_pinned(&[], inputs, log_rows)
    }

    /// The columns of the pinned words, from those of one row after the other. The rows after them have zeros.
    pub fn fill_pins(&self, pinned: &[u64], log_rows: usize) -> Vec<u64> {
        let n = self.n_pinned;
        assert!(pinned.len() <= n << log_rows && (n == 0 || pinned.len().is_multiple_of(n)));
        let mut out = vec![0; n << log_rows];
        for (row, words) in pinned.chunks(n.max(1)).enumerate() {
            (words.iter().enumerate()).for_each(|(w, x)| out[(w << log_rows) + row] = *x);
        }
        out
    }

    /// `pinned`: the same for the pinned words.
    pub fn fill_pinned(&self, pinned: &[u64], inputs: &[u64], log_rows: usize) -> Columns {
        assert!(self.n_pinned == 0 || self.pinned_at > 0, "finish it first");
        let rows = 1usize << log_rows;
        assert!(
            inputs.len().is_multiple_of(self.n_inputs) && inputs.len() / self.n_inputs <= rows,
            "{}: {} inputs",
            self.name,
            inputs.len()
        );
        let mut words = vec![0u64; self.n_words() << log_rows];
        words[self.pinned_at << log_rows..][..self.n_pinned << log_rows]
            .copy_from_slice(&self.fill_pins(pinned, log_rows));
        struct Shared(*mut u64);
        // SAFETY: each task writes and reads only its own rows.
        unsafe impl Sync for Shared {}
        let shared = Shared(words.as_mut_ptr());
        const TILE: usize = 256;
        (0..rows.div_ceil(TILE)).into_par_iter().for_each(|tile| {
            let shared = &shared;
            let first = tile * TILE;
            let n = TILE.min(rows - first);
            let (mut a, mut b, mut c, mut k) =
                ([0u64; TILE], [0u64; TILE], [0u64; TILE], [0u64; TILE]);
            for (w, fill) in self.fills.iter().enumerate() {
                // SAFETY: this column's rows of this tile, which no other task touches.
                let out = unsafe {
                    std::slice::from_raw_parts_mut(shared.0.add((w << log_rows) + first), n)
                };
                let eval = |l: &Lin, to: &mut [u64]| l.eval_into(shared.0, log_rows, first, to);
                match fill {
                    Fill::Input(k) => out.iter_mut().enumerate().for_each(|(i, o)| {
                        *o = inputs
                            .get((first + i) * self.n_inputs + k)
                            .copied()
                            .unwrap_or(self.idle[*k])
                    }),
                    Fill::Copy(x) => eval(x, out),
                    Fill::And(x, y) => {
                        eval(x, &mut a[..n]);
                        eval(y, &mut b[..n]);
                        for i in 0..n {
                            out[i] = a[i] & b[i];
                        }
                    }
                    Fill::Carries {
                        a: x,
                        b: y,
                        carry_in,
                        arithmetic,
                    } => {
                        eval(x, &mut a[..n]);
                        eval(y, &mut b[..n]);
                        eval(carry_in, &mut c[..n]);
                        k[..n].fill(u64::MAX);
                        if let Some(m) = arithmetic {
                            eval(m, &mut k[..n]);
                        }
                        for i in 0..n {
                            let sum = a[i].wrapping_add(b[i]).wrapping_add(c[i]);
                            let carries = (a[i] & b[i]) | ((a[i] | b[i]) & !sum);
                            out[i] = (carries & k[i]) | (a[i] & b[i] & !k[i]);
                        }
                    }
                    Fill::Carries32(x, y) => {
                        eval(x, &mut a[..n]);
                        eval(y, &mut b[..n]);
                        const TOP: u64 = 0x8000_0000_8000_0000;
                        for i in 0..n {
                            let sum = ((a[i] & !TOP) + (b[i] & !TOP)) ^ ((a[i] ^ b[i]) & TOP);
                            out[i] = (a[i] & b[i]) | ((a[i] | b[i]) & !sum);
                        }
                    }
                    Fill::Sums {
                        a: x,
                        b: y,
                        carry_in,
                        ranges,
                    } => {
                        // The operands may read this very column, so nothing else holds on to it here
                        let own = unsafe { shared.0.add((w << log_rows) + first) };
                        // A range reads only those below it, so this many times are enough, and mostly far fewer
                        for turn in 0..=ranges.len() {
                            eval(x, &mut a[..n]);
                            eval(y, &mut b[..n]);
                            eval(carry_in, &mut c[..n]);
                            for i in 0..n {
                                k[i] = ranges.iter().fold(0, |all, (start, end)| {
                                    let width = end - start;
                                    let part = |w: u64| w >> start << (64 - width) >> (64 - width);
                                    let (x, y) = (part(a[i]), part(b[i]));
                                    let sum = x.wrapping_add(y).wrapping_add(part(c[i]) & 1);
                                    all | ((x & y) | ((x | y) & !sum)) << start
                                });
                            }
                            // SAFETY: as for `out`, which isn't used in this arm.
                            let before = unsafe { std::slice::from_raw_parts_mut(own, n) };
                            if turn > 0 && before == &k[..n] {
                                break;
                            }
                            before.copy_from_slice(&k[..n]);
                        }
                    }
                    Fill::Found(from, f) => {
                        let mut of = vec![0; from.len() * n];
                        for (l, to) in from.iter().zip(of.chunks_mut(n)) {
                            eval(l, to);
                        }
                        let mut args = vec![0; from.len()];
                        for i in 0..n {
                            (args.iter_mut().zip(of.chunks(n))).for_each(|(a, all)| *a = all[i]);
                            out[i] = f(&args);
                        }
                    }
                    Fill::MulLow(x, y) | Fill::MulHigh(x, y) => {
                        eval(x, &mut a[..n]);
                        eval(y, &mut b[..n]);
                        let shift = if matches!(fill, Fill::MulLow(..)) {
                            0
                        } else {
                            64
                        };
                        for i in 0..n {
                            out[i] = ((a[i] as u128 * b[i] as u128) >> shift) as u64;
                        }
                    }
                    Fill::FieldLow(factors) | Fill::FieldHigh(factors) => {
                        let high = matches!(fill, Fill::FieldHigh(_)) as usize;
                        for (l, to) in factors.iter().zip([&mut a, &mut b, &mut c, &mut k]) {
                            eval(l, &mut to[..n]);
                        }
                        for i in 0..n {
                            out[i] = halves(field(a[i], b[i]) * field(c[i], k[i]))[high];
                        }
                    }
                }
            }
        });
        Columns { log_rows, words }
    }

    /// The first broken constraint, for whoever writes a chip. The proof doesn't need it.
    pub fn check(&self, columns: &Columns) -> Result<(), String> {
        for row in 0..1 << columns.log_rows {
            let at = |l: &Lin| columns.eval(l, row);
            for (i, [a, b, c]) in self.ands.iter().enumerate() {
                if at(a) & at(b) != at(c) {
                    return Err(format!(
                        "{}: row {row} breaks and {i}: {:x} & {:x} != {:x}",
                        self.name,
                        at(a),
                        at(b),
                        at(c)
                    ));
                }
            }
            for (i, z) in self.zeros.iter().enumerate() {
                if at(z) != 0 {
                    return Err(format!(
                        "{}: row {row} breaks zero {i}: {:x}",
                        self.name,
                        at(z)
                    ));
                }
            }
            for (i, [a, b, lo, hi]) in self.muls.iter().enumerate() {
                if at(a) as u128 * at(b) as u128 != (at(hi) as u128) << 64 | at(lo) as u128 {
                    return Err(format!("{}: row {row} breaks mul {i}", self.name));
                }
            }
            for (i, m) in self.fields.iter().enumerate() {
                let [a, b, c, d, lo, hi] = m.each_ref().map(at);
                if field(a, b) * field(c, d) != field(lo, hi) {
                    return Err(format!("{}: row {row} breaks field mul {i}", self.name));
                }
            }
        }
        Ok(())
    }

    /// How many bits of its constraints a row breaks. For tests that look for a way around them.
    pub fn broken_bits(&self, columns: &Columns, row: usize) -> u32 {
        let at = |l: &Lin| columns.eval(l, row);
        let ands = self.ands.iter().map(|[a, b, c]| at(a) & at(b) ^ at(c));
        let muls = self.muls.iter().map(|[a, b, lo, hi]| {
            let all = at(a) as u128 * at(b) as u128;
            (all as u64 ^ at(lo)) | ((all >> 64) as u64 ^ at(hi))
        });
        let fields = self.fields.iter().map(|m| {
            let [a, b, c, d, lo, hi] = m.each_ref().map(at);
            let of = halves(field(a, b) * field(c, d));
            (of[0] ^ lo) | (of[1] ^ hi)
        });
        let zeros = self.zeros.iter().map(at);
        let all = ands.chain(muls).chain(fields).chain(zeros);
        all.map(u64::count_ones).sum()
    }

    pub fn table<'a>(&self, columns: &'a Columns) -> ValueTable<&'a [Word]> {
        ValueTable::from_hidden_words(self.layout(), columns.log_rows, columns.as_words())
    }
}

/// The committed words of all rows of a chip, one column after the other.
#[derive(Clone)]
pub struct Columns {
    pub log_rows: usize,
    pub words: Vec<u64>,
}

impl Columns {
    pub fn as_words(&self) -> &[Word] {
        // SAFETY: `Word` is `repr(transparent)` over `u64`, asserted here by size and alignment.
        const { assert!(size_of::<Word>() == 8 && align_of::<Word>() == align_of::<u64>()) };
        unsafe { std::slice::from_raw_parts(self.words.as_ptr().cast(), self.words.len()) }
    }

    pub fn eval(&self, l: &Lin, row: usize) -> u64 {
        let mut out = [0];
        self.eval_into(l, row, &mut out);
        out[0]
    }

    #[inline]
    pub fn eval_into(&self, l: &Lin, first: usize, out: &mut [u64]) {
        assert!(first + out.len() <= 1 << self.log_rows);
        l.eval_into(self.words.as_ptr(), self.log_rows, first, out)
    }
}
