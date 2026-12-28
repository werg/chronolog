//! Writes down what a check does, as steps between cells: so a check of a proof can itself be proved (`fold`).
//!
//! The check is the same code that checks bytes, over a channel whose numbers know which cell they are in. What it does never depends on what a proof says, so a run over a proof of zeros gives all steps,
//! and a run over a real one the same steps with its values. A cell has 128 bits, and one step makes it; which cells have to be equal is a list of its own.

use std::{
    cell::RefCell,
    collections::HashMap,
    iter::{Product, Sum},
    ops::{Add, AddAssign, Mul, MulAssign, Neg, Shr, Sub, SubAssign},
};

use binius_core::Word;
use binius_field::{
    ExtensionField, Field,
    arithmetic_traits::{InvertOrZero, Square},
    field::FieldOps,
};
use binius_iop::{
    channel::grinding::GrindingVerifierChannel,
    merkle_channel::{Error as MerkleError, MerkleIPVerifierChannel},
};
use binius_ip::channel::{Error, IPVerifierChannel, WordIPVerifierChannel};
use binius_transcript::VerifierTranscript;
use binius_verifier::config::B128;

use crate::{
    chip::halves,
    drawn::{self, CHUNK_END, CHUNK_START, Drawn, HASH_ROOT, How, PARENT},
    wide::{KnownRoots, Root},
};

pub type Cell = u32;

/// What makes the cells named last from the others.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// `d = a + b` and `d = a * b`.
    Add([Cell; 3]),
    Mul([Cell; 3]),
    /// The compression of BLAKE3.
    Hash {
        cv: [Cell; 2],
        block: [Cell; 4],
        how: How,
        out: [Cell; 2],
    },
    /// One level up a hash tree: the other child is the prover's, the low bit of `index` says which one is `own`, and `up` is the index without that bit.
    Climb {
        own: [Cell; 2],
        other: [Cell; 2],
        index: Cell,
        up: Cell,
        out: [Cell; 2],
    },
    /// `bits` bits of `of` from bit `from` on, which are all in one of its words.
    Bits {
        of: Cell,
        from: u32,
        bits: u32,
        out: Cell,
    },
    /// `out = sum + ` those of the four that the low bits of `word` say, and `rest` is `word` without these bits.
    Terms {
        word: Cell,
        sum: Cell,
        of: [Cell; 4],
        rest: Cell,
        out: Cell,
    },
    /// The bits of two cells taken in turns, 256 bits in all.
    Zip { from: [Cell; 2], out: [Cell; 2] },
    /// `value` is at `at` in a table, and what a table has at the number in the cell `at`.
    Put { table: u32, at: u32, value: Cell },
    Look { table: u32, at: Cell, value: Cell },
}

#[derive(Clone, Default)]
pub struct Tape {
    pub steps: Vec<Step>,
    /// What each cell has.
    pub values: Vec<B128>,
    /// Pairs that a check says are equal.
    pub equal: Vec<[Cell; 2]>,
    /// Cells whose values are part of the program.
    pub constants: Vec<(B128, Cell)>,
    /// Cells that the outer statement gives.
    pub public: Vec<Cell>,
    known: HashMap<u128, Cell>,
    tables: HashMap<Vec<Cell>, u32>,
    n_tables: u32,
    bits: HashMap<(Cell, u32, u32), Cell>,
    /// See [`record_lie`].
    lie: bool,
}

thread_local! {
    static TAPE: RefCell<Option<Tape>> = const { RefCell::new(None) };
}
fn tape<T>(f: impl FnOnce(&mut Tape) -> T) -> T {
    TAPE.with(|t| f(t.borrow_mut().as_mut().expect("nothing is being recorded")))
}
/// All that `f` does with numbers of this module.
pub fn record<T>(f: impl FnOnce() -> T) -> (T, Tape) {
    record_on(Tape::default(), f)
}
#[doc(hidden)]
/// The same of a proof with too little work, where a check ends otherwise: so a test can see what the rows say of it.
pub fn record_lie<T>(f: impl FnOnce() -> T) -> (T, Tape) {
    let lie = Tape { lie: true, ..Default::default() };
    record_on(lie, f)
}
fn record_on<T>(empty: Tape, f: impl FnOnce() -> T) -> (T, Tape) {
    TAPE.with(|t| {
        assert!(
            t.replace(Some(empty)).is_none(),
            "a recording inside of another"
        )
    });
    let out = f();
    let tape = TAPE.with(|t| t.take()).expect("the tape");
    (out, tape)
}

/// How many steps `f` takes, for whoever wants to know what a check spends them on.
pub fn counted<T>(what: &str, f: impl FnOnce() -> T) -> T {
    let kinds = || {
        TAPE.with(|t| {
            let t = t.borrow();
            let mut all = [0usize; 4];
            for s in &t.as_ref()?.steps {
                all[match s {
                    Step::Mul(_) => 0,
                    Step::Add(_) => 1,
                    Step::Hash { .. } | Step::Climb { .. } => 2,
                    _ => 3,
                }] += 1;
            }
            Some(all)
        })
    };
    let before = kinds();
    let out = f();
    if let (Some(a), Some(b)) = (before, kinds()) {
        let [mul, add, hash, other] = std::array::from_fn(|i| b[i] - a[i]);
        eprintln!("{what:>16} {mul:7} products {add:7} sums {hash:6} hashes {other:6} others");
    }
    out
}

impl Tape {
    fn cell(&mut self, value: B128) -> Cell {
        self.values.push(value);
        self.values.len() as Cell - 1
    }
    fn constant(&mut self, value: B128) -> Cell {
        if let Some(cell) = self.known.get(&u128::from(value)) {
            return *cell;
        }
        let cell = self.cell(value);
        self.known.insert(u128::from(value), cell);
        self.constants.push((value, cell));
        cell
    }
}

/// A number: a constant of the program, or what a cell has.
#[derive(Clone, Copy, Debug)]
pub struct Num {
    value: B128,
    cell: Option<Cell>,
}
impl Num {
    pub fn value(&self) -> B128 {
        self.value
    }
    pub fn cell(&self) -> Cell {
        self.cell.unwrap_or_else(|| tape(|t| t.constant(self.value)))
    }
    /// Of a new cell.
    fn new(value: B128) -> Self {
        Self::at(tape(|t| t.cell(value)))
    }
    fn at(cell: Cell) -> Self {
        Self {
            value: tape(|t| t.values[cell as usize]),
            cell: Some(cell),
        }
    }
    /// A number that the outer statement gives.
    pub fn public(value: B128) -> Self {
        let n = Self::new(value);
        tape(|t| t.public.push(n.cell()));
        n
    }
    /// A number that the prover says.
    pub fn said(value: B128) -> Self {
        Self::new(value)
    }
    fn is(&self, constant: B128) -> bool {
        self.cell.is_none() && self.value == constant
    }
    fn step(value: B128, step: impl FnOnce(Cell) -> Step) -> Self {
        let out = Self::new(value);
        tape(|t| t.steps.push(step(out.cell())));
        out
    }
    pub fn equals(&self, other: &Self) {
        if self.cell.is_none() && other.cell.is_none() {
            assert_eq!(self.value, other.value, "constants of the program");
            return;
        }
        let both = [self.cell(), other.cell()];
        tape(|t| t.equal.push(both));
    }
}
impl Num {
    /// The two words of it, each in a cell.
    pub(crate) fn halves(&self) -> [Num; 2] {
        if self.cell.is_none() {
            return halves(self.value).map(|w| B128::new(w.into()).into());
        }
        [0, 64].map(|from| bits_of(*self, from, 64))
    }
}
impl From<B128> for Num {
    fn from(value: B128) -> Self {
        Self { value, cell: None }
    }
}

fn add(a: Num, b: Num) -> Num {
    match (a.cell, b.cell) {
        (None, None) => (a.value + b.value).into(),
        _ if a.is(B128::ZERO) => b,
        _ if b.is(B128::ZERO) => a,
        // The same twice is nothing
        (Some(x), Some(y)) if x == y => B128::ZERO.into(),
        _ => {
            let (x, y) = (a.cell(), b.cell());
            Num::step(a.value + b.value, |out| Step::Add([x, y, out]))
        }
    }
}
fn mul(a: Num, b: Num) -> Num {
    match (a.cell, b.cell) {
        (None, None) => (a.value * b.value).into(),
        _ if a.is(B128::ZERO) || b.is(B128::ZERO) => B128::ZERO.into(),
        _ if a.is(B128::ONE) => b,
        _ if b.is(B128::ONE) => a,
        _ => {
            let (x, y) = (a.cell(), b.cell());
            Num::step(a.value * b.value, |out| Step::Mul([x, y, out]))
        }
    }
}

macro_rules! operators {
    ($($op:ident $f:ident $assign:ident $g:ident $by:ident;)*) => {$(
        impl $op for Num {
            type Output = Num;
            fn $f(self, b: Num) -> Num { $by(self, b) }
        }
        impl $op<&Num> for Num {
            type Output = Num;
            fn $f(self, b: &Num) -> Num { $by(self, *b) }
        }
        impl $assign for Num {
            fn $g(&mut self, b: Num) { *self = $by(*self, b); }
        }
        impl $assign<&Num> for Num {
            fn $g(&mut self, b: &Num) { *self = $by(*self, *b); }
        }
    )*};
}
operators! {
    Add add AddAssign add_assign add;
    Sub sub SubAssign sub_assign add;
    Mul mul MulAssign mul_assign mul;
}
impl Neg for Num {
    type Output = Self;
    fn neg(self) -> Self {
        self
    }
}
impl Sum for Num {
    fn sum<I: Iterator<Item = Self>>(all: I) -> Self {
        all.fold(Self::zero(), add)
    }
}
impl<'a> Sum<&'a Num> for Num {
    fn sum<I: Iterator<Item = &'a Self>>(all: I) -> Self {
        all.copied().sum()
    }
}
impl Product for Num {
    fn product<I: Iterator<Item = Self>>(all: I) -> Self {
        all.fold(Self::one(), mul)
    }
}
impl<'a> Product<&'a Num> for Num {
    fn product<I: Iterator<Item = &'a Self>>(all: I) -> Self {
        all.copied().product()
    }
}
impl Square for Num {
    fn square(self) -> Self {
        mul(self, self)
    }
}
impl InvertOrZero for Num {
    /// The prover says it. With `one = x * inverse`: from `one * x = x` and `one * inverse = inverse` it's 1 where `x` isn't 0, and where it is, so is the inverse.
    fn invert_or_zero(self) -> Self {
        let value = self.value.invert_or_zero();
        if self.cell.is_none() {
            return value.into();
        }
        let inverse = Num::new(value);
        let one = mul(self, inverse);
        mul(one, self).equals(&self);
        mul(one, inverse).equals(&inverse);
        inverse
    }
}
impl FieldOps for Num {
    type Scalar = B128;
    fn zero() -> Self {
        B128::ZERO.into()
    }
    fn one() -> Self {
        B128::ONE.into()
    }
    /// All bits as one vector whose place has 14 bits: a turn is one of these places by 7, and taking the two halves in turns moves them by one.
    fn square_transpose<FSub: Field>(all: &mut [Self])
    where
        B128: ExtensionField<FSub>,
    {
        assert_eq!(<B128 as ExtensionField<FSub>>::DEGREE, 128, "single bits");
        assert_eq!(all.len(), 128);
        if all.iter().all(|n| n.cell.is_none()) {
            let mut values: Vec<B128> = all.iter().map(|n| n.value).collect();
            <B128 as FieldOps>::square_transpose::<FSub>(&mut values);
            all.iter_mut().zip(values).for_each(|(n, v)| *n = v.into());
            return;
        }
        for _ in 0..7 {
            let from = all.to_vec();
            for i in 0..64 {
                let (a, b) = (from[i], from[i + 64]);
                let out = zip([a.value, b.value]).map(Num::new);
                (all[2 * i], all[2 * i + 1]) = (out[0], out[1]);
                let step = Step::Zip {
                    from: [a, b].map(|n| n.cell()),
                    out: out.map(|n| n.cell()),
                };
                tape(|t| t.steps.push(step));
            }
        }
    }
}

/// A word with a zero before each bit but the lowest.
fn spread(x: u64) -> u128 {
    (0..64).map(|i| ((x >> i & 1) as u128) << (2 * i)).sum()
}
pub fn zip([a, b]: [B128; 2]) -> [B128; 2] {
    let (a, b) = (u128::from(a), u128::from(b));
    [0, 64].map(|at| B128::new(spread((a >> at) as u64) | spread((b >> at) as u64) << 1))
}

/// A word: bits of a cell, or known.
#[derive(Clone, Copy, Debug)]
pub enum Index {
    Known(Word),
    Of { cell: Num, from: u32, bits: u32 },
}
impl From<Word> for Index {
    fn from(w: Word) -> Self {
        Self::Known(w)
    }
}
impl Shr<u32> for Index {
    type Output = Self;
    fn shr(self, n: u32) -> Self {
        match self {
            Self::Known(w) => Self::Known(w >> n),
            Self::Of { cell, from, bits } => {
                let n = n.min(bits);
                Self::Of {
                    cell,
                    from: from + n,
                    bits: bits - n,
                }
            }
        }
    }
}
/// The low `upto` bits of a word, or all, in a cell of their own.
pub(crate) fn bits_of(cell: Num, from: u32, bits: u32) -> Num {
    if bits == 0 {
        return Num::zero();
    }
    assert!(from / 64 == (from + bits - 1) / 64, "bits of two words");
    let of = cell.cell();
    if let Some(cell) = tape(|t| t.bits.get(&(of, from, bits)).copied()) {
        return Num::at(cell);
    }
    let value = u128::from(cell.value) >> from & ((1 << bits) - 1);
    let out = Num::step(B128::new(value), |out| Step::Bits {
        of,
        from,
        bits,
        out,
    });
    tape(|t| t.bits.insert((of, from, bits), out.cell()));
    out
}
fn small(n: &Num) -> usize {
    u128::from(n.value) as usize
}

fn hash(cv: [Num; 2], block: [Num; 4], how: How) -> [Num; 2] {
    // Of constants alone, a constant: the beginning of a transcript is the same for every proof of a kind
    if cv.iter().chain(&block).all(|n| n.cell.is_none()) {
        return compress(cv, block, how).map(Num::from);
    }
    let out = compress(cv, block, how).map(Num::new);
    let step = Step::Hash {
        cv: cv.map(|n| n.cell()),
        block: block.map(|n| n.cell()),
        how,
        out: out.map(|n| n.cell()),
    };
    tape(|t| t.steps.push(step));
    out
}
fn compress(cv: [Num; 2], block: [Num; 4], how: How) -> [B128; 2] {
    let words = |n: &Num| {
        let x = u128::from(n.value);
        std::array::from_fn::<_, 4, _>(|i| (x >> (32 * i)) as u32)
    };
    let mut a = [0; 8];
    let mut b = [0; 16];
    cv.iter()
        .enumerate()
        .for_each(|(i, n)| a[4 * i..][..4].copy_from_slice(&words(n)));
    (block.iter().enumerate()).for_each(|(i, n)| b[4 * i..][..4].copy_from_slice(&words(n)));
    let out = drawn::compress(&a, &b, how);
    [0, 4].map(|at| {
        B128::new(
            (0..4)
                .map(|i| (out[at + i] as u128) << (32 * i))
                .sum::<u128>(),
        )
    })
}
/// The chaining value that a hash begins with.
fn begin() -> [Num; 2] {
    [0, 4].map(|at| {
        let words = (0..4).map(|i| (drawn::IV[at + i] as u128) << (32 * i));
        B128::new(words.sum::<u128>()).into()
    })
}
/// How the two halves below a node of a hash tree of ours are hashed: a message of 64 bytes.
const NODE: How = How {
    counter: 0,
    len: 64,
    flags: CHUNK_START | CHUNK_END | HASH_ROOT,
};
/// BLAKE3.
pub(crate) fn hash_of(all: &[Num]) -> [Num; 2] {
    /// `root`: the flag that the last compression of all has.
    fn part(all: &[Num], first: u32, root: u32) -> [Num; 2] {
        if all.len() > 64 {
            // The left side has as many whole chunks as are a power of two, and leaves something to the right
            let left = (all.len().div_ceil(64)).next_power_of_two() / 2;
            let (a, b) = all.split_at(64 * left);
            let (a, b) = (part(a, first, 0), part(b, first + left as u32, 0));
            let flags = PARENT | root;
            return hash(
                begin(),
                [a[0], a[1], b[0], b[1]],
                How { flags, ..NODE },
            );
        }
        let blocks = all.len().div_ceil(4);
        let mut cv = begin();
        for (i, part) in all.chunks(4).enumerate() {
            let mut block = [Num::zero(); 4];
            block[..part.len()].copy_from_slice(part);
            let mut flags = if i == 0 { CHUNK_START } else { 0 };
            if i + 1 == blocks {
                flags |= CHUNK_END | root;
            }
            let len = 16 * part.len() as u32;
            cv = hash(
                cv,
                block,
                How {
                    counter: first,
                    len,
                    flags,
                },
            );
        }
        cv
    }
    assert!(!all.is_empty());
    part(all, 0, HASH_ROOT)
}
/// One level up a hash tree from `own`, whose number in its layer is `index`: the node above, and its number.
fn climb(own: [Num; 2], other: [Num; 2], index: Num) -> ([Num; 2], Num) {
    let block = if small(&index) & 1 == 0 {
        [own[0], own[1], other[0], other[1]]
    } else {
        [other[0], other[1], own[0], own[1]]
    };
    let out = compress(begin(), block, NODE).map(Num::new);
    let up = Num::new(B128::new(small(&index) as u128 >> 1));
    let step = Step::Climb {
        own: own.map(|n| n.cell()),
        other: other.map(|n| n.cell()),
        index: index.cell(),
        up: up.cell(),
        out: out.map(|n| n.cell()),
    };
    tape(|t| t.steps.push(step));
    (out, up)
}
/// One of the digests that `root` is the tree over, by `path`: which one it is only the prover knows. `others` are the nodes beside its way up. As the digests are whole nodes of a tree of a known
/// height, nothing between can pass for one of them.
pub(crate) fn one_of(root: &[Num; 2], own: [Num; 2], index: usize, others: &[[B128; 2]]) {
    let mut index = Num::said(B128::new(index as u128));
    let mut own = own;
    for other in others {
        (own, index) = climb(own, other.map(Num::said), index);
    }
    index.equals(&Num::zero());
    both_equal(&own, root);
}
/// The nodes beside the way up from one of these digests, a power of two, and the root over all.
pub(crate) fn path(digests: &[[B128; 2]], mut index: usize) -> (Vec<[B128; 2]>, [B128; 2]) {
    assert!(digests.len().is_power_of_two());
    let (mut layer, mut others) = (digests.to_vec(), vec![]);
    while layer.len() > 1 {
        others.push(layer[index ^ 1]);
        index >>= 1;
        let two = layer.as_chunks::<2>().0.iter();
        layer = two
            .map(|[a, b]| compress(begin(), [a[0], a[1], b[0], b[1]].map(Num::from), NODE))
            .collect();
    }
    (others, layer[0])
}
/// The root of a tree over some digests.
fn root_of(mut layer: Vec<[Num; 2]>) -> [Num; 2] {
    assert!(layer.len().is_power_of_two());
    while layer.len() > 1 {
        let two = layer.as_chunks::<2>().0.iter();
        layer = two
            .map(|[a, b]| hash_of(&[a[0], a[1], b[0], b[1]]))
            .collect();
    }
    layer[0]
}
pub fn both_equal(a: &[Num; 2], b: &[Num; 2]) {
    a.iter().zip(b).for_each(|(a, b)| a.equals(b));
}
/// Exact non-overflowing 32-bit integer addition over `B128` cells (each constrained to bits 0..32).
pub(crate) fn add_u32(a: Num, b: Num) -> Num {
    bits_of(a, 0, 32).equals(&a);
    bits_of(b, 0, 32).equals(&b);
    let mut sum = Num::zero();
    let mut carry = Num::zero();
    for i in 0..32u32 {
        let ai = bits_of(a, i, 1);
        let bi = bits_of(b, i, 1);
        let xor = ai + bi;
        let si = xor + carry;
        carry = ai * bi + carry * xor;
        sum += si * Num::from(B128::new(1u128 << i));
    }
    carry.equals(&Num::zero());
    sum
}
/// A table of these numbers. One that is made again is the same.
fn table(of: &[Num]) -> u32 {
    let cells: Vec<Cell> = of.iter().map(|n| n.cell()).collect();
    tape(|t| {
        if let Some(table) = t.tables.get(&cells) {
            return *table;
        }
        let table = t.n_tables;
        t.n_tables += 1;
        for (at, value) in cells.iter().enumerate() {
            t.steps.push(Step::Put {
                table,
                at: at as u32,
                value: *value,
            });
        }
        t.tables.insert(cells, table);
        table
    })
}
fn look(of: &[Num], at: Num) -> Num {
    let table = table(of);
    let index = at.cell();
    // What isn't there is no row's to say, and a proof that needs it has none
    let value = of.get(small(&at)).map_or(B128::ZERO, |n| n.value);
    Num::step(value, |value| Step::Look {
        table,
        at: index,
        value,
    })
}

/// The transcript, as `Drawn` has it.
pub struct Said {
    cv: [Num; 2],
    block: Vec<Num>,
    /// Whether only the lower word of the last one was said.
    half: bool,
    /// How many bytes of `cv` are drawn already, if any.
    drawn: Option<u32>,
}
impl Default for Said {
    fn default() -> Self {
        Self {
            cv: begin(),
            block: vec![],
            half: false,
            drawn: None,
        }
    }
}
impl Said {
    fn step(&mut self, flags: u32) {
        let mut block = [Num::zero(); 4];
        block[..self.block.len()].copy_from_slice(&self.block);
        let len = 16 * self.block.len() as u32 - if self.half { 8 } else { 0 };
        self.half = false;
        self.cv = hash(
            self.cv,
            block,
            How {
                counter: 0,
                len,
                flags,
            },
        );
        self.block.clear();
    }
    /// One word, before a draw.
    fn say_word(&mut self, n: Num) {
        self.say(bits_of(n, 0, 64));
        self.half = true;
    }
    pub fn say(&mut self, n: Num) {
        assert!(!self.half, "a cell across two");
        self.drawn = None;
        if self.block.len() == 4 {
            self.step(drawn::SAID);
        }
        self.block.push(n);
    }
    /// The next bytes: a cell, and which of its bits is the first.
    fn draw(&mut self, bytes: u32) -> (Num, u32) {
        let at = match self.drawn {
            None => {
                self.step(drawn::DRAW);
                0
            }
            Some(32) => {
                self.step(drawn::MORE);
                0
            }
            Some(at) => at,
        };
        assert!(at / 16 == (at + bytes - 1) / 16, "a number across two");
        self.drawn = Some(at + bytes);
        (self.cv[(at / 16) as usize], at % 16 * 8)
    }
    pub fn number(&mut self) -> Num {
        let (n, from) = self.draw(16);
        assert_eq!(from, 0, "a number across two");
        n
    }
}

/// A proof's bytes, or zeros if there is none yet.
pub struct Channel {
    known: Vec<[Num; 2]>,
    proof: Option<VerifierTranscript<Drawn>>,
    said: Said,
    /// What the next words are that a check gives to the transcript, call by call: a check has them as they are, and not where they come from.
    words: std::collections::VecDeque<Vec<Num>>,
    /// The first tree's root.
    first: Option<[Num; 2]>,
}
#[derive(Clone)]
pub struct Tree {
    root: [Num; 2],
    leaf_size: usize,
    depth: usize,
}

impl Channel {
    /// `words`: for each time that the check says some, two in a cell.
    /// `known`: the roots of the pinned columns, if there are any.
    pub fn new(proof: Option<Vec<u8>>, words: Vec<Vec<Num>>, known: Vec<[Num; 2]>) -> Self {
        Self {
            known,
            proof: proof.map(|p| VerifierTranscript::new(Drawn::default(), p)),
            said: Said::default(),
            words: words.into(),
            first: None,
        }
    }
    pub fn first_root(&self) -> [Num; 2] {
        self.first.expect("a tree")
    }
    /// All was read, and all words were said.
    pub fn finish(self) -> Result<(), Error> {
        assert!(self.words.is_empty(), "words that nobody said");
        let left = self.proof.map(|p| p.finalize());
        left.unwrap_or(Ok(())).map_err(|_| Error::InvalidAssert)
    }
    /// What the prover says and the transcript takes in, or only what it adds to that.
    fn read(&mut self, n: usize, said: bool) -> Result<Vec<Num>, Error> {
        let values = match &mut self.proof {
            None => vec![B128::ZERO; n],
            Some(p) if said => p.recv_many(n)?,
            Some(p) => (p.decommitment().read_scalar_slice(n)).map_err(|_| Error::ProofEmpty)?,
        };
        let all: Vec<Num> = values.into_iter().map(Num::new).collect();
        if said {
            all.iter().for_each(|n| self.said.say(*n));
        }
        Ok(all)
    }
    fn digest(&mut self, said: bool) -> Result<[Num; 2], Error> {
        let both = self.read(2, said)?;
        Ok([both[0], both[1]])
    }
}

impl IPVerifierChannel<B128> for Channel {
    type Elem = Num;
    fn recv_one(&mut self) -> Result<Num, Error> {
        Ok(self.read(1, true)?[0])
    }
    fn recv_many(&mut self, n: usize) -> Result<Vec<Num>, Error> {
        self.read(n, true)
    }
    fn sample(&mut self) -> Num {
        let n = self.said.number();
        if let Some(p) = &mut self.proof {
            let own: B128 = IPVerifierChannel::sample(p);
            assert_eq!(n.value, own, "the transcript");
        }
        n
    }
    fn observe_one(&mut self, _: B128) -> Num {
        panic!("a number that a check has from outside: which cell is it in?")
    }
    fn assert_zero(&mut self, n: Num) -> Result<(), Error> {
        if n.cell.is_some() {
            n.equals(&Num::zero());
        }
        if n.value != B128::ZERO && (self.proof.is_some() || n.cell.is_none()) {
            return Err(Error::InvalidAssert);
        }
        Ok(())
    }
}
impl WordIPVerifierChannel<B128> for Channel {
    type Word = Index;
    fn observe_words(&mut self, words: &[Word]) -> Vec<Index> {
        let cells = self.words.pop_front().expect("words from nowhere");
        assert_eq!(2 * cells.len(), words.len(), "whole cells");
        for (n, words) in cells.iter().zip(words.as_chunks::<2>().0) {
            let own = words[0].0 as u128 | (words[1].0 as u128) << 64;
            assert!(self.proof.is_none() || u128::from(n.value) == own);
            self.said.say(*n);
        }
        if let Some(p) = &mut self.proof {
            WordIPVerifierChannel::<B128>::observe_words(p, words);
        }
        let halves = cells.into_iter().flat_map(|cell| {
            [0, 64].map(|from| Index::Of {
                cell,
                from,
                bits: 64,
            })
        });
        halves.collect()
    }
    fn subset_sum(&mut self, elems: &[Num], word: &Index) -> Num {
        assert!(elems.len() <= 64);
        let (cell, from, bits) = match *word {
            Index::Known(w) => {
                let on = elems.iter().enumerate().filter(|(i, _)| w.0 >> i & 1 == 1);
                return on.map(|(_, e)| *e).sum();
            }
            Index::Of { cell, from, bits } => (cell, from, bits),
        };
        let n = elems.len().min(bits as usize);
        let mut word = bits_of(cell, from, n as u32);
        let mut sum = Num::zero();
        for four in elems[..n].chunks(4) {
            let mut of = [Num::zero(); 4];
            of[..four.len()].copy_from_slice(four);
            let low = u128::from(word.value);
            let on = of.iter().enumerate().filter(|(i, _)| low >> i & 1 == 1);
            let value = sum.value + on.map(|(_, e)| e.value).sum::<B128>();
            let (rest, out) = (Num::new(B128::new(low >> 4)), Num::new(value));
            let step = Step::Terms {
                word: word.cell(),
                sum: sum.cell(),
                of: of.map(|e| e.cell()),
                rest: rest.cell(),
                out: out.cell(),
            };
            tape(|t| t.steps.push(step));
            (word, sum) = (rest, out);
        }
        sum
    }
    fn select(&mut self, elems: &[Num], word: &Index) -> Num {
        assert!(elems.len().is_power_of_two());
        let log = elems.len().ilog2();
        match *word {
            Index::Known(w) => elems[usize::try_from(w.0 & (elems.len() as u64 - 1)).expect("a place in it")],
            Index::Of { cell, from, bits } => look(elems, bits_of(cell, from, log.min(bits))),
        }
    }
    fn sample_bits(&mut self, bits: usize) -> Index {
        assert!(bits <= 32);
        let (cell, from) = self.said.draw(4);
        if let Some(p) = &mut self.proof {
            let own = WordIPVerifierChannel::<B128>::sample_bits(p, bits);
            let bits = u128::from(cell.value) >> from & ((1 << bits) - 1);
            assert_eq!(bits, own.0 as u128, "the transcript");
        }
        Index::Of {
            cell,
            from,
            bits: bits as u32,
        }
    }
    fn pack_words(&mut self, _: &[Index]) -> Vec<Num> {
        panic!("a check of ours packs no words")
    }
}
impl GrindingVerifierChannel for Channel {
    fn verify_grind(&mut self, bits: usize) -> Result<(), binius_transcript::Error> {
        if bits == 0 {
            return Ok(());
        }
        // As `VerifierTranscript::verify_grind` reads and draws
        let nonce: u64 = self.proof.as_mut().map_or(Ok(0), |p| p.message().read())?;
        self.said.say_word(Num::said(B128::new(nonce.into())));
        let Index::Of { cell, from, bits } = WordIPVerifierChannel::<B128>::sample_bits(self, bits) else {
            unreachable!("what is drawn is in a cell");
        };
        let drawn = bits_of(cell, from, bits);
        drawn.equals(&Num::zero());
        let sampled = u32::try_from(u128::from(drawn.value)).expect("at most 32 bits");
        if self.proof.is_some() && sampled != 0 && !tape(|t| t.lie) {
            return Err(binius_transcript::Error::InsufficientWork { bits: bits as usize, sampled });
        }
        Ok(())
    }
}
impl MerkleIPVerifierChannel<B128> for Channel {
    type Commitment = Tree;
    fn recv_merkle_commitment(
        &mut self,
        leaf_size: usize,
        depth: usize,
    ) -> Result<Tree, MerkleError> {
        let root = self.digest(true)?;
        self.first.get_or_insert(root);
        Ok(Tree {
            root,
            leaf_size,
            depth,
        })
    }
    fn recv_openings(&mut self, tree: &Tree, indices: &[Index]) -> Result<Vec<Num>, MerkleError> {
        // As the scheme has it: the smallest layer that has as many as there are queries, once, and paths up to that
        let level = (indices.len().next_power_of_two().ilog2() as usize).min(tree.depth);
        let layer = self.read(2 << level, false)?;
        let digests: Vec<[Num; 2]> = layer.as_chunks::<2>().0.to_vec();
        both_equal(&root_of(digests.clone()), &tree.root);
        let halves = [0, 1].map(|i| digests.iter().map(|d| d[i]).collect::<Vec<_>>());
        let mut values = Vec::with_capacity(indices.len() * tree.leaf_size);
        for index in indices {
            let leaf = self.read(tree.leaf_size, false)?;
            let mut own = hash_of(&leaf);
            let Index::Of { cell, from, bits } = *index else {
                panic!("a query that everybody knows before")
            };
            assert!(bits as usize <= tree.depth);
            let mut index = bits_of(cell, from, bits);
            for _ in level..tree.depth {
                let other = self.digest(false)?;
                (own, index) = climb(own, other, index);
            }
            for (half, own) in halves.iter().zip(&own) {
                look(half, index).equals(own);
            }
            values.extend(leaf);
        }
        Ok(values)
    }
    fn recv_committed_vector(&mut self, tree: &Tree) -> Result<Vec<Num>, MerkleError> {
        let all = self.read(tree.leaf_size << tree.depth, false)?;
        let leaves = all.chunks(tree.leaf_size).map(hash_of).collect();
        both_equal(&root_of(leaves), &tree.root);
        Ok(all)
    }
}
impl KnownRoots for Channel {
    fn known_root(&mut self, which: usize, _: Root, leaf_size: usize, depth: usize) -> Tree {
        Tree {
            root: self.known[which],
            leaf_size,
            depth,
        }
    }
}

impl Tape {
    /// What breaks a step or an equality, if anything does: for the prover, before it makes a proof of nothing, and for tests.
    pub fn wrong(&self) -> Option<String> {
        let at = |c: Cell| self.values[c as usize];
        let n = |c: Cell| Num {
            value: at(c),
            cell: None,
        };
        let raw = |c: Cell| u128::from(at(c));
        let mut tables = HashMap::new();
        for step in &self.steps {
            if let Step::Put {
                table,
                at: i,
                value,
            } = step
            {
                tables.insert((*table, *i as u128), at(*value));
            }
        }
        for (i, step) in self.steps.iter().enumerate() {
            let right = match step {
                Step::Add([a, b, d]) => at(*a) + at(*b) == at(*d),
                Step::Mul([a, b, d]) => at(*a) * at(*b) == at(*d),
                Step::Hash {
                    cv,
                    block,
                    how,
                    out,
                } => compress(cv.map(n), block.map(n), *how) == out.map(at),
                Step::Climb {
                    own,
                    other,
                    index,
                    up,
                    out,
                } => {
                    let [a, b] = if raw(*index) & 1 == 0 {
                        [own, other]
                    } else {
                        [other, own]
                    };
                    let block = [a[0], a[1], b[0], b[1]].map(n);
                    raw(*up) == raw(*index) >> 1
                        && compress(begin(), block, NODE) == out.map(at)
                }
                Step::Bits {
                    of,
                    from,
                    bits,
                    out,
                } => raw(*of) >> from & ((1 << bits) - 1) == raw(*out),
                Step::Terms {
                    word,
                    sum,
                    of,
                    rest,
                    out,
                } => {
                    let on = of.iter().enumerate().filter(|(i, _)| raw(*word) >> i & 1 == 1);
                    raw(*rest) == raw(*word) >> 4
                        && at(*out) == at(*sum) + on.map(|(_, c)| at(*c)).sum::<B128>()
                }
                Step::Zip { from, out } => zip(from.map(at)) == out.map(at),
                Step::Put { .. } => true,
                Step::Look {
                    table,
                    at: i,
                    value,
                } => tables.get(&(*table, raw(*i))) == Some(&at(*value)),
            };
            if !right {
                return Some(format!("step {i}: {step:?}"));
            }
        }
        let unequal = self.equal.iter().find(|[a, b]| at(*a) != at(*b));
        unequal.map(|both| format!("{both:?} are not equal"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_are_those_of_blake3() {
        for n in [1usize, 3, 4, 5, 16, 17, 63, 64, 65, 128, 129, 200, 256, 300] {
            let values: Vec<B128> = (0..n as u128).map(|i| B128::new(i << 77 ^ i * 3 + 1)).collect();
            let bytes: Vec<u8> = (values.iter())
                .flat_map(|v| u128::from(*v).to_le_bytes())
                .collect();
            let (out, tape) = record(|| {
                let all: Vec<Num> = values.iter().map(|v| Num::said(*v)).collect();
                hash_of(&all).map(|n| u128::from(n.value).to_le_bytes())
            });
            assert_eq!(out.as_flattened(), blake3::hash(&bytes).as_bytes(), "{n}");
            assert_eq!(tape.wrong(), None);
        }
    }

    #[test]
    fn a_turn_is_upstreams() {
        let mut x = 1u128;
        let mut values: Vec<B128> = (0..128)
            .map(|_| {
                x = x.wrapping_mul(0x2360_ed05_1fc6_5da4_4385_df64_9fcc_f645) ^ x >> 71 ^ 5;
                B128::new(x)
            })
            .collect();
        let (out, tape) = record(|| {
            let mut all: Vec<Num> = values.iter().map(|v| Num::said(*v)).collect();
            Num::square_transpose::<binius_verifier::config::B1>(&mut all);
            all.iter().map(|n| n.value).collect::<Vec<_>>()
        });
        <B128 as FieldOps>::square_transpose::<binius_verifier::config::B1>(&mut values);
        assert_eq!(out, values);
        assert_eq!((tape.steps.len(), tape.wrong()), (448, None));
    }
}
