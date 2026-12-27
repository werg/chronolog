//! What a program of the machine is made of.

pub const FRAME: u64 = 4096;
/// The slot of a frame that has the return address.
pub const RETURN: u32 = 4095;
pub const SLOTS: u64 = 1 << 60;
pub const GLOBALS: u64 = 2 << 60;
/// Where nothing is: no proof goes on from there.
pub const NOWHERE: u32 = 0xff_ffff;
/// Lines and globals of a program begin here if another module closes its runs. That one begins at 0.
pub const GUEST_LINES: u32 = 1 << 20;
pub const GUEST_GLOBALS: u32 = 1024;
/// How many it can have.
pub const GUEST_ROOM: u32 = 1 << 20;
/// Some of its first globals: pages of memory, the fuel of instructions that lines don't have, and that of calls of the system.
pub const GUEST_PAGES: u32 = GUEST_GLOBALS;
pub const GUEST_FUEL: u32 = GUEST_GLOBALS + 1;
pub const GUEST_CALLS: u32 = GUEST_GLOBALS + 6;
/// How a run ended that did not exit, and the line where that is written down: each has three, after those by which a program begins and exits. Rows of the machine lead there, so these places are the same for
/// all programs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Ended {
    Trapped = 1,
    /// Calls lie deeper in each other than the rules let them.
    TooDeep = 2,
    /// Somewhere on its way. It says nothing by itself: whoever closes the run has to see that it had cost more than it may by then.
    Stopped = 3,
}
impl Ended {
    pub const ALL: [Self; 3] = [Self::Trapped, Self::TooDeep, Self::Stopped];
    pub const fn line(self) -> u32 {
        GUEST_LINES + 3 + 3 * (self as u32 - 1)
    }
}
/// Frames of the module that closes a run come first.
pub const OWN_FRAMES: u64 = 1024;
/// How deep the rules let calls go. A call of the system has a frame of its own here, so at that depth it has no proof.
pub const FRAMES: u64 = 65_536 + 1;
/// The frames of such a program. No frame is between them and the first ones.
pub const GUEST_STACK: (u64, u64) = {
    let first = (OWN_FRAMES + 1) * FRAME;
    (first, first + FRAMES * FRAME)
};

/// Spaces that are addressed by bytes, from `n << 56` on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u64)]
pub enum Space {
    Memory = 1,
    Stdout = 2,
    Stderr = 3,
    /// What the prover brings along: these three, and only these, begin with values that the program doesn't have.
    Stdin = 4,
    Args = 5,
    Request = 6,
    Table = 8,
    /// Of the module that closes a run: its memory, its table, and what it is told of the run.
    OwnMemory = 9,
    OwnTable = 10,
    Facts = 11,
    /// The file of a program that stays hidden ([`Unit::file`]): its header and its lines, and what its cells have at first.
    Lines = 12,
    Image = 13,
}
impl Space {
    pub const fn base(self) -> u64 {
        (self as u64) << 56
    }
    pub const fn first_cell(self) -> u64 {
        (self as u64) << 53
    }
}

macro_rules! classes {
    ($($name:ident),*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[repr(u8)]
        pub enum Class { $($name),* }
        impl Class { pub const ALL: &[Class] = &[$(Class::$name),*]; }
    };
}
classes!(
    AluI, AluR, BrI, BrR, SetI, SetR, ShiftI, ShiftR, Mul, Div, Mov, Li, Select, Load, Store, Put,
    Get, Call, CallR, Ret, Show, Grow, Sha, Blake, Settle, Halt, FSum, FMul
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inst {
    pub class: Class,
    pub a: u32,
    pub d: u32,
    pub b: u32,
    pub next: u32,
    pub c: [u64; 3],
    pub fuel: u64,
}

/// Marks of lines in [`Inst::fields`]. An access to the memory that traps if it reaches beyond it: for a load, and for a store.
pub const LOAD_TRAPS: u32 = 27;
pub const STORE_TRAPS: u32 = 12;
/// A line that begins a call of a function of the program, and with it the one way for it to be too deep. How many frames further that is stands before the mark.
pub const CALLS_DEEPER: u32 = 35;
pub const DEEPER: std::ops::Range<u32> = 12..CALLS_DEEPER;

impl Inst {
    pub fn fields(&self) -> u64 {
        self.a as u64 | (self.d as u64) << 12 | (self.b as u64) << 24 | (self.next as u64) << 36
    }
    pub fn tuple(&self, line: u32, reads: u64) -> Vec<u64> {
        vec![
            line as u64,
            self.class as u64,
            self.fields(),
            self.c[0],
            self.c[1],
            self.c[2],
            reads,
        ]
    }
}

/// How `Alu` puts its result together: bits 31, 63 and below are for the low and the high half.
pub mod alu {
    const fn at(bit: u32, low: bool, high: bool) -> u64 {
        ((low as u64) << (31 - bit)) | ((high as u64) << (63 - bit))
    }
    /// `x` takes `a ^ b ^ carries`, `c` the carries or `a & b`; `k`: there are carries; `n`: `!b` and one more.
    pub const fn flags(wide: bool, x: bool, c: bool, k: bool, n: bool) -> u64 {
        at(0, x, x && wide) | at(1, c, c && wide) | at(2, k, k) | at(3, n, n)
    }
}
/// Flags of comparisons: `ORDER` compares `a >= b` and else `a != b`, `NOT` turns the answer around. The bit that a signed comparison flips comes in as it is.
pub const ORDER: u64 = 1;
pub const NOT: u64 = 2;
/// Flags of `ShiftI`, beside the amount: the low half is doubled first.
pub const DOUBLE: u64 = 64;
/// Flags of `ShiftR`.
pub const LEFT: u64 = 1;
pub const ROTATE: u64 = 2;
pub const SIGNED: u64 = 4;
pub const HALF: u64 = 8;

/// Lines for floating point.
pub mod floats {
    /// What a row of the chip for sums does: bits of its constant. The highest says how wide the result is, and no other may be above bit 53.
    pub mod sum {
        /// `a - b`.
        pub const SUB: u64 = 1;
        /// The result is an `f32`.
        pub const TO_F32: u64 = 1 << 63;
        /// Both operands are `f32`.
        pub const OF_F32: u64 = 1 << 42;
        /// The second operand as it is, if it is an `f32`.
        pub const B_F32: u64 = 1 << 40;
        /// An `f32` becomes an `f64`. Both operands are the same.
        pub const PROMOTE: u64 = 1 << 39;
        /// An `f64` becomes an `f32`. Both operands are the same.
        pub const DEMOTE: u64 = 1 << 38;
        /// Of `f64`, to an `f32`.
        pub const NARROW: u64 = 1 << 37;

        pub const F64: u64 = 0;
        pub const F32: u64 = TO_F32 | OF_F32 | B_F32;
        pub const TO_F64: u64 = OF_F32 | PROMOTE;
        /// The sum of two `f64`, rounded once to an `f32`. For whole numbers of 64 bits: such a sum is 0 or at least 1.
        pub const F64_TO_F32: u64 = TO_F32 | NARROW;
        pub const DOWN: u64 = F64_TO_F32 | DEMOTE;
    }

    /// What a row of the chip for products does.
    pub mod product {
        pub const F32: u64 = 1 << 63;
        pub const MUL: u64 = 1 << 42;
        pub const DIV: u64 = 1 << 41;
        /// The root of `a`. Both operands are the same.
        pub const SQRT: u64 = 1 << 40;
        /// The bias of an `f64` in a root.
        pub const WIDE_ROOT: u64 = 1 << 39;
        /// The lowest ten bits: what the exponents need, in units of 64.
        pub fn flags(op: u64, narrow: bool) -> u64 {
            let bias = if narrow { 2 } else { 16 };
            let of = match op {
                MUL => 0x3ff - bias,
                DIV => (0x3ff + bias) & 0x3ff,
                _ => 0x3ff,
            };
            let wide_root = op == SQRT && !narrow;
            op | of | if narrow { F32 } else { 0 } | if wide_root { WIDE_ROOT } else { 0 }
        }
    }
}

/// What a lowered module is: what a verifier has to know of it, or whoever hides it has to commit to.
#[derive(Clone, Debug, Default)]
pub struct Unit {
    pub lines: Vec<Inst>,
    pub first_line: u32,
    /// Where its frames can be, from and to: what lies further is too deep.
    pub stack: (u64, u64),
    pub globals: Vec<u64>,
    pub first_global: u32,
    /// Whether it closes a run, and its memory and table are those of that part.
    pub own: bool,
    pub memory_pages: u32,
    pub max_pages: u32,
    pub table_len: u64,
    /// Whole cells of its memory and its table that aren't zero at first.
    pub image: Vec<(u64, u64)>,
    /// Why a line that isn't there can't be proved.
    pub missing: Vec<(u32, String)>,
}

/// Words of a file before its lines: how many lines and cells, pages of memory and the most of them, length of the table; the rest are zero.
pub const HEADER: usize = 8;
/// Words of a line in it.
pub const LINE: usize = 5;

impl Unit {
    /// Every cell that isn't zero at first.
    pub fn cells(&self) -> impl Iterator<Item = (u64, u64)> {
        let first = GLOBALS + self.first_global as u64;
        let globals = self.globals.iter().enumerate();
        globals
            .map(move |(i, v)| (first + i as u64, *v))
            .chain(self.image.iter().copied())
            .filter(|(_, v)| *v != 0)
    }

    /// All that a run depends on: header and lines, then pairs of a cell and its value. Its hash is what a hidden program is known by.
    pub fn file(&self) -> [Vec<Block>; 2] {
        let mut image = Words::default();
        let mut n = 0;
        self.cells().for_each(|(at, v)| {
            n += 1;
            image.put(at);
            image.put(v);
        });
        let mut lines = Words::default();
        lines.0.reserve(self.lines.len() * LINE / 8 + 2);
        [
            self.lines.len() as u64,
            n,
            self.memory_pages as u64,
            self.max_pages as u64,
            self.table_len,
            0,
            0,
            0,
        ]
        .into_iter()
        .for_each(|w| lines.put(w));
        for i in &self.lines {
            lines.put(i.fields());
            lines.put(i.class as u64 | i.fuel << 8);
            i.c.into_iter().for_each(|c| lines.put(c));
        }
        [lines.0, image.0]
    }
}

/// As much as SHA-256 takes at once, where its instruction wants it.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C, align(64))]
pub struct Block(pub [u64; 8]);

#[derive(Default)]
struct Words(Vec<Block>, usize);
impl Words {
    fn put(&mut self, w: u64) {
        let at = self.1 % 8;
        if at == 0 {
            self.0.push(Block::default());
        }
        let last = self.0.len() - 1;
        self.0[last].0[at] = w;
        self.1 += 1;
    }
}

/// Flags of a step of BLAKE3. Its third operand has the block's number below, then its length from bit 32 and these from bit 48 on.
pub mod blake {
    use super::Space;

    pub const START: u32 = 1;
    pub const END: u32 = 2;
    pub const PARENT: u32 = 4;
    pub const ROOT: u32 = 8;
    pub const BEGIN: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    /// Blocks of a chunk, which are hashed one after another.
    const CHUNK: u32 = 16;

    /// What a step starts from and ends with, two words in each number.
    #[derive(Clone, Copy)]
    #[repr(C, align(32))]
    pub struct State(pub [u64; 4]);
    const FIRST: State = {
        const fn two(i: usize) -> u64 {
            BEGIN[i] as u64 | (BEGIN[i + 1] as u64) << 32
        }
        State([two(0), two(2), two(4), two(6)])
    };
    /// Two hashes, as the block that joins them.
    #[repr(C, align(64))]
    pub struct Pair(pub [State; 2]);
    /// Where a step's blocks are: from there on, one after another, or it is this one.
    pub enum Blocks<'a> {
        At(Space, u32),
        Pair(&'a Pair),
    }

    /// The BLAKE3 of whole blocks in parts: a space, where in it, and how many. `steps(state, blocks, number, n, first, last)` does `n` blocks of a chunk, or a pair, with
    /// these flags for the first and for the last. None if there is no block, or too many.
    ///
    /// It is written for the machine, which pays for each instruction around a step.
    pub fn hash(
        parts: &[(Space, u32, u32)],
        mut steps: impl FnMut(&mut State, Blocks, u32, u32, u32, u32),
    ) -> Option<[u8; 32]> {
        let mut all = 0u32;
        for (_, _, n) in parts {
            all = all.checked_add(*n)?;
        }
        if all == 0 || all >= 1 << 26 {
            return None;
        }
        // The hashes of whole subtrees that wait for the one to their right
        let mut left = [State([0; 4]); 23];
        let mut waiting = 0;
        let mut state = FIRST;
        let mut done = 0;
        for &(space, mut from, mut n) in parts {
            while n > 0 {
                let (number, within) = (done / CHUNK, done % CHUNK);
                let now = n.min(CHUNK - within);
                done += now;
                let first = if within == 0 { START } else { 0 };
                let ends = done % CHUNK == 0 || done == all;
                let last = match ends {
                    true if all <= CHUNK => END | ROOT,
                    true => END,
                    false => 0,
                };
                steps(
                    &mut state,
                    Blocks::At(space, from),
                    number,
                    now,
                    first,
                    last,
                );
                from += 64 * now;
                n -= now;
                if ends && done < all {
                    for _ in 0..(number + 1).trailing_zeros() {
                        waiting -= 1;
                        state = join(&mut steps, left[waiting], state, 0);
                    }
                    left[waiting] = state;
                    waiting += 1;
                    state = FIRST;
                }
            }
        }
        while waiting > 0 {
            waiting -= 1;
            let root = if waiting == 0 { ROOT } else { 0 };
            state = join(&mut steps, left[waiting], state, root);
        }
        let mut out = [0; 32];
        for (o, w) in out.chunks_mut(8).zip(state.0) {
            o.copy_from_slice(&w.to_le_bytes());
        }
        Some(out)
    }
    fn join(
        steps: &mut impl FnMut(&mut State, Blocks, u32, u32, u32, u32),
        a: State,
        b: State,
        root: u32,
    ) -> State {
        let both = Pair([a, b]);
        let mut state = FIRST;
        steps(&mut state, Blocks::Pair(&both), 0, 1, PARENT | root, 0);
        state
    }
}

/// What a hidden program is known by: the SHA-256 of this, a salt, its module's hash, and the BLAKE3 of its file.
pub const COMMITMENT: &[u8; 32] = b"chronolog-wasm-native/program/v1";

/// Whose runs are proved.
#[derive(Clone, Debug, Default)]
pub struct Program {
    /// The program itself, or what closes its runs. Without a program, that is all.
    pub first: Unit,
    /// The program, if its runs are closed. A verifier doesn't have it if it is hidden.
    pub guest: Option<Unit>,
    pub hidden: bool,
    /// What the verifier tells whoever closes the run: cells of [`Space::Facts`].
    pub facts: Vec<(u64, u64)>,
}

/// What a proof shows of a run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Shown {
    /// The fuel of all lines. What bulk instructions cost beside it is one of `values`.
    pub fuel: u64,
    /// What the program showed, by key.
    pub values: Vec<(u64, u64)>,
}
