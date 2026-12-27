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
    Get, Call, CallR, Ret, Show, Grow, Sha, Settle, Halt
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

/// What a hidden program is known by: the SHA-256 of this, a salt, its module's hash, and the SHA-256 of its file.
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
