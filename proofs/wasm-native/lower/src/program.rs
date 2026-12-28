//! What a program of the machine is made of.

pub const FRAME: u64 = 4096;
/// The slot of a frame that has the return address.
pub const RETURN: u32 = 4095;
pub const SLOTS: u64 = 1 << 60;
pub const GLOBALS: u64 = 2 << 60;
/// A line is known by its number in its module, in so many bits, and above them by the number of the module among those of a run. Lines only say the first, so they are the same wherever a module stands; a row
/// goes on in the module that it is in. Only [`Class::Settle`] and [`Class::Go`] go to another one.
pub const LINE_BITS: u32 = 24;
pub const LINE_MASK: u64 = (1 << LINE_BITS) - 1;
/// Where nothing is, in any module: no proof goes on from there.
pub const NOWHERE: u32 = LINE_MASK as u32;
/// Of a program whose runs another module closes, which is the first one.
pub const GUEST_LINES: u64 = 1 << LINE_BITS;
/// Globals of a program begin here if another module closes its runs. That one begins at 0.
pub const GUEST_GLOBALS: u32 = 1024;
/// How many it can have.
pub const GUEST_ROOM: u32 = 1 << 20;
/// Where its memory's number of pages stands, among the cells that belong to a memory.
pub const GUEST_PAGES: u32 = GUEST_GLOBALS + FIRST_GLOBAL;
/// The fuel of calls of the system.
pub const GUEST_CALLS: u32 = GUEST_GLOBALS + 6;
/// So many numbers of globals are the machine's, before those of a program.
pub const FIRST_GLOBAL: u32 = 8;

/// The word that says where a frame lies: its place in 30 bits, whose slots and globals it uses in the next 12, whose memory in 12 more, and whether it is a frame of a program at all. Only lines of
/// the system change more of it than the place.
pub const PLACE: u32 = 30;
pub const OWNER: u32 = 30;
pub const MEMORY: u32 = 42;
/// Numbers of owners and of memories are smaller (up to 4,096 owners/memories together).
pub const NUMBERS: u64 = 1 << 12;
pub const OWNER_MASK: u64 = (NUMBERS - 1) << OWNER;
pub const MEMORY_MASK: u64 = (NUMBERS - 1) << MEMORY;
/// What of it says where a slot is.
pub const SLOT_MASK: u64 = (1 << MEMORY) - 1;
/// A frame of a program. Without this bit it is one of the module that closes runs.
pub const PROGRAM: u64 = 1 << 54;
/// Where a line's module stands beside the frame's word, for whom a mask picks from both ([`Class::Put`], [`Class::Get`]), and where among a memory's globals those of a module begin that isn't its program. All threads of a process share them.
pub const MODULE: u32 = 55;
pub const MODULE_GLOBALS: u32 = 20;
/// Numbers of libraries that a run loads are smaller (9 bits = 512 modules, matching `MOST_MODULES` = 510 libraries/modules). Whoever proves gives the places and a module's root says nothing of them, so the linker sees to it (`Linkable::file` in `seal/system`).
pub const MODULES: u64 = 512;
pub const MODULE_MASK: u64 = (MODULES - 1) << MODULE;
/// Globals that a memory can have: its own, and those of its libraries.
pub const MEMORY_ROOM: u64 = (MODULES << MODULE_GLOBALS) - GUEST_GLOBALS as u64;
/// The entry of a table for a function: its line, and from this bit on how far its frame is, which is a multiple of [`FRAME`]. So its module's number has room in the lowest bits of that.
pub const ENTRY_MODULE: u32 = 40;
/// Owner and memory of a program that has a machine with nobody but the closing module.
pub const ALONE: u64 = PROGRAM | 1 << OWNER | 1 << MEMORY;
/// An address of 8 bits has this bit if it is in the memory of whoever the frame says. That one's number comes in from here on, one bit further.
pub const WINDOW: u32 = 35;
/// Of the word for the time: rows and their accesses below, and from this bit on the fuel that all lines so far have cost.
pub const FUEL_BIT: u32 = 33;
/// What a line can cost by itself. One that costs more has a [`Class::Look`] before it.
pub const LINE_FUEL: u64 = 15;

/// How a run ended that did not exit, and the line where that is written down: each has three, after those by which a program begins and exits. Rows of the machine lead there, so these places are the same in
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
    /// All that are for them.
    pub const LINES: core::ops::Range<u32> = Self::Trapped.line()..Self::Stopped.line() + 3;
    pub const fn line(self) -> u32 {
        5 + 3 * (self as u32 - 1)
    }
}
/// Frames of the module that closes a run come first.
pub const OWN_FRAMES: u64 = 1024;
/// How deep the rules let calls go. A call of the system has a frame of its own here, so at that depth it has no proof.
pub const FRAMES: u64 = 65_536 + 1;
/// The frames of such a program, which end with a bit that no slot's place has. The first ones are those of the closing module.
pub const GUEST_STACK: (u64, u64) = {
    let end = 1 << (PLACE - 1);
    (end - FRAMES * FRAME, end)
};
const _: () = assert!(OWN_FRAMES * FRAME < GUEST_STACK.0);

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
    /// Of the module that closes a run: its memory, its table, and what it is told of the run.
    OwnMemory = 9,
    OwnTable = 10,
    Facts = 11,
    /// The file of a program that stays hidden ([`Unit::file`]): its header and its lines, and what its cells have at first.
    Lines = 12,
    Image = 13,
    /// Where a program and the system that runs it meet ([`Border`]).
    Border = 14,
    /// Where a program can stop, and its lines for that ([`crate::slices::sites`]).
    Sites = 15,
}

/// Cells that one owner or one memory has lie in regions of so many bits, each at a multiple of its size: a [`Class::Bear`] says of a whole region that it begins as another one was.
pub const REGION: u32 = 30;
/// The regions of what has this number as an owner and as a memory: slots, globals of the owner, those of the memory, the memory itself, and its tables. As the first one's place, and the bit where the number
/// begins. Those of one kind all lie on one side of those of another.
pub const REGIONS: [(u64, u32); 5] = [
    (SLOTS, OWNER),
    (GLOBALS, OWNER),
    (GLOBALS, MEMORY),
    (memory_of(0), WINDOW + 1 - 3),
    (tables_of(0), WINDOW + 1 - 3),
];

/// Nobody has the last two numbers. The very last one is the end of the line of births, and the one before is what it begins as.
pub const LAST_NUMBERS: [u64; 2] = [NUMBERS - 2, NUMBERS - 1];

/// The first cell of the memory that a frame's word names.
pub const fn memory_of(who: u64) -> u64 {
    let number = (who & MEMORY_MASK) >> MEMORY;
    Space::Memory.first_cell() | (1 << WINDOW | number << (WINDOW + 1)) >> 3
}

/// An address in the window with this bit is in the tables that go with the memory. No address that a program computes has it.
pub const TABLES: u32 = 51;
/// An entry of a table has two words: which type its function has, and so many cells further where that is, as [`Class::CallR`] wants it.
pub const WHERE_CELLS: u64 = 1 << (REGION - 1);

/// Where in both halves the table begins that a program shares with the libraries that it loads, and how much room there is.
pub const LINKED: u64 = 1 << 24;
pub const LINKED_ROOM: u64 = 1 << 24;

/// The first cell of the tables that go with the memory which a frame's word names.
pub const fn tables_of(who: u64) -> u64 {
    memory_of(who) | 1 << (TABLES - 3)
}

/// What a program exports for its threads: a function of the thread's number and one that whoever starts it gives.
pub const THREAD_START: &str = "wasi_thread_start";

/// [`Space::Facts`] has so many cells for each module that the system may be asked for, the first four with its hash. As many before those say how many modules there are.
pub const FACTS_CELLS: u64 = 1 << 20;
/// How many modules a run can know: this module's addresses there have 32 bits.
pub const MOST_MODULES: usize = 510;

/// Words of [`Space::Border`]. Rust code of the system reads and writes them like the others, but for what is said here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Border {
    /// When the program went to the system, where and in which frame it goes on, and why it did: how it ended, or [`CALL`] and more for one of its imports.
    Time = 0,
    Line = 1,
    Frame = 2,
    Why = 3,
    /// What the call gives back.
    Answer = 4,
    /// Where the system goes on. Only lines of the machine write these.
    SystemLine = 5,
    SystemFrame = 6,
    /// How much fuel there may be in the time before the program has used up what it was given: only for whoever makes the proof, who has to stop it there.
    Allowed = 7,
    /// The time from which on the program's turn is over.
    Due = 8,
    Arguments = 9,
    /// What the linker has the program do: call the function with this entry, with two arguments, or nothing if it is 0. The answer and what a function threw come back as arguments.
    Entry = 32,
    First = 33,
    Second = 34,
    /// Where whoever called the linker goes on.
    Back = 35,
    /// Where in its own memory the system has what it says as it refuses a run, and how many bytes. Only for whoever wanted a proof: there is none.
    Refused = 62,
    /// What a library is set up with.
    Values = 64,
}
impl Border {
    pub const fn cell(self) -> u64 {
        Space::Border.first_cell() + self as u64
    }
}
/// The program has asked whether others go on, as [`Border::Why`] has it.
pub const ASKED: u64 = 4;
/// A function is through that the linker had called.
pub const DONE: u64 = 5;
/// The first of the linker's functions, in the order of `DL_FUNCTIONS`. They have the same numbers in all modules.
pub const LINKER: u64 = 8;
/// The first import of a program, as [`Border::Why`] has it.
pub const CALL: u64 = 16;
/// Calls of the system have fewer arguments.
pub const MOST_ARGUMENTS: usize = 16;
/// Where the system that runs programs has its own memory: right before the window through which it sees theirs. So its addresses below 2 GiB are its own, and those above are the program's.
pub const SYSTEM_MEMORY: u64 = Space::Memory.base() + (1 << WINDOW) - (1 << 31);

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
    Get, Call, CallR, Ret, Show, Grow, Sha, Blake, Look, Pay, Due, Go, Bear, Rest, Claim, Settle, Halt, FSum, FMul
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
        let to = (self.b as u64) << 24 | (self.next as u64) << 36;
        self.a as u64 | (self.d as u64) << 12 | to | self.fuel << 60
    }
    pub fn tuple(&self, line: u64, reads: u64) -> Vec<u64> {
        vec![
            line,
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
        /// Where else to go, if a comparison holds: 24 bits from here on.
        pub const WHERE: u32 = 1;
        /// How `a` compares to `b`, by `a - b`. A row that isn't one has none of the following flags up to `MAX`.
        pub const ORDER: u64 = 1 << 43;
        /// One of the two, or the canonical NaN.
        pub const PICK: u64 = 1 << 44;
        /// The comparison holds if it is less, if it is equal, or if what these say isn't so. Neither is for a NaN.
        pub const LESS: u64 = 1 << 45;
        pub const EQUAL: u64 = 1 << 46;
        pub const NOT: u64 = 1 << 47;
        /// The greater one of the two.
        pub const MAX: u64 = 1 << 48;
        /// An `f64`, of which goes away what it has no place for, and nothing is rounded up. All nine bits together.
        pub const DIRECTED: u64 = 0x1ff << 25;

        pub const F64: u64 = 0;
        pub const F32: u64 = TO_F32 | OF_F32 | B_F32;
        pub const TO_F64: u64 = OF_F32 | PROMOTE;
        /// The sum of two `f64`, rounded once to an `f32`. For whole numbers of 64 bits: such a sum is 0 or at least 1.
        pub const F64_TO_F32: u64 = TO_F32 | NARROW;
        pub const DOWN: u64 = F64_TO_F32 | DEMOTE;

        /// 1 if it is so (`LESS`, `EQUAL`, `NOT`) and 0 if not.
        pub const fn compare(so: u64, narrow: bool) -> u64 {
            SUB | ORDER | so | if narrow { OF_F32 | B_F32 } else { 0 }
        }
        /// Whether these are the flags of a comparison.
        pub const fn compares(flags: u64) -> bool {
            flags & (ORDER | PICK) == ORDER
        }
        /// The lesser one of two, or the greater.
        pub const fn pick(max: bool, narrow: bool) -> u64 {
            SUB | ORDER | PICK | if max { MAX } else { 0 } | if narrow { F32 } else { 0 }
        }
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
    /// Where its frames can be, from and to: what lies further is too deep.
    pub stack: (u64, u64),
    /// Those of its memory, from the first number that the machine doesn't have for itself on, and after them those of its owner.
    pub globals: Vec<u64>,
    pub of_memory: usize,
    pub first_global: u32,
    /// Its owner and its memory, as in a frame's word.
    pub who: u64,
    /// Whether it closes a run, and its memory and table are those of that part.
    pub own: bool,
    /// If it also runs the program, and so comes first: the line where it begins. The program goes to its first line.
    pub system: Option<u32>,
    pub memory_pages: u32,
    pub max_pages: u32,
    /// Cells of its tables, in both halves of their region.
    pub table_len: u64,
    /// Whether it has a table that it shares with libraries, or shares another one's.
    pub links: Option<super::Links>,
    /// Where the threads that it starts begin.
    pub thread: Option<u32>,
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
    /// Where its lines begin in a run.
    pub fn first_line(&self) -> u64 {
        ((self.who & OWNER_MASK) >> OWNER) << LINE_BITS
    }
    /// Where its first cell of memory is.
    pub fn first_cell(&self) -> u64 {
        match (self.system, self.own) {
            (Some(_), _) => SYSTEM_MEMORY >> 3,
            (_, true) => Space::OwnMemory.first_cell(),
            _ => memory_of(self.who),
        }
    }
    /// The word of the frame that it begins with.
    pub fn first_frame(&self) -> u64 {
        match self.system {
            // It has nothing of the program's, and sees the first one's memory
            Some(_) => ALONE & MEMORY_MASK | self.stack.0,
            None => self.who | self.stack.0,
        }
    }
    /// Every cell that isn't zero at first.
    pub fn cells(&self) -> impl Iterator<Item = (u64, u64)> {
        let first = GLOBALS + (self.first_global + FIRST_GLOBAL) as u64;
        let globals = self.globals.iter().enumerate();
        globals
            .map(move |(i, v)| {
                let of = if i < self.of_memory {
                    MEMORY_MASK
                } else {
                    OWNER_MASK
                };
                (first + (self.who & of) + i as u64, *v)
            })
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
            lines.put(i.class as u64);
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

/// A cell of [`Space::Facts`], so many after the first one and before those of the first module, that is 1 if the proof names the lines that the run read, so it can have no salt.
pub const NAMED: u64 = 1;

/// The salt of programs that nobody hides, so that everybody makes the same commitment from a module. Only their runs can be without a salt of their own: the answer to a derivation is.
pub const OPEN: &[u8; 32] = b"a program that everybody may see";

/// Whose runs are proved.
#[derive(Clone, Debug, Default)]
pub struct Program {
    /// The program itself, or what closes its runs. Without a program, that is all.
    pub first: Unit,
    /// The program, if its runs are closed. A verifier doesn't have it if it is hidden.
    pub guest: Option<Unit>,
    /// Those that a run may start besides, with a system: each has lines, tables and numbers of its own.
    pub others: Vec<Unit>,
    pub hidden: bool,
    /// What the verifier tells whoever closes the run: cells of [`Space::Facts`].
    pub facts: Vec<(u64, u64)>,
    /// The open files of all modules by their places, the system's first, for a run that is to say what it used of them ([`Shown::listed`]).
    pub files: std::sync::Arc<Vec<Vec<u8>>>,
}
impl Program {
    /// What a verifier has of it.
    pub fn known(&self) -> impl Iterator<Item = &Unit> {
        let guest = self.guest.as_ref().filter(|_| !self.hidden);
        [&self.first].into_iter().chain(guest).chain(&self.others)
    }
    /// Everything that has lines.
    pub fn units(&self) -> Vec<&Unit> {
        [&self.first]
            .into_iter()
            .chain(&self.guest)
            .chain(&self.others)
            .collect()
    }
}

/// What a proof shows of a run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Shown {
    /// What the program showed, by key.
    pub values: Vec<(u64, u64)>,
    /// What it used of the programs' files, if it says so and the verifier has no more of them than that.
    pub listed: Option<std::sync::Arc<crate::open::Listed>>,
}
