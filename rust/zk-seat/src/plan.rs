//! What a proof consists of: a row of BLAKE3 steps, each with a fixed key, and how one feeds the next.
//! The plan follows from the public shape alone, so prover and checker build the same one.
use chronolog_tree::{keys, layout};

pub type Words = [u32; 8];

/// Padded inner levels for the small outbox row map (`{ head, entry, source, author, payload, ends }`).
pub const ROW_MAP_DEPTH: usize = 4;

pub fn words(b: &[u8; 32]) -> Words {
    core::array::from_fn(|i| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap()))
}
pub fn bytes(w: &Words) -> [u8; 32] {
    core::array::from_fn(|i| w[i / 4].to_le_bytes()[i % 4])
}
/// Fixed `place("head")` key digest enforced inside `Shape::MapMessage`.
pub fn head_place() -> [u8; 32] {
    layout::place(&layout::text("head"))
}

/// Where half of a step's 64 bytes comes from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Half { Witness, Held, Other, Context, ContextSeat, HeadPlace, Zero, Fed }
/// Where a step's digest goes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum To { Nowhere, Left, Right, SaveOther, Turn, Root, Mark, MapStart, MapStep, MapEnd, MapRoot }
/// What the 64 bytes are, if the proof says something about them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Is { Plain, Seat, Head, First, Last, MapTop, Balance, Check }

#[derive(Clone, Copy, Debug)]
pub struct Step { pub key: Words, pub len: u32, pub left: Half, pub right: Half, pub to: To, pub is: Is }

/// The statements of the prototype. `depth` is that of the list or padded map, `private` whether its items stand under blinds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Shape {
    /// "I have a seat in this list, with all of these cohorts and none of the forbidden ones, until at least T, with a secret from before T1, and am a member since T2 or longer. My mark is M."
    /// A seat in the list is two digests: that of the record this proof opens, and that of what is shown by name (home/seat.mjs).
    Seat { depth: usize },
    /// The same seat and the same words, but the mark comes from the person's secret that never changes. So the same bill or pseudonym has the same mark after a
    /// device was removed. Proves knowledge of both the current changing secret and the lasting secret, so a removed device cannot prove under a new root.
    Lasting { depth: usize },
    /// "One message of this block (of a private log) is of this kind, for this receiver, over at least N, not before T. Its mark is M."
    Message { depth: usize },
    /// "The entries of this list from T on add up to at least N."
    Total { depth: usize, private: bool },
    /// "One row of this private `out/<receiver>` map holds a `head` record of this kind, for this receiver, over at least N, good until at least T. Its mark is `tag(row_salt || context)`."
    MapMessage { depth: usize },
    /// "One 17-byte fixed-width balance entry (`0x50 || balance_u128_le`, `< 2^96`) in this private map is at least N."
    Balance { depth: usize },
}

impl Shape {
    pub fn depth(self) -> usize {
        match self {
            Shape::Seat { depth }
            | Shape::Lasting { depth }
            | Shape::Message { depth }
            | Shape::Total { depth, .. }
            | Shape::MapMessage { depth }
            | Shape::Balance { depth } => depth,
        }
    }
    pub fn private(self) -> bool {
        match self {
            Shape::Total { private, .. } => private,
            Shape::Message { .. } | Shape::MapMessage { .. } | Shape::Balance { .. } => true,
            Shape::Seat { .. } | Shape::Lasting { .. } => false,
        }
    }
    /// Whether it is about a person's seat.
    pub fn seat(self) -> bool { matches!(self, Shape::Seat { .. } | Shape::Lasting { .. }) }
    /// Whether it uses the fixed-width 17-byte balance check.
    pub fn balance(self) -> bool { matches!(self, Shape::Balance { .. }) }
    /// Whether it proves a message inside a private `out/<receiver>` map.
    pub fn map_message(self) -> bool { matches!(self, Shape::MapMessage { .. }) }
    /// Every statement ends with a step whose digest nobody uses: its words are the differences that must not be negative.
    pub fn plan(self) -> Vec<Step> {
        use Half::*;
        let s = |key: &[u8; 32], len, left, right, to, is| Step { key: words(key), len, left, right, to, is };
        let mut out = vec![];
        let path = |out: &mut Vec<Step>| {
            let d = self.depth();
            if self.private() {
                // a message's mark comes from the salt of its place, so the two steps share it
                let salt = if matches!(self, Shape::Message { .. }) { Held } else { Witness };
                out.push(s(&keys::BLIND, 64, salt, Fed, To::Turn, Is::Plain));
            }
            for _ in 0..d { out.push(s(&keys::LIST_INNER, 64, Witness, Witness, To::Turn, Is::Plain)); }
            out.last_mut().unwrap().to = To::Root;
        };
        let map_path = |out: &mut Vec<Step>, d: usize, end: To| {
            for i in 0..d {
                let to = if i + 1 == d { end } else { To::MapStep };
                out.push(s(&keys::MAP_INNER, 64, Witness, Witness, to, Is::Plain));
            }
        };
        // what a record's digest does: it goes into its blind, or right into the path
        let up = if self.private() { To::Right } else { To::Turn };
        match self {
            Shape::Seat { .. } => {
                // `held` is `s_changing`; `other` witness is `lasting(s_lasting)`
                out.push(s(&crate::seat::CHANGING, 32, Held, Zero, To::Left, Is::Plain));
                out.push(s(&keys::COMMITMENT, 64, Fed, Witness, To::Left, Is::Plain));
                out.push(s(&crate::seat::SELF, 64, Fed, Witness, To::Left, Is::Seat));
                out.push(s(&keys::RECORD, 64, Fed, Witness, up, Is::Plain));
                path(&mut out);
                // TAG runs after path so the seat number accumulated from path turns is embedded in context[28..32]
                out.push(s(&keys::TAG, 64, Held, ContextSeat, To::Mark, Is::Plain));
            }
            Shape::Lasting { .. } => {
                // `held` is `s_lasting`; `other` witness is `s_changing` (so a removed device with stale `s_changing` fails)
                out.push(s(&crate::seat::CHANGING, 32, Witness, Zero, To::SaveOther, Is::Plain));
                out.push(s(&crate::seat::LASTING, 32, Held, Zero, To::Right, Is::Plain));
                out.push(s(&keys::COMMITMENT, 64, Other, Fed, To::Left, Is::Plain));
                out.push(s(&crate::seat::SELF, 64, Fed, Witness, To::Left, Is::Seat));
                out.push(s(&keys::RECORD, 64, Fed, Witness, up, Is::Plain));
                path(&mut out);
                out.push(s(&keys::TAG, 64, Held, ContextSeat, To::Mark, Is::Plain));
            }
            Shape::Message { .. } => {
                out.push(s(&keys::RECORD, 64, Witness, Witness, up, Is::Head));
                path(&mut out);
                out.push(s(&keys::TAG, 64, Held, Context, To::Mark, Is::Plain));
            }
            Shape::Total { .. } => for is in [Is::First, Is::Last] {
                out.push(s(&keys::RECORD, 64, Witness, Witness, up, is));
                path(&mut out);
            },
            Shape::MapMessage { depth } => {
                // 1. 64-byte head record -> head blind (Witness salt, distinct from Held row_salt!) -> MAP_LEAF(place("head") || head_blind)
                out.push(s(&keys::RECORD, 64, Witness, Witness, To::Right, Is::Head));
                out.push(s(&keys::BLIND, 64, Witness, Fed, To::Right, Is::Plain));
                out.push(s(&keys::MAP_LEAF, 64, HeadPlace, Fed, To::MapStart, Is::Plain));
                // 2. Padded inner steps of the small outbox row map -> K_TOP(row_inner_root || Kind::Map || row_count)
                map_path(&mut out, ROW_MAP_DEPTH, To::MapEnd);
                out.push(s(&keys::TOP, 64, Fed, Witness, To::Right, Is::MapTop));
                // 3. Blind of the row's place `<id>` using `Held` (`row_salt`) -> MAP_LEAF(place(<id>) || row_blind) -> padded outer map to `root`
                out.push(s(&keys::BLIND, 64, Held, Fed, To::Right, Is::Plain));
                out.push(s(&keys::MAP_LEAF, 64, Witness, Fed, To::MapStart, Is::Plain));
                map_path(&mut out, depth, To::MapRoot);
                // 4. Nullifier mark from `Held` (`row_salt`) — never `head_salt`!
                out.push(s(&keys::TAG, 64, Held, Context, To::Mark, Is::Plain));
            }
            Shape::Balance { depth } => {
                // 1. 17-byte fixed-width CBOR balance value `[0x50, bal_u96_le, 0, 0, 0, 0]` -> blind -> MAP_LEAF -> padded map to `root`
                out.push(s(&keys::VALUE, 17, Witness, Zero, To::Right, Is::Balance));
                out.push(s(&keys::BLIND, 64, Witness, Fed, To::Right, Is::Plain));
                out.push(s(&keys::MAP_LEAF, 64, Witness, Fed, To::MapStart, Is::Plain));
                map_path(&mut out, depth, To::MapRoot);
            }
        }
        out.push(s(&keys::VALUE, 64, Witness, Witness, To::Nowhere, Is::Check));
        out
    }
}

/// What everybody sees. Fields a shape has no use for are zero, and a checker refuses others.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Public {
    pub root: [u8; 32],
    pub mark: [u8; 32],
    /// Hash of the log and the purpose.
    pub context: [u8; 32],
    /// Which cohorts are all required (every set bit must be held).
    pub cohorts: u64,
    /// Which cohorts are forbidden (none of these bits may be held, timed or untimed).
    pub forbidden: u64,
    /// Minutes: the right holds at least until then; or the entry is not from before.
    pub at: u32,
    /// Minutes: the secret counts since before then.
    pub before: u32,
    /// Minutes: a member since then or longer. The highest number asks for nothing.
    pub member: u32,
    /// Below 2^96.
    pub least: u128,
    pub kind: u32,
    pub to: u32,
    /// What the proof is for: a hash the checker makes itself. Goes into the challenges, not into the circuit.
    pub purpose: [u8; 32],
}
impl Public {
    /// Two limbs of 16 bits a word, the cohorts as bits.
    pub fn limbs(&self) -> Vec<u32> {
        let mut w: Vec<u32> = [self.root, self.mark, self.context].iter().flat_map(words).collect();
        w.extend([self.at, self.before, self.member, self.least as u32, (self.least >> 32) as u32, (self.least >> 64) as u32, self.kind, self.to]);
        let mut out: Vec<u32> = w.iter().flat_map(|w| [w & 0xffff, w >> 16]).collect();
        out.extend((0..64).map(|i| (self.cohorts >> i & 1) as u32));
        out.extend((0..64).map(|i| (self.forbidden >> i & 1) as u32));
        out
    }
    /// A checker's first question: does this make sense for the shape?
    pub fn fits(&self, shape: Shape) -> bool {
        let none = Public::default();
        let max_depth = match shape {
            Shape::Seat { .. } | Shape::Lasting { .. } => 32,
            Shape::Message { .. } | Shape::Total { .. } => 48,
            Shape::MapMessage { .. } => 52,
            Shape::Balance { .. } => 55,
        };
        self.least < 1 << 96 && shape.depth() >= 1 && shape.depth() <= max_depth && match shape {
            Shape::Seat { .. } | Shape::Lasting { .. } => self.cohorts != 0 && (self.cohorts & self.forbidden) == 0 && (self.least, self.kind, self.to) == (0, 0, 0),
            Shape::Message { .. } | Shape::MapMessage { .. } => (self.cohorts, self.forbidden, self.before, self.member) == (0, 0, 0, 0),
            // `least` of 0 would say nothing, and would allow a last entry before the first
            Shape::Total { .. } => self.least > 0 && *self == Public { root: self.root, at: self.at, least: self.least, purpose: self.purpose, ..none },
            Shape::Balance { .. } => self.least > 0 && *self == Public { root: self.root, least: self.least, purpose: self.purpose, ..none },
        }
    }
}
/// Places in `limbs`.
pub mod at {
    pub const ROOT: usize = 0;
    pub const MARK: usize = 16;
    pub const CONTEXT: usize = 32;
    pub const AT: usize = 48;
    pub const BEFORE: usize = 50;
    pub const MEMBER: usize = 52;
    pub const LEAST: usize = 54;
    pub const KIND: usize = 60;
    pub const TO: usize = 62;
    pub const COHORTS: usize = 64;
    pub const FORBIDDEN: usize = 128;
    pub const ALL: usize = 192;
}
