//! What a proof consists of: a row of BLAKE3 steps, each with a fixed key, and how one feeds the next.
//! The plan follows from the public shape alone, so prover and checker build the same one.
use chronolog_tree::keys;

pub type Words = [u32; 8];

pub fn words(b: &[u8; 32]) -> Words {
    core::array::from_fn(|i| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap()))
}
pub fn bytes(w: &Words) -> [u8; 32] {
    core::array::from_fn(|i| w[i / 4].to_le_bytes()[i % 4])
}

/// Where half of a step's 64 bytes comes from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Half { Witness, Held, Other, Context, ContextSeat, Zero, Fed }
/// Where a step's digest goes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum To { Nowhere, Left, Right, SaveOther, Turn, Root, Mark }
/// What the 64 bytes are, if the proof says something about them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Is { Plain, Seat, Head, First, Last, Check }

#[derive(Clone, Copy, Debug)]
pub struct Step { pub key: Words, pub len: u32, pub left: Half, pub right: Half, pub to: To, pub is: Is }

/// The statements of the prototype. `depth` is that of the list, `private` whether its items stand under blinds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Shape {
    /// "I have a seat in this list, in one of these cohorts, until at least T, with a secret from before T1, and am a member since T2 or longer. My mark is M."
    /// A seat in the list is two digests: that of the record this proof opens, and that of what is shown by name (home/seat.mjs).
    Seat { depth: usize },
    /// The same seat and the same words, but the mark comes from the person's secret that never changes. So the same bill or pseudonym has the same mark after a
    /// device was removed. Proves knowledge of both the current changing secret and the lasting secret, so a removed device cannot prove under a new root.
    Lasting { depth: usize },
    /// "One message of this block (of a private log) is of this kind, for this receiver, over at least N, not before T. Its mark is M."
    Message { depth: usize },
    /// "The entries of this list from T on add up to at least N."
    Total { depth: usize, private: bool },
}

impl Shape {
    pub fn depth(self) -> usize {
        match self { Shape::Seat { depth } | Shape::Lasting { depth } | Shape::Message { depth } | Shape::Total { depth, .. } => depth }
    }
    pub fn private(self) -> bool {
        match self { Shape::Total { private, .. } => private, Shape::Message { .. } => true, Shape::Seat { .. } | Shape::Lasting { .. } => false }
    }
    /// Whether it is about a person's seat.
    pub fn seat(self) -> bool { matches!(self, Shape::Seat { .. } | Shape::Lasting { .. }) }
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
    /// Which cohorts are enough.
    pub cohorts: u64,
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
        out
    }
    /// A checker's first question: does this make sense for the shape?
    pub fn fits(&self, shape: Shape) -> bool {
        let none = Public::default();
        let max_depth = if shape.seat() { 32 } else { 48 };
        self.least < 1 << 96 && shape.depth() >= 1 && shape.depth() <= max_depth && match shape {
            Shape::Seat { .. } | Shape::Lasting { .. } => self.cohorts != 0 && (self.least, self.kind, self.to) == (0, 0, 0),
            Shape::Message { .. } => (self.cohorts, self.before, self.member) == (0, 0, 0),
            // `least` of 0 would say nothing, and would allow a last entry before the first
            Shape::Total { .. } => self.least > 0 && *self == Public { root: self.root, at: self.at, least: self.least, purpose: self.purpose, ..none },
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
    pub const ALL: usize = 128;
}
