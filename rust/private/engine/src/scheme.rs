//! What a sharing has to offer so that `run.rs` and `check.rs` work over it. `three.rs` and `drawn.rs` offer it.
use crate::line::{Kind, Stop};
use crate::seat::Shares;
use crate::tower::Big;
use crate::word::Bits;
use alloc::vec::Vec;
use chronolog_shares::dealing::Key;

/// All that goes out in one round of products. The number beside each says how many of its lowest bits count.
pub(crate) struct Round<S: Scheme> {
    pub words: Vec<(S::Local<u64>, u8)>,
    pub lanes: Vec<(S::Local<Bits>, u8)>,
    /// Words to open under a mask, for a `split`. Drawn seats only.
    pub opens: Vec<(S::Share<u64>, u8)>,
    /// Bits that become words. Drawn seats only.
    pub blends: Vec<(u8, u8)>,
    /// Whether the check begins that needs a cover, for words and for bits (`Scheme::COVERED`).
    pub covers: [bool; 2],
}
impl<S: Scheme> Round<S> {
    pub fn of(words: Vec<(S::Local<u64>, u8)>, lanes: Vec<(S::Local<Bits>, u8)>) -> Self {
        Round { words, lanes, opens: Vec::new(), blends: Vec::new(), covers: [false; 2] }
    }
}

pub(crate) struct Got<S: Scheme> {
    pub words: Vec<S::Share<u64>>,
    pub lanes: Vec<S::Share<Bits>>,
    /// The same as the check is told them. Only who looks for a liar tells it something else (`audit::Tell`).
    pub claims: Vec<S::Share<u64>>,
    pub lane_claims: Vec<S::Share<Bits>>,
    /// For each word of `h` bits: `h` bits that make a carry, then `h` that pass one on, for `m + !r + 1`.
    pub opens: Vec<Vec<u8>>,
    pub blends: Vec<S::Share<u64>>,
    /// What has to be 0 if everything was opened rightly.
    pub zero_words: Vec<(S::Share<u64>, u8)>,
    pub zero_lanes: Vec<(S::Share<Bits>, u8)>,
    /// Nine numbers each that are 0 too, or none.
    pub covers: Vec<S::Share<u64>>,
    pub lane_covers: Vec<S::Share<Bits>>,
}
impl<S: Scheme> Got<S> {
    pub fn of(words: Vec<S::Share<u64>>, lanes: Vec<S::Share<Bits>>, claims: Vec<S::Share<u64>>, lane_claims: Vec<S::Share<Bits>>) -> Self {
        let (opens, blends, zero_words, zero_lanes) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        Got { words, lanes, claims, lane_claims, opens, blends, zero_words, zero_lanes, covers: Vec::new(), lane_covers: Vec::new() }
    }
}

/// Everybody's inputs as the run uses them, and what has to be 0 if they came in rightly.
pub(crate) struct Entered<S: Scheme> {
    pub inputs: Shares<S::Share<u64>>,
    pub zero_words: Vec<(S::Share<u64>, u8)>,
    pub zero_lanes: Vec<(S::Share<Bits>, u8)>,
}

/// What has to be 0 at the end of a check is the sum of two parts.
pub(crate) struct End<L, W> {
    /// From the factors that were shown, and from all that was opened.
    pub shown: L,
    pub opened: L,
    /// For each proof what its `x`, `y` and `z` were multiplied with.
    pub by: Vec<[Big<W>; 3]>,
}

/// `Share` is of a word, `Large` of an element of the ring of degree 45, and `Local` what one seat has of a product before the round that makes it a share.
/// A share of a single bit is a byte.
pub(crate) trait Scheme: Sized {
    type Share<W: Kind>: Copy;
    type Local<W: Kind>: Copy;
    type Large<W: Kind>: Copy;

    fn none<W: Kind>() -> Self::Share<W>;
    /// A share of what everybody knows.
    fn known(&self, w: u64) -> Self::Share<u64>;
    fn plus<W: Kind>(a: &Self::Share<W>, b: &Self::Share<W>) -> Self::Share<W>;
    fn by<W: Kind>(a: &Self::Share<W>, w: &W) -> Self::Share<W>;
    /// Without the bits above the lowest `bits`.
    fn cut(a: &Self::Share<u64>, bits: u8) -> Self::Share<u64>;
    fn no_term<W: Kind>() -> Self::Local<W>;
    fn term<W: Kind>(sum: &Self::Local<W>, x: &Self::Share<W>, y: &Self::Share<W>) -> Self::Local<W>;

    fn one_bit(&self) -> u8;
    fn gather(into: &mut Self::Share<Bits>, bit: u8, lane: usize);
    fn scatter(from: &Self::Share<Bits>, lane: usize) -> u8;
    /// Bit `place` of part `part` of a word, as a shared bit. Three seats only.
    fn part_bit(&self, of: &Self::Share<u64>, part: u8, place: u8) -> u8;
    /// Part `part` of a bit, as a shared word. Three seats only.
    fn part_word(&self, of: u8, part: u8) -> Self::Share<u64>;

    fn grow<W: Kind>(x: &Self::Share<W>, l: &Big<W>) -> Self::Large<W>;
    fn nothing<W: Kind>() -> Self::Large<W>;
    /// `a + l b`
    fn near<W: Kind>(a: &Self::Large<W>, b: &Self::Large<W>, l: &Big<W>) -> Self::Large<W>;
    /// Without what everybody knows.
    fn without<W: Kind>(&self, a: &Self::Large<W>, known: &Big<W>) -> Self::Large<W>;
    /// The sum of the products, piece by piece: each piece becomes a share by itself.
    fn wide<W: Kind>(x: &[Self::Large<W>], y: &[Self::Large<W>]) -> Vec<Self::Local<W>>;
    fn large<W: Kind>(pieces: &[Self::Share<W>]) -> Option<Self::Large<W>>;

    /// A hidden random element, of which the lowest `bits` count.
    fn random_words(&mut self, bits: u8) -> Result<Self::Large<u64>, Stop>;
    fn random_lanes(&mut self) -> Result<Self::Large<Bits>, Stop>;
    /// Whether each check has a cover of its own, so that afterwards it can be found out who lied.
    const COVERED: bool;
    /// The inputs come in, in the order of the circuit, each word with so many bits.
    async fn enter(&mut self, inputs: Shares<Self::Share<u64>>, widths: &[u8]) -> Result<Entered<Self>, Stop>;
    /// Only when a seat is played again to find a liar: goes past a check that is known to have passed.
    fn skip(&mut self) -> bool;
    /// A check passed.
    fn passed(&mut self);
    async fn round(&mut self, r: Round<Self>) -> Result<Got<Self>, Stop>;
    /// 32 bytes that nobody knew before everybody's messages of the last round were on their way.
    async fn coin(&mut self) -> Result<Key, Stop>;
    /// Opens what is uniform. Among three a liar can make it come out wrong: what is shown has to be checked, and `agree` has to follow.
    async fn show(&mut self, words: &[(Self::Large<u64>, u8)], lanes: &[Self::Large<Bits>]) -> Result<(Vec<Big<u64>>, Vec<Big<Bits>>), Stop>;
    /// Opens what has to be 0, to each seat from all others. Nobody can make it 0 if it isn't.
    async fn vanish(&mut self, words: Option<End<Self::Large<u64>, u64>>, lanes: Option<End<Self::Large<Bits>, Bits>>) -> Result<(), Stop>;
    async fn agree(&mut self) -> Result<(), Stop>;
}
