//! What goes around the sharings: streams from seeds, the dealing among three named seats as bytes, and the check of a dealing to a drawn group.
//!
//! **Sealing is not here.** ML-KEM-768 and AES-256-GCM are those of `@chronolog/crypto` (`mlkemSealBase`, `mlkemOpenBase`). This gives the keys, the purposes and what
//! has to be bound to them, and takes sealed bytes as they are.
use crate::rep3::{held, last, Pair, Ways};
use crate::ring::{is_word, Elem};
use crate::shamir::{combined, dot, excess, opened, weights};
use crate::word::{Bits, Word};
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

pub type Key = [u8; 32];

const DEALING: &[u8] = b"chronolog-split-dealing/v1";
const PART: &[u8] = b"chronolog-split-part/v1";
const STREAM: &[u8] = b"chronolog-split-stream/v1";
const BODY: &[u8] = b"chronolog-split-body/v1";
const SHARES: &[u8] = b"chronolog-share-stream/v1";
const CHECK: &[u8] = b"chronolog-dealing-check/v1";
const PICKS: &[u8] = b"chronolog-dealing-picks/v1";
/// The purpose (HPKE's `info`) of the box of a seat.
pub const BOX_INFO: &[u8] = b"chronolog-split-box/v1";

// ---- Streams ----

/// HMAC-SHA-256 under one key, for many short texts.
struct Mac {
    inner: Sha256,
    outer: Sha256,
}

impl Mac {
    fn new(key: &Key) -> Mac {
        let (mut a, mut b) = ([0x36u8; 64], [0x5cu8; 64]);
        for ((x, y), k) in a.iter_mut().zip(&mut b).zip(key) {
            *x ^= k;
            *y ^= k;
        }
        Mac { inner: Sha256::new_with_prefix(a), outer: Sha256::new_with_prefix(b) }
    }
    fn of(&self, parts: &[&[u8]]) -> Key {
        let mut inner = self.inner.clone();
        for p in parts {
            inner.update(p);
        }
        let mut outer = self.outer.clone();
        outer.update(inner.finalize());
        outer.finalize().into()
    }
}

/// Block `j` is `HMAC-SHA-256(key, tag ‖ 0 ‖ u64be(j))`, four words of 64 bits each, the lowest byte first. That is the counter mode of NIST SP 800-108: HKDF ends
/// after 8,160 bytes. **One key and tag serve once.**
pub fn stream(key: &Key, tag: &[u8], count: usize) -> Vec<u64> {
    let mac = Mac::new(key);
    let mut out = Vec::with_capacity(count);
    let mut j = 0u64;
    while out.len() < count {
        let block = mac.of(&[tag, &[0], &j.to_be_bytes()]);
        for w in block.chunks_exact(8) {
            if out.len() < count {
                out.push(u64::from_le_bytes([w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]]));
            }
        }
        j += 1;
    }
    out
}

/// What can be made of 64 random bits, and sent as 8 bytes.
pub trait Lane: Word + Copy {
    fn of(raw: u64) -> Self;
    fn raw(&self) -> u64;
}
impl Lane for u64 {
    fn of(raw: u64) -> u64 {
        raw
    }
    fn raw(&self) -> u64 {
        *self
    }
}
impl Lane for Bits {
    fn of(raw: u64) -> Bits {
        Bits { lanes: raw }
    }
    fn raw(&self) -> u64 {
        self.lanes
    }
}

/// A share is 40 bytes: 5 for each byte of what is hidden.
pub const SHARE_BYTES: usize = 40;

/// The shares of a seat that got a seed in place of them. **A seed serves one dealing and one kind of word.** Else two words have the same shares.
pub fn seeded<W: Lane>(seed: &Key, count: usize) -> Option<Vec<Elem<W>>> {
    let raw = stream(seed, SHARES, count.checked_mul(5)?);
    Some(raw.chunks_exact(5).map(|c| Elem { c0: W::of(c[0]), c1: W::of(c[1]), c2: W::of(c[2]), c3: W::of(c[3]), c4: W::of(c[4]) }).collect())
}

pub fn share_bytes<W: Lane>(shares: &[Elem<W>]) -> Vec<u8> {
    shares.iter().flat_map(|e| [&e.c0, &e.c1, &e.c2, &e.c3, &e.c4].into_iter().flat_map(|w| w.raw().to_le_bytes())).collect()
}

pub fn read_shares<W: Lane>(bytes: &[u8]) -> Option<Vec<Elem<W>>> {
    if !bytes.len().is_multiple_of(SHARE_BYTES) {
        return None;
    }
    let raw = words_of(bytes);
    Some(raw.chunks_exact(5).map(|c| Elem { c0: W::of(c[0]), c1: W::of(c[1]), c2: W::of(c[2]), c3: W::of(c[3]), c4: W::of(c[4]) }).collect())
}

fn words_of(bytes: &[u8]) -> Vec<u64> {
    bytes.chunks_exact(8).map(|w| u64::from_le_bytes([w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]])).collect()
}

// ---- Dealing to a drawn group ----

/// The weights for dealing to `n` seats: one row for each seat above `t`.
pub fn dealing_rows<W: Word>(t: u8, n: u8) -> Option<Vec<Vec<Elem<W>>>> {
    if t >= n || n > 31 {
        return None;
    }
    let from: Vec<u8> = (0..=t).collect();
    (t + 1..=n).map(|x| weights(&from, t as usize + 1, x)).collect()
}

/// The shares of one word for the seats above `t`. `values` are the word, then the shares of seats 1 to `t`, which are random (`seeded`).
pub fn deal<W: Word>(rows: &[Vec<Elem<W>>], values: &[Elem<W>]) -> Option<Vec<Elem<W>>> {
    rows.iter().map(|row| if row.len() == values.len() { dot(row, values) } else { None }).collect()
}

/// What is needed to open shares of `seats`, whoever they are.
pub struct Opener<W> {
    need: usize,
    word: Vec<Elem<W>>,
    others: Vec<Vec<Elem<W>>>,
}

impl<W: Word> Opener<W> {
    /// `t` is the degree. With exactly `t + 1` seats any shares fit together, and nobody's mistake is seen.
    pub fn new(seats: &[u8], t: u8) -> Option<Opener<W>> {
        let need = t as usize + 1;
        // All of them are different, and none is the place of the word
        if seats.contains(&0) || !crate::shamir::fit(seats, seats.len()) {
            return None;
        }
        let word = weights(seats, need, 0)?;
        let others = seats[need..].iter().map(|&x| weights(seats, need, x)).collect::<Option<Vec<_>>>()?;
        Some(Opener { need, word, others })
    }
    /// The shares in the order of the seats.
    pub fn open(&self, shares: &[Elem<W>]) -> Option<Elem<W>> {
        opened(&self.word, &self.others, self.need, shares)
    }
}

// ---- The check of a dealing ----

/// How many lines are opened, and how many random words the dealer adds.
pub const LINES: usize = 64;

/// Bit `r` of number `l` says whether line `r` has word `l` in it. `closing` is the hash of the first closing after the dealing was final, and `dealing` that of all that was
/// dealt: **never of something that the dealer could still change.**
pub fn picks(closing: &Key, dealing: &Key, count: usize) -> Vec<u64> {
    let key = Sha256::new().chain_update(CHECK).chain_update([0]).chain_update(closing).chain_update(dealing).finalize().into();
    stream(&key, PICKS, count)
}

/// What one seat opens: for each line its share of the sum. `covers` are its shares of the added words.
pub fn lines<W: Word>(picks: &[u64], shares: &[Elem<W>], covers: &[Elem<W>]) -> Option<Vec<Elem<W>>> {
    if covers.len() != LINES {
        return None;
    }
    covers.iter().enumerate().map(|(r, cover)| combined(&picks.iter().map(|p| (p >> r) & 1 == 1).collect::<Vec<bool>>(), shares, cover)).collect()
}

/// Whether a dealing is right, by what the seats opened: `seats[i][r]` is line `r` of seat `i`. Each line has to lie on one polynomial, and to be a word.
pub fn right<W: Word + Copy>(opener: &Opener<W>, seats: &[Vec<Elem<W>>]) -> bool {
    all_lines(opener, seats, is_word)
}

/// The same for what holders dealt of their own shares (`excesses`): each line has to be 0. The covers are then shares of 0.
pub fn nothing_over<W: Word + Copy>(opener: &Opener<W>, seats: &[Vec<Elem<W>>]) -> bool {
    all_lines(opener, seats, |e| is_word(e) && e.c0.same(&W::zero()))
}

fn all_lines<W: Word + Copy>(opener: &Opener<W>, seats: &[Vec<Elem<W>>], good: impl Fn(&Elem<W>) -> bool) -> bool {
    seats.iter().all(|s| s.len() == LINES) && (0..LINES).all(|r| opener.open(&seats.iter().map(|s| s[r]).collect::<Vec<_>>()).is_some_and(|e| good(&e)))
}

// ---- Resharing ----

/// Two checks belong to it, each with covers that are sums of what every holder dealt for it, so that one honest holder hides them: the new shares are `right`, and the
/// `excesses` have `nothing_over`. Without the second a holder could deal another number than its share, and the word would change unseen.
///
/// For a new seat: the weights that make its new share of what the holders dealt to it, and for each holder after the first `t + 1` those that tell whether it dealt
/// its own share.
pub struct Renewal<W> {
    word: Vec<Elem<W>>,
    others: Vec<Vec<Elem<W>>>,
}

impl<W: Word> Renewal<W> {
    /// `holders` are `2t + 1` of the old seats, and `t` the old degree. Then at least `t + 1` are honest and no wrong share goes unseen. With fewer it is refused.
    pub fn new(holders: &[u8], t: u8) -> Option<Renewal<W>> {
        if holders.len() < 2 * t as usize + 1 {
            return None;
        }
        let Opener { word, others, .. } = Opener::new(holders, t)?;
        Some(Renewal { word, others })
    }
    /// A word's new share. `dealt` is what each holder dealt to this seat, in their order.
    pub fn share(&self, dealt: &[Elem<W>]) -> Option<Elem<W>> {
        if dealt.len() != self.word.len() + self.others.len() {
            return None;
        }
        dot(&self.word, dealt)
    }
    /// This seat's shares of numbers that are all 0 if each holder dealt its own share. They are checked like words of a dealing (`lines`, `nothing_over`).
    pub fn excesses(&self, dealt: &[Elem<W>]) -> Option<Vec<Elem<W>>> {
        self.others.iter().enumerate().map(|(k, row)| excess(row, dealt, self.word.len() + k)).collect()
    }
}

// ---- Dealing to three named seats: chronolog-split-dealing/v1 ----

/// One part of everything that is dealt: words, added modulo 2^64, and bits, added modulo 2.
#[derive(Clone)]
pub struct Part {
    pub words: Vec<u64>,
    pub bits: Vec<Bits>,
}

impl Part {
    /// Part 1 or 2.
    pub fn of_key(key: &Key, words: usize, bits: usize) -> Option<Part> {
        let raw = stream(key, STREAM, words.checked_add(bits)?);
        Some(Part { words: raw[..words].to_vec(), bits: raw[words..].iter().map(|&lanes| Bits { lanes }).collect() })
    }
    /// Part 3: what the others leave.
    pub fn rest(hidden: &Part, one: &Key, two: &Key) -> Option<Part> {
        let (a, b) = (Part::of_key(one, hidden.words.len(), hidden.bits.len())?, Part::of_key(two, hidden.words.len(), hidden.bits.len())?);
        Some(Part {
            words: hidden.words.iter().zip(&a.words).zip(&b.words).map(|((x, p), q)| last(x, p, q)).collect(),
            bits: hidden.bits.iter().zip(&a.bits).zip(&b.bits).map(|((x, p), q)| last(x, p, q)).collect(),
        })
    }
    pub fn bytes(&self) -> Vec<u8> {
        self.words.iter().copied().chain(self.bits.iter().map(|b| b.lanes)).flat_map(u64::to_le_bytes).collect()
    }
    pub fn read(bytes: &[u8], words: usize, bits: usize) -> Option<Part> {
        if bytes.len() != words.checked_add(bits)?.checked_mul(8)? {
            return None;
        }
        let raw = words_of(bytes);
        Some(Part { words: raw[..words].to_vec(), bits: raw[words..].iter().map(|&lanes| Bits { lanes }).collect() })
    }
}

/// What the dealing calls the key of a part.
pub fn part_name(draft: &Key, part: u8, key: &Key) -> Key {
    Sha256::new().chain_update(PART).chain_update([0]).chain_update(draft).chain_update([part]).chain_update(key).finalize().into()
}

/// The AES-256-GCM key of the body. It serves once, so its nonce is 12 zeros. Bound to it is `body_bound`.
pub fn body_key(key: &Key) -> Key {
    Mac::new(key).of(&[BODY, &[0]])
}

/// A box: 1,088 bytes of ML-KEM-768, two keys, and a tag.
pub const BOX_BYTES: usize = 1088 + 64 + 16;
const TAG_BYTES: usize = 16;

pub struct Dealing {
    pub draft: Key,
    pub owner: Key,
    pub attempt: u32,
    pub words: u32,
    /// In lanes of 64.
    pub bits: u32,
    pub names: [Key; 3],
    pub boxes: [[u8; BOX_BYTES]; 3],
    pub body: Vec<u8>,
}

const HEAD: usize = DEALING.len() + 1 + 32 + 32 + 4 + 4 + 4 + 96 + 3 * BOX_BYTES;

impl Dealing {
    /// What a seat's box is bound to.
    pub fn box_bound(draft: &Key, owner: &Key, attempt: u32, seat: u8) -> Vec<u8> {
        let mut out = Dealing::body_bound(draft, owner, attempt);
        out.push(seat);
        out
    }
    pub fn body_bound(draft: &Key, owner: &Key, attempt: u32) -> Vec<u8> {
        [&draft[..], owner, &attempt.to_be_bytes()].concat()
    }
    fn body_bytes(words: u32, bits: u32) -> Option<usize> {
        (words as usize).checked_add(bits as usize)?.checked_mul(8)?.checked_add(TAG_BYTES)
    }
    pub fn bytes(&self) -> Option<Vec<u8>> {
        if self.body.len() != Dealing::body_bytes(self.words, self.bits)? {
            return None;
        }
        let mut out = Vec::with_capacity(HEAD + self.body.len());
        for p in [DEALING, &[0], &self.draft, &self.owner, &self.attempt.to_be_bytes(), &self.words.to_be_bytes(), &self.bits.to_be_bytes()] {
            out.extend_from_slice(p);
        }
        self.names.iter().for_each(|n| out.extend_from_slice(n));
        self.boxes.iter().for_each(|b| out.extend_from_slice(b));
        out.extend_from_slice(&self.body);
        Some(out)
    }
    /// One dealing has one form: whatever isn't exactly that is refused.
    pub fn read(bytes: &[u8]) -> Option<Dealing> {
        let mut at = bytes.strip_prefix(DEALING)?.strip_prefix(&[0])?;
        fn take<const N: usize>(at: &mut &[u8]) -> Option<[u8; N]> {
            let (head, rest) = at.split_first_chunk::<N>()?;
            *at = rest;
            Some(*head)
        }
        let (draft, owner) = (take(&mut at)?, take(&mut at)?);
        let (attempt, words, bits) = (u32::from_be_bytes(take(&mut at)?), u32::from_be_bytes(take(&mut at)?), u32::from_be_bytes(take(&mut at)?));
        let names = [take(&mut at)?, take(&mut at)?, take(&mut at)?];
        let boxes = [take(&mut at)?, take(&mut at)?, take(&mut at)?];
        if at.len() != Dealing::body_bytes(words, bits)? {
            return None;
        }
        Some(Dealing { draft, owner, attempt, words, bits, names, boxes, body: at.to_vec() })
    }
    /// What seat `seat` has of the dealing, with the keys from its box. `open_body` opens the body under a key made of part 3's (`body_key`), or says that it doesn't open.
    /// Nothing comes back if a key isn't the one named: then the box is shown, and convicts the dealer or the complainer.
    pub fn held(&self, seat: u8, own: &Key, next: &Key, open_body: impl Fn(&Key) -> Option<Vec<u8>>) -> Option<Pair<Part>> {
        held(&Named { dealing: self, open_body }, seat, own, next)
    }
}

struct Named<'a, F> {
    dealing: &'a Dealing,
    open_body: F,
}

impl<F: Fn(&Key) -> Option<Vec<u8>>> Ways<Key, Part> for Named<'_, F> {
    fn fits(&self, part: u8, key: &Key) -> bool {
        // The name is public, and who compares has the key
        part_name(&self.dealing.draft, part, key) == self.dealing.names[part as usize - 1]
    }
    fn part(&self, part: u8, key: &Key) -> Option<Part> {
        let (words, bits) = (self.dealing.words as usize, self.dealing.bits as usize);
        if part == 3 {
            Part::read(&(self.open_body)(&body_key(key))?, words, bits)
        } else {
            Part::of_key(key, words, bits)
        }
    }
}

#[cfg(test)]
mod tests {
    /// RFC 4231, case 1. Its key has 20 bytes, and HMAC fills up with zeros.
    #[test]
    fn it_is_hmac() {
        let mut key = [0u8; 32];
        key[..20].fill(0x0b);
        let mac = super::Mac::new(&key).of(&[b"Hi ", b"There"]);
        assert_eq!(mac[..8], [0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53]);
        assert_eq!(mac[24..], [0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7]);
    }
}
