//! What goes between seats: how a protocol written from top to bottom waits for messages, and how numbers lie in them.
use crate::ring::Elem;
use crate::word::{Bits, Word};
use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use chronolog_shares::dealing::{stream, Key, Lane};
use core::cell::RefCell;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use sha2::{Digest, Sha256};

/// Why a seat stopped. It sends nothing afterwards, and whoever carries its messages may tell the others that it stopped, and no more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// Somebody lied or is broken. **That is all that is said:** not what failed, and not where.
    Check,
    /// What the seat at this place of the group sent is no message of this round, by its length alone.
    Message { from: u8 },
    /// It was asked to go on after its end.
    Over,
    /// The caller didn't give a message for each seat, or this crate has a mistake.
    Broken,
}

#[derive(Default)]
pub(crate) struct Desk {
    pub out: Option<Vec<Vec<u8>>>,
    pub inn: Option<Vec<Vec<u8>>>,
}

#[derive(Clone, Default)]
pub(crate) struct Line(pub Rc<RefCell<Desk>>);

impl Line {
    /// One round: a message for each seat, and one from each. A seat's own place is empty.
    pub fn swap(&self, out: Vec<Vec<u8>>) -> Swap<'_> {
        Swap { line: self, out: Some(out) }
    }
}

pub(crate) struct Swap<'a> {
    line: &'a Line,
    out: Option<Vec<Vec<u8>>>,
}

impl Future for Swap<'_> {
    type Output = Vec<Vec<u8>>;
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Vec<Vec<u8>>> {
        let this = self.get_mut();
        let mut desk = this.line.0.borrow_mut();
        if let Some(out) = this.out.take() {
            desk.out = Some(out);
            return Poll::Pending;
        }
        match desk.inn.take() {
            Some(inn) => Poll::Ready(inn),
            None => Poll::Pending,
        }
    }
}

// ---- Numbers in messages ----

/// What the engine counts with: words, and 64 bits side by side.
pub(crate) trait Kind: Lane {
    /// Times this, a number of which only the lowest `bits` count becomes one that is 0 just if those are. For 64 bits side by side, `bits` of them count.
    fn shade(bits: u8) -> Self;
}
impl Kind for u64 {
    fn shade(bits: u8) -> u64 {
        if bits == 0 {
            0
        } else {
            1 << (64 - bits)
        }
    }
}
impl Kind for Bits {
    fn shade(bits: u8) -> Bits {
        Bits { lanes: low(bits) }
    }
}

pub(crate) fn low(bits: u8) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1 << bits) - 1
    }
}
pub(crate) fn bytes_of(bits: u8) -> usize {
    (bits as usize).div_ceil(8)
}

/// **Only the lowest `bits` ever leave a seat.** What lies above them may say something about other words.
pub(crate) fn put<W: Kind>(out: &mut Vec<u8>, w: &W, bits: u8) {
    out.extend_from_slice(&(w.raw() & low(bits)).to_le_bytes()[..bytes_of(bits)]);
}
pub(crate) fn put_elem<W: Kind>(out: &mut Vec<u8>, e: &Elem<W>, bits: u8) {
    for w in [&e.c0, &e.c1, &e.c2, &e.c3, &e.c4] {
        put(out, w, bits);
    }
}

/// Reads what one seat sent. Its first mistake makes all that follows a mistake.
pub(crate) struct Reader<'a> {
    from: u8,
    rest: &'a [u8],
}
impl<'a> Reader<'a> {
    pub fn all(inn: &'a [Vec<u8>]) -> Vec<Reader<'a>> {
        inn.iter().enumerate().map(|(i, m)| Reader { from: i as u8, rest: m }).collect()
    }
    pub fn take(&mut self, count: usize) -> Result<&'a [u8], Stop> {
        if count > self.rest.len() {
            return Err(Stop::Message { from: self.from });
        }
        let (a, b) = self.rest.split_at(count);
        self.rest = b;
        Ok(a)
    }
    pub fn word<W: Kind>(&mut self, bits: u8) -> Result<W, Stop> {
        let mut raw = [0u8; 8];
        raw[..bytes_of(bits)].copy_from_slice(self.take(bytes_of(bits))?);
        Ok(W::of(u64::from_le_bytes(raw) & low(bits)))
    }
    pub fn elem<W: Kind>(&mut self, bits: u8) -> Result<Elem<W>, Stop> {
        Ok(Elem { c0: self.word(bits)?, c1: self.word(bits)?, c2: self.word(bits)?, c3: self.word(bits)?, c4: self.word(bits)? })
    }
    pub fn ends(all: &[Reader<'_>]) -> Result<(), Stop> {
        match all.iter().find(|r| !r.rest.is_empty()) {
            Some(r) => Err(Stop::Message { from: r.from }),
            None => Ok(()),
        }
    }
}

// ---- Random numbers ----

/// Random elements, 40 bytes of the stream each.
pub(crate) fn elems<W: Kind>(key: &Key, tag: &[u8], count: usize) -> Vec<Elem<W>> {
    stream(key, tag, 5 * count).chunks_exact(5).map(|c| Elem { c0: W::of(c[0]), c1: W::of(c[1]), c2: W::of(c[2]), c3: W::of(c[3]), c4: W::of(c[4]) }).collect()
}
pub(crate) fn add_word<W: Word>(all: &mut W, more: &W) {
    *all = all.plus(more);
}

const GREET: &[u8] = b"chronolog-engine-greet/v1";
const PAIR: &[u8] = b"chronolog-engine-pair/v1";

/// The first round: a key in common with each other seat, made of 32 random bytes of both, so that it is random if one of them is honest. `context` names the run.
pub(crate) async fn greet(line: &Line, n: usize, me: usize, context: &Key, seed: &Key) -> Result<Vec<Key>, Stop> {
    let raw = stream(seed, GREET, 4 * n);
    let mine: Vec<Vec<u8>> = raw.chunks_exact(4).map(|c| c.iter().flat_map(|w| w.to_le_bytes()).collect()).collect();
    let mut out = mine.clone();
    out[me] = Vec::new();
    let inn = line.swap(out).await;
    let mut readers = Reader::all(&inn);
    let mut keys = vec![[0u8; 32]; n];
    for j in (0..n).filter(|&j| j != me) {
        let theirs = readers[j].take(32)?;
        let (a, b, first, second) = if me < j { (me, j, &mine[j][..], theirs) } else { (j, me, theirs, &mine[j][..]) };
        let hash = Sha256::new().chain_update(PAIR).chain_update([0]).chain_update(context).chain_update([a as u8, b as u8]).chain_update(first).chain_update(second);
        keys[j] = hash.finalize().into();
    }
    Reader::ends(&readers)?;
    Ok(keys)
}

/// The last round of a check. Each seat for which it was good says what it saw opened. **One bit comes out:** whether all of them did, and saw the same.
pub(crate) async fn agree(line: &Line, n: usize, me: usize, seen: &Sha256) -> Result<(), Stop> {
    let mine: Key = seen.clone().finalize().into();
    let mut out = vec![mine.to_vec(); n];
    out[me] = Vec::new();
    let inn = line.swap(out).await;
    let mut readers = Reader::all(&inn);
    let mut good = true;
    for (j, r) in readers.iter_mut().enumerate() {
        if j != me {
            good &= r.take(32)? == mine;
        }
    }
    Reader::ends(&readers)?;
    if good {
        Ok(())
    } else {
        Err(Stop::Check)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::pin::pin;
    use core::task::Waker;

    /// Two seats that saw `a` and `b`, at the last round of a check.
    fn ends(a: &[u8], b: &[u8]) -> [Result<(), Stop>; 2] {
        let (one, two) = (Line::default(), Line::default());
        let (x, y) = (Sha256::new().chain_update(a), Sha256::new().chain_update(b));
        let (mut f, mut g) = (pin!(agree(&one, 2, 0, &x)), pin!(agree(&two, 2, 1, &y)));
        let cx = &mut Context::from_waker(Waker::noop());
        assert!(f.as_mut().poll(cx).is_pending() && g.as_mut().poll(cx).is_pending());
        let said = [&one, &two].map(|l| l.0.borrow_mut().out.take().unwrap());
        one.0.borrow_mut().inn = Some(vec![Vec::new(), said[1][0].clone()]);
        two.0.borrow_mut().inn = Some(vec![said[0][1].clone(), Vec::new()]);
        [f.as_mut().poll(cx), g.as_mut().poll(cx)].map(|p| match p {
            Poll::Ready(end) => end,
            Poll::Pending => Err(Stop::Broken),
        })
    }
    /// tests/lies.rs shows why: two seats can be told different numbers so that every product is right.
    #[test]
    fn seats_that_saw_different_numbers_stop() {
        assert_eq!(ends(b"the same", b"the same"), [Ok(()), Ok(())]);
        assert_eq!(ends(b"one thing", b"another"), [Err(Stop::Check), Err(Stop::Check)]);
    }
    #[test]
    fn only_what_counts_leaves() {
        let mut out = Vec::new();
        put(&mut out, &u64::MAX, 3);
        put(&mut out, &u64::MAX, 8);
        put(&mut out, &Bits { lanes: u64::MAX }, 9);
        assert_eq!(out, [7, 255, 255, 1]);
    }
}
