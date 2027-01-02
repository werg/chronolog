//! What `engine.wasm` offers. It imports nothing. All numbers in bytes are little-endian. The host asks for room with `engine_room`, writes there, calls, and reads the
//! answer at `engine_said`, `engine_said_bytes` long. It stays until the next call.
//!
//! - `engine_new()` takes: how many seats, `t` (0 for three named ones), the drawn seats' numbers, place, context (32), seed (32), length of the circuit (u32), the circuit as
//!   `circuit-mixed-v1`, then shares. It gives a number for the seat, or −1.
//! - `engine_step(seat)` takes for each place a length (u32) and the message. It gives 0 for messages in the same form, 1 for the shares of the outputs, 2 for "the check
//!   failed", 3 for a message of a wrong length, with the place as one byte, 4 for the rest. After 1 to 4 the seat is gone.
//! - `engine_cost()` takes the group in the same form, and a circuit. It gives 0 and five u64 (bytes, rounds, those made ahead, products), or −1.
//! - Shares: count of words (u32), the words (16 bytes each among three, 40 for a drawn seat), and a byte for each bit.
use crate::circuit::Circuit;
use crate::rep3::Pair;
use crate::ring::Elem;
use crate::seat::{Group, Run, Seat, Shares, Step};
use crate::Stop;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::vec::Vec;

enum Any {
    Three(Seat<Pair<u64>>),
    Drawn(Seat<Elem<u64>>),
}
#[derive(Default)]
struct Host {
    room: Vec<u8>,
    said: Vec<u8>,
    seats: BTreeMap<i32, (Any, usize)>,
    next: i32,
}
thread_local! {
    static HOST: RefCell<Host> = RefCell::default();
}

struct Given<'a>(&'a [u8]);
impl<'a> Given<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(count)?;
        self.0 = b;
        Some(a)
    }
    fn byte(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn size(&mut self) -> Option<usize> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?) as usize)
    }
    fn key(&mut self) -> Option<[u8; 32]> {
        self.take(32)?.try_into().ok()
    }
    fn group(&mut self) -> Option<Group> {
        let (kind, t) = (self.byte()?, self.byte()?);
        if kind == 3 && t == 0 {
            return Some(Group::three());
        }
        Group::drawn(self.take(kind as usize)?, t)
    }
    fn shares<P>(&mut self, size: usize, read: fn(&[u64]) -> P) -> Option<Shares<P>> {
        let count = self.size()?;
        let raw = self.take(count.checked_mul(size)?)?;
        let words: Vec<u64> = raw.chunks_exact(8).map(|c| u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]])).collect();
        Some(Shares { words: words.chunks_exact(size / 8).map(read).collect(), bits: self.take(self.0.len())?.to_vec() })
    }
}
fn say_shares<P>(said: &mut Vec<u8>, shares: &Shares<P>, words: impl Fn(&P) -> Vec<u64>) {
    said.extend_from_slice(&(shares.words.len() as u32).to_le_bytes());
    shares.words.iter().flat_map(words).for_each(|w| said.extend_from_slice(&w.to_le_bytes()));
    said.extend_from_slice(&shares.bits);
}

fn new(raw: &[u8]) -> Option<(Any, usize)> {
    let mut at = Given(raw);
    let group = at.group()?;
    let (place, context, seed, size) = (at.byte()? as usize, at.key()?, at.key()?, at.size()?);
    let circuit = Circuit::read(at.take(size)?).ok()?;
    let run = Run { circuit: &circuit, place, context, seed };
    let seat = if group.drawn_by().is_none() {
        Any::Three(Seat::three(&run, at.shares(16, |w| Pair { own: w[0], next: w[1] })?).ok()?)
    } else {
        Any::Drawn(Seat::drawn(&run, &group, at.shares(40, |w| Elem { c0: w[0], c1: w[1], c2: w[2], c3: w[3], c4: w[4] })?).ok()?)
    };
    Some((seat, group.len()))
}
fn answer<P>(said: &mut Vec<u8>, step: Step<P>, words: impl Fn(&P) -> Vec<u64>) -> i32 {
    match step {
        Step::Send(out) => {
            for m in out {
                said.extend_from_slice(&(m.len() as u32).to_le_bytes());
                said.extend_from_slice(&m);
            }
            0
        }
        Step::Done(shares) => {
            say_shares(said, &shares, words);
            1
        }
        Step::Stopped(Stop::Check) => 2,
        Step::Stopped(Stop::Message { from }) => {
            said.push(from);
            3
        }
        Step::Stopped(_) => 4,
    }
}

/// Room for what the next call takes.
#[no_mangle]
pub extern "C" fn engine_room(bytes: usize) -> *mut u8 {
    HOST.with_borrow_mut(|h| {
        h.room = vec![0; bytes];
        h.room.as_mut_ptr()
    })
}
#[no_mangle]
pub extern "C" fn engine_said() -> *const u8 {
    HOST.with_borrow(|h| h.said.as_ptr())
}
#[no_mangle]
pub extern "C" fn engine_said_bytes() -> usize {
    HOST.with_borrow(|h| h.said.len())
}
#[no_mangle]
pub extern "C" fn engine_new() -> i32 {
    HOST.with_borrow_mut(|h| {
        let room = core::mem::take(&mut h.room);
        h.said.clear();
        let Some(seat) = new(&room) else { return -1 };
        let Some(next) = h.next.checked_add(1) else { return -1 };
        h.next = next;
        h.seats.insert(next, seat);
        next
    })
}
#[no_mangle]
pub extern "C" fn engine_step(seat: i32) -> i32 {
    HOST.with_borrow_mut(|h| {
        let room = core::mem::take(&mut h.room);
        h.said.clear();
        let Some((mut any, n)) = h.seats.remove(&seat) else { return 4 };
        let mut at = Given(&room);
        // What isn't there is an empty message, and the seat says whose is wrong
        let inbox: Vec<Vec<u8>> = (0..n).map(|_| at.size().and_then(|size| at.take(size)).unwrap_or_default().to_vec()).collect();
        let code = match &mut any {
            Any::Three(s) => answer(&mut h.said, s.step(inbox), |p| vec![p.own, p.next]),
            Any::Drawn(s) => answer(&mut h.said, s.step(inbox), |e| vec![e.c0, e.c1, e.c2, e.c3, e.c4]),
        };
        if code == 0 {
            h.seats.insert(seat, (any, n));
        }
        code
    })
}
/// Forgets a seat, for instance when another one stopped.
#[no_mangle]
pub extern "C" fn engine_drop(seat: i32) {
    HOST.with_borrow_mut(|h| h.seats.remove(&seat));
}
#[no_mangle]
pub extern "C" fn engine_cost() -> i32 {
    HOST.with_borrow_mut(|h| {
        let room = core::mem::take(&mut h.room);
        h.said.clear();
        let mut at = Given(&room);
        let Some(group) = at.group() else { return -1 };
        let Ok(c) = Circuit::read(at.0).and_then(|circuit| crate::cost(&circuit, &group)) else { return -1 };
        for n in [c.bytes, c.rounds, c.ahead_bytes, c.ahead_rounds, c.products] {
            h.said.extend_from_slice(&n.to_le_bytes());
        }
        0
    })
}
