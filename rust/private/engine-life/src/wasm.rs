//! What `engine.wasm` offers. It imports nothing. All numbers in bytes are little-endian. The host asks for room with `engine_room`, writes there, calls, and reads the
//! answer at `engine_said`, `engine_said_bytes` long. It stays until the next call.
//!
//! - `engine_new()` takes: how many seats, `t` (0 for three named ones), the drawn seats' numbers, place, context (32), seed (32), length of the circuit (u32), the circuit as
//!   `circuit-mixed-v1`, then shares. It gives a number for the seat, or −1.
//! - `engine_step(seat)` takes for each place a length (u32) and the message. It gives 0 for messages in the same form, 1 for the shares of the outputs, 2 for "the check
//!   failed", 3 for a message of a wrong length, with the place as one byte, 4 for the rest. After 1 to 4 the seat is gone.
//! - `engine_cost()` takes the group in the same form, and a circuit. It gives 0 and five u64 (bytes, rounds, those made ahead, products), or −1.
//! - Shares: count of words (u32), the words (16 bytes each among three, 40 for a drawn seat), and a byte for each bit.
//!
//! What stands around a run of drawn seats (`dealt.rs` of the engine, and its `seat::masked` and `seat::open_drawn`). All of these give 0, or −1 where what they got isn't so:
//!
//! - `engine_deal()` takes `t`, `n`, counts of words and bits (u32 each), the words (8 bytes each), a byte for each bit, and the keys of seats 1 to `t` (32 bytes each). It gives for each seat
//!   above `t` a length (u32) and its shares as they are sealed.
//! - `engine_held()` takes both counts, and a key or sealed shares. It gives shares.
//! - `engine_mask()` takes the circuit's length (u32), the circuit, a length (u32) and shares of its outputs, and shares of the pads. It gives shares.
//! - `engine_open()` takes the group, the circuit's length, the circuit, and for each place a length and shares. It gives a u64 for each output. −1 also where the shares don't fit together.
//! - `engine_misfits()` takes the same. It gives the places of those that don't fit, one byte each, and −1 where nobody can say (`seat::misfits`).
//!
//! Who lied in a run of drawn seats that failed (`naming.rs`). `rounds` is after how many of them the first one stopped:
//!
//! - `engine_statement()` takes what `engine_new` takes, but for the length of the shares (u32) before them, then `rounds` (u32), a byte for each place from which a message of the round after the last one here never came, how
//!   many rounds are here (u32), and for each round and place a length and the message. It gives what the seat says.
//! - `engine_line()` takes the group, the place of who stopped first, the circuit's length, the circuit, for each place a length and what it said, and shares of a seat that stood by. It gives what that one says, or 1 and nothing if it
//!   has nothing to say.
//! - `engine_verdict()` takes the group, the place of who stopped first, for each place a length and what it said, and for each line the seat's number, a length and the line. It gives 0 and the numbers of two seats of which one lied, which
//!   are the same if one alone did, 1 and the number of one whose share of the inputs is off, 2 if lines are missing, and 3 if nobody can say.
use crate::naming::{self, Verdict};
use chronolog_engine::circuit::Circuit;
use chronolog_engine::dealt::{dealt, held};
use chronolog_engine::rep3::Pair;
use chronolog_engine::ring::Elem;
use chronolog_engine::seat::{masked, misfits, open_drawn, Group, Run, Seat, Shares, Step};
use chronolog_engine::Stop;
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
    fn sized(&mut self) -> Option<&'a [u8]> {
        let size = self.size()?;
        self.take(size)
    }
    fn circuit(&mut self) -> Option<Circuit> {
        Circuit::read(self.sized()?).ok()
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
fn elem(w: &[u64]) -> Elem<u64> {
    Elem { c0: w[0], c1: w[1], c2: w[2], c3: w[3], c4: w[4] }
}
fn numbers(e: &Elem<u64>) -> Vec<u64> {
    vec![e.c0, e.c1, e.c2, e.c3, e.c4]
}
fn say_shares<P>(said: &mut Vec<u8>, shares: &Shares<P>, words: impl Fn(&P) -> Vec<u64>) {
    said.extend_from_slice(&(shares.words.len() as u32).to_le_bytes());
    shares.words.iter().flat_map(words).for_each(|w| said.extend_from_slice(&w.to_le_bytes()));
    said.extend_from_slice(&shares.bits);
}

fn new(raw: &[u8]) -> Option<(Any, usize)> {
    let mut at = Given(raw);
    let group = at.group()?;
    let (place, context, seed, circuit) = (at.byte()? as usize, at.key()?, at.key()?, at.circuit()?);
    let run = Run { circuit: &circuit, place, context, seed };
    let seat = if group.drawn_by().is_none() {
        Any::Three(Seat::three(&run, at.shares(16, |w| Pair { own: w[0], next: w[1] })?).ok()?)
    } else {
        Any::Drawn(Seat::drawn(&run, &group, at.shares(40, elem)?).ok()?)
    };
    Some((seat, group.len()))
}
fn deal(at: &mut Given<'_>) -> Option<Vec<u8>> {
    let (t, n, words, bits) = (at.byte()?, at.byte()?, at.size()?, at.size()?);
    let words: Vec<u64> = at.take(words.checked_mul(8)?)?.chunks_exact(8).map(|c| u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]])).collect();
    let bits = at.take(bits)?;
    let keys: Vec<[u8; 32]> = (0..t).map(|_| at.key()).collect::<Option<_>>()?;
    let parts = dealt(t, n, &words, bits, &keys).filter(|_| at.0.is_empty())?;
    Some(parts.iter().flat_map(|part| [&(part.len() as u32).to_le_bytes()[..], part].concat()).collect())
}
fn holds(at: &mut Given<'_>) -> Option<Vec<u8>> {
    let (words, bits) = (at.size()?, at.size()?);
    let mut said = Vec::new();
    say_shares(&mut said, &held(at.0, words, bits)?, numbers);
    Some(said)
}
fn mask(at: &mut Given<'_>) -> Option<Vec<u8>> {
    let (circuit, outputs, pads) = (at.circuit()?, Given(at.sized()?).shares(40, elem)?, at.shares(40, elem)?);
    let mut said = Vec::new();
    say_shares(&mut said, &masked(&circuit, &outputs, &pads)?, numbers);
    Some(said)
}
/// The group, its circuit, and what each seat showed of the outputs.
type Shown = (Group, Circuit, Vec<Shares<Elem<u64>>>);
fn shown(at: &mut Given<'_>) -> Option<Shown> {
    let (group, circuit) = (at.group()?, at.circuit()?);
    let seats = (0..group.len()).map(|_| Given(at.sized()?).shares(40, elem)).collect::<Option<Vec<_>>>()?;
    at.0.is_empty().then_some((group, circuit, seats))
}
fn opened(at: &mut Given<'_>) -> Option<Vec<u8>> {
    let (group, circuit, seats) = shown(at)?;
    Some(open_drawn(&circuit, &group, &seats)?.iter().flat_map(|value| value.to_le_bytes()).collect())
}
fn off(at: &mut Given<'_>) -> Option<Vec<u8>> {
    let (group, circuit, seats) = shown(at)?;
    Some(misfits(&circuit, &group, &seats)?.iter().map(|place| *place as u8).collect())
}
fn all_sized(at: &mut Given<'_>, count: usize) -> Option<Vec<Vec<u8>>> {
    (0..count).map(|_| Some(at.sized()?.to_vec())).collect()
}
fn statement(at: &mut Given<'_>) -> Option<(i32, Vec<u8>)> {
    let group = at.group()?;
    let (place, context, seed, circuit) = (at.byte()? as usize, at.key()?, at.key()?, at.circuit()?);
    let (shares, rounds) = (Given(at.sized()?).shares(40, elem)?, at.size()?);
    let lacks: Vec<bool> = at.take(group.len())?.iter().map(|b| *b != 0).collect();
    let inboxes = (0..at.size()?).map(|_| all_sized(at, group.len())).collect::<Option<Vec<_>>>()?;
    let run = Run { circuit: &circuit, place, context, seed };
    Some((0, naming::statement(&run, &group, shares, &inboxes, rounds, &lacks).ok()?.bytes()))
}
fn line(at: &mut Given<'_>) -> Option<(i32, Vec<u8>)> {
    let (group, stopper, circuit) = (at.group()?, at.byte()? as usize, at.circuit()?);
    let (said, shares) = (all_sized(at, group.len())?, at.shares(40, elem)?);
    Some(naming::line(&circuit, (group.seats(), group.drawn_by()?), stopper, &said, &shares).map_or((1, Vec::new()), |line| (0, line)))
}
fn verdict(at: &mut Given<'_>) -> Option<(i32, Vec<u8>)> {
    let (group, stopper) = (at.group()?, at.byte()? as usize);
    let said = all_sized(at, group.len())?;
    let mut lines = Vec::new();
    while !at.0.is_empty() {
        lines.push((at.byte()?, at.sized()?.to_vec()));
    }
    Some(match naming::verdict((group.seats(), group.drawn_by()?), stopper, &said, &lines) {
        Verdict::Lied(named) => (0, vec![named.one as u8, named.other as u8]),
        Verdict::Off(seat) => (1, vec![seat as u8]),
        Verdict::Lines => (2, Vec::new()),
        Verdict::Nobody => (3, Vec::new()),
    })
}
/// A call that needs no seat.
fn once(what: impl Fn(&mut Given<'_>) -> Option<(i32, Vec<u8>)>) -> i32 {
    HOST.with_borrow_mut(|h| {
        let room = core::mem::take(&mut h.room);
        h.said.clear();
        let Some((code, said)) = what(&mut Given(&room)) else { return -1 };
        h.said = said;
        code
    })
}
fn bytes(what: fn(&mut Given<'_>) -> Option<Vec<u8>>) -> i32 {
    once(|at| Some((0, what(at)?)))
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
            Any::Drawn(s) => answer(&mut h.said, s.step(inbox), numbers),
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
        let Ok(c) = Circuit::read(at.0).and_then(|circuit| chronolog_engine::cost(&circuit, &group)) else { return -1 };
        for n in [c.bytes, c.rounds, c.ahead_bytes, c.ahead_rounds, c.products] {
            h.said.extend_from_slice(&n.to_le_bytes());
        }
        0
    })
}
#[no_mangle]
pub extern "C" fn engine_deal() -> i32 {
    bytes(deal)
}
#[no_mangle]
pub extern "C" fn engine_held() -> i32 {
    bytes(holds)
}
#[no_mangle]
pub extern "C" fn engine_mask() -> i32 {
    bytes(mask)
}
#[no_mangle]
pub extern "C" fn engine_open() -> i32 {
    bytes(opened)
}
#[no_mangle]
pub extern "C" fn engine_misfits() -> i32 {
    bytes(off)
}
#[no_mangle]
pub extern "C" fn engine_statement() -> i32 {
    once(statement)
}
#[no_mangle]
pub extern "C" fn engine_line() -> i32 {
    once(line)
}
#[no_mangle]
pub extern "C" fn engine_verdict() -> i32 {
    once(verdict)
}
