//! What JavaScript calls: a statement as bytes in, a proof or a yes out. All numbers little-endian.
//! statement: kind (0 seat, 1 message, 2 total, 3 seat with a lasting mark) | depth | private (a seat: 0) | root 32 | mark 32 | context 32 | cohorts 8 | at 4 | before 4 | member 4 | least 12 | kind 4 | to 4 | purpose 32
//! to prove:  statement | held 32 | for each place: record 64 | number 8 | salt 32 if private | beside 32 × depth
//!            for a seat then: digest of its half shown by name 32 | the other half of its commitment 32 (`Secret::other`)
//! to check:  statement | proof
use crate::circuit::{Opened, Secret};
use crate::plan::{Public, Shape};
use std::cell::RefCell;

pub const STATEMENT: usize = 3 + 96 + 8 + 12 + 12 + 8 + 32;
struct In<'a>(&'a [u8]);
impl In<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (a, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*a)
    }
    fn u32(&mut self) -> Option<u32> { self.take().map(u32::from_le_bytes) }
}
fn statement(i: &mut In) -> Option<(Shape, Public)> {
    let [kind, depth, private] = i.take()?;
    let depth = depth as usize;
    let shape = match (kind, private) {
        (0, 0) => Shape::Seat { depth },
        (3, 0) => Shape::Lasting { depth },
        (1, 1) => Shape::Message { depth },
        (2, 0 | 1) => Shape::Total { depth, private: private == 1 },
        _ => return None,
    };
    let public = Public {
        root: i.take()?, mark: i.take()?, context: i.take()?, cohorts: i.take().map(u64::from_le_bytes)?, at: i.u32()?, before: i.u32()?, member: i.u32()?,
        least: { let mut b = [0; 16]; b[..12].copy_from_slice(&i.take::<12>()?); u128::from_le_bytes(b) },
        kind: i.u32()?, to: i.u32()?, purpose: i.take()?,
    };
    public.fits(shape).then_some((shape, public))
}
pub fn prove(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut i = In(bytes);
    let (shape, public) = statement(&mut i)?;
    let held = i.take()?;
    let mut places = vec![];
    for _ in 0..if matches!(shape, Shape::Total { .. }) { 2 } else { 1 } {
        let (record, number) = (i.take()?, i.take().map(u64::from_le_bytes)?);
        let salt = if shape.private() { Some(i.take()?) } else { None };
        places.push(Opened { record, number, salt, beside: (0..shape.depth()).map(|_| i.take()).collect::<Option<_>>()? });
    }
    let (named, other) = if shape.seat() { (i.take()?, i.take()?) } else { ([0; 32], [0; 32]) };
    i.0.is_empty().then(|| crate::prove(shape, &public, &Secret { held, places, named, other }))
}
pub fn check(bytes: &[u8]) -> bool {
    let mut i = In(bytes);
    statement(&mut i).is_some_and(|(shape, public)| crate::verify(shape, &public, i.0))
}

thread_local!(static BUFFER: RefCell<Vec<u8>> = const { RefCell::new(vec![]) });
/// Room for `size` bytes of input, or where the last output is.
#[unsafe(no_mangle)]
pub extern "C" fn shown_room(size: usize) -> *mut u8 { BUFFER.with_borrow_mut(|b| { b.resize(size, 0); b.as_mut_ptr() }) }
#[unsafe(no_mangle)]
pub extern "C" fn shown_at() -> *const u8 { BUFFER.with_borrow(|b| b.as_ptr()) }
/// Replaces the input by a proof and gives its length; 0 if the input is malformed.
#[unsafe(no_mangle)]
pub extern "C" fn shown_prove() -> usize {
    let input = BUFFER.take();
    let proof = prove(&input).unwrap_or_default();
    let size = proof.len();
    BUFFER.set(proof);
    size
}
#[unsafe(no_mangle)]
pub extern "C" fn shown_check() -> u32 { check(&BUFFER.take()) as u32 }
/// Milliseconds to write `count` seats anew (seat.rs).
#[unsafe(no_mangle)]
pub extern "C" fn shown_bulk(count: u32, what: u32) -> f64 { crate::seat::bulk(count, what) }
/// The measuring samples: writes what `shown_prove` takes. `kind` as above.
#[unsafe(no_mangle)]
pub extern "C" fn shown_sample(kind: u32, depth: usize, private: u32) -> usize {
    let (shape, p, s) = crate::sample::sample(["seat", "message", "total", "lasting"][kind as usize], depth, private == 1);
    let mut b = vec![kind as u8, depth as u8, shape.private() as u8];
    for d in [p.root, p.mark, p.context] { b.extend(d); }
    b.extend(p.cohorts.to_le_bytes());
    for n in [p.at, p.before, p.member] { b.extend(n.to_le_bytes()); }
    b.extend(&p.least.to_le_bytes()[..12]);
    for n in [p.kind, p.to] { b.extend(n.to_le_bytes()); }
    b.extend(p.purpose);
    b.extend(s.held);
    for o in s.places {
        b.extend(o.record);
        b.extend(o.number.to_le_bytes());
        b.extend(o.salt.iter().flatten());
        b.extend(o.beside.iter().flatten());
    }
    if shape.seat() { b.extend(s.named); b.extend(s.other); }
    let size = b.len();
    BUFFER.set(b);
    size
}

thread_local!(static PURSE: RefCell<Option<(crate::purse::Form, crate::purse::Public, Vec<u8>)>> = const { RefCell::new(None) });
/// Makes a made-up purse ready (purse.rs) and gives the proof's length.
#[unsafe(no_mangle)]
pub extern "C" fn purse_prove(coins: usize, seats: usize, small: usize, large: usize) -> usize {
    let form = crate::purse::Form { coins, seats, small, large };
    let (public, secret) = crate::purse::sample(form);
    let proof = crate::purse::prove(form, &public, &secret);
    let size = proof.len();
    PURSE.set(Some((form, public, proof)));
    size
}
/// Checks the last one: 1 if it holds, else 0.
#[unsafe(no_mangle)]
pub extern "C" fn purse_check() -> u32 {
    PURSE.with_borrow(|c| { let (form, public, proof) = c.as_ref().unwrap(); crate::purse::verify(*form, public, proof) as u32 })
}
