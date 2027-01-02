//! All seats of a run in one place, and what is measured. The numbers are made up and the "random" ones too: this is for clocks, not for secrets.
#[path = "../../../rust/private/engine/tests/common/mod.rs"]
pub mod common;

use chronolog_engine::rep3::Pair;
use chronolog_engine::ring::Elem;
use chronolog_engine::{open_drawn, open_three, Circuit, Gate, Group, Seat, Shares, Step};
use common::{deal_drawn, deal_three, drawn, three, Made};
use std::cell::RefCell;

pub const WORK: [&str; 7] = ["mul64", "mul32", "and", "split64", "split32", "join64", "join32"];

/// So many of one gate side by side, and all that they give is an output.
pub fn circuit(work: &str, count: u32) -> Option<(Circuit, Vec<u64>)> {
    let many = |gate: Gate| vec![gate; count as usize];
    let (x, y) = (0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210);
    Some(match work {
        "mul64" | "mul32" => {
            let k = if work == "mul64" { 64 } else { 32 };
            let outputs = (0..count).map(|i| (k, vec![2 + i])).collect();
            (Circuit { inputs: vec![k, k], gates: many(Gate::Dot { k, of: vec![(0, 1)] }), outputs }, vec![x >> (64 - k), y >> (64 - k)])
        }
        "and" => {
            let outputs = (0..count).map(|i| (1, vec![2 + i])).collect();
            (Circuit { inputs: vec![2], gates: many(Gate::Dot { k: 1, of: vec![(0, 1)] }), outputs }, vec![3])
        }
        "split64" | "split32" => {
            let k = if work == "split64" { 64u8 } else { 32 };
            let bits = u32::from(k);
            let outputs = (0..count).map(|i| (k, (0..bits).map(|b| 1 + i * bits + b).collect())).collect();
            (Circuit { inputs: vec![k], gates: many(Gate::Split { k, of: 0 }), outputs }, vec![x >> (64 - k)])
        }
        "join64" | "join32" => {
            let k = if work == "join64" { 64u8 } else { 32 };
            let (pieces, bits) = (k / 16, u32::from(k));
            let outputs = (0..count).map(|i| (k, vec![bits + i])).collect();
            let gate = Gate::Join { k, of: (0..k).map(|i| (i, u32::from(i))).collect() };
            (Circuit { inputs: vec![16; pieces as usize], gates: many(gate), outputs }, (0..pieces).map(|i| (x >> (16 * i)) & 0xffff).collect())
        }
        _ => return None,
    })
}

/// 3 with `t` = 0 are three named seats. Else `2t + 1` drawn ones.
pub fn group(t: u8) -> Option<(Group, Vec<u8>)> {
    if t == 0 {
        return Some((Group::three(), vec![1, 2, 3]));
    }
    let seats: Vec<u8> = (1..=2 * t + 1).collect();
    Some((Group::drawn(&seats, t)?, seats))
}

struct Room<P> {
    seats: Vec<Seat<P>>,
    inboxes: Vec<Vec<Vec<u8>>>,
    done: Vec<Shares<P>>,
}
impl<P> Room<P> {
    fn new(seats: Vec<Seat<P>>) -> Self {
        let n = seats.len();
        Room { seats, inboxes: vec![vec![Vec::new(); n]; n], done: Vec::new() }
    }
    /// One round of all seats, one after the other. `None` once they are done.
    fn round(&mut self) -> Option<()> {
        let n = self.seats.len();
        let inboxes = std::mem::replace(&mut self.inboxes, vec![vec![Vec::new(); n]; n]);
        for (from, (seat, inbox)) in self.seats.iter_mut().zip(inboxes).enumerate() {
            match seat.step(inbox) {
                Step::Send(out) => out.into_iter().enumerate().for_each(|(to, m)| self.inboxes[to][from] = m),
                Step::Done(shares) => self.done.push(shares),
                Step::Stopped(why) => panic!("seat {from} stopped: {why:?}"),
            }
        }
        self.done.is_empty().then_some(())
    }
}
enum Any {
    Three(Room<Pair<u64>>),
    Drawn(Room<Elem<u64>>),
}
pub struct Table {
    room: Any,
    circuit: Circuit,
    group: Group,
    wanted: Vec<u64>,
}
impl Table {
    pub fn new(circuit: Circuit, inputs: &[u64], t: u8) -> Option<Table> {
        let (group, seats) = group(t)?;
        let (mut made, wanted) = (Made(1), circuit.eval(inputs).ok()?);
        let room = if t == 0 { Any::Three(Room::new(three(&circuit, inputs, &mut made))) } else { Any::Drawn(Room::new(drawn(&circuit, &seats, t, inputs, &mut made))) };
        Some(Table { room, circuit, group, wanted })
    }
    /// Whether there are more rounds.
    pub fn round(&mut self) -> bool {
        match &mut self.room {
            Any::Three(r) => r.round().is_some(),
            Any::Drawn(r) => r.round().is_some(),
        }
    }
    /// Whether what the seats hold at the end is what the circuit gives.
    pub fn right(&self) -> bool {
        let got = match &self.room {
            Any::Three(r) => <&[_; 3]>::try_from(&r.done[..]).ok().and_then(|s| open_three(&self.circuit, s)),
            Any::Drawn(r) => open_drawn(&self.circuit, &self.group, &r.done),
        };
        got.as_ref() == Some(&self.wanted)
    }
}

/// What each seat starts with, for seats in threads of their own.
pub enum Dealt {
    Three(Vec<Shares<Pair<u64>>>),
    Drawn(Vec<Shares<Elem<u64>>>),
}
pub fn dealt(circuit: &Circuit, inputs: &[u64], t: u8) -> Option<Dealt> {
    let (_, seats) = group(t)?;
    let m = &mut Made(2);
    Some(if t == 0 { Dealt::Three(deal_three(circuit, inputs, m).into()) } else { Dealt::Drawn(deal_drawn(circuit, &seats, t, inputs, m)) })
}

// ---- For browsers.ts ----

thread_local! {
    static TABLE: RefCell<Option<Table>> = const { RefCell::new(None) };
}
/// `work` is a place in `WORK`. Gives how many rounds come before the first input is used, or -1.
#[no_mangle]
pub extern "C" fn bench_new(work: u32, count: u32, t: u32) -> i32 {
    let made = || {
        let (circuit, inputs) = circuit(WORK.get(work as usize)?, count)?;
        let t = u8::try_from(t).ok()?;
        let ahead = chronolog_engine::cost(&circuit, &group(t)?.0).ok()?.ahead_rounds;
        Some((Table::new(circuit, &inputs, t)?, ahead))
    };
    match made() {
        Some((table, ahead)) => {
            TABLE.with_borrow_mut(|t| *t = Some(table));
            ahead as i32
        }
        None => -1,
    }
}
/// 1 if there are more rounds, 0 at the end if everything is right, -1 if it isn't.
#[no_mangle]
pub extern "C" fn bench_round() -> i32 {
    TABLE.with_borrow_mut(|t| match t {
        Some(table) => {
            if table.round() {
                1
            } else if table.right() {
                0
            } else {
                -1
            }
        }
        None => -1,
    })
}
