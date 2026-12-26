//! Records in lists of the state tree, as an honest member holds them. Slow and plain; checked against the tree crate in `tests/format.rs`.
use crate::circuit::Opened;
use chronolog_tree::{hash, keys, layout};

/// What stands for a person's secret that changes when a device is removed.
pub fn changing(secret: &[u8; 32]) -> [u8; 32] { hash::bytes(&crate::seat::CHANGING, secret) }
/// What stands for a person's secret that never changes, so that whoever is shown one half of a commitment learns nothing of the other.
pub fn lasting(secret: &[u8; 32]) -> [u8; 32] { hash::bytes(&crate::seat::LASTING, secret) }
/// Of both secrets of a person: the one that changes when a device is removed, and the one that stays.
/// Matches `memberCommitment(memberChanging(secret), memberLasting(stays))` in `@chronolog/crypto`.
pub fn commitment(secret: &[u8; 32], stays: &[u8; 32]) -> [u8; 32] { hash::pair(&keys::COMMITMENT, &changing(secret), &lasting(stays)) }
/// Plain mark (used by `Shape::Message`).
pub fn mark(secret: &[u8; 32], context: &[u8; 32]) -> [u8; 32] { hash::pair(&keys::TAG, secret, context) }
/// Seat-bound mark matching `memberTag(secret, context, seat)` in `@chronolog/crypto`: embeds `seat` (u32 LE) in the last 4 bytes of `context`.
pub fn seat_mark(secret: &[u8; 32], context: &[u8; 32], seat: u32) -> [u8; 32] {
    let mut place = *context;
    place[28..32].copy_from_slice(&seat.to_le_bytes());
    hash::pair(&keys::TAG, secret, &place)
}

fn record(first: [u8; 32], rest: [&[u8]; 5]) -> [u8; 64] {
    let mut out = [0; 64];
    out[..32].copy_from_slice(&first);
    let rest = rest.concat();
    out[32..32 + rest.len()].copy_from_slice(&rest);
    out
}
fn u96(x: u128) -> [u8; 12] { x.to_le_bytes()[..12].try_into().unwrap() }

/// An emptied seat keeps its commitment and nothing else.
pub fn emptied(secret: &[u8; 32], stays: &[u8; 32]) -> [u8; 64] { seat(secret, stays, 0, 0, 0, 0, 0) }
/// Times are minutes. `cohorts` have no end; `timed` ones end at `until`.
pub fn seat(secret: &[u8; 32], stays: &[u8; 32], cohorts: u64, timed: u64, until: u32, since: u32, member: u32) -> [u8; 64] {
    let last = [since.to_le_bytes(), member.to_le_bytes()].concat();
    record(commitment(secret, stays), [&cohorts.to_le_bytes(), &timed.to_le_bytes(), &until.to_le_bytes(), &last, &[]])
}
pub fn head(body: [u8; 32], amount: u128, minute: u32, kind: u32, asset: u32, from: u32, to: u32) -> [u8; 64] {
    let ends = [from.to_le_bytes(), to.to_le_bytes()].concat();
    record(body, [&u96(amount), &minute.to_le_bytes(), &kind.to_le_bytes(), &asset.to_le_bytes(), &ends])
}
pub fn entry(what: [u8; 32], amount: u128, minute: u32, total: u128, other: u32) -> [u8; 64] {
    record(what, [&u96(amount), &minute.to_le_bytes(), &u96(total), &other.to_le_bytes(), &[]])
}

/// A list with all its rows of digests. `inside`: the key of the list's place in a private state.
pub struct List { records: Vec<[u8; 64]>, salts: Option<Vec<[u8; 32]>>, rows: Vec<Vec<[u8; 32]>> }
impl List {
    pub fn new(records: Vec<[u8; 64]>, inside: Option<&[u8; 32]>) -> Self {
        let digests: Vec<_> = records.iter().map(layout::record).collect();
        let salts: Option<Vec<_>> = inside.map(|i| digests.iter().enumerate()
            .map(|(n, d)| layout::salt(&layout::secret(i, &layout::At::Item(n as u64)), d)).collect());
        let mut row = match &salts { None => digests, Some(s) => s.iter().zip(&digests).map(|(s, d)| layout::blind(s, d)).collect() };
        let empties = layout::empties(layout::depth(records.len() as u64));
        let mut rows = vec![];
        for empty in &empties[..layout::depth(records.len() as u64) as usize] {
            let next = hash::level(&keys::LIST_INNER, &row, empty);
            rows.push(row);
            row = next;
        }
        rows.push(row);
        Self { records, salts, rows }
    }
    pub fn depth(&self) -> usize { self.rows.len() - 1 }
    /// The root below the list's `top` node, which is shown in the open with the count.
    pub fn root(&self) -> [u8; 32] { self.rows.last().unwrap()[0] }
    pub fn digest(&self) -> [u8; 32] { layout::top(&self.root(), layout::Kind::List, self.records.len() as u64) }
    pub fn open(&self, number: usize) -> Opened {
        let empties = layout::empties(self.depth() as u32);
        let beside = (0..self.depth()).map(|l| *self.rows[l].get((number >> l) ^ 1).unwrap_or(&empties[l])).collect();
        Opened { record: self.records[number], salt: self.salts.as_ref().map(|s| s[number]), beside, number: number as u64 }
    }
}
