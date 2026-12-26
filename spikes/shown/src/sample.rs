//! Made-up lists to measure and test with: the opened path is real, the rest of a deep list is random digests.
use crate::circuit::{Opened, Secret};
use crate::list::*;
use crate::plan::{Public, Shape};
use chronolog_tree::{hash, keys, layout};

pub fn noise(n: u64) -> [u8; 32] { hash::bytes(&keys::VALUE, &n.to_le_bytes()) }
/// A path of `depth` levels over a record, and the root it leads to.
pub fn deep(record: [u8; 64], depth: usize, private: bool, number: u64, seed: u64) -> (Opened, [u8; 32]) {
    let salt = private.then(|| noise(seed));
    let mut node = layout::record(&record);
    if let Some(s) = &salt { node = layout::blind(s, &node); }
    let beside: Vec<_> = (0..depth as u64).map(|l| noise(seed + 1 + l)).collect();
    for (l, b) in beside.iter().enumerate() {
        node = if number >> l & 1 == 1 { hash::pair(&keys::LIST_INNER, b, &node) } else { hash::pair(&keys::LIST_INNER, &node, b) };
    }
    (Opened { record, salt, beside, number }, node)
}
/// The same for a seat: `record` is its half for proofs without a name, `noise(6)` the other.
pub fn deep_seat(record: [u8; 64], depth: usize, number: u64, seed: u64) -> (Opened, [u8; 32]) {
    let both = crate::seat::record(&record, &noise(6));
    let (open, root) = deep(both, depth, false, number, seed);
    (Opened { record, ..open }, root)
}
pub const NOW: u32 = 29_800_000;
pub const DAY: u32 = 1440;

pub fn sample(kind: &str, depth: usize, private: bool) -> (Shape, Public, Secret) {
    let (held, context) = (noise(1), noise(2));
    let number = 0x5a5a_5a5a_5a5a & ((1u64 << depth) - 1);
    match kind {
        "seat" | "lasting" => {
            // the mark comes from `held`; the other secret is the one that stays, or the one that changes
            let last = kind == "lasting";
            let other = noise(7);
            let (now, stays) = if last { (&other, &held) } else { (&held, &other) };
            let (open, root) = deep_seat(seat(now, stays, 0b1001, 0b100000, NOW + 30 * DAY, NOW - DAY, NOW - 300 * DAY), depth, number, 100);
            let public = Public { root, mark: seat_mark(&held, &context, number as u32), context, cohorts: 0b1000, at: NOW, before: NOW, member: NOW - 30 * DAY, ..Default::default() };
            (if last { Shape::Lasting { depth } } else { Shape::Seat { depth } }, public, Secret { held, places: vec![open], named: noise(6), other: if last { other } else { lasting(&other) } })
        }
        "message" => {
            let h = head(noise(3), 250_00, NOW, 7, 1, 44, 55);
            let (open, root) = deep(h, depth, true, number, 200);
            let held = open.salt.unwrap();
            let public = Public { root, mark: mark(&held, &context), context, at: NOW - DAY, least: 200_00, kind: 7, to: 55, ..Default::default() };
            (Shape::Message { depth }, public, Secret { held, places: vec![open], named: [0; 32], other: [0; 32] })
        }
        "total" => {
            // small enough to be a real list: both paths have to lead to one root
            let count = (1usize << depth.min(12)) - 3;
            let mut total = 1u128 << 70;
            let records = (0..count).map(|i| { total += 1000 + i as u128; entry(noise(i as u64), 1000 + i as u128, NOW + i as u32, total, 9) }).collect();
            let list = List::new(records, private.then_some(&noise(4)));
            let (from, last) = (count / 4, count - 1);
            let least: u128 = (from..=last).map(|i| 1000 + i as u128).sum();
            let (mut a, mut z, mut root) = (list.open(from), list.open(last), list.root());
            for l in list.depth()..depth {
                let b = noise(900 + l as u64);
                root = hash::pair(&keys::LIST_INNER, &root, &b);
                a.beside.push(b);
                z.beside.push(b);
            }
            let public = Public { root, at: NOW + from as u32, least, ..Default::default() };
            (Shape::Total { depth, private }, public, Secret { held: [0; 32], places: vec![a, z], named: [0; 32], other: [0; 32] })
        }
        _ => panic!("seat, message, total or lasting"),
    }
}
