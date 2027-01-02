//! Made-up lists and padded maps to measure and test with: the opened path is real, the rest is random digests.
use crate::circuit::{MapOpened, MapSecret, Opened, Secret};
use crate::list::*;
use crate::plan::{Public, ROW_MAP_DEPTH, Shape, head_place};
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

/// Encode a 17-byte canonical CBOR balance `[0x50, bal_u96_le(12B), 0, 0, 0, 0]`.
pub fn balance_cbor17(amount: u128) -> [u8; 17] {
    let mut out = [0u8; 17];
    out[0] = 0x50;
    out[1..13].copy_from_slice(&amount.to_le_bytes()[..12]);
    out
}

/// Compute a synthetic padded map path of `real_depth` real `MAP_INNER` levels padded to `max_depth`.
pub fn deep_map(leaf_digest: [u8; 32], real_depth: usize, max_depth: usize, dirs: u64, seed: u64) -> (Vec<[u8; 32]>, [u8; 32]) {
    let mut node = leaf_digest;
    let mut beside = vec![[0u8; 32]; max_depth];
    for l in 0..real_depth {
        let sib = noise(seed + l as u64);
        beside[l] = sib;
        node = if (dirs >> l) & 1 == 1 {
            hash::pair(&keys::MAP_INNER, &sib, &node)
        } else {
            hash::pair(&keys::MAP_INNER, &node, &sib)
        };
    }
    (beside, node)
}

pub const NOW: u32 = 29_800_000;
pub const DAY: u32 = 1440;

pub fn sample(kind: &str, depth: usize, private: bool) -> (Shape, Public, Secret) {
    let (held, context) = (noise(1), noise(2));
    let number = 0x5a5a_5a5a_5a5a & ((1u64 << depth.min(48)) - 1);
    match kind {
        "seat" | "lasting" => {
            // the mark comes from `held`; the other secret is the one that stays, or the one that changes
            let last = kind == "lasting";
            let other = noise(7);
            let (now, stays) = if last { (&other, &held) } else { (&held, &other) };
            let (open, root) = deep_seat(seat(now, stays, 0b1001, 0b100000, NOW + 30 * DAY, NOW - DAY, NOW - 300 * DAY), depth, number, 100);
            let public = Public { root, mark: seat_mark(&held, &context, number as u32), context, cohorts: 0b1000, forbidden: 0b10000, at: NOW, before: NOW, member: NOW - 30 * DAY, ..Default::default() };
            (if last { Shape::Lasting { depth } } else { Shape::Seat { depth } }, public, Secret { held, places: vec![open], named: noise(6), other: if last { other } else { lasting(&other) }, map: MapSecret::default() })
        }
        "message" => {
            let h = head(noise(3), 250_00, NOW, 7, 1, 44, 55);
            let (open, root) = deep(h, depth, true, number, 200);
            let held = open.salt.unwrap();
            let public = Public { root, mark: mark(&held, &context), context, at: NOW - DAY, least: 200_00, kind: 7, to: 55, ..Default::default() };
            (Shape::Message { depth }, public, Secret { held, places: vec![open], named: [0; 32], other: [0; 32], map: MapSecret::default() })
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
            (Shape::Total { depth, private }, public, Secret { held: [0; 32], places: vec![a, z], named: [0; 32], other: [0; 32], map: MapSecret::default() })
        }
        "map_message" => {
            let h = head(noise(3), 250_00, NOW, 7, 1, 44, 55);
            let head_salt = noise(201);
            let row_salt = noise(202);
            let head_blind = layout::blind(&head_salt, &layout::record(&h));
            let head_leaf = hash::pair(&keys::MAP_LEAF, &head_place(), &head_blind);
            let row_real_depth = 2usize.min(ROW_MAP_DEPTH);
            let row_dirs = 0b01u64;
            let (row_beside, row_inner_root) = deep_map(head_leaf, row_real_depth, ROW_MAP_DEPTH, row_dirs, 300);
            let row_count = 6u8;
            let row_top = layout::top(&row_inner_root, layout::Kind::Map, row_count as u64);
            let row_blind = layout::blind(&row_salt, &row_top);
            let id_place = noise(203);
            let row_leaf = hash::pair(&keys::MAP_LEAF, &id_place, &row_blind);
            let out_real_depth = (depth / 2).min(depth);
            let out_dirs = 0x5a5au64 & ((1u64 << out_real_depth) - 1);
            let (out_beside, root) = deep_map(row_leaf, out_real_depth, depth, out_dirs, 400);
            let public = Public { root, mark: mark(&row_salt, &context), context, at: NOW - DAY, least: 200_00, kind: 7, to: 55, ..Default::default() };
            let secret = Secret {
                held: row_salt,
                places: vec![Opened { record: h, salt: Some(head_salt), beside: vec![], number: 0 }],
                named: [0; 32],
                other: [0; 32],
                map: MapSecret {
                    row_count,
                    row_real_depth,
                    row_dirs,
                    row_beside,
                    head_salt,
                    outer: Some(MapOpened { place: id_place, salt: row_salt, real_depth: out_real_depth, dirs: out_dirs, beside: out_beside }),
                    balance_cbor17: [0; 17],
                },
            };
            (Shape::MapMessage { depth }, public, secret)
        }
        "balance" => {
            let bal_bytes = balance_cbor17(125_000);
            let val_salt = noise(501);
            let key_place = noise(502);
            let val_blind = layout::blind(&val_salt, &layout::value(&bal_bytes));
            let leaf = hash::pair(&keys::MAP_LEAF, &key_place, &val_blind);
            let real_depth = (depth / 2).min(depth);
            let dirs = 0x3c3cu64 & ((1u64 << real_depth) - 1);
            let (beside, root) = deep_map(leaf, real_depth, depth, dirs, 600);
            let public = Public { root, least: 100_000, ..Default::default() };
            let secret = Secret {
                held: [0; 32],
                places: vec![],
                named: [0; 32],
                other: [0; 32],
                map: MapSecret {
                    outer: Some(MapOpened { place: key_place, salt: val_salt, real_depth, dirs, beside }),
                    balance_cbor17: bal_bytes,
                    ..Default::default()
                },
            };
            (Shape::Balance { depth }, public, secret)
        }
        _ => panic!("seat, message, total, lasting, map_message or balance"),
    }
}
