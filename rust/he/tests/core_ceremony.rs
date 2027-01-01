//! Boxes, names and roots (docs/HOMOMORPHIC.md §5.3, §6.3).

use chronolog_he::ceremony::*;
use chronolog_he::codec::{Condition, LabelRequest, Record, Scope};
use chronolog_he::committee::Committee;
use chronolog_he::hash::{h, prf};
use chronolog_he::params::Set;
use chronolog_he::records::KeyRequest;
use chronolog_he::HeError;

const EID: [u8; 32] = [9; 32];

#[test]
fn a_box_opens_for_its_seat_and_with_its_coins() {
    let (dk, other) = ([5; 64], [6; 64]);
    let ek = ek_from_seed(&dk);
    assert!(ek_valid(&ek));
    for count in [1, 2, 37] {
        let seeds: Vec<[u8; 32]> = (0..count as u8).map(|i| [i + 1; 32]).collect();
        let coins = [count as u8; 32];
        let bx = box_seal(&EID, 1, 2, &ek, &coins, &seeds).unwrap();
        assert_eq!(bx.len(), 1120 + 32 * count);
        assert_eq!(box_count(bx.len()), Some(count));
        assert_eq!(box_open(&EID, 1, 2, &dk, &bx, count).unwrap(), seeds);
        assert_eq!(box_open_with_coins(&EID, 1, 2, &ek, &coins, &bx, count).unwrap(), seeds);

        let no = Err(HeError::Box);
        assert_eq!(box_open(&EID, 1, 2, &other, &bx, count), no);
        assert_eq!(box_open(&EID, 2, 1, &dk, &bx, count), no);
        assert_eq!(box_open(&EID, 1, 3, &dk, &bx, count), no);
        assert_eq!(box_open(&[8; 32], 1, 2, &dk, &bx, count), no);
        assert_eq!(box_open(&EID, 1, 2, &dk, &bx, count + 1), no);
        assert_eq!(box_open(&EID, 1, 2, &dk, &bx[1..], count), no);
        assert_eq!(box_open_with_coins(&EID, 1, 2, &ek, &[0; 32], &bx, count), no);
        assert_eq!(box_open_with_coins(&EID, 1, 2, &ek_from_seed(&other), &coins, &bx, count), no);
        for at in [0, 1087, 1088, bx.len() - 33, bx.len() - 32, bx.len() - 1] {
            let mut bad = bx.clone();
            bad[at] ^= 1;
            assert_eq!(box_open(&EID, 1, 2, &dk, &bad, count), no);
            assert_eq!(box_open_with_coins(&EID, 1, 2, &ek, &coins, &bad, count), no);
        }
    }
    let mut ek = ek;
    // 3329, then 3328, as the first number of 12 bits
    (ek[0], ek[1]) = (0x01, ek[1] & 0xf0 | 0x0d);
    assert!(!ek_valid(&ek));
    assert_eq!(box_seal(&EID, 1, 2, &ek, &[0; 32], &[[1; 32]]), Err(HeError::Box));
    assert_eq!(box_open_with_coins(&EID, 1, 2, &ek, &[0; 32], &[0; 1152], 1), Err(HeError::Box));
    ek[0] = 0;
    assert!(ek_valid(&ek));
    for seeds in [vec![], vec![[1; 32]; 716]] {
        assert_eq!(box_seal(&EID, 1, 2, &ek, &[0; 32], &seeds), Err(HeError::Box));
    }
    assert_eq!([0, 1119, 1120, 1121, 1120 + 32 * 716].map(box_count), [None; 5]);
}

#[test]
fn a_day_has_its_windows() {
    assert_eq!(windows_per_day(600_000), Ok(144));
    assert_eq!(window_of(2 * DAY_MS + 600_000, 600_000), Ok((2, 1)));
    assert_eq!(window_of(2 * DAY_MS - 1, 600_000), Ok((1, 143)));
    assert_eq!(window_of(u64::MAX, DAY_MS as u32).unwrap().1, 0);
    for bad in [0, 7, DAY_MS as u32 + 1] {
        assert!(window_of(0, bad).is_err(), "{bad}");
    }
    // Another length, day, window, domain or epoch: another label
    let lid = window_lid(&EID, &[2; 32], 600_000, 9, 3);
    assert_eq!(lid, h("lid-win", &[&EID[..], &[2; 32], &600_000u32.to_le_bytes(), &9u64.to_le_bytes(), &3u32.to_le_bytes()].concat()));
    for other in [
        window_lid(&EID, &[2; 32], 300_000, 9, 3),
        window_lid(&EID, &[2; 32], 600_000, 8, 3),
        window_lid(&EID, &[2; 32], 600_000, 9, 2),
        window_lid(&EID, &[3; 32], 600_000, 9, 3),
        window_lid(&[8; 32], &[2; 32], 600_000, 9, 3),
    ] {
        assert_ne!(other, lid);
    }
}

#[test]
fn a_tree_is_what_the_text_says() {
    let (a, b, c) = (window_leaf(0, 0, b"a"), window_leaf(0, 1, b"b"), window_leaf(1, 0, b"c"));
    let pair = |x: [u8; 32], y: [u8; 32]| h("merkle", &[x, y].concat());
    assert_eq!(day_root(&[a, b, c]), pair(pair(a, b), pair(c, [0; 32])));
    assert_eq!(day_path(&[a, b, c], 2), (day_root(&[a, b, c]), vec![[0; 32], pair(a, b)]));
    assert_eq!(day_root(&[a]), a);
    assert_eq!(window_leaf(3, 258, b"a"), h("win-leaf", &[&[3u8, 0, 2, 1, 0, 0][..], &h("win-part", b"a")].concat()));
}

#[test]
fn a_part_counts_with_one_more_than_f_members() {
    let c = Committee::new(4, 1).unwrap();
    for per_day in [1, 2, 3, 8] {
        let part = |r: u32, w: u32| vec![r as u8, w as u8];
        let proofs = |r: u32, w: u32| -> Vec<PartProof> {
            c.members(r).into_iter().map(|seat| {
                let leaves: Vec<_> = c.ranks_of(seat).into_iter().flat_map(|r| (0..per_day).map(move |w| window_leaf(r, w, &part(r, w)))).collect();
                let (at, count) = leaf_place(&c, seat, r, w, per_day).unwrap();
                assert_eq!(count, leaves.len() as u64);
                let (root, path) = day_path(&leaves, at as usize);
                PartProof { seat, root, path }
            }).collect()
        };
        for r in 0..c.subsets() {
            for w in 0..per_day {
                let all = proofs(r, w);
                assert!(all.iter().all(|p| part_proved(&c, r, w, per_day, &part(r, w), p)));
                assert!(part_counts(&c, r, w, per_day, &part(r, w), &all[..2]));
                // One member, however often it is named
                assert!(!part_counts(&c, r, w, per_day, &part(r, w), &[all[0].clone(), all[0].clone()]));
                // Another part, window, or subset; a seat that is not in the subset; a path cut short
                assert!(!part_counts(&c, r, w, per_day, &part(r, w + 1), &all));
                assert!(!part_counts(&c, r, w + 1, per_day, &part(r, w), &all));
                assert!(!part_counts(&c, (r + 1) % 4, w, per_day, &part(r, w), &all));
                let out = (0..4).find(|s| !c.is_member(r, *s)).unwrap();
                assert!(!part_proved(&c, r, w, per_day, &part(r, w), &PartProof { seat: out, ..all[0].clone() }));
                let mut short = all[0].clone();
                short.path.pop();
                assert!(!part_proved(&c, r, w, per_day, &part(r, w), &short));
            }
        }
    }
}

#[test]
fn names_follow_the_text() {
    let (log, roster) = ([1; 32], [2; 32]);
    assert_eq!(eid(&log, 3, &roster), h("eid", &[&log[..], &3u64.to_le_bytes(), &roster].concat()));
    assert_eq!(domain_id(&log, "team/he"), h("domain", &[&log[..], b"team/he"].concat()));
    assert_ne!(eid(&domain_id(&log, "he"), 3, &roster), eid(&domain_id(&log, "team/he"), 3, &roster));
    assert_eq!(seed_commit(&log, 714, &roster), h("seed-commit", &[&log[..], &[0xca, 2], &roster].concat()));
    assert_eq!(key_seed(&log, &roster), prf(&log, "key", &roster));
    assert_eq!(label_seed(&log, &roster), prf(&log, "label", &roster));
    assert_eq!(box_digest(b"ab"), h("box", b"ab"));
    assert_eq!(opened_digest(&[log, roster]), h("seeds", &[log, roster].concat()));

    // All that something was asked for with is in its id
    let scope = Scope { domain: log, topic: "t".into(), program: roster };
    let label = LabelRequest { eid: EID, scope: scope.clone(), label: vec![1], cond: Condition::Final { domain: log, at: 5 } };
    assert_eq!(label.lid(), h("lid", &label.encode()));
    assert_ne!(label.lid(), LabelRequest { cond: Condition::Final { domain: log, at: 6 }, ..label.clone() }.lid());
    let key = KeyRequest { eid: EID, set: Set::B12, scope, nonce: log, dmax: 16, jobs: 1, life: 1, min_contributions: 1 };
    assert_eq!(key.kid(), h("kid", &key.encode()));
    assert!([KeyRequest { dmax: 15, ..key.clone() }, KeyRequest { set: Set::B13, ..key.clone() }, KeyRequest { eid: log, ..key.clone() }].iter().all(|k| k.kid() != key.kid()));
}
