//! Labelled keys (docs/HOMOMORPHIC.md §6).

use chronolog_he::ceremony::{day_path, label_seed, leaf_place, window_lid, windows_per_day, PartProof, DAY_MS};
use chronolog_he::codec::{LkemCt, Record};
use chronolog_he::committee::Committee;
use chronolog_he::lkem::*;
use chronolog_he::params::Set;
use chronolog_he::ring::{pack, Poly};
use chronolog_he::HeError;

const LID: [u8; 32] = [4; 32];

fn seeds(count: u32) -> Vec<[u8; 32]> {
    (0..count).map(|r| label_seed(&[r as u8; 32], &[(r >> 8) as u8; 32])).collect()
}

#[test]
fn parts_add_up_and_what_is_sealed_opens() {
    for (n, f) in [(4, 1), (7, 2), (13, 4)] {
        let c = Committee::new(n, f).unwrap();
        let seeds = seeds(c.subsets());
        let (sk, pk) = lk_secret(&LID, &seeds);
        let parts: Vec<Poly> = seeds.iter().map(|s| lk_part(&LID, s)).collect();
        assert_eq!(lk_public(&LID, &parts), pk);
        assert_eq!(LkPublic::from_bytes(&LID, &pack(&pk.b)).unwrap(), pk);

        for i in 0..20u8 {
            let m = [i.wrapping_mul(37); 32];
            let (ct, key) = lk_encaps(&pk, &m);
            assert_eq!((ct.c1.len(), ct.c0.len()), (3328, 832));
            assert_eq!(lk_encaps(&pk, &m), (ct.clone(), key));
            assert_eq!(lk_decaps(&sk, &pk, &ct), Some(key));
            assert_eq!(LkemCt::decode(&ct.encode()).unwrap(), ct);
        }
    }
}

#[test]
fn what_was_changed_does_not_open() {
    let (sk, pk) = lk_secret(&LID, &seeds(21));
    let (ct, _) = lk_encaps(&pk, &[0xa5; 32]);
    for at in [0, 1, 1000, 3327] {
        let mut bad = ct.clone();
        bad.c1[at] ^= 1;
        assert_eq!(lk_decaps(&sk, &pk, &bad), None);
    }
    // A change too small to change the message
    for at in [0, 831] {
        let mut bad = ct.clone();
        bad.c0[at] ^= 1;
        assert_eq!(lk_decaps(&sk, &pk, &bad), None);
    }
    let mut short = ct.clone();
    short.c0.pop();
    assert_eq!(lk_decaps(&sk, &pk, &short), None);
    let mut over = ct.clone();
    over.c0.fill(0xff);
    assert_eq!(lk_decaps(&sk, &pk, &over), None);
    assert!(LkemCt::decode(&over.encode()).is_err());

    let (other_sk, other_pk) = lk_secret(&[5; 32], &seeds(21));
    assert_eq!(lk_decaps(&other_sk, &other_pk, &ct), None);
    let mut moved = ct.clone();
    moved.lid = [5; 32];
    assert_eq!(lk_decaps(&other_sk, &other_pk, &moved), None);
    assert_eq!(lk_decaps(&sk, &pk, &moved), None);
    // One subset's seed short of the secret
    let (less, _) = lk_secret(&LID, &seeds(20));
    assert_eq!(lk_decaps(&less, &pk, &ct), None);
}

#[test]
fn a_digest_names_its_rank() {
    let part = lk_part(&LID, &[1; 32]);
    assert_eq!((part.set, part.level, part.ntt), (Set::L10, 1, true));
    assert_ne!(lk_part_digest(0, &part), lk_part_digest(1, &part));
}

/// From seeds to roots, from roots to a window's key, and from the revealed seeds to what was sealed, with one seat of four away.
#[test]
fn a_window_from_roots_to_opening() {
    let (c, eid, domain, day, window_ms) = (Committee::new(4, 1).unwrap(), [1; 32], [2; 32], 9, (DAY_MS / 3) as u32);
    let per_day = windows_per_day(window_ms).unwrap();
    let seed_a = |r: u32| [r as u8; 32];
    let leaves: Vec<_> = (0..4).map(|seat| {
        let seeds: Vec<_> = c.ranks_of(seat).into_iter().map(|r| (r, seed_a(r))).collect();
        day_leaves(&eid, &domain, window_ms, day, &seeds).unwrap()
    }).collect();
    assert!(day_leaves(&eid, &domain, 7, day, &[(0, seed_a(0))]).is_err());
    for window in 0..per_day {
        let lid = window_lid(&eid, &domain, window_ms, day, window);
        let seeds: Vec<_> = (0..4).map(|r| label_seed(&seed_a(r), &lid)).collect();
        let parts: Vec<(Vec<u8>, Vec<PartProof>)> = (0..4).map(|r| {
            let proofs = c.members(r).into_iter().filter(|s| *s != 3).map(|seat| {
                let (at, _) = leaf_place(&c, seat, r, window, per_day).unwrap();
                let (root, path) = day_path(&leaves[seat as usize], at as usize);
                PartProof { seat, root, path }
            }).collect();
            (pack(&lk_part(&lid, &seeds[r as usize])), proofs)
        }).collect();
        let pk = window_public(&c, &eid, &domain, window_ms, day, window, &parts).unwrap();
        let (sk, same) = lk_secret(&lid, &seeds);
        assert_eq!(pk, same);
        let (ct, key) = lk_encaps(&pk, &[3; 32]);
        assert_eq!(lk_decaps(&sk, &pk, &ct), Some(key));

        let refused = |parts: &[(Vec<u8>, Vec<PartProof>)]| {
            assert_eq!(window_public(&c, &eid, &domain, window_ms, day, window, parts), Err(HeError::Committee));
        };
        refused(&parts[..3]);
        // A part chosen after the others, which only its maker stands behind
        let mut rogue = parts.clone();
        rogue[3].0 = pack(&lk_part(&lid, &[9; 32]));
        refused(&rogue);
        let mut few = parts.clone();
        few[0].1.truncate(1);
        refused(&few);
    }
}

#[test]
fn a_seed_goes_on_to_the_next_epoch() {
    let (old, next) = ([6; 32], [7; 32]);
    let (sk, pk) = lk_secret(&next, &seeds(4));
    let sealed = lk_reseal(&[1; 32], &old, &pk);
    assert_eq!(sealed, lk_reseal(&[1; 32], &old, &pk));
    assert_eq!(lk_reseal_open(&sk, &pk, &sealed), Some(label_seed(&[1; 32], &old)));
    assert_ne!(reseal_digest(0, &sealed), reseal_digest(1, &sealed));
    let mut bad = sealed.clone();
    bad[200] ^= 1;
    assert_eq!(lk_reseal_open(&sk, &pk, &bad), None);
    assert_eq!(lk_reseal_open(&sk, &pk, &sealed[1..]), None);
    assert_eq!(lk_reseal_open(&sk, &pk, &[]), None);
}
