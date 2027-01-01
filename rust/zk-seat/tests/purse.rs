//! What a forger may try with a purse made ready (purse.rs). Each statement is false in one way, and the same one without that is taken.
//! Run at full speed: `cargo test --profile forge --features trial --test purse`.
use p3_field::PrimeCharacteristicRing;
use rand::{RngExt, SeedableRng, rngs::StdRng};
use chronolog_zk_seat::Val;
use chronolog_zk_seat::purse::*;
use chronolog_zk_seat::sample::noise;
use chronolog_zk_seat::thin::ROWS;

const F: Form = Form { coins: 5, seats: 4, small: 1, large: 2 };
fn good(p: &Public, s: &Secret) -> bool {
    let good = broken(F, p, &table(F, p, s)).is_empty();
    if cfg!(not(debug_assertions)) { assert_eq!(verify(F, p, &prove(F, p, s)), good, "the proof says something else than the table"); }
    good
}
fn again(p: &Public, s: &Secret) -> Public { shown(s, p.coins, p.seats, p.fee, p.day) }
/// The same person with other hidden limits, and the list of seats that has them.
fn reseat(p: &mut Public, s: &Secret) { p.seats = climb(seat(s), &s.beside, s.number); }

#[test]
fn honest_purses_are_taken() {
    let (p, s) = sample(F);
    assert!(broken(F, &p, &table(F, &p, &s)).is_empty(), "rows {:?}", broken(F, &p, &table(F, &p, &s)));
    assert!(good(&p, &s));
    // the last number of the day, and a purse exactly at the limit
    let (mut p, mut s) = sample(F);
    s.j = s.daily - 1;
    s.limits[1].1 = s.purse.iter().map(|v| v.amount).sum();
    reseat(&mut p, &s);
    let q = again(&p, &s);
    assert!(good(&q, &s));
    // amounts whose limbs carry
    s.limits[1].1 = u128::MAX;
    reseat(&mut p, &s);
    s.purse[0].amount = (1 << 40) - 1; s.rest[0].amount -= (1 << 40) - 1;
    let q = again(&p, &s);
    assert!(good(&q, &s));
}

#[test]
fn false_purses() {
    let no = |what: &str, change: &dyn Fn(&mut Public, &mut Secret)| {
        let (mut p, mut s) = sample(F);
        assert!(broken(F, &p, &table(F, &p, &s)).is_empty());
        change(&mut p, &mut s);
        let q = again(&p, &s);
        assert!(!good(&q, &s), "{what}");
    };
    // money
    no("one more in the purse", &|_, s| s.purse[0].amount += 1);
    no("one less in the rest", &|_, s| s.rest[0].amount -= 1);
    no("more in the rest", &|_, s| s.rest[0].amount += 1 << 64);
    no("the rest wraps around", &|_, s| { s.purse[0].amount = 1; s.rest[0].amount = 0u128.wrapping_sub(1); });
    no("the fee isn't paid", &|_, s| s.rest[1].amount += 5);
    no("a lower fee", &|p, _| p.fee.1 -= 1);
    no("another asset as fee", &|p, _| p.fee.0 += 1);
    no("another asset in the purse", &|_, s| s.purse[3].asset += 1 << 32);
    no("the fee's asset in the purse", &|_, s| s.purse[3].asset = FEE_ASSET);
    no("the rest of the fee in the hidden asset", &|_, s| s.rest[1].asset = s.asset);
    no("a coin worth more than in the list", &|_, s| { s.coins[1].values[0].amount += 1; s.rest[0].amount += 1; });
    no("money in the empty coin", &|_, s| { s.coins[2].values[0].amount = 1; s.rest[0].amount += 1; });
    no("the empty coin said to be real", &|_, s| s.coins[2].real = true);
    no("another way to the coin", &|_, s| s.coins[1].number ^= 1);
    no("a wrong neighbour", &|_, s| s.coins[1].beside[3] = noise(1));
    no("a coin sealed for somebody else", &|_, s| s.coins[1].to = noise(2));
    no("a coin of another payment", &|_, s| s.coins[0].origin = noise(3));
    no("an older list of coins", &|p, _| p.coins = noise(4));
    // the person
    no("another person", &|_, s| s.person = noise(5));
    no("the changing secret is no longer in the seat", &|_, s| s.changing = noise(6));
    no("another lasting secret", &|_, s| s.lasting = noise(7));
    no("another seat", &|_, s| s.number ^= 2);
    no("a wrong way to the seat", &|_, s| s.beside[2] = noise(8));
    no("an older list of seats", &|p, _| p.seats = noise(9));
    // the limits
    no("a higher limit than the seat has", &|_, s| s.limits[1].1 += 1);
    no("more payments a day than the seat has", &|_, s| s.daily += 1);
    no("the limit is one below the purse", &|p, s| { s.limits[1].1 = s.purse.iter().map(|v| v.amount).sum::<u128>() - 1; reseat(p, s) });
    no("the person has no limit for this asset", &|p, s| { s.limits[1].0 = 6; reseat(p, s) });
    no("no payment is left today", &|_, s| s.j = s.daily);
    no("a number far beyond", &|_, s| s.j = u32::MAX);
    no("no payments at all", &|p, s| { s.daily = 0; s.j = 0; reseat(p, s) });
}

/// What the person shows has to be theirs: each in turn is put in place of the right one.
#[test]
fn what_is_shown_is_theirs() {
    let (p, s) = sample(F);
    let mine = own(&s.person, &s.lasting);
    let other = own(&noise(5), &s.lasting);
    let no = |what: &str, change: &dyn Fn(&mut Public)| { let mut q = p.clone(); change(&mut q); assert!(!good(&q, &s), "{what}"); };
    assert!(good(&p, &s));
    no("the rest goes to somebody else", &|q| q.rest_to = sealed(&noise(5), &s.rest_to));
    no("the way back leads to somebody else", &|q| q.back = sealed(&noise(5), &s.back));
    no("a mark of somebody else", &|q| q.marks[0] = mark(&other, &noise(1)));
    no("a mark of no coin", &|q| q.marks[2] = mark(&mine, &noise(1)));
    no("the pass of another day", &|q| q.passes[0] = seal(&pass(&mine, p.day + 7, s.j), &s.salts[0]));
    no("a pass with another number", &|q| q.passes[3] = seal(&pass(&mine, p.day + 3, s.j + 1), &s.salts[3]));
    no("somebody else's pass", &|q| q.passes[6] = seal(&pass(&other, p.day + 6, s.j), &s.salts[6]));
    no("an opener for another purse", &|q| q.open = open(&opener(&mine, &noise(3))));
    no("somebody else's opener", &|q| q.open = open(&opener(&other, &p.key)));
}

#[test]
fn what_is_shown_is_bound() {
    let (public, secret) = sample(F);
    let proof = prove(F, &public, &secret);
    assert!(verify(F, &public, &proof));
    let mut changed: Vec<(String, Public)> = vec![];
    for byte in 0..32 {
        for (i, name) in ["coins", "seats", "key", "open", "back", "rest_to", "rest", "rest of the fee", "purpose"].into_iter().enumerate() {
            let mut p = public.clone();
            let [r0, r1] = &mut p.rest;
            [&mut p.coins, &mut p.seats, &mut p.key, &mut p.open, &mut p.back, &mut p.rest_to, r0, r1, &mut p.purpose][i][byte] ^= 1;
            changed.push((format!("{name} {byte}"), p));
        }
        for i in 0..public.marks.len() { let mut p = public.clone(); p.marks[i][byte] ^= 1; changed.push((format!("mark {i} {byte}"), p)); }
        for i in 0..PURSE { let mut p = public.clone(); p.purse[i][byte] ^= 1; changed.push((format!("purse {i} {byte}"), p)); }
        for i in 0..DAYS { let mut p = public.clone(); p.passes[i][byte] ^= 1; changed.push((format!("pass {i} {byte}"), p)); }
    }
    for bit in 0..128 { let mut p = public.clone(); p.fee.1 ^= 1 << bit; changed.push((format!("fee {bit}"), p)); }
    for bit in 0..64 { let mut p = public.clone(); p.fee.0 ^= 1 << bit; changed.push((format!("fee's asset {bit}"), p)); }
    for bit in 0..32 { let mut p = public.clone(); p.day ^= 1 << bit; changed.push((format!("day {bit}"), p)); }
    let mut p = public.clone(); p.marks.swap(0, 1); changed.push(("marks swapped".into(), p));
    let mut p = public.clone(); p.purse.swap(0, 1); changed.push(("values swapped".into(), p));
    let mut p = public.clone(); p.purse.pop(); changed.push(("one value less".into(), p));
    for (what, p) in &changed { assert!(!verify(F, p, &proof), "{what}"); }
    for at in (0..proof.len()).step_by(proof.len() / 200) { let mut bad = proof.clone(); bad[at] ^= 1; assert!(!verify(F, &public, &bad), "byte {at} of the proof"); }
    assert!(!verify(F, &public, &[proof.clone(), vec![0]].concat()) && !verify(F, &public, &proof[..proof.len() - 1]));
    assert!(!verify(Form { coins: 6, seats: 3, ..F }, &public, &proof), "another form with as many steps");
    println!("{} changed statements refused", changed.len());
}
/// The circuit says nothing about two equal marks; the checker compares them.
#[test]
fn one_coin_twice() {
    let (p, mut s) = sample(F);
    s.coins[2] = s.coins[1].clone();
    s.rest[0].amount += s.coins[1].values.iter().map(|v| v.amount).sum::<u128>();
    let q = again(&p, &s);
    assert!(broken(F, &q, &table(F, &q, &s)).is_empty(), "the circuit lets it pass, so the marks have to be compared");
    assert!(!verify(F, &q, &prove(F, &q, &s)));
}

fn other_bit(x: Val) -> Option<Val> { (x == Val::ZERO || x == Val::ONE).then(|| Val::ONE - x) }
/// Every cell is needed: with one changed, the table must fail. What is accepted is listed by kind of step, row and column, to be explained one by one.
#[test]
fn every_cell_is_bound() {
    let mut r = StdRng::seed_from_u64(20261223);
    let (public, secret) = sample(F);
    let air = PurseAir::<Val>::new(F, &public);
    let mut t = table(F, &public, &secret);
    let (mut tried, mut unread, mut taken) = (0, 0, std::collections::BTreeMap::<(String, usize, &str), Vec<usize>>::new());
    let part = if cfg!(debug_assertions) { 48 } else { 1 };
    let steps: Vec<Step> = (0..F.used()).map(|i| F.step(i)).collect();
    for row in 0..ROWS * F.used() {
        for col in 0..WIDTH {
            if r.random_range(0..part) != 0 { continue }
            let cell = row * WIDTH + col;
            let old = t.values[cell];
            for new in [Some(old + Val::from_u32(r.random_range(2..1 << 30))), other_bit(old)].into_iter().flatten() {
                t.values[cell] = new;
                tried += 1;
                if broken_at(&air, &t, [row.saturating_sub(1), row].into_iter()).is_empty() {
                    let bit = other_bit(old) == Some(new);
                    if free(&steps[row / ROWS], row % ROWS, col, bit) { unread += 1; }
                    else { taken.entry((format!("{:?}", steps[row / ROWS].is), row % ROWS, if bit { "bit" } else { "any" })).or_default().push(col); }
                }
            }
            t.values[cell] = old;
        }
    }
    println!("{tried} cells changed, {unread} accepted that nobody reads, {} kinds accepted that should not be", taken.len());
    for ((is, row, how), cols) in taken.iter_mut() {
        let n = cols.len();
        cols.sort(); cols.dedup();
        println!("{is} row {row} {how}: {n} times, columns {cols:?}");
    }
    assert!(taken.is_empty());
}
/// The same with real proofs, for 60 cells.
#[test]
#[cfg(not(debug_assertions))]
fn changed_cells_make_no_proof() {
    let mut r = StdRng::seed_from_u64(7);
    let (public, secret) = sample(F);
    let good = table(F, &public, &secret);
    for _ in 0..60 {
        let (row, col) = (r.random_range(0..ROWS * F.used()), r.random_range(0..WIDTH));
        let mut t = good.clone();
        let cell = &mut t.values[row * WIDTH + col];
        let bit = other_bit(*cell);
        *cell = bit.unwrap_or(*cell + Val::ONE);
        let fine = broken(F, &public, &t).is_empty();
        assert!(!fine || free(&F.step(row / ROWS), row % ROWS, col, bit.is_some()), "row {row}, column {col}");
        assert_eq!(verify(F, &public, &prove_table(PARAMS, F, &public, t)), fine, "row {row}, column {col}");
    }
}
