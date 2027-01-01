//! What a forger may try. Each statement is false in one way; the prover fills the table as well as it can, and the checker must refuse.
//! `mutations` changes single cells of a good table. Run at full speed: `cargo test --profile forge --features trial`.
use p3_field::PrimeCharacteristicRing;
use rand::{RngExt, SeedableRng, rngs::StdRng};
use chronolog_zk_seat::list::*;
use chronolog_zk_seat::plan::*;
use chronolog_zk_seat::sample::{DAY, NOW, deep, deep_seat, noise, sample};
use chronolog_zk_seat::*;

const D: usize = 6;
/// The table asked directly; in release also by a proof, and both have to agree.
fn good(shape: Shape, public: &Public, secret: &Secret) -> bool {
    let (table, ..) = trace::<Val>(shape, public, secret);
    let rows = table.values.len() / WIDTH;
    let good = public.fits(shape) && satisfied(shape, public, &table, 0..rows);
    if cfg!(not(debug_assertions)) {
        assert_eq!(verify(shape, public, &prove(shape, public, secret)), good, "the proof says something else than the table");
    }
    good
}
fn seat_with(cohorts: u64, timed: u64, until: u32, since: u32) -> (Shape, Public, Secret) {
    let (shape, mut public, mut secret) = sample("seat", D, true);
    let (open, root) = deep_seat(seat(&secret.held, &noise(7), cohorts, timed, until, since, NOW - 300 * DAY), D, 9, 100);
    public.root = root;
    public.mark = seat_mark(&secret.held, &public.context, 9);
    secret.places = vec![open];
    (shape, public, secret)
}

#[test]
fn honest_statements_are_taken() {
    for kind in ["seat", "message", "total", "lasting", "map_message", "balance"] {
        for private in [true, false] {
            if !private && matches!(kind, "message" | "map_message" | "balance") { continue }
            let (shape, public, secret) = sample(kind, D, private);
            assert!(good(shape, &public, &secret), "{shape:?}");
        }
    }
    let ok = |c, t, u, s| { let (shape, p, x) = seat_with(c, t, u, s); good(shape, &p, &x) };
    assert!(ok(0b1000, 0, 0, NOW - 1), "a cohort without an end, though the end says 0; and the latest secret that counts");
    assert!(ok(0, 0b1000, NOW, 0), "a cohort that ends exactly then");
    assert!(ok(u64::MAX, u64::MAX, NOW, 0xffff), "all cohorts; and a borrow between the limbs of `since`");
    for (cohort, bit) in [(0u32, 0u32), (31, 31), (32, 32), (63, 63)] {
        let (shape, mut p, x) = seat_with(1 << bit, 0, 0, 0);
        p.cohorts = 1 << cohort;
        assert!(good(shape, &p, &x), "cohort {bit}");
        let (shape, mut p, x) = seat_with(0, 1 << bit, NOW, 0);
        p.cohorts = 1 << cohort;
        assert!(good(shape, &p, &x), "cohort {bit} with an end");
    }
}

#[test]
fn a_seat_that_does_not_give_the_right() {
    let no = |what: &str, c, t, u, s| { let (shape, p, x) = seat_with(c, t, u, s); assert!(!good(shape, &p, &x), "{what}"); };
    no("no cohort", 0, 0, 0, 0);
    no("other cohorts", !0b1000, !0b1000, u32::MAX, 0);
    no("ended a minute ago", 0, 0b1000, NOW - 1, 0);
    no("ended long ago", 0, 0b1000, 0, 0);
    no("a secret from this very minute", 0b1000, 0, 0, NOW);
    no("a secret from later", 0b1000, 0, 0, NOW + DAY);
    no("the end of one cohort for another", 0b0001, 0b0100, u32::MAX, 0);
}

#[test]
fn a_seat_of_somebody_else_or_of_another_place() {
    let (shape, public, secret) = sample("seat", D, true);
    let with = |f: &dyn Fn(&mut Public, &mut Secret)| { let (mut p, mut s) = (public.clone(), secret.clone()); f(&mut p, &mut s); good(shape, &p, &s) };
    assert!(!with(&|_, s| s.held = noise(50)), "without the secret");
    assert!(!with(&|p, s| { s.held = noise(50); p.mark = seat_mark(&s.held, &p.context, s.places[0].number as u32) }), "with a secret and a mark of one's own");
    assert!(!with(&|p, _| p.mark = noise(51)), "another mark");
    // Stealing someone's secrets and putting them into another seat number must NOT forge their mark!
    let stolen_seat_num = secret.places[0].number ^ 1;
    let (stolen_open, stolen_root) = deep_seat(seat(&secret.held, &noise(7), 0b1001, 0b100000, NOW + 30 * DAY, NOW - DAY, NOW - 300 * DAY), D, stolen_seat_num, 100);
    assert!(!with(&|p, s| { p.root = stolen_root; s.places = vec![stolen_open.clone()] }), "same secret in another seat cannot forge the victim's mark");
    assert!(with(&|p, _| p.member = NOW - 300 * DAY), "a member since that very minute");
    assert!(with(&|p, _| p.member = u32::MAX), "not asked");
    assert!(!with(&|p, _| p.member = NOW - 300 * DAY - 1), "not a member for that long");
    assert!(!with(&|p, _| p.member = 0), "nor since ever");
    assert!(!with(&|p, _| p.context = noise(52)), "the mark of another purpose");
    assert!(!with(&|p, _| p.root = noise(53)), "another root");
    assert!(!with(&|_, s| s.places[0].number ^= 1), "a turn to the other side");
    assert!(!with(&|_, s| s.named[3] ^= 1), "another half shown by name");
    assert!(!with(&|_, s| s.other[3] ^= 1), "another secret that stays");
    let (open, root) = deep_seat(emptied(&secret.held, &noise(7)), D, 9, 100);
    assert!(!with(&|p, s| { p.root = root; s.places = vec![open.clone()] }), "an emptied seat");
    // a record that is no seat: right by itself, but it stands in the list bare, not as half of a seat
    let (open, root) = deep(seat(&secret.held, &noise(7), u64::MAX, 0, 0, 0, 0), D, false, 9, 100);
    assert!(!with(&|p, s| { p.root = root; s.places = vec![open.clone()] }), "a bare record");
}

/// The mark from the secret that stays: the same before and after a device was removed, and only for whoever knows both secrets.
#[test]
fn a_mark_that_stays() {
    let (shape, public, secret) = sample("lasting", D, true);
    let (stays, before) = (secret.held, secret.other);
    let with = |f: &dyn Fn(&mut Public, &mut Secret)| { let (mut p, mut s) = (public.clone(), secret.clone()); f(&mut p, &mut s); good(shape, &p, &s) };
    // a device is removed: the seat gets another secret, and the one that stays is the same
    let after = noise(70);
    let num = secret.places[0].number;
    let (open, root) = deep_seat(seat(&after, &stays, 0b1000, 0, 0, NOW - 1, NOW - 300 * DAY), D, num, 100);
    assert!(with(&|p, s| { p.root = root; s.places = vec![open.clone()]; s.other = after }), "the same mark under another secret");
    assert!(!with(&|p, s| { p.root = root; s.places = vec![open.clone()]; s.other = before }), "the removed device: it knows the secret that stays and the old one");
    assert!(!with(&|p, s| { p.root = root; s.places = vec![open.clone()]; s.other = after; p.mark[0] ^= 1 }), "another mark, to pay twice");
    assert!(!with(&|p, s| { p.root = root; s.places = vec![open.clone()]; s.other = after; s.held = noise(71); p.mark = seat_mark(&s.held, &p.context, num as u32) }), "a mark from another secret");
    // the secret that changes makes no lasting mark, and the one that stays none of the other kind
    assert!(!with(&|p, s| { s.held = before; s.other = stays; p.mark = seat_mark(&before, &p.context, num as u32) }), "the two secrets exchanged");
    let plain = Shape::Seat { depth: D };
    assert!(!good(plain, &public, &Secret { other: lasting(&stays), ..secret.clone() }), "the lasting mark as an ordinary one");
    assert!(!good(plain, &public, &secret), "nor with the secret that changes in its place");
    assert!(good(plain, &Public { mark: seat_mark(&before, &public.context, num as u32), ..public.clone() }, &Secret { held: before, other: lasting(&stays), ..secret.clone() }), "the same seat gives an ordinary mark too");
    // the right itself is asked as ever
    assert!(!with(&|p, _| p.cohorts = 0b10), "another cohort");
    assert!(!with(&|p, _| p.before = NOW - DAY), "a secret from that very minute");
}

#[test]
fn a_message_that_says_something_else() {
    let (shape, public, secret) = sample("message", D, true);
    let with = |f: &dyn Fn(&mut Public, &mut Secret)| { let (mut p, mut s) = (public.clone(), secret.clone()); f(&mut p, &mut s); good(shape, &p, &s) };
    assert!(with(&|p, _| p.least = 25_000), "the exact amount");
    assert!(!with(&|p, _| p.least = 25_001), "a cent more");
    assert!(!with(&|p, _| p.least = 1 << 95), "far more");
    assert!(!with(&|p, _| p.kind = 8), "another kind");
    assert!(!with(&|p, _| p.to = 56), "another receiver");
    assert!(with(&|p, _| p.at = NOW), "not before its own minute");
    assert!(!with(&|p, _| p.at = NOW + 1), "a later minute");
    assert!(!with(&|p, _| p.mark = noise(5)), "another mark, to use it twice");
    assert!(!with(&|_, s| s.places[0].record = head(noise(3), 1 << 90, NOW, 7, 1, 44, 55)), "another head");
    assert!(!with(&|p, s| { s.held = noise(60); p.mark = mark(&s.held, &p.context) }), "a mark from another salt, to use it twice");
}

#[test]
fn a_total_that_is_too_large() {
    let (shape, public, secret) = sample("total", D, true);
    let with = |f: &dyn Fn(&mut Public, &mut Secret)| { let (mut p, mut s) = (public.clone(), secret.clone()); f(&mut p, &mut s); good(shape, &p, &s) };
    assert!(with(&|p, _| p.least -= 1));
    assert!(!with(&|p, _| p.least += 1), "one more than the total");
    assert!(!with(&|p, _| p.at += 1), "from a minute later, with the same first entry");
    assert!(!with(&|_, s| s.places.swap(0, 1)), "the last entry before the first");
    assert!(!with(&|p, _| p.least = 0), "nothing at all is no statement");
    // two lists: a total from a richer one
    let rich: Vec<_> = (0..40u64).map(|i| entry(noise(i), 1 << 60, NOW + i as u32, (i as u128 + 1) << 60, 9)).collect();
    let rich = List::new(rich, Some(&noise(4)));
    assert_eq!(rich.depth(), D);
    assert!(!with(&|p, s| { s.places[1] = rich.open(39); p.least = 5000 }), "the last entry of another list");
    assert!(!with(&|p, s| { s.places[1] = rich.open(39); p.root = rich.root(); p.least = 5000 }), "the first entry of another list");
}

#[test]
#[cfg(not(debug_assertions))]
fn public_values_and_bytes_are_bound() {
    for kind in ["seat", "message", "total", "lasting"] {
        let (shape, public, secret) = sample(kind, D, true);
        let proof = prove(shape, &public, &secret);
        assert!(verify(shape, &public, &proof));
        let others: [(&str, fn(&mut Public)); 11] = [
            ("root", |p| p.root[31] ^= 1), ("mark", |p| p.mark[0] ^= 1), ("context", |p| p.context[7] ^= 128), ("cohorts", |p| p.cohorts ^= 1 << 40),
            ("at", |p| p.at ^= 1), ("before", |p| p.before ^= 1 << 31), ("member", |p| p.member ^= 1), ("least", |p| p.least ^= 1), ("kind", |p| p.kind ^= 1), ("to", |p| p.to ^= 1 << 16), ("purpose", |p| p.purpose[3] ^= 4),
        ];
        for (name, change) in others {
            let mut p = public.clone();
            change(&mut p);
            assert!(!verify(shape, &p, &proof), "{kind}: {name} is not bound");
        }
        for at in (0..proof.len()).step_by(proof.len() / 40) {
            let mut bad = proof.clone();
            bad[at] ^= 1;
            assert!(!verify(shape, &public, &bad), "{kind}: byte {at}");
        }
        assert!(!verify(shape, &public, &[proof.clone(), vec![0]].concat()), "something follows");
        assert!(!verify(shape, &public, &proof[..proof.len() - 1]));
        let deeper = match shape { Shape::Seat { .. } => Shape::Seat { depth: D + 1 }, Shape::Lasting { .. } => Shape::Lasting { depth: D + 1 }, Shape::Message { .. } => Shape::Message { depth: D + 1 }, _ => Shape::Total { depth: D + 1, private: true } };
        assert!(!verify(deeper, &public, &proof));
    }
}

/// One good statement of each kind: private and public lists, a cohort without an end and one with.
fn good_ones() -> Vec<(&'static str, (Shape, Public, Secret))> {
    vec![("seat", sample("seat", D, true)), ("seat, a cohort that ends", seat_with(0, 0b1000, NOW, 0)), ("a mark that stays", sample("lasting", D, true)),
        ("message", sample("message", D, true)), ("total", sample("total", D, true)), ("total, public list", sample("total", D, false)),
        ("map_message", sample("map_message", D, true)), ("balance", sample("balance", D, true))]
}

#[test]
fn map_message_forgeries_are_refused() {
    let (shape, public, secret) = sample("map_message", D, true);
    assert!(good(shape, &public, &secret));

    // CRITICAL TAMPER TEST (`PROOFS_BY_DESIGN.md §3.3`): using `head_salt` instead of `row_salt` to forge a second mark MUST FAIL!
    let mut swapped_pub = public.clone();
    let mut swapped_sec = secret.clone();
    swapped_sec.held = secret.map.head_salt;
    swapped_pub.mark = mark(&secret.map.head_salt, &public.context);
    assert!(!good(shape, &swapped_pub, &swapped_sec), "head_salt must never substitute for row_salt in mark");

    // Inflated amount, wrong kind, wrong receiver, wrong minute, wrong root
    assert!(!good(shape, &Public { least: 250_01, ..public.clone() }, &secret), "amount below least");
    assert!(good(shape, &Public { least: 250_00, ..public.clone() }, &secret), "exact amount");
    assert!(!good(shape, &Public { kind: 8, ..public.clone() }, &secret), "wrong kind");
    assert!(!good(shape, &Public { to: 56, ..public.clone() }, &secret), "wrong receiver");
    assert!(!good(shape, &Public { at: NOW + 1, ..public.clone() }, &secret), "expired");
    assert!(!good(shape, &Public { root: noise(999), ..public.clone() }, &secret), "wrong map root");
    let mut zero_count = secret.clone();
    zero_count.map.row_count = 0;
    assert!(!good(shape, &public, &zero_count), "zero row_count refused");
}

#[test]
fn balance_forgeries_are_refused() {
    let (shape, public, secret) = sample("balance", D, true);
    assert!(good(shape, &public, &secret));
    assert!(good(shape, &Public { least: 125_000, ..public.clone() }, &secret), "exact balance");
    assert!(!good(shape, &Public { least: 125_001, ..public.clone() }, &secret), "balance below least");
    assert!(!good(shape, &Public { least: 0, ..public.clone() }, &secret), "least 0 refused");
    assert!(!good(shape, &Public { root: noise(888), ..public.clone() }, &secret), "wrong map root");

    // Wrong CBOR length prefix (`!= 0x50`) MUST fail
    let mut bad_hdr = secret.clone();
    bad_hdr.map.balance_cbor17[0] = 0x51;
    assert!(!good(shape, &public, &bad_hdr), "non-0x50 CBOR header refused");
}
fn other_bit(x: Val) -> Option<Val> { (x == Val::ZERO || x == Val::ONE).then(|| Val::ONE - x) }

/// Every cell is needed: with one changed, the table must fail. The few that nobody reads are listed by name (`circuit::free`).
/// All cells in release, a random sixteenth otherwise.
#[test]
fn every_cell_is_bound() {
    let mut r = StdRng::seed_from_u64(20261223);
    let part = if cfg!(debug_assertions) { 48 } else { 1 };
    for (kind, (shape, public, secret)) in good_ones() {
        let (mut table, ..) = trace::<Val>(shape, &public, &secret);
        let live = 8 * shape.plan().len();
        let (mut tried, mut taken) = (0, vec![]);
        for row in 0..live {
            for col in 0..WIDTH {
                if r.random_range(0..part) != 0 { continue }
                let cell = row * WIDTH + col;
                let old = table.values[cell];
                // any other number; and the other bit where one stands, for most columns hold bits and refuse everything else anyway
                for new in [Some(old + Val::from_u32(r.random_range(2..1 << 30))), other_bit(old)].into_iter().flatten() {
                    table.values[cell] = new;
                    tried += 1;
                    let rows = [row.saturating_sub(1), row];
                    let bit = other_bit(old) == Some(new);
                    if satisfied(shape, &public, &table, rows.into_iter()) && !circuit::free(shape, row / 8, row % 8, col, bit) { taken.push((row / 8, row % 8, col)) }
                }
                table.values[cell] = old;
            }
        }
        println!("{kind}: {tried} cells changed, {} accepted that should not be: {:?}", taken.len(), &taken[..taken.len().min(40)]);
        assert!(taken.is_empty());
    }
}

/// The same with real proofs, for 60 cells of each.
#[test]
#[cfg(not(debug_assertions))]
fn changed_cells_make_no_proof() {
    let mut r = StdRng::seed_from_u64(7);
    for (kind, (shape, public, secret)) in good_ones() {
        let (table, ..) = trace::<Val>(shape, &public, &secret);
        for _ in 0..60 {
            let (row, col) = (r.random_range(0..8 * shape.plan().len()), r.random_range(0..WIDTH));
            let mut t = table.clone();
            let cell = &mut t.values[row * WIDTH + col];
            let bit = other_bit(*cell);
            let is_free = circuit::free(shape, row / 8, row % 8, col, bit.is_some());
            *cell = bit.unwrap_or(*cell + Val::ONE);
            // The table asked directly and the proof have to say the same, also for a cell that nothing rests on
            let good = satisfied(shape, &public, &t, 0..t.values.len() / WIDTH);
            assert!(!good || is_free, "{kind}: row {row}, column {col}");
            assert_eq!(verify(shape, &public, &prove_table(shape, &public, t)), good, "{kind}: row {row}, column {col}");
        }
    }
}
