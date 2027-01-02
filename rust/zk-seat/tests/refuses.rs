//! What a forger may try. Each statement is false in one way; the prover fills the table as well as it can, and the checker must refuse.
//! `mutations` changes single cells of a good table. Run at full speed: `cargo test --profile forge --features trial`.
// Amounts are grouped as in cents
#![allow(clippy::inconsistent_digit_grouping)]

use p3_field::{Field, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;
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
fn table_accepted(shape: Shape, public: &Public, table: &RowMajorMatrix<Val>) -> bool {
    let rows = table.values.len() / WIDTH;
    let ok = satisfied(shape, public, table, 0..rows);
    if cfg!(not(debug_assertions)) {
        assert_eq!(verify(shape, public, &prove_table(shape, public, table.clone())), ok, "the proof says something else than the table");
    }
    ok
}
fn seat_with_mask(cohorts: u64, timed: u64, until: u32, since: u32, req: u64, forbidden: u64) -> (Shape, Public, Secret) {
    let (shape, mut public, mut secret) = sample("seat", D, true);
    let (open, root) = deep_seat(seat(&secret.held, &noise(7), cohorts, timed, until, since, NOW - 300 * DAY), D, 9, 100);
    public.root = root;
    public.mark = seat_mark(&secret.held, &public.context, 9);
    public.cohorts = req;
    public.forbidden = forbidden;
    secret.places = vec![open];
    (shape, public, secret)
}
fn seat_with(cohorts: u64, timed: u64, until: u32, since: u32) -> (Shape, Public, Secret) {
    seat_with_mask(cohorts, timed, until, since, 0b1000, 0)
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

    // Multi-cohort AND semantics, timed expiry enforcement, and forbidden cohorts
    let ok_m = |c, t, u, req, forbid| {
        let (shape, p, x) = seat_with_mask(c, t, u, 0, req, forbid);
        good(shape, &p, &x)
    };
    assert!(ok_m(0b0101, 0, 0, 0b0101, 0b1000), "all untimed cohorts match and forbidden absent");
    assert!(ok_m(0, 0b0110, NOW, 0b0110, 0b1000), "all timed cohorts match at exact expiry");
    assert!(ok_m(0b0101 | (1u64 << 35), 0b0010 | (1u64 << 60), NOW + DAY, 0b0111 | (1u64 << 35) | (1u64 << 60), 0b1000 | (1u64 << 40)), "mixed untimed and timed across low/high halves");
    assert!(ok_m(0b0001, 0b0010, NOW - 1, 0b0001, 0b1000), "unrelated expired timed cohort does not fail an untimed request");
    assert!(ok_m(0x0000_0000_ffff_ffff, 0xffff_ffff_0000_0000, NOW, u64::MAX, 0), "all 64 cohorts required across untimed low and timed high halves");
    assert!(!ok_m(0x0000_0000_ffff_ffff, 0xffff_ffff_0000_0000, NOW - 1, u64::MAX, 0), "all 64 cohorts required fails when timed high half is expired");
    assert!(!ok_m(0x0000_0000_ffff_ffff, 0x7fff_ffff_0000_0000, NOW, u64::MAX, 0), "all 64 cohorts required fails when bit 63 is missing");

    assert!(!ok_m(0b0001, 0, 0, 0b0011, 0), "partial untimed subset must fail (requires ALL requested cohorts)");
    assert!(!ok_m(0, 0b0010, NOW + DAY, 0b0011, 0), "partial timed subset must fail");
    assert!(!ok_m(0b0001, 0b0010, NOW - 1, 0b0011, 0), "untimed match must NOT skip expiry check when timed cohort is also required");
    assert!(!ok_m(0b0001 | (1u64 << 35), 1u64 << 60, NOW - 1, 0b0001 | (1u64 << 35) | (1u64 << 60), 0), "high timed cohort expired must fail even with untimed matches");
    assert!(!ok_m(0b1001, 0b0010, NOW + DAY, 0b0011, 0b1000), "untimed forbidden cohort (e.g. COHORT_AGENT) rejected");
    assert!(!ok_m((1u64 << 40) | 1, 0, 0, 1, 1u64 << 40), "high-half untimed forbidden cohort rejected");
    assert!(!ok_m(0b0001, 0b1000, NOW + DAY, 0b0001, 0b1000), "timed forbidden cohort rejected even when only untimed cohort is required");
    assert!(!ok_m(0b0001, 0b1000, NOW - 1, 0b0001, 0b1000), "expired timed forbidden cohort still rejected");
    assert!(!ok_m(0b0001, 1u64 << 40, NOW + DAY, 0b0001, 1u64 << 40), "high-half timed forbidden cohort rejected");
    assert!(!ok_m(0b0001, 0, 0, 0, 0), "zero required cohorts rejected");
    assert!(!ok_m(0b0001, 0, 0, 0b0001, 0b0001), "overlapping required and forbidden cohorts rejected");
}

#[test]
fn adversarial_forged_cohort_witnesses_are_refused() {
    use chronolog_zk_seat::circuit::cols;

    let set_all_rows = |table: &mut RowMajorMatrix<Val>, col: usize, v: Val| {
        let rows = table.values.len() / WIDTH;
        for r in 0..rows { table.values[r * WIDTH + col] = v; }
    };
    let set_from_row = |table: &mut RowMajorMatrix<Val>, start_row: usize, col: usize, v: Val| {
        let rows = table.values.len() / WIDTH;
        for r in start_row..rows { table.values[r * WIDTH + col] = v; }
    };
    let lasting_with_mask = |cohorts: u64, timed: u64, until: u32, req: u64, forbid: u64| -> (Shape, Public, Secret) {
        let (shape, mut public, mut secret) = sample("lasting", D, true);
        let (open, root) = deep_seat(seat(&secret.other, &secret.held, cohorts, timed, until, NOW - DAY, NOW - 300 * DAY), D, secret.places[0].number, 100);
        public.root = root;
        public.mark = seat_mark(&secret.held, &public.context, secret.places[0].number as u32);
        public.cohorts = req;
        public.forbidden = forbid;
        secret.places = vec![open];
        (shape, public, secret)
    };

    for (shape, public, secret) in [
        // 1. Partial cohort: seat has only bit 0; statement requires bits 0 and 1.
        seat_with_mask(0b0001, 0, 0, 0, 0b0011, 0),
        lasting_with_mask(0b0001, 0, 0, 0b0011, 0),
    ] {
        let seat_step = shape.plan().iter().position(|s| s.is == Is::Seat).unwrap();
        let (base, ..) = trace::<Val>(shape, &public, &secret);
        assert!(!table_accepted(shape, &public, &base));

        // 1a. Forge FIT = 2 from after SEAT_SELF row 7 and INVERSE = 2^-1 across all rows
        let mut forged = base.clone();
        set_from_row(&mut forged, seat_step * 8 + 8, cols::FIT, Val::from_u32(2));
        set_all_rows(&mut forged, cols::INVERSE, Val::from_u32(2).try_inverse().unwrap());
        assert!(!table_accepted(shape, &public, &forged), "{shape:?}: forged FIT = 2 after SEAT_SELF");

        // 1b. Forge FIT = 2 on row 0 as well
        let mut forged = base.clone();
        set_all_rows(&mut forged, cols::FIT, Val::from_u32(2));
        set_all_rows(&mut forged, cols::INVERSE, Val::from_u32(2).try_inverse().unwrap());
        assert!(!table_accepted(shape, &public, &forged), "{shape:?}: forged FIT = 2 on all rows");

        // 1c. Flip missing cohort bit 1 directly in MB on row 7 of SEAT_SELF without changing packed M
        let mut forged = base.clone();
        forged.values[(seat_step * 8 + 7) * WIDTH + cols::MB + 32 + 1] = Val::ONE;
        set_from_row(&mut forged, seat_step * 8 + 8, cols::FIT, Val::from_u32(2));
        set_all_rows(&mut forged, cols::INVERSE, Val::from_u32(2).try_inverse().unwrap());
        assert!(!table_accepted(shape, &public, &forged), "{shape:?}: forged MB bit 1 on row 7");
    }

    // 2. Mixed untimed bit 0 + expired timed bit 1 (end = NOW - 1 < NOW), requiring both bits 0 and 1
    for (shape, public, secret) in [
        seat_with_mask(0b0001, 0b0010, NOW - 1, 0, 0b0011, 0),
        lasting_with_mask(0b0001, 0b0010, NOW - 1, 0b0011, 0),
    ] {
        let seat_step = shape.plan().iter().position(|s| s.is == Is::Seat).unwrap();
        let (base, ..) = trace::<Val>(shape, &public, &secret);
        assert!(!table_accepted(shape, &public, &base));

        // 2a. Forge TIMED = 0 while leaving ENDING_ACTIVE[1] = 1 to skip `note >= at`
        let mut forged = base.clone();
        set_all_rows(&mut forged, cols::TIMED, Val::ZERO);
        set_all_rows(&mut forged, cols::ENDING_ACTIVE + 1, Val::ONE);
        assert!(!table_accepted(shape, &public, &forged), "{shape:?}: forged TIMED=0 with ENDING_ACTIVE[1]=1");

        // 2b. Forge TIMED = 0, ENDING_ACTIVE[1] = 0, and bump FIT to 2
        let mut forged = base.clone();
        set_all_rows(&mut forged, cols::TIMED, Val::ZERO);
        set_all_rows(&mut forged, cols::ENDING_ACTIVE + 1, Val::ZERO);
        set_from_row(&mut forged, seat_step * 8 + 8, cols::FIT, Val::from_u32(2));
        assert!(!table_accepted(shape, &public, &forged), "{shape:?}: forged TIMED=0 with inflated FIT");

        // 2c. Forge non-boolean TIMED = 2
        let mut forged = base.clone();
        set_all_rows(&mut forged, cols::TIMED, Val::from_u32(2));
        assert!(!table_accepted(shape, &public, &forged), "{shape:?}: forged non-boolean TIMED=2");

        // 2d. Forge non-boolean ENDING_ACTIVE[1] = 2 and inconsistent transition on ENDING_ACTIVE[1]
        let mut forged = base.clone();
        set_all_rows(&mut forged, cols::ENDING_ACTIVE + 1, Val::from_u32(2));
        assert!(!table_accepted(shape, &public, &forged), "{shape:?}: forged non-boolean ENDING_ACTIVE=2");
        let mut forged = base.clone();
        forged.values[(seat_step * 8 + 7) * WIDTH + cols::ENDING_ACTIVE + 1] = Val::ZERO;
        assert!(!table_accepted(shape, &public, &forged), "{shape:?}: forged inconsistent ENDING_ACTIVE across rows");

        // 2e. Transplant valid `end = NOW` NOTE + Check-step rows into expired witness to forge expiry
        let (unexpired_shape, unexpired_pub, unexpired_sec) = if matches!(shape, Shape::Lasting { .. }) {
            lasting_with_mask(0b0001, 0b0010, NOW, 0b0011, 0)
        } else {
            seat_with_mask(0b0001, 0b0010, NOW, 0, 0b0011, 0)
        };
        let (good_tbl, ..) = trace::<Val>(unexpired_shape, &unexpired_pub, &unexpired_sec);
        let check_step = shape.plan().iter().position(|s| s.is == Is::Check).unwrap();
        let mut forged = base.clone();
        set_all_rows(&mut forged, cols::NOTE, good_tbl.values[cols::NOTE]);
        set_all_rows(&mut forged, cols::NOTE + 1, good_tbl.values[cols::NOTE + 1]);
        set_all_rows(&mut forged, cols::BORROW, good_tbl.values[cols::BORROW]);
        let cs = check_step * 8 * WIDTH;
        let ce = (check_step + 1) * 8 * WIDTH;
        forged.values[cs..ce].copy_from_slice(&good_tbl.values[cs..ce]);
        assert!(!table_accepted(shape, &public, &forged), "{shape:?}: transplanted NOTE/Check expiry forgery");

        // 2f. Flip BORROW[0] while keeping Check's wrapping u32::MAX difference
        let mut forged = base.clone();
        set_all_rows(&mut forged, cols::BORROW, Val::ZERO);
        assert!(!table_accepted(shape, &public, &forged), "{shape:?}: forged BORROW[0]=0");

        // 2g. Split-row TIMED forgery: TIMED=1 during Is::Seat (so ENDING_ACTIVE[1]=1 and FIT=2),
        // then flip TIMED=0 before Is::Check to skip `note >= at`
        let mut forged = base.clone();
        set_all_rows(&mut forged, cols::TIMED, Val::ONE);
        set_from_row(&mut forged, seat_step * 8 + 8, cols::TIMED, Val::ZERO);
        set_all_rows(&mut forged, cols::ENDING_ACTIVE + 1, Val::ONE);
        set_from_row(&mut forged, seat_step * 8 + 8, cols::FIT, Val::from_u32(2));
        set_all_rows(&mut forged, cols::INVERSE, Val::from_u32(2).try_inverse().unwrap());
        assert!(!table_accepted(shape, &public, &forged), "{shape:?}: split-row TIMED forgery must fail");
    }

    // 2h. High-half Seat5->Seat6 ordering forgery: bit 60 is timed and expired (`end = NOW - 1`).
    // Sel::Seat5 reads ENDING_ACTIVE[60] one row BEFORE Sel::Seat6 binds ENDING_ACTIVE[60] == MB[28] * TIMED.
    for (shape, public, secret) in [
        seat_with_mask(0b0001, 1u64 << 60, NOW - 1, 0, 0b0001 | (1u64 << 60), 0),
        lasting_with_mask(0b0001, 1u64 << 60, NOW - 1, 0b0001 | (1u64 << 60), 0),
    ] {
        let seat_step = shape.plan().iter().position(|s| s.is == Is::Seat).unwrap();
        let (base, ..) = trace::<Val>(shape, &public, &secret);
        assert!(!table_accepted(shape, &public, &base));

        // TIMED=0 everywhere, ENDING_ACTIVE[60]=1 through Seat5 (so Seat5 counts bit 60), then 0 from Seat6 onward
        let mut forged = base.clone();
        set_all_rows(&mut forged, cols::TIMED, Val::ZERO);
        set_all_rows(&mut forged, cols::ENDING_ACTIVE + 60, Val::ONE);
        set_from_row(&mut forged, seat_step * 8 + 6, cols::ENDING_ACTIVE + 60, Val::ZERO);
        set_from_row(&mut forged, seat_step * 8 + 6, cols::FIT, Val::ONE);
        set_from_row(&mut forged, seat_step * 8 + 8, cols::FIT, Val::from_u32(2));
        set_all_rows(&mut forged, cols::INVERSE, Val::from_u32(2).try_inverse().unwrap());
        assert!(!table_accepted(shape, &public, &forged), "{shape:?}: Seat5->Seat6 split ENDING_ACTIVE[60] forgery must fail");

        // Constant ENDING_ACTIVE[60]=1 with TIMED=0 across all rows (must fail at Seat6)
        let mut forged = base.clone();
        set_all_rows(&mut forged, cols::TIMED, Val::ZERO);
        set_all_rows(&mut forged, cols::ENDING_ACTIVE + 60, Val::ONE);
        set_from_row(&mut forged, seat_step * 8 + 6, cols::FIT, Val::ONE);
        set_from_row(&mut forged, seat_step * 8 + 8, cols::FIT, Val::from_u32(2));
        set_all_rows(&mut forged, cols::INVERSE, Val::from_u32(2).try_inverse().unwrap());
        assert!(!table_accepted(shape, &public, &forged), "{shape:?}: constant ENDING_ACTIVE[60]=1 with TIMED=0 must fail");
    }

    // 3. Forbidden cohort (agent) forgeries in untimed `cohorts` and timed `ending`, low and high bits
    for (cohorts, timed, until, forbid, row_off, bit_col) in [
        (0b1001u64, 0u64, 0u32, 0b1000u64, 7usize, cols::MB + 32 + 3),
        ((1u64 << 40) | 1, 0, 0, 1u64 << 40, 5, cols::MB + 8),
        (0b0001, 0b1000, NOW + DAY, 0b1000, 3, cols::MB + 3),
        (0b0001, 0b1000, NOW - 1, 0b1000, 3, cols::MB + 3),
        (0b0001, 1u64 << 40, NOW + DAY, 1u64 << 40, 6, cols::MB + 8),
    ] {
        for lasting in [false, true] {
            let (shape, public, secret) = if lasting {
                lasting_with_mask(cohorts, timed, until, 0b0001, forbid)
            } else {
                seat_with_mask(cohorts, timed, until, 0, 0b0001, forbid)
            };
            let seat_step = shape.plan().iter().position(|s| s.is == Is::Seat).unwrap();
            let (base, ..) = trace::<Val>(shape, &public, &secret);
            assert!(!table_accepted(shape, &public, &base), "{shape:?}: forbidden cohort {forbid:#x} must fail");

            // Forge MB bit to 0 on the row where forbidden check executes
            let mut forged = base.clone();
            forged.values[(seat_step * 8 + row_off) * WIDTH + bit_col] = Val::ZERO;
            assert!(!table_accepted(shape, &public, &forged), "{shape:?}: forged MB=0 cannot hide forbidden cohort {forbid:#x}");

            // Even if TIMED=1 is forced on timed forbidden cohort, it must still fail
            if timed != 0 {
                let mut forged = base.clone();
                set_all_rows(&mut forged, cols::TIMED, Val::ONE);
                forged.values[(seat_step * 8 + row_off) * WIDTH + bit_col] = Val::ZERO;
                assert!(!table_accepted(shape, &public, &forged), "{shape:?}: forged TIMED=1 + MB=0 fails");
            }
        }
    }

    // 4. Overlap double-counting forgery: seat has bit 0 in BOTH `cohorts` and `ending`, lacks bit 1; requires {0, 1}
    {
        let (shape, public, secret) = seat_with_mask(0b0001, 0b0001, NOW, 0, 0b0011, 0);
        let seat_step = shape.plan().iter().position(|s| s.is == Is::Seat).unwrap();
        let (base, ..) = trace::<Val>(shape, &public, &secret);
        assert!(!table_accepted(shape, &public, &base), "overlapping bit 0 must not count as 2");

        let mut forged = base.clone();
        set_all_rows(&mut forged, cols::TIMED, Val::ONE);
        set_all_rows(&mut forged, cols::ENDING_ACTIVE, Val::ONE);
        set_from_row(&mut forged, seat_step * 8 + 8, cols::FIT, Val::from_u32(2));
        set_all_rows(&mut forged, cols::INVERSE, Val::from_u32(2).try_inverse().unwrap());
        assert!(!table_accepted(shape, &public, &forged), "forged FIT=2 on overlapping bit 0 must fail");
    }

    // 5. Non-boolean TIMED=2 & ENDING_ACTIVE[0]=2 inflation: seat holds ONLY timed bit 0 (unexpired), requires {0, 1}.
    // Without booleanity checks, ENDING_ACTIVE[0] == MB[0] * TIMED would hold as 2 == 1 * 2 and active_or would sum to 2.
    {
        let (shape, public, secret) = seat_with_mask(0, 0b0001, NOW, 0, 0b0011, 0);
        let seat_step = shape.plan().iter().position(|s| s.is == Is::Seat).unwrap();
        let (base, ..) = trace::<Val>(shape, &public, &secret);
        assert!(!table_accepted(shape, &public, &base));

        let mut forged = base.clone();
        set_all_rows(&mut forged, cols::TIMED, Val::from_u32(2));
        set_all_rows(&mut forged, cols::ENDING_ACTIVE, Val::from_u32(2));
        set_from_row(&mut forged, seat_step * 8 + 8, cols::FIT, Val::from_u32(2));
        set_all_rows(&mut forged, cols::INVERSE, Val::from_u32(2).try_inverse().unwrap());
        assert!(!table_accepted(shape, &public, &forged), "non-boolean TIMED=2/ENDING_ACTIVE=2 inflation must fail");
    }

    // 6. Non-boolean MB=2 inflation on active_or & BabyBear field-cancellation (1 + (p - 1) == 0 mod p) on masked_sum
    {
        let (shape, public, secret) = seat_with_mask(0b0001, 0, 0, 0, 0b0011, 0);
        let seat_step = shape.plan().iter().position(|s| s.is == Is::Seat).unwrap();
        let (mut forged, ..) = trace::<Val>(shape, &public, &secret);
        forged.values[(seat_step * 8 + 7) * WIDTH + cols::MB + 32] = Val::from_u32(2);
        set_from_row(&mut forged, seat_step * 8 + 8, cols::FIT, Val::from_u32(2));
        set_all_rows(&mut forged, cols::INVERSE, Val::from_u32(2).try_inverse().unwrap());
        assert!(!table_accepted(shape, &public, &forged), "non-boolean MB=2 active_or inflation must fail");

        let (shape, public, secret) = seat_with_mask(0b11001, 0, 0, 0, 0b0001, 0b11000);
        let seat_step = shape.plan().iter().position(|s| s.is == Is::Seat).unwrap();
        let (mut forged, ..) = trace::<Val>(shape, &public, &secret);
        forged.values[(seat_step * 8 + 7) * WIDTH + cols::MB + 32 + 4] = Val::ZERO - Val::ONE;
        assert!(!table_accepted(shape, &public, &forged), "BabyBear field cancellation on untimed forbidden masked_sum must fail");

        let (shape, public, secret) = seat_with_mask(0b0001, 0b11000, NOW, 0, 0b0001, 0b11000);
        let seat_step = shape.plan().iter().position(|s| s.is == Is::Seat).unwrap();
        let (mut forged, ..) = trace::<Val>(shape, &public, &secret);
        forged.values[(seat_step * 8 + 3) * WIDTH + cols::MB + 4] = Val::ZERO - Val::ONE;
        assert!(!table_accepted(shape, &public, &forged), "BabyBear field cancellation on timed forbidden masked_sum must fail");
    }

    // 7. Direct AIR enforcement (bypassing `Public::fits`) for `cohorts == 0` and `(cohorts & forbidden) != 0`
    {
        let (shape, mut public, secret) = seat_with_mask(0b0001, 0, 0, 0, 0b0001, 0);
        let (mut base, ..) = trace::<Val>(shape, &public, &secret);
        public.cohorts = 0;
        set_all_rows(&mut base, cols::FIT, Val::ZERO);
        set_all_rows(&mut base, cols::INVERSE, Val::ONE);
        assert!(!satisfied(shape, &public, &base, 0..base.values.len() / WIDTH), "AIR itself must reject cohorts == 0");

        let (shape, mut public, secret) = seat_with_mask(0b0001, 0, 0, 0, 0b0001, 0);
        let (base, ..) = trace::<Val>(shape, &public, &secret);
        public.forbidden = 0b0001;
        assert!(!satisfied(shape, &public, &base, 0..base.values.len() / WIDTH), "AIR itself must reject cohorts & forbidden != 0");

        let (shape, mut public, secret) = seat_with_mask(0b0001, 0, 0, 0, 0b0001, 0);
        let (base, ..) = trace::<Val>(shape, &public, &secret);
        public.cohorts = 0b0011;
        public.forbidden = 0b0010;
        assert!(!satisfied(shape, &public, &base, 0..base.values.len() / WIDTH), "AIR itself must reject cohorts & forbidden != 0 even when seat lacks the overlapping bit");
    }

    // 8. Public::fits & FFI reject forbidden != 0 on non-seat shapes, and reject cohorts == 0 or overlap on seat shapes
    {
        let check_stmt = |stmt: &[u8]| {
            let mut buf = stmt.to_vec();
            buf.extend_from_slice(&[0u8; 8]);
            ffi::check(&buf)
        };
        for (kind, private) in [("message", true), ("total", true), ("total", false), ("map_message", true), ("balance", true)] {
            let (shape, mut public, secret) = sample(kind, D, private);
            public.forbidden = 1;
            assert!(!public.fits(shape), "{shape:?}: non-zero forbidden must fail Public::fits");
            assert!(!good(shape, &public, &secret), "{shape:?}: non-zero forbidden must be refused");
        }
        for (kind, private) in [(1u32, 1u32), (2, 0), (2, 1), (4, 1), (5, 1)] {
            let size = ffi::shown_sample(kind, D, private);
            let mut input = unsafe { std::slice::from_raw_parts(ffi::shown_at(), size) }.to_vec();
            input[107] = 1;
            assert!(ffi::prove(&input).is_none(), "ffi::prove must refuse non-zero forbidden for kind={kind}");
            assert!(!check_stmt(&input[..ffi::STATEMENT]), "ffi::check must refuse non-zero forbidden for kind={kind}");
        }
        for kind in [0u32, 3u32] {
            let size = ffi::shown_sample(kind, D, 0);
            let base_in = unsafe { std::slice::from_raw_parts(ffi::shown_at(), size) }.to_vec();
            let mut zero_cohorts = base_in.clone();
            zero_cohorts[99..107].fill(0);
            assert!(ffi::prove(&zero_cohorts).is_none(), "ffi::prove must refuse cohorts == 0 for kind={kind}");
            assert!(!check_stmt(&zero_cohorts[..ffi::STATEMENT]), "ffi::check must refuse cohorts == 0 for kind={kind}");

            let mut overlap = base_in;
            overlap.copy_within(99..107, 107);
            assert!(ffi::prove(&overlap).is_none(), "ffi::prove must refuse overlapping masks for kind={kind}");
            assert!(!check_stmt(&overlap[..ffi::STATEMENT]), "ffi::check must refuse overlapping masks for kind={kind}");
        }
    }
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
        let others: [(&str, fn(&mut Public)); 12] = [
            ("root", |p| p.root[31] ^= 1), ("mark", |p| p.mark[0] ^= 1), ("context", |p| p.context[7] ^= 128),
            ("cohorts", |p| p.cohorts ^= 1 << 40), ("forbidden", |p| p.forbidden ^= 1 << 40),
            ("at", |p| p.at ^= 1), ("before", |p| p.before ^= 1 << 31), ("member", |p| p.member ^= 1),
            ("least", |p| p.least ^= 1), ("kind", |p| p.kind ^= 1), ("to", |p| p.to ^= 1 << 16), ("purpose", |p| p.purpose[3] ^= 4),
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
