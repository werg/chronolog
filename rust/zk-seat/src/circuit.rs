//! The constraints: narrow keyed BLAKE3 (8 rows a step), and what the shapes say about records.
//! Rows 0..=6 of a step are the seven rounds, row 7 is the final xor and the link to the next step. The round
//! constraints follow p3-blake3-air (MIT OR Apache-2.0, Plonky3 authors) and the feasibility study's membership circuit. NOT REVIEWED.
use crate::plan::{Half, Is, Public, ROW_MAP_DEPTH, Shape, Step, To, Words, at, bytes, head_place, words};
use p3_air::utils::{add2, add3, pack_bits_le, u32_to_bits_le};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_matrix::dense::RowMajorMatrix;
use std::borrow::Cow;

pub(crate) const IV: Words = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19];
pub(crate) const PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
/// CHUNK_START | CHUNK_END | ROOT | KEYED_HASH: every node is one block of a keyed hash.
const FLAGS: u32 = 27;

const ST: usize = 272; // one state: 8 limbs (row 0), 128 bits (row 1), 8 limbs (row 2), 128 bits (row 3)
const M: usize = 4 * ST; // 16 message words, 2 limbs each
const MB: usize = M + 32; // bits of m[0] and m[1]
const DIR: usize = MB + 64;
const HELD: usize = DIR + 1; // 32 bytes used in several steps: a member's secret, a message's row salt
const OTHER: usize = HELD + 16; // 32 bytes saved across steps: `changing(s_changing)` in Shape::Lasting
const SEAT_LO: usize = OTHER + 16; // low 16 bits of the seat number accumulated from path turns
const SEAT_HI: usize = SEAT_LO + 1; // high 16 bits of the seat number accumulated from path turns
const NOTE: usize = SEAT_HI + 1; // words of a record that the check needs: an end or a date, "since", and "member since"
const TIMED: usize = NOTE + 6; // whether a cohort with an end is counted
const ENDING_ACTIVE: usize = TIMED + 1; // 64 bits: ending[i] * TIMED, held across rows
const INVERSE: usize = ENDING_ACTIVE + 64; // of the number of cohorts that fit (or row_count in MapMessage)
const BORROW: usize = INVERSE + 1;
const CARRY: usize = BORROW + 3; // 5 carries of 3 bits
const FIT: usize = CARRY + 15; // cohorts that fit, counted so far
const SUM: usize = FIT + 1; // 7 limbs (6 for Head/Total, 7 for 17-byte Balance `256*bal + 0x50`)
const MAP_SKIP: usize = SUM + 7; // 1 bit: 0 = active MAP_INNER hash, 1 = padded no-op pass-through
const CARRY_HASH: usize = MAP_SKIP + 1; // 16 limbs: running digest carried across padded MAP_INNER steps
const ROW_COUNT: usize = CARRY_HASH + 16; // 4 bits: field count (1..=15) of an outbox row map (`MapMessage`)
pub const WIDTH: usize = ROW_COUNT + 4;

#[cfg(feature = "trial")]
pub mod cols {
    pub const M: usize = super::M;
    pub const MB: usize = super::MB;
    pub const NOTE: usize = super::NOTE;
    pub const TIMED: usize = super::TIMED;
    pub const ENDING_ACTIVE: usize = super::ENDING_ACTIVE;
    pub const INVERSE: usize = super::INVERSE;
    pub const BORROW: usize = super::BORROW;
    pub const FIT: usize = super::FIT;
}

const fn r0(s: usize, i: usize) -> usize { s * ST + 2 * i }
const fn r1(s: usize, i: usize) -> usize { s * ST + 8 + 32 * i }
const fn r2(s: usize, i: usize) -> usize { s * ST + 136 + 2 * i }
const fn r3(s: usize, i: usize) -> usize { s * ST + 144 + 32 * i }

// Public columns that repeat with the plan
const P_LAST: usize = 1;
const P_KEY: usize = 2; // 16 limbs
const P_LEN: usize = 18;
const P_TURN_LO: usize = 19;
const P_TURN_HI: usize = 20;
const P_SEL: usize = 21;
#[derive(Clone, Copy)]
#[repr(usize)]
enum Sel {
    Held, Other, Context, ContextSeat, HeadPlace, Zero,
    Left, Right, SaveOther, Turn, Root, Mark,
    MapStart, MapFeed, MapKeep, MapUpdate, MapEnd, MapRoot,
    Seat, Seat3, Seat5, Seat6, Seat7, Head, First, Last, MapTop, Balance, Check,
}
const SELS: usize = Sel::Check as usize + 1;

pub struct ShownAir<F> { shape: Shape, periodic: Vec<Vec<F>> }

fn padded(shape: Shape, steps: usize) -> Vec<Step> {
    let mut plan = shape.plan();
    let idle = Step { key: IV, len: 64, left: Half::Witness, right: Half::Witness, to: To::Nowhere, is: Is::Plain };
    plan.resize(steps, idle);
    plan
}

impl<F: Field> ShownAir<F> {
    pub fn new(shape: Shape, steps: usize) -> Self {
        let plan = padded(shape, steps);
        let step = |f: &dyn Fn(&Step) -> u32| plan.iter().flat_map(|s| [F::from_u32(f(s)); 8]).collect::<Vec<_>>();
        let on = |row: usize, f: &dyn Fn(&Step) -> bool| {
            plan.iter().flat_map(|s| (0..8).map(move |r| (r, s))).map(|(r, s)| F::from_bool(r == row && f(s))).collect::<Vec<_>>()
        };
        let on_rounds = |f: &dyn Fn(&Step) -> bool| {
            plan.iter().flat_map(|s| (0..8).map(move |r| (r, s))).map(|(r, s)| F::from_bool(r < 7 && f(s))).collect::<Vec<_>>()
        };
        let every = |k: usize| (0..8).map(|i| F::from_bool(i == k)).collect::<Vec<_>>();
        let mut periodic = vec![every(0), every(7)];
        for i in 0..8 { for k in 0..2 { periodic.push(step(&|s| s.key[i] >> (16 * k) & 0xffff)); } }
        periodic.push(step(&|s| s.len));
        // Power-of-two weights for accumulating seat number from Merkle path DIR turns (row 7 of each To::Turn step)
        let mut turn_lo = vec![F::ZERO; plan.len() * 8];
        let mut turn_hi = vec![F::ZERO; plan.len() * 8];
        if shape.seat() {
            let mut bit = 0usize;
            for (si, s) in plan.iter().enumerate() {
                if s.to == To::Turn {
                    if bit < 16 { turn_lo[si * 8 + 7] = F::from_u32(1u32 << bit); }
                    else if bit < 32 { turn_hi[si * 8 + 7] = F::from_u32(1u32 << (bit - 16)); }
                    bit += 1;
                }
            }
        }
        periodic.push(turn_lo);
        periodic.push(turn_hi);
        let is_map = |s: &Step| matches!(s.to, To::MapStep | To::MapEnd | To::MapRoot);
        periodic.extend([
            on(0, &|s| s.left == Half::Held), on(0, &|s| s.left == Half::Other),
            on(0, &|s| s.right == Half::Context), on(0, &|s| s.right == Half::ContextSeat),
            on(0, &|s| s.left == Half::HeadPlace), on(0, &|s| s.right == Half::Zero),
            on(7, &|s| s.to == To::Left), on(7, &|s| s.to == To::Right), on(7, &|s| s.to == To::SaveOther), on(7, &|s| s.to == To::Turn),
            on(7, &|s| s.to == To::Root), on(7, &|s| s.to == To::Mark),
            on(7, &|s| s.to == To::MapStart), on(0, &is_map), on_rounds(&is_map),
            on(7, &|s| s.to == To::MapStep), on(7, &|s| s.to == To::MapEnd), on(7, &|s| s.to == To::MapRoot),
            on(0, &|s| s.is == Is::Seat), on(3, &|s| s.is == Is::Seat), on(5, &|s| s.is == Is::Seat), on(6, &|s| s.is == Is::Seat), on(7, &|s| s.is == Is::Seat),
            on(0, &|s| s.is == Is::Head), on(0, &|s| s.is == Is::First), on(0, &|s| s.is == Is::Last),
            on(0, &|s| s.is == Is::MapTop), on(0, &|s| s.is == Is::Balance), on(0, &|s| s.is == Is::Check),
        ]);
        assert_eq!(periodic.len(), P_SEL + SELS);
        Self { shape, periodic }
    }
}
impl<F: Field> BaseAir<F> for ShownAir<F> {
    fn width(&self) -> usize { WIDTH }
    fn num_public_values(&self) -> usize { at::ALL }
    fn num_periodic_columns(&self) -> usize { self.periodic.len() }
    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> { Cow::Borrowed(&self.periodic) }
}

fn limbs<V: Copy>(r: &[V], at: usize) -> [V; 2] { [r[at], r[at + 1]] }
fn bits<V: Copy>(r: &[V], at: usize) -> [V; 32] { core::array::from_fn(|i| r[at + i]) }
fn pack<AB: AirBuilder>(b: &[AB::Var; 32]) -> [AB::Expr; 2] {
    [pack_bits_le(b[..16].iter().copied()), pack_bits_le(b[16..].iter().copied())]
}
/// Limbs of `b ^ (c <<< shift)`, for boolean b and c.
fn xor_limbs<AB: AirBuilder>(b: &[AB::Var; 32], c: &[AB::Var; 32], shift: usize) -> [AB::Expr; 2] {
    let x = |i: usize| -> AB::Expr { b[i].into().xor(&c[(32 + i - shift) % 32].into()) };
    [pack_bits_le((0..16).map(x)), pack_bits_le((16..32).map(x))]
}

impl<AB: AirBuilder> Air<AB> for ShownAir<AB::F> where AB::F: Field {
    fn eval(&self, b: &mut AB) {
        let main = b.main();
        let l: Vec<AB::Var> = main.current_slice().to_vec();
        let n: Vec<AB::Var> = main.next_slice().to_vec();
        let per: Vec<AB::Expr> = b.periodic_values().iter().map(|&x| x.into()).collect();
        let sel = |s: Sel| per[P_SEL + s as usize].clone();
        let (first, last) = (per[0].clone(), per[P_LAST].clone());
        let round = AB::Expr::ONE - last.clone();
        let pv: Vec<AB::Expr> = b.public_values().iter().map(|&x| x.into()).collect();
        let two16 = AB::Expr::from_u32(1 << 16);
        let hp_words = words(&head_place());

        // ---- The hash ----
        for s in 0..4 {
            for i in 0..4 {
                b.assert_bools(bits(&l, r1(s, i)));
                b.assert_bools(bits(&l, r3(s, i)));
            }
        }
        b.assert_bools(bits(&l, MB));
        b.assert_bools(bits(&l, MB + 32));
        b.assert_bool(l[DIR]);
        b.assert_bool(l[MAP_SKIP]);
        for k in 0..4 {
            b.assert_bool(l[ROW_COUNT + k]);
            b.when_transition().assert_eq(n[ROW_COUNT + k], l[ROW_COUNT + k]);
        }

        // Range check of the message: the word permutation is two 8-cycles, one through word 0 and one
        // through word 1, so these two cells see all sixteen words in the eight rows of a step.
        for w in 0..2 {
            let p = pack::<AB>(&bits(&l, MB + 32 * w));
            for (k, p) in p.into_iter().enumerate() { b.assert_eq(l[M + 2 * w + k], p); }
        }
        {
            let mut t = b.when(round.clone());
            for i in 0..16 { for k in 0..2 { t.assert_eq(n[M + 2 * i + k], l[M + 2 * PERM[i] + k]); } }
        }

        // Row 0 of a step: the key, the constants, length and flags.
        {
            let mut t = b.when(first);
            for i in 0..4 {
                let (hi, row3) = (pack::<AB>(&bits(&l, r1(0, i))), pack::<AB>(&bits(&l, r3(0, i))));
                for k in 0..2 {
                    t.assert_eq(l[r0(0, i) + k], per[P_KEY + 2 * i + k].clone());
                    t.assert_eq(l[r2(0, i) + k], AB::Expr::from_u16((IV[i] >> (16 * k)) as u16));
                    t.assert_eq(hi[k].clone(), per[P_KEY + 8 + 2 * i + k].clone());
                    let want = match (i, k) { (2, 0) => per[P_LEN].clone(), (3, 0) => AB::Expr::from_u32(FLAGS), _ => AB::Expr::ZERO };
                    t.assert_eq(row3[k].clone(), want);
                }
            }
        }

        // Rounds: four half steps, state 0 -> 1 -> 2 -> 3 -> state 0 of the next row.
        for h in 0..4 {
            let (src, dst): (&[AB::Var], &[AB::Var]) = (&l, if h == 3 { &n } else { &l });
            let d = (h + 1) % 4;
            let diag = h / 2;
            let (rot_d, rot_b) = if h % 2 == 0 { (16, 12) } else { (8, 7) };
            for q in 0..4 {
                let (bi, ci, di) = ((q + diag) % 4, (q + 2 * diag) % 4, (q + 3 * diag) % 4);
                let (a, c) = (limbs(src, r0(h, q)), limbs(src, r2(h, ci)));
                let (bb, dd) = (bits(src, r1(h, bi)), bits(src, r3(h, di)));
                let (a2, c2) = (limbs(dst, r0(d, q)), limbs(dst, r2(d, ci)));
                let (b2, d2) = (bits(dst, r1(d, bi)), bits(dst, r3(d, di)));
                let m = limbs(&l, M + 2 * (8 * diag + 2 * q + h % 2)).map(Into::into);
                let mut t = b.when(round.clone());
                add3(&mut t, &a2, &a, &pack::<AB>(&bb), &m);
                let x = xor_limbs::<AB>(&dd, &d2, rot_d);
                for (k, x) in x.into_iter().enumerate() { t.assert_eq(a2[k], x); }
                add2(&mut t, &c2, &c, &pack::<AB>(&d2));
                let x = xor_limbs::<AB>(&bb, &b2, rot_b);
                for (k, x) in x.into_iter().enumerate() { t.assert_eq(c2[k], x); }
            }
        }

        // Row 7: cells of state 1 hold the bits of v[0..4], v[8..12] and the limbs of the digest.
        let digest = |i: usize| if i < 4 { r0(1, i) } else { r2(1, i - 4) };
        {
            let mut t = b.when(last);
            for i in 0..4 {
                let (v0, v8) = (bits(&l, r1(1, i)), bits(&l, r3(1, i)));
                let (p0, p8) = (pack::<AB>(&v0), pack::<AB>(&v8));
                let lo = xor_limbs::<AB>(&v0, &v8, 0);
                let hi = xor_limbs::<AB>(&bits(&l, r1(0, i)), &bits(&l, r3(0, i)), 0);
                for k in 0..2 {
                    t.assert_eq(l[r0(0, i) + k], p0[k].clone());
                    t.assert_eq(l[r2(0, i) + k], p8[k].clone());
                    t.assert_eq(l[digest(i) + k], lo[k].clone());
                    t.assert_eq(l[digest(4 + i) + k], hi[k].clone());
                }
            }
        }

        // ---- How the steps hang together ----
        let skip: AB::Expr = l[MAP_SKIP].into();
        let active: AB::Expr = AB::Expr::ONE - skip.clone();
        b.when(sel(Sel::MapKeep)).assert_eq(n[MAP_SKIP], l[MAP_SKIP]);
        // Once padded skip starts on a map path, every higher level of that map stays skipped
        b.when(sel(Sel::MapUpdate)).assert_zero(skip.clone() * (AB::Expr::ONE - n[MAP_SKIP].into()));

        for i in 0..8 {
            for k in 0..2 {
                let h = l[digest(i) + k];
                let (lc, rc) = (2 * i + k, 16 + 2 * i + k);
                b.when(sel(Sel::Held)).assert_eq(l[M + lc], l[HELD + lc]);
                b.when_transition().assert_eq(n[HELD + lc], l[HELD + lc]);
                b.when(sel(Sel::Other)).assert_eq(l[M + lc], l[OTHER + lc]);
                b.when_transition().assert_eq(n[OTHER + lc], l[OTHER + lc]);
                b.when(sel(Sel::SaveOther)).assert_eq(l[OTHER + lc], h);
                b.when(sel(Sel::Context)).assert_eq(l[M + rc], pv[at::CONTEXT + lc].clone());
                if i < 7 {
                    b.when(sel(Sel::ContextSeat)).assert_eq(l[M + rc], pv[at::CONTEXT + lc].clone());
                } else {
                    let seat_limb = if k == 0 { l[SEAT_LO] } else { l[SEAT_HI] };
                    b.when(sel(Sel::ContextSeat)).assert_eq(l[M + rc], seat_limb);
                }
                b.when(sel(Sel::HeadPlace)).assert_eq(l[M + lc], AB::Expr::from_u16((hp_words[i] >> (16 * k)) as u16));
                b.when(sel(Sel::Zero)).assert_zero(l[M + rc]);
                b.when(sel(Sel::Left)).assert_eq(n[M + lc], h);
                b.when(sel(Sel::Right)).assert_eq(n[M + rc], h);
                // left or right by the turn that was read on this row (lists)
                let mut t = b.when(sel(Sel::Turn));
                t.when(l[DIR]).assert_eq(n[M + rc], h);
                t.when(AB::Expr::ONE - l[DIR].into()).assert_eq(n[M + lc], h);
                b.when(sel(Sel::Root)).assert_eq(h, pv[at::ROOT + lc].clone());
                b.when(sel(Sel::Mark)).assert_eq(h, pv[at::MARK + lc].clone());

                // Padded map-path wiring (`CARRY_HASH` + `MAP_SKIP`)
                b.when(sel(Sel::MapStart)).assert_eq(n[CARRY_HASH + lc], h);
                {
                    let mut mf = b.when(sel(Sel::MapFeed));
                    mf.when(l[DIR]).assert_eq(l[M + rc], l[CARRY_HASH + lc]);
                    mf.when(AB::Expr::ONE - l[DIR].into()).assert_eq(l[M + lc], l[CARRY_HASH + lc]);
                }
                b.when(sel(Sel::MapKeep)).assert_eq(n[CARRY_HASH + lc], l[CARRY_HASH + lc]);
                let next_map_hash = active.clone() * h.into() + skip.clone() * l[CARRY_HASH + lc].into();
                b.when(sel(Sel::MapUpdate)).assert_eq(n[CARRY_HASH + lc], next_map_hash.clone());
                b.when(sel(Sel::MapEnd)).assert_eq(n[M + lc], next_map_hash.clone());
                b.when(sel(Sel::MapRoot)).assert_eq(next_map_hash, pv[at::ROOT + lc].clone());
            }
        }

        // Seat number reconstructed from Merkle path turns (bits 0..depth).
        b.when_first_row().assert_zero(l[SEAT_LO]);
        b.when_first_row().assert_zero(l[SEAT_HI]);
        b.when_transition().assert_eq(n[SEAT_LO], l[SEAT_LO].into() + l[DIR].into() * per[P_TURN_LO].clone());
        b.when_transition().assert_eq(n[SEAT_HI], l[SEAT_HI].into() + l[DIR].into() * per[P_TURN_HI].clone());

        // ---- What the records say ----
        let word = |w: usize, k: usize| -> AB::Expr { l[M + 2 * w + k].into() }; // on row 0
        // Words the check needs stand still from the first row to the last.
        for c in NOTE..FIT { b.when_transition().assert_eq(n[c], l[c]); }
        b.assert_bool(l[TIMED]);
        b.assert_bools(bits(&l, ENDING_ACTIVE));
        b.assert_bools(bits(&l, ENDING_ACTIVE + 32));
        for c in BORROW..FIT { b.assert_bool(l[c]); }
        for k in 0..2 {
            b.when(sel(Sel::Seat)).assert_eq(l[NOTE + k], word(12, k));
            b.when(sel(Sel::Seat)).assert_eq(l[NOTE + 2 + k], word(13, k));
            b.when(sel(Sel::Seat)).assert_eq(l[NOTE + 4 + k], word(14, k));
            b.when(sel(Sel::Head) + sel(Sel::First)).assert_eq(l[NOTE + k], word(11, k));
            b.when(sel(Sel::Head)).assert_eq(word(12, k), pv[at::KIND + k].clone());
            b.when(sel(Sel::Head)).assert_eq(word(15, k), pv[at::TO + k].clone());
            b.when(sel(Sel::Seat)).assert_zero(word(15, k));
        }

        // `MapTop`: right half of `K_TOP` is `[Kind::Map (1), row_count (1..15), 0, ..., 0]`
        let row_count_expr: AB::Expr = l[ROW_COUNT].into()
            + l[ROW_COUNT + 1].into() * AB::Expr::TWO
            + l[ROW_COUNT + 2].into() * AB::Expr::from_u8(4)
            + l[ROW_COUNT + 3].into() * AB::Expr::from_u8(8);
        {
            let mut mt = b.when(sel(Sel::MapTop));
            mt.assert_eq(word(8, 0), AB::Expr::ONE + AB::Expr::from_u32(256) * row_count_expr.clone());
            mt.assert_zero(word(8, 1));
            for w in 9..16 {
                mt.assert_zero(word(w, 0));
                mt.assert_zero(word(w, 1));
            }
        }

        // `Balance`: 17-byte CBOR byte string `[0x50, bal_u96_le(12B), 0, 0, 0, 0]` (`len = 17`)
        {
            let mut bal = b.when(sel(Sel::Balance));
            // Byte 0 of m[0] == 0x50 (0b0101_0000 in LSB-first bits: bits 4 and 6 are 1, others 0)
            for bit_i in 0..8 {
                let want = ((0x50u8 >> bit_i) & 1) == 1;
                if want { bal.assert_one(l[MB + bit_i]); } else { bal.assert_zero(l[MB + bit_i]); }
            }
            bal.assert_zero(word(3, 1));
            for w in 4..8 {
                bal.assert_zero(word(w, 0));
                bal.assert_zero(word(w, 1));
            }
        }

        // Cohorts: the bits of words 8 to 11 come by on rows 7, 5, 3 and 6 (the cycles of the word permutation).
        // Forbidden cohorts (e.g. COHORT_AGENT) are rejected unconditionally in both untimed `cohorts` and timed `ending`,
        // regardless of `TIMED`. Required cohorts use AND semantics (`FIT == sum(required_cohorts)`), where a timed bit
        // counts only if `TIMED == 1` (forcing the `note >= at` expiry check).
        let masked_sum = |from: usize, base: usize| -> AB::Expr {
            (0..32).map(|i| l[from + i].into() * pv[base + i].clone()).sum()
        };
        b.when(sel(Sel::Seat7)).assert_zero(masked_sum(MB + 32, at::FORBIDDEN));
        b.when(sel(Sel::Seat5)).assert_zero(masked_sum(MB, at::FORBIDDEN + 32));
        b.when(sel(Sel::Seat3)).assert_zero(masked_sum(MB, at::FORBIDDEN));
        b.when(sel(Sel::Seat6)).assert_zero(masked_sum(MB, at::FORBIDDEN + 32));
        {
            let mut t3 = b.when(sel(Sel::Seat3));
            for i in 0..32 {
                t3.assert_eq(l[ENDING_ACTIVE + i], l[MB + i].into() * l[TIMED].into());
            }
        }
        {
            let mut t6 = b.when(sel(Sel::Seat6));
            for i in 0..32 {
                t6.assert_eq(l[ENDING_ACTIVE + 32 + i], l[MB + i].into() * l[TIMED].into());
            }
        }
        let active_or = |from: usize, half: usize| -> AB::Expr {
            (0..32).map(|i| {
                let c: AB::Expr = l[from + i].into();
                let e: AB::Expr = l[ENDING_ACTIVE + 32 * half + i].into();
                (c.clone() + e.clone() - c * e) * pv[at::COHORTS + 32 * half + i].clone()
            }).sum()
        };
        let more = sel(Sel::Seat7) * active_or(MB + 32, 0) + sel(Sel::Seat5) * active_or(MB, 1);
        b.when_first_row().assert_zero(l[FIT]);
        b.when_transition().assert_eq(n[FIT], l[FIT].into() + more);

        // Sums: a message's amount (6 limbs); a running total delta (6 limbs); or 17-byte Balance `256*bal + 0x50` (7 limbs).
        for i in 0..7 {
            let bal_limb = word(i / 2, i % 2);
            let add = if i < 6 {
                let (amount, total) = (word(8 + i / 2, i % 2), word(12 + i / 2, i % 2));
                sel(Sel::Head) * amount.clone()
                    + sel(Sel::First) * (amount - total.clone())
                    + sel(Sel::Last) * total
                    + sel(Sel::Balance) * bal_limb
            } else {
                sel(Sel::Balance) * bal_limb
            };
            b.when_first_row().assert_zero(l[SUM + i]);
            b.when_transition().assert_eq(n[SUM + i], l[SUM + i].into() + add);
        }

        // ---- The check ----
        // Its words are free but have 32 bits each (above), so a difference that equals one is not negative.
        let mut t = b.when(sel(Sel::Check));
        if self.shape.balance() {
            // Balance check: 256 * bal + 0x50 == 256 * least + 0x50 + diff (over Z, zero wraparound in BabyBear).
            // `diff` (7 limbs) stands in words 2..5 (`word(2,0)..word(5,0)`, with `word(5,1) == 0`).
            // 6 non-negative 9-bit borrows `b_0..b_5` in `[0, 511]` sit in `MB[0..54]` (bits of m[0], m[1]).
            t.assert_zero(word(5, 1));
            let borrow9 = |idx: usize| -> AB::Expr {
                pack_bits_le(l[MB + 9 * idx..MB + 9 * idx + 9].iter().copied())
            };
            for i in 0..7 {
                let b_in = if i == 0 { AB::Expr::ZERO } else { borrow9(i - 1) };
                let b_out = if i == 6 { AB::Expr::ZERO } else { borrow9(i) };
                let diff_i = word(2 + i / 2, i % 2);
                let rhs = (if i == 0 { AB::Expr::from_u32(0x50) } else { AB::Expr::ZERO })
                    + (if i < 6 { AB::Expr::from_u32(256) * pv[at::LEAST + i].clone() } else { AB::Expr::ZERO })
                    + diff_i
                    + b_in;
                t.assert_eq(l[SUM + i].into() + two16.clone() * b_out, rhs);
            }
        } else {
            let seat = self.shape.seat();
            if seat {
                let required_count: AB::Expr = (0..64).map(|i| pv[at::COHORTS + i].clone()).sum();
                t.assert_one(l[FIT].into() * l[INVERSE].into());
                t.assert_eq(l[FIT], required_count);
            }
            if self.shape.map_message() { t.assert_one(row_count_expr * l[INVERSE].into()); }
            // the end, if one is needed, or the date, is at least `at`: note = at + word 3
            let (c0, c1): (AB::Expr, AB::Expr) = (l[BORROW].into(), l[BORROW + 1].into());
            let gate: AB::Expr = if seat { l[TIMED].into() } else { AB::Expr::ONE };
            {
                let mut t = t.when(gate);
                t.assert_eq(l[NOTE].into() + two16.clone() * c0.clone(), pv[at::AT].clone() + word(3, 0));
                t.assert_eq(l[NOTE + 1], pv[at::AT + 1].clone() + word(3, 1) + c0);
            }
            // the secret counts since before `before`: before = since + 1 + word 4
            if seat {
                t.assert_eq(pv[at::BEFORE].clone() + two16.clone() * c1.clone(), l[NOTE + 2].into() + AB::Expr::ONE + word(4, 0));
                t.assert_eq(pv[at::BEFORE + 1].clone(), l[NOTE + 3].into() + word(4, 1) + c1);
                // a member for long enough: member = member since + word 5
                let c2: AB::Expr = l[BORROW + 2].into();
                t.assert_eq(pv[at::MEMBER].clone() + two16.clone() * c2.clone(), l[NOTE + 4].into() + word(5, 0));
                t.assert_eq(pv[at::MEMBER + 1].clone(), l[NOTE + 5].into() + word(5, 1) + c2);
            }
            // sum = least + words 0 to 2, limb by limb, with carries from -4 to 3
            let carry = |i: usize| -> AB::Expr {
                if i == 0 || i == 6 { return AB::Expr::ZERO; }
                let c = CARRY + 3 * (i - 1);
                l[c].into() + l[c + 1].into() * AB::Expr::TWO + l[c + 2].into() * AB::Expr::from_u8(4) - AB::Expr::from_u8(4)
            };
            for i in 0..6 {
                t.assert_eq(l[SUM + i].into() + carry(i), pv[at::LEAST + i].clone() + word(i / 2, i % 2) + two16.clone() * carry(i + 1));
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------- the prover's side

/// One place in a list: the record, the salt of its blind (private lists only), the digests beside the path from below, and its number.
#[derive(Clone, Debug)]
pub struct Opened { pub record: [u8; 64], pub salt: Option<[u8; 32]>, pub beside: Vec<[u8; 32]>, pub number: u64 }

/// Padded map-path witness: `real_depth` real `MAP_INNER` steps (bottom-up), padded to `beside.len()`.
#[derive(Clone, Debug)]
pub struct MapOpened {
    pub place: [u8; 32],
    pub salt: [u8; 32],
    pub real_depth: usize,
    /// Bitmask of turn directions (bit `l` = 1 means running digest goes right at bottom-up level `l`).
    pub dirs: u64,
    pub beside: Vec<[u8; 32]>,
}

/// Extra witness fields for `Shape::MapMessage` and `Shape::Balance`.
#[derive(Clone, Debug, Default)]
pub struct MapSecret {
    /// For `MapMessage`: row map count (`1..=15`) and padded path of `head` inside the row map.
    pub row_count: u8,
    pub row_real_depth: usize,
    pub row_dirs: u64,
    pub row_beside: Vec<[u8; 32]>,
    pub head_salt: [u8; 32],
    /// Outer map path (`out/<receiver>` for `MapMessage`, or balance map for `Balance`).
    pub outer: Option<MapOpened>,
    /// For `Balance`: 17-byte canonical CBOR balance value `[0x50, bal_u96_le, 0, 0, 0, 0]`.
    pub balance_cbor17: [u8; 17],
}

/// What only the prover knows. `held`: the member's secret that the mark comes from, or the salt of the message's place.
#[derive(Clone, Debug)]
pub struct Secret {
    pub held: [u8; 32],
    pub places: Vec<Opened>,
    /// The other half of a seat.
    pub named: [u8; 32],
    /// The other half of the commitment in a seat: `list::lasting` of the secret that stays; or, where the mark comes from that one, the secret that changes.
    pub other: [u8; 32],
    /// Extra map-path witness for `MapMessage` and `Balance` (default empty for list shapes).
    pub map: MapSecret,
}

fn put32<F: PrimeField64>(row: &mut [F], at: usize, x: u32) {
    row[at] = F::from_u16(x as u16);
    row[at + 1] = F::from_u16((x >> 16) as u16);
}
fn putst<F: PrimeField64>(row: &mut [F], s: usize, v: &[u32; 16]) {
    for i in 0..4 {
        put32(row, r0(s, i), v[i]);
        row[r1(s, i)..r1(s, i) + 32].copy_from_slice(&u32_to_bits_le::<F>(v[4 + i]));
        put32(row, r2(s, i), v[8 + i]);
        row[r3(s, i)..r3(s, i) + 32].copy_from_slice(&u32_to_bits_le::<F>(v[12 + i]));
    }
}
fn half(b: &[u8]) -> Words { words(b.try_into().unwrap()) }

/// Fills the table as an honest prover does. If the statement is false the table does not satisfy the constraints, and no checker takes the proof.
pub fn trace<F: PrimeField64>(shape: Shape, public: &Public, secret: &Secret) -> (RowMajorMatrix<F>, [u8; 32], [u8; 32]) {
    trace_in(crate::PARAMS.steps(shape), shape, public, secret)
}
pub fn trace_in<F: PrimeField64>(steps: usize, shape: Shape, public: &Public, secret: &Secret) -> (RowMajorMatrix<F>, [u8; 32], [u8; 32]) {
    let plan = padded(shape, steps);
    let mut vals = F::zero_vec(WIDTH * 8 * plan.len());
    let held = words(&secret.held);
    let (mut root, mut mark) = ([0; 32], [0; 32]);
    let hp_words = words(&head_place());

    // numbers the check needs
    let field = |r: &[u8; 64], w: usize| u32::from_le_bytes(r[4 * w..4 * w + 4].try_into().unwrap());
    let wide = |r: &[u8; 64], w: usize| field(r, w) as i128 | (field(r, w + 1) as i128) << 32 | (field(r, w + 2) as i128) << 64;
    let limb = |x: i128, i: usize| ((x >> (16 * i)) & 0xffff) as i64;
    let (mut note, mut timed, mut ending_active, mut fits) = ([0u32; 3], false, 0u64, 0u32);
    let mut sums = [0i64; 7];
    let mut check = [0u32; 16];
    let mut borrow = [false; 3];
    let mut carries = [0i64; 7];
    let row_count = if shape.map_message() { secret.map.row_count } else { 0 };

    match shape {
        Shape::Seat { .. } | Shape::Lasting { .. } => {
            let r = &secret.places[0].record;
            let mask = |w: usize| field(r, w) as u64 | ((field(r, w + 1) as u64) << 32);
            let (seat_cohorts, seat_ending) = (mask(8), mask(10));
            note = [field(r, 12), field(r, 13), field(r, 14)];
            timed = (public.cohorts & !seat_cohorts) != 0;
            ending_active = if timed { seat_ending } else { 0 };
            fits = ((seat_cohorts | ending_active) & public.cohorts).count_ones();
        }
        Shape::Message { .. } | Shape::MapMessage { .. } => {
            let h = &secret.places[0].record;
            note[0] = field(h, 11);
            for i in 0..6 { sums[i] = limb(wide(h, 8), i); }
            if shape.map_message() { fits = row_count as u32; }
        }
        Shape::Total { .. } => {
            let (a, z) = (&secret.places[0].record, &secret.places[1].record);
            note[0] = field(a, 11);
            for i in 0..6 { sums[i] = limb(wide(z, 12), i) - limb(wide(a, 12), i) + limb(wide(a, 8), i); }
        }
        Shape::Balance { .. } => {
            let mut b17 = [0u8; 64];
            b17[..17].copy_from_slice(&secret.map.balance_cbor17);
            for i in 0..7 {
                sums[i] = u16::from_le_bytes([b17[2 * i], b17[2 * i + 1]]) as i64;
            }
            let mut bal_bytes = [0u8; 16];
            bal_bytes[..12].copy_from_slice(&b17[1..13]);
            let bal = u128::from_le_bytes(bal_bytes) as i128;
            let least = public.least as i128;
            let diff_shifted = (bal - least).max(0) * 256;
            let mut diff_limbs = [0u16; 7];
            for i in 0..7 { diff_limbs[i] = ((diff_shifted >> (16 * i)) & 0xffff) as u16; }
            check[2] = diff_limbs[0] as u32 | ((diff_limbs[1] as u32) << 16);
            check[3] = diff_limbs[2] as u32 | ((diff_limbs[3] as u32) << 16);
            check[4] = diff_limbs[4] as u32 | ((diff_limbs[5] as u32) << 16);
            check[5] = diff_limbs[6] as u32;
            // Compute 6 non-negative 9-bit borrows packed into check[0], check[1] (54 bits)
            let mut b_in = 0i64;
            let mut packed_borrows = 0u64;
            for i in 0..6 {
                let l_i = ((public.least >> (16 * i)) & 0xffff) as i64;
                let rhs = (if i == 0 { 0x50 } else { 0 }) + 256 * l_i + diff_limbs[i] as i64 + b_in;
                let b_out = ((rhs - sums[i]) >> 16).clamp(0, 511);
                packed_borrows |= (b_out as u64) << (9 * i);
                b_in = b_out;
            }
            check[0] = packed_borrows as u32;
            check[1] = (packed_borrows >> 32) as u32;
        }
    }

    if !shape.balance() {
        let least = public.least as i128;
        let over = (0..6).rev().fold(0i128, |a, i| (a << 16) + sums[i] as i128) - least;
        for i in 0..3 { check[i] = (over >> (32 * i)) as u32; }
        check[3] = note[0].wrapping_sub(public.at);
        check[4] = public.before.wrapping_sub(note[1]).wrapping_sub(1);
        check[5] = public.member.wrapping_sub(note[2]);
        borrow = [
            (public.at & 0xffff) + (check[3] & 0xffff) > 0xffff,
            (note[1] & 0xffff) + 1 + (check[4] & 0xffff) > 0xffff,
            (note[2] & 0xffff) + (check[5] & 0xffff) > 0xffff,
        ];
        for i in 0..5 {
            let d = (check[i / 2] >> (16 * (i % 2)) & 0xffff) as i64;
            carries[i + 1] = (sums[i] + carries[i] - limb(least, i) - d) >> 16;
        }
    }

    // Track state across steps (list paths AND padded map paths)
    let (mut fed, mut other_saved, mut place, mut level) = ([0u32; 8], [0u32; 8], 0usize, 0usize);
    let mut carry_hash = [0u32; 8];
    let mut map_phase = 0usize; // 0 = first map (row map for MapMessage, outer map for Balance), 1 = outer map for MapMessage
    let mut map_level = 0usize;

    for (step, block) in plan.iter().zip(vals.chunks_mut(8 * WIDTH)) {
        let open = secret.places.get(place);
        let list_inner = step.key == words(&chronolog_tree::keys::LIST_INNER);
        let map_inner = matches!(step.to, To::MapStep | To::MapEnd | To::MapRoot);
        let turned = list_inner && open.is_some_and(|o| o.number >> level & 1 == 1);

        // Determine active/skip & direction for padded map steps
        let (is_skip, map_dir, map_sib): (bool, bool, Words) = if map_inner {
            let is_row_map = shape.map_message() && map_phase == 0;
            let (real_d, dirs, beside_slice): (usize, u64, &[[u8; 32]]) = if is_row_map {
                (secret.map.row_real_depth, secret.map.row_dirs, &secret.map.row_beside)
            } else {
                let outer = secret.map.outer.as_ref().expect("MapOpened required");
                (outer.real_depth, outer.dirs, &outer.beside)
            };
            let skip = map_level >= real_d;
            let dir = !skip && ((dirs >> map_level) & 1 == 1);
            let sib = beside_slice.get(map_level).map(words).unwrap_or([0; 8]);
            (skip, dir, sib)
        } else {
            (false, false, [0; 8])
        };

        let (left, right): (Words, Words) = match step.is {
            Is::Check => (half(&check.map(u32::to_le_bytes).concat()[..32]), [0; 8]),
            Is::Seat => (fed, half(&open.unwrap().record[32..])),
            Is::Head | Is::First | Is::Last => { let r = &open.unwrap().record; (half(&r[..32]), half(&r[32..])) }
            Is::Balance => {
                let mut b = [0u8; 64];
                b[..17].copy_from_slice(&secret.map.balance_cbor17);
                (half(&b[..32]), half(&b[32..]))
            }
            Is::MapTop => {
                let mut r = [0u32; 8];
                r[0] = 1u32 | ((row_count as u32) << 8);
                (fed, r)
            }
            Is::Plain if list_inner => {
                let beside = words(&open.unwrap().beside[level]);
                if turned { (beside, fed) } else { (fed, beside) }
            }
            Is::Plain if map_inner => {
                if map_dir { (map_sib, carry_hash) } else { (carry_hash, map_sib) }
            }
            Is::Plain if step.key == words(&chronolog_tree::keys::MAP_LEAF) => {
                let l_words = if step.left == Half::HeadPlace {
                    hp_words
                } else {
                    words(&secret.map.outer.as_ref().expect("MapOpened required").place)
                };
                (l_words, fed)
            }
            Is::Plain if step.key == words(&chronolog_tree::keys::BLIND) => {
                let salt_words = if step.left == Half::Held {
                    held
                } else if shape.map_message() {
                    words(&secret.map.head_salt)
                } else if shape.balance() {
                    words(&secret.map.outer.as_ref().expect("MapOpened required").salt)
                } else {
                    words(&open.unwrap().salt.unwrap())
                };
                (salt_words, fed)
            }
            Is::Plain if step.key == words(&crate::seat::CHANGING) && step.left == Half::Witness => (words(&secret.other), [0; 8]),
            Is::Plain if step.key == words(&chronolog_tree::keys::COMMITMENT) => {
                if step.left == Half::Other { (other_saved, fed) } else { (fed, words(&secret.other)) }
            }
            Is::Plain => (
                match step.left {
                    Half::Held => held,
                    Half::Other => other_saved,
                    Half::HeadPlace => hp_words,
                    Half::Fed => fed,
                    _ => [0; 8],
                },
                match step.right {
                    Half::Context => words(&public.context),
                    Half::ContextSeat => {
                        let mut ctx = public.context;
                        ctx[28..32].copy_from_slice(&(secret.places[0].number as u32).to_le_bytes());
                        words(&ctx)
                    }
                    Half::Fed => fed,
                    Half::Witness => words(&secret.named),
                    _ => [0; 8],
                },
            ),
        };
        let mut m: [u32; 16] = core::array::from_fn(|i| if i < 8 { left[i] } else { right[i - 8] });
        let k = step.key;
        let mut v: [u32; 16] = [k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7], IV[0], IV[1], IV[2], IV[3], 0, 0, step.len, FLAGS];
        for (r, row) in block.chunks_mut(WIDTH).enumerate() {
            for i in 0..16 { put32(row, M + 2 * i, m[i]); }
            row[MB..MB + 32].copy_from_slice(&u32_to_bits_le::<F>(m[0]));
            row[MB + 32..MB + 64].copy_from_slice(&u32_to_bits_le::<F>(m[1]));
            putst(row, 0, &v);
            if map_inner {
                row[MAP_SKIP] = F::from_bool(is_skip);
                for i in 0..8 { put32(row, CARRY_HASH + 2 * i, carry_hash[i]); }
                if r == 0 { row[DIR] = F::from_bool(map_dir); }
            }
            if r < 7 {
                for h in 0..4 {
                    let diag = h / 2;
                    let (rd, rb) = if h % 2 == 0 { (16, 12) } else { (8, 7) };
                    for q in 0..4 {
                        let (b, c, d) = (4 + (q + diag) % 4, 8 + (q + 2 * diag) % 4, 12 + (q + 3 * diag) % 4);
                        v[q] = v[q].wrapping_add(v[b]).wrapping_add(m[8 * diag + 2 * q + h % 2]);
                        v[d] = (v[d] ^ v[q]).rotate_right(rd);
                        v[c] = v[c].wrapping_add(v[d]);
                        v[b] = (v[b] ^ v[c]).rotate_right(rb);
                    }
                    if h < 3 { putst(row, h + 1, &v); }
                }
                m = PERM.map(|i| m[i]);
            } else {
                fed = core::array::from_fn(|i| v[i] ^ v[i + 8]);
                for i in 0..4 {
                    row[r1(1, i)..r1(1, i) + 32].copy_from_slice(&u32_to_bits_le::<F>(v[i]));
                    row[r3(1, i)..r3(1, i) + 32].copy_from_slice(&u32_to_bits_le::<F>(v[8 + i]));
                    put32(row, r0(1, i), fed[i]);
                    put32(row, r2(1, i), fed[4 + i]);
                }
                // the turn of the next level is read here (list shapes)
                let next = if list_inner { level + 1 } else { 0 };
                if step.to == To::Turn { row[DIR] = F::from_bool(open.is_some_and(|o| o.number >> next & 1 == 1)); }
            }
        }
        if step.to == To::SaveOther { other_saved = fed; }
        if step.to == To::Mark { mark = bytes(&fed); }
        if list_inner { level += 1; }
        if step.to == To::Root { root = bytes(&fed); place += 1; level = 0; }
        if step.to == To::MapStart {
            carry_hash = fed;
            map_level = 0;
        }
        if map_inner {
            let next_h = if is_skip { carry_hash } else { fed };
            carry_hash = next_h;
            map_level += 1;
            if step.to == To::MapEnd {
                fed = next_h;
                map_phase += 1;
                map_level = 0;
            }
            if step.to == To::MapRoot {
                root = bytes(&next_h);
                map_phase += 1;
                map_level = 0;
            }
        }
    }

    // the columns beside the hash
    let (mut fit, mut sum) = (F::ZERO, [F::ZERO; 7]);
    let (mut seat_lo, mut seat_hi, mut turn_bit) = (0u32, 0u32, 0usize);
    let cohorts: Vec<F> = (0..64).map(|i| F::from_bool(public.cohorts >> i & 1 == 1)).collect();
    for (r, row) in vals.chunks_mut(WIDTH).enumerate() {
        let step = &plan[r / 8];
        for i in 0..8 { put32(row, HELD + 2 * i, held[i]); }
        for i in 0..8 { put32(row, OTHER + 2 * i, other_saved[i]); }
        row[SEAT_LO] = F::from_u32(seat_lo);
        row[SEAT_HI] = F::from_u32(seat_hi);
        if shape.seat() && r % 8 == 7 && step.to == To::Turn {
            if secret.places[0].number >> turn_bit & 1 == 1 {
                if turn_bit < 16 { seat_lo += 1u32 << turn_bit; }
                else if turn_bit < 32 { seat_hi += 1u32 << (turn_bit - 16); }
            }
            turn_bit += 1;
        }
        put32(row, NOTE, note[0]);
        put32(row, NOTE + 2, note[1]);
        put32(row, NOTE + 4, note[2]);
        row[TIMED] = F::from_bool(timed);
        for i in 0..64 { row[ENDING_ACTIVE + i] = F::from_bool(((ending_active >> i) & 1) == 1); }
        row[INVERSE] = F::from_u32(fits).try_inverse().unwrap_or(F::ZERO);
        for k in 0..3 { row[BORROW + k] = F::from_bool(borrow[k]); }
        for i in 0..5 {
            let c = (carries[i + 1] + 4).clamp(0, 7) as u32;
            for k in 0..3 { row[CARRY + 3 * i + k] = F::from_bool(c >> k & 1 == 1); }
        }
        for k in 0..4 { row[ROW_COUNT + k] = F::from_bool((row_count >> k) & 1 == 1); }
        row[FIT] = fit;
        row[SUM..SUM + 7].copy_from_slice(&sum);
        let active_count = |from: usize, h: usize, row: &[F]| -> F {
            (0..32).map(|i| {
                let c = row[from + i];
                let e = row[ENDING_ACTIVE + 32 * h + i];
                (c + e - c * e) * cohorts[32 * h + i]
            }).sum()
        };
        match (step.is, r % 8) {
            (Is::Seat, 7) => fit += active_count(MB + 32, 0, row),
            (Is::Seat, 5) => fit += active_count(MB, 1, row),
            (Is::Head, 0) => for i in 0..6 { sum[i] += row[M + 16 + i]; },
            (Is::First, 0) => for i in 0..6 { sum[i] += row[M + 16 + i] - row[M + 24 + i]; },
            (Is::Last, 0) => for i in 0..6 { sum[i] += row[M + 24 + i]; },
            (Is::Balance, 0) => for i in 0..7 { sum[i] += row[M + i]; },
            _ => {}
        }
    }
    let _ = ROW_MAP_DEPTH;
    (RowMajorMatrix::new(vals, WIDTH), root, mark)
}

/// Cells that no statement rests on, for the mutation test: states 2 and 3 on row 7, the turn on a row that reads none, and columns another shape
/// uses. `bit`: the change was from one bit to the other. Any other value is refused in these places too, since a bit has to be one.
pub fn free(shape: Shape, step: usize, row: usize, col: usize, bit: bool) -> bool {
    let spare = |s: usize| (r1(s, 0)..r2(s, 0)).contains(&col) || (r3(s, 0)..(s + 1) * ST).contains(&col);
    let plan = shape.plan();
    let s_opt = plan.get(step);
    let turns = row == 7 && s_opt.is_some_and(|s| s.to == To::Turn);
    let map_step = s_opt.is_some_and(|s| matches!(s.to, To::MapStep | To::MapEnd | To::MapRoot));
    let map_dir = row == 0 && map_step;
    if bit && (row == 7 && (spare(2) || spare(3)) || col == DIR && !turns && !map_dir || col == MAP_SKIP && !map_step) { return true; }
    let limb = |s: usize| (r0(s, 0)..r1(s, 0)).contains(&col) || (r2(s, 0)..r3(s, 0)).contains(&col);
    let unused_map_cols = !map_step && (CARRY_HASH..CARRY_HASH + 16).contains(&col);
    let idle = match shape {
        Shape::Lasting { .. } => col == SUM + 6 || (MAP_SKIP..WIDTH).contains(&col),
        Shape::Seat { .. } => (OTHER..OTHER + 16).contains(&col) || col == SUM + 6 || (MAP_SKIP..WIDTH).contains(&col),
        Shape::Message { .. } => (OTHER..OTHER + 16).contains(&col) || (NOTE + 2..=INVERSE).contains(&col) || (BORROW + 1..BORROW + 3).contains(&col) || col == SUM + 6 || (MAP_SKIP..WIDTH).contains(&col),
        Shape::Total { .. } => (HELD..OTHER + 16).contains(&col) || (NOTE + 2..=INVERSE).contains(&col) || (BORROW + 1..BORROW + 3).contains(&col) || col == SUM + 6 || (MAP_SKIP..WIDTH).contains(&col),
        Shape::MapMessage { .. } => (OTHER..OTHER + 16).contains(&col) || (NOTE + 2..INVERSE).contains(&col) || (BORROW + 1..BORROW + 3).contains(&col) || col == SUM + 6 || unused_map_cols,
        Shape::Balance { .. } => (HELD..FIT + 1).contains(&col) || (ROW_COUNT..WIDTH).contains(&col) || unused_map_cols,
    };
    row == 7 && (limb(2) || limb(3)) || idle
}
