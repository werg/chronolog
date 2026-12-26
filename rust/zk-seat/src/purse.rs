//! "Making ready" of a private payment (ledger Spec 13 §10.1, with the points of docs/PROOFS_BY_DESIGN.md §10.6), on the narrow table (thin.rs).
//! NOT REVIEWED; nothing may rely on it.
//!
//! It says: I know the current and the lasting secret in the seat of one person under `seats`. Each mark is made with that person's lasting secret and a
//! coin: one of theirs in the list under `coins`, or an empty one. What is in the coins of one hidden asset and of the fee's equals purse, rest and
//! fee. The purse holds at most what the person's hidden limit says for its asset, and its passes are those of one hidden number j below the hidden
//! number of payments a day. Rest and way back go to the same person, and so does the purse if somebody shows what `open` is the hash of.
use crate::circuit::IV;
use crate::plan::{Words, bytes, words};
use crate::thin::{self, BITS, DIR, M, ROWS, digest_at};
use crate::{Config, Params, Val};
use chronolog_tree::{hash, keys};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::Proof;
use std::borrow::Cow;

pub type D = [u8; 32];
/// Narrower and longer than the seats' table, so a smaller blowup: about as large a proof and half the memory. 100 bits proven.
pub const PARAMS: Params = Params { log_blowup: 3, queries: 64, work: 16 };
pub fn key(name: &str) -> D { *blake3::hash(format!("chronolog/coin-trial/{name}").as_bytes()).as_bytes() }
/// Values in a coin, in a purse, and in the rest. A list of values always has 16 places; what is missing in front is zeros.
pub const VALUES: usize = 16;
pub const PURSE: usize = 32;
pub const DAYS: usize = 7;
pub const LIMITS: usize = 4;
const START: u32 = 1 | 16;
const END: u32 = 2 | 8 | 16; // flags of the first and the last block of a longer record; 27 where it is one block

// Columns beside the hash
const PERSON: usize = thin::WIDTH; // the same on every row
const OWN: usize = PERSON + 16; // hash of lasting secret and person, the same on every row
const KEPT: usize = OWN + 16; // 32 bytes that wait for a later step
const CHAIN: usize = KEPT + 16; // the state between two blocks of a longer record, or its digest
const ASSET: usize = CHAIN + 16; // the hidden asset
const LIMIT: usize = ASSET + 4; // the most that a purse of it may hold
const J: usize = LIMIT + 8; // the purse's number
const N: usize = J + 2; // payments a day
const REAL: usize = N + 2; // whether the coin is in the list
const FEE: usize = REAL + 1; // whether a value is of the fee's asset
const PICK: usize = FEE + 1; // whether this limit is that of the asset
const PICKS: usize = PICK + 1; // how many were
const SA: usize = PICKS + 1; // what goes in less what comes out, of the hidden asset
const SB: usize = SA + 8; // of the fee's asset
const SP: usize = SB + 8; // what is in the purse
pub const WIDTH: usize = SP + 8;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Src { Free, Fed, Own, Kept, Chain, Person, Zero, Want, Pass }
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Is { Plain, Value, Purse, Rest, RestFee, FirstLimit, Limit, Sums, Limits }
const LEFT: u32 = 1; // the digest goes to the left of the next step
const RIGHT: u32 = 2;
const TURN: u32 = 4; // left or right, as DIR says
const UP: u32 = 8; // the kept digest goes to the next step, as DIR says
const OUT: u32 = 16; // it is public
const COINS: u32 = 32; // it is the root of the coins, if the coin is real
const MINE: u32 = 64; // it is `OWN`
const KEEP: u32 = 128;
const LINK: u32 = 256; // it goes into the chain
const LAST: u32 = 512; // the end of a coin
#[derive(Clone, Copy, Debug)]
pub struct Step { key: Words, len: u32, flags: u32, chained: bool, l: Src, r: Src, pub is: Is, pub to: u32, want: Words }

/// How many levels the two lists have, and how many coins of 1 or 2 values and of up to 16 are spent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Form { pub coins: usize, pub seats: usize, pub small: usize, pub large: usize }
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Public {
    pub coins: D, pub seats: D, pub marks: Vec<D>, pub purse: Vec<D>, pub passes: Vec<D>, pub key: D, pub open: D, pub back: D, pub rest_to: D, pub rest: [D; 2],
    pub fee: (u64, u128), pub day: u32, pub purpose: D,
}
#[derive(Clone, Copy, Debug)]
pub struct Value { pub asset: u64, pub amount: u128, pub random: D }
#[derive(Clone, Debug)]
pub struct Coin { pub values: Vec<Value>, pub to: D, pub origin: D, pub real: bool, pub beside: Vec<D>, pub number: u64 }
#[derive(Clone, Debug)]
pub struct Secret {
    pub person: D, pub lasting: D, pub changing: D, pub limits: [(u64, u128); LIMITS], pub daily: u32, pub limit_random: [D; LIMITS], pub beside: Vec<D>, pub number: u64,
    pub coins: Vec<Coin>, pub purse: Vec<Value>, pub j: u32, pub salts: Vec<D>, pub back: D, pub rest_to: D, pub rest: [Value; 2], pub asset: u64,
}

// ---------------------------------------------------------------------------------------------- the records
fn amount_words(asset: u64, x: u128) -> [u32; 6] { [asset as u32, (asset >> 32) as u32, x as u32, (x >> 32) as u32, (x >> 64) as u32, (x >> 96) as u32] }
fn split(m: [u32; 16]) -> (Words, Words) { (m[..8].try_into().unwrap(), m[8..].try_into().unwrap()) }
fn block(l: Words, r: Words) -> [u32; 16] { core::array::from_fn(|i| if i < 8 { l[i] } else { r[i - 8] }) }
fn value_block(v: &Value) -> [u32; 16] { let (a, r) = (amount_words(v.asset, v.amount), words(&v.random)); core::array::from_fn(|i| match i { 0..6 => a[i], 6..14 => r[i - 6], _ => 0 }) }
fn limit_block(s: &Secret, i: usize) -> [u32; 16] {
    let (a, r) = (amount_words(s.limits[i].0, s.limits[i].1), words(&s.limit_random[i]));
    core::array::from_fn(|k| match k { 0..6 => a[k], 6 => if i == 0 { s.daily } else { 0 }, 8.. => r[k - 8], _ => 0 })
}
fn flat(blocks: &[[u32; 16]]) -> Vec<u8> { blocks.iter().flatten().flat_map(|w| w.to_le_bytes()).collect() }
pub fn value(v: &Value) -> D { hash::bytes(&key("value"), &flat(&[value_block(v)])[..56]) }
pub fn sealed(person: &D, random: &D) -> D { hash::pair(&key("to"), person, random) }
/// The digest of a list of up to 16 values, zeros in front.
pub fn values(list: &[D]) -> D { let mut all = vec![0; 32 * (VALUES - list.len())]; all.extend(list.iter().flatten()); hash::bytes(&key("values"), &all) }
pub fn coin(list: &[D], to: &D, origin: &D) -> D { hash::bytes(&key("coin"), &[values(list), *to, *origin].concat()) }
pub fn own(person: &D, lasting: &D) -> D { hash::pair(&key("own"), lasting, person) }
pub fn mark(own: &D, coin: &D) -> D { hash::pair(&key("mark"), own, coin) }
fn pass_right(day: u32, j: u32) -> D { let mut r = [0; 8]; (r[0], r[1]) = (day, j); bytes(&r) }
pub fn pass(own: &D, day: u32, j: u32) -> D { hash::pair(&key("pass"), own, &pass_right(day, j)) }
pub fn seal(pass: &D, salt: &D) -> D { hash::pair(&key("seal"), pass, salt) }
pub fn opener(own: &D, purse: &D) -> D { hash::pair(&key("opener"), own, purse) }
pub fn open(opener: &D) -> D { hash::bytes(&key("open"), opener) }
pub fn commitment(changing: &D, lasting: &D) -> D { hash::pair(&keys::COMMITMENT, &hash::bytes(&key("changing"), changing), &hash::bytes(&key("lasting"), lasting)) }
pub fn seat(s: &Secret) -> D {
    let limits = hash::bytes(&key("limits"), &flat(&(0..LIMITS).map(|i| limit_block(s, i)).collect::<Vec<_>>()));
    hash::pair(&keys::RECORD, &hash::pair(&key("seat"), &commitment(&s.changing, &s.lasting), &limits), &s.person)
}
pub fn climb(leaf: D, beside: &[D], number: u64) -> D {
    beside.iter().enumerate().fold(leaf, |n, (l, b)| if number >> l & 1 == 1 { hash::pair(&keys::LIST_INNER, b, &n) } else { hash::pair(&keys::LIST_INNER, &n, b) })
}
/// The state after seven blocks of zeros under the key of a list of values: where a small coin's list starts.
fn seven_empty() -> Words {
    let mut rows = Val::zero_vec(thin::WIDTH * ROWS);
    let mut state = words(&key("values"));
    for i in 0..7 { state = thin::fill(&mut rows, thin::WIDTH, state, [0; 16], 64, if i == 0 { START } else { 16 }, [0; 4]); }
    state
}

// ---------------------------------------------------------------------------------------------- the steps
impl Form {
    /// The steps, and with a secret also what the prover puts into the halves that nothing else fills, and the bits of the ways.
    fn plan(self, p: Option<&Public>, s: Option<&Secret>) -> Vec<(Step, Words, Words, bool)> {
        let mut out: Vec<(Step, Words, Words, bool)> = vec![];
        let z = [0u32; 8];
        let want = |f: &dyn Fn(&Public) -> D| p.map_or(z, |p| words(&f(p)));
        let give = |f: &dyn Fn(&Secret) -> [u32; 16]| s.map_or((z, z), |s| split(f(s)));
        let one = |k: &D, len: u32, l: Src, r: Src, to: u32| Step { key: words(k), len, flags: 27, chained: false, l, r, is: Is::Plain, to, want: z };
        let mut add = |step: Step, (l, r): (Words, Words), dir: bool| out.push((step, l, r, dir));
        use Src::*;
        // the person's secrets, and their seat
        add(one(&key("own"), 64, Kept, Person, MINE), (z, z), false);
        add(one(&key("lasting"), 32, Kept, Zero, KEEP), (z, z), false);
        add(one(&key("changing"), 32, Free, Zero, LEFT), give(&|s| block(words(&s.changing), z)), false);
        add(one(&keys::COMMITMENT, 64, Fed, Kept, KEEP), (z, z), false);
        for i in 0..LIMITS {
            let last = i + 1 == LIMITS;
            add(Step { flags: if i == 0 { START } else if last { END } else { 16 }, chained: i > 0, is: if i == 0 { Is::FirstLimit } else { Is::Limit },
                key: if i == 0 { words(&key("limits")) } else { z }, ..one(&key("limits"), 64, Free, Free, if last { RIGHT } else { LINK }) }, give(&|s| limit_block(s, i)), false);
        }
        add(one(&key("seat"), 64, Kept, Fed, LEFT), (z, z), false);
        let turn = |s: Option<&Secret>, l: usize| s.is_some_and(|s| s.number >> l & 1 == 1);
        add(one(&keys::RECORD, 64, Fed, Person, TURN), (z, z), turn(s, 0));
        for l in 0..self.seats {
            let last = l + 1 == self.seats;
            let b = s.map_or(z, |s| words(&s.beside[l]));
            add(Step { want: if last { want(&|p| p.seats) } else { z }, ..one(&keys::LIST_INNER, 64, Fed, Fed, if last { OUT } else { TURN }) }, (b, b), !last && turn(s, l + 1));
        }
        // the coins
        for i in 0..self.small + self.large {
            let n = if i < self.small { 2 } else { VALUES };
            for v in 0..n {
                add(Step { is: Is::Value, ..one(&key("value"), 56, Free, Free, if v % 2 == 0 { KEEP } else { RIGHT }) }, give(&|s| value_block(&s.coins[i].values[v])), false);
                if v % 2 == 0 { continue; }
                let (first, last) = (v == 1, v + 1 == n);
                let key = if first && n == VALUES { words(&key("values")) } else if first { seven_empty() } else { z };
                add(Step { key, chained: !first, flags: if last { END } else if first { START } else { 16 }, ..one(&[0; 32], 64, Kept, Fed, LINK) }, (z, z), false);
            }
            add(one(&key("to"), 64, Person, Free, RIGHT), (z, s.map_or(z, |s| words(&s.coins[i].to))), false);
            add(Step { flags: START, ..one(&key("coin"), 64, Chain, Fed, LINK) }, (z, z), false);
            add(Step { flags: END, chained: true, key: z, ..one(&[0; 32], 32, Free, Zero, KEEP | RIGHT) }, (s.map_or(z, |s| words(&s.coins[i].origin)), z), false);
            let turn = |l: usize| s.is_some_and(|s| s.coins[i].number >> l & 1 == 1);
            add(Step { want: want(&|p| p.marks[i]), ..one(&key("mark"), 64, Own, Fed, OUT | UP) }, (z, z), turn(0));
            for l in 0..self.coins {
                let last = l + 1 == self.coins;
                let b = s.map_or(z, |s| words(&s.coins[i].beside[l]));
                add(Step { want: if last { want(&|p| p.coins) } else { z }, ..one(&keys::LIST_INNER, 64, Fed, Fed, if last { COINS | LAST } else { TURN }) }, (b, b), !last && turn(l + 1));
            }
        }
        // the purse
        for v in 0..PURSE { add(Step { is: Is::Purse, want: want(&|p| p.purse[v]), ..one(&key("value"), 56, Free, Free, OUT) }, give(&|s| value_block(&s.purse[v])), false); }
        for d in 0..DAYS {
            add(Step { want: want(&|p| pass_right(p.day + d as u32, 0)), ..one(&key("pass"), 64, Own, Pass, LEFT) }, (z, z), false);
            add(Step { want: want(&|p| p.passes[d]), ..one(&key("seal"), 64, Fed, Free, OUT) }, (z, s.map_or(z, |s| words(&s.salts[d]))), false);
        }
        add(Step { want: want(&|p| p.key), ..one(&key("opener"), 64, Own, Want, LEFT) }, (z, z), false);
        add(Step { want: want(&|p| p.open), ..one(&key("open"), 32, Fed, Zero, OUT) }, (z, z), false);
        add(Step { want: want(&|p| p.back), ..one(&key("to"), 64, Person, Free, OUT) }, (z, s.map_or(z, |s| words(&s.back))), false);
        // the rest
        add(Step { want: want(&|p| p.rest_to), ..one(&key("to"), 64, Person, Free, OUT) }, (z, s.map_or(z, |s| words(&s.rest_to))), false);
        for (v, is) in [Is::Rest, Is::RestFee].into_iter().enumerate() {
            add(Step { is, want: want(&|p| p.rest[v]), ..one(&key("value"), 56, Free, Free, OUT) }, give(&|s| value_block(&s.rest[v])), false);
        }
        // The two checks. `want` of the first: the fee. Words 0 to 4 of the second: what is left of the limit, and of the payments a day
        add(Step { is: Is::Sums, want: p.map_or(z, |p| { let a = amount_words(p.fee.0, p.fee.1); core::array::from_fn(|i| if i < 6 { a[i] } else { 0 }) }), ..one(&key("check"), 64, Free, Free, 0) }, (z, z), false);
        let left = s.map_or(z, |s| {
            let most = s.limits.iter().find(|l| l.0 == s.asset).map_or(0, |l| l.1).wrapping_sub(s.purse.iter().fold(0u128, |n, v| n.wrapping_add(v.amount)));
            let a = amount_words(0, most);
            [a[2], a[3], a[4], a[5], s.daily.wrapping_sub(s.j).wrapping_sub(1), 0, 0, 0]
        });
        add(Step { is: Is::Limits, ..one(&key("check"), 64, Free, Free, 0) }, (left, z), false);
        out
    }
    pub fn used(self) -> usize { self.plan(None, None).len() }
    pub fn steps(self) -> usize { self.used().next_power_of_two() }
    pub fn step(self, i: usize) -> Step { self.plan(None, None)[i].0 }
    fn padded(self, p: Option<&Public>, s: Option<&Secret>) -> Vec<(Step, Words, Words, bool)> {
        let mut plan = self.plan(p, s);
        let z = [0; 8];
        plan.resize(self.steps(), (Step { key: IV, len: 64, flags: 27, chained: false, l: Src::Free, r: Src::Free, is: Is::Plain, to: 0, want: z }, z, z, false));
        plan
    }
}

// ---------------------------------------------------------------------------------------------- the constraints
#[derive(Clone, Copy)]
#[repr(usize)]
enum Sel {
    LOwn, LKept, LChain, LPerson, RZero, RPerson, RKept, RWant, RPass, Value, Purse, Rest, RestFee, FirstLimit, Limit, // row 0
    Left, Right, Turn, Up, Out, Coins, Mine, Keep, Link, Last, // row 31
    A0, A1, B0, B1, P0, P1, Few, // the check rows
}
const SELS: usize = Sel::Few as usize + 1;
const P_WANT: usize = thin::PUBLIC;
const P_SEL: usize = P_WANT + 16;
pub struct PurseAir<F> { periodic: Vec<Vec<F>> }
impl<F: Field> PurseAir<F> {
    pub fn new(form: Form, public: &Public) -> Self {
        let plan: Vec<Step> = form.padded(Some(public), None).into_iter().map(|p| p.0).collect();
        let mut periodic: Vec<Vec<F>> = (0..10).map(|c| (0..ROWS).map(|r| F::from_bool(thin::row_columns(r)[c])).collect()).collect();
        let step = |f: &dyn Fn(&Step) -> u32| plan.iter().flat_map(|s| [F::from_u32(f(s)); ROWS]).collect::<Vec<_>>();
        for i in 0..8 { for k in 0..2 { periodic.push(step(&|s| s.key[i] >> (16 * k) & 0xffff)); } }
        periodic.push(step(&|s| s.len));
        periodic.push(step(&|s| s.flags));
        periodic.push(step(&|s| s.chained as u32));
        for i in 0..8 { for k in 0..2 { periodic.push(step(&|s| s.want[i] >> (16 * k) & 0xffff)); } }
        let on = |row: usize, f: &dyn Fn(&Step) -> bool| plan.iter().flat_map(|s| (0..ROWS).map(move |r| (r, s))).map(|(r, s)| F::from_bool(r == row && f(s))).collect::<Vec<_>>();
        for from in [Src::Own, Src::Kept, Src::Chain, Src::Person] { periodic.push(on(0, &|s| s.l == from)); }
        for from in [Src::Zero, Src::Person, Src::Kept, Src::Want, Src::Pass] { periodic.push(on(0, &|s| s.r == from)); }
        for is in [Is::Value, Is::Purse, Is::Rest, Is::RestFee, Is::FirstLimit] { periodic.push(on(0, &|s| s.is == is)); }
        periodic.push(on(0, &|s| matches!(s.is, Is::FirstLimit | Is::Limit)));
        for to in [LEFT, RIGHT, TURN, UP, OUT, COINS, MINE, KEEP, LINK, LAST] { periodic.push(on(31, &|s| s.to & to != 0)); }
        for r in 28..32 { periodic.push(on(r, &|s| s.is == Is::Sums)); }
        for r in 28..31 { periodic.push(on(r, &|s| s.is == Is::Limits)); }
        let a = amount_words(public.fee.0, 0);
        for i in 0..4 { periodic.push(vec![F::from_u32(a[i / 2] >> (16 * (i % 2)) & 0xffff)]); }
        assert_eq!(periodic.len(), P_SEL + SELS + 4);
        Self { periodic }
    }
}
impl<F: Field> BaseAir<F> for PurseAir<F> {
    fn width(&self) -> usize { WIDTH }
    fn num_periodic_columns(&self) -> usize { self.periodic.len() }
    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> { Cow::Borrowed(&self.periodic) }
}
/// Where word `w` of the message stands on rows 24 to 31.
fn later(w: usize) -> usize { (0..16).find(|&p| (0..6).fold(p, |p, _| crate::circuit::PERM[p]) == w).unwrap() }

impl<AB: AirBuilder> Air<AB> for PurseAir<AB::F> where AB::F: Field {
    fn eval(&self, b: &mut AB) {
        let main = b.main();
        let l: Vec<AB::Var> = main.current_slice().to_vec();
        let n: Vec<AB::Var> = main.next_slice().to_vec();
        let per: Vec<AB::Expr> = b.periodic_values().iter().map(|&x| x.into()).collect();
        let chain: Vec<AB::Expr> = (0..16).map(|k| l[CHAIN + k].into()).collect();
        thin::rules(b, &l, &n, &per, &chain);
        let sel = |s: Sel| per[P_SEL + s as usize].clone();
        let want = |k: usize| per[P_WANT + k].clone();
        let (one, two16) = (AB::Expr::ONE, AB::Expr::from_u32(1 << 16));

        // ---- How the steps hang together ----
        for k in 0..16 {
            let (h, lc, rc) = (l[digest_at(k)], M + k, M + 16 + k);
            for (s, from) in [(Sel::LOwn, OWN), (Sel::LKept, KEPT), (Sel::LChain, CHAIN), (Sel::LPerson, PERSON)] { b.when(sel(s)).assert_eq(l[lc], l[from + k]); }
            for (s, from) in [(Sel::RPerson, PERSON), (Sel::RKept, KEPT)] { b.when(sel(s)).assert_eq(l[rc], l[from + k]); }
            b.when(sel(Sel::RZero)).assert_zero(l[rc]);
            b.when(sel(Sel::RWant)).assert_eq(l[rc], want(k));
            // a pass: the day, the purse's number, zeros
            b.when(sel(Sel::RPass)).assert_eq(l[rc], if k == 2 || k == 3 { l[J + k - 2].into() } else { want(k) });
            b.when(sel(Sel::Left)).assert_eq(n[lc], h);
            b.when(sel(Sel::Right)).assert_eq(n[rc], h);
            for (s, from) in [(Sel::Turn, h), (Sel::Up, l[KEPT + k])] {
                let mut t = b.when(sel(s));
                t.when(l[DIR]).assert_eq(n[rc], from);
                t.when(one.clone() - l[DIR].into()).assert_eq(n[lc], from);
            }
            b.when(sel(Sel::Out)).assert_eq(h, want(k));
            // an empty coin leads nowhere, but its mark is made like any other
            b.when(sel(Sel::Coins)).when(l[REAL]).assert_eq(h, want(k));
            b.when(sel(Sel::Mine)).assert_eq(h, l[OWN + k]);
            for c in [PERSON, OWN] { b.when_transition().assert_eq(n[c + k], l[c + k]); }
            for (s, c) in [(Sel::Keep, KEPT), (Sel::Link, CHAIN)] {
                b.when(sel(s)).assert_eq(n[c + k], h);
                b.when_transition().when(one.clone() - sel(s)).assert_eq(n[c + k], l[c + k]);
            }
        }

        // ---- Amounts, on row 0: words 0 and 1 are the asset, 2 to 5 the amount ----
        for c in ASSET..REAL { b.when_transition().assert_eq(n[c], l[c]); }
        for c in [REAL, FEE, PICK] { b.assert_bool(l[c]); }
        b.when_transition().when(one.clone() - sel(Sel::Last)).assert_eq(n[REAL], l[REAL]);
        let of = |i: usize| -> AB::Expr { l[M + i].into() };
        let fee: AB::Expr = l[FEE].into();
        for k in 0..4 {
            b.when(sel(Sel::Value)).when(one.clone() - fee.clone()).assert_eq(of(k), l[ASSET + k]);
            b.when(sel(Sel::Value)).when(fee.clone()).assert_eq(of(k), want_fee::<AB>(&per, k));
            b.when(sel(Sel::Purse) + sel(Sel::Rest)).assert_eq(of(k), l[ASSET + k]);
            b.when(sel(Sel::RestFee)).assert_eq(of(k), want_fee::<AB>(&per, k));
            b.when(sel(Sel::Limit)).when(l[PICK]).assert_eq(of(k), l[ASSET + k]);
            // the last 8 bytes of a value's block are zeros, since it has 56
            b.when(sel(Sel::Value) + sel(Sel::Purse) + sel(Sel::Rest) + sel(Sel::RestFee)).assert_zero(l[M + 28 + k]);
        }
        for i in 0..8 {
            let x = of(4 + i);
            b.when(sel(Sel::Value)).when(one.clone() - l[REAL].into()).assert_zero(x.clone());
            b.when(sel(Sel::Limit)).when(l[PICK]).assert_eq(x.clone(), l[LIMIT + i]);
            let out = sel(Sel::Purse) + sel(Sel::Rest);
            for (c, more) in [
                (SA, sel(Sel::Value) * (one.clone() - fee.clone()) * x.clone() - out * x.clone()),
                (SB, sel(Sel::Value) * fee.clone() * x.clone() - sel(Sel::RestFee) * x.clone()),
                (SP, sel(Sel::Purse) * x.clone()),
            ] {
                b.when_first_row().assert_zero(l[c + i]);
                b.when_transition().assert_eq(n[c + i], l[c + i].into() + more);
            }
        }
        b.when_first_row().assert_zero(l[PICKS]);
        b.when_transition().assert_eq(n[PICKS], l[PICKS].into() + sel(Sel::Limit) * l[PICK].into());
        for k in 0..2 { b.when(sel(Sel::FirstLimit)).assert_eq(of(12 + k), l[N + k]); }

        // ---- The checks: limb by limb, four on a row, with carries of 7 bits from -64 to 63 ----
        let carry = |i: usize| -> AB::Expr { (0..7).map(|j| l[BITS + 7 * i + j].into() * AB::Expr::from_u32(1 << j)).sum::<AB::Expr>() - AB::Expr::from_u8(64) };
        let slack = |i: usize| -> AB::Expr { l[M + 2 * later(i / 2) + i % 2].into() };
        for (low, high, what) in [(Sel::A0, Sel::A1, 0), (Sel::B0, Sel::B1, 1), (Sel::P0, Sel::P1, 2)] {
            for i in 0..8 {
                let x: AB::Expr = match what {
                    0 => l[SA + i].into(),
                    1 => l[SB + i].into() - want(4 + i),
                    _ => l[SP + i].into() + slack(i) - l[LIMIT + i].into(),
                };
                // the first row has the carries 1 to 4, the second 4 to 7
                let (s, before, after) = if i < 4 { (low, if i == 0 { AB::Expr::ZERO } else { carry(i - 1) }, carry(i)) } else { (high, carry(i - 4), if i == 7 { AB::Expr::ZERO } else { carry(i - 3) }) };
                b.when(sel(s)).assert_eq(x + before, two16.clone() * after);
            }
            for j in 0..7 { b.when(sel(low)).assert_eq(n[BITS + j], l[BITS + 21 + j]); }
        }
        // the number is below that of the payments a day, and one limit was picked
        let mut t = b.when(sel(Sel::Few));
        let c: AB::Expr = l[BITS].into();
        t.assert_eq(l[J].into() + one.clone() + slack(8), l[N].into() + two16 * c.clone());
        t.assert_eq(l[J + 1].into() + slack(9) + c, l[N + 1]);
        t.assert_one(l[PICKS]);
    }
}
/// The fee's asset, the same on every row.
fn want_fee<AB: AirBuilder>(per: &[AB::Expr], k: usize) -> AB::Expr { per[P_SEL + SELS + k].clone() }

// ---------------------------------------------------------------------------------------------- the prover's side
fn fill(form: Form, public: &Public, s: &Secret) -> RowMajorMatrix<Val> {
    let plan = form.padded(Some(public), Some(s));
    let mut vals = Val::zero_vec(WIDTH * ROWS * plan.len());
    let limbs = |x: u128| -> [i64; 8] { core::array::from_fn(|i| (x >> (16 * i) & 0xffff) as i64) };
    let (person, mine) = (words(&s.person), words(&own(&s.person, &s.lasting)));
    let most = limbs(s.limits.iter().find(|l| l.0 == s.asset).map_or(0, |l| l.1));
    let (mut fed, mut kept, mut chain, mut sums, mut picks) = ([0u32; 8], words(&s.lasting), [0u32; 8], [[0i64; 8]; 3], 0);
    let (mut coin, mut from_kept) = (0, false);
    for (at, ((step, l, r, dir), rows)) in plan.iter().zip(vals.chunks_mut(ROWS * WIDTH)).enumerate() {
        // the side that comes from the step before
        let before = (at > 0).then(|| (plan[at - 1].0.to, plan[at - 1].3));
        let up = if from_kept { kept } else { fed };
        let (mut left, mut right) = (*l, *r);
        match step.l { Src::Own => left = mine, Src::Kept => left = kept, Src::Chain => left = chain, Src::Person => left = person, _ => {} }
        match step.r { Src::Person => right = person, Src::Kept => right = kept, Src::Zero => right = [0; 8], Src::Want => right = step.want, Src::Pass => { right = step.want; right[1] = s.j; } _ => {} }
        if let Some((to, turn)) = before {
            if to & LEFT != 0 { left = fed }
            if to & RIGHT != 0 { right = fed }
            if to & (TURN | UP) != 0 { if turn { right = up } else { left = up } }
        }
        let message = block(left, right);
        // the free bits: carries on the check rows
        let mut free = [0u32; 4];
        let carries = |x: [i64; 8]| -> [u32; 2] {
            let mut c = [0i64; 9];
            for i in 0..8 { c[i + 1] = (x[i] + c[i]) >> 16; }
            let put = |from: usize| (0..4).fold(0u32, |b, j| b | ((c[from + j] + 64).clamp(0, 127) as u32) << (7 * j));
            [put(1), put(4)]
        };
        match step.is {
            Is::Sums => { let fee = limbs(public.fee.1); let (a, b) = (carries(sums[0]), carries(core::array::from_fn(|i| sums[1][i] - fee[i]))); free = [a[0], a[1], b[0], b[1]]; }
            Is::Limits => {
                let slack = |i: usize| (message[i / 2] >> (16 * (i % 2)) & 0xffff) as i64;
                let p = carries(core::array::from_fn(|i| sums[2][i] + slack(i) - most[i]));
                let few = (s.j & 0xffff) as i64 + 1 + slack(8) - (s.daily & 0xffff) as i64;
                free = [p[0], p[1], (few > 0) as u32, 0];
            }
            _ => {}
        }
        let this = s.coins.get(coin);
        let asset = message[0] as u64 | (message[1] as u64) << 32;
        let is_value = step.is == Is::Value;
        // a value of the hidden asset is counted as such, also where that is the fee's as well
        let fee = is_value && asset != s.asset;
        let pick = matches!(step.is, Is::FirstLimit | Is::Limit) && asset == s.asset && picks == 0;
        let digest = thin::fill(rows, WIDTH, if step.chained { chain } else { step.key }, message, step.len, step.flags, free);
        let amount: [i64; 8] = core::array::from_fn(|i| (message[2 + i / 2] >> (16 * (i % 2)) & 0xffff) as i64);
        for (r, row) in rows.chunks_mut(WIDTH).enumerate() {
            for i in 0..8 {
                for (c, w) in [(PERSON, &person), (OWN, &mine), (KEPT, &kept), (CHAIN, &chain)] { thin::put32(row, c + 2 * i, w[i]); }
                row[LIMIT + i] = Val::from_i64(most[i]);
                for (c, x) in [(SA, &sums[0]), (SB, &sums[1]), (SP, &sums[2])] { row[c + i] = Val::from_i64(x[i]); }
            }
            thin::put32(row, ASSET, s.asset as u32);
            thin::put32(row, ASSET + 2, (s.asset >> 32) as u32);
            thin::put32(row, J, s.j);
            thin::put32(row, N, s.daily);
            row[REAL] = Val::from_bool(this.is_some_and(|c| c.real));
            row[FEE] = Val::from_bool(r == 0 && fee);
            row[PICK] = Val::from_bool(r == 0 && pick);
            row[PICKS] = Val::from_u32(picks);
            row[DIR] = Val::from_bool(r == 31 && *dir);
            if r == 0 {
                picks += pick as u32;
                for i in 0..8 {
                    match step.is {
                        Is::Value => sums[fee as usize][i] += amount[i],
                        Is::Purse => { sums[0][i] -= amount[i]; sums[2][i] += amount[i]; }
                        Is::Rest => sums[0][i] -= amount[i],
                        Is::RestFee => sums[1][i] -= amount[i],
                        _ => {}
                    }
                }
            }
        }
        fed = digest;
        from_kept = step.to & UP != 0;
        if step.to & KEEP != 0 { kept = digest; }
        if step.to & LINK != 0 { chain = digest; }
        if step.to & LAST != 0 { coin += 1; }
    }
    RowMajorMatrix::new(vals, WIDTH)
}
pub fn table(form: Form, public: &Public, secret: &Secret) -> RowMajorMatrix<Val> { fill(form, public, secret) }

impl Public {
    /// All of it goes before the first challenge, in one order.
    fn digest(&self) -> D {
        let mut all = vec![];
        for d in [&self.coins, &self.seats, &self.key, &self.open, &self.back, &self.rest_to, &self.rest[0], &self.rest[1], &self.purpose] { all.extend(d); }
        for list in [&self.marks, &self.purse, &self.passes] { all.extend((list.len() as u32).to_le_bytes()); all.extend(list.iter().flatten()); }
        all.extend(self.fee.0.to_le_bytes()); all.extend(self.fee.1.to_le_bytes()); all.extend(self.day.to_le_bytes());
        *blake3::hash(&all).as_bytes()
    }
    /// What the checker sees to before it looks at the proof.
    pub fn fits(&self, form: Form) -> bool {
        self.marks.len() == form.small + form.large && self.purse.len() == PURSE && self.passes.len() == DAYS && self.day.checked_add(DAYS as u32).is_some()
            && !self.marks.iter().enumerate().any(|(i, m)| self.marks[..i].contains(m))
    }
}
fn config(params: Params, form: Form, public: &Public) -> Config { crate::config_from(params, format!("chronolog/purse-trial {form:?} ").into_bytes(), &public.digest()) }
pub fn prove_table(params: Params, form: Form, public: &Public, table: RowMajorMatrix<Val>) -> Vec<u8> {
    postcard::to_allocvec(&p3_uni_stark::prove(&config(params, form, public), &PurseAir::<Val>::new(form, public), table, &[]).unwrap_or_else(|e| panic!("{e}"))).unwrap()
}
pub fn prove(form: Form, public: &Public, secret: &Secret) -> Vec<u8> { prove_table(PARAMS, form, public, fill(form, public, secret)) }
pub fn verify(form: Form, public: &Public, proof: &[u8]) -> bool { verify_with(PARAMS, form, public, proof) }
pub fn verify_with(params: Params, form: Form, public: &Public, proof: &[u8]) -> bool {
    if !public.fits(form) { return false; }
    let Ok((proof, rest)) = postcard::take_from_bytes::<Proof<Config>>(proof) else { return false };
    rest.is_empty() && proof.degree_bits == (ROWS * form.steps()).ilog2() as usize + 1
        && p3_uni_stark::verify(&config(params, form, public), &PurseAir::<Val>::new(form, public), &proof, &[]).is_ok()
}
/// Which of `rows` break a rule, asked directly.
pub fn broken_at(air: &PurseAir<Val>, table: &RowMajorMatrix<Val>, rows: impl Iterator<Item = usize>) -> Vec<usize> {
    use p3_air::DebugConstraintBuilder;
    use p3_matrix::dense::RowMajorMatrixView;
    use p3_matrix::stack::ViewPair;
    let height = table.values.len() / WIDTH;
    let row = |r: usize| RowMajorMatrixView::new_row(&table.values[r * WIDTH..][..WIDTH]);
    rows.filter(|&r| {
        let periodic: Vec<Val> = air.periodic.iter().map(|c| c[r % c.len()]).collect();
        let none = || RowMajorMatrixView::new(&[], 0);
        let mut b = DebugConstraintBuilder::<Val>::new(r, ViewPair::new(row(r), row((r + 1) % height)), ViewPair::new(none(), none()), &[],
            Val::from_bool(r == 0), Val::from_bool(r == height - 1), Val::from_bool(r != height - 1), &periodic);
        air.eval(&mut b);
        !b.failures().is_empty()
    }).collect()
}
pub fn broken(form: Form, public: &Public, table: &RowMajorMatrix<Val>) -> Vec<usize> { broken_at(&PurseAir::new(form, public), table, 0..ROWS * form.steps()) }

pub const FEE_ASSET: u64 = 1;
/// What a secret comes to: everything that is shown.
pub fn shown(s: &Secret, coins: D, seats: D, fee: (u64, u128), day: u32) -> Public {
    let mine = own(&s.person, &s.lasting);
    let purse_key = crate::sample::noise(9100);
    let opened = |c: &Coin| coin(&c.values.iter().map(value).collect::<Vec<_>>(), &sealed(&s.person, &c.to), &c.origin);
    Public {
        coins, seats, marks: s.coins.iter().map(|c| mark(&mine, &opened(c))).collect(), purse: s.purse.iter().map(value).collect(),
        passes: s.salts.iter().enumerate().map(|(d, salt)| seal(&pass(&mine, day + d as u32, s.j), salt)).collect(),
        key: purse_key, open: open(&opener(&mine, &purse_key)), back: sealed(&s.person, &s.back), rest_to: sealed(&s.person, &s.rest_to),
        rest: s.rest.each_ref().map(value), fee, day, purpose: crate::sample::noise(9101),
    }
}
/// A purse of 255.00 out of one small and up to six large coins of a hidden asset, with 5 as the fee, from made-up lists.
pub fn sample(form: Form) -> (Public, Secret) {
    use crate::sample::noise;
    let (person, lasting, asset) = (noise(1000), noise(1041), 0x77_0000_0001u64);
    let unit = 1u128 << 40;
    let mut seed = 2000;
    let mut random = || { seed += 1; noise(seed) };
    let count = form.small + form.large;
    let mut coins: Vec<Coin> = (0..count).map(|i| {
        let small = i < form.small;
        // the small one has some of both assets, the large ones 1, 2, 4 ... and empty values; the last one is empty altogether
        let real = i + 1 < count || count < 3;
        let values = (0..if small { 2 } else { VALUES }).map(|v| {
            let (asset, amount) = if !real { (asset, 0) } else if small { [(asset, 77 * unit), (FEE_ASSET, 12)][v] } else { (asset, if v % 2 == 0 { unit << (v / 2 + 6) } else { 0 }) };
            Value { asset, amount, random: random() }
        }).collect();
        Coin { values, to: random(), origin: random(), real, beside: vec![], number: 0 }
    }).collect();
    // The coins stand side by side in the list, all else is random
    let digest = |c: &Coin| coin(&c.values.iter().map(value).collect::<Vec<_>>(), &sealed(&person, &c.to), &c.origin);
    let width = count.next_power_of_two().max(2);
    let mut level: Vec<D> = (0..width).map(|i| coins.get(i).filter(|c| c.real).map_or_else(|| noise(1500 + i as u64), digest)).collect();
    let mut at: Vec<usize> = (0..count).collect();
    for l in 0..form.coins {
        for (i, c) in coins.iter_mut().enumerate() {
            c.beside.push(if level.len() > 1 { level[at[i] ^ 1] } else { noise(1100 + l as u64) });
            c.number |= ((at[i] & 1) as u64) << l;
            at[i] /= 2;
        }
        level = if level.len() > 1 { level.chunks(2).map(|p| hash::pair(&keys::LIST_INNER, &p[0], &p[1])).collect() } else { vec![hash::pair(&keys::LIST_INNER, &level[0], &noise(1100 + l as u64))] };
    }
    let total: u128 = coins.iter().flat_map(|c| &c.values).filter(|v| v.asset == asset).map(|v| v.amount).sum();
    let purse: Vec<Value> = (0..PURSE).map(|v| Value { asset, amount: if v % 4 == 1 { unit << (v / 4) } else { 0 }, random: random() }).collect();
    let held: u128 = purse.iter().map(|v| v.amount).sum();
    let rest = [Value { asset, amount: total - held, random: random() }, Value { asset: FEE_ASSET, amount: 7, random: random() }];
    let s = Secret {
        person, lasting, changing: noise(1040), limits: [(5, 1), (asset, 300 * unit), (9, u128::MAX), (0, 0)], daily: 0x1_0005, limit_random: core::array::from_fn(|i| noise(1050 + i as u64)),
        beside: (0..form.seats as u64).map(|l| noise(1200 + l)).collect(), number: 0x5a5a_5a5a & ((1u64 << form.seats) - 1),
        coins, purse, j: 7, salts: (0..DAYS as u64).map(|d| noise(1300 + d)).collect(), back: noise(1400), rest_to: noise(1401), rest, asset,
    };
    (shown(&s, level[0], climb(seat(&s), &s.beside, s.number), (FEE_ASSET, 5), 20_810), s)
}
/// Cells that nothing rests on, for the mutation test: `r` a row of the step, `bit` whether one bit was turned into the other.
pub fn free(step: &Step, r: usize, col: usize, bit: bool) -> bool {
    // the free bits on the last four rows are read by the two checks only
    let read = match step.is { Is::Sums => (BITS..BITS + 28).contains(&col), Is::Limits => r < 30 && (BITS..BITS + 28).contains(&col) || r == 30 && col == BITS, _ => false };
    bit && (thin::idle(r, col) || (BITS..DIR).contains(&col) && r >= 28 && !read
        || col == DIR && !(r == 31 && step.to & (TURN | UP) != 0)
        || col == FEE && !(r == 0 && step.is == Is::Value)
        || col == PICK && !(r == 0 && matches!(step.is, Is::FirstLimit | Is::Limit)))
}
