//! Rounds: contributions that nobody reads, and what the keyholders say of them (docs/HOMOMORPHIC.md §8, §9).
//!
//! Each contribution is Prio3 (draft-irtf-cfrg-vdaf) with one aggregator for each subset of seats and one more, number 0, **that is nobody**: its share lies
//! open, and everybody does its part. `prio` proves, checks and adds. `shard` here is the draft's own sharding, since `prio` offers it only with
//! randomness that it draws itself, and the seeds of §8.3 come from the intake secrets. It is held against `prio`'s and the draft's vectors.
//!
//! Inputs come in pieces of any size, all cut alike. Nothing here remembers a round: that one is checked under one key and with one list of inputs is
//! for whoever calls (§8.5, *Once*).

use crate::ceremony::{kem, Intake, KEMCT};
use crate::codec::{decode, Record};
use crate::committee::{Committee, SUBSETS};
use crate::hash::{h, prf_xof};
use crate::kind::{Kind, MOST_SEATS};
use crate::round_records::{Contribution, Opening, Round};
use crate::validity::Circuit;
use crate::HeError;
use alloc::vec;
use alloc::vec::Vec;
use prio::codec::{Decode, Encode, ParameterizedDecode};
use prio::field::{Field128, FieldElement};
use prio::flp::{Flp, Type};
use prio::vdaf::prio3::{Prio3, Prio3InputShare, Prio3PublicShare, Prio3VerifierShare};
use prio::vdaf::xof::{IntoFieldVec, Seed, Xof, XofTurboShake128};
use prio::vdaf::Aggregator;

type Result<T> = core::result::Result<T, HeError>;
type B32 = [u8; 32];
type F = Field128;
/// A seed, and the blind beside it.
type Pair = [B32; 2];

const ELEMENT: usize = 16;

/// What somebody contributes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// The options, each once. None is a blank vote.
    Choose(Vec<u32>),
    Numbers(Vec<u64>),
    Spread(u32),
    /// `amount` units at price number `level`. The budget is public, and the contribution's row has it.
    Order { level: u32, amount: u32, budget: u64 },
}
impl Value {
    fn budget(&self) -> Option<u64> {
        if let Value::Order { budget, .. } = self { Some(*budget) } else { None }
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// Prio3

fn element_bytes(x: &[F]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ELEMENT * x.len());
    x.iter().for_each(|x| x.encode(&mut out).expect("an element has an encoding"));
    out
}
fn elements(b: &[u8]) -> Result<Vec<F>> {
    let (words, rest) = b.as_chunks::<ELEMENT>();
    if !rest.is_empty() {
        return Err(HeError::NotCanonical);
    }
    words.iter().map(|w| F::get_decoded(w).map_err(|_| HeError::NotCanonical)).collect()
}
fn seed(b: &B32) -> Seed<32> {
    Seed::get_decoded(b).expect("32 bytes")
}

/// Prio3 for one kind, one committee and, with `order`, one budget.
struct Scheme {
    vdaf: Prio3<Circuit, XofTurboShake128, 32>,
    circuit: Circuit,
}
impl Scheme {
    /// `subsets` is at most 120, so there are no more than 121 aggregators.
    fn new(circuit: Circuit, subsets: u32) -> Result<Self> {
        let aggregators = u8::try_from(subsets + 1).map_err(|_| HeError::Committee)?;
        let vdaf = Prio3::new(aggregators, 1, circuit.id(), circuit.clone()).map_err(|_| HeError::Committee)?;
        Ok(Scheme { vdaf, circuit })
    }

    /// The draft's domain separation: version, class, algorithm, usage.
    fn tag(&self, usage: u8) -> [u8; 8] {
        let [a, b, c, d] = self.circuit.id().to_be_bytes();
        [18, 0, a, b, c, d, 0, usage]
    }
    fn stream(&self, usage: u8, ctx: &[u8], seed: &B32, binder: &[u8], count: usize) -> Vec<F> {
        XofTurboShake128::seed_stream(seed, &[&self.tag(usage), ctx], &[binder]).into_field_vec(count)
    }
    /// Aggregator `id`'s share of the encoded contribution, for any but number 0.
    fn measurement_share(&self, ctx: &[u8], seed: &B32, id: u8) -> Vec<F> {
        self.stream(1, ctx, seed, &[id], self.circuit.input_len())
    }
    fn proof_share(&self, ctx: &[u8], seed: &B32, id: u8) -> Vec<F> {
        self.stream(2, ctx, seed, &[1, id], self.circuit.proof_len())
    }
    /// Its part of the joint randomness.
    fn part(&self, ctx: &[u8], blind: &B32, id: u8, nonce: &[u8; 16], share: &[F]) -> B32 {
        let mut x = XofTurboShake128::init(blind, &[&self.tag(7), ctx]);
        x.update(&[id]);
        x.update(nonce);
        x.update(&element_bytes(share));
        *x.into_seed().as_ref()
    }
    fn joint_randomness(&self, ctx: &[u8], parts: &[B32]) -> Vec<F> {
        let mut x = XofTurboShake128::init(&[0; 32], &[&self.tag(6), ctx]);
        x.update(parts.as_flattened());
        self.stream(3, ctx, x.into_seed().as_ref(), &[1], self.circuit.joint_rand_len())
    }

    /// The draft's `shard` for an encoded contribution, which it does not check: the public share, and after it aggregator 0's.
    ///
    /// `others` are seed and blind of the aggregators from number 1 on, `own` the blind of number 0 and the seed of the prover's randomness. In the
    /// draft's order they are its `rand`.
    fn shard(&self, ctx: &[u8], whole: &[F], nonce: &[u8; 16], others: &[Pair], own: &Pair) -> Result<Vec<u8>> {
        let (mut left, mut parts) = (whole.to_vec(), vec![[0; 32]]);
        for (id, [seed, blind]) in (1..).zip(others) {
            let share = self.measurement_share(ctx, seed, id);
            left.iter_mut().zip(&share).for_each(|(l, s)| *l -= *s);
            parts.push(self.part(ctx, blind, id, nonce, &share));
        }
        parts[0] = self.part(ctx, &own[0], 0, nonce, &left);
        let prover = self.stream(4, ctx, &own[1], &[1], self.circuit.prove_rand_len());
        let mut proof = self.circuit.prove(whole, &prover, &self.joint_randomness(ctx, &parts)).map_err(|_| HeError::Value)?;
        for (id, [seed, _]) in (1..).zip(others) {
            proof.iter_mut().zip(self.proof_share(ctx, seed, id)).for_each(|(p, s)| *p -= s);
        }
        Ok([parts.as_flattened(), &element_bytes(&left), &element_bytes(&proof), &own[0]].concat())
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// What a contributor makes (§8.3)

/// One contributor's intake secrets for an epoch: the content that `keys` names, and the secrets `K_r`, which never leave the device.
///
/// `intake` are the keys `ek_A` of all subsets by rank, as the epoch's row names them, and `coins` as many times 32 fresh random bytes.
pub fn give_keys(intake: &[[u8; 1184]], coins: &[B32]) -> Result<(Vec<u8>, Vec<B32>)> {
    check_count(intake.len())?;
    if coins.len() != intake.len() {
        return Err(HeError::Committee);
    }
    let (mut keys, mut secrets) = (Vec::with_capacity(KEMCT * intake.len()), Vec::with_capacity(intake.len()));
    for (ek, coins) in intake.iter().zip(coins) {
        let (kemct, secret) = kem::encapsulate(ek, coins)?;
        keys.extend(kemct);
        secrets.push(secret);
    }
    Ok((keys, secrets))
}
/// As many as a committee has subsets that can hold a round.
fn check_count(subsets: usize) -> Result<()> {
    if SUBSETS[..3].iter().any(|s| *s as usize == subsets) { Ok(()) } else { Err(HeError::Committee) }
}

/// What Prio3 has as its context: the round, the row that the contribution is for, and the budget that it is made under.
fn context(rid: &B32, budget: Option<u64>, path: &[u8]) -> B32 {
    h("give", &[&rid[..], &budget.unwrap_or(0).to_le_bytes(), path].concat())
}
/// `seed_r ‖ blind_r`.
fn derived(secret: &B32, ctx: &B32, nonce: &[u8; 16]) -> Pair {
    let mut x = prf_xof(secret, "give-seed", &[&ctx[..], nonce].concat());
    [x.take(), x.take()]
}

/// A contribution: the content that `share` names.
///
/// `path` is the canonical CBOR of the steps of the row that it is for. **`nonce` and `fresh` are random and new each time**, also where somebody changes
/// what they gave: two contributions under one nonce show the difference of what they say.
pub fn give(round: &Round, path: &[u8], value: &Value, secrets: &[B32], nonce: &[u8; 16], fresh: &[u8; 64]) -> Result<Vec<u8>> {
    check_count(secrets.len())?;
    decode(path)?.array()?;
    let circuit = Circuit::new(&round.kind, value.budget())?;
    let same = matches!(
        (&round.kind, value),
        (Kind::Choose { .. }, Value::Choose(_)) | (Kind::Numbers { .. }, Value::Numbers(_)) | (Kind::Spread { .. }, Value::Spread(_)) | (Kind::Order { .. }, Value::Order { .. })
    );
    if !same {
        return Err(HeError::Kind);
    }
    let whole = circuit.encode_measurement(value).map_err(|_| HeError::Value)?;
    let ctx = context(&round.rid(), value.budget(), path);
    let others: Vec<Pair> = secrets.iter().map(|k| derived(k, &ctx, nonce)).collect();
    let (blind, prover) = fresh.split_at(32);
    let own = [blind, prover].map(|b| b.try_into().expect("32 bytes"));
    Scheme::new(circuit, secrets.len() as u32)?.shard(&ctx, &whole, nonce, &others, &own)
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// What is given (§9.2)

/// One input of a round as it lies there. Anybody may have written the row and the contents; the caller has checked these against their names. Both are
/// empty where there is no row.
#[derive(Clone, Copy, Debug)]
pub struct Input<'a> {
    pub path: &'a [u8],
    pub row: Option<&'a [u8]>,
    pub keys: &'a [u8],
    pub share: &'a [u8],
}

/// An input that the seats can say something about.
struct Whole<'a> {
    weight: u32,
    nonce: [u8; 16],
    ctx: B32,
    scheme: Scheme,
    keys: &'a [[u8; KEMCT]],
    /// The joint randomness parts in the public share, by aggregator.
    parts: &'a [B32],
    public: Prio3PublicShare<32>,
    /// Aggregator 0's.
    own: Prio3InputShare<F, 32>,
}
/// None for an input that is not whole.
fn whole<'a>(round: &Round, rid: &B32, c: &Committee, input: &Input<'a>) -> Option<Whole<'a>> {
    let row = Contribution::decode(input.row?).ok()?;
    if row.round != *rid || row.budget.is_some() != matches!(round.kind, Kind::Order { .. }) {
        return None;
    }
    let subsets = c.subsets() as usize;
    let (keys, rest) = input.keys.as_chunks::<KEMCT>();
    if keys.len() != subsets || !rest.is_empty() || input.share.len() != round.kind.share_len(c) {
        return None;
    }
    let scheme = Scheme::new(Circuit::new(&round.kind, row.budget).ok()?, c.subsets()).ok()?;
    let (public, own) = input.share.split_at(32 * (subsets + 1));
    Some(Whole {
        weight: row.weight,
        nonce: row.nonce,
        ctx: context(rid, row.budget, input.path),
        keys,
        parts: public.as_chunks::<32>().0,
        public: Prio3PublicShare::get_decoded_with_param(&scheme.vdaf, public).ok()?,
        // Refuses an element that is not below the modulus
        own: Prio3InputShare::get_decoded_with_param(&(&scheme.vdaf, 0), own).ok()?,
        scheme,
    })
}
impl Whole<'_> {
    fn derived(&self, rank: u32, intake: &Intake) -> Pair {
        derived(&intake.open(&self.keys[rank as usize]), &self.ctx, &self.nonce)
    }
}

/// Of a round that this committee can hold.
fn check(round: &Round, c: &Committee) -> Result<()> {
    round.kind.check()?;
    if c.n() <= MOST_SEATS { Ok(()) } else { Err(HeError::Committee) }
}
fn check_rank(c: &Committee, rank: u32) -> Result<()> {
    if rank < c.subsets() { Ok(()) } else { Err(HeError::Committee) }
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// What keyholders say of it (§9)

/// What the subset `rank` says of these inputs: the verifier share of each whole one, in their order. The payload of a round is its pieces' answers one
/// after the other.
///
/// `check` is the round's check key. **A round is checked under one key and with one list of inputs, ever**: a second query to a proof would say something
/// about what it hides.
pub fn verify(round: &Round, c: &Committee, rank: u32, seed_a: &B32, check_key: &B32, inputs: &[Input]) -> Result<Vec<u8>> {
    check(round, c)?;
    check_rank(c, rank)?;
    let (rid, intake, len) = (round.rid(), Intake::new(seed_a), round.kind.verifier_len());
    let mut out = Vec::new();
    for w in inputs.iter().filter_map(|i| whole(round, &rid, c, i)) {
        let [s, blind] = w.derived(rank, &intake);
        let share = Prio3InputShare::Helper { meas_and_proofs_share: seed(&s), joint_rand_blind: Some(seed(&blind)) };
        let end = out.len() + len;
        // Fails for query randomness that is a root of unity: once in 2^120 inputs, and then for every aggregator. Zeros keep all others in their places
        if let Ok((_, v)) = w.scheme.vdaf.verify_init(check_key, &w.ctx, rank as usize + 1, &(), &w.nonce, &w.public, &share) {
            v.encode(&mut out).expect("a verifier share has an encoding");
        }
        out.resize(end, 0);
    }
    Ok(out)
}

/// Which of these inputs count, one bool for each. `verifiers` are the settled payloads of all subsets by rank, cut to the same piece.
pub fn counted(round: &Round, c: &Committee, check_key: &B32, inputs: &[Input], verifiers: &[&[u8]]) -> Result<Vec<bool>> {
    check(round, c)?;
    if verifiers.len() != c.subsets() as usize {
        return Err(HeError::Committee);
    }
    let (rid, len) = (round.rid(), round.kind.verifier_len());
    let wholes: Vec<Option<Whole>> = inputs.iter().map(|i| whole(round, &rid, c, i)).collect();
    let count = wholes.iter().flatten().count();
    if verifiers.iter().any(|v| v.len() != count * len) {
        return Err(HeError::NotCanonical);
    }
    let mut at = 0;
    wholes
        .iter()
        .map(|w| {
            let Some(w) = w else { return Ok(false) };
            let said: Vec<&[u8]> = verifiers.iter().map(|v| &v[at..at + len]).collect();
            at += len;
            w.counts(check_key, &said)
        })
        .collect()
}
impl Whole<'_> {
    fn counts(&self, check_key: &B32, said: &[&[u8]]) -> Result<bool> {
        let vdaf = &self.scheme.vdaf;
        let Ok((state, own)) = vdaf.verify_init(check_key, &self.ctx, 0, &(), &self.nonce, &self.public, &self.own) else { return Ok(false) };
        let own_bytes = own.get_encoded().expect("a verifier share has an encoding");
        // What every aggregator of the draft does for its own part in the end: the randomness of the proof came from these very shares
        let parts = core::iter::once(&own_bytes[..]).chain(said.iter().copied()).map(|v| &v[v.len() - 32..]);
        let same = parts.eq(self.parts.iter().map(|p| &p[..]));
        let mut shares = vec![own];
        for v in said {
            shares.push(Prio3VerifierShare::get_decoded_with_param(&state, v).map_err(|_| HeError::NotCanonical)?);
        }
        Ok(same && vdaf.verifier_shares_to_message(&self.ctx, &(), shares).is_ok())
    }
}

/// The numbers of an opening over the output shares of the subset `of`, its rank with `seed_A`, or with `None` of aggregator 0, which anybody can work out.
///
/// For single contributions the pieces' answers stand one after the other. For sums they are added (`add_shares`). `counted` is what the settled header says
/// of these inputs. **A seat gives this for an opening that the program has taken, and for no other** (§9.4).
pub fn open_share(round: &Round, c: &Committee, of: Option<(u32, &B32)>, opening: &Opening, inputs: &[Input], counted: &[bool]) -> Result<Vec<u8>> {
    check(round, c)?;
    of.map_or(Ok(()), |(rank, _)| check_rank(c, rank))?;
    let rid = round.rid();
    if opening.round != rid || counted.len() != inputs.len() {
        return Err(HeError::Kind);
    }
    let outputs = round.kind.outputs();
    if (opening.each && !round.each) || opening.ranges.is_empty() || opening.ranges.iter().any(|(lo, hi)| lo > hi || *hi >= outputs) {
        return Err(HeError::Bound);
    }
    let of = of.map(|(rank, seed_a)| (rank, Intake::new(seed_a)));
    let mut out = vec![F::zero(); if opening.each { 0 } else { opening.ranges.len() }];
    for (input, counted) in inputs.iter().zip(counted) {
        if !counted {
            let none = if opening.each { opening.ranges.len() } else { 0 };
            out.resize(out.len() + none, F::zero());
            continue;
        }
        // The header says that it counted, so it is whole. Else these are the inputs of something else
        let w = whole(round, &rid, c, input).ok_or(HeError::Kind)?;
        let share = w.output_share(of.as_ref())?;
        let numbers = opening.ranges.iter().map(|(lo, hi)| share[*lo as usize..=*hi as usize].iter().fold(F::zero(), |sum, x| sum + *x));
        if opening.each {
            out.extend(numbers);
        } else {
            let weight = F::from(w.weight as u128);
            out.iter_mut().zip(numbers).for_each(|(sum, x)| *sum += weight * x);
        }
    }
    Ok(element_bytes(&out))
}
impl Whole<'_> {
    /// What the draft's `verify_next` gives an aggregator whose input counts.
    fn output_share(&self, of: Option<&(u32, Intake)>) -> Result<Vec<F>> {
        let share = match (of, &self.own) {
            (Some((rank, intake)), _) => self.scheme.measurement_share(&self.ctx, &self.derived(*rank, intake)[0], *rank as u8 + 1),
            (None, Prio3InputShare::Leader { measurement_share, .. }) => measurement_share.clone(),
            (None, Prio3InputShare::Helper { .. }) => return Err(HeError::Kind),
        };
        self.scheme.circuit.truncate(share).map_err(|_| HeError::Kind)
    }
}

/// The sum of two answers of `open_share` for two pieces.
pub fn add_shares(a: &[u8], b: &[u8]) -> Result<Vec<u8>> {
    if a.len() != b.len() {
        return Err(HeError::NotCanonical);
    }
    let (mut a, b) = (elements(a)?, elements(b)?);
    a.iter_mut().zip(b).for_each(|(a, b)| *a += b);
    Ok(element_bytes(&a))
}
/// What comes out, from the shares of aggregator 0 and of all subsets, in any order. Refuses a number of 2^64 or more: no opening that was taken has one,
/// so one of the shares is of something else.
pub fn numbers(shares: &[&[u8]]) -> Result<Vec<u64>> {
    check_count(shares.len().saturating_sub(1))?;
    let mut sum = vec![F::zero(); shares[0].len() / ELEMENT];
    for share in shares {
        let share = elements(share)?;
        if share.len() != sum.len() {
            return Err(HeError::NotCanonical);
        }
        sum.iter_mut().zip(share).for_each(|(s, x)| *s += x);
    }
    sum.into_iter().map(|x| u64::try_from(u128::from(x)).map_err(|_| HeError::Bound)).collect()
}
