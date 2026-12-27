//! The bus: all tuples that chips pushed are the tuples that chips pulled, as multisets.
//!
//! After the witness is committed the verifier draws `beta` and `gamma`, a tuple becomes `beta + tag*gamma_0 + sum gamma_j*word_j` in GF(2^128), and a GKR argument shows both grand products.
//! Products and not sums of inverses: in a field of characteristic two a sum counts multiplicities only modulo two.
//!
//! A long run's rows can be in several proofs, the shards. Each shows only what its own two products are to each other, and all of these together have to come out even. Their `beta` and `gamma` are
//! drawn from the commitments of all.
//!
//! All tuple columns of a side lie in one multilinear, the longest first, and what is left over is one. The argument ends in one evaluation of each side at a common point. Its low coordinates are a
//! point over a chip's rows, so per chip one fold of the committed table over its rows and one small sumcheck lead to an evaluation of what was committed.

use std::collections::BTreeMap;

use binius_alloc::{Allocator, VecLike};
use binius_field::{Field, PackedField, WideMul, arithmetic_traits::InvertOrZero, field::FieldOps};
use binius_ip::{MultilinearEvalClaim, channel::IPVerifierChannel, prodcheck};
use binius_ip_prover::{
    channel::IPProverChannel,
    prodcheck::{BatchProveOutput, ProdcheckProver, batch_prove},
};
use binius_math::{FieldBuffer, multilinear::eq::eq_ind_partial_eval_scalars};
use binius_verifier::config::B128;
use rayon::prelude::*;

use crate::{
    chip::{Chip, Columns, Flush},
    lower::program::Lines,
    machine::{TAKEN, tag},
};

use crate::{Error, Outcome};

/// What is on the bus and in no chip: tuples that the verifier knows.
#[derive(Clone, Debug, Default)]
pub struct Boundary {
    pub push: Vec<(u64, Vec<u64>)>,
    pub pull: Vec<(u64, Vec<u64>)>,
    /// Lines of programs, each with the number of the first: pushed as nobody has read them, and pulled as they are at the end.
    pub lines: Vec<(u32, Lines)>,
}

#[inline]
fn elem(w: u64) -> B128 {
    B128::new(w as u128)
}

/// Where every flush of every chip lies: `at[side][chip][i]` for its i-th flush of that side.
struct Stack {
    log_len: usize,
    at: [Vec<Vec<usize>>; 2],
    /// How many tuples each side has, those without a tag included.
    tuples: [usize; 2],
}

impl Stack {
    fn new(chips: &[(&Chip, usize)]) -> Self {
        let mut order: Vec<usize> = (0..chips.len()).collect();
        order.sort_by_key(|i| std::cmp::Reverse(chips[*i].1));
        let mut tuples: Vec<usize> = vec![];
        let at = [true, false].map(|push| {
            let mut next = 0;
            let mut at = vec![vec![]; chips.len()];
            for &i in &order {
                for _ in side(chips[i].0, push) {
                    at[i].push(next);
                    next += 1 << chips[i].1;
                }
            }
            tuples.push(next);
            at
        });
        Self {
            log_len: tuples[0].max(tuples[1]).max(2).next_power_of_two().ilog2() as usize,
            at,
            tuples: [tuples[0], tuples[1]],
        }
    }
}

fn side(chip: &Chip, push: bool) -> impl Iterator<Item = &Flush> {
    chip.flushes.iter().filter(move |f| f.push == push)
}

/// For whoever looks for a mistake: what was pushed and not pulled, or the other way around, with its tag and by how much. Slow, and nothing depends on it.
pub fn leftovers(
    chips: &[(&Chip, &crate::chip::Columns)],
    boundary: &Boundary,
) -> Vec<(u64, Vec<u64>, i64)> {
    let mut all = BTreeMap::new();
    let mut add = |push: bool, tag: u64, words: Vec<u64>| {
        *all.entry((tag, words)).or_insert(0) += if push { 1 } else { -1 };
    };
    for side in [0, 1] {
        boundary.each(side, |tag, words| add(side == 0, tag, words.to_vec()));
    }
    for (chip, columns) in chips {
        for f in &chip.flushes {
            for row in 0..1 << columns.log_rows {
                // Rows that say nothing have to cancel out too, but for zeros
                let tag = f.tag * (columns.eval(&f.on, row) & 1);
                let words: Vec<u64> = f.words.iter().map(|w| columns.eval(w, row)).collect();
                if tag != 0 || words.iter().any(|w| *w != 0) {
                    add(f.push, tag, words);
                }
            }
        }
    }
    all.into_iter()
        .filter(|(_, n)| *n != 0)
        .map(|((tag, words), n)| (tag, words, n))
        .collect()
}

/// Only the chips decide how many numbers are drawn.
/// Tuples on the longer side of one shard, those without a tag included.
pub fn tuples(chips: &[(&Chip, usize)]) -> usize {
    let t = Stack::new(chips).tuples;
    t[0].max(t[1])
}

pub fn n_gammas(chips: &[(&Chip, usize)]) -> usize {
    1 + chips
        .iter()
        .flat_map(|(c, _)| &c.flushes)
        .map(|f| f.words.len())
        .max()
        .unwrap_or(0)
}

/// Bits of a row, as a power of two.
fn log_bits(chip: &Chip) -> usize {
    (chip.n_words() * 64)
        .next_power_of_two()
        .max(128)
        .ilog2() as usize
}

/// Which bits of the committed words a claim adds up, and with what weight: `weights[word * 64 + bit]`. Also what doesn't depend on the witness.
fn weights(chip: &Chip, scales: &[Vec<B128>; 2], gammas: &[B128]) -> (Vec<B128>, B128) {
    let mut out = vec![B128::ZERO; 1 << log_bits(chip)];
    let mut fixed = B128::ZERO;
    for (push, scales) in [true, false].into_iter().zip(scales) {
        for (f, scale) in side(chip, push).zip(scales) {
            for (j, l) in std::iter::once(&f.on).chain(&f.words).enumerate() {
                let by = *scale * gammas[j] * if j == 0 { elem(f.tag) } else { B128::ONE };
                fixed += by * elem(l.constant);
                for t in &l.terms {
                    // Where each bit of the word goes to, found by shifting it.
                    for bit in 0..64 {
                        let moved = t.shifts[1]
                            .apply(t.shifts[0].apply(binius_core::Word(1 << bit)))
                            .0;
                        if moved != 0 {
                            out[t.word as usize * 64 + bit] += by * elem(moved);
                        }
                    }
                }
            }
        }
    }
    (out, fixed)
}

/// `eq` of an aligned block's index and the high coordinates.
pub fn block_eq<E: FieldOps>(at: usize, log_block: usize, point: &[E]) -> E {
    (log_block..point.len())
        .map(|k| {
            if at >> k & 1 == 1 {
                point[k].clone()
            } else {
                E::one() - point[k].clone()
            }
        })
        .product()
}

/// Tuples whose words are numbers of any kind.
pub type Tuples<E> = Vec<(u64, Vec<E>)>;

impl Boundary {
    fn sides(&self) -> [&Vec<(u64, Vec<u64>)>; 2] {
        [&self.push, &self.pull]
    }
    /// How many tuples are pushed, and how many pulled.
    fn tuples(&self) -> [usize; 2] {
        let lines: usize = self.lines.iter().map(|(_, lines)| lines.len()).sum();
        self.sides().map(|side| side.len() + lines)
    }
    /// All that is pushed (`side` 0) or pulled (1), with its tag. A program with the system has some hundred thousand lines, so nobody holds all of it.
    pub fn each(&self, side: usize, mut to: impl FnMut(u64, &[u64])) {
        for (tag, words) in self.sides()[side] {
            to(*tag, words);
        }
        for (first, lines) in &self.lines {
            for (line, i) in (*first..).zip(lines) {
                to(tag::ROM, &i.tuple(line, [0, TAKEN][side]));
            }
        }
    }
    /// What is pushed, and what is pulled.
    pub fn numbers<E>(&self, mut number: impl FnMut(B128) -> E) -> [Tuples<E>; 2] {
        [0, 1].map(|side| {
            let mut all = vec![];
            self.each(side, |tag, words| {
                all.push((tag, words.iter().map(|w| number(elem(*w))).collect()));
            });
            all
        })
    }
}

/// What a tuple is worth.
fn worth_of<E>(tag: u64, words: impl Iterator<Item = E>, beta: &E, gammas: &[E]) -> E
where
    E: FieldOps<Scalar = B128> + From<B128>,
{
    let words = words.zip(&gammas[1..]).map(|(w, g)| g.clone() * w).sum::<E>();
    beta.clone() + gammas[0].clone() * E::from(elem(tag)) + words
}

fn power<E: FieldOps>(base: &E, n: usize) -> E {
    let mut out = E::one();
    for bit in (0..usize::BITS - n.leading_zeros()).rev() {
        out = out.clone() * out;
        if n >> bit & 1 == 1 {
            out *= base.clone();
        }
    }
    out
}

/// The weight of every flush of a chip in the claims on both sides.
fn scales<E: FieldOps>(
    stack: &Stack,
    chip: usize,
    log_rows: usize,
    point: &[E],
    lambda: &E,
) -> [Vec<E>; 2] {
    [E::one(), lambda.clone()]
        .into_iter()
        .enumerate()
        .map(|(s, by)| {
            stack.at[s][chip]
                .iter()
                .map(|at| block_eq(*at, log_rows, point) * by.clone())
                .collect()
        })
        .collect::<Vec<_>>()
        .try_into()
        .unwrap_or_else(|_| unreachable!("two sides"))
}

/// What `weights` come to at a point, without all of them: the verifier's way.
fn weight_at<E: FieldOps<Scalar = B128> + From<B128>>(
    chip: &Chip,
    scales: &[Vec<E>; 2],
    gammas: &[E],
    point: &[E],
) -> (E, E) {
    let (bits, words) = point.split_at(6);
    let (bits, words) = (
        eq_ind_partial_eval_scalars(bits),
        eq_ind_partial_eval_scalars(words),
    );
    // By how a word is shifted: where each of its bits goes to
    let mut moved: BTreeMap<[usize; 2], E> = BTreeMap::new();
    let (mut sum, mut fixed) = (E::zero(), E::zero());
    for (push, scales) in [true, false].into_iter().zip(scales) {
        for (f, scale) in side(chip, push).zip(scales) {
            let (mut here, mut constant) = (E::zero(), E::zero());
            for (j, l) in std::iter::once(&f.on).chain(&f.words).enumerate() {
                let mut part = E::zero();
                for t in &l.terms {
                    let shifted = moved.entry(t.shifts.map(|s| s.index())).or_insert_with(|| {
                        let to = |bit: usize| {
                            t.shifts[1]
                                .apply(t.shifts[0].apply(binius_core::Word(1 << bit)))
                                .0
                        };
                        let each = bits.iter().enumerate().filter(|(bit, _)| to(*bit) != 0);
                        each.map(|(bit, e)| e.clone() * E::from(elem(to(bit))))
                            .sum()
                    });
                    part += words[t.word as usize].clone() * shifted.clone();
                }
                let by = if j == 0 {
                    gammas[0].clone() * E::from(elem(f.tag))
                } else {
                    gammas[j].clone()
                };
                here += by.clone() * part;
                constant += by * E::from(elem(l.constant));
            }
            sum += scale.clone() * here;
            fixed += scale.clone() * constant;
        }
    }
    (sum, fixed)
}

/// Whether all shards together with the boundary push what they pull. `ratios` has what each shard's pulled tuples come to, over its pushed ones. A tuple of zeros is worth `beta`: rows that say nothing
/// push and pull such tuples, not equally many of both.
pub fn balanced(
    chips: &[(&Chip, usize)],
    boundary: &Boundary,
    beta: B128,
    gammas: &[B128],
    ratios: &[B128],
) -> Result<(), Error> {
    let mut longest = 0;
    let worth = [0, 1].map(|side| {
        let mut all = B128::ONE;
        boundary.each(side, |tag, words| {
            longest = longest.max(words.len());
            all *= worth_of(tag, words.iter().map(|w| elem(*w)), &beta, gammas);
        });
        all
    });
    if longest >= n_gammas(chips) {
        return Err("a tuple that no chip could take".into());
    }
    if left(chips, boundary.tuples(), worth, &beta, ratios) == B128::ZERO {
        Ok(())
    } else {
        Err("the proof is not about this program and this output".into())
    }
}

/// Zero if all shards together with the boundary push what they pull.
pub fn excess<E>(
    chips: &[(&Chip, usize)],
    boundary: &[Tuples<E>; 2],
    beta: &E,
    gammas: &[E],
    ratios: &[E],
) -> E
where
    E: FieldOps<Scalar = B128> + From<B128>,
{
    let sides = boundary.each_ref();
    let worth = sides.map(|side| {
        let all = side.iter();
        all.map(|(tag, words)| worth_of(*tag, words.iter().cloned(), beta, gammas))
            .product()
    });
    left(chips, sides.map(Vec::len), worth, beta, ratios)
}

/// The same by what the boundary's tuples of each side come to, and how many there are.
fn left<E: FieldOps>(
    chips: &[(&Chip, usize)],
    [n_push, n_pull]: [usize; 2],
    [push, pull]: [E; 2],
    beta: &E,
    ratios: &[E],
) -> E {
    let stack = Stack::new(chips);
    let pushed = stack.tuples[0] * ratios.len() + n_push;
    let pulled = stack.tuples[1] * ratios.len() + n_pull;
    let push = push * power(beta, pulled.saturating_sub(pushed));
    let pull = pull * power(beta, pushed.saturating_sub(pulled));
    push - pull * ratios.iter().cloned().product::<E>()
}

/// What the claim at the point is made of beside the witness: the tuples' beta, constants, and the ones that no tuple covers.
fn known_rest<E: FieldOps>(
    scales: &[[Vec<E>; 2]],
    fixed: impl Iterator<Item = E>,
    beta: &E,
    lambda: &E,
) -> E {
    let tuples = scales.iter().flatten().flatten().cloned().sum::<E>();
    E::one() + lambda.clone() + tuples * (beta.clone() - E::one()) + fixed.sum::<E>()
}

/// Values that follow from the program, what a run shows, and the random numbers. The prover says them in the open, and the verifier computes them outside of the argument: what proves a proof (for
/// hiding) then doesn't grow with the program.
#[must_use]
pub struct Known<E> {
    /// What the pulled tuples come to, over the pushed ones: for [`balanced`].
    pub ratio: E,
    /// `beta` and the `gammas` first.
    pub drawn: Vec<E>,
    pub claimed: Vec<E>,
}

impl<E: FieldOps<Scalar = B128> + From<B128>> Known<E> {
    pub fn check<C>(&self, chips: &[(&Chip, usize)], channel: &mut C) -> Result<(), Error>
    where
        C: IPVerifierChannel<B128, Elem = E>,
    {
        let stack = Stack::new(chips);
        let mut drawn = self.drawn.as_slice();
        let mut take = |n: usize| {
            let (a, b) = drawn.split_at(n);
            drawn = b;
            a
        };
        let beta = &take(1)[0];
        let gammas = take(n_gammas(chips));
        let point = take(stack.log_len);
        let lambda = &take(1)[0];
        let mut all_scales = vec![];
        let mut fixed = vec![];
        for (i, (chip, n)) in chips.iter().enumerate() {
            let scales = scales(&stack, i, *n, point, lambda);
            let (weight, constant) = weight_at(chip, &scales, gammas, take(log_bits(chip)));
            channel.assert_zero(weight - self.claimed[1 + i].clone())?;
            all_scales.push(scales);
            fixed.push(constant);
        }
        let rest = known_rest(&all_scales, fixed.into_iter(), beta, lambda);
        Ok(channel.assert_zero(rest - self.claimed[0].clone())?)
    }
}

/// A claim on a chip's committed table: its value at `[bit(6) | row | word]`.
pub struct Claim<E> {
    pub chip: usize,
    pub point: Vec<E>,
    pub value: E,
}

pub fn prove<P, A, C>(
    chips: &[(&Chip, usize)],
    columns: &[&Columns],
    shared: Option<&[B128]>,
    channel: &mut C,
    alloc: &A,
) -> Vec<Claim<B128>>
where
    P: PackedField<Scalar = B128> + WideMul,
    <P as WideMul>::Output: Send,
    A: Allocator,
    C: IPProverChannel<B128>,
{
    let first = match shared {
        Some(numbers) => {
            numbers.iter().for_each(|v| channel.send_public_claim(*v));
            numbers.to_vec()
        }
        None => channel.sample_many(1 + n_gammas(chips)),
    };
    let (beta, gammas) = (first[0], first[1..].to_vec());
    let stack = Stack::new(chips);

    let provers_and_products = [true, false].map(|push| {
        let mut leaves = alloc.alloc::<P>(1 << stack.log_len.saturating_sub(P::LOG_WIDTH));
        leaves.resize(1 << stack.log_len.saturating_sub(P::LOG_WIDTH), P::one());
        for (i, (chip, log_rows)) in chips.iter().enumerate() {
            assert!(
                *log_rows >= P::LOG_WIDTH,
                "a chip has at least as many rows as fit a vector"
            );
            for (f, at) in side(chip, push).zip(&stack.at[!push as usize][i]) {
                fingerprints(
                    f,
                    columns[i],
                    beta,
                    &gammas,
                    &mut leaves[at >> P::LOG_WIDTH..(at + (1 << log_rows)) >> P::LOG_WIDTH],
                );
            }
        }
        let (prover, product) = ProdcheckProver::new(
            stack.log_len,
            alloc,
            FieldBuffer::new(stack.log_len, leaves),
        );
        (prover, product.get(0))
    });
    let [(push, product_push), (pull, product_pull)] = provers_and_products;
    channel.send_public_claim(product_pull * product_push.invert_or_zero());
    channel.send_many(&[product_push, product_pull]);
    let selector = channel.sample();
    let BatchProveOutput { eval_point, evals } = batch_prove(
        vec![push, pull],
        vec![product_push, product_pull],
        vec![selector],
        vec![],
        channel,
    );
    let point = &eval_point[1..];
    channel.send_many(&evals);
    let lambda = channel.sample();

    let scales: Vec<_> = chips
        .iter()
        .enumerate()
        .map(|(i, (_, n))| scales(&stack, i, *n, point, &lambda))
        .collect();
    // One claim per chip on what its tuples add up to at the point
    let folded: Vec<_> = chips
        .par_iter()
        .enumerate()
        .map(|(i, (chip, log_rows))| {
            let (weights, fixed) = weights(chip, &scales[i], &gammas);
            let mut bits = fold_rows(columns[i], &point[..*log_rows]);
            bits.resize(weights.len(), B128::ZERO);
            (weights, bits, fixed)
        })
        .collect();
    channel.send_public_claim(known_rest(
        &scales,
        folded.iter().map(|f| f.2),
        &beta,
        &lambda,
    ));
    for (weights, bits, _) in &folded {
        channel.send_one(weights.iter().zip(bits).map(|(w, b)| *w * *b).sum());
    }
    folded
        .into_iter()
        .enumerate()
        .map(|(i, (mut weights, mut bits, _))| {
            let mut challenges = vec![];
            // Low variables first
            while bits.len() > 1 {
                let (mut one, mut infinity) = (B128::ZERO, B128::ZERO);
                for (w, b) in weights
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .zip(bits.as_chunks::<2>().0)
                {
                    one += w[1] * b[1];
                    infinity += (w[0] + w[1]) * (b[0] + b[1]);
                }
                channel.send_many(&[one, infinity]);
                let r = channel.sample();
                for v in [&mut weights, &mut bits] {
                    for k in 0..v.len() / 2 {
                        v[k] = v[2 * k] + r * (v[2 * k] + v[2 * k + 1]);
                    }
                    v.truncate(v.len() / 2);
                }
                challenges.push(r);
            }
            channel.send_one(bits[0]);
            channel.send_public_claim(weights[0]);
            Claim {
                chip: i,
                point: [&challenges[..6], &point[..chips[i].1], &challenges[6..]].concat(),
                value: bits[0],
            }
        })
        .collect()
}

/// Whoever calls it has to check what is `Known` too. `shared`: the first random numbers come from outside, and have to be compared with those.
pub fn verify<C>(
    chips: &[(&Chip, usize)],
    shared: bool,
    channel: &mut C,
) -> Outcome<Vec<Claim<C::Elem>>, Known<C::Elem>>
where
    C: IPVerifierChannel<B128>,
    C::Elem: FieldOps<Scalar = B128> + From<B128>,
{
    let mut first = vec![];
    for _ in 0..1 + n_gammas(chips) {
        first.push(if shared {
            channel.recv_public_claim()?
        } else {
            channel.sample()
        });
    }
    let stack = Stack::new(chips);

    let ratio = channel.recv_public_claim()?;
    let [product_push, product_pull] = channel.recv_array()?;
    channel.assert_zero(product_push.clone() * ratio.clone() - product_pull.clone())?;
    let selector = channel.sample();
    let mix = |a: C::Elem, b: C::Elem, r: &C::Elem| a.clone() + r.clone() * (a + b);
    let claim = MultilinearEvalClaim {
        eval: mix(product_push, product_pull, &selector),
        point: vec![selector],
    };
    let MultilinearEvalClaim { eval, point } =
        prodcheck::verify::<B128, _>(stack.log_len, claim, channel)?;
    let [eval_push, eval_pull] = channel.recv_array()?;
    channel.assert_zero(eval - mix(eval_push.clone(), eval_pull.clone(), &point[0]))?;
    let point = &point[1..];
    let lambda = channel.sample();

    let rest = channel.recv_public_claim()?;
    let sums = channel.recv_many(chips.len())?;
    channel.assert_zero(
        eval_push + lambda.clone() * eval_pull
            - rest.clone()
            - sums.iter().cloned().sum::<C::Elem>(),
    )?;

    let mut claims = vec![];
    let mut known = Known {
        ratio,
        drawn: [&first[..], point, &[lambda]].concat(),
        claimed: vec![rest],
    };
    for (i, mut sum) in sums.into_iter().enumerate() {
        let mut challenges = vec![];
        for _ in 0..log_bits(chips[i].0) {
            let [one, infinity] = channel.recv_array()?;
            let r = channel.sample();
            // The value at 0 is what the sum leaves for it
            let zero = sum - one.clone();
            sum = zero.clone()
                + r.clone() * (one - zero)
                + infinity * r.clone() * (r.clone() - C::Elem::one());
            challenges.push(r);
        }
        let value = channel.recv_one()?;
        let weight = channel.recv_public_claim()?;
        channel.assert_zero(sum - weight.clone() * value.clone())?;
        known.drawn.extend_from_slice(&challenges);
        known.claimed.push(weight);
        claims.push(Claim {
            chip: i,
            point: [&challenges[..6], &point[..chips[i].1], &challenges[6..]].concat(),
            value,
        });
    }
    Ok((claims, known))
}

/// The leaves of one tuple column.
fn fingerprints<P>(f: &Flush, columns: &Columns, beta: B128, gammas: &[B128], out: &mut [P])
where
    P: PackedField<Scalar = B128> + WideMul,
{
    const TILE: usize = 256;
    let by: Vec<P> = gammas
        .iter()
        .enumerate()
        .map(|(j, g)| P::broadcast(if j == 0 { *g * elem(f.tag) } else { *g }))
        .collect();
    let beta = P::broadcast(beta);
    out.par_chunks_mut(TILE >> P::LOG_WIDTH)
        .enumerate()
        .for_each(|(tile, out)| {
            let n = out.len() << P::LOG_WIDTH;
            let mut words = [0u64; TILE];
            let mut sums: [<P as WideMul>::Output; TILE] =
                std::array::from_fn(|_| Default::default());
            for (l, g) in std::iter::once(&f.on).chain(&f.words).zip(&by) {
                columns.eval_into(l, tile * TILE, &mut words[..n]);
                for (s, w) in sums.iter_mut().zip(words[..n].chunks(P::WIDTH)) {
                    *s += P::wide_mul(P::from_fn(|i| elem(w[i])), *g);
                }
            }
            for (o, s) in out.iter_mut().zip(sums) {
                *o = beta + P::reduce(s);
            }
        });
}

/// Every bit of every column, summed over the rows with the weights `eq(point, row)`.
fn fold_rows(columns: &Columns, point: &[B128]) -> Vec<B128> {
    // The weights are a product of those over 128 rows and those over blocks of them, so the subset sums of the first are made once.
    let low = eq_ind_partial_eval_scalars(&point[..point.len().min(7)]);
    let high = eq_ind_partial_eval_scalars(&point[point.len().min(7)..]);
    let tables: Vec<[B128; 256]> = low
        .chunks(8)
        .map(|w| {
            let mut t = [B128::ZERO; 256];
            for s in 1..256usize {
                let bit = s.trailing_zeros() as usize;
                t[s] = t[s & (s - 1)] + w.get(bit).copied().unwrap_or(B128::ZERO);
            }
            t
        })
        .collect();
    columns
        .words
        .par_chunks(1 << columns.log_rows)
        .flat_map_iter(|column| {
            let mut total = [B128::ZERO; 64];
            for (block, h) in column.chunks(low.len()).zip(&high) {
                let mut sum = [B128::ZERO; 64];
                for (rows, t) in block.chunks(8).zip(&tables) {
                    let mut m = [0u64; 8];
                    m[..rows.len()].copy_from_slice(rows);
                    if m == [0; 8] {
                        continue;
                    }
                    // Byte k of `m` belongs to bits 8k..8k+8: each such square of 8 by 8 bits is turned
                    for k in 0..8 {
                        let mut x = 0u64;
                        for (r, w) in m.iter().enumerate() {
                            x |= (w >> (8 * k) & 0xff) << (8 * r);
                        }
                        let x = transpose8(x);
                        for b in 0..8 {
                            sum[8 * k + b] += t[(x >> (8 * b) & 0xff) as usize];
                        }
                    }
                }
                for (t, s) in total.iter_mut().zip(sum) {
                    *t += s * *h;
                }
            }
            total
        })
        .collect()
}

#[inline]
fn transpose8(mut x: u64) -> u64 {
    let t = (x ^ (x >> 7)) & 0x00aa_00aa_00aa_00aa;
    x ^= t ^ (t << 7);
    let t = (x ^ (x >> 14)) & 0x0000_cccc_0000_cccc;
    x ^= t ^ (t << 14);
    let t = (x ^ (x >> 28)) & 0x0000_0000_f0f0_f0f0;
    x ^ t ^ (t << 28)
}
