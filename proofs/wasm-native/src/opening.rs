//! All claims on all committed tables become one point of the array that they lie in, which `wide.rs` opens.
//!
//! A claim is about bits, and what is committed are elements of 128 bits, so a claim has to be switched from one to the other ("ring switching", [DP24](https://eprint.iacr.org/2024/504)). A
//! verifier does that with 128 numbers and as many Frobenius maps of each, too much inside of another proof to do it for every claim. So claims come together before: a sumcheck over the seven
//! coordinates within an element brings all claims to the same ones, and a second one, over the whole array, to the same place in it. That one claim is switched, and a third sumcheck leaves the point.

use binius_alloc::{Allocator, GlobalAllocator, VecLike};
use binius_core::{ValueTable, Word};
use binius_field::{
    Field, PackedField, WideMul,
    field::FieldOps,
    packed_extension::{cast_base, cast_ext},
    transpose::transpose_square_blocks_array,
};
use binius_ip::{
    channel::IPVerifierChannel,
    sumcheck::{RoundCoeffs, RoundProof},
};
use binius_ip_prover::{
    channel::IPProverChannel,
    sumcheck::{bivariate_product_prover, common::SumcheckProver},
};
use binius_m4_prover::pack_table;
use binius_math::{
    FieldBuffer, FieldSlice, FieldSliceMut, FieldVec,
    multilinear::{
        eq::{
            eq_ind_partial_eval, eq_ind_partial_eval_scalars, eq_ind_zero,
            scaled_eq_ind_partial_eval,
        },
        eq_prefix::eq_ind_prefix_eval,
        evaluate::evaluate_inplace_scalars,
    },
    tensor_algebra::TensorAlgebra,
};
use binius_prover::ring_switch::rs_eq_ind_from_factors;
use binius_verifier::{
    config::{B1, B128},
    ring_switch,
};
use rayon::prelude::*;

use crate::{
    Error,
    bus::{Claim, block_eq},
    wide::{At, Committed, LANES, LOG_LANES, Pinned, Shape, TASK, filled},
};

/// Coordinates within an element.
const LOW: usize = 7;

fn powers<E: FieldOps>(base: &E, n: usize) -> Vec<E> {
    std::iter::successors(Some(E::one()), |p| Some(p.clone() * base.clone()))
        .take(n)
        .collect()
}

/// `eq` of two points.
fn eq<E: FieldOps>(a: &[E], b: &[E]) -> E {
    a.iter()
        .zip(b)
        .map(|(a, b)| E::one() + a.clone() + b.clone())
        .product()
}

/// Two arrays, the claim on the sum of their products, and a factor of it all. The arrays can have fewer lanes than those that the point is for.
struct Product<P: PackedField<Scalar = B128>, A: Allocator> {
    both: [FieldVec<P, A>; 2],
    target: B128,
    by: B128,
}

/// One sumcheck for all, over `[lane | row]` from the highest coordinate down. An array with fewer lanes is as one that has zeros in the others. Leaves the point, and what each pair has there, by its
/// own coordinates.
fn product_sumcheck<P, A, C>(
    all: Vec<Product<P, A>>,
    log_rows: usize,
    channel: &mut C,
    alloc: &A,
) -> (Vec<B128>, Vec<[B128; 2]>)
where
    P: PackedField<Scalar = B128> + WideMul,
    <P as WideMul>::Output: Send,
    A: Allocator,
    C: IPProverChannel<B128>,
{
    let mut all: Vec<_> = all
        .into_iter()
        .map(|p| {
            let lanes = p.both[0].log_len() - log_rows;
            (
                bivariate_product_prover(alloc, p.both, p.target),
                lanes,
                p.target,
                p.by,
            )
        })
        .collect();
    let mut point = vec![];
    for left in (0..log_rows + LOG_LANES).rev() {
        let there = |lanes: usize| left >= LOG_LANES || left < lanes;
        let mut sum = [B128::ZERO; 3];
        let mut own = vec![];
        for (sumcheck, lanes, claim, by) in &mut all {
            let round = if there(*lanes) {
                sumcheck.execute().pop().expect("one claim")
            } else {
                // Both have a factor `1 + x` more
                RoundCoeffs(vec![*claim, B128::ZERO, *claim])
            };
            sum.iter_mut()
                .zip(&round.0)
                .for_each(|(s, c)| *s += *c * *by);
            own.push(round);
        }
        channel.send_many(RoundCoeffs(sum.to_vec()).truncate().coeffs());
        let r = channel.sample();
        for ((sumcheck, lanes, claim, by), round) in all.iter_mut().zip(own) {
            if there(*lanes) {
                *claim = round.evaluate(&r);
                sumcheck.fold(r);
            } else {
                *by *= (B128::ONE + r) * (B128::ONE + r);
            }
        }
        point.push(r);
    }
    // It began with the highest
    point.reverse();
    let left = all.into_iter().map(|(sumcheck, ..)| {
        let left = sumcheck.finish();
        [left[0], left[1]]
    });
    (point, left.collect())
}

/// The coordinates of an array with fewer lanes, and what the lanes that it hasn't come to in a product of two.
fn of_fewer<E: FieldOps>(point: &[E], log_lanes: usize) -> (Vec<E>, E) {
    let none = eq_ind_zero(&point[log_lanes..LOG_LANES]);
    let own = [&point[..log_lanes], &point[LOG_LANES..]].concat();
    (own, none.clone() * none)
}

/// A claim's part in one of the arrays: where the elements are that it is about, how many, and at which point.
struct Part<E> {
    place: (usize, usize),
    len: usize,
    by: E,
    point: Vec<E>,
}
/// Of the tables, and of the pinned columns. `point`: the coordinates over a table's elements.
fn parts<E: FieldOps>(shape: &Shape, chip: usize, by: &E, point: &[E]) -> [Option<Part<E>>; 2] {
    let table = {
        let place = shape.place(chip);
        let (own, surplus) = point.split_at(place.0);
        Part {
            place,
            len: shape.lens()[chip],
            by: by.clone() * eq_ind_zero(surplus),
            point: own.to_vec(),
        }
    };
    let pinned = shape.pins(chip).map(|(len, begin, place)| Part {
        place,
        len,
        by: by.clone() * block_eq(begin, place.0, point),
        point: point[..place.0].to_vec(),
    });
    [Some(table), pinned]
}

/// For each pair of factors: what each bit of an element adds up to over all of them, weighted by the factors' product. The first of the two is for the lowest coordinates, at most `LOW`.
///
/// Tables are far from full, and there are two claims on most, so this skips what is zero and reads a table once.
fn fold_bits<P>(
    table: &FieldSlice<'_, P>,
    factors: &[&(FieldBuffer<B128>, FieldBuffer<B128>)],
) -> Vec<Vec<B128>>
where
    P: PackedField<Scalar = B128> + WideMul,
    <P as WideMul>::Output: Send,
{
    const BITS: usize = 1 << LOW;
    let block = factors[0].0.as_ref().len();
    for (lo, hi) in factors {
        assert_eq!(lo.as_ref().len(), block);
        assert_eq!(lo.log_len() + hi.log_len(), table.log_len());
        assert!(block <= BITS && (block >= P::WIDTH || hi.log_len() == 0));
    }
    let lookups: Vec<_> = factors.iter().map(|(lo, _)| subset_sums(lo.as_ref())).collect();
    let none = || vec![<P as WideMul>::Output::default(); factors.len() * BITS / P::WIDTH];
    let sums = table
        .as_ref()
        .par_chunks(block.div_ceil(P::WIDTH))
        .enumerate()
        .with_min_len(16)
        .fold(none, |mut all, (at, elems)| {
            if elems.iter().all(|x| *x == P::zero()) {
                return all;
            }
            let mut rows = [B128::ZERO; BITS];
            let there = elems.iter().flat_map(|x| x.iter()).take(block);
            rows.iter_mut().zip(there).for_each(|(to, x)| *to = x);
            let mut sums = vec![[[B128::ZERO; 8]; 16]; factors.len()];
            for (group, rows) in rows.as_chunks::<8>().0.iter().enumerate() {
                if *rows == [B128::ZERO; 8] {
                    continue;
                }
                // Then byte `i` of number `j` has the eight rows' bits `8 i + j`
                let mut bits = rows.map(cast_base::<B1, B128>);
                transpose_square_blocks_array::<_, 3, 8>(&mut bits);
                for (j, bits) in bits.into_iter().enumerate() {
                    let bytes = u128::from(cast_ext::<B1, B128>(bits)).to_le_bytes();
                    for (sums, lookup) in sums.iter_mut().zip(&lookups) {
                        for (sums, byte) in sums.iter_mut().zip(bytes) {
                            sums[j] += lookup[group][byte as usize];
                        }
                    }
                }
            }
            let each = all.chunks_mut(BITS / P::WIDTH).zip(&sums).zip(factors);
            for ((all, sums), (_, hi)) in each {
                let (sums, by) = (sums.as_flattened(), P::broadcast(hi.as_ref()[at]));
                for (k, all) in all.iter_mut().enumerate() {
                    *all += P::wide_mul(P::from_fn(|i| sums[k * P::WIDTH + i]), by);
                }
            }
            all
        })
        .reduce(none, |mut a, b| {
            a.iter_mut().zip(b).for_each(|(a, b)| *a += b);
            a
        });
    let sums: Vec<P> = sums.into_iter().map(P::reduce).collect();
    sums.chunks(BITS / P::WIDTH)
        .map(|s| s.iter().flat_map(|x| x.iter()).collect())
        .collect()
}

/// For each eight weights the sum of every choice of them.
fn subset_sums(weights: &[B128]) -> Box<[[B128; 256]; 16]> {
    let mut all = Box::new([[B128::ZERO; 256]; 16]);
    for (t, w) in all.iter_mut().zip(weights.chunks(8)) {
        for s in 1..256usize {
            let weight = w.get(s.trailing_zeros() as usize);
            t[s] = t[s & (s - 1)] + weight.copied().unwrap_or(B128::ZERO);
        }
    }
    all
}

/// Each element's value at a point of the seven coordinates within it.
fn within<P, A>(array: &FieldSlice<'_, P>, point: &[B128], alloc: &A) -> FieldVec<P, A>
where
    P: PackedField<Scalar = B128>,
    A: Allocator,
{
    // What each byte of an element adds
    let tables = subset_sums(&eq_ind_partial_eval_scalars(point));
    let of = |x: B128| {
        let bytes = u128::from(x).to_le_bytes();
        let mut sum = B128::ZERO;
        for (b, t) in bytes.iter().zip(tables.iter()) {
            sum += t[*b as usize];
        }
        sum
    };
    let n = array.as_ref().len();
    let mut out = alloc.alloc::<P>(n);
    out.spare_capacity_mut()[..n]
        .par_iter_mut()
        .zip(array.as_ref())
        .with_min_len(TASK / 4)
        .for_each(|(out, x)| {
            // Much of the array is empty
            out.write(match *x == P::zero() {
                true => P::zero(),
                false => P::from_fn(|i| of(x.get(i))),
            });
        });
    // SAFETY: all of them were written.
    unsafe { out.set_len(n) };
    FieldBuffer::new(array.log_len(), out)
}

/// The sum of the products.
fn inner<P, D>([a, b]: &[FieldBuffer<P, D>; 2]) -> B128
where
    P: PackedField<Scalar = B128>,
    D: std::ops::Deref<Target = [P]>,
{
    let each = a.as_ref().par_iter().zip(b.as_ref()).with_min_len(1 << 10);
    let sum = each.map(|(a, b)| *a * *b).reduce(P::zero, |a, b| a + b);
    sum.iter().take(1 << a.log_len()).sum()
}

/// Adds `eq`, in two factors, to the first `len` elements. The second has the claim's factor in it.
fn add_eq<P: PackedField<Scalar = B128>>(
    to: &mut FieldSliceMut<'_, P>,
    len: usize,
    lo: &FieldBuffer<B128>,
    hi: &FieldBuffer<B128>,
) {
    let (lo, hi) = (lo.as_ref(), hi.as_ref());
    if to.log_len() < P::LOG_WIDTH || lo.len() < P::WIDTH {
        let at = |i: usize| lo[i % lo.len()] * hi[i / lo.len()];
        return (0..len).for_each(|i| to.set(i, to.get(i) + at(i)));
    }
    let block = lo.len() >> P::LOG_WIDTH;
    let wide: Vec<P> = (0..block)
        .map(|k| P::from_fn(|i| lo[(k << P::LOG_WIDTH) + i]))
        .collect();
    to.as_mut()
        .par_chunks_mut(block)
        .zip(hi)
        .take(len.div_ceil(lo.len()))
        .enumerate()
        .with_min_len((TASK / block).max(1))
        .for_each(|(n, (to, hi))| {
            let (by, left) = (P::broadcast(*hi), len - n * lo.len());
            let whole = (left >> P::LOG_WIDTH).min(block);
            for (to, lo) in to[..whole].iter_mut().zip(&wide) {
                *to += by * *lo;
            }
            if whole < block {
                let there = |i: usize| (whole << P::LOG_WIDTH) + i < left;
                let last = P::from_fn(|i| if there(i) { wide[whole].get(i) } else { B128::ZERO });
                to[whole] += by * last;
            }
        });
}

/// Elements of a table when it is packed, as a power of two.
fn log_len(table: &ValueTable<&[Word]>) -> usize {
    table.as_words().len().div_ceil(2).next_power_of_two().ilog2() as usize
}

/// What each claim is made of: its 128 parts, one for each bit of an element. `tables`: for each chip its table, which is packed only while it is read. Nobody needs it afterwards.
pub fn bits<P>(claims: &[Claim<B128>], tables: &[ValueTable<&[Word]>]) -> Vec<Vec<B128>>
where
    P: PackedField<Scalar = B128>,
{
    let factors: Vec<_> = claims
        .iter()
        .map(|c| {
            let (high, surplus) = c.point[LOW..].split_at(log_len(&tables[c.chip]));
            let (lo, hi) = high.split_at(high.len().min(LOW));
            (
                eq_ind_partial_eval::<B128>(lo),
                scaled_eq_ind_partial_eval::<B128>(hi, eq_ind_zero(surplus)),
            )
        })
        .collect();
    let mut bits = vec![vec![]; claims.len()];
    for (chip, table) in tables.iter().enumerate() {
        let on: Vec<usize> = (0..claims.len()).filter(|i| claims[*i].chip == chip).collect();
        if on.is_empty() {
            continue;
        }
        let factors: Vec<_> = on.iter().map(|i| &factors[*i]).collect();
        let table = pack_table::<P, _, _>(table, &GlobalAllocator);
        for (i, sums) in on.iter().zip(fold_bits(&table.as_view(), &factors)) {
            bits[*i] = sums;
        }
    }
    bits
}

/// `bits`: of each claim. Returns where the array is to be opened.
pub fn prove<P, A, B, C>(
    claims: &[Claim<B128>],
    bits: Vec<Vec<B128>>,
    shape: &Shape,
    committed: &Committed<P, B>,
    pinned: Option<&Pinned<P>>,
    channel: &mut C,
    alloc: &A,
) -> At<B128>
where
    P: PackedField<Scalar = B128> + WideMul,
    <P as WideMul>::Output: Send,
    A: Allocator,
    B: Allocator,
    C: IPProverChannel<B128>,
{
    let by = powers(&channel.sample(), claims.len());
    let mut left = bits;
    let mut weights: Vec<Vec<B128>> = claims
        .iter()
        .zip(&by)
        .map(|(c, by)| {
            eq_ind_partial_eval_scalars(&c.point[..LOW])
                .into_iter()
                .map(|e| e * *by)
                .collect()
        })
        .collect();
    let mut point = vec![];
    for _ in 0..LOW {
        let (mut one, mut infinity) = (B128::ZERO, B128::ZERO);
        for (w, b) in weights.iter().zip(&left) {
            for (w, b) in w.as_chunks::<2>().0.iter().zip(b.as_chunks::<2>().0) {
                one += w[1] * b[1];
                infinity += (w[0] + w[1]) * (b[0] + b[1]);
            }
        }
        channel.send_many(&[one, infinity]);
        let r = channel.sample();
        for v in weights.iter_mut().chain(&mut left) {
            *v = v
                .as_chunks::<2>()
                .0
                .iter()
                .map(|[a, b]| *a + r * (*a + *b))
                .collect();
        }
        point.push(r);
    }
    channel.send_many(&left.iter().map(|v| v[0]).collect::<Vec<_>>());

    let by = powers(&channel.sample(), claims.len());
    let arrays: Vec<FieldSlice<'_, P>> = [Some(committed.array()), pinned.map(|p| p.array())]
        .into_iter()
        .flatten()
        .collect();
    let mut weights: Vec<_> = (arrays.iter())
        .map(|a| filled(alloc, a.log_len(), P::zero()))
        .collect();
    for (c, by) in claims.iter().zip(&by) {
        let high = &c.point[LOW..];
        for (part, weights) in parts(shape, c.chip, by, high).into_iter().zip(&mut weights) {
            let Some(part) = part else { continue };
            let (lo, hi) = part.point.split_at(part.point.len().min(LOW));
            let (lo, hi) = (
                eq_ind_partial_eval::<B128>(lo),
                scaled_eq_ind_partial_eval::<B128>(hi, part.by),
            );
            let mut place = weights.chunk_mut(part.place.0, part.place.1);
            add_eq(&mut place.chunk(), part.len, &lo, &hi);
        }
    }
    let products = arrays.iter().zip(weights).map(|(array, weights)| {
        let both = [within(array, &point, alloc), weights];
        Product {
            target: inner(&both),
            both,
            by: B128::ONE,
        }
    });
    let log_rows = shape.log_rows();
    let (place, left) = product_sumcheck(products.collect(), log_rows, channel, alloc);
    let own = |point: &[B128], array: usize| match array {
        0 => (point.to_vec(), B128::ONE),
        _ => of_fewer(point, arrays[array].log_len() - log_rows),
    };
    for (i, [here, together]) in left.iter().enumerate() {
        channel.send_one(*here);
        channel.send_public_claim(*together * own(&place, i).1);
    }

    let factors: Vec<_> = (0..arrays.len())
        .map(|i| {
            let place = own(&place, i).0;
            let (lo, hi) = place.split_at(place.len().min(LOW));
            (
                eq_ind_partial_eval::<B128>(lo),
                eq_ind_partial_eval::<B128>(hi),
            )
        })
        .collect();
    let mut all_sums = vec![];
    for (array, factors) in arrays.iter().zip(&factors) {
        let sums = fold_bits(array, &[factors]).remove(0);
        channel.send_many(&sums);
        all_sums.push(sums);
    }
    let switch = eq_ind_partial_eval::<B128>(&channel.sample_many(LOW));
    let by = pinned.map(|_| channel.sample());
    let products = arrays.iter().zip(&factors).zip(all_sums).enumerate();
    let products = products.map(|(i, ((array, (lo, hi)), sums))| {
        let turned = TensorAlgebra::<B1, B128>::new(sums).transpose().elems;
        let target = (turned.iter().zip(switch.as_ref()))
            .map(|(a, b)| *a * *b)
            .sum();
        let len = 1 << array.log_len();
        let weights = rs_eq_ind_from_factors::<A, P>(alloc, len, lo, hi, &switch);
        Product {
            both: [FieldBuffer::from_view_in(alloc, *array), weights],
            target,
            by: if i == 0 { B128::ONE } else { by.expect("drawn") },
        }
    });
    let (mut point, left) = product_sumcheck(products.collect(), log_rows, channel, alloc);
    let weights: Vec<B128> = (left.iter().enumerate())
        .map(|(i, [_, weight])| {
            let by = if i == 0 { B128::ONE } else { by.expect("drawn") };
            *weight * own(&point, i).1 * by
        })
        .collect();
    let rows = point.split_off(LOG_LANES);
    let (lanes, mask) = committed.at(&rows);
    let pinned_lanes = pinned.map(|p| p.at(&rows));
    channel.send_many(&lanes);
    pinned_lanes.iter().for_each(|l| channel.send_many(l));
    channel.send_one(mask);
    weights.iter().for_each(|w| channel.send_public_claim(*w));
    let by_lane = channel.sample_many(LOG_LANES);
    let by_mask = channel.sample();
    let mut value = mask + by_mask * evaluate_inplace_scalars(lanes, &by_lane);
    let pins = pinned_lanes.map(|l| {
        let by = channel.sample();
        let log = l.len().ilog2() as usize;
        value += by * evaluate_inplace_scalars(l, &by_lane[..log]);
        by
    });
    channel.send_public_claim(value);
    At {
        rows,
        lanes: by_lane,
        mask: by_mask,
        pins,
        value,
    }
}

/// What is left to check about values that all may know, and where the arrays are to be opened. Where there are two of something, the second is for the pinned columns.
pub struct Known<E> {
    /// For each claim its table, its factor, and its point.
    points: Vec<(usize, E, Vec<E>)>,
    /// Where they come together in the arrays, and what they weigh there.
    place: Vec<E>,
    together: Vec<E>,
    switch: Vec<E>,
    /// The factor of the pinned columns' array after the switch.
    by: Option<E>,
    lanes: Vec<E>,
    weights: Vec<E>,
    pub at: At<E>,
}
impl<E> Known<E> {
    /// With every value in the open.
    pub fn open(self, value: impl Fn(&E) -> Option<B128>) -> Option<Known<B128>> {
        let all = |v: Vec<E>| v.iter().map(&value).collect::<Option<Vec<_>>>();
        let maybe = |v: Option<E>| match v {
            None => Some(None),
            Some(v) => value(&v).map(Some),
        };
        let points = self.points.into_iter();
        Some(Known {
            points: points
                .map(|(chip, by, p)| Some((chip, value(&by)?, all(p)?)))
                .collect::<Option<_>>()?,
            place: all(self.place)?,
            together: all(self.together)?,
            switch: all(self.switch)?,
            by: maybe(self.by)?,
            lanes: all(self.lanes)?,
            weights: all(self.weights)?,
            at: At {
                rows: all(self.at.rows)?,
                lanes: all(self.at.lanes)?,
                mask: value(&self.at.mask)?,
                pins: maybe(self.at.pins)?,
                value: value(&self.at.value)?,
            },
        })
    }
}
impl<E: FieldOps<Scalar = B128>> Known<E> {
    pub fn check<C>(&self, shape: &Shape, channel: &mut C) -> Result<(), Error>
    where
        C: IPVerifierChannel<B128, Elem = E>,
    {
        let at = [&self.lanes[..], &self.at.rows].concat();
        let switch = eq_ind_partial_eval_scalars(&self.switch);
        let of = |array: usize, point: &[E]| match (array, shape.log_pin_lanes()) {
            (0, _) => (point.to_vec(), E::one()),
            (_, log_lanes) => of_fewer(point, log_lanes.expect("pinned columns")),
        };
        let mut together = vec![E::zero(); self.together.len()];
        for (chip, by, point) in &self.points {
            for (i, part) in parts(shape, *chip, by, point).into_iter().enumerate() {
                let Some(part) = part else { continue };
                let place = of(i, &self.place).0;
                let (within, which) = place.split_at(part.place.0);
                together[i] += part.by
                    * eq_ind_prefix_eval(part.len, &part.point, within)
                    * block_eq(part.place.1, 0, which);
            }
        }
        for (i, together) in together.into_iter().enumerate() {
            let (place, none) = of(i, &self.place);
            channel.assert_zero(together * none - self.together[i].clone())?;
            let (at, none) = of(i, &at);
            let by = if i == 0 { None } else { self.by.clone() }.unwrap_or(E::one());
            let weight = ring_switch::eval_rs_eq(1 << place.len(), &place, &at, &switch);
            channel.assert_zero(weight * none * by - self.weights[i].clone())?;
        }
        Ok(())
    }
}

/// The verifier's half of `product_sumcheck`: the point, and what is left of the sum.
fn product_rounds<C>(
    rounds: usize,
    mut sum: C::Elem,
    channel: &mut C,
) -> Result<(Vec<C::Elem>, C::Elem), Error>
where
    C: IPVerifierChannel<B128>,
    C::Elem: FieldOps<Scalar = B128> + From<B128>,
{
    let mut point = vec![];
    for _ in 0..rounds {
        let round = RoundProof(RoundCoeffs(channel.recv_many(2)?));
        let r = channel.sample();
        sum = round.recover(sum).evaluate(&r);
        point.push(r);
    }
    point.reverse();
    Ok((point, sum))
}

/// Whoever calls it has to check what is `Known` too, and that the tables open there.
pub fn verify<C>(
    claims: Vec<Claim<C::Elem>>,
    shape: &Shape,
    channel: &mut C,
) -> Result<Known<C::Elem>, Error>
where
    C: IPVerifierChannel<B128>,
    C::Elem: FieldOps<Scalar = B128> + From<B128>,
{
    let by = powers(&channel.sample(), claims.len());
    let mut sum = claims
        .iter()
        .zip(&by)
        .map(|(c, by)| c.value.clone() * by.clone())
        .sum::<C::Elem>();
    let mut point = vec![];
    for _ in 0..LOW {
        let [one, infinity] = channel.recv_array()?;
        let r = channel.sample();
        let zero = sum - one.clone();
        sum = zero.clone()
            + r.clone() * (one - zero)
            + infinity * r.clone() * (r.clone() - C::Elem::one());
        point.push(r);
    }
    let values = channel.recv_many(claims.len())?;
    let together = claims
        .iter()
        .zip(&by)
        .zip(&values)
        .map(|((c, by), v)| by.clone() * eq(&c.point[..LOW], &point) * v.clone())
        .sum::<C::Elem>();
    channel.assert_zero(sum - together)?;

    let by = powers(&channel.sample(), claims.len());
    let sum = values
        .into_iter()
        .zip(&by)
        .map(|(v, by)| v * by.clone())
        .sum::<C::Elem>();
    let points = claims
        .into_iter()
        .zip(by)
        .map(|(c, by)| (c.chip, by, c.point[LOW..].to_vec()))
        .collect();
    let pin_lanes = shape.log_pin_lanes();
    let arrays = 1 + pin_lanes.is_some() as usize;
    let (place, mut sum) = product_rounds(shape.log_len(), sum, channel)?;
    let (mut here, mut together) = (vec![], vec![]);
    for _ in 0..arrays {
        here.push(channel.recv_one()?);
        together.push(channel.recv_public_claim()?);
        sum -= here[here.len() - 1].clone() * together[here.len() - 1].clone();
    }
    channel.assert_zero(sum)?;

    let mut turned = vec![];
    for here in here {
        let sums = channel.recv_many(1 << LOW)?;
        channel.assert_zero(here - evaluate_inplace_scalars(sums.clone(), &point))?;
        turned.push(TensorAlgebra::<B1, C::Elem>::new(sums).transpose().elems);
    }
    let switch = channel.sample_many(LOW);
    let by = pin_lanes.map(|_| channel.sample());
    let mut turned = turned
        .into_iter()
        .map(|t| evaluate_inplace_scalars(t, &switch));
    let mut sum = turned.next().expect("the tables");
    if let (Some(by), Some(pinned)) = (&by, turned.next()) {
        sum += by.clone() * pinned;
    }
    let (mut point, mut sum) = product_rounds(shape.log_len(), sum, channel)?;
    let rows = point.split_off(LOG_LANES);
    let lanes = channel.recv_many(LANES)?;
    let pinned_lanes = pin_lanes
        .map(|log| channel.recv_many(1 << log))
        .transpose()?;
    let mask = channel.recv_one()?;
    let mut weights = vec![];
    for lanes in [Some(&lanes), pinned_lanes.as_ref()].into_iter().flatten() {
        let weight = channel.recv_public_claim()?;
        let log = lanes.len().ilog2() as usize;
        sum -= weight.clone() * evaluate_inplace_scalars(lanes.clone(), &point[..log]);
        weights.push(weight);
    }
    channel.assert_zero(sum)?;
    let by_lane = channel.sample_many(LOG_LANES);
    let by_mask = channel.sample();
    let mut all = mask + by_mask.clone() * evaluate_inplace_scalars(lanes, &by_lane);
    let pins = pinned_lanes.map(|l| {
        let by = channel.sample();
        let log = l.len().ilog2() as usize;
        all += by.clone() * evaluate_inplace_scalars(l, &by_lane[..log]);
        by
    });
    let value = channel.recv_public_claim()?;
    channel.assert_zero(value.clone() - all)?;
    Ok(Known {
        points,
        place,
        together,
        switch,
        by,
        lanes: point,
        weights,
        at: At {
            rows,
            lanes: by_lane,
            mask: by_mask,
            pins,
            value,
        },
    })
}

#[cfg(test)]
mod tests {
    use binius_field::{PackedGhash1x128b, PackedGhash2x128b, Random};
    use binius_prover::ring_switch::fold_1b_rows_for_b128_split;
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;

    fn random(rng: &mut StdRng, n: usize) -> Vec<B128> {
        (0..n).map(|_| B128::random(&mut *rng)).collect()
    }

    fn folds<P>()
    where
        P: PackedField<Scalar = B128> + WideMul,
        <P as WideMul>::Output: Send,
    {
        let mut rng = StdRng::seed_from_u64(1);
        for log_len in [1, 3, 6, 7, 8, 13] {
            // Runs of zeros of all lengths, and small numbers
            let mut none = false;
            let elems: Vec<B128> = (0..1 << log_len)
                .map(|_| {
                    none ^= rng.random_ratio(1, 100);
                    match none {
                        true => B128::ZERO,
                        false => B128::new(rng.random::<u128>() >> rng.random_range(0..128)),
                    }
                })
                .collect();
            let table = FieldBuffer::<P>::from_values(&elems);
            let factors: Vec<_> = (0..3)
                .map(|_| {
                    let point = random(&mut rng, log_len);
                    let (lo, hi) = point.split_at(log_len.min(LOW));
                    (eq_ind_partial_eval::<B128>(lo), eq_ind_partial_eval::<B128>(hi))
                })
                .collect();
            let all: Vec<_> = factors.iter().collect();
            let theirs = factors.iter().map(|(lo, hi)| {
                fold_1b_rows_for_b128_split(&table, lo, hi).as_ref().to_vec()
            });
            assert_eq!(fold_bits(&table.as_view(), &all), theirs.collect::<Vec<_>>());
        }
    }

    #[test]
    fn bits_fold_as_upstream_folds_them() {
        folds::<PackedGhash1x128b>();
        folds::<PackedGhash2x128b>();
    }

    #[test]
    fn weights_go_to_the_first_elements() {
        type P = PackedGhash2x128b;
        let mut rng = StdRng::seed_from_u64(2);
        for (log_len, len) in [(0, 1), (1, 1), (4, 13), (7, 128), (9, 129), (9, 383), (15, 20001), (15, 1 << 15)] {
            let point = random(&mut rng, log_len);
            let (lo, hi) = point.split_at(log_len.min(LOW));
            let before = random(&mut rng, 1 << log_len);
            let mut to = FieldBuffer::<P>::from_values(&before);
            let by = B128::random(&mut rng);
            let factors = (eq_ind_partial_eval::<B128>(lo), scaled_eq_ind_partial_eval::<B128>(hi, by));
            add_eq(&mut to.as_mut_view(), len, &factors.0, &factors.1);
            for (i, (before, eq)) in before.iter().zip(eq_ind_partial_eval_scalars(&point)).enumerate() {
                let added = if i < len { by * eq } else { B128::ZERO };
                assert_eq!(to.get(i), *before + added, "{i} of {len}");
            }
        }
    }
}
