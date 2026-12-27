//! All claims on all committed tables become one point of the array that they lie in, which `wide.rs` opens.
//!
//! A claim is about bits, and what is committed are elements of 128 bits, so a claim has to be switched from one to the other ("ring switching", [DP24](https://eprint.iacr.org/2024/504)). A
//! verifier does that with 128 numbers and as many Frobenius maps of each, too much inside of a hiding proof to do it for every claim. So first a sumcheck over the seven coordinates within an element
//! brings all claims to the same ones. Claims that differ only in the others add up, and are switched at once. A second sumcheck, over the whole array, leaves the one point.

use binius_alloc::Allocator;
use binius_field::{Field, PackedField, WideMul, field::FieldOps};
use binius_ip::{
    channel::IPVerifierChannel,
    sumcheck::{RoundCoeffs, RoundProof},
};
use binius_ip_prover::{
    channel::IPProverChannel,
    sumcheck::{bivariate_product_prover, common::SumcheckProver},
};
use binius_math::{
    FieldBuffer, FieldSlice,
    multilinear::{
        eq::{
            eq_ind_partial_eval, eq_ind_partial_eval_scalars, eq_ind_zero,
            scaled_eq_ind_partial_eval,
        },
        evaluate::evaluate_inplace_scalars,
    },
    tensor_algebra::TensorAlgebra,
};
use binius_prover::ring_switch::{fold_1b_rows_for_b128_split, rs_eq_ind_from_factors};
use binius_verifier::{
    config::{B1, B128},
    ring_switch,
};
use rayon::prelude::*;

use crate::{
    Error,
    bus::Claim,
    wide::{At, Committed, LANES, LOG_LANES, Shape},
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

/// `tables`: for each chip its packed table. Returns where the array is to be opened.
pub fn prove<P, A, C>(
    claims: &[Claim<B128>],
    tables: &[FieldSlice<'_, P>],
    shape: &Shape,
    committed: &Committed<P, A>,
    channel: &mut C,
    alloc: &A,
) -> At<B128>
where
    P: PackedField<Scalar = B128> + WideMul,
    <P as WideMul>::Output: Send,
    A: Allocator,
    C: IPProverChannel<B128>,
{
    // What each claim is made of: its 128 parts, one for each bit of an element
    let factors: Vec<_> = claims
        .iter()
        .map(|c| {
            let (high, surplus) = c.point[LOW..].split_at(tables[c.chip].log_len());
            let (lo, hi) = high.split_at(high.len().min(LOW));
            (
                eq_ind_partial_eval::<B128>(lo),
                scaled_eq_ind_partial_eval::<B128>(hi, eq_ind_zero(surplus)),
            )
        })
        .collect();
    let parts: Vec<Vec<B128>> = claims
        .iter()
        .zip(&factors)
        .map(|(c, (lo, hi))| {
            fold_1b_rows_for_b128_split(&tables[c.chip], lo, hi)
                .as_ref()
                .to_vec()
        })
        .collect();

    let by = powers(&channel.sample(), claims.len());
    let mut left = parts.clone();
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
    let sums: Vec<B128> = (0..1 << LOW)
        .map(|i| parts.iter().zip(&by).map(|(p, by)| p[i] * *by).sum())
        .collect();
    channel.send_many(&sums);
    let turned = TensorAlgebra::<B1, B128>::new(sums).transpose().elems;
    let switch = eq_ind_partial_eval::<B128>(&channel.sample_many(LOW));
    let target = turned
        .iter()
        .zip(switch.as_ref())
        .map(|(a, b)| *a * *b)
        .sum();

    let mut weights = FieldBuffer::<P, _>::zeros_in(alloc, shape.log_len());
    for ((c, (lo, hi)), by) in claims.iter().zip(&factors).zip(&by) {
        let hi = FieldBuffer::<B128>::from_values(
            &hi.as_ref().iter().map(|h| *h * *by).collect::<Vec<_>>(),
        );
        let one = rs_eq_ind_from_factors::<A, P>(alloc, shape.lens()[c.chip], lo, &hi, &switch);
        let (log, offset) = shape.place(c.chip);
        let mut place = weights.chunk_mut(log, offset);
        let mut place = place.chunk();
        if log >= P::LOG_WIDTH {
            place
                .as_mut()
                .par_iter_mut()
                .zip(one.as_ref())
                .for_each(|(a, b)| *a += *b);
        } else {
            (0..1 << log).for_each(|k| place.set(k, place.get(k) + one.get(k)));
        }
    }
    let array = FieldBuffer::from_view_in(alloc, committed.array());
    let mut sumcheck = bivariate_product_prover(alloc, [array, weights], target);
    let mut point = vec![];
    for _ in 0..shape.log_len() {
        let round = sumcheck.execute().pop().expect("one claim");
        channel.send_many(round.truncate().coeffs());
        let r = channel.sample();
        sumcheck.fold(r);
        point.push(r);
    }
    // It began with the highest
    point.reverse();
    let weight = sumcheck.finish()[1];
    let rows = point.split_off(LOG_LANES);
    let (lanes, mask) = committed.at(&rows);
    channel.send_many(&lanes);
    channel.send_one(mask);
    channel.send_public_claim(weight);
    let by_lane = channel.sample_many(LOG_LANES);
    let by_mask = channel.sample();
    let value = mask + by_mask * evaluate_inplace_scalars(lanes, &by_lane);
    channel.send_public_claim(value);
    At {
        rows,
        lanes: by_lane,
        mask: by_mask,
        value,
    }
}

/// What is left to check in the open: what the claims weigh at the point, and the opening there.
pub struct Known<E> {
    /// For each claim its table, and its point.
    points: Vec<(usize, Vec<E>)>,
    switch: Vec<E>,
    lanes: Vec<E>,
    weight: E,
    pub at: At<E>,
}
impl<E> Known<E> {
    /// With every value in the open.
    pub fn open(self, value: impl Fn(&E) -> Option<B128>) -> Option<Known<B128>> {
        let all = |v: Vec<E>| v.iter().map(&value).collect::<Option<Vec<_>>>();
        let points = self.points.into_iter();
        Some(Known {
            points: points
                .map(|(chip, p)| Some((chip, all(p)?)))
                .collect::<Option<_>>()?,
            switch: all(self.switch)?,
            lanes: all(self.lanes)?,
            weight: value(&self.weight)?,
            at: At {
                rows: all(self.at.rows)?,
                lanes: all(self.at.lanes)?,
                mask: value(&self.at.mask)?,
                value: value(&self.at.value)?,
            },
        })
    }
}
impl Known<B128> {
    pub fn check(&self, shape: &Shape) -> Result<(), Error> {
        let at = [&self.lanes[..], &self.at.rows].concat();
        let switch = eq_ind_partial_eval_scalars(&self.switch);
        let weight = self.points.par_iter().map(|(chip, point)| {
            let (log, offset) = shape.place(*chip);
            let (within, which) = at.split_at(log);
            let here = which.iter().enumerate().map(|(i, r)| {
                if offset >> i & 1 == 1 {
                    *r
                } else {
                    B128::ONE + *r
                }
            });
            here.product::<B128>()
                * ring_switch::eval_rs_eq(shape.lens()[*chip], point, within, &switch)
        });
        if weight.sum::<B128>() != self.weight {
            return Err("claims that weigh something else".into());
        }
        Ok(())
    }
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
    let sums = channel.recv_many(1 << LOW)?;
    let together = values
        .into_iter()
        .zip(&by)
        .map(|(v, by)| v * by.clone())
        .sum::<C::Elem>();
    channel.assert_zero(together - evaluate_inplace_scalars(sums.clone(), &point))?;
    let turned = TensorAlgebra::<B1, C::Elem>::new(sums).transpose().elems;
    let r = channel.sample_many(LOW);
    let mut sum = evaluate_inplace_scalars(turned, &r);
    let points = claims
        .into_iter()
        .zip(by)
        .map(|(c, by)| {
            // A factor goes in as one more coordinate that has to be 0, like those of words beyond the table
            let mut high = c.point[LOW..].to_vec();
            high.push(C::Elem::one() - by);
            (c.chip, high)
        })
        .collect();

    let mut point = vec![];
    for _ in 0..shape.log_len() {
        let round = RoundProof(RoundCoeffs(channel.recv_many(2)?));
        let r = channel.sample();
        sum = round.recover(sum).evaluate(&r);
        point.push(r);
    }
    point.reverse();
    let rows = point.split_off(LOG_LANES);
    let lanes = channel.recv_many(LANES)?;
    let mask = channel.recv_one()?;
    let weight = channel.recv_public_claim()?;
    let here = evaluate_inplace_scalars(lanes.clone(), &point);
    channel.assert_zero(sum - weight.clone() * here)?;
    let by_lane = channel.sample_many(LOG_LANES);
    let by_mask = channel.sample();
    let value = channel.recv_public_claim()?;
    let together = mask + by_mask.clone() * evaluate_inplace_scalars(lanes, &by_lane);
    channel.assert_zero(value.clone() - together)?;
    Ok(Known {
        points,
        switch: r,
        lanes: point,
        weight,
        at: At {
            rows,
            lanes: by_lane,
            mask: by_mask,
            value,
        },
    })
}
