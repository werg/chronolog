//! All claims on all committed tables become one relation, which the polynomial commitment opens.
//!
//! A claim is about bits, and what is committed are elements of 128 bits, so a claim has to be switched from one to the other ("ring switching", [DP24](https://eprint.iacr.org/2024/504)). A
//! verifier does that with 128 numbers and as many Frobenius maps of each, too much inside of a hiding proof to do it for every claim. So first a sumcheck over the seven coordinates within an element
//! brings all claims to the same ones. Claims that differ only in the others add up, and are switched at once.

use binius_alloc::Allocator;
use binius_field::{Field, PackedField, field::FieldOps};
use binius_iop::channel::{IOPVerifierChannel, TransparentEvalFn, oracle_setup::DummyElem};
use binius_iop_prover::channel::IOPProverChannel;
use binius_math::{
    FieldBuffer, FieldSlice, FieldVec,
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
use binius_spartan_frontend::circuit_builder::{
    ConstraintBuilder, InstanceGenerator, WitnessGenerator,
};
use binius_spartan_verifier::wrapper::circuit_elem::CircuitElem;
use binius_verifier::{
    config::{B1, B128},
    ring_switch,
};
use rayon::prelude::*;

use crate::{Error, bus::Claim};

/// A number of the verifier: one that it has, or one of a circuit that stands for it.
pub trait Number: FieldOps<Scalar = B128> + From<B128> + 'static {
    /// If it is known where this runs.
    fn known(&self) -> Option<B128>;
}
impl Number for B128 {
    fn known(&self) -> Option<B128> {
        Some(*self)
    }
}
impl Number for DummyElem<B128> {
    fn known(&self) -> Option<B128> {
        None
    }
}
impl Number for CircuitElem<B128, ConstraintBuilder<B128>> {
    fn known(&self) -> Option<B128> {
        None
    }
}
impl Number for CircuitElem<B128, WitnessGenerator<B128>> {
    fn known(&self) -> Option<B128> {
        None
    }
}
impl Number for CircuitElem<B128, InstanceGenerator<B128>> {
    fn known(&self) -> Option<B128> {
        match self {
            CircuitElem::Constant(v) => Some(*v),
            CircuitElem::Wire { wire, .. } => wire.value(),
        }
    }
}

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

/// `tables`: for each chip its packed table, the number of its elements, and its commitment.
pub fn prove<P, A, C>(
    claims: &[Claim<B128>],
    tables: &[(FieldSlice<'_, P>, usize, C::Oracle)],
    channel: &mut C,
    alloc: &A,
) where
    P: PackedField<Scalar = B128>,
    A: Allocator,
    C: IOPProverChannel<P, A>,
{
    // What each claim is made of: its 128 parts, one for each bit of an element
    let factors: Vec<_> = claims
        .iter()
        .map(|c| {
            let (high, surplus) = c.point[LOW..].split_at(tables[c.chip].0.log_len());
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
            fold_1b_rows_for_b128_split(&tables[c.chip].0, lo, hi)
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

    let operands: Vec<(C::Oracle, FieldVec<P, A>)> = tables
        .iter()
        .enumerate()
        .filter_map(|(chip, (_, len, oracle))| {
            let mut all: Option<FieldVec<P, A>> = None;
            for ((c, (lo, hi)), by) in claims.iter().zip(&factors).zip(&by) {
                if c.chip != chip {
                    continue;
                }
                let hi = FieldBuffer::<B128>::from_values(
                    &hi.as_ref().iter().map(|h| *h * *by).collect::<Vec<_>>(),
                );
                let one = rs_eq_ind_from_factors::<A, P>(alloc, *len, lo, &hi, &switch);
                match &mut all {
                    None => all = Some(one),
                    Some(all) => all
                        .as_mut()
                        .par_iter_mut()
                        .zip(one.as_ref())
                        .for_each(|(a, b)| *a += *b),
                }
            }
            Some((oracle.clone(), all?))
        })
        .collect();
    channel.prove_multi_oracle_relation(operands, target);
}

/// `tables`: for each chip the number of its elements, and its commitment.
pub fn verify<C>(
    claims: Vec<Claim<C::Elem>>,
    tables: &[(usize, C::Oracle)],
    channel: &mut C,
) -> Result<(), Error>
where
    C: IOPVerifierChannel<B128, Elem: Number>,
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
    let target = evaluate_inplace_scalars(turned, &r);
    let switch = eq_ind_partial_eval_scalars(&r);

    let mut per_chip: Vec<Vec<Vec<C::Elem>>> = vec![vec![]; tables.len()];
    for (c, by) in claims.into_iter().zip(by) {
        // A factor goes in as one more coordinate that has to be 0, like those of words beyond the table
        let mut high = c.point[LOW..].to_vec();
        high.push(C::Elem::one() - by);
        per_chip[c.chip].push(high);
    }
    let operands: Vec<(C::Oracle, TransparentEvalFn<C::Elem>)> = tables
        .iter()
        .zip(per_chip)
        .filter(|(_, points)| !points.is_empty())
        .map(|((len, oracle), points)| {
            let (len, switch) = (*len, switch.clone());
            // It is evaluated at the end, by whoever knows all of it, so not with the numbers of a circuit: those are a hundred times slower
            let eval = move |at: &[C::Elem]| {
                let known = |v: &[C::Elem]| {
                    v.iter()
                        .map(Number::known)
                        .collect::<Option<Vec<_>>>()
                        .expect("points and random numbers are known to a verifier")
                };
                let (at, switch) = (known(at), known(&switch));
                C::Elem::from(
                    points
                        .iter()
                        .map(|high| ring_switch::eval_rs_eq(len, &known(high), &at, &switch))
                        .sum::<B128>(),
                )
            };
            (oracle.clone(), Box::new(eval) as TransparentEvalFn<C::Elem>)
        })
        .collect();
    channel.verify_multi_oracle_relation(operands, target)?;
    Ok(())
}
