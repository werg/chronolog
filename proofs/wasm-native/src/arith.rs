//! A chip's constraints, for all its rows, come down to one evaluation of its committed table.
//!
//! This is Binius64's proof of a batch (`prove_chip` and `verify_chip` in `binius-m4-prover` and `binius-m4-verifier`, Apache-2.0 or MIT) but for how it begins and ends: the table was committed
//! before, the opening is left to `opening.rs`, which does it once for all chips, and what the constants come to is said in the open.

use std::iter;

use binius_alloc::{Allocator, CollectIntoAllocVec, VecLike};
use binius_core::{
    ValueTable, Word,
    constraint_system::{ConstraintSystem, InoutSegment},
};
use binius_field::{Field, PackedField, Rijndael8b, field::FieldOps};
use binius_iop::channel::IOPVerifierChannel;
use binius_iop_prover::channel::IOPProverChannel;
use binius_ip::channel::{IPVerifierChannel, WordIPVerifierChannel};
use binius_ip_prover::channel::IPProverChannel;
use binius_m4_prover::OperandColumns;
use binius_math::{
    BinarySubspace, FieldBuffer, inner_product::inner_product,
    multilinear::eq::eq_ind_partial_eval, univariate::EvaluationDomain,
};
use binius_prover::{
    fold_word::{BitAxisFolder, FoldedWord, WordAxisFolder},
    protocols::{
        binmul, bitand, intmul,
        rerand::OperandWitness,
        shift::{
            KeyCollection, KeySegment, OperandClaims, PreparedOperandClaims, ShiftChallengePoint,
            ShiftIndSumcheck, phase_1::SparseShiftRows, phase_2::run_sumcheck,
        },
    },
};
use binius_verifier::{
    config::B128,
    protocols::{
        bitand::AndCheckOutput,
        shift::{self, WiringEvalClaim, WiringInfo, evaluate_words_mle},
    },
    reduction::{ReductionOutput, reduce_constraints},
};
use rayon::prelude::*;

use crate::{Error, Outcome, bus::Claim};

/// What there is to know about a chip before any run.
pub struct Setup {
    cs: ConstraintSystem,
    wiring: WiringInfo,
    log_rows: usize,
}

/// What is left to check about values that everybody knows: the constraints themselves, and the constants in them.
pub struct Known<'a, E> {
    pub wiring: WiringEvalClaim<'a, E>,
    constants: &'a [Word],
    r_j: Vec<E>,
    r_y: Vec<E>,
    constants_eval: E,
}

impl<'a, E> Known<'a, E> {
    /// With every value in the open.
    pub fn open(self, value: impl Fn(&E) -> Option<B128>) -> Option<Known<'a, B128>> {
        let all = |v: Vec<E>| v.iter().map(&value).collect::<Option<Vec<_>>>();
        Some(Known {
            wiring: WiringEvalClaim {
                eval_fn: self.wiring.eval_fn,
                inputs: all(self.wiring.inputs)?,
                claimed: value(&self.wiring.claimed)?,
            },
            constants: self.constants,
            r_j: all(self.r_j)?,
            r_y: all(self.r_y)?,
            constants_eval: value(&self.constants_eval)?,
        })
    }
}

impl<E: FieldOps<Scalar = B128> + From<B128>> Known<'_, E> {
    pub fn check<C>(self, channel: &mut C) -> Result<(), Error>
    where
        C: IPVerifierChannel<B128, Elem = E>,
    {
        let constants = evaluate_words_mle::<B128, E>(self.constants, &self.r_j, &self.r_y);
        channel.assert_zero(constants - self.constants_eval)?;
        Ok(self.wiring.check_symbolic(channel)?)
    }
}

/// Of the check of the shifts: the domain of a word's bits.
fn domains() -> (BinarySubspace<Rijndael8b>, BinarySubspace<B128>) {
    let and = BinarySubspace::<Rijndael8b>::with_dim(Word::LOG_BITS + 1);
    let shift = and.reduce_dim(Word::LOG_BITS).isomorphic::<B128>();
    (and, shift)
}

impl Setup {
    pub fn new(cs: ConstraintSystem, log_rows: usize) -> Self {
        Self {
            wiring: WiringInfo::new(&cs, InoutSegment::Hidden),
            cs,
            log_rows,
        }
    }

    pub fn cs(&self) -> &ConstraintSystem {
        &self.cs
    }

    pub fn verify<C>(
        &self,
        chip: usize,
        channel: &mut C,
    ) -> Outcome<Claim<C::Elem>, Known<'_, C::Elem>>
    where
        // An oracle too: products of integers commit one of their own
        C: IOPVerifierChannel<B128> + WordIPVerifierChannel<B128>,
        C::Elem: FieldOps<Scalar = B128> + From<B128>,
    {
        let ReductionOutput {
            r_rho,
            r_x,
            z_challenge,
            operand_claims,
        } = reduce_constraints(&self.cs, self.log_rows, channel)?;
        let out = shift::verify::<B128, _>(
            self.cs.log_segment_words(InoutSegment::Hidden),
            &operand_claims,
            channel,
        )?;
        let constants_eval = channel.recv_public_claim()?;
        let wiring = shift::check_eval::<B128, _>(
            &self.wiring,
            constants_eval.clone(),
            &r_x,
            &domains().1,
            &z_challenge,
            &out,
            channel,
        )?;
        let claim = Claim {
            chip,
            point: [out.r_j.as_slice(), &r_rho, &out.r_y].concat(),
            value: out.witness_eval,
        };
        Ok((
            claim,
            Known {
                wiring,
                constants: &self.cs.constants,
                r_j: out.r_j,
                r_y: out.r_y,
                constants_eval,
            },
        ))
    }

    /// `alloc` is the channel's. What only this needs comes from `own`.
    pub fn prove<P, A, B, C>(
        &self,
        chip: usize,
        keys: &KeyCollection,
        table: &ValueTable<&[Word]>,
        channel: &mut C,
        alloc: &A,
        own: &B,
    ) -> Claim<B128>
    where
        P: PackedField<Scalar = B128>,
        A: Allocator,
        B: Allocator,
        C: IOPProverChannel<P, A>,
    {
        let cs = &self.cs;
        // Products come before the conjunctions: what they claim of single bits is said before the number is drawn that brings those together
        let mul = (!cs.imul_constraints.is_empty()).then(|| {
            let columns = OperandColumns::build(table, &cs.constants, &cs.imul_constraints, own);
            let out = intmul::prove::<_, _, P, _>(columns.as_slices(), channel, alloc)
                .expect("columns of the same length");
            (columns, out)
        });
        let field = (!cs.bmul_constraints.is_empty()).then(|| {
            let columns = OperandColumns::build(table, &cs.constants, &cs.bmul_constraints, own);
            let out = binmul::prove::<_, B128, P, _>(columns.as_slices(), channel, alloc);
            (columns, out)
        });
        let integers = mul.as_ref().map(|(columns, out)| OperandWitness {
            words: columns.as_slices().into(),
            claims: out.operand_claims(),
        });
        let fields = field.as_ref().map(|(columns, out)| OperandWitness {
            words: columns.as_slices().into(),
            claims: out.operand_claims(),
        });
        let operands: Vec<_> = integers.into_iter().chain(fields).collect();
        let AndCheckOutput {
            z_challenge,
            rerand,
        } = {
            let columns = OperandColumns::build(table, &cs.constants, &cs.and_constraints, own);
            bitand::prove::<_, B128, P, _, _>(columns.as_slices(), &operands, channel, own)
        };
        let r_rho = rerand.eval_point[..self.log_rows].to_vec();
        let claims = OperandClaims::from_rerand(cs, self.log_rows, z_challenge, &rerand, || {
            channel.sample()
        });

        let folder = WordAxisFolder::<B128>::new(&r_rho);
        let folded: B::Vec<FoldedWord<B128>> = table
            .as_words()
            .par_chunks(1 << self.log_rows)
            .map(|column| folder.fold(column))
            .collect_into_alloc_vec(own);
        let mut constants = own.alloc::<Word>(cs.constants.len());
        constants.extend_from_slice(&cs.constants);

        let out = shifts::<P, _, _>(keys, &constants, &folded, claims, channel, own);
        let challenges = &out.sumcheck.challenges;
        let (r_j, r_y) = (
            &challenges[..Word::LOG_BITS],
            &challenges[Word::LOG_BITS..challenges.len() - 1],
        );
        channel.send_public_claim(evaluate_words_mle::<B128, B128>(&constants, r_j, r_y));
        channel.send_public_claim(out.wiring_eval);
        Claim {
            chip,
            point: [r_j, &r_rho, r_y].concat(),
            value: out.sumcheck.eval,
        }
    }
}

/// The reduction of claims on shifted words to one on words (`shift::prove` of `binius-m4-prover`).
fn shifts<P, C, A>(
    keys: &KeyCollection,
    constants: &[Word],
    folded: &[FoldedWord<B128>],
    claims: OperandClaims<B128>,
    channel: &mut C,
    alloc: &A,
) -> binius_prover::protocols::shift::ShiftOutput<B128>
where
    P: PackedField<Scalar = B128>,
    C: IPProverChannel<B128>,
    A: Allocator,
{
    let prepared = claims.prepare(channel);
    let public = keys.public.build_g::<B128, B128>(constants, &prepared);
    let hidden = shifted_rows(folded, &keys.hidden, &prepared);
    let g = SparseShiftRows::from_segments([
        (&public, &keys.public.dense_shift_enc),
        (&hidden, &keys.hidden.dense_shift_enc),
    ]);
    let weights = domains().1.lagrange_evals_buffer(prepared.r_zhat_prime);
    let first = g.run_phase_1_sumcheck(weights.as_ref(), prepared.batched_eval, channel, alloc);

    let inner = ShiftIndSumcheck::<P, _>::new(
        alloc,
        &first.psi,
        &ShiftChallengePoint::new(&first.r_j, &first.inner),
        first.g_eval,
    )
    .prove(channel, alloc);
    let outer = ShiftIndSumcheck::<P, _>::new(
        alloc,
        weights.as_ref(),
        &ShiftChallengePoint::new(&inner.point, &first.outer),
        inner.ind_eval * first.g_eval,
    )
    .prove(channel, alloc);
    let shift_eval = outer.weights_eval * outer.ind_eval * inner.ind_eval;

    let bits = eq_ind_partial_eval::<B128>(&first.r_j);
    let public_folded = BitAxisFolder::new(bits.as_ref()).fold::<P, _>(alloc, constants);
    let mut scalars: Vec<B128> = folded
        .iter()
        .map(|word| inner_product(word.iter().copied(), bits.as_ref().iter().copied()))
        .collect();
    scalars.resize(scalars.len().next_power_of_two(), B128::ZERO);
    let hidden_folded = FieldBuffer::<P, A::Vec<P>>::from_values_in(alloc, &scalars);
    let (public_wiring, hidden_wiring) = keys.build_monster_segments::<B128, P, _>(
        alloc,
        &prepared,
        shift_eval,
        &first.inner,
        &first.outer,
    );
    run_sumcheck::<B128, P, _, _>(
        &public_folded,
        hidden_folded,
        &public_wiring,
        hidden_wiring,
        shift_eval,
        constants,
        first.r_j,
        outer.eval,
        channel,
        alloc,
    )
}

fn shifted_rows(
    folded: &[FoldedWord<B128>],
    segment: &KeySegment,
    prepared: &PreparedOperandClaims<B128>,
) -> Box<[B128]> {
    let mut rows = vec![B128::ZERO; segment.dense_shift_enc.len() * Word::BITS].into_boxed_slice();
    for (i, word) in folded.iter().enumerate().take(segment.n_words()) {
        for key in segment.word_keys(i) {
            let by = key.accumulate(
                &segment.constraint_indices,
                &prepared.r_x_tensor,
                &prepared.operand_weights,
            );
            let base = key.dense_shift_idx as usize * Word::BITS;
            for (slot, bit) in iter::zip(&mut rows[base..base + Word::BITS], word) {
                *slot += by * *bit;
            }
        }
    }
    rows
}
