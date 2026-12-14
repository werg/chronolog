//! Soundness of a parameter set for this batch AIR, composed by `p3-security`: proven
//! (round-by-round, unique- and list-decoding regimes), conjectured (random words, 2025/2010)
//! and the legacy ethSTARK estimate, each with the LogUp fingerprint term.
//!
//! The batch is modeled as one STARK whose trace length is the tallest table, whose constraint
//! count is the sum over tables (LogUp constraints included, overcounted by three per table),
//! and whose batched-opening count sums every committed column of every table. Each choice
//! overstates the error, so the bits reported are lower bounds for the model.

use p3_air::symbolic::AirLayout;
use p3_air::BaseAir;
use p3_lookup::{InteractionSymbolicBuilder, Kind, Lookups};
use p3_security::fri::FriRegime;
use p3_security::logup::{security_term, LogUpAir};
use p3_security::stark::{conjectured_security_report, legacy_security_report, proven_security_report};
use p3_security::{GrindingSites, InstanceShape, RegimeReport, SecurityReport, StarkAirParams};
use p3_uni_stark::OpeningShape;

use crate::common::{EF, F};
use crate::prover::{Proof, Setup};

/// log2 |EF| for the quartic extension of KoalaBear, rounded down.
pub const MODULUS_BITS: usize = 123;
/// Poseidon2 Merkle digests of 8 KoalaBear elements: 248 bits, 124 bits of collision resistance.
pub const COLLISION_BITS: usize = 124;

#[derive(Debug)]
pub struct Report {
    pub proven: SecurityReport,
    pub conjectured: RegimeReport,
    pub legacy: Option<RegimeReport>,
    pub log_trace_length: usize,
    pub num_constraints: usize,
    pub num_batched_functions: usize,
    pub logup_denominators: f64,
}

impl Report {
    pub fn summary(&self) -> String {
        let (regime, bind) = self.proven.binding();
        format!(
            "proven {:.1} bits ({regime:?}, binding {} {:.1}) conjectured {:.1} (binding {}) legacy {:.1}",
            self.proven.security_bits(),
            bind.label,
            bind.bits.bits(),
            self.conjectured.security_bits(),
            self.conjectured.binding().label,
            self.legacy.as_ref().map_or(f64::NAN, |l| l.security_bits()),
        )
    }
}

pub fn report(setup: &Setup, proof: &Proof) -> Report {
    report_for(setup, proof, &setup.params)
}

/// The report for `p`'s FRI and grinding parameters over the shape of `proof` (whose blowup
/// and mode `p` must share: they fix the quotient chunk counts).
pub fn report_for(setup: &Setup, proof: &Proof, p: &crate::prover::Params) -> Report {
    assert_eq!((p.zk, p.log_blowup), (setup.params.zk, setup.params.log_blowup));
    let (degree_bits, chunks): (Vec<usize>, Vec<usize>) = match proof {
        Proof::Zk(pr) => (
            pr.degree_bits.clone(),
            pr.opened_values.instances.iter().map(|o| o.base_opened_values.quotient_chunks.len()).collect(),
        ),
        Proof::Public(pr) => (
            pr.degree_bits.clone(),
            pr.opened_values.instances.iter().map(|o| o.base_opened_values.quotient_chunks.len()).collect(),
        ),
    };
    let packed = setup.lookup_columns();
    let openings = if p.zk { OpeningShape::hiding(4) } else { OpeningShape::new() };
    let mut num_constraints = 0;
    let mut batched = 0;
    let mut denominators = 0f64;
    let mut width = 0;
    for (i, air) in setup.airs.iter().enumerate() {
        let layout = AirLayout::from_air(air);
        let sym = InteractionSymbolicBuilder::<F, EF>::from_air(air, layout);
        num_constraints += sym.base_constraints().len() + sym.extension_constraints().len() + packed[i] + 3;
        batched += p3_batch_stark::security::num_batched_openings(
            BaseAir::<F>::width(air),
            !BaseAir::<F>::main_next_row_columns(air).is_empty(),
            BaseAir::<F>::preprocessed_width(air),
            !BaseAir::<F>::preprocessed_next_row_columns(air).is_empty(),
            chunks[i],
            packed[i],
            4,
            openings,
        );
        let unpacked = Lookups::<F>::from_air::<EF, _>(air);
        for l in unpacked.iter() {
            let _: &Kind = &l.kind;
            denominators += (l.elements.len() as f64) * (1u64 << degree_bits[i]) as f64;
            width = width.max(l.elements.iter().map(|t| t.len()).max().unwrap_or(0));
        }
    }
    let log_n = *degree_bits.iter().max().unwrap();
    let q = *chunks.iter().max().unwrap();
    let air = StarkAirParams {
        num_constraints,
        max_constraint_degree: q + 1,
        num_quotient_chunks: q,
        max_combo: 2,
    };
    let shape = InstanceShape {
        log_trace_length: log_n,
        modulus_bits: MODULUS_BITS,
        collision_resistance: COLLISION_BITS,
        num_batched_functions: batched,
    };
    let fri = FriRegime {
        log_blowup: p.log_blowup,
        num_queries: p.num_queries,
        log_final_poly_len: p.log_final_poly_len,
        max_log_arity: p.max_log_arity,
        commit_pow_bits: p.commit_pow,
        query_pow_bits: p.query_pow,
    };
    let grinding = GrindingSites {
        out_of_domain: p.ood_pow,
        batch_combination: p.batch_pow,
        lookup_challenge: p.lookup_pow,
    };
    // The fingerprint bound needs N = Σ denominators; express it as interactions per row of a
    // table as tall as the tallest one.
    let logup_shape = InstanceShape { log_trace_length: 0, ..shape };
    let logup = security_term(
        &LogUpAir { num_interactions: denominators.ceil() as usize, max_message_width: width },
        &logup_shape,
        &grinding,
    );
    let extras: Vec<_> = logup.into_iter().collect();
    Report {
        proven: proven_security_report(&fri, &air, &shape, &extras, &grinding),
        conjectured: conjectured_security_report(&fri, &air, &shape, &extras, &grinding),
        legacy: legacy_security_report(&fri, &air, &shape, &extras, &grinding),
        log_trace_length: log_n,
        num_constraints,
        num_batched_functions: batched,
        logup_denominators: denominators,
    }
}
