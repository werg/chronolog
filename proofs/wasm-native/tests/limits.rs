//! What the error of a proof comes to, term by term, for every size that a verifier takes (docs/WASM_NATIVE_SECURITY.md). Each term is an upper bound, as a power of two; the target is 2^-100 for
//! every step (whoever forges a proof without interaction gets the chance of one step for each hash that they try) and for the sum of all steps of one proof.
//!
//! Terms: the queries of each of the two openings, `((1 + rate) / 2)^q`; bringing the lanes together and folding the code, `8 n / |F|` for a code of length `n`; the bus, `2 N / |F|` for `N` tuples on the
//! longer side of all shards together (one `N / |F|` for a fingerprint that is zero, one for the products). What is below 2^-115 (sumchecks, products, switching) is left out.

use binius_iop::fri::calculate_n_test_queries;
use binius_m4_verifier::BatchCommitLayout;
use binius_verifier::SECURITY_BITS;
use chronolog_wasm_native::{
    machine::chips,
    sizes::{CLASSES, Kind, of_class},
    wide::{LOG_LANES, Shape},
};

const TARGET: f64 = -100.0;
const FIELD: f64 = 128.0;

struct Errors {
    queries: f64,
    code: f64,
    bus: f64,
}
impl Errors {
    fn worst(&self) -> f64 {
        self.queries.max(self.code).max(self.bus)
    }
    fn sum(&self) -> f64 {
        // Two openings
        let all = 2f64 * self.queries.exp2() + self.code.exp2() + self.bus.exp2();
        all.log2()
    }
}

/// Tuples on the longer side of one shard.
fn tuples(sizes: &[Option<usize>]) -> f64 {
    let all = chips();
    let [mut push, mut pull] = [0f64; 2];
    for (chip, log) in all.iter().zip(sizes) {
        let Some(log) = log else { continue };
        for f in &chip.flushes {
            *if f.push { &mut push } else { &mut pull } += (*log as f64).exp2();
        }
    }
    push.max(pull)
}

/// The code's length, as a power of two: by the commitment's own layout where it can be made, else by adding up the places of the tables.
fn log_code(sizes: &[Option<usize>], log_inverse_rate: usize) -> f64 {
    let lens: Vec<usize> = chips()
        .iter()
        .zip(sizes)
        .filter_map(|(c, log)| {
            Some(
                BatchCommitLayout::for_constraint_system(&c.constraint_system(), (*log)?)
                    .n_witness_elems,
            )
        })
        .collect();
    let places: f64 = lens.iter().map(|n| n.next_power_of_two() as f64).sum();
    if places < (1u64 << 34) as f64 {
        return Shape::new(lens.clone(), vec![(0, 0); lens.len()], log_inverse_rate).log_domain()
            as f64;
    }
    let queries = calculate_n_test_queries(SECURITY_BITS, log_inverse_rate) as f64;
    (places + queries * (1 << LOG_LANES) as f64).log2().ceil() - LOG_LANES as f64
        + log_inverse_rate as f64
}

fn errors(sizes: &[Option<usize>], shards: usize, log_inverse_rate: usize) -> Errors {
    let rate = (-(log_inverse_rate as f64)).exp2();
    let q = calculate_n_test_queries(SECURITY_BITS, log_inverse_rate) as f64;
    Errors {
        queries: q * ((1.0 + rate) / 2.0).log2(),
        code: 3.0 + log_code(sizes, log_inverse_rate) - FIELD,
        bus: 1.0 + (tuples(sizes) * shards as f64).log2() - FIELD,
    }
}

/// The sizes that `stated::system` takes, at their largest: every chip with 2^30 rows, and 65,536 shards.
fn largest_each() -> Vec<Option<usize>> {
    vec![Some(30); chips().len()]
}

#[test]
fn the_table() {
    println!("kind class shards | queries code bus | worst sum (log2 of the error)");
    for kind in [Kind::Known, Kind::Hidden, Kind::Translation] {
        for class in CLASSES {
            for shards in [1, 20] {
                let e = errors(&of_class(kind, class, shards), shards, 1);
                println!(
                    "{kind:?} {class} {shards} | {:.1} {:.1} {:.1} | {:.1} {:.1}",
                    e.queries,
                    e.code,
                    e.bus,
                    e.worst(),
                    e.sum()
                );
            }
        }
    }
    let e = errors(&largest_each(), 1 << 16, 1);
    println!(
        "largest sizes, 65536 shards | {:.1} {:.1} {:.1} | {:.1} {:.1}",
        e.queries,
        e.code,
        e.bus,
        e.worst(),
        e.sum()
    );
}

/// Fails today: the queries give 2^-96.3, and the verifier takes sizes whose code and bus terms are far above the target. Whoever forges spends once on large tables and then tries cheap hashes.
#[test]
fn every_size_that_a_verifier_takes_is_sound_to_100_bits() {
    let mut over = vec![];
    for kind in [Kind::Known, Kind::Hidden, Kind::Translation] {
        for class in CLASSES {
            // The largest number of shards that `stated::system` takes
            for shards in [1, 20, 1 << 16] {
                let e = errors(&of_class(kind, class, shards), shards, 1);
                if e.worst() > TARGET || e.sum() > TARGET {
                    over.push(format!(
                        "{kind:?} class {class}, {shards} shards: worst step 2^{:.1}, all 2^{:.1}",
                        e.worst(),
                        e.sum()
                    ));
                }
            }
        }
    }
    let e = errors(&largest_each(), 1 << 16, 1);
    if e.worst() > TARGET {
        over.push(format!("largest sizes: worst step 2^{:.1}", e.worst()));
    }
    assert!(
        over.is_empty(),
        "{} sizes above 2^-100:\n{}",
        over.len(),
        over.join("\n")
    );
}
