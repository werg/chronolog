//! shown bench <seat|message|total|lasting> <depth> <public|private> <runs> [<log blowup> <queries> <work>]   measures; `sec` takes the three as well
//! shown bulk                                                         writes many seats anew
//! shown vectors                                                      the layout of a seat, as JSON
//! shown sec <seat|message|total|lasting> <depth>                             bits of security, as the library computes them
use p3_air::symbolic::AirLayout;
use p3_air::BaseAir;
use p3_field::PrimeCharacteristicRing;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_uni_stark::{ConjecturedSecurity, OpeningShape, ProvenSecurity, StarkSecurityParams};
use shown::*;
use std::time::Instant;

fn peak_mb() -> f64 {
    #[cfg(target_arch = "wasm32")]
    return (core::arch::wasm32::memory_size(0) * 65536) as f64 / 1e6;
    #[cfg(not(target_arch = "wasm32"))]
    std::fs::read_to_string("/proc/self/status").unwrap().lines()
        .find_map(|l| l.strip_prefix("VmHWM:")).map(|v| v.trim().trim_end_matches(" kB").parse::<f64>().unwrap() * 1024. / 1e6).unwrap()
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    match a[0].as_str() {
        "vectors" => { print!("{}", shown::seat::vectors()); return; }
        "bulk" => {
            for what in 0..3 { for n in [1000, 10_000, 100_000] { println!("{n} seats, {}: {:.1} ms", ["only the unnamed half", "4 slots anew", "8 slots anew"][what as usize], shown::seat::bulk(n, what)); } }
            return;
        }
        _ => {}
    }
    let depth: usize = a[2].parse().unwrap();
    let private = a.get(3).is_none_or(|x| x == "private");
    let runs: usize = a.get(4).map_or(9, |x| x.parse().unwrap());
    let (shape, public, secret) = shown::sample::sample(&a[1], depth, private);
    let n = |i: usize, or: usize| a.get(i).map_or(or, |x| x.parse().unwrap());
    let params = Params { log_blowup: n(5, PARAMS.log_blowup), queries: n(6, PARAMS.queries), work: n(7, PARAMS.work) };
    if a[0] == "sec" {
        let air = ShownAir::<Val>::new(shape, params.steps(shape));
        let rows = 8 * params.steps(shape);
        let lg = rows.ilog2() as usize;
        let hf = shown::fri(params);
        let combo = 1 + usize::from(!BaseAir::<Val>::main_next_row_columns(&air).is_empty());
        let p = StarkSecurityParams::from_air::<Val, Ch, _>(hf.security_regime(), &air, AirLayout::from_air::<Val>(&air),
            TwoAdicMultiplicativeCoset::new(Val::ONE, lg).unwrap(), 123, 128, combo, OpeningShape::hiding(4), hf.grinding_sites());
        println!("{shape:?}, {params:?}: {} steps, table {} x {rows}, constraints {} degree {}, bits proven {}, conjectured {}", shape.plan().len(), WIDTH,
            p.num_constraints, p.air_max_constraint_degree, ProvenSecurity::compute_from_proof(lg + 1, &p).security_bits(), ConjecturedSecurity::compute_from_params(&p, lg + 1).security_bits);
        return;
    }
    let (mut ps, mut vs, mut size) = (vec![], vec![], 0);
    for i in 0..runs {
        let t = Instant::now();
        let proof = prove_with(params, shape, &public, circuit::trace_in(params.steps(shape), shape, &public, &secret).0);
        ps.push(t.elapsed().as_secs_f64() * 1e3);
        let t = Instant::now();
        assert!(verify_with(params, shape, &public, &proof), "an honest proof is refused");
        vs.push(t.elapsed().as_secs_f64() * 1e3);
        size = proof.len();
        if i == 0 { println!("first: {:.0} ms", ps[0]); }
    }
    ps.sort_by(f64::total_cmp);
    vs.sort_by(f64::total_cmp);
    println!("{shape:?}, {params:?}: {} steps; {runs} runs: prove median {:.0} ms ({:.0} to {:.0}), check {:.1} ms ({:.1} to {:.1}), {size} bytes, peak {:.0} MB",
        shape.plan().len(), ps[runs / 2], ps[0], ps[runs - 1], vs[runs / 2], vs[0], vs[runs - 1], peak_mb());
}
