//! Needs the feature `trial`.
//! shown bench <seat|message|total|lasting> <depth> <public|private> <runs> [<log blowup> <queries> <work>]   measures; `sec` takes the three as well
//! shown bulk                                                         writes many seats anew
//! shown vectors                                                      the layout of a seat, as JSON
//! shown sec <seat|message|total|lasting> <depth>                             bits of security, as the library computes them
use p3_air::symbolic::AirLayout;
use p3_air::BaseAir;
use p3_field::PrimeCharacteristicRing;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_uni_stark::{ConjecturedSecurity, OpeningShape, ProvenSecurity, StarkSecurityParams};
use chronolog_zk_seat::*;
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
        "vectors" => { print!("{}", chronolog_zk_seat::seat::vectors()); return; }
        "bulk" => {
            for what in 0..3 { for n in [1000, 10_000, 100_000] { println!("{n} seats, {}: {:.1} ms", ["only the unnamed half", "4 slots anew", "8 slots anew"][what as usize], chronolog_zk_seat::seat::bulk(n, what)); } }
            return;
        }
        "purse" => { purse(&a); return; }
        _ => {}
    }
    let depth: usize = a[2].parse().unwrap();
    let private = a.get(3).is_none_or(|x| x == "private");
    let runs: usize = a.get(4).map_or(9, |x| x.parse().unwrap());
    let (shape, public, secret) = chronolog_zk_seat::sample::sample(&a[1], depth, private);
    let n = |i: usize, or: usize| a.get(i).map_or(or, |x| x.parse().unwrap());
    let params = Params { log_blowup: n(5, PARAMS.log_blowup), queries: n(6, PARAMS.queries), work: n(7, PARAMS.work) };
    if a[0] == "sec" {
        let air = ShownAir::<Val>::new(shape, params.steps(shape));
        let rows = 8 * params.steps(shape);
        let lg = rows.ilog2() as usize;
        let hf = chronolog_zk_seat::fri(params);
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

/// shown purse <coins> <seats> <small> <large> <log blowup> <places> <work> <runs>
fn purse(a: &[String]) {
    use chronolog_zk_seat::purse::*;
    let n = |i: usize| a[i].parse::<usize>().unwrap();
    let form = Form { coins: n(1), seats: n(2), small: n(3), large: n(4) };
    let params = Params { log_blowup: n(5), queries: n(6), work: n(7) };
    let (public, secret) = sample(form);
    let air = PurseAir::<Val>::new(form, &public);
    let hf = chronolog_zk_seat::fri(params);
    let p = StarkSecurityParams::from_air::<Val, Ch, _>(hf.security_regime(), &air, AirLayout::from_air::<Val>(&air),
        TwoAdicMultiplicativeCoset::new(Val::ONE, (chronolog_zk_seat::thin::ROWS * form.steps()).ilog2() as usize).unwrap(), 123, 128, 2, OpeningShape::hiding(4), hf.grinding_sites());
    let bits = ProvenSecurity::compute_from_proof((chronolog_zk_seat::thin::ROWS * form.steps()).ilog2() as usize + 1, &p).security_bits();
    let runs = n(8);
    if runs > 0 { assert_eq!(broken(form, &public, &table(form, &public, &secret)), Vec::<usize>::new(), "rows that an honest table breaks"); }
    let (mut ps, mut vs, mut size) = (vec![0.], vec![0.], 0);
    for i in 0..runs {
        if i == 0 { ps.clear(); vs.clear(); }
        let t = Instant::now();
        let proof = prove_table(params, form, &public, table(form, &public, &secret));
        ps.push(t.elapsed().as_secs_f64() * 1e3);
        let t = Instant::now();
        assert!(verify_with(params, form, &public, &proof), "an honest proof is refused");
        vs.push(t.elapsed().as_secs_f64() * 1e3);
        size = proof.len();
    }
    ps.sort_by(f64::total_cmp); vs.sort_by(f64::total_cmp);
    println!("{form:?} blowup 2^{} places {} work {}: {} of {} steps, {} columns, {} constraints of degree {}, {bits} bits; {runs} runs: prove median {:.0} ms ({:.0} to {:.0}), check {:.1} ms, {size} bytes, peak {:.0} MB",
        params.log_blowup, params.queries, params.work, form.used(), form.steps(), WIDTH, p.num_constraints, p.air_max_constraint_degree, ps[ps.len() / 2], ps[0], ps[ps.len() - 1], vs[vs.len() / 2], peak_mb());
}
