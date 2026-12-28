//! What an instruction costs: `cargo run --release --example float <log2 of how many> <instruction>..`, such as `f64.add f64.div i64.add`. A loop does sixteen of them in a row on numbers that change, and
//! what a loop without them takes is subtracted.

use std::time::Instant;

use chronolog_wasm_compiler::{TargetArch, compile_module};
use chronolog_wasm_native::{
    lower,
    machine::{Runs, chips},
    system::System,
};
use rand::rng;

fn cpu() -> f64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
    let after = stat.rsplit(") ").next().unwrap();
    let ticks = |i: usize| after.split(' ').nth(i).unwrap().parse::<f64>().unwrap();
    (ticks(11) + ticks(12)) / 100.0
}

/// Rows, seconds, seconds of all cores, seconds to verify, bytes, and words that there is room for.
fn cost(body: &str, ty: &str, rounds: usize, hiding: bool) -> [f64; 6] {
    let of = if ty == "i32" || ty == "i64" {
        ["7", "77", "3"]
    } else {
        ["0.7", "1.7", "1.3"]
    };
    let [x, y, z] = of.map(|v| format!("({ty}.const {v})"));
    let text = format!(
        r#"(module (memory (export "memory") 1) (func (export "_start") (local $x {ty}) (local $y {ty}) (local $n i32)
          (local.set $x {x}) (local.set $y {y}) (local.set $n (i32.const {rounds}))
          (loop {body} (br_if 0 (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
          (if ({ty}.eq (local.get $x) {z}) (then (i32.store (i32.const 0) (i32.const 1))))
          (if ({ty}.eq (local.get $y) {z}) (then (i32.store (i32.const 0) (i32.const 1))))))"#
    );
    let ir = compile_module(
        &wat::parse_str(text).unwrap(),
        1 << 26,
        false,
        TargetArch::PortableIr,
    )
    .unwrap();
    let program = lower::lower(&ir).unwrap();
    let run = program.run(&lower::input(&[], &[]), 1 << 30).unwrap();
    let used: Vec<_> = chips()
        .into_iter()
        .zip(&run.logs)
        .filter_map(|(c, log)| Some((c, (*log)?)))
        .collect();
    let (columns, boundary) = (run.columns(), program.boundary(&run, &run.shown));
    let system = System::new(used, 1, hiding, 1);
    let mut out = [
        run.steps as f64,
        f64::MAX,
        f64::MAX,
        0.0,
        0.0,
        system.committed_words() as f64,
    ];
    for _ in 0..3 {
        let (start, before) = (Instant::now(), cpu());
        let proof = system.prove(&[], &boundary, |_| columns.clone(), rng());
        out[1] = out[1].min(start.elapsed().as_secs_f64());
        out[2] = out[2].min(cpu() - before);
        let start = Instant::now();
        system.verify(&[], &boundary, &proof).unwrap();
        (out[3], out[4]) = (
            start.elapsed().as_secs_f64(),
            proof.iter().map(Vec::len).sum::<usize>() as f64,
        );
    }
    out
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // One round less, so that the comparisons after the loop have room in the same table
    let n = (1usize << args[0].parse::<usize>().unwrap()) - 16;
    for op in &args[1..] {
        let (ty, name) = op.split_once('.').unwrap();
        let one = |to: &str, from: &str| match name {
            "sqrt" | "floor" | "nearest" => format!("(local.set {to} ({op} (local.get {from})))"),
            "lt" => format!(
                "(local.set {to} (select (local.get {to}) (local.get {from}) ({op} (local.get $x) (local.get $y))))"
            ),
            _ => format!("(local.set {to} ({op} (local.get $x) (local.get $y)))"),
        };
        let body: String = (0..8).map(|_| one("$x", "$y") + &one("$y", "$x")).collect();
        for hiding in [false, true] {
            let ([rows, s, all, check, bytes, words], without) = (
                cost(&body, ty, n / 16, hiding),
                cost("", ty, n / 16, hiding),
            );
            println!(
                "{n} {op}, hiding {hiding}: {rows} rows ({:.2} each), proved in {s:.2} s and {all:.2} s of all cores (without them {:.2} and {:.2}), verified in {check:.3} s, {bytes} bytes, room for 2^{} words",
                (rows - without[0]) / n as f64,
                without[1],
                without[2],
                words.log2()
            );
        }
    }
}
