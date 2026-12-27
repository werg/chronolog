//! `begins <module.wasm> <stdin file or -> [arg..]`: the longest run of a program that has a proof. This is all of it, or it ends for want of fuel before the first thing that has none. By the reference it has the same name.

use chronolog_wasi_proof_core::statement::Invocation;
use chronolog_wasm_compiler::exec;
use chronolog_wasm_native::stated;
use rand::rng;
use std::time::Instant;

const MOST: u64 = 1 << 26;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let module = std::fs::read(&args[0]).unwrap();
    let stdin = match &args[1][..] {
        "-" => vec![],
        file => std::fs::read(file).unwrap(),
    };
    let asked = |fuel| Invocation {
        args: args[2..].to_vec(),
        stdin: stdin.clone(),
        cwd: "/".into(),
        max_fuel: fuel,
        max_memory_bytes: 1 << 28,
        ..Default::default()
    };
    let start = Instant::now();
    let program = stated::process(&module, &[]).unwrap();
    let lines = program.guest.as_ref().unwrap().lines.len();
    println!("{lines} lines in {:?}", start.elapsed());
    let run = |fuel| stated::run_process(&program, &module, asked(fuel), MOST);
    let (mut good, mut bad) = (0, 1 << 25);
    if let Err(e) = run(bad) {
        println!("with fuel for all of it: {e}");
        while bad - good > 1 {
            let mid = (good + bad) / 2;
            if run(mid).is_ok() {
                good = mid
            } else {
                bad = mid
            }
        }
    } else {
        good = bad;
    }
    let done = exec::run(asked(good), &module).unwrap();
    println!(
        "limit {good}: {:?}, {:?}",
        done.result.outcome, done.result.stdout
    );
    let (run, name) = run(good).unwrap();
    assert_eq!(name, done.stated.names.run);
    println!("the reference's name, {} steps", run.steps);
    let start = Instant::now();
    let proof =
        stated::prove_process(&program, &module, asked(good), MOST, 1 << 25, rng()).unwrap();
    let shards = proof.shards.proofs.len();
    let bytes: usize = proof.shards.proofs.iter().map(Vec::len).sum();
    println!(
        "proved in {:?}, {shards} shards, {bytes} bytes",
        start.elapsed()
    );
    let start = Instant::now();
    stated::verify(&program, &proof).unwrap();
    println!("verified in {:?}", start.elapsed());
}
