//! `begins <module.wasm> [arg..]`: the longest run from the program's start that has a proof, which ends for want of fuel before the first thing that has none, or a whole run. By the reference it has the same name.
use chronolog_run_statement as statement;
use chronolog_wasi_proof_core::statement::Invocation;
use chronolog_wasm_compiler::exec;
use chronolog_wasm_native::stated::{self, Question};
use rand::rng;
use std::time::Instant;

fn asked(args: &[String], fuel: u64) -> (Question, Invocation) {
    let of = Invocation {
        args: args.to_vec(),
        cwd: "/".into(),
        max_fuel: fuel,
        max_memory_bytes: 1 << 28,
        ..Default::default()
    };
    let all = of.env_list();
    let variables: Vec<_> = all.iter().filter_map(|v| v.split_once('=')).collect();
    let question = Question {
        args: args.iter().map(|a| a.as_bytes().to_vec()).collect(),
        max_fuel: fuel,
        max_memory: 1 << 28,
        environment: statement::environment(0, "", "/", &variables).unwrap(),
        ..Default::default()
    };
    (question, of)
}
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let module = std::fs::read(&args[0]).unwrap();
    let args = &args[1..];
    let t = Instant::now();
    let program = stated::program(&module).unwrap();
    let lines = program.guest.as_ref().unwrap().lines.len();
    println!("{lines} lines in {:?}", t.elapsed());
    let run = |fuel| stated::run(&program, None, &asked(args, fuel).0, 1 << 26);
    let (mut good, mut bad) = (0, 1 << 24);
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
    let (question, of) = asked(args, good);
    let done = exec::run(of, &module).unwrap();
    println!("fuel {good}: {:?}", done.result.outcome);
    let (run, name, _) = run(good).unwrap();
    assert_eq!(name, done.stated.names.run);
    println!("the reference's name, {} steps", run.steps);
    let t = Instant::now();
    let proof = stated::prove(&program, None, &question, 1 << 26, 1 << 25, rng()).unwrap();
    println!(
        "proved in {:?}, {} shards",
        t.elapsed(),
        proof.shards.proofs.len()
    );
    let t = Instant::now();
    stated::verify(&program, &proof).unwrap();
    println!("verified in {:?}", t.elapsed());
}
