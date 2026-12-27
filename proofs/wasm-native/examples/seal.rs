//! `seal <module.wasm> <stdin file or -> [arg..]`: a hiding proof of a run by its name, and what it took.

use std::time::Instant;

use chronolog_wasm_native::stated;
use rand::{Rng, rng};

fn main() -> Result<(), chronolog_wasm_native::Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let wasm = std::fs::read(&args[0])?;
    let input = if args[1] == "-" {
        vec![]
    } else {
        std::fs::read(&args[1])?
    };
    let mut salt = [0; 32];
    rng().fill_bytes(&mut salt);
    let of = stated::Question {
        salt,
        args: args[2..].iter().map(|a| a.clone().into_bytes()).collect(),
        input,
        max_fuel: 1 << 40,
        max_memory: 1 << 26,
        ..Default::default()
    };
    // In millions
    let words = std::env::var("WORDS").map_or(32usize, |v| v.parse().expect("a number")) << 20;
    let start = Instant::now();
    let hide = std::env::var("HIDE").is_ok();
    let (program, secret) = if hide {
        let (program, secret) = stated::hide(&wasm, salt)?;
        (program, Some(secret))
    } else {
        (stated::program(&wasm)?, None)
    };
    let guest = program.guest.as_ref().expect("a program");
    println!("{} lines in {:?}", guest.lines.len(), start.elapsed());
    let size = |shards: &stated::Shards| {
        let bytes: usize = shards.proofs.iter().map(Vec::len).sum();
        format!("{} shards: {bytes} bytes", shards.proofs.len())
    };
    let start = Instant::now();
    let proof = stated::prove(&program, secret.as_ref(), &of, 1 << 32, words, rng())?;
    println!("proved in {:?}, {}", start.elapsed(), size(&proof.shards));
    let start = Instant::now();
    match &proof.program {
        Some(known_by) => stated::verify_hidden(known_by, &proof)?,
        None => stated::verify(&program, &proof)?,
    }
    println!(
        "verified in {:?}: {}",
        start.elapsed(),
        proof.run.map(|b| format!("{b:02x}")).concat()
    );
    if let Some(secret) = secret {
        let start = Instant::now();
        let (_, run, known_by) = stated::run_translation(&wasm, &secret, 1 << 32)?;
        assert_eq!(Some(known_by), proof.program);
        println!(
            "translated in {:?}, {} steps: {:?}",
            start.elapsed(),
            run.steps,
            run.n_rows()
        );
        drop(run);
        if std::env::var("TRANSLATE").is_ok() {
            let start = Instant::now();
            let of = stated::prove_translation(&wasm, &secret, 1 << 32, words, rng())?;
            println!("proved in {:?}, {}", start.elapsed(), size(&of.shards));
            let start = Instant::now();
            stated::verify_translation(&of)?;
            println!("verified in {:?}", start.elapsed());
        }
    }
    Ok(())
}
