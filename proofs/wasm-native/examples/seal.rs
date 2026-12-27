//! `seal <module.wasm> <stdin file or -> [arg..]`: a hiding proof of a run's sealed journal, and what it took.

use std::time::Instant;

use chronolog_wasi_proof_core::statement::Invocation;
use chronolog_wasm_native::sealed;
use rand::{Rng, rng};

fn main() -> Result<(), chronolog_wasm_native::Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let wasm = std::fs::read(&args[0])?;
    let stdin = if args[1] == "-" {
        vec![]
    } else {
        std::fs::read(&args[1])?
    };
    let mut salt = [0; 32];
    rng().fill_bytes(&mut salt);
    let inv = Invocation {
        args: args[2..].to_vec(),
        cwd: "/".into(),
        stdin,
        salt,
        max_fuel: 1 << 40,
        max_memory_bytes: 1 << 26,
        intent_id: "42".repeat(32),
        ..Default::default()
    };
    let start = Instant::now();
    let program = sealed::program(&wasm)?;
    println!("{} lines in {:?}", program.lines.len(), start.elapsed());
    // In millions
    let most = std::env::var("WORDS").map_or(32, |v| v.parse().expect("a number")) << 20;
    let start = Instant::now();
    let proof = sealed::prove(&program, inv, 1 << 32, most, rng())?;
    println!(
        "proved in {:?}, {} shards: {} bytes",
        start.elapsed(),
        proof.shards.len(),
        proof.shards.iter().map(Vec::len).sum::<usize>()
    );
    let start = Instant::now();
    sealed::verify(&program, &proof)?;
    println!(
        "verified in {:?}\n{}",
        start.elapsed(),
        String::from_utf8_lossy(&proof.journal)
    );
    Ok(())
}
