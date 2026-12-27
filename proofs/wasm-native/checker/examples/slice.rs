//! `slice <directory> [quantum]`: proves the second slice of `private-balance.wasm`, checks it as a device does, and writes the proof, its name and the module.

use std::path::Path;

use chronolog_wasi_proof_core::request;
use chronolog_wasm_native::{
    slices::{self, Slice},
    stated,
};
use chronolog_wasm_native_checker::{
    By, holds,
    wire::{self, With},
};
use rand::rng;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let quantum = args.get(1).map_or(400, |n| n.parse().expect("a number"));
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../wasi/fixtures");
    let cases = std::fs::read(fixtures.join("../../system/cases.json")).expect("the cases");
    let cases: serde_json::Value = serde_json::from_slice(&cases).expect("the cases");
    let mut all = cases.as_array().expect("a list").iter();
    let input = all.find(|c| c["name"] == "private-balance").expect("the case")["input"].to_string();
    let read = || request::read(&input, &fixtures).expect("a request");
    let (_, module) = read();
    let asked = || {
        let (mut asked, _) = read();
        // Nobody hides anything
        asked.salt = [0; 32];
        asked
    };
    let program = slices::program(&module).expect("a program that can stop");
    let mut slice = Slice { from: None, quantum, salt: [1; 32] };
    let (.., first) = slices::run(&program, &module, asked(), &slice, 1 << 24).expect("a slice");
    slice.from = first.as_ref();
    let (run, name, ..) = slices::run(&program, &module, asked(), &slice, 1 << 24).expect("a slice");
    let shards = stated::prove_run(&program, &run, true, 1 << 25, rng()).expect("a proof");
    let bytes = wire::write(With::Slice, &shards);
    println!("{} steps, {} shards, {} bytes", run.steps, shards.proofs.len(), bytes.len());
    let start = std::time::Instant::now();
    assert!(holds(&bytes, &name, By::Module(&module)));
    println!("checked in {:?}", start.elapsed());
    let out = Path::new(&args[0]);
    std::fs::create_dir_all(out).expect("a directory");
    for (file, bytes) in [("proof.bin", &bytes[..]), ("run.bin", &name), ("module.wasm", &module)] {
        std::fs::write(out.join(file), bytes).expect("written");
    }
}
