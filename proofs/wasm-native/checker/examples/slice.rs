//! `slice <directory> [quantum]`: proves the second slice of `private-balance.wasm`, and a whole run of it with the system, checks both as a device does, and writes each proof, its name, the module and its root.

use std::path::Path;

use chronolog_wasi_proof_core::request;
use chronolog_wasm_native::{
    listed::Beside,
    machine::{Program, Run},
    slices::{self, Slice},
    stated,
};
use chronolog_wasm_native_checker::{
    By, Listed, holds,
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
    write(&format!("{}/slice", args[0]), With::Slice, Beside::Slices, &program, &run, name, &module);

    let program = stated::process(&module, &[]).expect("a program");
    let (run, name) = stated::run_process(&program, &module, asked(), 1 << 24).expect("a run");
    write(&format!("{}/system", args[0]), With::System, Beside::System, &program, &run, name, &module);
}

fn write(dir: &str, with: With, beside: Beside, program: &Program, run: &Run, name: [u8; 32], module: &[u8]) {
    let shards = stated::prove_run(program, run, true, 1 << 25, rng()).expect("a proof");
    let bytes = wire::write(with, &shards);
    println!("{dir}: {} steps, {} shards, {} bytes", run.steps, shards.proofs.len(), bytes.len());
    let root = Listed { beside, root: stated::rooted(beside, module, false).expect("a root") };
    let start = std::time::Instant::now();
    assert!(holds(&bytes, &name, By::Roots(&[root])));
    println!("checked in {:?}", start.elapsed());
    // Nothing else is taken for it
    let other = [Beside::Nothing, Beside::System, Beside::Slices].into_iter().find(|b| *b != beside).expect("another");
    assert!(!holds(&bytes, &name, By::Roots(&[Listed { beside: other, ..root }])));
    assert!(!holds(&bytes, &name, By::Roots(&[])) && !holds(&bytes, &[0; 32], By::Roots(&[root])));
    // A slice is of one program. The system proof doesn't say how many modules there are, so without its roots it isn't taken at all
    assert_eq!(holds(&bytes, &name, By::Module(module)), with == With::Slice);
    std::fs::create_dir_all(dir).expect("a directory");
    let root = wire::write_root(&root);
    for (file, bytes) in [("proof.bin", &bytes[..]), ("run.bin", &name), ("module.wasm", module), ("roots.bin", &root)] {
        std::fs::write(Path::new(dir).join(file), bytes).expect("written");
    }
}
