//! `opened <request.json> <modules> <directory> [list]`: proves a run that names what it used of its programs' files, checks it as the checker does, and writes what the checker is given.
//! With `list` it only runs it, and says what a check would need.

use std::{path::Path, time::Instant};

use chronolog_wasi_proof_core::request;
use chronolog_wasm_native::{lower::open::CHUNK, opened, stated, used};
use chronolog_wasm_native_checker::{HOLDS, file_hash, holds_by_files, wire};
use rand::rng;

const MOST_STEPS: u64 = 1 << 30;
const MOST_WORDS: usize = 1 << 27;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let text = std::fs::read_to_string(&args[1]).expect("a request");
    let (of, module) = request::read(&text, Path::new(&args[2])).expect("a request");
    let others: Vec<&[u8]> = of.executables.iter().map(|e| &e.module[..]).collect();
    let start = Instant::now();
    let program = opened::process(&module, &others).expect("a program");
    let files: Vec<&[u8]> = program.files[1..].iter().map(|f| &f[..]).collect();
    let bytes: usize = files.iter().map(|f| f.len()).sum();
    println!("{} files of {bytes} bytes, {:?}", files.len(), start.elapsed());
    let start = Instant::now();
    let again = || request::read(&text, Path::new(&args[2])).expect("a request").0;
    let (run, _) = stated::run_process(&program, &module, again(), MOST_STEPS).expect("a run");
    let listed = run.shown.listed.as_ref().expect("a list");
    for (n, (file, used)) in program.files.iter().zip(&listed.used).enumerate() {
        let cells = used.iter().filter(|u| u.lines.is_empty()).count();
        let given = used::supply(file, used).len();
        println!("file {n}: {} chunks of lines, {cells} of cells, {given} of {} bytes", used.len() - cells, file.len());
    }
    let (steps, lines, cells) = (run.steps, listed.lines.len(), listed.cells.len());
    let list = used::write(&listed.used).len();
    println!("{steps} steps, {lines} lines, {cells} cells, a list of {list} bytes, {:?}", start.elapsed());
    println!("{} chunks and hashes of {CHUNK} bytes would do", listed.used.iter().map(Vec::len).sum::<usize>());
    if args.get(4).is_some_and(|a| a == "list") {
        return;
    }
    drop(run);
    let start = Instant::now();
    let proof = opened::prove(&program, &module, of, MOST_STEPS, MOST_WORDS, rng()).expect("a proof");
    println!("{} shards proved in {:?}", proof.shards.proofs.len(), start.elapsed());
    let hashes = opened::hashes(&program).concat();
    if let Some(hash) = file_hash(&module, false) {
        assert_eq!(hash, hashes[..32], "the hash that a device makes itself");
        std::fs::create_dir_all(&args[3]).expect("a directory");
        std::fs::write(Path::new(&args[3]).join("module.bin"), &module).expect("written");
    }
    let chunks = opened::supply(&proof, &files).expect("a list");
    let bytes = wire::write_opened(&proof);
    let start = Instant::now();
    let verdict = holds_by_files(&bytes, &proof.run, &hashes, &chunks);
    println!("{} and {} bytes checked in {:?}: {verdict}", bytes.len(), chunks.len(), start.elapsed());
    let to = Path::new(&args[3]);
    std::fs::create_dir_all(to).expect("a directory");
    let all = [("proof", &bytes[..]), ("run", &proof.run), ("files", &hashes), ("chunks", &chunks)];
    for (name, bytes) in all {
        std::fs::write(to.join(format!("{name}.bin")), bytes).expect("written");
    }
    assert_eq!(verdict, HOLDS);
}
