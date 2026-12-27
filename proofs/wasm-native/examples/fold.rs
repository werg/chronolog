//! `fold <case>` (proofs/wasi/fixtures/cases.json): a run of a hidden program, its proof out in the open, and a proof of that proof. `INNER` and `OUTER` are the rates (as powers of a half), `WORDS` how much a shard
//! commits to at most (as a power of two), `HIDING=1` has the outer proof hide, `DRY=1` only says what the check comes to.

use std::{path::Path, time::Instant};

use binius_verifier::config::B128;
use chronolog_run_statement as statement;
use chronolog_wasi_proof_core::request;
use chronolog_wasm_native::{
    fold::{Fold, Program},
    record::{Tape, record},
    stated::{self, Question},
};
use rand::rng;
use serde_json::Value;

fn env(name: &str, or: usize) -> usize {
    std::env::var(name).map_or(or, |v| v.parse().expect("a number"))
}
fn memory() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = status.lines().find_map(|l| l.strip_prefix("VmHWM:"));
    line.map_or(0, |l| l.trim().trim_end_matches(" kB").parse::<u64>().unwrap_or(0) >> 10)
}
fn timed<T>(what: &str, f: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let out = f();
    println!("{what}: {:?}, {} MB at most", start.elapsed(), memory());
    out
}

/// A case of the other provers' tests: its module, and what it is asked.
fn case(name: &str) -> (Vec<u8>, Question) {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../wasi/fixtures");
    let cases: Value =
        serde_json::from_slice(&std::fs::read(fixtures.join("cases.json")).unwrap()).unwrap();
    let mut cases = cases.as_array().unwrap().iter();
    let input = &cases.find(|c| c["name"] == name).unwrap()["input"];
    let (asked, module) = request::read(&input.to_string(), &fixtures).unwrap();
    let all = asked.env_list();
    let variables: Vec<_> = all.iter().filter_map(|v| v.split_once('=')).collect();
    let time = asked.time_ms as u64;
    let of = Question {
        salt: asked.salt,
        args: asked.args.into_iter().map(String::into_bytes).collect(),
        input: asked.stdin,
        environment: statement::environment(time, &asked.intent_id, &asked.cwd, &variables)
            .unwrap(),
        place: b"a log, a topic".to_vec(),
        max_fuel: asked.max_fuel,
        max_memory: asked.max_memory_bytes,
    };
    (module, of)
}
fn numbers(tape: &Tape) -> Vec<B128> {
    tape.public.iter().map(|c| tape.values[*c as usize]).collect()
}

fn main() {
    let name = std::env::args().nth(1).expect("a case");
    let (module, of) = case(&name);
    let (program, secret) = stated::hide(&module, [7; 32]).unwrap();
    let (run, name, known_by) = stated::run(&program, Some(&secret), &of, 1 << 28).unwrap();
    let known_by = known_by.unwrap();
    println!("{} steps, name {name:02x?}", run.steps);
    let (inner_rate, outer_rate) = (env("INNER", 3), env("OUTER", 2));
    let (system, boundary, proof) = timed("inner proofs", || {
        stated::prove_open(&program, &run, 1 << env("WORDS", 25), inner_rate, rng()).unwrap()
    });
    let sizes: Vec<usize> = proof.iter().map(Vec::len).collect();
    println!("{} shards of {} words, {sizes:?} bytes", proof.len(), system.committed_words());
    timed("their check", || system.verify(&[], &boundary, &proof).unwrap());
    let check = |proof: Option<&[Vec<u8>]>| {
        let (out, tape) = record(|| system.record(&[], &stated::named(&name, &known_by), proof));
        out.unwrap();
        tape
    };
    let dry = timed("steps of a check", || check(None));
    let rows = Program::new(&dry);
    let words: Vec<u64> = numbers(&dry).iter().map(|n| u128::from(*n) as u64).collect();
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    assert_eq!(bytes, [name, known_by].concat(), "the statement is the name and the commitment");
    println!("{} numbers of the statement, {} cells", dry.public.len(), dry.values.len());
    println!("rows {:?}", rows.n_lines());
    println!("tables {:?}", rows.sizes());
    if std::env::var_os("DRY").is_some() {
        return;
    }
    let hiding = std::env::var_os("HIDING").is_some();
    let fold = timed("set up", || Fold::new(&dry, outer_rate, hiding));
    println!("{} words", fold.system.committed_words());
    let real = check(Some(&proof));
    let outer = timed("outer proof", || fold.prove(&real, rng()).unwrap());
    println!("{} bytes", outer.len());
    timed("its check", || fold.verify(&numbers(&real), &outer).unwrap());
}
