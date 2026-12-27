//! `fold <case>` (proofs/wasi/fixtures/cases.json): a run of a hidden program, its proof out in the open, and a proof of that proof. `INNER` and `OUTER` are the rates (as powers of a half), `WORDS` how much a shard
//! commits to at most (as a power of two), `HIDING=1` has the outer proof hide, `DRY=1` only says what the check comes to.
//! `PARTS` is how many shards a fold checks at most (a power of two): with more, there is a fold for each such part, and one of these folds. `MID` is the rate of those.

#[path = "../tests/asked/mod.rs"]
mod asked;

use std::time::Instant;

use asked::case;
use binius_verifier::config::B128;
use chronolog_wasm_native::{
    fold::{self, Fold, Part, Program},
    record::{Tape, record},
    stated,
};
use rand::rng;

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
    // After the shards there may be their work
    let n_shards = proof.len() - (system.soundness.work > 0) as usize;
    timed("their check", || system.verify(&[], &boundary, &proof).unwrap());
    let statement = || stated::named(&name, &known_by);
    let at_once = env("PARTS", 64);
    let parts: Vec<(usize, usize)> = (0..n_shards)
        .step_by(at_once)
        .map(|at| (at, at_once.min(n_shards - at)))
        .collect();
    let mut folds: Vec<(usize, Fold)> = vec![];
    let mut proofs = vec![];
    if parts.len() > 1 {
        let common = system.in_common(&[], &boundary, &proof).unwrap();
        let tape = |common: &[B128], (first, n): (usize, usize), proof: Option<&[Vec<u8>]>| {
            let (out, tape) = record(|| fold::part(&system, common, first, n, proof));
            out.unwrap();
            tape
        };
        for (first, n) in &parts {
            if !folds.iter().any(|(m, _)| m == n) {
                let zeros = vec![B128::new(0); common.len()];
                let fold = timed("set up a part", || {
                    let dry = tape(&zeros, (*first, *n), None);
                    Fold::new(&dry, env("MID", 1), false)
                });
                println!("{n} shards: {} words", fold.system.committed_words());
                folds.push((*n, fold));
            }
            let fold = &folds.iter().find(|(m, _)| m == n).unwrap().1;
            let part = timed("a part", || {
                let tape = tape(&common, (*first, *n), Some(&proof[*first..][..*n]));
                (numbers(&tape), fold.prove(&tape, rng()).unwrap())
            });
            timed("its check", || fold.verify(&part.0, &part.1).unwrap());
            println!("{} bytes", part.1.len());
            proofs.push(part);
        }
    }
    let checkers: Vec<_> = folds.iter().map(|(n, fold)| (*n, fold.checker())).collect();
    drop(folds);
    let check = |real: bool| {
        let (out, tape) = record(|| {
            if parts.len() == 1 {
                return system.record(&[], &statement(), real.then_some(&proof[..]));
            }
            let parts = parts.iter().enumerate().map(|(i, (_, n))| Part {
                fold: &checkers.iter().find(|(m, _)| m == n).unwrap().1,
                shards: *n,
                proof: real.then(|| (&proofs[i].0[..], &proofs[i].1[..])),
            });
            let work = proof.get(n_shards).map_or(&[][..], |work| work);
            fold::whole(&system, None, &statement(), &parts.collect::<Vec<_>>(), real.then_some(work))
        });
        out.unwrap();
        tape
    };
    let dry = timed("steps of a check", || check(false));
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
    let real = check(true);
    let outer = timed("outer proof", || fold.prove(&real, rng()).unwrap());
    println!("{} bytes", outer.len());
    timed("its check", || fold.verify(&numbers(&real), &outer).unwrap());
}
