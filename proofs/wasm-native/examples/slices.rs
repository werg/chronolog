//! Runs a job in slices and says what each takes, and with PROVE set proves each and checks the chain (docs/WASM_NATIVE_JOBS.md).
//!
//! `slices <module.wasm or .wat> <quantum> [input or @file]`. ARGS: its arguments, with a space between two. MOST_SLICES=n stops after n. LEFT=1 looks for rows that don't fit and for what nothing takes from the bus. Slow. LOG_WORDS: how much is committed to for each shard.

use std::time::Instant;

use chronolog_wasi_proof_core::statement::Invocation;
use chronolog_wasm_native::{
    bus::leftovers,
    machine::{Program, Run, Runs, chips},
    slices::{self, Kept, Slice},
};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let module = wat::parse_file(&args[0]).unwrap();
    let quantum = args[1].parse().unwrap();
    let input = args.get(2).map_or(vec![], |of| match of.strip_prefix('@') {
        Some(file) => std::fs::read(file).unwrap(),
        None => of.clone().into_bytes(),
    });
    let arguments = std::env::var("ARGS").unwrap_or("job".into());
    let number =
        |name: &str, otherwise: u64| std::env::var(name).map_or(otherwise, |n| n.parse().unwrap());
    let words = 1 << number("LOG_WORDS", 24);
    let most = number("MOST_SLICES", u64::MAX);
    let prove = std::env::var_os("PROVE").is_some();
    let of = || Invocation {
        args: arguments.split(' ').map(String::from).collect(),
        stdin: input.clone(),
        max_fuel: number("FUEL", 1 << 24),
        max_memory_bytes: 1 << 24,
        ..Default::default()
    };
    let start = Instant::now();
    let program = slices::program(&module).unwrap();
    println!("lowered in {:.2?}", start.elapsed());
    let (mut from, mut told): (Option<Kept>, Vec<slices::Told>) = (None, vec![]);
    for n in 0..most {
        let slice = Slice {
            from: from.as_ref(),
            quantum,
            at: &Default::default(),
            salt: [n as u8; 32],
        };
        let start = Instant::now();
        let (run, _, came, kept) = slices::run(&program, &module, of(), &slice, 1 << 28).unwrap();
        println!(
            "slice {n}: {} fuel in {} steps, {} pages, {} bytes of frames, ran in {:.2?}",
            came.fuel,
            run.steps,
            kept.as_ref().map_or(0, |k| k.memory.len()),
            kept.as_ref().map_or(0, |k| k.frames.len()),
            start.elapsed()
        );
        let mut rows = run.n_rows();
        rows.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        println!("  {:?}", &rows[..rows.len().min(12)]);
        if std::env::var_os("LEFT").is_some() {
            looked_through(&program, &run);
        }
        if prove {
            drop(run);
            let start = Instant::now();
            let (one, next) =
                slices::prove(&program, &module, of(), &slice, 1 << 28, words, rand::rng())
                    .unwrap();
            assert_eq!(next, kept);
            let shards = one.proof.shards.count();
            println!("  proved in {:.2?}, {shards} shards", start.elapsed());
            told.push(one);
            let start = Instant::now();
            let job = slices::verify(&program, &module, &of(), &told[..]).unwrap();
            println!(
                "  the chain so far holds, checked in {:.2?}: {:?}",
                start.elapsed(),
                job.now.is_ok()
            );
        }
        from = kept;
        if from.is_none() {
            break;
        }
    }
}

fn looked_through(program: &Program, run: &Run) {
    let shards = run.split(program, 1, &mut rand::rng());
    let used = chips().into_iter().zip(&shards.sizes);
    let used: Vec<_> = used.filter(|(_, log)| log.is_some()).collect();
    let columns = shards.columns(0);
    for ((c, _), table) in used.iter().zip(&columns) {
        if let Err(e) = c.check(table) {
            println!("  a row that doesn't fit: {} {e}", c.name);
        }
    }
    let used: Vec<_> = used.iter().map(|(c, _)| c).zip(&columns).collect();
    let left = leftovers(&used, &program.boundary(run, &run.shown));
    for (tag, words, n) in left.iter().take(30) {
        println!("  {tag} {n:+} {words:x?}");
    }
    println!("  {} left", left.len());
}
