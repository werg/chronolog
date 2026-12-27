//! What a run costs to prove, in numbers that don't depend on how busy the computer is: rows, words, tuples, and what of them is padding, by chip. With `PROVE=1` it is proved as well, and every phase says its
//! time, the processor time of all threads, allocations, and memory. Built with a copy of Binius64 that counts (`examples/count/upstream.sh`), also products and compressions.
//!
//! `count <case of proofs/wasi/fixtures/cases.json>` or `count <module.wasm> <stdin file or -> [arg..]`. `REPEAT=n`: its input so many times over. `HIDDEN=1`: the program is hidden too. `TRANSLATION=1`: its
//! translation instead. `MOST=n`: at most 2^n words in a shard (25). `RUNS=1`: one line for each of the runs that we compare by.

use std::{
    alloc::{GlobalAlloc, Layout, System as Heap},
    path::Path,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};

use chronolog_run_statement as statement;
use chronolog_wasi_proof_core::request;
use chronolog_wasm_native::{
    Error,
    machine::{HIDDEN, Run, chips},
    sizes::{Kind, class_for, of_class},
    stated::{self, Question},
};
use rand::rng;
use serde_json::Value;

struct Counting;
static LIVE: AtomicU64 = AtomicU64::new(0);
static PEAK: AtomicU64 = AtomicU64::new(0);
static BLOCKS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);

// SAFETY: it is the usual allocator, and only counts.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let size = layout.size() as u64;
        BLOCKS.fetch_add(1, Relaxed);
        BYTES.fetch_add(size, Relaxed);
        PEAK.fetch_max(LIVE.fetch_add(size, Relaxed) + size, Relaxed);
        unsafe { Heap.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let size = layout.size() as u64;
        BLOCKS.fetch_add(1, Relaxed);
        BYTES.fetch_add(size, Relaxed);
        PEAK.fetch_max(LIVE.fetch_add(size, Relaxed) + size, Relaxed);
        unsafe { Heap.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as u64, Relaxed);
        unsafe { Heap.dealloc(at, layout) }
    }
}
#[global_allocator]
static HEAP: Counting = Counting;

/// A case of the tests, by its name.
fn case(name: &str) -> Result<(Vec<u8>, Question), Error> {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../wasi/fixtures");
    let cases: Value = serde_json::from_slice(&std::fs::read(fixtures.join("cases.json"))?)?;
    let mut cases = cases.as_array().ok_or("no list of cases")?.iter();
    let input = &cases.find(|c| c["name"] == name).ok_or("no such case")?["input"];
    let (asked, module) = request::read(&input.to_string(), &fixtures)?;
    let all = asked.env_list();
    let variables: Vec<_> = all.iter().filter_map(|v| v.split_once('=')).collect();
    let time = asked.time_ms as u64;
    let environment = statement::environment(time, &asked.intent_id, &asked.cwd, &variables)
        .ok_or("variables that no run has")?;
    let of = Question {
        salt: asked.salt,
        args: asked.args.into_iter().map(String::into_bytes).collect(),
        input: asked.stdin,
        environment,
        place: b"a log, a topic".to_vec(),
        max_fuel: asked.max_fuel,
        max_memory: asked.max_memory_bytes,
    };
    Ok((module, of))
}

fn asked(args: &[String]) -> Result<(Vec<u8>, Question), Error> {
    let number = |name| std::env::var(name).ok().and_then(|v| v.parse().ok());
    let (module, mut of) = match args {
        [name] if !name.ends_with(".wasm") => case(name)?,
        [module, input, args @ ..] => {
            let of = Question {
                args: args.iter().map(|a| a.clone().into_bytes()).collect(),
                input: match input.as_str() {
                    "-" => vec![],
                    file => std::fs::read(file)?,
                },
                max_memory: 1 << 28,
                ..Default::default()
            };
            (std::fs::read(module)?, of)
        }
        _ => return Err("which run?".into()),
    };
    of.input = of.input.repeat(number("REPEAT").unwrap_or(1));
    of.max_fuel = of.max_fuel.max(1 << 40);
    if of.salt == [0; 32] {
        of.salt = [1; 32];
    }
    Ok((module, of))
}

/// Rows of a run, chip by chip, and what they come to. Returns the class and the number of shards.
fn say(run: &Run, kind: Kind, most: usize) -> Result<(usize, usize), Error> {
    let rows: Vec<usize> = run.n_rows().iter().map(|(_, n)| *n).collect();
    let (class, shards) = class_for(kind, &rows, 0, 1 << most)?;
    println!(
        "{:>16} {:>9} {:>7} {:>5} {:>5} {:>4} {:>6} {:>11} {:>11} {:>5}",
        "", "rows", "a step", "words", "ands", "muls", "tuples", "words", "of table", "full"
    );
    let (mut exact, mut whole, mut tuples, mut padded, mut ands, mut muls) = (0, 0, 0, 0, 0, 0);
    let sizes = of_class(kind, class, shards);
    for ((chip, rows), log) in chips().iter().zip(&rows).zip(sizes) {
        let Some(log) = log else { continue };
        let (there, room) = (chip.n_words() * rows, (shards * chip.n_words()) << log);
        println!(
            "{:>16} {rows:>9} {:>7.3} {:>5} {:>5} {:>4} {:>6} {there:>11} {room:>11} {:>4.0}%",
            chip.name,
            *rows as f64 / run.steps as f64,
            chip.n_words(),
            chip.n_ands(),
            chip.n_muls(),
            chip.flushes.len(),
            100. * *rows as f64 / (shards << log) as f64
        );
        exact += there;
        whole += room;
        tuples += chip.flushes.len() * rows;
        padded += chip.flushes.len() * (shards << log);
        ands += chip.n_ands() * (shards << log);
        muls += chip.n_muls() * (shards << log);
    }
    println!(
        "{} steps, {} shards of class {class}: {exact} words in rows, {whole} in tables, {} committed; {tuples} tuples, {padded} with those of empty rows; {ands} conjunctions and {muls} products",
        run.steps,
        shards,
        shards << class
    );
    println!(
        "a step: {:.1} words, {:.1} committed, {:.1} tuples, {:.1} with empty rows",
        exact as f64 / run.steps as f64,
        (shards << class) as f64 / run.steps as f64,
        tuples as f64 / run.steps as f64,
        padded as f64 / run.steps as f64
    );
    Ok((class, shards))
}

/// The runs that we compare by: from the smallest to tens of millions of fuel.
const RUNS: [(&str, usize); 5] = [
    ("private-balance", 1),
    ("filter-upper", 1),
    ("private-notes", 1),
    ("sum-sort", 400),
    ("filter-upper", 20_000),
];

fn main() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let on = |name| std::env::var_os(name).is_some();
    let most = std::env::var("MOST").map_or(Ok(25), |m| m.parse())?;
    if on("RUNS") {
        println!("run, times its input, fuel, steps, words in rows, class, shards");
        for (name, times) in RUNS {
            let (module, mut of) = case(name)?;
            of.input = of.input.repeat(times);
            of.max_fuel = 1 << 40;
            of.salt = [1; 32];
            let program = stated::program(&module)?;
            let (run, ..) = match stated::run(&program, None, &of, 1 << 32) {
                Ok(run) => run,
                Err(e) => {
                    println!("{name}, {times}: {e}");
                    continue;
                }
            };
            let rows: Vec<usize> = run.n_rows().iter().map(|(_, n)| *n).collect();
            let words: usize = chips()
                .iter()
                .zip(&rows)
                .map(|(c, n)| c.n_words() * n)
                .sum();
            let (class, shards) = class_for(Kind::Known, &rows, 0, 1 << most)?;
            println!(
                "{name}, {times}, {}, {}, {words}, {class}, {shards}",
                run.fuel, run.steps
            );
        }
        return Ok(());
    }
    let (module, of) = asked(&args)?;
    let secret = || stated::hide(&module, [2; 32]);
    if on("TRANSLATION") {
        let (_, secret) = secret()?;
        let (_, run, _) = stated::run_translation(&module, &secret, 1 << 32)?;
        say(&run, Kind::Translation, most)?;
        if on("PROVE") {
            let proof = stated::prove_translation(&module, &secret, 1 << 32, 1 << most, rng())?;
            stated::verify_translation(&proof)?;
        }
    } else {
        let (program, secret) = match on("HIDDEN") {
            true => secret().map(|(p, s)| (p, Some(s)))?,
            false => (stated::program(&module)?, None),
        };
        let kind = if secret.is_some() {
            Kind::Hidden
        } else {
            Kind::Known
        };
        let (run, ..) = stated::run(&program, secret.as_ref(), &of, 1 << 32)?;
        say(&run, kind, most)?;
        println!(
            "fuel {}, {} lines, {HIDDEN:?} are chips of a hidden program",
            run.fuel,
            program.guest.as_ref().map_or(0, |g| g.lines.len())
        );
        drop(run);
        if on("PROVE") {
            let before = [&BLOCKS, &BYTES].map(|n| n.load(Relaxed));
            PEAK.store(LIVE.load(Relaxed), Relaxed);
            let start = std::time::Instant::now();
            let proof = stated::prove(&program, secret.as_ref(), &of, 1 << 32, 1 << most, rng())?;
            let took = start.elapsed();
            let of_it = [&BLOCKS, &BYTES].map(|n| n.load(Relaxed));
            println!(
                "proved in {took:?}: {} bytes, {} allocations of {} MB together, {} MB at once",
                proof.shards.proofs.iter().map(Vec::len).sum::<usize>(),
                of_it[0] - before[0],
                (of_it[1] - before[1]) >> 20,
                PEAK.load(Relaxed) >> 20
            );
            match proof.program {
                Some(known_by) => stated::verify_hidden(&known_by, &proof)?,
                None => stated::verify(&program, &proof)?,
            }
        }
    }
    Ok(())
}
