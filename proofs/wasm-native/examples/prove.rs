//! `prove <module.wasm> <stdin file or -> [arg..]`: lowers, runs, proves and verifies, and says what each step took. With `HIDING=1` the proof hides, `CHECK=1` looks at every constraint first, and
//! `WASM_NATIVE_TIMES=1` says more.

use rand::rng;
use std::time::Instant;

use chronolog_wasm_compiler::{TargetArch, compile_module};
use chronolog_wasm_native::{lower, machine, machine::Runs, system::System};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let wasm = std::fs::read(&args[0]).expect("the module");
    let stdin = if args[1] == "-" {
        vec![]
    } else {
        std::fs::read(&args[1]).expect("the input")
    };
    let module = compile_module(&wasm, 1 << 26, false, TargetArch::PortableIr)
        .expect("a module by the rules");
    let start = Instant::now();
    let program = lower::lower(&module).unwrap_or_else(|e| panic!("can't lower it: {e}"));
    println!(
        "{} instructions of the IR are {} lines, in {:?}",
        module.stats.ir_ops,
        program.first.lines.len(),
        start.elapsed()
    );
    let given: Vec<&[u8]> = args[2..].iter().map(|a| a.as_bytes()).collect();
    let start = Instant::now();
    let run = match program.run(&lower::input(&given, &stdin), 1 << 28) {
        Ok(run) => run,
        Err(e) => {
            println!("no proof: {e:?}");
            std::process::exit(1)
        }
    };
    let more = [lower::SHOWN_FUEL, lower::SHOWN_CALLS];
    let more = run.shown.values.iter().filter(|(k, _)| more.contains(k));
    let more: u64 = more.map(|(_, v)| *v).sum();
    println!(
        "{} steps in {:?}, fuel {}",
        run.steps,
        start.elapsed(),
        run.shown.fuel + more
    );
    for (o, name) in ["stdout", "stderr"].into_iter().enumerate() {
        println!(
            "{name}: {:?}",
            String::from_utf8_lossy(&lower::output(&run.shown, o))
        );
    }
    println!(
        "exit code {:?}",
        run.shown
            .values
            .iter()
            .find(|(k, _)| *k == lower::SHOWN_CODE)
            .map(|(_, v)| v)
    );
    for (name, n) in run.n_rows() {
        println!("  {name:>14} {n}");
    }
    let chips: Vec<_> = machine::chips();
    let start = Instant::now();
    let columns = run.columns();
    println!("filled in {:?}", start.elapsed());
    let used: Vec<_> = chips
        .into_iter()
        .zip(&run.logs)
        .filter_map(|(c, log)| Some((c, (*log)?)))
        .collect();
    if std::env::var_os("CHECK").is_some() {
        for ((c, _), t) in used.iter().zip(&columns) {
            c.check(t).unwrap_or_else(|e| panic!("{e}"));
        }
        println!("all constraints hold");
    }
    let start = Instant::now();
    let system = System::new(used, 1, std::env::var_os("HIDING").is_some(), 1);
    println!("set up in {:?}", start.elapsed());
    let boundary = program.boundary(&run.shown);
    let start = Instant::now();
    let proof = system.prove(&[], &boundary, |_| columns.clone(), rng());
    let took = start.elapsed();
    println!(
        "proved in {took:?}: {:.0} steps/s, {} bytes",
        run.steps as f64 / took.as_secs_f64(),
        proof.len()
    );
    let start = Instant::now();
    match system.verify(&[], &boundary, &proof) {
        Ok(()) => println!("verified in {:?}", start.elapsed()),
        Err(e) => {
            println!("does not hold: {e}");
            std::process::exit(1)
        }
    }
}
