//! `folded <case> …`: folded proofs of the runs of these cases (proofs/system/cases.json) with hidden programs, with times and memory, and with `TRANSLATE=1` of their translations. `folded` alone
//! makes the list of circuits that checkers have (`folded.pins`). `SAVE` is a folder for what `check_folded` reads. With `SYSTEM=1` they are cases of runs with the system (proofs/system/cases.json), and with
//! `REQUESTS=folder` the requests in there.

#[path = "../tests/asked/mod.rs"]
mod asked;

use std::time::Instant;

use asked::{case, system_case};
use chronolog_wasm_native::{
    folded::{self, SetUp, What},
    machine::{Program, Run},
    modules::Rooted,
    sizes::{Kind, class_for},
    stated,
};
use rand::rng;

fn memory() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = status.lines().find_map(|l| l.strip_prefix("VmHWM:"));
    line.map_or(0, |l| l.trim().trim_end_matches(" kB").parse::<u64>().unwrap_or(0) >> 10)
}
fn timed<T>(what: &str, f: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let out = f();
    println!("  {what}: {:?}, {} MB at most", start.elapsed(), memory());
    out
}

fn prove(what: What, program: &Program, run: Run, says: &[u8], roots: &[Rooted]) {
    let rows: Vec<usize> = run.n_rows().iter().map(|(_, n)| *n).collect();
    let kind = match what {
        What::Run => Kind::Hidden,
        What::Translation => Kind::Translation,
        What::Process | What::Slice => Kind::Beside,
    };
    println!("one shard: class {:?}", class_for(kind, &rows, 0, 1 << 29));
    let size = what.size_for(program, &run).unwrap_or_else(|| panic!("no size is large enough: {:?}", run.n_rows()));
    println!("{what:?}: {} steps, {:?}", run.steps, what.sizes()[size]);
    let with = timed("set up", || SetUp::new(what, size).unwrap());
    let proof = timed("prove", || match what {
        What::Process => with.prove_process(program, run, says.try_into().unwrap(), rng()).unwrap(),
        What::Slice => with.prove_slice(program, run, says.try_into().unwrap(), rng()).unwrap(),
        _ => with.prove(program, run, says, rng()).unwrap(),
    });
    let list = match what {
        What::Process => folded::list(size, roots).unwrap().known_by().to_vec(),
        What::Slice => folded::slice_list(size, roots).unwrap().known_by().to_vec(),
        _ => vec![],
    };
    let says = &[says, &list].concat();
    println!("  {} bytes", proof.proof.len());
    if let Some(dir) = std::env::var_os("SAVE") {
        let dir = std::path::Path::new(&dir).join(format!("{what:?} {size}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("says"), says).unwrap();
        std::fs::write(dir.join("proof"), [&[proof.size][..], &proof.proof].concat()).unwrap();
    }
    timed("check", || folded::verify(what, says, &proof).unwrap());
}

fn main() {
    let cases: Vec<String> = std::env::args().skip(1).collect();
    if cases.is_empty() {
        let pins = timed("all circuits", || folded::make_pins().unwrap());
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/folded.pins");
        std::fs::write(path, pins).unwrap();
    }
    for name in cases {
        if std::env::var_os("SYSTEM").is_some() || std::env::var_os("REQUESTS").is_some() {
            let (of, module) = system_case(&name);
            let others = stated::modules(&of);
            let others: Vec<&[u8]> = others.iter().map(|m| &m[..]).collect();
            let modules = folded::modules(&module, &others);
            println!("{name}: {} modules", modules.len());
            let program = folded::process(&modules).unwrap();
            let (run, name) = timed("run", || stated::run_process(&program, &module, of, 1 << 28).unwrap());
            let roots = timed("the modules' roots", || modules.iter().map(|(m, exceptions)| folded::rooted(m, *exceptions).unwrap()).collect::<Vec<_>>());
            prove(What::Process, &program, run, &name, &roots);
            continue;
        }
        let (module, of) = case(&name);
        let (program, secret) = stated::hide(&module, [7; 32]).unwrap();
        if std::env::var_os("TRANSLATE").is_some() {
            let (translates, run, known_by) = stated::run_translation(&module, &secret, 1 << 28).unwrap();
            prove(What::Translation, &translates, run, &known_by, &[]);
            continue;
        }
        let (run, name, known_by) = stated::run(&program, Some(&secret), &of, 1 << 28).unwrap();
        prove(What::Run, &program, run, &[name, known_by.unwrap()].concat(), &[]);
    }
}
