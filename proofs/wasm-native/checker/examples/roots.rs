//! `roots <nothing|system|slices|folded|folded-slice> <module>...` (`folded-slice`: of a program whose job is proved step by step): for each module the hash that a proof knows it by, whether that root is for programs with exceptions, which only makes a difference for a library, and its root beside that, as the checker takes it (`wire::write_root`). A module that no run can begin with, or that has no proof, is named on stderr.
//!
//! A proof knows a program that throws or catches, has threads or loads libraries by the plain module that it runs as (`wasiProcessProofModule`), so that is what is lowered, hashed and rooted here. A library is lowered as it is loaded, and is known by its own bytes.
//!
//! This is what a list of the modules of an OS image is made of. Whoever checks by such a list trusts it like the checker itself.

use std::borrow::Cow;

use chronolog_wasi_proof_core::{
    admission::is_dynamic_main, cas::blob_dag_hash, dylink::read_sections, exceptions::lower_exceptions, meter::LinkingMode,
    side_atomics::lower_threads,
};
use chronolog_wasm_native::{listed::Beside, stated};
use chronolog_wasm_native_checker::{Listed, wire};

/// The module that a proof names for a program's file.
fn proved(file: &[u8]) -> Result<Cow<'_, [u8]>, String> {
    // A library says so in its first section
    if read_sections(file).is_ok_and(|all| all.first().is_some_and(|s| s.id == 0 && s.body.starts_with(b"\x08dylink.0"))) {
        return Ok(Cow::Borrowed(file));
    }
    let linking = if is_dynamic_main(file) { LinkingMode::Main } else { LinkingMode::None };
    let unthrown = lower_exceptions(file, linking).map_err(|why| format!("exceptions: {why:?}"))?;
    let plain = match lower_threads(&unthrown, false).map_err(|why| format!("threads: {why:?}"))? {
        Cow::Borrowed(_) => None,
        Cow::Owned(plain) => Some(plain),
    };
    Ok(plain.map_or(unthrown, Cow::Owned))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let beside = match args.first().map(String::as_str) {
        Some("nothing") => Beside::Nothing,
        Some("system") => Beside::System,
        Some("slices") => Beside::Slices,
        Some("folded") => Beside::Folded,
        Some("folded-slice") => Beside::FoldedSlice,
        _ => panic!("beside what?"),
    };
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    for file in &args[1..] {
        let bytes = std::fs::read(file).expect("a module");
        let module = match proved(&bytes) {
            Ok(module) => module,
            Err(why) => {
                eprintln!("{file}: {why}");
                continue;
            }
        };
        let of = |exceptions| stated::rooted(beside, &module, exceptions).map(|root| wire::write_root(&Listed { beside, root }));
        let hash = hex(&blob_dag_hash(&module));
        match (of(false), of(true)) {
            (Ok(one), Ok(other)) => {
                println!("{hash} 0 {}", hex(&one));
                // Only a library has another
                if other != one {
                    println!("{hash} 1 {}", hex(&other));
                }
            }
            (Err(why), _) | (_, Err(why)) => eprintln!("{file}: {why}"),
        }
    }
}
