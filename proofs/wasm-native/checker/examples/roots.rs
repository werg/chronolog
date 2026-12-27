//! `roots <nothing|system|slices|folded> <module>...`: for each module its hash, whether that root is for programs with exceptions, which only makes a difference for a library, and its root beside that, as the checker takes it (`wire::write_root`). A module that no run can begin with, or that has no proof, is named on stderr.
//!
//! This is what a list of the modules of an OS image is made of. Whoever checks by such a list trusts it like the checker itself.

use chronolog_wasi_proof_core::cas::blob_dag_hash;
use chronolog_wasm_native::{listed::Beside, stated};
use chronolog_wasm_native_checker::{Listed, wire};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let beside = match args.first().map(String::as_str) {
        Some("nothing") => Beside::Nothing,
        Some("system") => Beside::System,
        Some("slices") => Beside::Slices,
        Some("folded") => Beside::Folded,
        _ => panic!("beside what?"),
    };
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    for file in &args[1..] {
        let module = std::fs::read(file).expect("a module");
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
