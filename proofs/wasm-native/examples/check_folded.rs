//! `check_folded <folder>`: checks a folded proof that `folded` saved. Also as wasm32 (WASI), where the folder is what the runtime gives it.

use std::{path::Path, time::Instant};

use chronolog_wasm_native::folded::{self, Folded, What};

fn main() {
    let dir = std::env::args().nth(1).expect("a folder");
    let read = |name: &str| std::fs::read(Path::new(&dir).join(name)).expect(name);
    let (mut says, proof) = (read("says"), read("proof"));
    let what = if says.len() == 32 { What::Translation } else { What::Run };
    let proof = Folded {
        size: proof[0],
        proof: proof[1..].to_vec(),
    };
    for _ in 0..3 {
        let start = Instant::now();
        folded::verify(what, &says, &proof).expect("the proof holds");
        println!("{what:?} {}: {} bytes, checked in {:?}", proof.size, proof.proof.len(), start.elapsed());
    }
    says[0] ^= 1;
    assert!(folded::verify(what, &says, &proof).is_err());
}
