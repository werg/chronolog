//! Reference guest: hash the module, meter it, interpret it with wasmi, commit the statement.
//! One pinned image proves any `stdio/v1` module; the module identity is computed in-guest.
#![no_main]
risc0_zkvm::guest::entry!(main);

use chronolog_wasi_proof_core::statement::Invocation;
use risc0_zkvm::guest::env;

fn main() {
    let input = read_input();
    let (inv, module) = Invocation::decode(&input).expect("WASI_PROCESS_INPUT_INVALID");
    let finished = chronolog_wasi_proof_core::reference::run(&inv, &module).unwrap_or_else(|e| panic!("{e}"));
    env::commit_slice(&finished.journal);
}

/// The host writes the input length (one word), then the bytes.
fn read_input() -> Vec<u8> {
    let mut len = [0u32; 1];
    env::read_slice(&mut len);
    let mut input = vec![0u8; len[0] as usize];
    env::read_slice(&mut input);
    input
}
