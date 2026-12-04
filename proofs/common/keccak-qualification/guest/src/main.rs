#![no_main]
risc0_zkvm::guest::entry!(main);

fn main() {
    let vectors: Vec<chronolog_proof_keccak_vectors::Vector> =
        risc0_zkvm::guest::env::read();
    let checked = chronolog_proof_keccak_vectors::run(&vectors);
    risc0_zkvm::guest::env::commit_slice(&u64::try_from(checked).unwrap().to_le_bytes());
}
