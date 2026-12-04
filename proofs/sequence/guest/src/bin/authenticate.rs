#![no_main]
risc0_zkvm::guest::entry!(main);
fn main() {
    let input: chronolog_sequence_core::Witness = risc0_zkvm::guest::env::read();
    let journal =
        chronolog_sequence_core::authenticate(&input).expect("invalid sequence witness");
    risc0_zkvm::guest::env::commit_slice(&journal);
}
