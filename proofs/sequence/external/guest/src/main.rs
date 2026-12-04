#![no_main]
risc0_zkvm::guest::entry!(main);
fn main() {
    let input: chronolog_sequence_external_core::Witness = risc0_zkvm::guest::env::read();
    let journal = chronolog_sequence_external_core::replay(&input).expect("invalid external authentication witness");
    risc0_zkvm::guest::env::commit_slice(&journal);
}
