#![no_main]
risc0_zkvm::guest::entry!(main);
fn main() {
    let input: chronolog_sequence_page_core::PageWitness = risc0_zkvm::guest::env::read();
    let journal = chronolog_sequence_page_core::authenticate(&input).expect("invalid page sequence witness");
    risc0_zkvm::guest::env::commit_slice(&journal);
}
