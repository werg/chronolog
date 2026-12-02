#![no_main]
risc0_zkvm::guest::entry!(main);

fn main() {
    let input: chronolog_device_registry_core::Witness = risc0_zkvm::guest::env::read();
    let statement = chronolog_device_registry_core::replay(&input).expect("unsupported or invalid registry witness");
    risc0_zkvm::guest::env::commit_slice(&statement);
}
