//! Writes `system.open`: the hash of the system's open file, after the system or the lowering changed.

use chronolog_wasm_native::opened::{hash_of, system_file};

fn main() {
    let to = concat!(env!("CARGO_MANIFEST_DIR"), "/system.open");
    std::fs::write(to, hash_of(system_file())).expect("written");
}
