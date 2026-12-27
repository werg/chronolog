//! Says what a hidden program is known by, and is proved once for each: the prover has a module that the rules take in, and the program's file is what this module is lowered to.

use chronolog_wasi_proof_core::cas::blob_dag_hash;
use chronolog_wasm_compiler::{TargetArch, compile_module};
use chronolog_wasm_lower::{Role, program::Space, unit};
use runtime::{blake3_of, bytes, commitment, must, no, number, say};

#[unsafe(no_mangle)]
pub extern "C" fn _start() {
    let mut salt = bytes(Space::Request, 8, number(Space::Request, 0));
    must(salt.len() >= 32);
    let module = salt.split_off(32);
    let salt: [u8; 32] = salt.try_into().unwrap_or_else(|_| no());
    must(salt != [0; 32]);
    // As `sealed::program` has it for one that is known
    let compiled = compile_module(&module, 1 << 32, false, TargetArch::PortableIr);
    let unit = unit(&compiled.unwrap_or_else(|_| no()), Role::Guest).unwrap_or_else(|_| no());
    let file = unit.file();
    let parts = [&file[0], &file[1]].map(|p| (Space::OwnMemory, p.as_ptr() as u32, p.len() as u32));
    say(commitment(&salt, &blob_dag_hash(&module), &blake3_of(&parts)).to_vec());
}
