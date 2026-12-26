//! `bound-code`: reads a question from its input and prints the answer (docs/HIDDEN_CODE.md).
#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]
extern crate alloc;
use alloc::vec::Vec;

fn answer(_args: &[Vec<u8>], input: &[u8]) -> Result<Vec<u8>, &'static str> {
    chronolog_bound_code::answer(input).map(|said| [said.as_bytes(), b"\n"].concat()).map_err(|why| why.code())
}
chronolog_sealed_guest::start!(answer);
