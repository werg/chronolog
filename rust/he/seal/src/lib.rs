//! `he-seal` (docs/HOMOMORPHIC.md §9.1). All that it computes is `seal_statement` of `chronolog-he`, which every client runs as well.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

use alloc::vec::Vec;
use chronolog_he::seal::seal_statement;

/// From a `SealInput` to the 128 bytes `pkid ‖ ctid ‖ predid ‖ ctx`. The refusal is empty, so a run that fails writes nothing: why it failed says something of
/// the plaintext.
pub fn answer(_args: &[Vec<u8>], input: &[u8]) -> Result<Vec<u8>, &'static str> {
    seal_statement(input).map(|(said, _)| said.to_vec()).map_err(|_| "")
}
