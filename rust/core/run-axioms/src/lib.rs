//! What may be known of a run whose program nobody sees (docs/HIDDEN_CODE.md): that axioms hold of it which everybody sees.
#![no_std]
extern crate alloc;

pub mod axioms;
// JSON as the proof guest reads it: what `JSON.parse` reads, with whole numbers only
#[path = "../../../../proofs/wasi/core/src/json.rs"]
#[allow(dead_code, clippy::inherent_to_string)]
pub mod json;
pub mod run;
