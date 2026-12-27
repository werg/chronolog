//! What may be known of a run whose program nobody sees (docs/HIDDEN_CODE.md): that axioms hold of it which everybody sees.
#![no_std]
extern crate alloc;

pub mod axioms;
// JSON as the proof guest reads it: what `JSON.parse` reads, with whole numbers only
#[path = "../../../../proofs/system/core/src/json.rs"]
#[allow(dead_code, clippy::inherent_to_string)]
pub mod json;
// The fields of a run as `zk verify --json` has them
#[path = "../../../../proofs/system/core/src/view.rs"]
pub mod view;
pub mod run;
