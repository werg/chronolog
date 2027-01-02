//! Who may do what in a log, as a module that is the log's own content (docs/POWERS.md, docs/AUTHORITY_MODEL.md §5).
#![cfg_attr(target_arch = "wasm32", no_std)]
extern crate alloc;

pub mod counts;
pub mod gained;
pub mod index;
pub mod lines;
pub mod may;
pub mod rows;
pub mod small;
pub mod state;
pub mod voters;
#[cfg(target_arch = "wasm32")]
mod wasm;
#[cfg(test)]
extern crate std;
#[cfg(test)]
mod tests;
