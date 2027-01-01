//! Computing on encrypted data. The text that owns every byte here is docs/HOMOMORPHIC.md.
#![no_std]
#![forbid(clippy::float_arithmetic)]
#![deny(unsafe_code)]
extern crate alloc;
// The module's allocator and panic handler. On wasm32-unknown-unknown std brings no imports
#[cfg(any(feature = "module", feature = "rounds"))]
extern crate std;

mod error;
pub use error::HeError;

// Core: parameters, hashes, samplers, ring arithmetic, records, seeds and labelled keys (§4 to §6, §11)
pub mod ceremony;
pub mod codec;
pub mod committee;
pub mod content;
pub mod hash;
pub mod lkem;
pub mod params;
pub mod ring;
pub mod sample;

// Computation keys, contributions and jobs (§8 to §10)
pub mod bgv;
pub mod bounds;
pub mod circuit;
pub mod matching;
pub mod pred;
pub mod records;
pub mod rkg;
pub mod seal;

// Rounds (§8, §9): contributions as shares that keyholders check
pub mod kind;
#[cfg(feature = "rounds")]
pub mod round;
pub mod round_records;
#[cfg(feature = "rounds")]
mod validity;

#[cfg(feature = "module")]
pub mod wasm;
