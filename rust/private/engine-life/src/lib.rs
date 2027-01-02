//! What happens around a run of drawn seats (docs/PRIVATE_COMPUTE_PHASE2-4.md §6.5 and §6.6): who lied, who takes their seats, and new shares for a new group. README.md says how
//! it fits together, what is proved, and what is not.
//!
//! - `judge.rs`: from what the seats say, two of which one lied, or one. Proved about this very text (`proof/LifeProof.lean`).
//! - `naming.rs`: what the seats say, as bytes, and in which order it is looked at.
//! - `wasm.rs`: `engine.wasm`, the engine with the naming, as the sessions of `packages/derivations/src/split` use both.
//! - `life.rs`: who computes and who stands by, as a state machine, and a member of the group that follows it. In a log that is the program `groups` and those sessions, and this is the same in one place, to try every
//!   liar on it.
//! - `renew.rs`: shares for a new group from those of the old one.
#![cfg_attr(not(feature = "module"), no_std)]
#![cfg_attr(not(feature = "module"), forbid(unsafe_code))]
extern crate alloc;

// As in the proof, where these are modules of one crate
use chronolog_shares::{ring, shamir, word};

pub mod judge;
pub mod life;
pub mod naming;
pub mod renew;
#[cfg(feature = "module")]
pub mod wasm;

pub use judge::{agreed, Named};
pub use life::{Dealt, Event, Life, Member, Phase, Shape, Turn};
