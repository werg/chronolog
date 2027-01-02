//! What happens around a run of drawn seats (docs/PRIVATE_COMPUTE_PHASE2-4.md §6.5 and §6.6): who lied, who takes their seats, and new shares for a new group. README.md says how
//! it fits together, what is proved, and what is not.
//!
//! - `judge.rs`: from what the seats say, two of which one lied, or one. Proved about this very text (`proof/LifeProof.lean`).
//! - `naming.rs`: what the seats say, as bytes, and in which order it is looked at.
//! - `life.rs`: who computes and who stands by, as a state machine, and a member of the group that follows it.
//! - `renew.rs`: shares for a new group from those of the old one.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

// As in the proof, where these are modules of one crate
use chronolog_shares::{ring, shamir, word};

pub mod judge;
pub mod life;
pub mod naming;
pub mod renew;

pub use judge::{agreed, Named};
pub use life::{Dealt, Event, Life, Member, Phase, Shape, Turn};
