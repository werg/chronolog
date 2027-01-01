//! Shares of hidden words (docs/PRIVATE_COMPUTE_PHASE2-4.md §5.3, §5.4, §6.4, §6.6). README.md says what is proved, what is only tested, and where this differs from
//! the plan.
//!
//! **Times.** No branch and no memory access depends on a word, a share or a key. Seats, sizes, coefficients of a check and verdicts are known to everybody, and there
//! the code does branch. `same`, `is_word` and `opened` look at opened values alone: never give them something that is still hidden.
//! Nothing here erases memory. Whoever holds shares has to.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

pub mod rep3;
pub mod ring;
pub mod shamir;
pub mod word;

#[cfg(feature = "dealing")]
pub mod dealing;
#[cfg(feature = "tower")]
pub mod tower;
