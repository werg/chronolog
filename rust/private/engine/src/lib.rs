//! Computes on hidden words that seats hold in shares (docs/PRIVATE_COMPUTE_PHASE2-4.md §5.3). README.md says how, what is proved, what is only tested or argued, and
//! where this differs from the plan. GATES.md is for whoever makes circuits.
//!
//! A seat is a state machine without network, clock or random numbers of its own: `Seat::step(messages in) → messages out`. It is a function of its seed and of what it
//! got. So whoever keeps both can bring it back after a crash, and it says the very same again. `audit.rs` uses that to find out who lied.
//!
//! **Times.** What a seat does, and the length of everything it sends, follow from the circuit and the group. No branch and no memory access depends on a share, a
//! seed or a hidden word. On values that were opened, and are uniform, the code does branch (the numbers of the check, `m` in a `split`).
#![cfg_attr(not(feature = "module"), no_std)]
#![cfg_attr(not(feature = "module"), forbid(unsafe_code))]
#![allow(clippy::type_complexity)]
extern crate alloc;

pub use chronolog_shares::{rep3, ring, shamir, tower, word};

pub mod audit;
mod check;
pub mod circuit;
mod cost;
pub mod dealt;
mod drawn;
mod line;
mod live;
mod plan;
mod run;
mod scheme;
pub mod seat;
pub mod steps;
mod three;
#[cfg(feature = "module")]
pub mod wasm;

pub use circuit::{Circuit, Gate};
pub use cost::{cost, Cost};
pub use drawn::COVER;
pub use line::Stop;
pub use seat::{masked, open_drawn, open_three, Group, Seat, Shares, Step};
