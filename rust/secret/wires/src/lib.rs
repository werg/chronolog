//! One interpreter of whole-number WebAssembly over a kind of value (docs/SECRET_PROGRAMS.md §3).
//!
//! With `Numbers` it runs a program. With wires, every step on something hidden is a gate of a circuit, and every step on what is known is done at once, so that loops
//! unroll by themselves. It has one rule about secrets: **what steers a run has to be known** (`run::steer`). A branch, an address, a length, a callee or a divisor that isn't
//! stops it. So a circuit that came out was made before any secret was there, and the same for all of them.
//!
//! Written plainly (no closures, no iterators, no borrowed state), so that Charon and Aeneas have a chance with it.
#![no_std]
// Plain loops, for the tools named above
#![allow(clippy::while_let_loop, clippy::manual_memcpy, clippy::needless_range_loop, clippy::new_without_default)]
extern crate alloc;

pub mod gate;
pub mod run;
pub mod word;

pub use gate::{apply, mask, Gate, Numbers, Values};
pub use run::{Func, Machine, Op, Program, Slot, Stop};
pub use word::{Bin, Un};

/// Why a run stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// A hidden value would decide where the program goes on.
    Branch,
    /// A hidden value would decide which memory is read or written.
    Address,
    /// A hidden value would decide how much memory is copied, filled or asked for.
    Length,
    /// A hidden value would decide which function is called.
    Callee,
    /// A hidden value would divide. Whether it is 0 decides whether the program goes on.
    Divisor,
    /// It calls something outside of it.
    CallsOut,
    /// An instruction that no circuit here has: floats, vectors, references.
    Unsupported,
    /// The program itself gave up, or did what WebAssembly forbids. That happens for every secret.
    Unreachable,
    OutOfBounds,
    DivideByZero,
    Overflow,
    BadCallee,
    /// More steps or gates than were allowed, or too many calls in each other.
    TooLong,
}
