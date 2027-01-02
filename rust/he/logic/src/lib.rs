//! Logic on encrypted bits. The text that owns every byte and number here is docs/HOMOMORPHIC_LOGIC.md.
//!
//! One person has a `Secret`. Whoever computes for them gets three things that say nothing: a circuit, an `EvaluationKey` and sealed inputs. What comes out (`Run`) only the person reads.
//! Evaluation is on whole numbers alone and draws nothing, so it gives the same bytes on every machine, and anybody can do it again and compare.
#![forbid(clippy::float_arithmetic)]
#![deny(unsafe_code)]

pub mod circuit;
pub mod gate;
pub mod key;
pub mod run;
pub mod seal;
#[cfg(feature = "module")]
pub mod wasm;

/// Why something is refused. Every reason has its own code at the module's boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Not a circuit of this form.
    Circuit,
    /// Not an evaluation key.
    Key,
    /// Not sealed inputs for this circuit and key.
    Inputs,
    /// Not an output of this job, or damaged.
    Output,
    /// A number that is wider than its input, or another count of them.
    Value,
    /// The calls came in another order than they have to.
    Order,
}
impl Refused {
    pub fn code(self) -> i32 {
        -(self as i32) - 1
    }
}
