pub mod arith;
mod around;
pub mod batch;
pub mod bus;
pub mod chip;
pub mod content;
pub mod drawn;
pub mod family;
pub mod float;
pub mod fold;
pub mod folded;
pub mod known;
pub mod listed;
pub mod machine;
pub mod modules;
pub mod opened;
pub mod opening;
pub mod record;
pub mod sizes;
pub mod slice_chain;
pub mod slices;
pub mod stated;
pub mod system;
pub mod used;
pub mod wide;

pub use chronolog_wasm_lower as lower;

/// Why a proof doesn't hold.
pub type Error = Box<dyn std::error::Error + Send + Sync>;
/// Claims that are still to be shown, and what is known to all and still to be computed.
type Outcome<A, B> = Result<(A, B), Error>;

/// What the tests in `tests/` are asked, for those that need the inside of this crate.
#[cfg(test)]
extern crate self as chronolog_wasm_native;
#[cfg(test)]
#[path = "../tests/asked/mod.rs"]
mod asked;
