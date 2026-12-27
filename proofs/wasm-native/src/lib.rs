pub mod arith;
pub mod bus;
pub mod chip;
pub mod content;
pub mod drawn;
pub mod family;
pub mod float;
pub mod fold;
pub mod machine;
pub mod opened;
pub mod opening;
pub mod record;
pub mod sizes;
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
