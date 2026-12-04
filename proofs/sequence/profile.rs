//! Same verifier roots and security profile; larger producer segments amortize overhead.
#[path = "../common/profile.rs"] mod shared;
pub use shared::{KECCAK_PO2, KECCAK_ROOT, RECURSION_ROOT, MAX_RECEIPT_BYTES, MAX_JOURNAL_BYTES, digest, context, check_succinct_shape, check_succinct, seal_po2};
pub const SEGMENT_PO2: u32 = 20;
