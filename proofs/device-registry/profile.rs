//! Exact patched RISC Zero 3.1 STARK profile shared by producer and verifier.
//! These bounds are format/work limits, not claims of cryptographic strength.
use risc0_zkvm::{sha::Digest, SuccinctReceipt, SuccinctReceiptVerifierParameters, Unknown, VerifierContext};

pub const RECURSION_ROOT: &str = "e6feef13db7aed4a731c7b0852de1f5c89b137726073f625d05333184d3a551d";
pub const KECCAK_ROOT: &str = "abd93866a6878528f29ffc6ea6d9e428cc9ad020a540dd11f1d45e5e9bb6db71";
pub const SEGMENT_PO2: u32 = 18;
pub const KECCAK_PO2: u32 = 16;
pub const RECURSION_PO2: u32 = 18;
pub const MAX_RECEIPT_BYTES: usize = 1024 * 1024;
pub const MAX_JOURNAL_BYTES: usize = 32 * 1024;

pub fn digest(text: &str) -> Digest {
    let mut bytes = [0u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).expect("compiled proof root");
    }
    bytes.into()
}

pub fn context(root: &str) -> VerifierContext {
    let mut params = SuccinctReceiptVerifierParameters::default();
    params.control_root = digest(root);
    params.inner_control_root = None;
    let mut ctx = VerifierContext::empty().with_dev_mode(false).with_succinct_verifier_parameters(params);
    let mut suites = VerifierContext::default_hash_suites();
    suites.retain(|name, _| name == "poseidon2");
    ctx.suites = suites;
    ctx
}

/// The pinned recursion circuit has 32 output field elements followed by po2.
/// Upstream deliberately writes po2 with new_raw and reads its raw word, unlike
/// ordinary Montgomery-encoded field elements. Do not apply field decoding here.
/// Upstream verification still checks every field, control inclusion and seal.
pub fn seal_po2(seal: &[u32], index: usize) -> Option<u32> {
    seal.get(index).copied()
}

pub fn check_succinct_shape<Claim>(receipt: &SuccinctReceipt<Claim>) -> bool {
    receipt.hashfn == "poseidon2"
        && receipt.seal.len() * 4 <= MAX_RECEIPT_BYTES
        && seal_po2(&receipt.seal, 32) == Some(RECURSION_PO2)
        && receipt.control_inclusion_proof.digests.len() == 8
        && receipt.control_inclusion_proof.index < 256
}

pub fn check_succinct(receipt: &SuccinctReceipt<Unknown>, root: &str) -> bool {
    check_succinct_shape(receipt)
        && receipt.verify_integrity_with_context(&context(root)).is_ok()
}
