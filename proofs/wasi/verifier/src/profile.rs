//! The exact RISC Zero 3.1 STARK profile, shared by the checker and the prover.
//! These bounds are format and work limits, not claims of cryptographic strength.
use risc0_zkvm::{sha::Digest, SuccinctReceipt, SuccinctReceiptVerifierParameters, VerifierContext};

pub const RECURSION_ROOT: &str = "e6feef13db7aed4a731c7b0852de1f5c89b137726073f625d05333184d3a551d";
pub const RECURSION_PO2: u32 = 18;
pub const MAX_RECEIPT_BYTES: usize = 1024 * 1024;
pub const MAX_JOURNAL_BYTES: usize = 32 * 1024;

fn digest(text: &str) -> Digest {
    let mut bytes = [0u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).expect("compiled proof root");
    }
    bytes.into()
}

pub fn context() -> VerifierContext {
    let mut params = SuccinctReceiptVerifierParameters::default();
    params.control_root = digest(RECURSION_ROOT);
    params.inner_control_root = None;
    let mut ctx = VerifierContext::empty().with_dev_mode(false).with_succinct_verifier_parameters(params);
    let mut suites = VerifierContext::default_hash_suites();
    suites.retain(|name, _| name == "poseidon2");
    ctx.suites = suites;
    ctx
}

pub fn check_succinct_shape<Claim>(receipt: &SuccinctReceipt<Claim>) -> bool {
    receipt.hashfn == "poseidon2"
        && receipt.seal.len() * 4 <= MAX_RECEIPT_BYTES
        // The recursion circuit has 32 output field elements and then po2, which upstream writes and
        // reads as a raw word, unlike the Montgomery-encoded elements: no field decoding here.
        // Upstream verification still checks every field, control inclusion and seal.
        && receipt.seal.get(32) == Some(&RECURSION_PO2)
        && receipt.control_inclusion_proof.digests.len() == 8
        && receipt.control_inclusion_proof.index < 256
}
