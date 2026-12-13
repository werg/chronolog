//! Verifier for `chronolog-wasi-process-run/v1` receipts.
//!
//! The reference image is compiled in: it proves any module, binding the module identity it
//! hashes in-guest. A jet image proves one module and is accepted only when the caller names
//! it (`chronolog_zk_verify_image`), after checking its jet build record (docs/WASI_PROCESS_PROOFS.md):
//! this library never trusts an image a publisher selects.
include!("image-id.rs");
#[path = "../../../common/verifier.rs"]
mod implementation;
pub use implementation::*;

#[path = "../../../common/profile.rs"]
mod profile;

const JOURNAL_PREFIX: &[u8] = b"{\"format\":\"chronolog-wasi-process-run/v1\",";

fn expected_image(journal: &[u8]) -> Option<[u32; 8]> {
    journal.starts_with(JOURNAL_PREFIX).then_some(IMAGE_ID)
}

/// Verify against an explicit image (a trusted jet). Same checks as [`verify`].
pub fn verify_image(receipt: &[u8], journal: &[u8], image: [u32; 8]) -> bool {
    use bincode::Options;
    use risc0_zkvm::{InnerReceipt, Receipt};
    if image == [0; 8] || !journal.starts_with(JOURNAL_PREFIX) || receipt.len() > profile::MAX_RECEIPT_BYTES || journal.len() > profile::MAX_JOURNAL_BYTES {
        return false;
    }
    if receipt.get(..4) != Some(&[1, 0, 0, 0]) {
        return false;
    }
    let Ok(receipt) = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(profile::MAX_RECEIPT_BYTES as u64)
        .reject_trailing_bytes()
        .deserialize::<Receipt>(receipt)
    else {
        return false;
    };
    let InnerReceipt::Succinct(succinct) = &receipt.inner else { return false };
    receipt.journal.bytes == journal
        && profile::check_succinct_shape(succinct)
        && receipt.verify_with_context(&profile::context(profile::RECURSION_ROOT), image).is_ok()
}

/// # Safety
/// `image` points at 32 bytes (eight little-endian u32 words), the others at their lengths.
#[no_mangle]
pub unsafe extern "C" fn chronolog_zk_verify_image(receipt: *const u8, receipt_len: usize, journal: *const u8, journal_len: usize, image: *const u8) -> u32 {
    if receipt.is_null() || journal.is_null() || image.is_null() || receipt_len > profile::MAX_RECEIPT_BYTES || journal_len > profile::MAX_JOURNAL_BYTES {
        return 0;
    }
    let bytes = std::slice::from_raw_parts(image, 32);
    let mut words = [0u32; 8];
    for (i, w) in words.iter_mut().enumerate() {
        *w = u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap());
    }
    u32::from(verify_image(std::slice::from_raw_parts(receipt, receipt_len), std::slice::from_raw_parts(journal, journal_len), words))
}

/// Parse a digest in RISC Zero's hex form (32 bytes, words little-endian).
pub fn image_from_hex(hex: &str) -> Option<[u32; 8]> {
    if hex.len() != 64 {
        return None;
    }
    let mut words = [0u32; 8];
    for (i, w) in words.iter_mut().enumerate() {
        let mut b = [0u8; 4];
        for (j, byte) in b.iter_mut().enumerate() {
            let at = (i * 4 + j) * 2;
            *byte = u8::from_str_radix(hex.get(at..at + 2)?, 16).ok()?;
        }
        *w = u32::from_le_bytes(b);
    }
    Some(words)
}
