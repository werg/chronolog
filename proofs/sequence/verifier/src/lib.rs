//! The one pinned receipt verifier: every Chronolog guest image is compiled in and selected by the
//! journal's format, never supplied by a publisher. It accepts the sequence guests, the page-fact
//! guests (proofs/sequence/page) and the WASI process reference guest (proofs/wasi), plus a WASI
//! jet image the caller names after checking its build record (`chronolog_zk_verify_image`).
include!("image-id.rs");
#[path = "../../../common/verifier.rs"] mod implementation;
pub use implementation::*;
#[path = "../../../common/profile.rs"] mod profile;
/// The WASI process reference image (tools/build-wasi-process-proof.mjs).
mod wasi { include!("../../../wasi/verifier/src/image-id.rs"); }

const WASI_JOURNAL_PREFIX: &[u8] = b"{\"format\":\"chronolog-wasi-process-run/v2\",";

fn expected_image(journal: &[u8]) -> Option<[u32;8]> {
    if journal.starts_with(b"{\"format\":\"chronolog-sequence-auth/v1\",") { Some(AUTH_IMAGE_ID) }
    else if journal.starts_with(b"{\"format\":\"chronolog-sequence-projection/v1\",") { Some(IMAGE_ID) }
    else if journal.starts_with(b"{\"format\":\"chronolog-sequence-external-auth/v1\",") { Some(EXTERNAL_AUTH_IMAGE_ID) }
    // Page-fact guests (proofs/sequence/page): v3 `SignedFact`s in authored order
    else if journal.starts_with(b"{\"format\":\"chronolog-page-auth/v2\",") { Some(PAGE_AUTH_IMAGE_ID) }
    else if journal.starts_with(b"{\"format\":\"chronolog-page-projection/v2\",") { Some(PAGE_IMAGE_ID) }
    // WASI process runs (proofs/wasi): the reference interpreter image
    else if journal.starts_with(WASI_JOURNAL_PREFIX) { Some(wasi::IMAGE_ID) }
    else { None }
}

/// Verify a WASI process journal against an explicit image (a jet the caller trusts after checking
/// its build record). Only WASI process journals: every other format has exactly one pinned image.
pub fn verify_image(receipt: &[u8], journal: &[u8], image: [u32; 8]) -> bool {
    use bincode::Options;
    use risc0_zkvm::{InnerReceipt, Receipt};
    if image == [0; 8] || !journal.starts_with(WASI_JOURNAL_PREFIX) || receipt.len() > profile::MAX_RECEIPT_BYTES || journal.len() > profile::MAX_JOURNAL_BYTES {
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

#[cfg(test)]
mod unified_tests {
    #[test]
    fn explicit_images_verify_only_wasi_process_journals() {
        assert!(!super::verify_image(&[1, 0, 0, 0], b"{\"format\":\"chronolog-page-auth/v2\",}", super::PAGE_AUTH_IMAGE_ID));
        assert!(!super::verify_image(&[1, 0, 0, 0], b"{\"format\":\"chronolog-wasi-process-run/v2\",}", [0; 8]));
        assert_eq!(super::expected_image(b"{\"format\":\"chronolog-wasi-process-run/v2\",}"), Some(super::wasi::IMAGE_ID));
    }
}
