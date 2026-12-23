//! Portable verifier: the image ID is compiled in, never supplied by an observation publisher.
use bincode::Options;
use risc0_zkvm::{InnerReceipt, Receipt};
#[path = "profile.rs"] mod profile;

const MAX_RECEIPT: usize = profile::MAX_RECEIPT_BYTES;
const MAX_JOURNAL: usize = profile::MAX_JOURNAL_BYTES;

pub fn verify(receipt: &[u8], journal: &[u8]) -> bool {
    let Some(image) = crate::expected_image(journal) else { return false; };
    if image == [0;8] || receipt.len() > MAX_RECEIPT || journal.len() > MAX_JOURNAL { return false; }
    // Pinned bincode fixed-int LE layout: Receipt starts with InnerReceipt, whose
    // Succinct discriminant is 1. Reject other variants before Serde can descend
    // into an attacker-controlled recursive Composite assumption tree.
    if receipt.get(..4) != Some(&[1, 0, 0, 0]) { return false; }
    let Ok(receipt) = bincode::DefaultOptions::new().with_fixint_encoding().with_limit(MAX_RECEIPT as u64)
        .reject_trailing_bytes().deserialize::<Receipt>(receipt) else { return false; };
    let InnerReceipt::Succinct(succinct) = &receipt.inner else { return false; };
    // The public format contains a single resolved STARK, so nested composites,
    // Groth16 and fake receipts cannot enter through an assumption receipt.
    // Receipt::verify additionally pins the image, Halted(0), exact journal and
    // empty assumptions, including when the supplied claim is pruned.
    receipt.journal.bytes == journal
        && profile::check_succinct_shape(succinct)
        && receipt.verify_with_context(&profile::context(profile::RECURSION_ROOT), image).is_ok()
}

/// wasm32 ABI: allocate two buffers, write receipt and exact journal, call verify, then free.
#[no_mangle]
pub extern "C" fn chronolog_zk_alloc(len: usize) -> *mut u8 {
    if len == 0 || len > MAX_RECEIPT { return std::ptr::null_mut(); }
    Box::into_raw(vec![0u8;len].into_boxed_slice()) as *mut u8
}
/// # Safety
/// The pointer must be an unfreed allocation returned by chronolog_zk_alloc with this length.
#[no_mangle]
pub unsafe extern "C" fn chronolog_zk_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len != 0 { drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len))); }
}
/// # Safety
/// Both ranges must designate live allocations in this module's linear memory.
#[no_mangle]
pub unsafe extern "C" fn chronolog_zk_verify(receipt: *const u8, receipt_len: usize, journal: *const u8, journal_len: usize) -> u32 {
    if receipt.is_null() || journal.is_null() || receipt_len > MAX_RECEIPT || journal_len > MAX_JOURNAL { return 0; }
    u32::from(verify(std::slice::from_raw_parts(receipt, receipt_len), std::slice::from_raw_parts(journal, journal_len)))
}

#[cfg(test)]
mod tests {
    #[test]
    fn dev_receipts_never_authorize_even_with_the_current_image_and_journal() {
        let journal = br#"{"format":"chronolog-wasi-process-run/v2","valid":true}"#.to_vec();
        let image = crate::expected_image(&journal).expect("every verifier knows this format");
        let claim = risc0_zkvm::ReceiptClaim::ok(image, journal.clone());
        let fake = risc0_zkvm::Receipt::new(
            risc0_zkvm::InnerReceipt::Fake(risc0_zkvm::FakeReceipt::new(claim)),
            journal.clone(),
        );
        assert!(!super::verify(&bincode::serialize(&fake).unwrap(), &journal));
    }
    #[test]
    fn invalid_bytes_fail_closed() { assert!(!super::verify(&[0;32], b"{}")); }
    #[test]
    fn recursive_composite_prefix_is_rejected_before_deserialization() {
        let mut bytes = 0u32.to_le_bytes().to_vec();
        for _ in 0..10_000 {
            bytes.extend(0u64.to_le_bytes()); // no execution segments
            bytes.extend(1u64.to_le_bytes()); // one assumption receipt
            bytes.extend(0u32.to_le_bytes()); // another composite
        }
        assert!(bytes.len() < super::MAX_RECEIPT);
        assert!(!super::verify(&bytes, b"{}"));
    }
}
