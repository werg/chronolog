//! Portable verifier: the image ID is compiled in, never supplied by an observation publisher.
use bincode::Options;
use risc0_zkvm::{InnerReceipt, Receipt};
include!("image-id.rs");
const MAX_RECEIPT: usize = 32 * 1024 * 1024;
const MAX_JOURNAL: usize = 32 * 1024;

pub fn verify(receipt: &[u8], journal: &[u8]) -> bool {
    if IMAGE_ID == [0;8] || receipt.len() > MAX_RECEIPT || journal.len() > MAX_JOURNAL { return false; }
    let Ok(receipt) = bincode::DefaultOptions::new().with_fixint_encoding().with_limit(MAX_RECEIPT as u64)
        .reject_trailing_bytes().deserialize::<Receipt>(receipt) else { return false; };
    matches!(receipt.inner, InnerReceipt::Composite(_)) && receipt.journal.bytes == journal && receipt.verify(IMAGE_ID).is_ok()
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
    fn dev_receipts_never_authorize_even_with_an_authentic_claim() {
        let bytes = std::fs::read("../fixtures/receipt.bin").expect("generate the actual proof fixture first");
        let receipt: risc0_zkvm::Receipt = bincode::deserialize(&bytes).unwrap();
        let fake = risc0_zkvm::Receipt::new(
            risc0_zkvm::InnerReceipt::Fake(risc0_zkvm::FakeReceipt::new(receipt.claim().unwrap())),
            receipt.journal.bytes.clone(),
        );
        assert!(!super::verify(&bincode::serialize(&fake).unwrap(), &receipt.journal.bytes));
    }
    #[test]
    fn invalid_bytes_fail_closed() { assert!(!super::verify(&[0;32], b"{}")); }
}
