//! Chronolog's one receipt checker, for proofs whose journal is the name of a run (docs/RUN_STATEMENT.md). Built for wasm32 it is
//! `receipt-verifier.wasm` (tools/build-receipt-verifier.mjs), and the `zk` command links it.
//!
//! The reference image is compiled in: it proves any module, binding the module identity it
//! hashes in-guest. A jet image proves one module and is accepted only when the caller names
//! it (`chronolog_zk_verify_image`), after checking its jet build record (docs/WASI_PROCESS_PROOFS.md):
//! this library never trusts an image a publisher selects.
use bincode::Options;
use risc0_zkvm::{InnerReceipt, Receipt};

include!("image-id.rs");
mod profile;
use profile::{MAX_JOURNAL_BYTES, MAX_RECEIPT_BYTES};

/// The reference image, as a journal names it.
pub fn reference() -> [u8; 32] {
    let bytes: Vec<u8> = IMAGE_ID.iter().flat_map(|w| w.to_le_bytes()).collect();
    bytes.try_into().unwrap()
}

/// Verify against the reference image.
pub fn verify(receipt: &[u8], journal: &[u8]) -> bool {
    verify_image(receipt, journal, IMAGE_ID)
}

/// Verify against an explicit image (a trusted jet).
pub fn verify_image(receipt: &[u8], journal: &[u8], image: [u32; 8]) -> bool {
    if image == [0; 8] || !chronolog_run_statement::stands_by(journal, &reference()) || receipt.len() > MAX_RECEIPT_BYTES || journal.len() > MAX_JOURNAL_BYTES {
        return false;
    }
    // Pinned bincode fixed-int LE layout: Receipt starts with InnerReceipt, whose Succinct
    // discriminant is 1. Reject other variants before Serde can descend into an
    // attacker-controlled recursive Composite assumption tree.
    if receipt.get(..4) != Some(&[1, 0, 0, 0]) {
        return false;
    }
    let Ok(receipt) = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_RECEIPT_BYTES as u64)
        .reject_trailing_bytes()
        .deserialize::<Receipt>(receipt)
    else {
        return false;
    };
    // The public format is a single resolved STARK, so nested composites, Groth16 and fake receipts
    // cannot enter through an assumption receipt. Receipt verification additionally pins the image,
    // Halted(0), the exact journal and empty assumptions, also when the supplied claim is pruned.
    let InnerReceipt::Succinct(succinct) = &receipt.inner else { return false };
    receipt.journal.bytes == journal
        && profile::check_succinct_shape(succinct)
        && receipt.verify_with_context(&profile::context(), image).is_ok()
}

/// wasm32 ABI: allocate the buffers, write receipt and exact journal, call verify, then free.
#[no_mangle]
pub extern "C" fn chronolog_zk_alloc(len: usize) -> *mut u8 {
    if len == 0 || len > MAX_RECEIPT_BYTES {
        return std::ptr::null_mut();
    }
    Box::into_raw(vec![0u8; len].into_boxed_slice()) as *mut u8
}

/// # Safety
/// The pointer must be an unfreed allocation returned by chronolog_zk_alloc with this length.
#[no_mangle]
pub unsafe extern "C" fn chronolog_zk_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len != 0 {
        drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)));
    }
}

/// # Safety
/// Both ranges must designate live allocations in this module's linear memory.
#[no_mangle]
pub unsafe extern "C" fn chronolog_zk_verify(receipt: *const u8, receipt_len: usize, journal: *const u8, journal_len: usize) -> u32 {
    if receipt.is_null() || journal.is_null() || receipt_len > MAX_RECEIPT_BYTES || journal_len > MAX_JOURNAL_BYTES {
        return 0;
    }
    u32::from(verify(std::slice::from_raw_parts(receipt, receipt_len), std::slice::from_raw_parts(journal, journal_len)))
}

/// # Safety
/// `image` points at 32 bytes (eight little-endian u32 words), the others at their lengths.
#[no_mangle]
pub unsafe extern "C" fn chronolog_zk_verify_image(receipt: *const u8, receipt_len: usize, journal: *const u8, journal_len: usize, image: *const u8) -> u32 {
    if receipt.is_null() || journal.is_null() || image.is_null() || receipt_len > MAX_RECEIPT_BYTES || journal_len > MAX_JOURNAL_BYTES {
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

#[cfg(test)]
mod tests {
    use super::{verify, verify_image, IMAGE_ID};

    /// A run proved on a jet: genuine, whatever becomes of the reference image.
    const RECEIPT: &[u8] = include_bytes!("../../fixtures/proofs/notes-jet/receipt.bin");
    const JOURNAL: &[u8] = include_bytes!("../../fixtures/proofs/notes-jet/journal.bin");
    fn jet() -> [u32; 8] {
        let proof: serde_json::Value = serde_json::from_slice(include_bytes!("../../fixtures/proofs/notes-jet/proof.json")).unwrap();
        super::image_from_hex(proof["image"].as_str().unwrap()).unwrap()
    }

    #[test]
    fn a_receipt_holds_for_its_image_and_its_exact_bytes() {
        assert!(verify_image(RECEIPT, JOURNAL, jet()));
        assert!(!verify(RECEIPT, JOURNAL));
        assert!(!verify_image(RECEIPT, JOURNAL, [0; 8]));
        for at in [4, RECEIPT.len() / 2, RECEIPT.len() - 1] {
            let mut changed = RECEIPT.to_vec();
            changed[at] ^= 1;
            assert!(!verify_image(&changed, JOURNAL, jet()), "byte {at}");
        }
        let mut journal = JOURNAL.to_vec();
        *journal.last_mut().unwrap() ^= 1;
        assert!(!verify_image(RECEIPT, &journal, jet()));
        assert!(!verify_image(&[RECEIPT, &[0]].concat(), JOURNAL, jet()));
        assert!(!verify_image(&RECEIPT[..RECEIPT.len() - 1], JOURNAL, jet()));
    }

    #[test]
    fn a_dev_receipt_never_counts_even_with_the_image_and_journal() {
        let claim = risc0_zkvm::ReceiptClaim::ok(IMAGE_ID, JOURNAL.to_vec());
        let fake = risc0_zkvm::Receipt::new(risc0_zkvm::InnerReceipt::Fake(risc0_zkvm::FakeReceipt::new(claim)), JOURNAL.to_vec());
        assert!(!verify(&bincode::serialize(&fake).unwrap(), JOURNAL));
    }

    /// The journal of a run that took other proofs names the image by which it did. No receipt is needed to refuse another one.
    #[test]
    fn a_run_that_took_proofs_by_another_image_is_refused() {
        let by = |image: [u8; 32]| chronolog_run_statement::journal(&[7; 32], &image);
        assert!(chronolog_run_statement::stands_by(&by(super::reference()), &super::reference()));
        for journal in [by([1; 32]), vec![7; 31], vec![7; 33], b"{\"format\":\"chronolog-wasi-process-run/v3\"}".to_vec()] {
            assert!(!chronolog_run_statement::stands_by(&journal, &super::reference()));
            assert!(!verify(RECEIPT, &journal));
        }
    }

    #[test]
    fn a_recursive_composite_is_refused_before_it_is_read() {
        let mut bytes = 0u32.to_le_bytes().to_vec();
        for _ in 0..10_000 {
            bytes.extend(0u64.to_le_bytes()); // no execution segments
            bytes.extend(1u64.to_le_bytes()); // one assumption receipt
            bytes.extend(0u32.to_le_bytes()); // another composite
        }
        assert!(bytes.len() < super::MAX_RECEIPT_BYTES);
        assert!(!verify(&bytes, JOURNAL));
    }
}
