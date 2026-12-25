//! Chronolog's import-free `wasm32` STARK receipt verifier for SP1 Hypercube `v6.10.0` (`RV64IM`).
//!
//! Exports the exact 4-function ABI expected by `packages/materializer/src/receipt-runtime.ts`:
//! `chronolog_zk_alloc`, `chronolog_zk_free`, `chronolog_zk_verify`, `chronolog_zk_verify_image`.
//!
//! Hardening:
//! - Zero host imports (`getrandom/custom` returns `UNSUPPORTED`).
//! - Pre-deserialization discriminant check (`[1, 0, 0, 0]` = `SP1Proof::Compressed` only; rejects
//!   `Core`, `Plonk`, and `Groth16` before Serde runs).
//! - Bounded `bincode::DefaultOptions::new().with_fixint_encoding().with_limit(...).reject_trailing_bytes()`.
//! - Enforces `chronolog-wasi-process-run/v3` journal format prefix and non-zero 32-byte `vk` hash.

use bincode::Options;
use sp1_primitives::SP1Field;
use sp1_verifier::compressed::SP1CompressedVerifier;
use sp1_verifier::SP1Proof;

fn no_rng(_buf: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}
getrandom::register_custom_getrandom!(no_rng);

pub const MAX_RECEIPT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_JOURNAL_BYTES: usize = 32 * 1024;
const JOURNAL_PREFIX: &[u8] = b"{\"format\":\"chronolog-wasi-process-run/v3\",";

/// Verify a compressed SP1 Hypercube `v6.10.0` STARK receipt against an explicit 32-byte
/// KoalaBear verifying key hash (`bincode::serialize(&vk.hash_koalabear())`) and exact journal.
pub fn verify_image(receipt: &[u8], journal: &[u8], image: &[u8; 32]) -> bool {
    if *image == [0u8; 32]
        || !journal.starts_with(JOURNAL_PREFIX)
        || receipt.is_empty()
        || receipt.len() > MAX_RECEIPT_BYTES
        || journal.len() > MAX_JOURNAL_BYTES
    {
        return false;
    }
    // `SP1Proof::Compressed` is variant 1 in bincode fixed-int LE. Reject Core/Plonk/Groth16
    // before Serde can allocate arbitrary shard vectors.
    if receipt.get(..4) != Some(&[1, 0, 0, 0]) {
        return false;
    }
    let opts = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_RECEIPT_BYTES as u64)
        .reject_trailing_bytes();
    let Ok(SP1Proof::Compressed(proof)) = opts.deserialize::<SP1Proof>(receipt) else {
        return false;
    };
    let Ok(vkey_hash) = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(32)
        .reject_trailing_bytes()
        .deserialize::<[SP1Field; 8]>(image)
    else {
        return false;
    };
    SP1CompressedVerifier::new()
        .verify_compressed_with_public_values(&proof, journal, &vkey_hash)
        .is_ok()
}

#[no_mangle]
pub extern "C" fn chronolog_zk_alloc(len: usize) -> *mut u8 {
    if len == 0 || len > MAX_RECEIPT_BYTES {
        return core::ptr::null_mut();
    }
    Box::into_raw(vec![0u8; len].into_boxed_slice()) as *mut u8
}

/// # Safety
/// `ptr` must be an unfreed allocation returned by `chronolog_zk_alloc` with `len`.
#[no_mangle]
pub unsafe extern "C" fn chronolog_zk_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len != 0 {
        drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(ptr, len)));
    }
}

/// Mode B SP1 proofs always bind an explicit 32-byte verifying key hash via `chronolog_zk_verify_image`.
/// # Safety
/// Matches the 4-function `receipt-runtime.ts` ABI.
#[no_mangle]
pub unsafe extern "C" fn chronolog_zk_verify(_receipt: *const u8, _receipt_len: usize, _journal: *const u8, _journal_len: usize) -> u32 {
    0
}

/// # Safety
/// `image` points to 32 bytes (`vk.hash_koalabear()` LE); `receipt` and `journal` point to valid buffers.
#[no_mangle]
pub unsafe extern "C" fn chronolog_zk_verify_image(
    receipt: *const u8,
    receipt_len: usize,
    journal: *const u8,
    journal_len: usize,
    image: *const u8,
) -> u32 {
    if receipt.is_null()
        || journal.is_null()
        || image.is_null()
        || receipt_len > MAX_RECEIPT_BYTES
        || journal_len > MAX_JOURNAL_BYTES
    {
        return 0;
    }
    let img_bytes: [u8; 32] = core::slice::from_raw_parts(image, 32).try_into().unwrap();
    let receipt_bytes = core::slice::from_raw_parts(receipt, receipt_len);
    let journal_bytes = core::slice::from_raw_parts(journal, journal_len);
    u32::from(verify_image(receipt_bytes, journal_bytes, &img_bytes))
}
