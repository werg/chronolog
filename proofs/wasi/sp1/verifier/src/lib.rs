//! Chronolog's import-free `wasm32` STARK receipt verifier for SP1 Hypercube `v6.10.0` (`RV64IM`).
//!
//! Exports the exact 4-function ABI expected by `packages/materializer/src/receipt-runtime.ts`:
//! `chronolog_zk_alloc`, `chronolog_zk_free`, `chronolog_zk_verify`, `chronolog_zk_verify_image`.
//!
//! Hardening:
//! - Zero host imports (`getrandom/custom` returns `UNSUPPORTED`).
//! - Accepts raw `SP1Proof::Compressed` (`[1, 0, 0, 0]...`) OR deterministic `CGZ1` raw-deflate
//!   compressed receipts (`b"CGZ1" || u32_le(uncompressed_len) || rfc1951_deflate`) with exact
//!   length + zero-trailing-bytes enforcement before deserializing (`~1.21 MiB -> ~803 KiB`).
//! - Pre-deserialization discriminant check (`[1, 0, 0, 0]` = `SP1Proof::Compressed` only; rejects
//!   `Core`, `Plonk`, and `Groth16` before Serde runs).
//! - Bounded `bincode::DefaultOptions::new().with_fixint_encoding().with_limit(...).reject_trailing_bytes()`.
//! - Takes only the journals of Chronolog's guests: a run's 32-byte name, or a batch, chain, quantum step or
//!   compilation by how it begins; and only a 32-byte `vk` hash that isn't zero.

use bincode::Options;
use miniz_oxide::inflate::core::{decompress, inflate_flags, DecompressorOxide};
use miniz_oxide::inflate::TINFLStatus;
use sp1_primitives::SP1Field;
use sp1_verifier::compressed::SP1CompressedVerifier;
use sp1_verifier::SP1Proof;

fn no_rng(_buf: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}
getrandom::register_custom_getrandom!(no_rng);

pub const MAX_RECEIPT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_JOURNAL_BYTES: usize = 32 * 1024;
pub const COMPRESSED_RECEIPT_MAGIC: &[u8; 4] = b"CGZ1";
const BATCH_JOURNAL_PREFIX: &[u8] = b"{\"format\":\"chronolog-wasi-process-batch/v1\",";
const QUANTUM_STEP_PREFIX: &[u8] = b"{\"format\":\"chronolog-wasi-quantum-step/v1\",";
const COMPILE_FORMAT_MARKER: &[u8] = b",\"format\":\"chronolog-wasi-sp1-compile/v1\",";
const CHAIN_FORMAT_MARKER: &[u8] = b",\"format\":\"chronolog-wasi-process-chain/v1\",";

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// A run's journal is its name (`rust/core/run-statement`); of the others the beginning says what they are.
fn allowed_journal(journal: &[u8]) -> bool {
    journal.len() == 32
        || journal.starts_with(BATCH_JOURNAL_PREFIX)
        || journal.starts_with(QUANTUM_STEP_PREFIX)
        || (journal.starts_with(b"{\"baseHost\":\"sha256:") && contains_subslice(journal, COMPILE_FORMAT_MARKER))
        || (journal.starts_with(b"{\"endCheckpointRoot\":\"") && contains_subslice(journal, CHAIN_FORMAT_MARKER))
}

fn adler32(bytes: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for chunk in bytes.chunks(5552) {
        for &b in chunk {
            s1 += b as u32;
            s2 += s1;
        }
        s1 %= MOD;
        s2 %= MOD;
    }
    (s2 << 16) | s1
}

/// Inflate a `CGZ1 || u32_le(uncompressed_len) || raw_deflate || u32_le(adler32)` receipt strictly:
/// fails on out-of-bounds declared size, zip bombs, truncated streams, length mismatch,
/// Adler-32 checksum mismatch, or any trailing bytes after the RFC 1951 deflate stream.
pub fn inflate_cgz1(receipt: &[u8]) -> Option<Vec<u8>> {
    if receipt.len() <= 12 || &receipt[..4] != COMPRESSED_RECEIPT_MAGIC {
        return None;
    }
    let declared_len = u32::from_le_bytes(receipt[4..8].try_into().ok()?) as usize;
    if !(4..=MAX_RECEIPT_BYTES).contains(&declared_len) {
        return None;
    }
    let expected_adler = u32::from_le_bytes(receipt[receipt.len() - 4..].try_into().ok()?);
    let payload = &receipt[8..receipt.len() - 4];
    let mut out = vec![0u8; declared_len];
    let mut decomp = DecompressorOxide::new();
    let (status, consumed, written) = decompress(
        &mut decomp,
        payload,
        &mut out,
        0,
        inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
    );
    if status != TINFLStatus::Done
        || consumed != payload.len()
        || written != declared_len
        || adler32(&out) != expected_adler
    {
        return None;
    }
    Some(out)
}

/// Verify a compressed SP1 Hypercube `v6.10.0` STARK receipt (raw or `CGZ1`-deflated) against an
/// explicit 32-byte KoalaBear verifying key hash (`bincode::serialize(&vk.hash_koalabear())`)
/// and exact journal.
pub fn verify_image(receipt: &[u8], journal: &[u8], image: &[u8; 32]) -> bool {
    if *image == [0u8; 32]
        || !allowed_journal(journal)
        || receipt.is_empty()
        || receipt.len() > MAX_RECEIPT_BYTES
        || journal.len() > MAX_JOURNAL_BYTES
    {
        return false;
    }
    let owned;
    let raw: &[u8] = if receipt.get(..4) == Some(COMPRESSED_RECEIPT_MAGIC.as_slice()) {
        let Some(inflated) = inflate_cgz1(receipt) else {
            return false;
        };
        owned = inflated;
        &owned
    } else {
        receipt
    };
    // `SP1Proof::Compressed` is variant 1 in bincode fixed-int LE. Reject Core/Plonk/Groth16
    // before Serde can allocate arbitrary shard vectors.
    if raw.get(..4) != Some(&[1, 0, 0, 0]) {
        return false;
    }
    let opts = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_RECEIPT_BYTES as u64)
        .reject_trailing_bytes();
    let Ok(SP1Proof::Compressed(proof)) = opts.deserialize::<SP1Proof>(raw) else {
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

#[cfg(test)]
#[path = "../../aggregator/src/poseidon2.rs"]
mod agg_poseidon2;

#[cfg(test)]
mod tests {
    use super::*;

    fn to_kb_slice<const N: usize>(vals: &[u32; N]) -> [SP1Field; N] {
        core::array::from_fn(|i| bincode::deserialize(&vals[i].to_le_bytes()).unwrap())
    }

    #[test]
    fn aggregator_poseidon2_matches_sp1_primitives_bit_exact() {
        use sp1_primitives::hash_deferred_proof as ref_hash;
        let mut prev_u32 = [0u32; 8];
        let mut prev_kb = to_kb_slice(&[0u32; 8]);
        for step in 0u32..3 {
            let vk_u32: [u32; 8] = core::array::from_fn(|i| 0x0123_4567 + step * 17 + (i as u32) * 999_983);
            let pv_bytes: [u8; 32] = core::array::from_fn(|i| ((step as u8).wrapping_mul(31)).wrapping_add(i as u8 * 7));
            let pv_u32: [u32; 32] = pv_bytes.map(u32::from);
            let vk_kb = to_kb_slice(&vk_u32);
            let pv_kb = to_kb_slice(&pv_u32);
            prev_u32 = agg_poseidon2::hash_deferred_proof(&prev_u32, &vk_u32, &pv_bytes);
            prev_kb = ref_hash(&prev_kb, &vk_kb, &pv_kb);
            let ref_bytes = bincode::serialize(&prev_kb).unwrap();
            let ref_u32: [u32; 8] = core::array::from_fn(|i| u32::from_le_bytes(ref_bytes[i * 4..(i + 1) * 4].try_into().unwrap()));
            assert_eq!(prev_u32, ref_u32, "step {step} Poseidon2 mismatch");
        }
    }

    fn cgz1_compress(raw: &[u8]) -> Vec<u8> {
        let compressed = miniz_oxide::deflate::compress_to_vec(raw, 6);
        let mut out = Vec::with_capacity(12 + compressed.len());
        out.extend_from_slice(COMPRESSED_RECEIPT_MAGIC);
        out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        out.extend_from_slice(&compressed);
        out.extend_from_slice(&adler32(raw).to_le_bytes());
        out
    }

    #[test]
    fn inflate_cgz1_roundtrip_and_refusals() {
        let raw = b"\x01\x00\x00\x00hello world hello world hello world";
        let framed = cgz1_compress(raw);
        assert_eq!(inflate_cgz1(&framed).as_deref(), Some(raw.as_slice()));

        // Trailing garbage byte after deflate stream must be refused.
        let mut trailing = framed.clone();
        trailing.push(0);
        assert!(inflate_cgz1(&trailing).is_none());

        // Truncated deflate stream must be refused.
        assert!(inflate_cgz1(&framed[..framed.len() - 1]).is_none());

        // Wrong declared length (smaller or larger) must be refused.
        let mut lie_small = framed.clone();
        lie_small[4..8].copy_from_slice(&((raw.len() - 1) as u32).to_le_bytes());
        assert!(inflate_cgz1(&lie_small).is_none());

        let mut lie_big = framed.clone();
        lie_big[4..8].copy_from_slice(&((raw.len() + 1) as u32).to_le_bytes());
        assert!(inflate_cgz1(&lie_big).is_none());

        // Declared length exceeding MAX_RECEIPT_BYTES must be refused before allocating.
        let mut bomb = framed.clone();
        bomb[4..8].copy_from_slice(&((MAX_RECEIPT_BYTES + 1) as u32).to_le_bytes());
        assert!(inflate_cgz1(&bomb).is_none());
    }

    #[test]
    fn verifies_real_fixture_raw_and_cgz1_and_refuses_tampered() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/proofs-sp1/notes");
        // The fixture is kept compressed
        let kept = std::fs::read(dir.join("receipt.bin")).expect("notes receipt.bin");
        let raw = inflate_cgz1(&kept).expect("a CGZ1 receipt");
        let journal = std::fs::read(dir.join("journal.bin")).expect("notes journal.bin");
        let vk_vec = std::fs::read(dir.join("vk.bin")).expect("notes vk.bin");
        let vk: [u8; 32] = vk_vec.try_into().unwrap();

        assert!(verify_image(&kept, &journal, &vk));
        assert!(verify_image(&raw, &journal, &vk));

        let cgz = cgz1_compress(&raw);
        assert!(cgz.len() < 900 * 1024, "compressed receipt should be < 900 KiB, got {}", cgz.len());
        assert!(verify_image(&cgz, &journal, &vk));

        // Trailing byte after CGZ1 stream must be rejected.
        let mut cgz_trail = cgz.clone();
        cgz_trail.push(0x42);
        assert!(!verify_image(&cgz_trail, &journal, &vk));

        // Bit flip inside compressed stream must be rejected.
        let mut cgz_bad = cgz.clone();
        cgz_bad[100] ^= 1;
        assert!(!verify_image(&cgz_bad, &journal, &vk));
    }
}
