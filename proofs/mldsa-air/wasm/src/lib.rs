//! Zero-import `wasm32` verifier for ML-DSA-65 batch proofs (`chronolog-mldsa-air`).
//!
//! The host allocates with `alloc(len)`, writes the proof envelope and the 64-byte statement
//! digest `D` it expects, and calls `verify(proof, proof_len, digest)`:
//!
//! - `> 0`: the proof verifies; the value is its parameter-set id (the proof's mode, e.g. 1 for
//!   the hiding default, 3/4 for the public-data opt-in);
//! - `0`: the proof does not verify for `D`;
//! - `-1`: not an envelope, or an unaccepted parameter set, shape kind or batch size;
//! - `-2`: no pinned verifying key for that parameter set, shape and size.
//!
//! `verified_count()` returns the batch size of the last verified proof, `verified_shape()` its
//! shape kind (0: distinct keys, 1: one key). A malformed proof that
//! trips an assertion inside the verifier traps (`panic = "abort"`): hosts treat a trap as `0`.

use chronolog_mldsa_air::prover;

static mut LAST_N: u32 = 0;
static mut LAST_SHAPE: u32 = 0;

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len);
    let p = v.as_mut_ptr();
    core::mem::forget(v);
    p
}

#[no_mangle]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    drop(Vec::from_raw_parts(ptr, 0, len));
}

#[no_mangle]
pub unsafe extern "C" fn verify(proof: *const u8, proof_len: usize, digest: *const u8) -> i32 {
    let bytes = core::slice::from_raw_parts(proof, proof_len);
    let digest: &[u8; 64] = &*(digest as *const [u8; 64]);
    match prover::verify_pinned(bytes, digest) {
        Ok(v) => {
            LAST_N = v.n as u32;
            LAST_SHAPE = v.shape.kind() as u32;
            v.params.id as i32
        }
        Err(prover::VerifyError::Header(_)) => -1,
        Err(prover::VerifyError::NoKey) => -2,
        Err(prover::VerifyError::Invalid(_)) => 0,
    }
}

#[no_mangle]
pub extern "C" fn verified_count() -> u32 {
    unsafe { LAST_N }
}

#[no_mangle]
pub extern "C" fn verified_shape() -> u32 {
    unsafe { LAST_SHAPE }
}
