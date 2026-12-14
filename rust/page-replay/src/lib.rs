//! The replay form of the page-fact sequence statement (docs/VERIFIABLE_SHARING.md, Tier R): the
//! page core's `replay_projection` as a zero-import `wasm32` module, so a receiver evaluates a
//! `page-sequence` program over the signed facts itself. The journal is the one the projection
//! guest would commit. Built by `tools/build-page-replay-wasm.mjs`; driven by
//! `packages/materializer/src/page-sequence-replay.ts`.
//!
//! ABI: `input(len) -> ptr` reserves `len` bytes for the witness (`PageWitness`, CBOR, mode
//! `replay`); `run() -> 0 | 1` evaluates it; `output_ptr()` and `output_len()` then hold the journal
//! (0) or the refusal code (1). One run at a time; each `input` drops the previous run's buffers.
#![allow(clippy::missing_safety_doc)]

use chronolog_sequence_page_core::{replay_projection, PageWitness};

static mut INPUT: Vec<u8> = Vec::new();
static mut OUTPUT: Vec<u8> = Vec::new();

#[no_mangle]
pub unsafe extern "C" fn input(len: u32) -> *mut u8 {
    let input = &mut *core::ptr::addr_of_mut!(INPUT);
    *input = vec![0; len as usize];
    *core::ptr::addr_of_mut!(OUTPUT) = Vec::new();
    input.as_mut_ptr()
}

pub fn evaluate(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let w: PageWitness = serde_cbor::from_slice(bytes).map_err(|_| "witness_encoding".to_string())?;
    replay_projection(&w)
}

#[no_mangle]
pub unsafe extern "C" fn run() -> u32 {
    let input = core::mem::take(&mut *core::ptr::addr_of_mut!(INPUT));
    let (status, out) = match evaluate(&input) {
        Ok(journal) => (0, journal),
        Err(code) => (1, code.into_bytes()),
    };
    *core::ptr::addr_of_mut!(OUTPUT) = out;
    status
}

#[no_mangle]
pub unsafe extern "C" fn output_ptr() -> *const u8 {
    (*core::ptr::addr_of!(OUTPUT)).as_ptr()
}

#[no_mangle]
pub unsafe extern "C" fn output_len() -> u32 {
    (*core::ptr::addr_of!(OUTPUT)).len() as u32
}
