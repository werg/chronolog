//! Standard proof verifiers of the sovereign proof-verifier registry (docs/SOVEREIGN_DOMAINS.md §4,
//! docs/VERIFIABLE_SHARING.md Tier A). This crate builds `chronolog/attest/quorum`: a statement is
//! attested when at least `k` distinct eligible keys signed it. Built by
//! `tools/build-attest-quorum-wasm.mjs`; driven by `packages/materializer/src/attest-quorum.ts`.
//!
//! The caller derives `eligible` from the log's authority at the statement's cut (the holders of the
//! observed domain's key group) and `k` from the log's own declaration; this program decides only
//! whether the attestations meet them. Every attestation must be valid: one bad signature, an
//! ineligible or repeated signer refuses the whole set.
//!
//! ABI: `input(len) -> ptr` reserves `len` bytes for the request (`AttestationRequest`, CBOR);
//! `run() -> 0 | 1`; `output_ptr()` / `output_len()` then hold the result (`AttestationResult`, JSON)
//! or the refusal code.
#![allow(clippy::missing_safety_doc)]

use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

/// The domain prefix of an attested message: a key signs `ATTEST_DOMAIN ‖ statement`.
pub const ATTEST_DOMAIN: &[u8] = b"chronolog/attest/v1";
/// The FIPS 204 context string (Chronolog's one ML-DSA-65 context).
pub const SIGNATURE_CONTEXT: &[u8] = b"chronolog/ML-DSA-65/v1";
const KEY_BYTES: usize = 1952;
const SIGNATURE_BYTES: usize = 3309;
const MAX_STATEMENT_BYTES: usize = 1 << 20;
const MAX_ELIGIBLE: usize = 4096;
const MAX_ATTESTATIONS: usize = 256;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attestation {
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationRequest {
    #[serde(with = "serde_bytes")]
    pub statement: Vec<u8>,
    pub k: u32,
    pub eligible: Vec<serde_bytes::ByteBuf>,
    pub attestations: Vec<Attestation>,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct AttestationResult {
    pub format: &'static str,
    /// SHA-256 of the statement, hex.
    pub statement: String,
    pub k: u32,
    /// SHA-256 of each signer's key, hex, ascending.
    pub signers: Vec<String>,
}

fn need(ok: bool, code: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(code.to_string()) }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn attest_quorum(r: &AttestationRequest) -> Result<AttestationResult, String> {
    need(r.statement.len() <= MAX_STATEMENT_BYTES, "statement_limit")?;
    need(r.k >= 1 && r.k as usize <= MAX_ATTESTATIONS, "k_invalid")?;
    need(r.eligible.len() <= MAX_ELIGIBLE && r.attestations.len() <= MAX_ATTESTATIONS, "attestation_limit")?;
    let eligible: BTreeSet<&[u8]> = r.eligible.iter().map(|k| k.as_slice()).collect();
    need(eligible.len() == r.eligible.len() && eligible.iter().all(|k| k.len() == KEY_BYTES), "eligible_invalid")?;
    let mut message = ATTEST_DOMAIN.to_vec();
    message.extend_from_slice(&r.statement);
    let mut signers = BTreeSet::new();
    for a in &r.attestations {
        need(a.key.len() == KEY_BYTES && a.signature.len() == SIGNATURE_BYTES, "attestation_encoding")?;
        need(eligible.contains(a.key.as_slice()), "ineligible_signer")?;
        need(signers.insert(hex(&Sha256::digest(&a.key))), "duplicate_signer")?;
        let key = VerifyingKey::<MlDsa65>::decode(&EncodedVerifyingKey::<MlDsa65>::try_from(a.key.as_slice()).map_err(|_| "attestation_encoding")?);
        let sig = Signature::<MlDsa65>::try_from(a.signature.as_slice()).map_err(|_| "attestation_encoding")?;
        need(key.verify_with_context(&message, SIGNATURE_CONTEXT, &sig), "invalid_signature")?;
    }
    need(signers.len() >= r.k as usize, "quorum_not_met")?;
    Ok(AttestationResult { format: "chronolog-attest-quorum/v1", statement: hex(&Sha256::digest(&r.statement)), k: r.k, signers: signers.into_iter().collect() })
}

pub fn evaluate(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let r: AttestationRequest = serde_cbor::from_slice(bytes).map_err(|_| "request_encoding".to_string())?;
    let result = attest_quorum(&r)?;
    // Hand-written JSON: four fields of hex and an integer
    let signers: Vec<String> = result.signers.iter().map(|s| format!("\"{s}\"")).collect();
    Ok(format!("{{\"format\":\"{}\",\"statement\":\"{}\",\"k\":{},\"signers\":[{}]}}", result.format, result.statement, result.k, signers.join(",")).into_bytes())
}

static mut INPUT: Vec<u8> = Vec::new();
static mut OUTPUT: Vec<u8> = Vec::new();

#[no_mangle]
pub unsafe extern "C" fn input(len: u32) -> *mut u8 {
    let input = &mut *core::ptr::addr_of_mut!(INPUT);
    *input = vec![0; len as usize];
    *core::ptr::addr_of_mut!(OUTPUT) = Vec::new();
    input.as_mut_ptr()
}

#[no_mangle]
pub unsafe extern "C" fn run() -> u32 {
    let input = core::mem::take(&mut *core::ptr::addr_of_mut!(INPUT));
    let (status, out) = match evaluate(&input) {
        Ok(result) => (0, result),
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
