//! This image proves preimage bindings only. It MUST NOT be accepted as authentication
//! without independently verifying every disclosed ML-DSA signature in the bound table.
pub use chronolog_sequence_core::Witness;
use chronolog_sequence_core::{hash, authentication_preimages, Authentication, Result};
use serde::{Deserialize, Serialize};
#[cfg(test)] use serde_cbor::Value as Cbor;
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use std::collections::BTreeMap;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalAuthentication {
    pub format: String,
    pub authentication: Authentication,
    #[serde(rename = "bindingsRoot")]
    pub bindings_root: String,
}

fn shake(parts: &[&[u8]]) -> String {
    let mut h = Shake256::default();
    for part in parts { h.update(part); }
    let mut out = [0u8; 64];
    h.finalize_xof().read(&mut out);
    hex::encode(out)
}

/// Each row is [operationId, SHAKE256(publicKey,64), mu], sorted by operationId.
/// The complete table is needed by every verifier; no membership paths are necessary.
pub fn statement(w: &Witness) -> Result<(ExternalAuthentication, Vec<[String; 3]>)> {
    // Reuse the pinned canonical operation/source parser and batch commitment.
    // Keep this guest in a separate dependency graph: ordinary image IDs stay stable.
    let (authentication, operations) = authentication_preimages(w)?;
    let mut rows = BTreeMap::new();
    let mut authors: BTreeMap<String, String> = BTreeMap::new();
    for operation in operations {
        // The shared parser has already checked exact shape, canonical CBOR, source,
        // empty signatures, nonce, key length, budgets and operation uniqueness.
        // Repeated authors reuse tr; no lattice expansion or redundant core parsing.
        let tr = if let Some(tr) = authors.get(&operation.author) { tr.clone() } else {
            let public_key = hex::decode(&operation.author).map_err(|_| "author_encoding")?;
            let tr = shake(&[&public_key]);
            authors.insert(operation.author.clone(), tr.clone()); tr
        };
        let tr_bytes = hex::decode(&tr).map_err(|_| "tr_encoding")?;
        let context = b"chronolog/ML-DSA-65/v1";
        let mu = shake(&[&tr_bytes, &[0, context.len() as u8], context, b"chronolog/op/v1\0", &operation.core]);
        rows.insert(operation.id, (tr, mu));
    }
    let rows: Vec<_> = rows.into_iter().map(|(id, (tr, mu))| [id, tr, mu]).collect();
    if rows.iter().map(|r| &r[0]).ne(authentication.coverage.iter()) { return Err("coverage_mismatch".into()); }
    let bindings_root = hash("chronolog/sequence-external-bindings/v1", &serde_json::to_vec(&rows).map_err(|_| "bindings_encoding")?);
    Ok((ExternalAuthentication { format: "chronolog-sequence-external-auth/v1".into(), authentication, bindings_root }, rows))
}

pub fn replay(w: &Witness) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(&statement(w)?.0).map_err(|_| "journal_encoding")?;
    if bytes.len() > 32768 { return Err("journal_limit".into()); }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Witness { serde_json::from_str(include_str!("../../../fixtures/external.json")).unwrap() }
    #[test]
    fn matches_independent_typescript_representatives_and_standard_signatures() {
        let expected: serde_json::Value = serde_json::from_str(include_str!("../../../fixtures/external.expected.json")).unwrap();
        let actual: serde_json::Value = serde_json::from_slice(&replay(&fixture()).unwrap()).unwrap();
        assert_eq!(actual, expected);
    }
    #[test]
    fn preserves_strict_source_core_and_mode_bindings() {
        let mut w = fixture();
        w.mode = "authenticate".into(); assert!(replay(&w).is_err());
        let mut w = fixture();
        w.batches[0].operations[0].signature.push(1); assert!(replay(&w).is_err());
        let mut w = fixture();
        let duplicate = w.batches[0].operations[0].clone();
        w.batches[0].operations.push(duplicate); assert!(replay(&w).is_err());
        let mut w = fixture();
        let mut c: Cbor = serde_cbor::from_slice(&w.batches[0].operations[0].core).unwrap();
        let Cbor::Map(ref mut m) = c else { panic!() };
        m.insert(Cbor::Integer(1), Cbor::Bytes(vec![0;32]));
        w.batches[0].operations[0].core = serde_cbor::to_vec(&c).unwrap();
        assert!(replay(&w).is_err());
    }
}
