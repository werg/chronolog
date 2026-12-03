//! A bounded specialization of the pinned device registry, not a general Chronolog VM.
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_cbor::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

type Result<T> = std::result::Result<T, String>;
const MAX_OPS: usize = 128;
const MAX_CBOR_BYTES: usize = 16 * 1024;
const SIGNING_PUBLIC_KEY_BYTES: usize = 1952;
const SIGNATURE_BYTES: usize = 3309;
const WRAP_PUBLIC_KEY_BYTES: usize = 1216;
const SIGNING_CONTEXT: &[u8] = b"chronolog/ML-DSA-65/v1";
const TEMPLATE: &[u8] = include_bytes!("../../fixtures/template-genesis.cbor");

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedOperation { pub core: Vec<u8>, pub signature: Vec<u8> }
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Witness {
    pub genesis: Vec<u8>,
    pub operations: Vec<SignedOperation>,
    pub target: String,
    #[serde(rename = "publicKey")]
    pub public_key: String,
    #[serde(rename = "wrapKey")]
    pub wrap_key: String,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Statement {
    format: &'static str,
    source: String,
    target: String,
    public_key: String,
    wrap_key: String,
    coverage: Vec<String>,
    valid: bool,
}
fn require(condition: bool, code: &str) -> Result<()> { if condition { Ok(()) } else { Err(code.into()) } }
fn decode(bytes: &[u8]) -> Result<Value> {
    require(bytes.len() <= MAX_CBOR_BYTES, "bytes_limit")?;
    let value: Value = serde_cbor::from_slice(bytes).map_err(|_| "invalid_cbor")?;
    require(serde_cbor::to_vec(&value).map_err(|_| "invalid_cbor")? == bytes, "noncanonical_cbor")?;
    Ok(value)
}
fn map(v: &Value) -> Result<&BTreeMap<Value, Value>> { if let Value::Map(m) = v { Ok(m) } else { Err("map_required".into()) } }
fn array(v: &Value) -> Result<&Vec<Value>> { if let Value::Array(a) = v { Ok(a) } else { Err("array_required".into()) } }
fn field<'a>(v: &'a Value, key: &str) -> Result<&'a Value> { map(v)?.get(&Value::Text(key.into())).ok_or("field_missing".into()) }
fn int_field(v: &Value, key: i128) -> Result<&Value> { map(v)?.get(&Value::Integer(key)).ok_or("field_missing".into()) }
fn bytes(v: &Value) -> Result<&[u8]> { if let Value::Bytes(b) = v { Ok(b) } else { Err("bytes_required".into()) } }
fn text(v: &Value) -> Result<&str> { if let Value::Text(s) = v { Ok(s) } else { Err("text_required".into()) } }
fn number(v: &Value) -> Result<i128> { if let Value::Integer(n) = v { Ok(*n) } else { Err("integer_required".into()) } }
fn key(s: &str, bytes: usize) -> Result<()> { require(s.len() == bytes * 2 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)), "invalid_key") }
fn hash(domain: &str, bytes: &[u8]) -> String {
    let mut sha = Sha256::new();
    sha.update((domain.len() as u32).to_be_bytes()); sha.update(domain); sha.update([0]); sha.update(bytes);
    hex::encode(sha.finalize())
}
fn verify_signature(author: &[u8], core: &[u8], signature: &[u8]) -> Result<()> {
    require(author.len() == SIGNING_PUBLIC_KEY_BYTES && signature.len() == SIGNATURE_BYTES, "signature_encoding")?;
    let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(author).map_err(|_| "author_length")?;
    let public = VerifyingKey::<MlDsa65>::decode(&encoded);
    // RustCrypto's FIPS 204 decoder rejects noncanonical hints and out-of-range responses.
    let signature = Signature::<MlDsa65>::try_from(signature).map_err(|_| "signature_encoding")?;
    let mut message = b"chronolog/op/v1\0".to_vec(); message.extend_from_slice(core);
    require(public.verify_with_context(&message, SIGNING_CONTEXT, &signature), "invalid_signature")
}
struct Op { id: String, author: String, time: i128, handle: String, input: Value }

/// Returns the exact public journal bytes. Every covered op is signature-checked before replay.
/// Unsupported operations fail the profile; they are never silently omitted from coverage.
pub fn replay(witness: &Witness) -> Result<Vec<u8>> {
    key(&witness.target, 32)?; key(&witness.public_key, SIGNING_PUBLIC_KEY_BYTES)?; key(&witness.wrap_key, WRAP_PUBLIC_KEY_BYTES)?;
    require(witness.operations.len() <= MAX_OPS, "operation_limit")?;
    let mut genesis = decode(&witness.genesis)?;
    let source = hash("chronolog/genesis/v1", &witness.genesis);
    let salt = bytes(int_field(&genesis, 4)?)?;
    require(salt.len() == 16, "salt_length")?;
    let admission = field(int_field(&genesis, 2)?, "$admission")?;
    require(map(admission)?.len() == 1, "unsupported_governance")?;
    let admin = text(field(admission, "administrator")?)?.to_string();
    key(&admin, SIGNING_PUBLIC_KEY_BYTES)?;
    // Compare every genesis field, including module CAS hash, runtime, limits and empty initial state.
    // Only the administrator key and salt are variable. The expected source comes from the signed genesis hash.
    if let Value::Map(g) = &mut genesis {
        g.insert(Value::Integer(4), Value::Bytes(vec![0;16]));
        if let Some(Value::Map(topics)) = g.get_mut(&Value::Integer(2)) {
            topics.insert(Value::Text("$admission".into()), Value::Map(BTreeMap::from([
                (Value::Text("administrator".into()), Value::Text("00".repeat(SIGNING_PUBLIC_KEY_BYTES)))
            ])));
        }
    }
    require(genesis == decode(TEMPLATE)?, "unsupported_genesis")?;
    let mut ops = Vec::new(); let mut coverage = BTreeSet::new();
    for signed in &witness.operations {
        let core = decode(&signed.core)?;
        require(map(&core)?.len() == 8 && (0..8).all(|n| map(&core).unwrap().contains_key(&Value::Integer(n))), "unsupported_operation_fields")?;
        require(number(int_field(&core, 0)?)? == 1 && number(int_field(&core, 6)?)? == 0, "unsupported_operation")?;
        require(hex::encode(bytes(int_field(&core, 1)?)?) == source, "source_mismatch")?;
        let author = bytes(int_field(&core, 2)?)?;
        verify_signature(author, &signed.core, &signed.signature)?;
        // Contributor eligibility belongs to source governance, not a proof publisher.
        // This immutable profile has exactly one member at every canonical prefix.
        require(hex::encode(author) == admin, "contributor_ineligible")?;
        let handle = text(int_field(&core, 3)?)?;
        require(!handle.is_empty() && handle.len() <= 256 && handle.bytes().all(|c| (32..=126).contains(&c)), "unsupported_handle")?;
        let time = number(int_field(&core, 4)?)?;
        require((0..=i64::MAX as i128).contains(&time), "timestamp_range")?;
        require((16..=64).contains(&bytes(int_field(&core, 5)?)?.len()), "nonce_length")?;
        let updates = array(int_field(&core, 7)?)?;
        require(updates.len() == 1, "unsupported_updates")?;
        let update = array(&updates[0])?;
        require(update.len() == 2 && text(&update[0])? == "devices", "unsupported_topic")?;
        let input = &update[1];
        let action = text(field(input, "action")?)?;
        require(action == "add" || action == "remove", "unsupported_action")?;
        require(map(input)?.len() == if action == "add" {4} else {3}, "unsupported_input")?;
        key(text(field(input, "target")?)?, 32)?; key(text(field(input, "publicKey")?)?, SIGNING_PUBLIC_KEY_BYTES)?;
        if action == "add" { key(text(field(input, "wrapKey")?)?, WRAP_PUBLIC_KEY_BYTES)?; }
        let id = hash("chronolog/op/v1", &signed.core);
        require(coverage.insert(id.clone()), "duplicate_operation")?;
        ops.push(Op { id, author: hex::encode(author), time, handle: handle.to_string(), input: input.clone() });
    }
    ops.sort_by(|a,b| a.time.cmp(&b.time).then(a.author.cmp(&b.author)).then(a.id.cmp(&b.id)));
    let mut consumed = BTreeSet::new(); let mut state = BTreeMap::<String,String>::new();
    for op in ops {
        if !consumed.insert((op.author.clone(), op.handle)) || op.author != admin { continue; }
        let action = text(field(&op.input, "action")?)?;
        let row = format!("{}:{}", text(field(&op.input, "target")?)?, text(field(&op.input, "publicKey")?)?);
        if !state.contains_key(&row) && state.len() >= 64 { continue; }
        if action == "remove" { state.insert(row, String::new()); }
        else {
            let wrap = text(field(&op.input, "wrapKey")?)?.to_string();
            if state.get(&row).is_none() || state.get(&row) == Some(&wrap) { state.insert(row, wrap); }
        }
    }
    let statement = Statement {
        format: "chronolog-device-registry-projection/v2", source,
        target: witness.target.clone(), public_key: witness.public_key.clone(), wrap_key: witness.wrap_key.clone(),
        coverage: coverage.into_iter().collect(),
        valid: state.get(&format!("{}:{}", witness.target, witness.public_key)) == Some(&witness.wrap_key),
    };
    serde_json::to_vec(&statement).map_err(|_| "journal_encoding".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::Keypair;
    fn fixture() -> Witness { serde_json::from_slice(include_bytes!("../../fixtures/witness.json")).unwrap() }
    #[test]
    fn signed_fixture_matches_independent_quickjs_replay() {
        let actual: serde_json::Value = serde_json::from_slice(&replay(&fixture()).unwrap()).unwrap();
        let expected: serde_json::Value = serde_json::from_slice(include_bytes!("../../fixtures/expected.json")).unwrap();
        assert_eq!(actual, expected);
    }
    #[test]
    fn arrival_order_does_not_change_statement() {
        let mut witness = fixture(); let original = replay(&witness).unwrap();
        witness.operations.reverse(); assert_eq!(original, replay(&witness).unwrap());
    }
    #[test]
    fn wrong_signature_or_source_cannot_establish_membership() {
        let mut witness = fixture(); witness.operations[0].signature[0] ^= 1;
        assert!(replay(&witness).is_err());
        let mut witness = fixture(); witness.genesis[20] ^= 1;
        assert!(replay(&witness).is_err());
    }
    #[test]
    fn omitted_authorized_operation_changes_coverage_and_result() {
        let mut witness = fixture(); witness.operations.remove(0);
        let value: serde_json::Value = serde_json::from_slice(&replay(&witness).unwrap()).unwrap();
        assert_eq!(value["valid"], false); assert_eq!(value["coverage"].as_array().unwrap().len(), 0);
    }
    #[test]
    fn altered_target_or_keys_cannot_reuse_projection() {
        for field in 0..3 {
            let mut witness = fixture();
            match field { 0 => witness.target = "11".repeat(32), 1 => witness.public_key = "11".repeat(SIGNING_PUBLIC_KEY_BYTES), _ => witness.wrap_key = "11".repeat(WRAP_PUBLIC_KEY_BYTES) }
            let value: serde_json::Value = serde_json::from_slice(&replay(&witness).unwrap()).unwrap();
            assert_eq!(value["valid"], false);
        }
    }
    #[test]
    fn claimed_initial_membership_and_governance_extensions_are_not_trusted() {
        for topic in ["devices", "$admission"] {
            let mut witness = fixture(); let mut genesis = decode(&witness.genesis).unwrap();
            if let Value::Map(g) = &mut genesis {
                if let Some(Value::Map(topics)) = g.get_mut(&Value::Integer(2)) {
                    if let Some(Value::Map(state)) = topics.get_mut(&Value::Text(topic.into())) {
                        state.insert(Value::Text("extra".into()), Value::Bool(true));
                    }
                }
            }
            witness.genesis = serde_cbor::to_vec(&genesis).unwrap();
            assert!(replay(&witness).is_err());
        }
    }
    #[test]
    fn signatures_require_exact_sizes_canonical_hints_and_the_fixed_context() {
        let signing = ml_dsa::SigningKey::<MlDsa65>::from_seed(&[7u8;32].into());
        let public = signing.verifying_key().encode();
        let mut message = b"chronolog/op/v1\0".to_vec(); message.extend_from_slice(b"message");
        let signature = signing.expanded_key().sign_deterministic(&message, SIGNING_CONTEXT).unwrap().encode();
        assert!(verify_signature(public.as_slice(), b"message", signature.as_slice()).is_ok());
        let wrong_context = signing.expanded_key().sign_deterministic(&message, b"other-context").unwrap().encode();
        assert!(verify_signature(public.as_slice(), b"message", wrong_context.as_slice()).is_err());
        assert!(verify_signature(&public[..SIGNING_PUBLIC_KEY_BYTES-1], b"message", signature.as_slice()).is_err());
        assert!(verify_signature(public.as_slice(), b"message", &signature[..SIGNATURE_BYTES-1]).is_err());
        assert!(verify_signature(public.as_slice(), b"another-purpose", signature.as_slice()).is_err());
        // ML-DSA-65 ends with 55 hint indices and 6 cumulative counters.
        // A claimed two-entry first polynomial with duplicate indices must be rejected.
        let mut duplicate_hints = signature.to_vec();
        duplicate_hints[SIGNATURE_BYTES-61..SIGNATURE_BYTES-6].fill(0);
        duplicate_hints[SIGNATURE_BYTES-6..].fill(2);
        assert!(Signature::<MlDsa65>::try_from(duplicate_hints.as_slice()).is_err());
        assert!(verify_signature(public.as_slice(), b"message", &duplicate_hints).is_err());
    }
    #[test]
    fn duplicate_witness_is_rejected_not_silently_removed() {
        let mut witness = fixture(); witness.operations.push(witness.operations[0].clone());
        assert!(replay(&witness).is_err());
    }
}
