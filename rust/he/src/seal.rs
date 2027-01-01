//! What `he-seal` runs and its proof says (docs/HOMOMORPHIC.md §9).

use crate::bgv::{encrypt, Ciphertext, Plaintext, PublicKey};
use crate::codec::Record;
use crate::hash::h;
use crate::pred::{holds, Predicate};
use crate::records::SealInput;
use crate::HeError;

/// The whole of stdout: `pkid ‖ ctid ‖ predid ‖ ctx`. A reader holds a proof's output against this.
pub fn statement(pkid: &[u8; 32], ctid: &[u8; 32], predid: &[u8; 32], ctx: &[u8; 32]) -> [u8; 128] {
    let mut out = [0; 128];
    for (to, from) in out.chunks_exact_mut(32).zip([pkid, ctid, predid, ctx]) {
        to.copy_from_slice(from);
    }
    out
}

/// Binds a contribution to who makes it and for what (§9.2). `scope` is the contract's account, or the digest of its topic.
pub fn context(scope: &[u8; 32], round: &[u8; 32], contributor: &[u8; 32]) -> [u8; 32] {
    h("ctx", &[&scope[..], round, contributor].concat())
}

/// Encrypts what a `SealInput` says, if the plaintext satisfies its predicate. All four parts are read strictly, so a statement is about one
/// key, one predicate and one ciphertext, each in its only spelling.
pub fn seal_statement(input: &[u8]) -> Result<([u8; 128], Ciphertext), HeError> {
    let input = SealInput::decode(input)?;
    let pk = PublicKey::decode(&input.pk)?;
    let m = Plaintext::decode(&input.m)?;
    let pred = Predicate::decode(&input.pred)?;
    if !holds(&pred, &m) {
        return Err(HeError::Predicate);
    }
    let ct = encrypt(&pk, &m, &input.seed)?;
    // What was read strictly is its own encoding, so the ids are over the very bytes
    Ok((statement(&h("pk", &input.pk), &ct.id(), &h("pred", &input.pred), &input.ctx), ct))
}
