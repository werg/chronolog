//! `chronolog/finality/sequence`: the `settled-sequence` lane's verifiers (docs/SOVEREIGN_DOMAINS.md
//! §2, §3). One program judges a certified batch under the kind its binding's context names:
//! `sequencer` (one signer), `bft-qc` (more than two thirds of the weight precommitted the batch) or
//! `crash-quorum` (a majority of the nodes committed it).
//!
//! The call envelope is anchor-quorum's (`parse_call`), with one more flag. Everything below is
//! little-endian.
//!
//! Flags: bit 0 evidence, bit 1 decide, bit 2 check (the certificate alone, whatever the state).
//!
//! State: empty (the chain starts at the context's start), or
//! `u8 1, chain`, a chain being `u64 height, [32] head, i64 atMs, i64 authorityMs, i64 floorMs`.
//!
//! Context: `u8 kind (0 sequencer, 1 bft-qc, 2 crash-quorum), u8 stateBefore (1: headers carry it),
//! [32] stateFormat (only when stateBefore is 1), [32] sequence, i64 epoch, i64 windowMs, chain start, u32 n, n * ([1952] ML-DSA-65 public key,
//! u64 weight)`.
//!
//! Header: `u64 height, [32] prev, i64 atMs, i64 authorityMs, u32 count, [32] idsHash, u8 hasStateBefore,
//! and only when that is 1 `[32] stateFormat, [32] stateBefore`; 93 or 157 bytes. `idsHash` is
//! `SHA-256("chronolog/sequence-ids/v1" ‖ u32 count ‖ [32] * count ids)`; `stateBefore` is the
//! application's own root over its state before the batch (after the one at `height - 1`), and
//! `stateFormat` names what kind of root: its characters, then zeros. A batch's digest is
//! `SHA-256("chronolog/sequence-header/v1" ‖ sequence ‖ header)`, `sequence` naming the log and domain.
//!
//! Evidence (one certificate): `header, [32] * count ids, u32 len, proof`; for a check
//! `header, u32 len, proof`, since the header and the proof are all a certificate rests on. A proof
//! signs messages that name the digest:
//! - sequencer: `[3309] signature` of `"chronolog/sequencer/v1" ‖ digest`;
//! - bft-qc: `u32 round, u32 k, k * (u32 member, [3309])` of `"chronolog/bft-vote/v1" ‖ committee ‖
//!   u8 2 (precommit) ‖ u64 height ‖ u32 round ‖ u8 1 ‖ digest`;
//! - crash-quorum: `u32 k, k * (u32 member, [3309])` of `"chronolog/crash-commit/v1" ‖ committee ‖ digest`.
//!
//! `epoch` is where the binding starts in the authority domain, and `committee` is
//! `SHA-256("chronolog/sequence-committee/v1" ‖ kind ‖ sequence ‖ epoch ‖ n ‖ members)`, so a vote
//! counts only for the domain, binding and members it was cast for.
//!
//! Output: `u32 len, state'`, then `u8 0` (nothing asked), or
//! `u8 2, chain, u32 n, [32] * n order (settled now, in the batch's order), u32 n, [32] * n refused
//! (ascending)`, or
//! `u8 3, u8 valid, [32] digest` for a check.
//!
//! Rules. A certificate extends the chain only at `height + 1`, over the current head, with an `atMs`
//! past the last one's, an `authorityMs` not before it, `authorityMs <= atMs`, distinct ids and a valid proof; anything else changes
//! nothing. Its ids are the header's: as many, hashing to `idsHash`. It carries an application state
//! exactly when the context says so. The ceiling is the authority domain's final cut: a batch whose `authorityMs` is past it
//! waits. A batch raises the floor to `atMs - windowMs` (it never falls, whatever window a later
//! binding declares, so a fact refused on one replica is refused on all). Of the ids a batch names, in
//! its order: one not proposed (decided already) is skipped; one dated before the floor is refused
//! (`late`); one dated past `authorityMs` is left pending; every other one is settled. A proposed fact
//! no batch settled that is dated before the floor is refused too, now or whenever it comes to be held.

use crate::{add, put_i64, put_len, put_u32, trap, write_output, Call, Id, Reader};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
use sha2::{Digest, Sha256};

pub const PUBLIC_KEY_BYTES: usize = 1952;
pub const SIGNATURE_BYTES: usize = 3309;
/// The FIPS 204 context every Chronolog ML-DSA-65 signature is made under.
const SIGNATURE_CONTEXT: &[u8] = b"chronolog/ML-DSA-65/v1";
/// The most ids one batch orders.
pub const MAX_BATCH: usize = 4096;
/// The most members a committee has.
pub const MAX_MEMBERS: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Sequencer = 0,
    BftQc = 1,
    CrashQuorum = 2,
}

pub struct Member<'a> {
    pub key: &'a [u8],
    pub weight: u64,
}

pub struct Context<'a> {
    pub kind: Kind,
    /// The format of the state root every header must carry; none: no header carries one.
    pub state_format: Option<Id>,
    pub sequence: Id,
    pub epoch: i64,
    pub window: i64,
    pub start: Chain,
    pub members: Vec<Member<'a>>,
}

/// Where a chain stands: its last settled height, that batch's digest and its times.
#[derive(Clone)]
pub struct Chain {
    pub height: u64,
    pub head: Id,
    pub at: i64,
    pub authority: i64,
    /// An undecided fact dated before it is late.
    pub floor: i64,
}

impl Chain {
    fn read(r: &mut Reader) -> Self {
        Chain { height: r.u64(), head: r.id(), at: r.i64(), authority: r.i64(), floor: r.i64() }
    }
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.head);
        put_i64(out, self.at);
        put_i64(out, self.authority);
        put_i64(out, self.floor);
    }
}

impl<'a> Context<'a> {
    pub fn parse(bytes: &'a [u8]) -> Self {
        let mut r = Reader::new(bytes);
        let kind = match r.u8() {
            0 => Kind::Sequencer,
            1 => Kind::BftQc,
            2 => Kind::CrashQuorum,
            _ => trap(),
        };
        let state_format = if flag(&mut r) { Some(r.id()) } else { None };
        let sequence = r.id();
        let epoch = r.i64();
        let window = r.i64();
        let start = Chain::read(&mut r);
        let n = r.count(PUBLIC_KEY_BYTES + 8);
        if window < 0 || n == 0 || n > MAX_MEMBERS || (kind == Kind::Sequencer && n != 1) {
            trap()
        }
        let mut members = Vec::with_capacity(n);
        let mut total: u64 = 0;
        for _ in 0..n {
            let key = r.take(PUBLIC_KEY_BYTES);
            let weight = r.u64();
            // Thrice the total must fit: the quorum is computed as `2 * total / 3`
            total = match total.checked_add(weight) {
                Some(t) if weight > 0 && t <= u64::MAX / 3 => t,
                _ => trap(),
            };
            members.push(Member { key, weight });
        }
        r.done();
        Context { kind, state_format, sequence, epoch, window, start, members }
    }

    /// The least weight that certifies a batch.
    pub fn quorum(&self) -> u64 {
        let total: u64 = self.members.iter().map(|m| m.weight).sum();
        match self.kind {
            Kind::Sequencer => total,
            Kind::BftQc => total * 2 / 3 + 1,
            Kind::CrashQuorum => total / 2 + 1,
        }
    }

    pub fn committee(&self) -> Id {
        let mut h = Sha256::new();
        h.update(b"chronolog/sequence-committee/v1");
        h.update([self.kind as u8]);
        h.update(self.sequence);
        h.update(self.epoch.to_le_bytes());
        h.update((self.members.len() as u32).to_le_bytes());
        for m in self.members.iter() {
            h.update(m.key);
            h.update(m.weight.to_le_bytes());
        }
        h.finalize().into()
    }
}

fn flag(r: &mut Reader) -> bool {
    match r.u8() {
        0 => false,
        1 => true,
        _ => trap(),
    }
}

/// What a certificate's proof signs, through its digest: the batch, its ids by their hash alone.
pub struct Header {
    pub height: u64,
    pub prev: Id,
    pub at: i64,
    pub authority: i64,
    pub count: u32,
    pub ids: Id,
    /// The state root's format, and the root over the state before the batch.
    pub state_before: Option<(Id, Id)>,
}

impl Header {
    fn read(r: &mut Reader) -> Self {
        Header {
            height: r.u64(),
            prev: r.id(),
            at: r.i64(),
            authority: r.i64(),
            count: r.u32(),
            ids: r.id(),
            state_before: if flag(r) { Some((r.id(), r.id())) } else { None },
        }
    }

    pub fn digest(&self, sequence: &Id) -> Id {
        let mut h = Sha256::new();
        h.update(b"chronolog/sequence-header/v1");
        h.update(sequence);
        h.update(self.height.to_le_bytes());
        h.update(self.prev);
        h.update(self.at.to_le_bytes());
        h.update(self.authority.to_le_bytes());
        h.update(self.count.to_le_bytes());
        h.update(self.ids);
        match &self.state_before {
            None => h.update([0]),
            Some((format, root)) => {
                h.update([1]);
                h.update(format);
                h.update(root);
            }
        }
        h.finalize().into()
    }

    /// Whether the header is well formed on its own, under the context.
    fn well_formed(&self, ctx: &Context) -> bool {
        self.height > 0
            && self.authority <= self.at
            && self.count as usize <= MAX_BATCH
            && self.state_before.as_ref().map(|(format, _)| *format) == ctx.state_format
    }
}

/// What `Header::ids` is over `ids`.
pub fn ids_hash(ids: &[Id]) -> Id {
    let mut h = Sha256::new();
    h.update(b"chronolog/sequence-ids/v1");
    h.update((ids.len() as u32).to_le_bytes());
    for id in ids.iter() {
        h.update(id);
    }
    h.finalize().into()
}

pub struct Certificate<'a> {
    pub header: Header,
    pub ids: Vec<Id>,
    pub proof: &'a [u8],
}

impl<'a> Certificate<'a> {
    pub fn parse(bytes: &'a [u8]) -> Self {
        let mut r = Reader::new(bytes);
        let header = Header::read(&mut r);
        // Each id is taken from the bytes, so a count they cannot hold traps before it costs memory
        let mut ids = Vec::new();
        for _ in 0..header.count {
            ids.push(r.id());
        }
        let proof = r.bytes();
        r.done();
        Certificate { header, ids, proof }
    }

    /// Whether the header is well formed and `ids` are the ones it commits to, each once (the proof aside).
    fn well_formed(&self, ctx: &Context) -> bool {
        self.header.well_formed(ctx)
            && self.ids.iter().collect::<BTreeSet<_>>().len() == self.ids.len()
            && ids_hash(&self.ids) == self.header.ids
    }
}

fn verifies(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let key = match EncodedVerifyingKey::<MlDsa65>::try_from(key) {
        Ok(k) => VerifyingKey::<MlDsa65>::decode(&k),
        Err(_) => return false,
    };
    let signature = match EncodedSignature::<MlDsa65>::try_from(signature) {
        Ok(s) => match Signature::<MlDsa65>::decode(&s) {
            Some(s) => s,
            None => return false,
        },
        Err(_) => return false,
    };
    key.verify_with_context(message, SIGNATURE_CONTEXT, &signature)
}

/// Whether `proof` certifies `digest` at `height` under the context. Malformed bytes certify nothing.
pub fn certifies(ctx: &Context, height: u64, digest: &Id, proof: &[u8]) -> bool {
    if ctx.kind == Kind::Sequencer {
        let mut message = b"chronolog/sequencer/v1".to_vec();
        message.extend_from_slice(digest);
        return verifies(ctx.members[0].key, &message, proof);
    }
    let bft = ctx.kind == Kind::BftQc;
    let head = if bft { 8 } else { 4 };
    if proof.len() < head {
        return false;
    }
    let mut r = Reader::new(proof);
    let round = if bft { r.u32() } else { 0 };
    let k = r.u32() as usize;
    if k > ctx.members.len() || proof.len() != head + k * (4 + SIGNATURE_BYTES) {
        return false;
    }
    let committee = ctx.committee();
    let mut message = Vec::new();
    if bft {
        message.extend_from_slice(b"chronolog/bft-vote/v1");
        message.extend_from_slice(&committee);
        message.push(2);
        message.extend_from_slice(&height.to_le_bytes());
        put_u32(&mut message, round);
        message.push(1);
    } else {
        message.extend_from_slice(b"chronolog/crash-commit/v1");
        message.extend_from_slice(&committee);
    }
    message.extend_from_slice(digest);
    // Members ascending and distinct, weighed before any signature is checked
    let mut signed = Vec::with_capacity(k);
    let mut weight: u64 = 0;
    let mut last: Option<usize> = None;
    for _ in 0..k {
        let member = r.u32() as usize;
        let signature = r.take(SIGNATURE_BYTES);
        if member >= ctx.members.len() || last.is_some_and(|l| l >= member) {
            return false;
        }
        last = Some(member);
        weight += ctx.members[member].weight;
        signed.push((member, signature));
    }
    weight >= ctx.quorum() && signed.iter().all(|(m, s)| verifies(ctx.members[*m].key, &message, s))
}

fn put_ids<'a>(out: &mut Vec<u8>, ids: impl ExactSizeIterator<Item = &'a Id>) {
    put_len(out, ids.len());
    for id in ids {
        out.extend_from_slice(id);
    }
}

/// Settle what `call` proposes: the chain after it, the ids settled now in order, those refused.
fn settle(ctx: &Context, chain: &mut Chain, call: &Call) -> (Vec<Id>, BTreeSet<Id>) {
    let mut order = Vec::new();
    let mut refused = BTreeSet::new();
    if let Some(bytes) = call.evidence {
        let certificate = Certificate::parse(bytes);
        let c = &certificate.header;
        let extends = c.height == chain.height + 1
            && c.prev == chain.head
            && c.at > chain.at
            && c.authority >= chain.authority
            && c.authority <= call.ceiling
            && certificate.well_formed(ctx);
        if extends {
            let digest = c.digest(&ctx.sequence);
            if certifies(ctx, c.height, &digest, certificate.proof) {
                let floor = core::cmp::max(chain.floor, add(c.at, -ctx.window));
                *chain = Chain { height: c.height, head: digest, at: c.at, authority: c.authority, floor };
                let mut by_alias: BTreeMap<Id, usize> = BTreeMap::new();
                for (i, f) in call.held.iter().enumerate() {
                    for alias in f.aliases.iter().chain(core::iter::once(&f.id)) {
                        by_alias.insert(*alias, i);
                    }
                }
                let mut placed: BTreeSet<Id> = BTreeSet::new();
                for named in certificate.ids.iter() {
                    let fact = match by_alias.get(named) {
                        Some(i) => &call.held[*i],
                        // Decided already, or no part of this chain: the runtime holds every id a
                        // batch names before it asks
                        None => continue,
                    };
                    if !call.proposal.contains(&fact.id) || placed.contains(&fact.id) {
                        continue;
                    }
                    if fact.t >= chain.floor && fact.t <= c.authority {
                        placed.insert(fact.id);
                        order.push(fact.id);
                    }
                }
            }
        }
    }
    for f in call.held.iter() {
        // What settled now is dated at or after the floor
        if f.t < chain.floor && call.proposal.contains(&f.id) {
            refused.insert(f.id);
        }
    }
    (order, refused)
}

/// One call of the sequence verifier on an encoded input; the encoded output.
pub fn verify_sequence_bytes(input: &[u8]) -> Vec<u8> {
    let checking = input.len() > 1 && input[1] & 4 != 0;
    let mut owned;
    let input = if checking {
        owned = input.to_vec();
        owned[1] &= !4;
        &owned[..]
    } else {
        input
    };
    let call = crate::parse_call(input);
    let ctx = Context::parse(call.context);
    if checking {
        let mut r = Reader::new(call.evidence.unwrap_or_else(|| trap()));
        let header = Header::read(&mut r);
        let proof = r.bytes();
        r.done();
        let digest = header.digest(&ctx.sequence);
        let valid = header.well_formed(&ctx) && certifies(&ctx, header.height, &digest, proof);
        let mut out = Vec::new();
        put_len(&mut out, call.state.len());
        out.extend_from_slice(call.state);
        out.push(3);
        out.push(valid as u8);
        out.extend_from_slice(&digest);
        return out;
    }
    let mut chain = if call.state.is_empty() {
        ctx.start.clone()
    } else {
        let mut r = Reader::new(call.state);
        if r.u8() != 1 {
            trap()
        }
        let chain = Chain::read(&mut r);
        r.done();
        chain
    };
    if !call.decide {
        return write_output(call.state, None);
    }
    let (order, refused) = settle(&ctx, &mut chain, &call);
    let mut state = Vec::new();
    state.push(1);
    chain.write(&mut state);
    let mut out = Vec::new();
    put_len(&mut out, state.len());
    out.extend_from_slice(&state);
    out.push(2);
    chain.write(&mut out);
    put_ids(&mut out, order.iter());
    put_ids(&mut out, refused.iter());
    out
}
