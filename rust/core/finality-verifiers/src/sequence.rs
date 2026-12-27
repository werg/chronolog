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
//! `u8 1, chain`, a chain being `u64 height, [32] head, i64 atMs, i64 authorityMs, i64 floorMs, u32 stateKey`.
//!
//! Context: `u8 kind (0 sequencer, 1 bft-qc, 2 crash-quorum), u8 state (1: headers carry it), [32] stateFormat (only when state is 1),
//! [32] sequence, u32 step, [32] stepHash, i64 epoch, i64 windowMs, i64 rulesMs, chain start, u32 n,
//! n * ([1952] ML-DSA-65 public key, u64 weight)`.
//!
//! Header: `u64 height, [32] prev, u32 step, [32] stepHash, i64 atMs, i64 authorityMs, [32] programs, u32 count, [32] ids, u8 hasState`, and only
//! when that is 1 `[32] stateFormat, [32] root, u32 key, [32] authority`; 161 or 261 bytes.
//! - `step` and `stepHash` name the log's last step it was made under (the context's own, or the header is not of this chain).
//! - `programs` and `authority` are roots the members compare with their own: which program each topic runs from this batch on, and
//!   the authority's state at `authorityMs`.
//! - `ids` is the root of a list of the state tree (docs/STATE_TREE.md, `rust/core/tree`), one byte string of 32 an id.
//! - `root` is the application's own root over its state before the batch (after the one at `height - 1`), and `stateFormat` names what
//!   kind of root: its characters, then zeros. `key` numbers the key that hides what this batch writes, 0 in a public domain. That it
//!   fits the domain is the members' to check, as the roots are.
//!
//! A batch's digest is `SHA-256("chronolog/sequence-header/v2" ‖ sequence ‖ header)`, `sequence` naming the log and domain.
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
//! `SHA-256("chronolog/sequence-committee/v1" ‖ kind ‖ sequence ‖ stepHash ‖ epoch ‖ n ‖ members)`, so a vote
//! counts only for the domain, step, binding and members it was cast for.
//!
//! Output: `u32 len, state'`, then `u8 0` (nothing asked), or
//! `u8 2, chain, u32 n, [32] * n order (settled now, in the batch's order), u32 n, [32] * n refused
//! (ascending)`, or
//! `u8 3, u8 valid, [32] digest` for a check.
//!
//! Rules. A certificate extends the chain only at `height + 1`, over the current head, with an `atMs`
//! past the last one's, an `authorityMs` not before it, distinct ids and a valid proof; anything else changes
//! nothing. Its `authorityMs` is not before the binding itself (`epoch - 1`), and one that names ids is at most `rulesMs` behind its
//! `atMs`: whoever makes batches cannot go by an authority from long ago. Its ids are the header's: as many, under its root. It carries a state exactly when the
//! context says so. The ceiling is the authority domain's final cut: a batch whose `authorityMs` is past it
//! waits. A batch raises the floor to `atMs - windowMs` (it never falls, whatever window a later
//! binding declares, so a fact refused on one replica is refused on all). Of the ids a batch names, in
//! its order: one not proposed (decided already) is skipped; one dated before the floor is refused
//! (`late`); one dated past `atMs` is left pending; every other one is settled. A proposed fact
//! no batch settled that is dated before the floor is refused too, now or whenever it comes to be held.

use crate::{add, put_i64, put_len, put_u32, trap, write_output, Call, Id, Reader};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use chronolog_tree::layout;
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

/// A step of the log by its place: how many there were, and the hash over the last one and all before it.
#[derive(Clone, PartialEq, Eq)]
pub struct Step {
    pub number: u32,
    pub hash: Id,
}

impl Step {
    fn read(r: &mut Reader) -> Self {
        Step { number: r.u32(), hash: r.id() }
    }
}

pub struct Context<'a> {
    pub kind: Kind,
    /// The format of the state every header must carry; none: no header carries one.
    pub state_format: Option<Id>,
    pub sequence: Id,
    pub step: Step,
    pub epoch: i64,
    pub window: i64,
    /// How far behind its own time a batch that names ids may have its authority cut.
    pub rules: i64,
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
    /// The number of the key its last batch with a state wrote under; 0 before the first and in a public domain.
    pub key: u32,
}

impl Chain {
    fn read(r: &mut Reader) -> Self {
        Chain { height: r.u64(), head: r.id(), at: r.i64(), authority: r.i64(), floor: r.i64(), key: r.u32() }
    }
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.head);
        put_i64(out, self.at);
        put_i64(out, self.authority);
        put_i64(out, self.floor);
        put_u32(out, self.key);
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
        let step = Step::read(&mut r);
        let epoch = r.i64();
        let window = r.i64();
        let rules = r.i64();
        let start = Chain::read(&mut r);
        let n = r.count(PUBLIC_KEY_BYTES + 8);
        if window < 0 || rules < 0 || n == 0 || n > MAX_MEMBERS || (kind == Kind::Sequencer && n != 1) {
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
        Context { kind, state_format, sequence, step, epoch, window, rules, start, members }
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
        h.update(self.step.hash);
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

/// The state a header names.
pub struct State {
    pub format: Id,
    /// The application's state before the batch.
    pub root: Id,
    /// The number of the key that hides what the batch writes.
    pub key: u32,
    /// The authority's state at the batch's authority cut.
    pub authority: Id,
}

/// What a certificate's proof signs, through its digest: the batch, its ids by their root alone.
pub struct Header {
    pub height: u64,
    pub prev: Id,
    pub step: Step,
    pub at: i64,
    pub authority: i64,
    pub programs: Id,
    pub count: u32,
    pub ids: Id,
    pub state: Option<State>,
}

impl Header {
    fn read(r: &mut Reader) -> Self {
        Header {
            height: r.u64(),
            prev: r.id(),
            step: Step::read(r),
            at: r.i64(),
            authority: r.i64(),
            programs: r.id(),
            count: r.u32(),
            ids: r.id(),
            state: if flag(r) { Some(State { format: r.id(), root: r.id(), key: r.u32(), authority: r.id() }) } else { None },
        }
    }

    pub fn digest(&self, sequence: &Id) -> Id {
        let mut h = Sha256::new();
        h.update(b"chronolog/sequence-header/v2");
        h.update(sequence);
        h.update(self.height.to_le_bytes());
        h.update(self.prev);
        h.update(self.step.number.to_le_bytes());
        h.update(self.step.hash);
        h.update(self.at.to_le_bytes());
        h.update(self.authority.to_le_bytes());
        h.update(self.programs);
        h.update(self.count.to_le_bytes());
        h.update(self.ids);
        match &self.state {
            None => h.update([0]),
            Some(s) => {
                h.update([1]);
                h.update(s.format);
                h.update(s.root);
                h.update(s.key.to_le_bytes());
                h.update(s.authority);
            }
        }
        h.finalize().into()
    }

    /// Whether the header is well formed on its own, under the context.
    pub fn well_formed(&self, ctx: &Context) -> bool {
        self.height > 0
            && self.step == ctx.step
            && self.authority >= add(ctx.epoch, -1)
            && (self.count == 0 || self.authority >= add(self.at, -ctx.rules))
            && self.count as usize <= MAX_BATCH
            && self.state.as_ref().map(|s| s.format) == ctx.state_format
    }
}

/// What `Header::ids` is over `ids`: the root of the list, each an item of 32 bytes.
pub fn ids_root(ids: &[Id]) -> Id {
    let mut row = Vec::with_capacity(ids.len());
    for id in ids.iter() {
        // A byte string of 32 in CBOR
        let mut item = [0u8; 34];
        item[0] = 0x58;
        item[1] = 32;
        item[2..].copy_from_slice(id);
        row.push(layout::value(&item));
    }
    layout::top(&layout::list_root(row), layout::Kind::List, ids.len() as u64)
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
    pub fn well_formed(&self, ctx: &Context) -> bool {
        self.header.well_formed(ctx)
            && self.ids.iter().collect::<BTreeSet<_>>().len() == self.ids.len()
            && ids_root(&self.ids) == self.header.ids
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
                let key = c.state.as_ref().map_or(chain.key, |s| s.key);
                *chain = Chain { height: c.height, head: digest, at: c.at, authority: c.authority, floor, key };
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
                    if fact.t >= chain.floor && fact.t <= c.at {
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
