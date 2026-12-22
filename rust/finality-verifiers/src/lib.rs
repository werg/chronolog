//! Chronolog's standard finality verifiers (docs/SOVEREIGN_DOMAINS.md §3): pinned, float-free,
//! zero-import wasm32 programs the verifier runtime (`packages/peer-session/src/finality-runtime.ts`)
//! runs in the pinned-wasm profile (`packages/materializer/src/pinned-wasm.ts`), and offline
//! verifiers replay. Built by `tools/build-finality-verifiers.mjs`, which records the source and
//! artifact hashes in `packages/peer-session/wasm/finality-verifiers.manifest.json`.
//!
//! This build is `chronolog/finality/anchor-quorum`. Its TypeScript jet is `decideDomain`
//! (`packages/peer-session/src/log-anchors.ts`); the two must agree decision for decision and byte
//! for byte on the verifier state (`finality-differential.test.ts`).
//!
//! ## ABI (the pinned-wasm byte ABI)
//! - `memory`, `alloc(len) -> ptr`;
//! - `verify_finality(ptr, len) -> i64`: the output's `(ptr << 32) | len`. A malformed input traps.
//!
//! One call is `verifyFinality(verifierState, evidence, proposal, held) -> { verifierState', decision }`.
//! All integers are little-endian; times are i64 with `i64::MIN` and `i64::MAX` standing for
//! -Infinity and +Infinity; ids and signers are 32 raw bytes.
//!
//! Input:
//! ```text
//! u8 version = 1
//! u8 flags            bit 0: evidence present; bit 1: decide
//! u32 len, state      (empty: the initial state)
//! u32 len, evidence   (one item; empty unless bit 0)
//! u32 len, context    (the verifier's own: below)
//! i64 ceiling         (the cut never passes it)
//! u32 n, held facts   [32] id, i64 t, u32 m, [32] * m aliases (the id included)
//! u32 n, proposal     [32] * n ids, each held: the held facts not decided yet
//! ```
//! Output:
//! ```text
//! u32 len, state'
//! u8 decided          0 when the call did not decide (bit 1 clear)
//! i64 finalThroughMs  (i64::MIN: nothing final)
//! u32 n, [32] * n     accepted ids, ascending (proposal ids only)
//! u32 n, [32] * n     refused ids, ascending (proposal ids only)
//! i64 quietAboveMs
//! u32 len, extra      (anchor-quorum: u32 n, [32] * n signers waited on)
//! ```
//!
//! ## anchor-quorum
//! State: `u8 1, i64 cut, u32 n, n * ([32] signer, u32 forkedAt (u32::MAX: none), u32 k,
//! k * (i64 atMs, u32 c, c * ([32] id, u8 hasTime, [i64 t])))`, signers ascending.
//!
//! Evidence: `u8 kind (0 statement, 1 fork), [32] signer, u32 seq` then, for a statement,
//! `i64 atMs, u32 c, covers`. The runtime links statements and finds forks (`AnchorBook`); a
//! statement extends a chain only at its next seq, and a fork only moves earlier.
//!
//! Context: `u8 quorumKind (0 number, 1 majority, 2 all, 3 any), u64 quorum, u64 equivocators
//! (u64::MAX: none declared), i64 slackMs, i64 signersKnownThrough, u8 selfDetermined, i64 floor
//! (i64::MIN: none), i64 genesisMs (i64::MIN: none), u32 s, s * (i64 from, u32 n, n * ([32] signer,
//! u64 weight))`. A weight is positive, and a segment's weights sum below 2^64.
//!
//! Rules (docs/FINALITY.md, `decideDomain`): with `W` the weight of the fact's segment, accept once
//! the accepting signers weigh `q`; refuse once the vetoing ones weigh `W - q + 1 + e`, `e` the
//! declared equivocating weight capped at `q - 1`; the cut passes a time once signers weighing the
//! refusal quorum closed its window; a fact dated before the
//! genesis is refused (`before_genesis`) whatever its votes. The cut blocks on held facts not
//! decided and on listed entries not held and not refused (an entry listed with a hidden time:
//! past the times at which it is refused whatever its time), never passes the ceiling, where the
//! refusal quorum sealed or where the signer sets are known, and ratchets on the state's cut. The
//! held facts outside the proposal are decided already: their listings block nothing.

#![allow(clippy::missing_safety_doc)]

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

pub type Id = [u8; 32];
pub const NEG: i64 = i64::MIN;
pub const POS: i64 = i64::MAX;

fn trap() -> ! {
    #[cfg(target_arch = "wasm32")]
    core::arch::wasm32::unreachable();
    #[cfg(not(target_arch = "wasm32"))]
    panic!("malformed input");
}

/// `a + b` for a time `a` that may be infinite and a finite `b`.
fn add(a: i64, b: i64) -> i64 {
    if a == NEG || a == POS {
        a
    } else {
        a + b
    }
}

fn sub(a: i64, b: i64) -> i64 {
    add(a, -b)
}

// --- Bytes ---

pub struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Reader { bytes, at: 0 }
    }
    fn take(&mut self, n: usize) -> &'a [u8] {
        let end = match self.at.checked_add(n) {
            Some(end) if end <= self.bytes.len() => end,
            _ => trap(),
        };
        let out = &self.bytes[self.at..end];
        self.at = end;
        out
    }
    fn u8(&mut self) -> u8 {
        self.take(1)[0]
    }
    fn u32(&mut self) -> u32 {
        let b = self.take(4);
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }
    fn u64(&mut self) -> u64 {
        let b = self.take(8);
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    }
    fn i64(&mut self) -> i64 {
        let b = self.take(8);
        i64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    }
    fn id(&mut self) -> Id {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.take(32));
        out
    }
    fn bytes(&mut self) -> &'a [u8] {
        let n = self.u32() as usize;
        self.take(n)
    }
    /// A count of items at least `min` bytes each: refuses counts the input cannot hold.
    fn count(&mut self, min: usize) -> usize {
        let n = self.u32() as usize;
        if n.saturating_mul(min) > self.bytes.len() - self.at {
            trap()
        }
        n
    }
    fn done(&self) {
        if self.at != self.bytes.len() {
            trap()
        }
    }
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_i64(out: &mut Vec<u8>, v: i64) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_len(out: &mut Vec<u8>, n: usize) {
    if n > u32::MAX as usize {
        trap()
    }
    put_u32(out, n as u32)
}

// --- The call envelope ---

pub struct HeldFact {
    pub id: Id,
    pub t: i64,
    pub aliases: Vec<Id>,
}

pub struct Call<'a> {
    pub state: &'a [u8],
    pub evidence: Option<&'a [u8]>,
    pub decide: bool,
    pub context: &'a [u8],
    pub ceiling: i64,
    pub held: Vec<HeldFact>,
    pub proposal: BTreeSet<Id>,
}

pub fn parse_call(input: &[u8]) -> Call<'_> {
    let mut r = Reader::new(input);
    if r.u8() != 1 {
        trap()
    }
    let flags = r.u8();
    if flags & !3 != 0 {
        trap()
    }
    let state = r.bytes();
    let evidence = r.bytes();
    if flags & 1 == 0 && !evidence.is_empty() {
        trap()
    }
    let context = r.bytes();
    let ceiling = r.i64();
    let n = r.count(44);
    let mut held = Vec::with_capacity(n);
    for _ in 0..n {
        let id = r.id();
        let t = r.i64();
        let m = r.count(32);
        let mut aliases = Vec::with_capacity(m);
        for _ in 0..m {
            aliases.push(r.id());
        }
        held.push(HeldFact { id, t, aliases });
    }
    let held_ids: BTreeSet<Id> = held.iter().map(|f| f.id).collect();
    let p = r.count(32);
    let mut proposal = BTreeSet::new();
    for _ in 0..p {
        let id = r.id();
        if !held_ids.contains(&id) {
            trap()
        }
        proposal.insert(id);
    }
    r.done();
    Call {
        state,
        evidence: if flags & 1 != 0 { Some(evidence) } else { None },
        decide: flags & 2 != 0,
        context,
        ceiling,
        held,
        proposal,
    }
}

pub struct Decision {
    pub final_through: i64,
    pub accepted: Vec<Id>,
    pub refused: Vec<Id>,
    pub quiet_above: i64,
    pub extra: Vec<u8>,
}

pub fn write_output(state: &[u8], decision: Option<&Decision>) -> Vec<u8> {
    let mut out = Vec::new();
    put_len(&mut out, state.len());
    out.extend_from_slice(state);
    match decision {
        None => out.push(0),
        Some(d) => {
            out.push(1);
            put_i64(&mut out, d.final_through);
            for ids in [&d.accepted, &d.refused] {
                put_len(&mut out, ids.len());
                for id in ids.iter() {
                    out.extend_from_slice(id);
                }
            }
            put_i64(&mut out, d.quiet_above);
            put_len(&mut out, d.extra.len());
            out.extend_from_slice(&d.extra);
        }
    }
    out
}

// --- anchor-quorum: state ---

pub type Cover = (Id, Option<i64>);

pub struct Chain {
    pub at_ms: Vec<i64>,
    pub covers: Vec<Vec<Cover>>,
    /// First seq listing each id, with the listed time.
    pub listed: BTreeMap<Id, (u32, Option<i64>)>,
    pub forked_at: Option<u32>,
}

impl Chain {
    fn new() -> Self {
        Chain { at_ms: Vec::new(), covers: Vec::new(), listed: BTreeMap::new(), forked_at: None }
    }
    fn usable(&self) -> usize {
        match self.forked_at {
            None => self.at_ms.len(),
            Some(f) => core::cmp::min(f as usize, self.at_ms.len()),
        }
    }
    fn push(&mut self, at_ms: i64, covers: Vec<Cover>) {
        let seq = self.at_ms.len() as u32;
        for (id, t) in covers.iter() {
            self.listed.entry(*id).or_insert((seq, *t));
        }
        self.at_ms.push(at_ms);
        self.covers.push(covers);
    }
}

pub struct AnchorState {
    pub cut: i64,
    pub chains: BTreeMap<Id, Chain>,
}

fn read_covers(r: &mut Reader) -> Vec<Cover> {
    let c = r.count(33);
    let mut covers = Vec::with_capacity(c);
    for _ in 0..c {
        let id = r.id();
        let t = match r.u8() {
            0 => None,
            1 => Some(r.i64()),
            _ => trap(),
        };
        covers.push((id, t));
    }
    covers
}

fn write_covers(out: &mut Vec<u8>, covers: &[Cover]) {
    put_len(out, covers.len());
    for (id, t) in covers {
        out.extend_from_slice(id);
        match t {
            None => out.push(0),
            Some(t) => {
                out.push(1);
                put_i64(out, *t);
            }
        }
    }
}

impl AnchorState {
    pub fn parse(bytes: &[u8]) -> Self {
        let mut state = AnchorState { cut: NEG, chains: BTreeMap::new() };
        if bytes.is_empty() {
            return state;
        }
        let mut r = Reader::new(bytes);
        if r.u8() != 1 {
            trap()
        }
        state.cut = r.i64();
        let n = r.count(40);
        let mut last: Option<Id> = None;
        for _ in 0..n {
            let signer = r.id();
            if let Some(prev) = last {
                if prev >= signer {
                    trap()
                }
            }
            last = Some(signer);
            let forked = r.u32();
            let mut chain = Chain::new();
            chain.forked_at = if forked == u32::MAX { None } else { Some(forked) };
            let k = r.count(12);
            for _ in 0..k {
                let at_ms = r.i64();
                let covers = read_covers(&mut r);
                chain.push(at_ms, covers);
            }
            state.chains.insert(signer, chain);
        }
        r.done();
        state
    }

    pub fn write(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(1);
        put_i64(&mut out, self.cut);
        put_len(&mut out, self.chains.len());
        for (signer, chain) in self.chains.iter() {
            out.extend_from_slice(signer);
            put_u32(&mut out, chain.forked_at.unwrap_or(u32::MAX));
            put_len(&mut out, chain.at_ms.len());
            for (at_ms, covers) in chain.at_ms.iter().zip(chain.covers.iter()) {
                put_i64(&mut out, *at_ms);
                write_covers(&mut out, covers);
            }
        }
        out
    }

    /// Take one evidence item (see the module docs).
    pub fn absorb(&mut self, evidence: &[u8]) {
        let mut r = Reader::new(evidence);
        let kind = r.u8();
        let signer = r.id();
        let seq = r.u32();
        match kind {
            0 => {
                let at_ms = r.i64();
                let covers = read_covers(&mut r);
                r.done();
                let chain = self.chains.entry(signer).or_insert_with(Chain::new);
                if seq as usize == chain.at_ms.len() {
                    chain.push(at_ms, covers);
                } else if chain.at_ms.is_empty() && chain.forked_at.is_none() {
                    // Nothing was taken: no chain is left behind for this signer
                    self.chains.remove(&signer);
                }
            }
            1 => {
                r.done();
                let chain = self.chains.entry(signer).or_insert_with(Chain::new);
                match chain.forked_at {
                    Some(f) if f <= seq => {}
                    _ => chain.forked_at = Some(seq),
                }
            }
            _ => trap(),
        }
    }

    pub fn latest(&self, signer: &Id) -> i64 {
        match self.chains.get(signer) {
            None => NEG,
            Some(c) => {
                let n = c.usable();
                if n == 0 {
                    NEG
                } else {
                    c.at_ms[n - 1]
                }
            }
        }
    }

    /// Through which author time `signer` vetoes `id` whatever time it carries (`AnchorBook.vetoesThrough`).
    pub fn vetoes_through(&self, signer: &Id, id: &Id, slack: i64) -> i64 {
        let c = match self.chains.get(signer) {
            None => return NEG,
            Some(c) => c,
        };
        let length = c.usable();
        if length == 0 {
            return NEG;
        }
        let before: isize = match c.listed.get(id) {
            Some((seq, _)) if (*seq as usize) < length => *seq as isize - 1,
            _ => length as isize - 1,
        };
        if before < 0 {
            NEG
        } else {
            sub(c.at_ms[before as usize], slack)
        }
    }

    /// 1 accept, -1 veto, 0 none (see `AnchorChains.vote`).
    pub fn vote(&self, signer: &Id, aliases: &[Id], t: i64, slack: i64) -> i8 {
        let c = match self.chains.get(signer) {
            None => return 0,
            Some(c) => c,
        };
        let length = c.usable();
        if length == 0 {
            return 0;
        }
        let mut cover: Option<usize> = None;
        for id in aliases {
            if let Some((seq, lt)) = c.listed.get(id) {
                let seq = *seq as usize;
                if seq < length && (lt.is_none() || *lt == Some(t)) {
                    cover = Some(match cover {
                        None => seq,
                        Some(c) => core::cmp::min(c, seq),
                    });
                }
            }
        }
        let at = add(t, slack);
        // The first usable seq dated at or after `at`
        let (mut lo, mut hi) = (0usize, length);
        while lo < hi {
            let mid = (lo + hi) / 2;
            if c.at_ms[mid] >= at {
                hi = mid
            } else {
                lo = mid + 1
            }
        }
        if lo >= length {
            return if cover.is_some() { 1 } else { 0 };
        }
        match cover {
            Some(c) if c <= lo => 1,
            _ => -1,
        }
    }
}

// --- anchor-quorum: context and decision ---

pub enum Quorum {
    Number(u64),
    Majority,
    All,
    Any,
}

pub struct Segment {
    pub from: i64,
    pub signers: Vec<Id>,
    /// Each signer's weight, in `signers` order.
    pub weights: Vec<u64>,
    /// What the signers weigh together (`W`).
    pub total: u64,
}

pub struct AnchorContext {
    pub quorum: Quorum,
    /// Declared tolerated equivocating weight (None: none declared).
    pub equivocators: Option<u64>,
    pub slack: i64,
    pub known_through: i64,
    pub self_determined: bool,
    pub floor: Option<i64>,
    pub genesis: Option<i64>,
    pub segments: Vec<Segment>,
}

impl AnchorContext {
    pub fn parse(bytes: &[u8]) -> Self {
        let mut r = Reader::new(bytes);
        let kind = r.u8();
        let number = r.u64();
        let quorum = match kind {
            0 if number >= 1 => Quorum::Number(number),
            1 => Quorum::Majority,
            2 => Quorum::All,
            3 => Quorum::Any,
            _ => trap(),
        };
        let equivocators = r.u64();
        let slack = r.i64();
        let known_through = r.i64();
        let self_determined = match r.u8() {
            0 => false,
            1 => true,
            _ => trap(),
        };
        let floor = r.i64();
        let genesis = r.i64();
        let s = r.count(12);
        let mut segments = Vec::with_capacity(s);
        for _ in 0..s {
            let from = r.i64();
            let n = r.count(40);
            let mut signers = Vec::with_capacity(n);
            let mut weights = Vec::with_capacity(n);
            let mut total = 0u64;
            for _ in 0..n {
                signers.push(r.id());
                let weight = r.u64();
                if weight == 0 {
                    trap()
                }
                total = match total.checked_add(weight) {
                    Some(t) => t,
                    None => trap(),
                };
                weights.push(weight);
            }
            segments.push(Segment { from, signers, weights, total });
        }
        r.done();
        AnchorContext {
            quorum,
            equivocators: if equivocators == u64::MAX { None } else { Some(equivocators) },
            slack,
            known_through,
            self_determined,
            floor: if floor == NEG { None } else { Some(floor) },
            genesis: if genesis == NEG { None } else { Some(genesis) },
            segments,
        }
    }

    /// `quorumOf`: the accepting weight among signers weighing `w`.
    fn quorum_of(&self, w: u64) -> u64 {
        if w == 0 {
            return 1;
        }
        match self.quorum {
            Quorum::All => w,
            Quorum::Any => 1,
            Quorum::Majority => w / 2 + 1,
            Quorum::Number(q) => core::cmp::min(q, w),
        }
    }

    /// `equivocatorsOf`: as declared, at most `q - 1`.
    fn equivocators_of(&self, w: u64) -> u64 {
        if w == 0 {
            return 0;
        }
        let declared = self.equivocators.unwrap_or(0);
        core::cmp::min(declared, self.quorum_of(w) - 1)
    }

    /// `refuseQuorumOf`: `w - q + 1 + e` (at most `w`, as `e < q`).
    pub fn refuse_quorum_of(&self, w: u64) -> u64 {
        w - self.quorum_of(w) + 1 + self.equivocators_of(w)
    }

    fn before_genesis(&self, t: i64) -> bool {
        matches!(self.genesis, Some(g) if t < g)
    }

    fn segment_at(&self, t: i64) -> Option<&Segment> {
        if t > self.known_through {
            return None;
        }
        let mut found = None;
        for s in self.segments.iter() {
            if s.from <= t {
                found = Some(s)
            } else {
                break;
            }
        }
        found
    }
}

/// `weightedAt`: the greatest value `v` such that the signers whose value is at least `v` weigh
/// at least `need` (i64::MIN when they never do).
fn weighted_at(seg: &Segment, value_of: impl Fn(&Id) -> i64, need: u64) -> i64 {
    let mut ranked: Vec<(i64, u64)> = seg.signers.iter().zip(seg.weights.iter()).map(|(s, w)| (value_of(s), *w)).collect();
    ranked.sort_unstable_by(|a, b| b.0.cmp(&a.0));
    let mut w = 0u64;
    for (value, weight) in ranked {
        w += weight;
        if w >= need {
            return value;
        }
    }
    NEG
}

/// `hiddenRefusedThrough`: through which time an entry listed with a hidden time is refused
/// whatever its time.
fn hidden_refused_through(state: &AnchorState, ctx: &AnchorContext, id: &Id) -> i64 {
    let floor = ctx.floor.unwrap_or(NEG);
    let genesis = match ctx.genesis {
        None => NEG,
        Some(g) => sub(g, 1),
    };
    let free = core::cmp::max(floor, genesis);
    let mut through = NEG;
    for (i, seg) in ctx.segments.iter().enumerate() {
        let end = if i + 1 < ctx.segments.len() { sub(ctx.segments[i + 1].from, 1) } else { POS };
        let bound = if seg.total == 0 {
            NEG
        } else {
            weighted_at(seg, |s| state.vetoes_through(s, id, ctx.slack), ctx.refuse_quorum_of(seg.total))
        };
        if core::cmp::max(bound, free) < end {
            through = core::cmp::max(bound, sub(seg.from, 1));
            break;
        }
        through = end;
    }
    core::cmp::max(through, free)
}

/// `decideDomain` (packages/peer-session/src/log-anchors.ts) over the proposal, the other held
/// facts decided already (`decidedElsewhere`), with the jet's ratchet and quiet bound
/// (`anchorQuorumJetCall`), step for step.
pub fn decide(state: &AnchorState, ctx: &AnchorContext, ceiling: i64, held_in: &[HeldFact], proposal: &BTreeSet<Id>) -> Decision {
    let slack = ctx.slack;
    let mut facts: Vec<&HeldFact> = held_in.iter().filter(|f| proposal.contains(&f.id)).collect();
    facts.sort_unstable_by(|a, b| a.t.cmp(&b.t).then_with(|| a.id.cmp(&b.id)));
    let sealed_bound = |seg: &Segment| -> i64 {
        if seg.total == 0 {
            return NEG;
        }
        sub(weighted_at(seg, |s| state.latest(s), ctx.refuse_quorum_of(seg.total)), slack)
    };
    let mut sealed = core::cmp::min(ceiling, ctx.known_through);
    for (i, seg) in ctx.segments.iter().enumerate() {
        if seg.from > sealed {
            break;
        }
        let bound = sealed_bound(seg);
        let end = if i + 1 < ctx.segments.len() { sub(ctx.segments[i + 1].from, 1) } else { POS };
        if bound < end {
            sealed = core::cmp::min(sealed, core::cmp::max(bound, sub(seg.from, 1)));
            break;
        }
    }
    // The weight accepting and vetoing: each signer of the segment counts once, with its weight
    let tally = |seg: &Segment, aliases: &[Id], t: i64| -> (u64, u64) {
        let (mut accepts, mut vetoes) = (0u64, 0u64);
        for (s, w) in seg.signers.iter().zip(seg.weights.iter()) {
            match state.vote(s, aliases, t, slack) {
                1 => accepts += w,
                -1 => vetoes += w,
                _ => {}
            }
        }
        (accepts, vetoes)
    };

    let mut accepted = Vec::new();
    let mut refused = Vec::new();
    let mut cut = sealed;
    let mut prefix_decided = true;
    for f in facts.iter() {
        if ctx.before_genesis(f.t) {
            refused.push(f.id);
            continue;
        }
        // 0 undecided, 1 accepted, 2 refused
        let mut decision = 0u8;
        let seg = ctx.segment_at(f.t);
        if let Some(seg) = seg {
            if !ctx.self_determined || (prefix_decided && sub(f.t, 1) <= sealed) {
                let w = seg.total;
                let (accepts, vetoes) = tally(seg, &f.aliases, f.t);
                if w > 0 && accepts >= ctx.quorum_of(w) {
                    decision = 1
                } else if w > 0 && vetoes >= ctx.refuse_quorum_of(w) {
                    decision = 2
                }
            }
        }
        match decision {
            1 => accepted.push(f.id),
            2 => refused.push(f.id),
            _ => {
                if prefix_decided {
                    cut = core::cmp::min(cut, sub(f.t, 1));
                }
                prefix_decided = false;
            }
        }
    }
    // Every held alias: the proposal's facts are held, the others decided elsewhere
    let mut skip: BTreeSet<Id> = BTreeSet::new();
    for f in held_in.iter() {
        for a in f.aliases.iter() {
            skip.insert(*a);
        }
    }
    let mut listed: BTreeMap<Id, BTreeSet<Option<i64>>> = BTreeMap::new();
    for chain in state.chains.values() {
        let length = chain.usable();
        for (id, (seq, t)) in chain.listed.iter() {
            if (*seq as usize) < length {
                listed.entry(*id).or_default().insert(*t);
            }
        }
    }
    for (id, times) in listed.iter() {
        if skip.contains(id) {
            continue;
        }
        for t in times.iter() {
            let t = match t {
                None => {
                    cut = core::cmp::min(cut, hidden_refused_through(state, ctx, id));
                    continue;
                }
                Some(t) => *t,
            };
            if let Some(floor) = ctx.floor {
                if t <= floor {
                    continue;
                }
            }
            if ctx.before_genesis(t) {
                continue;
            }
            if let Some(seg) = ctx.segment_at(t) {
                if seg.total > 0 && tally(seg, core::slice::from_ref(id), t).1 >= ctx.refuse_quorum_of(seg.total) {
                    continue;
                }
            }
            cut = core::cmp::min(cut, sub(t, 1));
        }
    }
    let decided = if cut == NEG || cut == POS { None } else { Some(cut) };
    let mut waiting: Vec<Id> = Vec::new();
    let next = ctx.segment_at(match decided { None => NEG, Some(c) => add(c, 1) }).or(ctx.segments.last());
    if let Some(next) = next {
        let base = match decided {
            Some(c) => c,
            None => match facts.first() {
                None => -1,
                Some(f) => sub(f.t, 1),
            },
        };
        let target = add(add(base, 1), slack);
        for s in next.signers.iter() {
            if state.latest(s) < target {
                waiting.push(*s);
            }
        }
    }
    // The ratchet: the cut never moves below the state's
    let final_through = match decided {
        Some(c) if state.cut == NEG || c >= state.cut => c,
        _ => state.cut,
    };
    let mut quiet_above = NEG;
    for seg in ctx.segments.iter() {
        for s in seg.signers.iter() {
            quiet_above = core::cmp::max(quiet_above, sub(state.latest(s), slack));
        }
    }
    accepted.sort_unstable();
    refused.sort_unstable();
    let mut extra = Vec::new();
    put_len(&mut extra, waiting.len());
    for s in waiting.iter() {
        extra.extend_from_slice(s);
    }
    Decision { final_through, accepted, refused, quiet_above, extra }
}

/// One call of the anchor-quorum verifier on an encoded input; the encoded output.
pub fn verify_finality_bytes(input: &[u8]) -> Vec<u8> {
    let call = parse_call(input);
    let mut state = AnchorState::parse(call.state);
    let ctx = AnchorContext::parse(call.context);
    if let Some(evidence) = call.evidence {
        state.absorb(evidence);
    }
    let decision = if call.decide {
        let d = decide(&state, &ctx, call.ceiling, &call.held, &call.proposal);
        state.cut = d.final_through;
        Some(d)
    } else {
        None
    };
    write_output(&state.write(), decision.as_ref())
}

// --- Exports ---

#[no_mangle]
pub extern "C" fn alloc(len: u32) -> *mut u8 {
    let mut buf: Vec<u8> = Vec::with_capacity(len as usize);
    let ptr = buf.as_mut_ptr();
    core::mem::forget(buf);
    ptr
}

#[no_mangle]
pub unsafe extern "C" fn verify_finality(ptr: *const u8, len: u32) -> i64 {
    let input = core::slice::from_raw_parts(ptr, len as usize);
    #[cfg(feature = "sequence")]
    let out = sequence::verify_sequence_bytes(input);
    #[cfg(not(feature = "sequence"))]
    let out = verify_finality_bytes(input);
    let out = alloc::boxed::Box::leak(out.into_boxed_slice());
    (((out.as_ptr() as usize as u64) << 32) | (out.len() as u64)) as i64
}

/// The `settled-sequence` lane's verifiers: the crate's second program (feature `sequence`).
#[cfg(feature = "sequence")]
pub mod sequence;
