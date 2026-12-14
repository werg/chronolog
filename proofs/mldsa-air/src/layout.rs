//! The fixed layout of a batch of `n` signatures: which row of which table handles what, and the
//! byte-memory keys and owner counts of every sponge slot. The layout depends only on the batch
//! [`Shape`], so every key and multiplicity sits in preprocessed columns and each key has one
//! structural owner.
//!
//! Signatures come in key groups of `per_key` consecutive signatures under one public key. A
//! group's first signature (its *leader*) carries the key-derived work once: `tr = H(pk)`, the
//! K·L ExpandA runs, the `t1` decoding and the forward NTT of `t1·2^d`. Every signature of the
//! group uses it. Key-derived byte-memory and `V` keys are named by the leader's index.

use crate::common::keys;
use crate::mldsa::{
    shake, SpongeRun, Witness, CTILDE_BYTES, EA_BLOCKS, HINT_OFFSET, K, L, PK_BYTES, SHAKE128_RATE,
    SHAKE256_RATE, SIG_BYTES,
};

pub const SLOTS: usize = 168;
pub const STMT_DOMAIN: &[u8; 26] = b"chronolog/mldsa65-batch/v1";

/// A sponge input byte: owned or used byte memory, or a constant.
#[derive(Clone, Copy, Debug)]
pub enum Src {
    /// `count` is `-uses` for the owner, `+1` for a use.
    Data { key: u32, count: i32 },
    Const(u8),
}

/// Which SHAKE run a sponge row belongs to. `Tr` and `Ea` name a key group by its leader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Run {
    Tr(usize),
    Ea(usize, usize, usize),
    Sib(usize),
    Ct(usize),
    Sd(usize),
    Stmt,
}

#[derive(Clone, Debug)]
pub struct SpongeRow {
    pub run: Run,
    pub perm: usize,
    pub first: bool,
    pub digest: bool,
    pub key_in: [u32; SLOTS],
    pub m_in: [i32; SLOTS],
    pub out_base: u32,
    pub m_out: [i32; SLOTS],
}

struct Spec {
    run: Run,
    rate: usize,
    msg: Vec<Src>,
    out_len: usize,
    /// Output slots of the last permutation: (base key, count) for slots `0..count.len()`.
    out: Option<(u32, Vec<i32>)>,
    /// Every permutation's whole rate is output byte memory (ExpandA, SampleInBall).
    out_all: Option<Box<dyn Fn(usize, usize) -> (u32, i32)>>,
    digest: bool,
}

fn pk_count(n: usize) -> i32 {
    if n < 32 {
        -((K * L) as i32)
    } else {
        -1
    }
}
fn sig_count(n: usize) -> i32 {
    if n < CTILDE_BYTES {
        -2
    } else {
        -1
    }
}

fn header(n: usize) -> Vec<u8> {
    let mut h = STMT_DOMAIN.to_vec();
    h.extend_from_slice(&(n as u32).to_le_bytes());
    h.extend_from_slice(&[0, 0]);
    h
}

fn specs(n: usize, per_key: usize) -> Vec<Spec> {
    let mut v = Vec::new();
    for s in 0..n {
        if s % per_key == 0 {
            key_specs(&mut v, s, per_key);
        }
        sig_specs(&mut v, s);
    }
    let mut msg: Vec<Src> = header(n).into_iter().map(Src::Const).collect();
    for s in 0..n {
        let lead = s - s % per_key;
        msg.extend((0..64).map(|o| Src::Data { key: keys::stmt(lead, o), count: 1 }));
        msg.extend((0..64).map(|o| Src::Data { key: keys::stmt(s, 64 + o), count: -1 }));
        msg.extend((0..64).map(|o| Src::Data { key: keys::stmt(s, 128 + o), count: 1 }));
    }
    v.push(Spec { run: Run::Stmt, rate: SHAKE256_RATE, msg, out_len: 64, out: None, out_all: None, digest: true });
    v
}

/// The key-derived runs of the group led by signature `s`: `tr` (owning the 64 `tr` bytes for
/// the group's `per_key` statement entries) and the K·L ExpandA runs.
fn key_specs(v: &mut Vec<Spec>, s: usize, per_key: usize) {
    v.push(Spec {
        run: Run::Tr(s),
        rate: SHAKE256_RATE,
        msg: (0..PK_BYTES).map(|i| Src::Data { key: keys::pk(s, i), count: pk_count(i) }).collect(),
        out_len: 64,
        out: Some((keys::stmt(s, 0), vec![-(per_key as i32); 64])),
        out_all: None,
        digest: false,
    });
    for i in 0..K {
        for j in 0..L {
            let mut msg: Vec<Src> = (0..32).map(|b| Src::Data { key: keys::pk(s, b), count: 1 }).collect();
            msg.push(Src::Const(j as u8));
            msg.push(Src::Const(i as u8));
            v.push(Spec {
                run: Run::Ea(s, i, j),
                rate: SHAKE128_RATE,
                msg,
                out_len: EA_BLOCKS * SHAKE128_RATE,
                out: None,
                out_all: Some(Box::new(move |perm, slot| (keys::ea(s, i, j, perm * SHAKE128_RATE + slot), -1))),
                digest: false,
            });
        }
    }
}

/// The per-signature runs: SampleInBall, `c̃'` and `sd`.
fn sig_specs(v: &mut Vec<Spec>, s: usize) {
    v.push(Spec {
        run: Run::Sib(s),
        rate: SHAKE256_RATE,
        msg: (0..CTILDE_BYTES).map(|b| Src::Data { key: keys::ctilde(s, b), count: 1 }).collect(),
        out_len: SHAKE256_RATE,
        out: None,
        out_all: Some(Box::new(move |_perm, slot| (keys::sib(s, slot), -1))),
        digest: false,
    });
    let mut ct: Vec<Src> = (0..64).map(|o| Src::Data { key: keys::stmt(s, 64 + o), count: 1 }).collect();
    ct.extend((0..K * 128).map(|b| Src::Data { key: keys::w1e(s, b), count: 1 }));
    v.push(Spec {
        run: Run::Ct(s),
        rate: SHAKE256_RATE,
        msg: ct,
        out_len: CTILDE_BYTES,
        out: Some((keys::ctilde(s, 0), vec![1; CTILDE_BYTES])),
        out_all: None,
        digest: false,
    });
    v.push(Spec {
        run: Run::Sd(s),
        rate: SHAKE256_RATE,
        msg: (0..SIG_BYTES).map(|b| Src::Data { key: keys::sig(s, b), count: sig_count(b) }).collect(),
        out_len: 64,
        out: Some((keys::stmt(s, 128), vec![-1; 64])),
        out_all: None,
        digest: false,
    });
}

fn konst(v: u8) -> (u32, i32) {
    (keys::konst(v), 1)
}

fn spec_rows(spec: &Spec) -> Vec<SpongeRow> {
    let rate = spec.rate;
    let mut padded: Vec<Src> = spec.msg.clone();
    padded.push(Src::Const(0x1f));
    while padded.len() % rate != 0 {
        padded.push(Src::Const(0));
    }
    match padded.last_mut().unwrap() {
        Src::Const(c) => *c ^= 0x80,
        Src::Data { .. } => unreachable!(),
    }
    let absorb = padded.len() / rate;
    let perms = absorb + spec.out_len.div_ceil(rate) - 1;
    (0..perms)
        .map(|t| {
            let mut key_in = [0u32; SLOTS];
            let mut m_in = [0i32; SLOTS];
            for slot in 0..SLOTS {
                let src = if t < absorb && slot < rate { padded[t * rate + slot] } else { Src::Const(0) };
                let (k, m) = match src {
                    Src::Data { key, count } => (key, count),
                    Src::Const(c) => konst(c),
                };
                key_in[slot] = k;
                m_in[slot] = m;
            }
            let mut out_base = 0;
            let mut m_out = [0i32; SLOTS];
            if let Some(f) = &spec.out_all {
                // Squeezed output starts with the last absorbing permutation.
                if t + 1 >= absorb {
                    let p = t + 1 - absorb;
                    out_base = f(p, 0).0;
                    for (slot, m) in m_out.iter_mut().enumerate().take(rate) {
                        *m = f(p, slot).1;
                    }
                }
            }
            if let Some((base, counts)) = &spec.out {
                if t + 1 == perms {
                    out_base = *base;
                    m_out[..counts.len()].copy_from_slice(counts);
                }
            }
            SpongeRow {
                run: spec.run,
                perm: t,
                first: t == 0,
                digest: spec.digest && t + 1 == perms,
                key_in,
                m_in,
                out_base,
                m_out,
            }
        })
        .collect()
}

/// Per-key and per-signature row counts of the other tables. Butterflies: the forward NTTs of
/// `t1·2^d` (K polynomials) per key; z (L), `−c` (1) and the inverse NTTs (K) per signature.
pub const BFLY_PER_KEY: usize = K * 1024;
pub const BFLY_PER_SIG: usize = (L + 1 + K) * 1024;
pub const PW_PER_SIG: usize = K * 256;
pub const SAMPLE_PER_KEY: usize = K * L * crate::mldsa::EA_CANDIDATES;
pub const T1_PER_KEY: usize = K * 64;
pub const Z_PER_SIG: usize = L * 128;
pub const STEP_PER_SIG: usize = crate::mldsa::SIB_POSITIONS;
pub const MEM_PER_SIG: usize = 256;
pub const HINT_PER_SIG: usize = crate::mldsa::OMEGA;
pub const USEHINT_PER_SIG: usize = K * 128;

/// A batch shape: `n` signatures, either under `n` keys (one per signature, the default) or all
/// under one key. Only these two kinds are pinned; a proof's envelope names the kind.
///
/// The two kinds coincide at `n = 1`. Distinct keys do not have to differ: a batch whose keys
/// repeat proves under [`Shape::distinct`] too, paying the key-derived work per signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Shape {
    pub n: usize,
    pub single_key: bool,
}

impl Shape {
    /// The envelope's shape byte for distinct keys.
    pub const KIND_DISTINCT: u8 = 0;
    /// The envelope's shape byte for one key.
    pub const KIND_SINGLE_KEY: u8 = 1;

    pub const fn distinct(n: usize) -> Self {
        Shape { n, single_key: false }
    }
    pub const fn single_key(n: usize) -> Self {
        Shape { n, single_key: true }
    }
    /// The cheapest pinned shape for these checks: one key if every `pk` is the same (and there
    /// are at least two), else distinct.
    pub fn of<M, S>(entries: &[(Vec<u8>, M, S)]) -> Self {
        let one = entries.len() > 1 && entries.iter().all(|e| e.0 == entries[0].0);
        Shape { n: entries.len(), single_key: one }
    }
    pub const fn kind(&self) -> u8 {
        if self.single_key {
            Shape::KIND_SINGLE_KEY
        } else {
            Shape::KIND_DISTINCT
        }
    }
    pub fn from_kind(kind: u8, n: usize) -> Option<Self> {
        match kind {
            Shape::KIND_DISTINCT => Some(Shape::distinct(n)),
            Shape::KIND_SINGLE_KEY => Some(Shape::single_key(n)),
            _ => None,
        }
    }
    /// Signatures per key group.
    pub const fn per_key(&self) -> usize {
        if self.single_key {
            self.n
        } else {
            1
        }
    }
    /// The same layout (and so the same preprocessed data and pinned key): one key at `n = 1` is
    /// distinct keys.
    pub const fn canonical(&self) -> Self {
        Shape { n: self.n, single_key: self.single_key && self.n > 1 }
    }
}

impl From<usize> for Shape {
    /// `n` signatures under distinct keys.
    fn from(n: usize) -> Self {
        Shape::distinct(n)
    }
}

pub struct Layout {
    pub n: usize,
    /// Signatures per key group: groups are `per_key` consecutive signatures, each led by its
    /// first. 1 for distinct keys, `n` for one key.
    pub per_key: usize,
    pub sponge: Vec<SpongeRow>,
}

impl Layout {
    /// `n` signatures under distinct keys.
    pub fn new(n: usize) -> Self {
        Layout::grouped(n, 1)
    }
    pub fn for_shape(shape: Shape) -> Self {
        Layout::grouped(shape.n, shape.per_key())
    }
    /// `n` signatures in key groups of `per_key` (which divides `n`). Every table supports any
    /// such grouping; [`Shape`] pins `per_key ∈ {1, n}`. Groups have one size because ExpandA's
    /// dynamic owner count (`tables::sample`) is a table constant.
    pub fn grouped(n: usize, per_key: usize) -> Self {
        assert!(n >= 1 && n <= crate::common::MAX_SIGS);
        assert!(per_key >= 1 && n % per_key == 0, "key groups of {per_key} do not divide {n}");
        let sponge = specs(n, per_key).iter().flat_map(spec_rows).collect();
        Layout { n, per_key, sponge }
    }
    pub fn perms(&self) -> usize {
        self.sponge.len()
    }
    /// Key groups.
    pub fn keys(&self) -> usize {
        self.n / self.per_key
    }
    /// The leader of signature `s`'s key group, which names the group's key-derived keys.
    pub fn lead(&self, s: usize) -> usize {
        s - s % self.per_key
    }
    /// The leader of key group `g`.
    pub fn leader(&self, g: usize) -> usize {
        g * self.per_key
    }
}

/// Keccak-f permutations of a batch of `n` signatures in key groups of `per_key`, without
/// building the layout: `tr` (15) and ExpandA (30 × 5) per key; SampleInBall (1), `c̃'` (7) and
/// `sd` (25) per signature; the statement run.
pub fn perm_count(n: usize, per_key: usize) -> usize {
    let blocks = |len: usize, rate: usize, out: usize| (len + 1).div_ceil(rate) + out.div_ceil(rate) - 1;
    let tr = blocks(PK_BYTES, SHAKE256_RATE, 64);
    let ea = K * L * blocks(34, SHAKE128_RATE, EA_BLOCKS * SHAKE128_RATE);
    let sib = blocks(CTILDE_BYTES, SHAKE256_RATE, SHAKE256_RATE);
    let ct = blocks(64 + K * 128, SHAKE256_RATE, CTILDE_BYTES);
    let sd = blocks(SIG_BYTES, SHAKE256_RATE, 64);
    let stmt = blocks(STMT_DOMAIN.len() + 6 + 192 * n, SHAKE256_RATE, 64);
    (n / per_key) * (tr + ea) + n * (sib + ct + sd) + stmt
}

/// A batch's witnesses plus the statement sponge over them.
pub struct Batch {
    pub wits: Vec<Witness>,
    pub stmt: SpongeRun,
    pub digest: [u8; 64],
}

impl Batch {
    pub fn new(wits: Vec<Witness>) -> Self {
        let msg = statement_message(&wits);
        let stmt = shake(SHAKE256_RATE, &msg, 64);
        let digest = stmt.output.clone().try_into().unwrap();
        Batch { wits, stmt, digest }
    }
    pub fn run(&self, r: Run) -> &SpongeRun {
        match r {
            Run::Tr(s) => &self.wits[s].tr,
            Run::Ea(s, i, j) => &self.wits[s].ea[i * L + j],
            Run::Sib(s) => &self.wits[s].sib,
            Run::Ct(s) => &self.wits[s].ct,
            Run::Sd(s) => &self.wits[s].sd,
            Run::Stmt => &self.stmt,
        }
    }
}

/// The statement the batch proof commits to:
/// `SHAKE256(STMT_DOMAIN ‖ u32le(n) ‖ 0 0 ‖ (tr_i ‖ µ_i ‖ sd_i)…, 64)`.
pub fn statement_message(wits: &[Witness]) -> Vec<u8> {
    let mut msg = header(wits.len());
    for w in wits {
        msg.extend_from_slice(&w.tr.output);
        msg.extend_from_slice(&w.mu);
        msg.extend_from_slice(&w.sd.output);
    }
    msg
}

/// The per-signature statement entry `(tr, µ, sd)` with `tr = SHAKE256(pk, 64)` and
/// `sd = SHAKE256(sig, 64)`.
pub fn statement_entry(pk: &[u8], mu: &[u8; 64], sig: &[u8]) -> [u8; 192] {
    let mut e = [0u8; 192];
    e[..64].copy_from_slice(&shake(SHAKE256_RATE, pk, 64).output);
    e[64..128].copy_from_slice(mu);
    e[128..].copy_from_slice(&shake(SHAKE256_RATE, sig, 64).output);
    e
}

/// `D` over statement entries: `SHAKE256(STMT_DOMAIN ‖ u32le(n) ‖ 0 0 ‖ entries…, 64)`.
pub fn digest_of_entries(entries: &[[u8; 192]]) -> [u8; 64] {
    let mut msg = header(entries.len());
    for e in entries {
        msg.extend_from_slice(e);
    }
    shake(SHAKE256_RATE, &msg, 64).output.try_into().unwrap()
}

/// One `D` per chunk of `chunk` consecutive entries (the last chunk may be shorter), as the
/// authenticate journal commits them: one circuit proof per chunk.
pub fn chunk_digests(entries: &[[u8; 192]], chunk: usize) -> Vec<[u8; 64]> {
    assert!(chunk >= 1);
    entries.chunks(chunk).map(digest_of_entries).collect()
}

/// The digest a verifier recomputes from `(pk, µ, sig)` triples without the circuit.
pub fn statement_digest(entries: &[(Vec<u8>, [u8; 64], Vec<u8>)]) -> [u8; 64] {
    let mut msg = header(entries.len());
    for (pk, mu, sig) in entries {
        msg.extend_from_slice(&shake(SHAKE256_RATE, pk, 64).output);
        msg.extend_from_slice(mu);
        msg.extend_from_slice(&shake(SHAKE256_RATE, sig, 64).output);
    }
    shake(SHAKE256_RATE, &msg, 64).output.try_into().unwrap()
}

#[allow(dead_code)]
const _: () = assert!(HINT_OFFSET + 61 == SIG_BYTES);

#[cfg(test)]
mod tests {
    use super::*;

    /// Permutations and Keccak rows per shape (`cargo test --release --lib shape_costs`). The
    /// zk-b2 memory target is at most 16384 Keccak rows.
    #[test]
    fn shape_costs() {
        let rows = |perms: usize| crate::tables::keccak::height(perms);
        // (n, per_key, permutations, Keccak rows)
        let expect = [
            (3, 1, 599, 16384),
            (3, 3, 269, 8192),
            (6, 6, 372, 16384),
            (10, 10, 510, 16384),
            (13, 13, 613, 16384),
            (15, 15, 682, 16384),
            (16, 16, 716, 32768),
            (13, 1, 2593, 65536),
            (1, 1, 200, 8192),
        ];
        for (n, per_key, perms, krows) in expect {
            let built = Layout::grouped(n, per_key).perms();
            eprintln!("n={n:2} per_key={per_key:2}: perms {built:5} keccak rows {:6}", rows(built));
            assert_eq!(perm_count(n, per_key), built, "n={n} per_key={per_key}: formula vs layout");
            assert_eq!((built, rows(built)), (perms, krows), "n={n} per_key={per_key}");
        }
        // One key at n = 1 is the distinct layout.
        assert_eq!(Shape::single_key(1).canonical(), Shape::distinct(1));
        assert_eq!(Layout::for_shape(Shape::single_key(1)).perms(), Layout::new(1).perms());
        // A single-key group pays the key-derived work once: 165 + 33·n + statement.
        assert_eq!(perm_count(13, 13), 165 + 33 * 13 + 19);
    }
}
