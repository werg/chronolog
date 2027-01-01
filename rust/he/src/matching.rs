//! Matching and scoring under a person's own key (docs/HOMOMORPHIC.md §10.4, docs/PRIVATE_COMPUTE.md §10): the asker's query, the answerer's
//! answers, one coefficient each as an LWE sample with the noise flooded over it, and their opening. The whole-number rules are `bounds.rs`'s.
//!
//! ```text
//! asker (A)                                   answerer (B)
//! ask(pk, shape, q, seed) ─── MatchQuery ───▶  take(row, period, cap, asked.len())   its own row for A's person mark, written first
//!                                              answer(shape, query, items, asked, coins)
//! open(sk, shape, answers, asked) ◀── [MatchAnswer]
//! ```
//!
//! What goes between them is the caller's to carry. Both sides refuse what is not of the shape. Nothing branches on a secret: not on the
//! key, the items, the coins or the flood.

use crate::bgv::{self, decode_residues, Ciphertext, Plaintext, PublicKey, SecretKey};
pub use crate::bounds::{take, Bounds, MatchShape, MatchTally, N};
use crate::codec::{map, Fields, Record, Val};
use crate::hash::{prf, prf_xof, Xof};
use crate::params::Set;
use crate::records::{pack_residues, unpack_residues};
use crate::ring::{intt, pack, unpack, Poly};
use crate::sample::subset_secret;
use crate::HeError;
use alloc::vec;
use alloc::vec::Vec;

type Result<T> = core::result::Result<T, HeError>;
const BAD: HeError = HeError::NotCanonical;
/// Every answer is at all four primes of B12.
const LEVEL: u8 = 4;

// ---------------------------------------------------------------------------------------------------------------------------------------
// Records (§11.1)

impl Record for MatchShape {
    fn to_val(&self) -> Val<'_> {
        map(vec![
            ("v", 1u8.into()),
            ("t", self.t.into()),
            ("d", self.d.into()),
            ("blocks", self.blocks.into()),
            ("most", self.most.into()),
            ("queryMost", self.query_most.into()),
        ])
    }
    /// Refuses a shape that §10.4 refuses.
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let shape = MatchShape {
            t: f.take("t")?.uint()?,
            d: f.take("d")?.u32()?,
            blocks: f.take("blocks")?.u32()?,
            most: f.take("most")?.u32()?,
            query_most: f.take("queryMost")?.u32()?,
        };
        f.done()?;
        shape.bounds().map_err(|_| BAD)?;
        Ok(shape)
    }
}

impl Record for MatchTally {
    fn to_val(&self) -> Val<'_> {
        map(vec![("v", 1u8.into()), ("period", self.period.into()), ("used", self.used.into())])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let tally = MatchTally { period: f.take("period")?.uint()?, used: f.take("used")?.u32()? };
        f.done()?;
        Ok(tally)
    }
}

/// What the asker sends: its public key and the encrypted query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchQuery {
    pub pk: PublicKey,
    pub ct: Ciphertext,
}
impl Record for MatchQuery {
    fn to_val(&self) -> Val<'_> {
        map(vec![("v", 1u8.into()), ("pk", self.pk.encode().into()), ("ct", self.ct.encode().into())])
    }
    /// Both records canonical. Whether they go together and with a shape is `check_query`'s.
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let pk = PublicKey::decode(&f.take("pk")?.bytes()?)?;
        let ct = Ciphertext::decode(&f.take("ct")?.bytes()?)?;
        f.done()?;
        Ok(MatchQuery { pk, ct })
    }
}

/// One answer: coefficient `k` of the product, as `(α, β)` with β + ⟨α, s⟩ = m_k + t·(v_k + F) modulo Q.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchAnswer {
    pub kid: [u8; 32],
    pub t: u64,
    pub k: u16,
    /// `α`, N values for each prime, not in the NTT domain.
    pub a: Poly,
    /// `β`, one residue for each prime.
    pub b: [u32; 4],
}
impl Record for MatchAnswer {
    fn to_val(&self) -> Val<'_> {
        map(vec![
            ("v", 1u8.into()),
            ("kid", (&self.kid).into()),
            ("t", self.t.into()),
            ("k", self.k.into()),
            ("a", pack(&self.a).into()),
            ("b", pack_residues(Set::B12, &self.b).into()),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let (kid, t, k) = (f.take("kid")?.fixed()?, f.take("t")?.uint()?, f.take("k")?.u16()?);
        let a = unpack(Set::B12, LEVEL, false, &f.take("a")?.bytes()?)?;
        let b = unpack_residues(Set::B12, LEVEL, 1, &f.take("b")?.bytes()?)?;
        f.done()?;
        if k as u32 >= N || !(t == 1 << 16 || t == 1 << 24 || t == 1 << 32) {
            return Err(BAD);
        }
        Ok(MatchAnswer { kid, t, k, a, b: [b[0], b[1], b[2], b[3]] })
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// The asker

/// The query for `q`, `d` entries each at most `queryMost` in absolute value, encrypted in reverse under the asker's own B12 key with the
/// fresh coins `seed`.
pub fn ask(pk: &PublicKey, shape: &MatchShape, q: &[i32], seed: &[u8; 32]) -> Result<MatchQuery> {
    shape.bounds()?;
    if (pk.set(), pk.s(), pk.t()) != (Set::B12, 1, shape.t) {
        return Err(HeError::Set);
    }
    let most = shape.query_most as i64;
    if q.len() != shape.d as usize || q.iter().any(|x| (*x as i64).abs() > most) {
        return Err(HeError::Value);
    }
    let reversed: Vec<i32> = q.iter().rev().copied().collect();
    let ct = bgv::encrypt(pk, &Plaintext::new(Set::B12, shape.t, &reversed)?, seed)?;
    Ok(MatchQuery { pk: pk.clone(), ct })
}

/// The answers to the items `asked`, all from one product, and the key used up: after this nothing computed from a score may go back to the
/// answerer under the same key (§10.3). One `(score, noise)` for each, the score being the dot product of the query with that item.
///
/// Refuses an answer of another key or `t`, one at another place than the item asked for, or one whose noise is above `R`. That is no check of the
/// answerer: `(0, e_j)` has no noise and opens to the key's `s_j`.
pub fn open(sk: SecretKey, shape: &MatchShape, answers: &[MatchAnswer], asked: &[u32]) -> Result<Vec<(i64, u128)>> {
    let bounds = shape.bounds()?;
    check_asked(shape, asked)?;
    if (sk.shape().set, sk.shape().t) != (Set::B12, shape.t) {
        return Err(HeError::Set);
    }
    if answers.len() != asked.len() {
        return Err(HeError::Job);
    }
    let s = subset_secret(Set::B12, sk.sigma()).0;
    let mut out = Vec::with_capacity(answers.len());
    for (answer, item) in answers.iter().zip(asked) {
        if answer.kid != *sk.kid() || answer.t != shape.t {
            return Err(HeError::Set);
        }
        if answer.k as u32 != place(shape, *item) {
            return Err(HeError::Job);
        }
        let phase: Vec<u32> = answer.a.parts().zip(answer.b).map(|((m, a), b)| {
            a.iter().zip(&s).fold(b, |x, (a, s)| m.add(x, m.mul(*a, m.reduce_i64(*s as i64))))
        }).collect();
        let (score, noise) = decode_residues(Set::B12, LEVEL, shape.t, &phase);
        if noise > bounds.room {
            return Err(HeError::Bound);
        }
        out.push((score, noise));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// The answerer

/// Whether the answerer takes a query of this shape: a key of B12, of one person and of the shape's `t`; a ciphertext of it at level 4 whose
/// bound is that of a fresh encryption. Nothing else of it is read, and nothing else is needed: what an answer tells does not depend on it.
pub fn check_query(shape: &MatchShape, query: &MatchQuery) -> Result<()> {
    shape.bounds()?;
    let MatchQuery { pk, ct } = query;
    if (pk.set(), pk.s(), pk.t()) != (Set::B12, 1, shape.t) || !ct.is_of(pk) {
        return Err(HeError::Set);
    }
    if ct.level != LEVEL {
        return Err(HeError::Level);
    }
    if ct.nu != bgv::nu_fresh(Set::B12, 1) {
        return Err(HeError::Bound);
    }
    ct.check()
}

/// The items asked for: strictly rising, at least one, each below `blocks`.
fn check_asked(shape: &MatchShape, asked: &[u32]) -> Result<()> {
    crate::codec::ascending(asked).map_err(|_| HeError::Job)?;
    if asked.last().is_some_and(|i| *i < shape.blocks) { Ok(()) } else { Err(HeError::Job) }
}
/// The coefficient of item `i`.
fn place(shape: &MatchShape, i: u32) -> u32 {
    i * shape.d + shape.d - 1
}

/// `ĉ = mul_plain(ct, V) + encrypt(pk, 0, PRF(coins, "match-zero"))`, with `V` the items one after the other, then each asked item's coefficient
/// extracted and flooded. `items` has at most `blocks·d` entries, each at most `most` in absolute value; those not given are zero.
///
/// Whoever calls it has counted `asked.len()` answers against the asker's person mark with `take`, and written that down, before the answers go
/// out. `coins` are fresh for each call.
pub fn answer(shape: &MatchShape, query: &MatchQuery, items: &[i32], asked: &[u32], coins: &[u8; 32]) -> Result<Vec<MatchAnswer>> {
    let bounds = shape.bounds()?;
    check_query(shape, query)?;
    check_asked(shape, asked)?;
    let most = shape.most as i64;
    // The answerer's own data: that it may see which entry is out of range
    if items.len() > (shape.blocks * shape.d) as usize || items.iter().any(|x| (*x as i64).abs() > most) {
        return Err(HeError::Value);
    }
    let (pk, t) = (&query.pk, shape.t);
    let product = bgv::mul_plain(&query.ct, &Plaintext::new(Set::B12, t, items)?)?;
    let zero = bgv::encrypt(pk, &Plaintext::new(Set::B12, t, &[])?, &prf(coins, "match-zero", &[]))?;
    let sum = bgv::add(&product, &zero)?;
    let (mut c0, mut c1) = (sum.c0, sum.c1);
    intt(&mut c0);
    intt(&mut c1);
    Ok(asked.iter().map(|i| {
        let k = place(shape, *i) as u16;
        let flood = flood(bounds.flood, &mut prf_xof(coins, "match-flood", &k.to_le_bytes()));
        let (a, b) = extract(&c0, &c1, k, t, flood);
        MatchAnswer { kid: *pk.kid(), t, k, a, b }
    }).collect())
}

/// Coefficient `k` of `(c0, c1)`, both out of the NTT domain, as `(α, β)` with β + ⟨α, s⟩ = (c0 + c1·s)_k + t·F.
///
/// (c1·s)_k = Σ_{j ≤ k} c1_{k−j}·s_j − Σ_{j > k} c1_{N+k−j}·s_j, since X^N = −1. Which `j` is which is public.
pub fn extract(c0: &Poly, c1: &Poly, k: u16, t: u64, flood: i128) -> (Poly, [u32; 4]) {
    let (n, k) = (N as usize, k as usize);
    let mut a = Poly::zero(Set::B12, LEVEL, false);
    for ((m, out), (_, c)) in a.parts_mut().zip(c1.parts()) {
        for (j, out) in out.iter_mut().enumerate() {
            *out = if j <= k { c[k - j] } else { m.neg(c[n + k - j]) };
        }
    }
    let mut b = [0; 4];
    for (b, (m, c)) in b.iter_mut().zip(c0.parts()) {
        *b = m.add(c[k], m.mul(m.reduce(t), m.reduce_i128(flood)));
    }
    (a, b)
}

/// `Flood(B, stream)`: uniform in [−B, B]. Reads ⌈w/8⌉ bytes with w = bitlen(2B), keeps the low w bits, and reads again while they are above 2B.
/// What is thrown away says nothing of what is kept.
pub fn flood(b: u128, stream: &mut Xof) -> i128 {
    // B < 2^88 for every shape, so 2B and the value fit
    let top = 2 * b;
    let w = 128 - top.leading_zeros();
    let mask = if w == 128 { u128::MAX } else { (1 << w) - 1 };
    loop {
        let mut le = [0u8; 16];
        stream.fill(&mut le[..w.div_ceil(8) as usize]);
        let x = u128::from_le_bytes(le) & mask;
        if x <= top {
            return x as i128 - b as i128;
        }
    }
}
