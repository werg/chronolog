//! Labelled keys (docs/HOMOMORPHIC.md §6): a public key known in advance, whose secret is published once its condition holds.

use crate::ceremony::{label_seed, part_counts, rank16, window_leaf, window_lid, windows_per_day, PartProof};
use crate::codec::{LkemCt, Record};
use crate::committee::Committee;
use crate::hash::{h, prf, xof};
use crate::params::{params, Set};
use crate::ring::{intt, modulus, ntt, pack, pack_words, pointwise, unpack, unpack_words, Modulus, Poly};
use crate::sample::{cbd21, subset_secret, ternary};
use alloc::vec::Vec;

/// A message has 32 bytes, in the first coefficients.
pub const MESSAGE_BITS: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LkPublic {
    pub lid: [u8; 32],
    /// `b̂`.
    pub b: Poly,
    pub pkid: [u8; 32],
    /// `â`, which follows from the label.
    a: Poly,
}
/// What the revealed seeds of all subsets add up to. Of no use before the last of them is out, and public from then on.
pub struct LkSecret {
    lid: [u8; 32],
    /// `NTT(s)`.
    s: Poly,
}

fn crs(lid: &[u8; 32]) -> Poly {
    Poly::uniform(Set::L10, 1, |_| xof("lk-crs", lid))
}
fn lift<T: Copy + Into<i64>>(v: &[T]) -> Poly {
    let mut p = Poly::lift(Set::L10, 1, v);
    ntt(&mut p);
    p
}
/// `−â ⊙ NTT(s) + NTT(e)`.
fn public_part(a: &Poly, s: &Poly, e: &Poly) -> Poly {
    let mut b = pointwise(a, s);
    b.negate();
    b.add_assign(e);
    b
}
impl LkPublic {
    fn new(lid: &[u8; 32], a: Poly, b: Poly) -> Self {
        let pkid = h("lk-pk", &[&lid[..], &pack(&b)].concat());
        LkPublic { lid: *lid, b, pkid, a }
    }
    /// From the packed `b̂` of a label whose `pkid` was settled; the caller holds it against that.
    pub fn from_bytes(lid: &[u8; 32], b: &[u8]) -> Result<Self, crate::HeError> {
        Ok(LkPublic::new(lid, crs(lid), unpack(Set::L10, 1, true, b)?))
    }
}

/// `b̂_A`, from the subset's seed for this label.
pub fn lk_part(lid: &[u8; 32], seed: &[u8; 32]) -> Poly {
    part(&crs(lid), seed)
}
fn part(a: &Poly, seed: &[u8; 32]) -> Poly {
    let (s, e) = subset_secret(Set::L10, seed);
    public_part(a, &lift(&s), &lift(&e))
}
/// What a member of the subset posts for it (§11.2).
pub fn lk_part_digest(rank: u32, part: &Poly) -> [u8; 32] {
    h("lk-part", &[&rank16(rank)[..], &pack(part)].concat())
}
/// The sum of the parts of all subsets. Panics unless each is as `lk_part` or `unpack(L10, 1, true, ·)` gives it.
pub fn lk_public(lid: &[u8; 32], parts: &[Poly]) -> LkPublic {
    let mut b = Poly::zero(Set::L10, 1, true);
    parts.iter().for_each(|p| b.add_assign(p));
    LkPublic::new(lid, crs(lid), b)
}

/// The leaves of a seat's `HeDayRoot` (§6.3): for each of its subsets in the order given, which must be that of their ranks, the windows of the day.
/// `seeds` are the ranks with `seed_A` of each. `ceremony::day_root` and `day_path` go on from here. Refuses a `window_ms` that does not divide a
/// day.
pub fn day_leaves(
    eid: &[u8; 32],
    domain: &[u8; 32],
    window_ms: u32,
    day: u64,
    seeds: &[(u32, [u8; 32])],
) -> Result<Vec<[u8; 32]>, crate::HeError> {
    let per_day = windows_per_day(window_ms)?;
    let mut leaves = alloc::vec![[0; 32]; seeds.len() * per_day as usize];
    // By windows, so that `â` of each is drawn once for all subsets
    for w in 0..per_day {
        let lid = window_lid(eid, domain, window_ms, day, w);
        let a = crs(&lid);
        for (i, (rank, seed_a)) in seeds.iter().enumerate() {
            leaves[i * per_day as usize + w as usize] = window_leaf(*rank, w, &pack(&part(&a, &label_seed(seed_a, &lid))));
        }
    }
    Ok(leaves)
}
/// A window's public key, from the packed part of every subset in the order of their ranks, each with its proofs. Refused unless every part counts
/// (`ceremony::part_counts`). The caller answers for the roots: that the log has them for these seats, this domain and this day.
pub fn window_public(
    c: &Committee,
    eid: &[u8; 32],
    domain: &[u8; 32],
    window_ms: u32,
    day: u64,
    window: u32,
    parts: &[(Vec<u8>, Vec<PartProof>)],
) -> Result<LkPublic, crate::HeError> {
    let per_day = windows_per_day(window_ms)?;
    let all = parts.len() == c.subsets() as usize;
    if !all || !(0..).zip(parts).all(|(rank, (part, proofs))| part_counts(c, rank, window, per_day, part, proofs)) {
        return Err(crate::HeError::Committee);
    }
    let parts = parts.iter().map(|(part, _)| unpack(Set::L10, 1, true, part)).collect::<Result<Vec<_>, _>>()?;
    Ok(lk_public(&window_lid(eid, domain, window_ms, day, window), &parts))
}

/// Seals a subset's seed for the label `lid` to a label of the next epoch (§6.7): `bytes(LkemCt) ‖ (seed ⊕ stream of K)`. Every member of the subset gets
/// the same bytes, which is what the rule of `f + 1` settles. So K masks one message, ever.
pub fn lk_reseal(seed_a: &[u8; 32], lid: &[u8; 32], next: &LkPublic) -> Vec<u8> {
    let m = prf(seed_a, "reseal", &[&lid[..], &next.lid].concat());
    let (ct, key) = lk_encaps(next, &m);
    [&ct.encode()[..], &reseal_mask(&key, &label_seed(seed_a, lid))].concat()
}
/// The seed for the old label, once the next one is open. None if the bytes are none of `lk_reseal`'s for this label.
pub fn lk_reseal_open(sk: &LkSecret, pk: &LkPublic, sealed: &[u8]) -> Option<[u8; 32]> {
    let (ct, masked) = sealed.split_last_chunk::<32>()?;
    Some(reseal_mask(&lk_decaps(sk, pk, &LkemCt::decode(ct).ok()?)?, masked))
}
fn reseal_mask(key: &[u8; 32], x: &[u8; 32]) -> [u8; 32] {
    let stream: [u8; 32] = xof("reseal-stream", key).take();
    core::array::from_fn(|i| x[i] ^ stream[i])
}
/// What a member of the subset posts for it.
pub fn reseal_digest(rank: u32, sealed: &[u8]) -> [u8; 32] {
    h("reseal-msg", &[&rank16(rank)[..], sealed].concat())
}

/// The pair from the seeds of all subsets. The NTT is linear, so transforming the sums once gives the very key that the parts add up to.
pub fn lk_secret(lid: &[u8; 32], seeds: &[[u8; 32]]) -> (LkSecret, LkPublic) {
    let n = params(Set::L10).n;
    // At most 715 subsets: ‖s‖∞ ≤ 715 and ‖e‖∞ ≤ 21·715
    let (mut s, mut e) = (alloc::vec![0i32; n], alloc::vec![0i32; n]);
    for seed in seeds {
        let (s_a, e_a) = subset_secret(Set::L10, seed);
        s.iter_mut().zip(s_a).for_each(|(s, x)| *s += x as i32);
        e.iter_mut().zip(e_a).for_each(|(e, x)| *e += x as i32);
    }
    let (a, s) = (crs(lid), lift(&s));
    let b = public_part(&a, &s, &lift(&e));
    (LkSecret { lid: *lid, s }, LkPublic::new(lid, a, b))
}

/// Seals 32 fresh random bytes `m` to the label, and gives the key that follows from them.
pub fn lk_encaps(pk: &LkPublic, m: &[u8; 32]) -> (LkemCt, [u8; 32]) {
    let n = params(Set::L10).n;
    let q = modulus(Set::L10, 0);
    // One stream, read in this order
    let mut coins = xof("lk-coins", &[&pk.lid[..], &pk.pkid, m].concat());
    let u = lift(&ternary(n, &mut coins));
    let e1 = lift(&cbd21(n, &mut coins));
    let e0 = cbd21(MESSAGE_BITS, &mut coins);

    let mut c1 = pointwise(&pk.a, &u);
    c1.add_assign(&e1);
    let mut c0 = pointwise(&pk.b, &u);
    intt(&mut c0);
    let c0: Vec<u32> = (0..MESSAGE_BITS)
        .map(|j| {
            let bit = (m[j / 8] >> (j % 8) & 1) as u32;
            // (q − 1)/2 + 21 is far below q
            q.add(c0.r[j], q.reduce_i64(e0[j] as i64 + (q.q / 2 * bit) as i64))
        })
        .collect();

    let ct = LkemCt { lid: pk.lid, c1: pack(&c1), c0: pack_words(q.q, &c0) };
    let key = key_of(m, &ct);
    (ct, key)
}
/// The whole ciphertext goes into the key.
fn key_of(m: &[u8; 32], ct: &LkemCt) -> [u8; 32] {
    h("lk-key", &[&m[..], &ct.box_id()].concat())
}
impl LkemCt {
    /// `boxId`, under which the `he` program says what a sealed field opens to (§7.5).
    pub fn box_id(&self) -> [u8; 32] {
        h("lk-ct", &self.encode())
    }
}

/// The key, or nothing unless `ct` is the one ciphertext that its message and coins give. So the answer is a function of `ct` alone.
///
/// What was made by the rules always opens. There c0 + c1·s is ⌊q/2⌋·m + e·u + e0 + e1·s, and with S subsets
/// |e·u + e0 + e1·s| ≤ ‖e‖_1·1 + 21 + 21·‖s‖_1 ≤ S·L_e + 21 + 21·S·L_s. For S = 715 that is 14,315,036, and ⌊q/4⌋ is 16,776,192.
/// A value this near to 0 is read as 0, and one this near to (q−1)/2 as 1.
pub fn lk_decaps(sk: &LkSecret, pk: &LkPublic, ct: &LkemCt) -> Option<[u8; 32]> {
    if ct.lid != pk.lid || sk.lid != pk.lid {
        return None;
    }
    let q = modulus(Set::L10, 0);
    let c1 = unpack(Set::L10, 1, true, &ct.c1).ok()?;
    let c0 = unpack_words(q.q, MESSAGE_BITS, &ct.c0).ok()?;
    let mut w = pointwise(&c1, &sk.s);
    intt(&mut w);
    let mut m = [0; 32];
    for (j, c0) in c0.iter().enumerate() {
        m[j / 8] |= bit(q, q.add(*c0, w.r[j])) << (j % 8);
    }
    let (again, key) = lk_encaps(pk, &m);
    (again == *ct).then_some(key)
}
/// 1 if q < 4w < 3q. 3q < 2^28, so nothing overflows; both comparisons are signs of differences.
fn bit(q: &Modulus, w: u32) -> u8 {
    let (w4, q) = (4 * w as i32, q.q as i32);
    (((q - w4) & (w4 - 3 * q)) as u32 >> 31) as u8
}
