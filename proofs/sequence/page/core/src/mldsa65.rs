//! ML-DSA-65 verification (FIPS 204: Algorithm 8, with Algorithm 3's message framing), with the
//! polynomial arithmetic in place: the `ml-dsa` crate's value-returning array algebra spent about a
//! fifth of each verification in `memcpy` inside the zkVM (docs/VERIFIABLE_SHARING.md). The
//! arithmetic follows the pq-crystals reference implementation (Montgomery multiplication, lazy
//! reduction); the `ml-dsa` crate and @noble/post-quantum vectors check it (tests below).
//!
//! The statement a batch of checks makes (`StatementEntry`, `chunk_digests`) is the input the
//! ML-DSA circuit commits to (proofs/mldsa-air `layout::statement_digest`): one digest per chunk of
//! checks, so the signature checks can move behind that circuit without changing what is committed.

use std::boxed::Box;
use std::vec::Vec;
use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};

const Q: i32 = 8_380_417;
const N: usize = 256;
const K: usize = 6;
const L: usize = 5;
const D: u32 = 13;
const TAU: usize = 49;
const GAMMA1: i32 = 1 << 19;
const GAMMA2: i32 = (Q - 1) / 32;
const BETA: i32 = 196;
const OMEGA: usize = 55;
/// `c̃`: λ/4 bytes, λ = 192.
const C_TILDE_BYTES: usize = 48;
const W1_BYTES: usize = K * N / 2;

pub const PUBLIC_KEY_BYTES: usize = 32 + K * N * 10 / 8;
pub const SIGNATURE_BYTES: usize = C_TILDE_BYTES + L * N * 20 / 8 + OMEGA + K;

type Poly = [i32; N];

/// q⁻¹ mod 2³².
const QINV: i32 = 58_728_449;

#[inline(always)]
fn montgomery_reduce(a: i64) -> i32 {
    let t = (a as i32).wrapping_mul(QINV);
    ((a - t as i64 * Q as i64) >> 32) as i32
}

#[inline(always)]
fn reduce32(a: i32) -> i32 {
    a - ((a + (1 << 22)) >> 23) * Q
}

#[inline(always)]
fn caddq(a: i32) -> i32 {
    a + ((a >> 31) & Q)
}

const fn pow_mod(base: u64, mut e: u64) -> u64 {
    let (mut b, mut r) = (base % Q as u64, 1u64);
    while e > 0 {
        if e & 1 == 1 {
            r = r * b % Q as u64;
        }
        b = b * b % Q as u64;
        e >>= 1;
    }
    r
}

/// `2³² · ζ^brv8(k) mod q`, centred, for ζ = 1753 (FIPS 204 Appendix B, in the Montgomery domain).
const fn zetas() -> [i32; N] {
    let mont = (1u64 << 32) % Q as u64;
    let mut z = [0i32; N];
    let mut k = 0;
    while k < N {
        let mut brv = 0;
        let mut b = 0;
        while b < 8 {
            if k & (1 << b) != 0 {
                brv |= 1 << (7 - b);
            }
            b += 1;
        }
        let v = (pow_mod(1753, brv) * mont % Q as u64) as i32;
        z[k] = if v > Q / 2 { v - Q } else { v };
        k += 1;
    }
    z
}
static ZETAS: [i32; N] = zetas();
/// `2⁶⁴ / 256 mod q`: undoes the inverse transform's scaling and leaves the normal domain.
const INV_NTT_SCALE: i32 = pow_mod(2, 56) as i32;

/// Forward NTT, in place (bit-reversed output, coefficients grow by up to 8q).
fn ntt(a: &mut Poly) {
    let mut k = 0;
    let mut len = 128;
    while len > 0 {
        let mut start = 0;
        while start < N {
            k += 1;
            let zeta = ZETAS[k] as i64;
            for j in start..start + len {
                let t = montgomery_reduce(zeta * a[j + len] as i64);
                a[j + len] = a[j] - t;
                a[j] += t;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

/// Inverse NTT, in place, multiplied by 2³² (so a Montgomery product comes back normal).
fn inv_ntt_to_mont(a: &mut Poly) {
    let mut k = N;
    let mut len = 1;
    while len < N {
        let mut start = 0;
        while start < N {
            k -= 1;
            let zeta = -ZETAS[k] as i64;
            for j in start..start + len {
                let t = a[j];
                a[j] = t + a[j + len];
                a[j + len] = montgomery_reduce(zeta * (t - a[j + len]) as i64);
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for c in a.iter_mut() {
        *c = montgomery_reduce(INV_NTT_SCALE as i64 * *c as i64);
    }
}

/// RejNTTPoly (Algorithm 30) over `ρ ‖ s ‖ r`, straight into the NTT domain.
fn rej_ntt_poly(rho: &[u8], s: u8, r: u8, out: &mut Poly) {
    let mut h = Shake128::default();
    h.update(rho);
    h.update(&[s, r]);
    let mut xof = h.finalize_xof();
    let mut block = [0u8; 168];
    let mut n = 0;
    while n < N {
        xof.read(&mut block);
        for t in block.chunks_exact(3) {
            let v = (t[0] as i32) | (t[1] as i32) << 8 | ((t[2] & 0x7f) as i32) << 16;
            if v < Q {
                out[n] = v;
                n += 1;
                if n == N {
                    break;
                }
            }
        }
    }
}

/// SampleInBall (Algorithm 29): τ coefficients ±1.
fn sample_in_ball(c_tilde: &[u8], c: &mut Poly) {
    let mut h = Shake256::default();
    h.update(c_tilde);
    let mut xof = h.finalize_xof();
    let mut block = [0u8; 136];
    xof.read(&mut block);
    let mut signs = u64::from_le_bytes(block[..8].try_into().unwrap());
    let mut pos = 8;
    c.fill(0);
    for i in N - TAU..N {
        let j = loop {
            if pos == block.len() {
                xof.read(&mut block);
                pos = 0;
            }
            let b = block[pos] as usize;
            pos += 1;
            if b <= i {
                break b;
            }
        };
        c[i] = c[j];
        c[j] = 1 - 2 * (signs & 1) as i32;
        signs >>= 1;
    }
}

/// `SHAKE256(parts…, 64)`.
pub fn h64(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Shake256::default();
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 64];
    h.finalize_xof().read(&mut out);
    out
}

/// µ for pure ML-DSA (Algorithm 3): `H(tr ‖ 0 ‖ |ctx| ‖ ctx ‖ M, 64)`, `M` given in parts.
pub fn message_representative(tr: &[u8; 64], ctx: &[u8], message: &[&[u8]]) -> Option<[u8; 64]> {
    let len = u8::try_from(ctx.len()).ok()?;
    let mut h = Shake256::default();
    h.update(tr);
    h.update(&[0, len]);
    h.update(ctx);
    for m in message {
        h.update(m);
    }
    let mut out = [0u8; 64];
    h.finalize_xof().read(&mut out);
    Some(out)
}

/// A decoded public key: `tr`, the matrix Â (ExpandA) and NTT(t1 · 2ᵈ), about 36 KB.
pub struct VerifyingKey {
    pub tr: [u8; 64],
    a: Box<[[Poly; L]; K]>,
    t1: Box<[Poly; K]>,
}

impl VerifyingKey {
    /// pkDecode (Algorithm 23) and the per-key precomputation. Every 1952-byte string is a key.
    pub fn decode(pk: &[u8]) -> Option<VerifyingKey> {
        if pk.len() != PUBLIC_KEY_BYTES {
            return None;
        }
        let (rho, packed) = pk.split_at(32);
        let mut a: Box<[[Poly; L]; K]> = Box::new([[[0; N]; L]; K]);
        for (r, row) in a.iter_mut().enumerate() {
            for (s, p) in row.iter_mut().enumerate() {
                rej_ntt_poly(rho, s as u8, r as u8, p);
            }
        }
        let mut t1: Box<[Poly; K]> = Box::new([[0; N]; K]);
        for (p, bytes) in t1.iter_mut().zip(packed.chunks_exact(N * 10 / 8)) {
            for (c, b) in p.chunks_exact_mut(4).zip(bytes.chunks_exact(5)) {
                let (b0, b1, b2, b3, b4) = (b[0] as i32, b[1] as i32, b[2] as i32, b[3] as i32, b[4] as i32);
                c[0] = (b0 | b1 << 8) & 0x3ff;
                c[1] = (b1 >> 2 | b2 << 6) & 0x3ff;
                c[2] = (b2 >> 4 | b3 << 4) & 0x3ff;
                c[3] = (b3 >> 6 | b4 << 2) & 0x3ff;
            }
            for c in p.iter_mut() {
                *c <<= D;
            }
            ntt(p);
        }
        Some(VerifyingKey { tr: h64(&[pk]), a, t1 })
    }

    /// ML-DSA.Verify_internal (Algorithm 8) given µ: sigDecode, the norm bound, and `c̃ = c̃'`.
    pub fn verify_mu(&self, mu: &[u8; 64], sig: &[u8]) -> bool {
        if sig.len() != SIGNATURE_BYTES {
            return false;
        }
        let (c_tilde, rest) = sig.split_at(C_TILDE_BYTES);
        let (packed_z, hint) = rest.split_at(L * N * 20 / 8);
        // z, BitUnpack(γ1 − 1, γ1), and ‖z‖∞ < γ1 − β
        let mut z = [[0i32; N]; L];
        for (p, bytes) in z.iter_mut().zip(packed_z.chunks_exact(N * 20 / 8)) {
            for (c, b) in p.chunks_exact_mut(2).zip(bytes.chunks_exact(5)) {
                let (b0, b1, b2, b3, b4) = (b[0] as i32, b[1] as i32, b[2] as i32, b[3] as i32, b[4] as i32);
                c[0] = GAMMA1 - ((b0 | b1 << 8 | b2 << 16) & 0xfffff);
                c[1] = GAMMA1 - (b2 >> 4 | b3 << 4 | b4 << 12);
            }
            if p.iter().any(|&c| c.abs() >= GAMMA1 - BETA) {
                return false;
            }
        }
        // h, HintBitUnpack (Algorithm 21): strictly increasing indices, zero padding
        let mut h = [[0u8; N]; K];
        let mut index = 0usize;
        for (i, row) in h.iter_mut().enumerate() {
            let end = hint[OMEGA + i] as usize;
            if end < index || end > OMEGA {
                return false;
            }
            for j in index..end {
                if j > index && hint[j] <= hint[j - 1] {
                    return false;
                }
                row[hint[j] as usize] = 1;
            }
            index = end;
        }
        if hint[index..OMEGA].iter().any(|&b| b != 0) {
            return false;
        }
        // w'_approx = NTT⁻¹(Â ∘ NTT(z) − NTT(c) ∘ NTT(t1 · 2ᵈ))
        let mut c = [0i32; N];
        sample_in_ball(c_tilde, &mut c);
        ntt(&mut c);
        for p in z.iter_mut() {
            ntt(p);
        }
        let mut w1 = [0u8; W1_BYTES];
        let mut w = [0i32; N];
        for i in 0..K {
            let (row, t1) = (&self.a[i], &self.t1[i]);
            for n in 0..N {
                let mut acc = 0i32;
                for j in 0..L {
                    acc += montgomery_reduce(row[j][n] as i64 * z[j][n] as i64);
                }
                w[n] = reduce32(acc - montgomery_reduce(c[n] as i64 * t1[n] as i64));
            }
            inv_ntt_to_mont(&mut w);
            // UseHint (Algorithm 40) and w1Encode (Algorithm 28), 4 bits per coefficient
            for (n, out) in w1[i * N / 2..(i + 1) * N / 2].iter_mut().enumerate() {
                let lo = use_hint(caddq(w[2 * n]), h[i][2 * n]);
                let hi = use_hint(caddq(w[2 * n + 1]), h[i][2 * n + 1]);
                *out = (lo | hi << 4) as u8;
            }
        }
        let mut hash = Shake256::default();
        hash.update(mu);
        hash.update(&w1);
        let mut expected = [0u8; C_TILDE_BYTES];
        hash.finalize_xof().read(&mut expected);
        expected[..] == c_tilde[..]
    }
}

/// Decompose (Algorithm 36) for γ2 = (q − 1)/32 and UseHint (Algorithm 40); `a` in [0, q).
#[inline(always)]
fn use_hint(a: i32, hint: u8) -> i32 {
    let mut a1 = (a + 127) >> 7;
    a1 = ((a1 * 1025 + (1 << 21)) >> 22) & 15;
    let mut a0 = a - a1 * 2 * GAMMA2;
    a0 -= (((Q - 1) / 2 - a0) >> 31) & Q;
    match (hint, a0 > 0) {
        (0, _) => a1,
        (_, true) => (a1 + 1) & 15,
        (_, false) => (a1 - 1) & 15,
    }
}

/// What one check states, as the circuit commits it: `tr ‖ µ ‖ SHAKE256(sig, 64)`.
pub type StatementEntry = [u8; 192];

pub fn statement_entry(tr: &[u8; 64], mu: &[u8; 64], sig: &[u8]) -> StatementEntry {
    let mut e = [0u8; 192];
    e[..64].copy_from_slice(tr);
    e[64..128].copy_from_slice(mu);
    e[128..].copy_from_slice(&h64(&[sig]));
    e
}

/// The domain of a chunk digest.
pub const BATCH_DOMAIN: &[u8] = b"chronolog/mldsa65-batch/v1";

/// The digest of one chunk's entries, the public input of one circuit proof:
/// `SHAKE256(BATCH_DOMAIN ‖ u32le(n) ‖ 0 0 ‖ entries…, 64)`.
pub fn chunk_digest(part: &[StatementEntry]) -> [u8; 64] {
    let mut h = Shake256::default();
    h.update(BATCH_DOMAIN);
    h.update(&(part.len() as u32).to_le_bytes());
    h.update(&[0, 0]);
    for e in part {
        h.update(e);
    }
    let mut out = [0u8; 64];
    h.finalize_xof().read(&mut out);
    out
}

/// One digest per `chunk` consecutive entries (the last chunk may be shorter).
pub fn chunk_digests(entries: &[StatementEntry], chunk: usize) -> Vec<[u8; 64]> {
    assert!(chunk >= 1);
    entries.chunks(chunk).map(chunk_digest).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_constants_are_the_reference_implementations() {
        assert_eq!((ZETAS[1], ZETAS[2], ZETAS[3], ZETAS[255]), (25847, -2608894, -518909, 1976782));
        assert_eq!(INV_NTT_SCALE, 41978);
        assert_eq!((PUBLIC_KEY_BYTES, SIGNATURE_BYTES), (1952, 3309));
        assert_eq!((1i64 << 32) % Q as i64, 4_193_792); // MONT = -4186625 ≡ 4193792
        assert_eq!(QINV.wrapping_mul(Q), 1);
    }

    #[test]
    fn ntt_round_trips_and_multiplies() {
        let mut a = [0i32; N];
        let mut b = [0i32; N];
        for i in 0..N {
            a[i] = (i as i32 * 7919) % Q;
            b[i] = if i < 3 { 1 } else { 0 };
        }
        let mut x = a;
        ntt(&mut x);
        // NTT⁻¹ takes coefficients below q and multiplies by 2³²; a Montgomery product with 1 removes it
        x.iter_mut().for_each(|c| *c = reduce32(*c));
        inv_ntt_to_mont(&mut x);
        for i in 0..N {
            assert_eq!(caddq(reduce32(montgomery_reduce(x[i] as i64))) , a[i]);
        }
        // a · (1 + X + X²) mod X²⁵⁶ + 1
        let (mut x, mut y) = (a, b);
        ntt(&mut x);
        ntt(&mut y);
        let mut p = [0i32; N];
        for i in 0..N {
            p[i] = montgomery_reduce(x[i] as i64 * y[i] as i64);
        }
        inv_ntt_to_mont(&mut p);
        for i in 0..N {
            let mut e = 0i64;
            for s in 0..3 {
                e += if i >= s { a[i - s] as i64 } else { -(a[N + i - s] as i64) };
            }
            assert_eq!(caddq(reduce32(p[i])) as i64, e.rem_euclid(Q as i64));
        }
    }

    fn vectors() -> Vec<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)> {
        let v: serde_json::Value = serde_json::from_str(include_str!("../tests/fixtures/mldsa65-noble-0.7.1.json")).unwrap();
        let h = |x: &serde_json::Value| hex::decode(x.as_str().unwrap()).unwrap();
        v["vectors"].as_array().unwrap().iter().map(|x| (h(&x["pk"]), h(&x["context"]), h(&x["msg"]), h(&x["signature"]))).collect()
    }

    #[test]
    fn noble_signatures_verify_and_state_the_circuit_vectors() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!("../tests/fixtures/mldsa65-statement-vectors.json")).unwrap();
        let mut entries = Vec::new();
        for (i, (pk, ctx, msg, sig)) in vectors().into_iter().enumerate() {
            let key = VerifyingKey::decode(&pk).unwrap();
            let mu = message_representative(&key.tr, &ctx, &[&msg]).unwrap();
            assert!(key.verify_mu(&mu, &sig), "vector {i}");
            let e = statement_entry(&key.tr, &mu, &sig);
            let check = &fixture["checks"][i];
            assert_eq!([hex::encode(&e[..64]), hex::encode(&e[64..128]), hex::encode(&e[128..])], [&check["tr"], &check["mu"], &check["sd"]].map(|x| x.as_str().unwrap().to_string()));
            entries.push(e);
        }
        for c in fixture["chunkings"].as_array().unwrap() {
            let digests: Vec<String> = chunk_digests(&entries, c["chunk"].as_u64().unwrap() as usize).iter().map(hex::encode).collect();
            assert_eq!(serde_json::json!(digests), c["digests"]);
        }
    }

    /// The `ml-dsa` crate decides every case the same way: honest signatures, and every byte of
    /// one signature changed (c̃, z, the hint indices and their counts).
    #[test]
    fn decides_as_the_ml_dsa_crate() {
        use ml_dsa::{ExpandedSigningKey, MlDsa65};
        let ctx = b"chronolog/ML-DSA-65/v1";
        let mut checked = 0;
        for seed in 0u8..6 {
            let signer = ExpandedSigningKey::<MlDsa65>::from_seed(&[seed; 32].into());
            let pk = signer.verifying_key().encode();
            let key = VerifyingKey::decode(pk.as_slice()).unwrap();
            let reference = ml_dsa::VerifyingKey::<MlDsa65>::decode(&pk);
            for m in 0..3u8 {
                let msg = [b"chronolog/fact/v1".as_slice(), &[m; 40]].concat();
                let sig = signer.sign_deterministic(&msg, ctx).unwrap().encode().to_vec();
                let mu = message_representative(&key.tr, ctx, &[&msg]).unwrap();
                assert!(key.verify_mu(&mu, &sig));
                let positions: Vec<usize> = if seed == 0 && m == 0 { (0..SIGNATURE_BYTES).collect() } else { (0..SIGNATURE_BYTES).step_by(97).chain(SIGNATURE_BYTES - 61..SIGNATURE_BYTES).collect() };
                for p in positions {
                    for flip in [1u8, 0x80, 0xff] {
                        let mut bad = sig.clone();
                        bad[p] ^= flip;
                        let expected = ml_dsa::Signature::<MlDsa65>::try_from(bad.as_slice()).map_or(false, |s| reference.verify_with_context(&msg, ctx, &s));
                        assert_eq!(key.verify_mu(&mu, &bad), expected, "seed {seed} message {m} byte {p} flip {flip:#x}");
                        checked += 1;
                    }
                }
                // Another message, another key
                let other = message_representative(&key.tr, ctx, &[b"chronolog/fact/v1other"]).unwrap();
                assert!(!key.verify_mu(&other, &sig));
            }
        }
        assert!(checked > 10_000);
    }

    /// Strong unforgeability: a repeated hint index or a set padding byte leaves h unchanged, so only
    /// HintBitUnpack's own rules refuse those encodings of an honest signature.
    #[test]
    fn refuses_other_encodings_of_the_same_hint() {
        let (pk, ctx, msg, sig) = vectors().remove(0);
        let key = VerifyingKey::decode(&pk).unwrap();
        let mu = message_representative(&key.tr, &ctx, &[&msg]).unwrap();
        let hint = SIGNATURE_BYTES - OMEGA - K;
        let counts: Vec<usize> = sig[hint + OMEGA..].iter().map(|&b| b as usize).collect();
        let used = counts[K - 1];
        let row = (0..K).find(|&i| counts[i] > if i == 0 { 0 } else { counts[i - 1] }).expect("a hint");
        assert!(used < OMEGA);
        // Repeat the row's last index: shift the later indices up one and count it
        let mut repeated = sig.clone();
        let end = counts[row];
        repeated.copy_within(hint + end..hint + used, hint + end + 1);
        repeated[hint + end] = sig[hint + end - 1];
        for i in row..K {
            repeated[hint + OMEGA + i] += 1;
        }
        assert!(!key.verify_mu(&mu, &repeated));
        let mut padded = sig.clone();
        padded[hint + OMEGA - 1] = 1;
        assert!(!key.verify_mu(&mu, &padded));
        assert!(key.verify_mu(&mu, &sig));
    }
}
