//! Adversarial negative tests. Each case builds the witness a cheating prover would use for a
//! signature that FIPS 204 rejects for exactly one reason, checks that the reference verifier
//! rejects it for that reason and that everything else about it is consistent (for the norm
//! and encoding cases, `c̃` still matches), and then requires that the batch neither proves nor
//! verifies.
//!
//! The signer below is FIPS 204 Sign_internal (Algorithm 7) over `ml-dsa`'s expanded key, with
//! a hook that can skip the z-norm rejection: that yields signatures that pass every check
//! except the norm bound.

use chronolog_mldsa_air::layout::Batch;
use chronolog_mldsa_air::mldsa::{
    self, decode_bits, decompose, ntt_schedule, ntt_stages, rej_ntt_poly, sample_in_ball,
    shake, Reject, BETA, CTILDE_BYTES, EA_BLOCKS, GAMMA1, GAMMA2, HINT_OFFSET, K, L, OMEGA, Q, SHAKE128_RATE,
    SHAKE256_RATE, SIG_BYTES, TAU,
};
use chronolog_mldsa_air::prover::{self, Params, Setup};
use ml_dsa::{signature::Keypair, MlDsa65, Seed, SigningKey};

type Poly = [i64; 256];

struct Key {
    pk: Vec<u8>,
    key: [u8; 32],
    tr: [u8; 64],
    s1: [Poly; L],
    s2: [Poly; K],
    t0: [Poly; K],
    a_hat: [[[u32; 256]; L]; K],
}

fn centered(bytes: &[u8], bits: usize, offset: i64) -> Poly {
    let v = decode_bits(bytes, bits, 256);
    core::array::from_fn(|k| offset - v[k] as i64)
}

#[allow(deprecated)]
fn key(seed: u8) -> Key {
    let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from([seed; 32]));
    let pk = sk.verifying_key().encode().to_vec();
    let enc = sk.expanded_key().to_expanded();
    let enc: &[u8] = enc.as_ref();
    assert_eq!(enc.len(), 32 + 32 + 64 + (L + K) * 128 + K * 416);
    let s = |i: usize| &enc[128 + 128 * i..128 + 128 * (i + 1)];
    let t0 = |i: usize| &enc[128 + 128 * (L + K) + 416 * i..128 + 128 * (L + K) + 416 * (i + 1)];
    let rho = &pk[..32];
    let a_hat = core::array::from_fn(|i| {
        core::array::from_fn(|j| {
            let mut seed = rho.to_vec();
            seed.extend([j as u8, i as u8]);
            rej_ntt_poly(&shake(SHAKE128_RATE, &seed, EA_BLOCKS * SHAKE128_RATE).output).unwrap()
        })
    });
    Key {
        key: enc[32..64].try_into().unwrap(),
        tr: enc[64..128].try_into().unwrap(),
        s1: core::array::from_fn(|j| centered(s(j), 4, 4)),
        s2: core::array::from_fn(|i| centered(s(L + i), 4, 4)),
        t0: core::array::from_fn(|i| centered(t0(i), 13, 1 << 12)),
        a_hat,
        pk,
    }
}

fn modq(x: i64) -> u32 {
    x.rem_euclid(Q as i64) as u32
}

fn ntt(p: &Poly) -> [u32; 256] {
    ntt_stages(&core::array::from_fn(|k| modq(p[k])), &ntt_schedule(true))[8]
}

fn intt(p: &[u32; 256]) -> [u32; 256] {
    ntt_stages(p, &ntt_schedule(false))[8]
}

/// `c·s` in Z[X]/(X^256 + 1).
fn mul(c: &[i32; 256], s: &Poly) -> Poly {
    let mut out = [0i64; 256];
    for (i, &ci) in c.iter().enumerate() {
        if ci == 0 {
            continue;
        }
        for (j, &sj) in s.iter().enumerate() {
            let k = i + j;
            if k < 256 {
                out[k] += ci as i64 * sj;
            } else {
                out[k - 256] -= ci as i64 * sj;
            }
        }
    }
    out
}

fn high(r: u32) -> u32 {
    decompose(r).0
}

fn inf(p: &Poly) -> i64 {
    p.iter().map(|x| x.abs()).max().unwrap()
}

/// Which signatures the signer may output.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Honest,
    /// Every check passes but `‖z‖∞ < γ1 − β`, and `z` still fits the 20-bit encoding.
    BigZ,
}

fn sign(k: &Key, mu: &[u8; 64], mode: Mode) -> Vec<u8> {
    let mut seed = k.key.to_vec();
    seed.extend([0u8; 32]);
    seed.extend(mu);
    let rhopp = shake(SHAKE256_RATE, &seed, 64).output;
    let _ = &k.tr;
    for kappa in (0u16..).step_by(L) {
        let y: [Poly; L] = core::array::from_fn(|r| {
            let mut s = rhopp.clone();
            s.extend((kappa + r as u16).to_le_bytes());
            centered(&shake(SHAKE256_RATE, &s, 640).output, 20, GAMMA1 as i64)
        });
        let y_hat: Vec<[u32; 256]> = y.iter().map(ntt).collect();
        let w: [[u32; 256]; K] = core::array::from_fn(|i| {
            intt(&core::array::from_fn(|c| {
                (0..L).fold(0u64, |a, j| (a + k.a_hat[i][j][c] as u64 * y_hat[j][c] as u64) % Q as u64) as u32
            }))
        });
        let mut w1enc = Vec::with_capacity(768);
        for wi in &w {
            for m in 0..128 {
                w1enc.push((high(wi[2 * m]) | high(wi[2 * m + 1]) << 4) as u8);
            }
        }
        let mut ct_in = mu.to_vec();
        ct_in.extend(&w1enc);
        let ctilde = shake(SHAKE256_RATE, &ct_in, CTILDE_BYTES).output;
        let c = sample_in_ball(&shake(SHAKE256_RATE, &ctilde, SHAKE256_RATE).output).unwrap();
        assert_eq!(c.iter().filter(|&&x| x != 0).count(), TAU);
        let z: [Poly; L] = core::array::from_fn(|j| {
            let cs1 = mul(&c, &k.s1[j]);
            core::array::from_fn(|t| y[j][t] + cs1[t])
        });
        let zmax = z.iter().map(inf).max().unwrap();
        let fits = z.iter().flatten().all(|&x| -(GAMMA1 as i64) < x && x <= GAMMA1 as i64);
        let z_ok = match mode {
            Mode::Honest => zmax < (GAMMA1 - BETA) as i64,
            Mode::BigZ => zmax >= (GAMMA1 - BETA) as i64 && fits,
        };
        if !z_ok {
            continue;
        }
        let mut hints: Vec<Vec<u8>> = vec![vec![]; K];
        let mut ok = true;
        for i in 0..K {
            let cs2 = mul(&c, &k.s2[i]);
            let ct0 = mul(&c, &k.t0[i]);
            if inf(&ct0) >= GAMMA2 as i64 {
                ok = false;
            }
            for t in 0..256 {
                let r = modq(w[i][t] as i64 - cs2[t]);
                let (_, r0) = decompose(r);
                if r0.abs() >= (GAMMA2 - BETA) as i64 {
                    ok = false;
                }
                if high(r) != high(modq(r as i64 + ct0[t])) {
                    hints[i].push(t as u8);
                }
            }
        }
        if !ok || hints.iter().map(Vec::len).sum::<usize>() > OMEGA {
            continue;
        }
        let mut sig = ctilde;
        let mut bits = Vec::with_capacity(L * 256 * 20);
        for zj in &z {
            for &x in zj {
                let u = (GAMMA1 as i64 - x) as u32;
                bits.extend((0..20).map(|b| (u >> b) & 1));
            }
        }
        sig.extend(bits.chunks(8).map(|ch| ch.iter().enumerate().fold(0u8, |a, (b, &v)| a | (v as u8) << b)));
        let mut y = [0u8; OMEGA + K];
        let mut idx = 0;
        for (i, hi) in hints.iter().enumerate() {
            for &t in hi {
                y[idx] = t;
                idx += 1;
            }
            y[OMEGA + i] = idx as u8;
        }
        sig.extend(y);
        assert_eq!(sig.len(), SIG_BYTES);
        return sig;
    }
    unreachable!()
}

fn mu(k: &Key, msg: &[u8]) -> [u8; 64] {
    mldsa::mu_for(&k.pk, b"chronolog/ML-DSA-65/v1", msg)
}

/// Proves and verifies a one-signature batch from the lenient witness.
fn proves(pk: &[u8], mu: &[u8; 64], sig: &[u8]) -> bool {
    let w = mldsa::witness_unchecked(pk, mu, sig).expect("structurally decodable");
    let batch = Batch::new(vec![w]);
    let setup = Setup::new(1, Params::TESTING);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let proof = prover::prove(&setup, &batch);
        prover::verify(&setup, &proof, &batch.digest)
    }));
    matches!(r, Ok(Ok(())))
}

/// `c̃` recomputed from the lenient witness equals the signature's: only the targeted check fails.
fn ctilde_matches(pk: &[u8], mu: &[u8; 64], sig: &[u8]) -> bool {
    let w = mldsa::witness_unchecked(pk, mu, sig).unwrap();
    w.ct.output == sig[..CTILDE_BYTES]
}

fn hint_bytes(sig: &[u8]) -> &[u8] {
    &sig[HINT_OFFSET..]
}

/// An honest signature whose hint has room for one more index and a polynomial with ≥ 2 hints.
fn roomy(k: &Key) -> ([u8; 64], Vec<u8>) {
    let (_, m, sig) = roomy_msg(k);
    (m, sig)
}

fn roomy_msg(k: &Key) -> (Vec<u8>, [u8; 64], Vec<u8>) {
    for i in 0.. {
        let msg = format!("fact {i}").into_bytes();
        let m = mu(k, &msg);
        let sig = sign(k, &m, Mode::Honest);
        let y = hint_bytes(&sig);
        let count = y[OMEGA + K - 1] as usize;
        let two = (0..K).any(|p| y[OMEGA + p] as usize - start(y, p) >= 2);
        if count < OMEGA && two {
            return (msg, m, sig);
        }
    }
    unreachable!()
}

#[test]
fn signer_matches_reference_and_proves() {
    let k = key(7);
    let (msg, m, sig) = roomy_msg(&k);
    assert!(mldsa::verify(&k.pk, &m, &sig));
    let vk = SigningKey::<MlDsa65>::from_seed(&Seed::from([7; 32])).verifying_key();
    let s = ml_dsa::Signature::<MlDsa65>::decode(sig.as_slice().try_into().unwrap()).unwrap();
    assert!(vk.verify_with_context(&msg, b"chronolog/ML-DSA-65/v1", &s));
    assert!(proves(&k.pk, &m, &sig), "the honest signature must prove");
}

#[test]
fn z_norm_violation_does_not_prove() {
    let k = key(8);
    let m = mu(&k, b"big z");
    let sig = sign(&k, &m, Mode::BigZ);
    assert!(matches!(mldsa::witness(&k.pk, &m, &sig), Err(Reject::ZNorm)));
    assert!(ctilde_matches(&k.pk, &m, &sig), "only the norm bound fails");
    assert!(!proves(&k.pk, &m, &sig));
}

#[test]
fn wrong_message_does_not_prove() {
    let k = key(9);
    let sig = sign(&k, &mu(&k, b"signed"), Mode::Honest);
    let other = mu(&k, b"claimed");
    assert!(matches!(mldsa::witness(&k.pk, &other, &sig), Err(Reject::CTilde)));
    assert!(!proves(&k.pk, &other, &sig));
}

#[test]
fn wrong_ctilde_does_not_prove() {
    let k = key(10);
    let m = mu(&k, b"fact");
    let mut sig = sign(&k, &m, Mode::Honest);
    sig[5] ^= 0x40;
    assert!(matches!(mldsa::witness(&k.pk, &m, &sig), Err(Reject::CTilde)));
    assert!(!proves(&k.pk, &m, &sig));
}

#[test]
fn wrong_hint_does_not_prove() {
    // A well-formed hint that names a different coefficient: UseHint changes w1.
    let k = key(11);
    let (m, mut sig) = roomy(&k);
    let y = &mut sig[HINT_OFFSET..];
    let p = (0..K).find(|&p| y[OMEGA + p] as usize > start(y, p)).unwrap();
    let last = y[OMEGA + p] as usize - 1;
    let v = y[last];
    let floor = if last > start(y, p) { y[last - 1] as u16 + 1 } else { 0 };
    y[last] = if v < 255 { v + 1 } else { floor as u8 };
    assert_ne!(y[last], v);
    assert!(mldsa::hint_unpack(&sig[HINT_OFFSET..]).is_some(), "still well formed");
    assert!(matches!(mldsa::witness(&k.pk, &m, &sig), Err(Reject::CTilde)));
    assert!(!proves(&k.pk, &m, &sig));
}

/// First index slot of polynomial `p`.
fn start(y: &[u8], p: usize) -> usize {
    if p == 0 {
        0
    } else {
        y[OMEGA + p - 1] as usize
    }
}

/// A malformed hint that decodes leniently to the same `h`, so `c̃` still matches.
fn malformed(k: &Key, m: &[u8; 64], sig: &[u8]) {
    assert!(mldsa::hint_unpack(hint_bytes(sig)).is_none());
    assert!(matches!(mldsa::witness(&k.pk, m, sig), Err(Reject::Hint)));
    assert!(ctilde_matches(&k.pk, m, sig), "only the encoding check fails");
    assert!(!proves(&k.pk, m, sig));
}

#[test]
fn hint_padding_not_zero_does_not_prove() {
    let k = key(12);
    let (m, mut sig) = roomy(&k);
    let count = hint_bytes(&sig)[OMEGA + K - 1] as usize;
    sig[HINT_OFFSET + count] = 1;
    malformed(&k, &m, &sig);
}

#[test]
fn hint_duplicate_index_does_not_prove() {
    let k = key(13);
    let (m, mut sig) = roomy(&k);
    let y = &mut sig[HINT_OFFSET..];
    let count = y[OMEGA + K - 1] as usize;
    // Repeat the first index of the first polynomial holding one, shifting the rest up a slot.
    let p = (0..K).find(|&p| y[OMEGA + p] as usize > start(y, p)).unwrap();
    let at = start(y, p);
    for i in (at + 1..=count).rev() {
        y[i] = y[i - 1];
    }
    for c in &mut y[OMEGA + p..OMEGA + K] {
        *c += 1;
    }
    malformed(&k, &m, &sig);
}

#[test]
fn hint_indices_out_of_order_do_not_prove() {
    let k = key(14);
    let (m, mut sig) = roomy(&k);
    let y = &mut sig[HINT_OFFSET..];
    let p = (0..K).find(|&p| y[OMEGA + p] as usize - start(y, p) >= 2).unwrap();
    let at = start(y, p);
    y.swap(at, at + 1);
    malformed(&k, &m, &sig);
}
