//! A reference FIPS 204 ML-DSA-65 verifier (Algorithm 8, `ML-DSA.Verify_internal`, with an
//! externally computed µ) that records every intermediate value the circuit commits to.
//!
//! The arithmetic follows the exact schedule the AIR proves: each NTT butterfly output is
//! `(c1·u + c2·v) mod q` for constants `(c1, c2)` (see [`ntt_schedule`]), and the inverse NTT folds
//! the final `256⁻¹` scaling into its last layer. Tests compare accept/reject with RustCrypto
//! `ml-dsa` 0.1.2, the implementation Chronolog pins, and with NIST ACVP vectors.

pub const Q: u32 = 8_380_417;
pub const K: usize = 6;
pub const L: usize = 5;
pub const TAU: usize = 49;
pub const GAMMA1: u32 = 1 << 19;
pub const GAMMA2: u32 = (Q - 1) / 32;
pub const BETA: u32 = 196;
pub const OMEGA: usize = 55;
pub const CTILDE_BYTES: usize = 48;
pub const PK_BYTES: usize = 1952;
pub const SIG_BYTES: usize = 3309;
pub const Z_OFFSET: usize = CTILDE_BYTES;
pub const HINT_OFFSET: usize = CTILDE_BYTES + L * 640;
/// 256⁻¹ mod q.
pub const F_INV256: u32 = 8_347_681;
pub const SHAKE128_RATE: usize = 168;
pub const SHAKE256_RATE: usize = 136;
/// Candidates per ExpandA polynomial: 5 SHAKE128 blocks of 56 three-byte candidates.
pub const EA_BLOCKS: usize = 5;
pub const EA_CANDIDATES: usize = EA_BLOCKS * SHAKE128_RATE / 3;
/// Position bytes SampleInBall may consume: one SHAKE256 block less the 8 sign bytes.
pub const SIB_POSITIONS: usize = SHAKE256_RATE - 8;
/// Forward NTT polynomials per signature: z (5), t1·2^d (6), -c (1).
pub const FWD_POLYS: usize = L + K + 1;

pub fn zetas() -> [u32; 256] {
    let mut z = [0u32; 256];
    for (k, zk) in z.iter_mut().enumerate() {
        let e = (k as u8).reverse_bits() as u64;
        let mut acc = 1u64;
        let mut base = 1753u64;
        let mut e2 = e;
        while e2 > 0 {
            if e2 & 1 == 1 {
                acc = acc * base % Q as u64;
            }
            base = base * base % Q as u64;
            e2 >>= 1;
        }
        *zk = acc as u32;
    }
    z
}

pub fn mulq(a: u32, b: u32) -> u32 {
    (a as u64 * b as u64 % Q as u64) as u32
}

/// One NTT butterfly: inputs at `a`, `b` of stage `layer`; outputs at the same indices of stage
/// `layer + 1`, `out_a = (cu.0·x_a + cu.1·x_b) mod q`, `out_b = (cv.0·x_a + cv.1·x_b) mod q`.
#[derive(Clone, Copy, Debug)]
pub struct Butterfly {
    pub layer: usize,
    pub a: usize,
    pub b: usize,
    pub cu: (u32, u32),
    pub cv: (u32, u32),
}

/// The 1024 butterflies of FIPS 204 Algorithm 41 (forward) or 42 (inverse, scaling folded in).
pub fn ntt_schedule(forward: bool) -> Vec<Butterfly> {
    let zetas = zetas();
    let mut out = Vec::with_capacity(1024);
    if forward {
        let mut m = 0;
        for layer in 0..8 {
            let len = 128 >> layer;
            for start in (0..256).step_by(2 * len) {
                m += 1;
                let z = zetas[m];
                for j in start..start + len {
                    out.push(Butterfly { layer, a: j, b: j + len, cu: (1, z), cv: (1, Q - z) });
                }
            }
        }
    } else {
        let mut m = 256;
        for layer in 0..8 {
            let len = 1 << layer;
            for start in (0..256).step_by(2 * len) {
                m -= 1;
                let z = Q - zetas[m];
                for j in start..start + len {
                    let (cu, cv) = if layer == 7 {
                        ((F_INV256, F_INV256), (mulq(F_INV256, z), mulq(F_INV256, Q - z)))
                    } else {
                        ((1, 1), (z, Q - z))
                    };
                    out.push(Butterfly { layer, a: j, b: j + len, cu, cv });
                }
            }
        }
    }
    out
}

pub fn lin(c: (u32, u32), x: u32, y: u32) -> u32 {
    ((c.0 as u64 * x as u64 + c.1 as u64 * y as u64) % Q as u64) as u32
}

/// All 9 stages of an NTT (stage 0 is the input).
pub fn ntt_stages(input: &[u32; 256], schedule: &[Butterfly]) -> [[u32; 256]; 9] {
    let mut st = [[0u32; 256]; 9];
    st[0] = *input;
    for bf in schedule {
        let (x, y) = (st[bf.layer][bf.a], st[bf.layer][bf.b]);
        st[bf.layer + 1][bf.a] = lin(bf.cu, x, y);
        st[bf.layer + 1][bf.b] = lin(bf.cv, x, y);
    }
    st
}

/// A Keccak-f[1600] call made by a sponge.
#[derive(Clone, Debug)]
pub struct Perm {
    pub input: [u64; 25],
    pub output: [u64; 25],
}

/// One SHAKE run: the padded blocks (zero blocks for squeeze-only permutations), the
/// permutations in order, and the output bytes.
#[derive(Clone, Debug)]
pub struct SpongeRun {
    pub rate: usize,
    pub blocks: Vec<Vec<u8>>,
    pub perms: Vec<Perm>,
    pub output: Vec<u8>,
}

pub fn state_bytes(s: &[u64; 25]) -> [u8; 200] {
    let mut b = [0u8; 200];
    for (i, lane) in s.iter().enumerate() {
        b[8 * i..8 * i + 8].copy_from_slice(&lane.to_le_bytes());
    }
    b
}

pub fn shake(rate: usize, msg: &[u8], out_len: usize) -> SpongeRun {
    let mut padded = msg.to_vec();
    padded.push(0x1f);
    while padded.len() % rate != 0 {
        padded.push(0);
    }
    *padded.last_mut().unwrap() ^= 0x80;
    let mut state = [0u64; 25];
    let mut perms = Vec::new();
    let mut blocks = Vec::new();
    for block in padded.chunks(rate) {
        for (i, chunk) in block.chunks(8).enumerate() {
            state[i] ^= u64::from_le_bytes(chunk.try_into().unwrap());
        }
        let input = state;
        keccak::f1600(&mut state);
        perms.push(Perm { input, output: state });
        blocks.push(block.to_vec());
    }
    let mut output = Vec::with_capacity(out_len);
    loop {
        let bytes = state_bytes(&state);
        let take = (out_len - output.len()).min(rate);
        output.extend_from_slice(&bytes[..take]);
        if output.len() == out_len {
            break;
        }
        let input = state;
        keccak::f1600(&mut state);
        perms.push(Perm { input, output: state });
        blocks.push(vec![0; rate]);
    }
    SpongeRun { rate, blocks, perms, output }
}

/// Everything the circuit commits to for one signature.
#[derive(Clone, Debug)]
pub struct Witness {
    pub pk: Vec<u8>,
    pub mu: [u8; 64],
    pub sig: Vec<u8>,
    pub t1: [[u32; 256]; K],
    /// Packed z coefficients: z = γ1 - u.
    pub u: [[u32; 256]; L],
    pub h: [[bool; 256]; K],
    pub a_hat: [[[u32; 256]; L]; K],
    pub c: [i32; 256],
    /// Forward NTT stages: z_0..z_4, t1_0·2^d..t1_5·2^d, -c.
    pub fwd: Vec<[[u32; 256]; 9]>,
    /// Inverse NTT stages of w_0..w_5 (stage 0 is the pointwise result).
    pub inv: Vec<[[u32; 256]; 9]>,
    pub w1p: [[u32; 256]; K],
    pub w1enc: Vec<u8>,
    pub tr: SpongeRun,
    pub ea: Vec<SpongeRun>,
    pub sib: SpongeRun,
    pub ct: SpongeRun,
    pub sd: SpongeRun,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    Length,
    Hint,
    ZNorm,
    CTilde,
    /// Valid under FIPS 204 but beyond the fixed layout (ExpandA needing a 6th block, or
    /// SampleInBall a second block): probability below 2^-100 for honest keys and signatures.
    Unsupported,
    /// Not a verdict on the signature: a single-key batch holds it under another public key than
    /// its group's (`prover::batch_for`).
    KeyMismatch,
}

pub fn decode_bits(bytes: &[u8], width: usize, count: usize) -> Vec<u32> {
    (0..count)
        .map(|i| {
            let mut v = 0u32;
            for b in 0..width {
                let bit = i * width + b;
                v |= ((bytes[bit / 8] >> (bit % 8)) as u32 & 1) << b;
            }
            v
        })
        .collect()
}

/// FIPS 204 Algorithm 21 (HintBitUnpack).
pub fn hint_unpack(y: &[u8]) -> Option<[[bool; 256]; K]> {
    let mut h = [[false; 256]; K];
    let mut index = 0usize;
    for (i, hi) in h.iter_mut().enumerate() {
        let cut = y[OMEGA + i] as usize;
        if cut < index || cut > OMEGA {
            return None;
        }
        let first = index;
        while index < cut {
            if index > first && y[index - 1] >= y[index] {
                return None;
            }
            hi[y[index] as usize] = true;
            index += 1;
        }
    }
    if y[index..OMEGA].iter().any(|&b| b != 0) {
        return None;
    }
    Some(h)
}

/// FIPS 204 Algorithm 40 (UseHint) for γ2 = (q-1)/32.
pub fn use_hint(h: bool, r: u32) -> u32 {
    let (r1, r0) = decompose(r);
    if !h {
        r1
    } else if r0 > 0 {
        (r1 + 1) % 16
    } else {
        (r1 + 15) % 16
    }
}

/// FIPS 204 Algorithm 36 (Decompose): (r1, r0).
pub fn decompose(r: u32) -> (u32, i64) {
    let two_g2 = 2 * GAMMA2 as i64;
    let mut r0 = (r as i64) % two_g2;
    if r0 > GAMMA2 as i64 {
        r0 -= two_g2;
    }
    if r as i64 - r0 == Q as i64 - 1 {
        (0, r0 - 1)
    } else {
        (((r as i64 - r0) / two_g2) as u32, r0)
    }
}

/// The three-byte candidates of an ExpandA stream and the accepted coefficients.
pub fn rej_ntt_poly(bytes: &[u8]) -> Option<[u32; 256]> {
    let mut out = [0u32; 256];
    let mut n = 0;
    for c in bytes.chunks(3) {
        let v = c[0] as u32 | (c[1] as u32) << 8 | ((c[2] & 0x7f) as u32) << 16;
        if v < Q {
            out[n] = v;
            n += 1;
            if n == 256 {
                return Some(out);
            }
        }
    }
    None
}

/// FIPS 204 Algorithm 29 (SampleInBall) over one squeezed SHAKE256 block.
pub fn sample_in_ball(bytes: &[u8]) -> Option<[i32; 256]> {
    let mut signs = u64::from_le_bytes(bytes[..8].try_into().unwrap());
    let mut c = [0i32; 256];
    let mut pos = 8;
    for i in 256 - TAU..256 {
        let j = loop {
            if pos == bytes.len() {
                return None;
            }
            let j = bytes[pos] as usize;
            pos += 1;
            if j <= i {
                break j;
            }
        };
        c[i] = c[j];
        c[j] = 1 - 2 * (signs & 1) as i32;
        signs >>= 1;
    }
    Some(c)
}

fn modq(x: i64) -> u32 {
    x.rem_euclid(Q as i64) as u32
}

/// `ML-DSA.Verify_internal` with external µ, recording the witness. `Ok` means accept.
pub fn witness(pk: &[u8], mu: &[u8; 64], sig: &[u8]) -> Result<Witness, Reject> {
    witness_with(pk, mu, sig, true)
}

/// HintBitUnpack without its encoding checks: every index byte below the (clamped) cut sets its
/// bit, whatever the order, and padding is ignored.
pub fn hint_unpack_lenient(y: &[u8]) -> [[bool; 256]; K] {
    let mut h = [[false; 256]; K];
    let mut index = 0usize;
    for (i, hi) in h.iter_mut().enumerate() {
        let cut = (y[OMEGA + i] as usize).min(OMEGA);
        while index < cut {
            hi[y[index] as usize] = true;
            index += 1;
        }
    }
    h
}

/// The witness a cheating prover would build: the hint decoded leniently and neither the
/// z-norm bound nor `c̃ = c̃'` checked. For adversarial tests of the circuit only; a batch built
/// from it must not prove.
pub fn witness_unchecked(pk: &[u8], mu: &[u8; 64], sig: &[u8]) -> Result<Witness, Reject> {
    witness_with(pk, mu, sig, false)
}

fn witness_with(pk: &[u8], mu: &[u8; 64], sig: &[u8], strict: bool) -> Result<Witness, Reject> {
    if pk.len() != PK_BYTES || sig.len() != SIG_BYTES {
        return Err(Reject::Length);
    }
    let rho = &pk[..32];
    let mut t1 = [[0u32; 256]; K];
    for (i, t) in t1.iter_mut().enumerate() {
        t.copy_from_slice(&decode_bits(&pk[32 + 320 * i..32 + 320 * (i + 1)], 10, 256));
    }
    let ctilde = &sig[..CTILDE_BYTES];
    let mut u = [[0u32; 256]; L];
    for (j, uj) in u.iter_mut().enumerate() {
        let off = Z_OFFSET + 640 * j;
        uj.copy_from_slice(&decode_bits(&sig[off..off + 640], 20, 256));
    }
    let h = match strict {
        true => hint_unpack(&sig[HINT_OFFSET..]).ok_or(Reject::Hint)?,
        false => hint_unpack_lenient(&sig[HINT_OFFSET..]),
    };
    if strict && u.iter().flatten().any(|&x| !(BETA + 1..=2 * GAMMA1 - BETA - 1).contains(&x)) {
        return Err(Reject::ZNorm);
    }
    let tr = shake(SHAKE256_RATE, pk, 64);
    let mut ea = Vec::with_capacity(K * L);
    let mut a_hat = [[[0u32; 256]; L]; K];
    for (i, row) in a_hat.iter_mut().enumerate() {
        for (j, a) in row.iter_mut().enumerate() {
            let mut seed = rho.to_vec();
            seed.push(j as u8);
            seed.push(i as u8);
            let run = shake(SHAKE128_RATE, &seed, EA_BLOCKS * SHAKE128_RATE);
            *a = rej_ntt_poly(&run.output).ok_or(Reject::Unsupported)?;
            ea.push(run);
        }
    }
    let sib = shake(SHAKE256_RATE, ctilde, SHAKE256_RATE);
    let c = sample_in_ball(&sib.output).ok_or(Reject::Unsupported)?;

    let fs = ntt_schedule(true);
    let is = ntt_schedule(false);
    let mut fwd = Vec::with_capacity(FWD_POLYS);
    for uj in &u {
        let zq: [u32; 256] = core::array::from_fn(|k| modq(GAMMA1 as i64 - uj[k] as i64));
        fwd.push(ntt_stages(&zq, &fs));
    }
    for ti in &t1 {
        let tq: [u32; 256] = core::array::from_fn(|k| ti[k] << 13);
        fwd.push(ntt_stages(&tq, &fs));
    }
    let negc: [u32; 256] = core::array::from_fn(|k| modq(-(c[k] as i64)));
    fwd.push(ntt_stages(&negc, &fs));

    let mut inv = Vec::with_capacity(K);
    let mut w1p = [[0u32; 256]; K];
    for i in 0..K {
        let what: [u32; 256] = core::array::from_fn(|k| {
            let mut acc = 0u64;
            for j in 0..L {
                acc += a_hat[i][j][k] as u64 * fwd[j][8][k] as u64;
            }
            acc += fwd[L + K][8][k] as u64 * fwd[L + i][8][k] as u64;
            (acc % Q as u64) as u32
        });
        let st = ntt_stages(&what, &is);
        for k in 0..256 {
            w1p[i][k] = use_hint(h[i][k], st[8][k]);
        }
        inv.push(st);
    }
    let mut w1enc = Vec::with_capacity(768);
    for w in &w1p {
        for m in 0..128 {
            w1enc.push((w[2 * m] | w[2 * m + 1] << 4) as u8);
        }
    }
    let mut ct_in = mu.to_vec();
    ct_in.extend_from_slice(&w1enc);
    let ct = shake(SHAKE256_RATE, &ct_in, CTILDE_BYTES);
    if strict && ct.output != ctilde {
        return Err(Reject::CTilde);
    }
    let sd = shake(SHAKE256_RATE, sig, 64);
    Ok(Witness {
        pk: pk.to_vec(),
        mu: *mu,
        sig: sig.to_vec(),
        t1,
        u,
        h,
        a_hat,
        c,
        fwd,
        inv,
        w1p,
        w1enc,
        tr,
        ea,
        sib,
        ct,
        sd,
    })
}

pub fn verify(pk: &[u8], mu: &[u8; 64], sig: &[u8]) -> bool {
    witness(pk, mu, sig).is_ok()
}

/// µ = SHAKE256(SHAKE256(pk, 64) ‖ 0 ‖ |ctx| ‖ ctx ‖ M, 64): FIPS 204 Algorithm 3's pure µ.
pub fn mu_for(pk: &[u8], ctx: &[u8], msg: &[u8]) -> [u8; 64] {
    let tr = shake(SHAKE256_RATE, pk, 64).output;
    let mut m = tr;
    m.push(0);
    m.push(ctx.len() as u8);
    m.extend_from_slice(ctx);
    m.extend_from_slice(msg);
    shake(SHAKE256_RATE, &m, 64).output.try_into().unwrap()
}
