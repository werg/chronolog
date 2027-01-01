//! Computation keys: BGV over RNS with worst-case noise bounds (docs/HOMOMORPHIC.md §8).
//!
//! **What a ciphertext says.** With the key's secret `s`, `c0 + c1·s = m + t·v (mod Q)`, where the plaintext `m` has coefficients in
//! [−t/2, t/2 − 1] and `‖v‖∞ ≤ ν`. Every function here keeps that true, and the proof of its new `ν` stands beside it. `ν` is a bound for every
//! plaintext, key and error that the samplers can give, not for most of them.
//!
//! **Facts used throughout.** Norms are over whole-number coefficients, and products are modulo X^N + 1:
//!
//! ```text
//! (P)   ‖a·b‖∞ ≤ ‖a‖_1·‖b‖∞ and ‖a·b‖∞ ≤ N·‖a‖∞·‖b‖∞      each coefficient is a signed sum of N products, each a_i used once
//! (W)   x = [x]_t + t·k  with |k| ≤ (|x| + t/2)/t            since |[x]_t| ≤ t/2; k is whole, so the bound may be rounded down
//! (S)   ‖s‖∞ ≤ S, ‖s‖_1 ≤ S·L_s, ‖e‖∞ ≤ 21·S, ‖e‖_1 ≤ S·L_e  sums of S capped samples (§5.6)
//! (D)   [c0 + c1·s]_Q = m + t·v  whenever  2t·ν + t < Q        then |m + t·v| ≤ t/2 + t·ν < Q/2
//! ```
//!
//! Secrets are `s`, the coins of `encrypt`, its plaintext, and smudging noise. Nothing here branches on one or uses one as an index.

use crate::hash::{prf, prf_xof, xof, Xof};
use crate::params::{params, Params, Set};
use crate::ring::{intt, moduli, ntt, pack, Modulus, Poly};
use crate::sample::{cbd21, smudge, subset_secret, ternary};
use crate::HeError;
use alloc::vec::Vec;

type Result<T> = core::result::Result<T, HeError>;

/// The plaintext modulus of every threshold key.
pub const T16: u64 = 1 << 16;
/// The largest absolute value of a `Cbd21` coefficient.
const ERR: u128 = 21;
/// `|k|` of `mul_scalar` is at most this.
pub const MAX_SCALAR: u32 = 1 << 15;

// ---------------------------------------------------------------------------------------------------------------------------------------
// Keys and what they are for

/// A bound on `‖v‖∞`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Nu(pub u128);

/// What the bounds of a key depend on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyShape {
    pub set: Set,
    pub t: u64,
    /// How many subsets' secrets the key's secret is the sum of; 1 for a person's own key.
    pub s: u32,
    /// `40 + ⌈log2 dmax⌉` for a threshold key, 0 for a person's own.
    pub kappa: u32,
}

impl KeyShape {
    /// A threshold key from which at most `dmax` coefficients are ever decrypted.
    pub fn threshold(set: Set, subsets: u32, dmax: u32) -> Result<Self> {
        let shape = KeyShape { set, t: T16, s: subsets, kappa: kappa(dmax)? };
        shape.check()?;
        Ok(shape)
    }
    /// A person's own key (§8.9).
    pub fn single(set: Set, t: u64) -> Result<Self> {
        let shape = KeyShape { set, t, s: 1, kappa: 0 };
        shape.check()?;
        Ok(shape)
    }
    pub fn is_single(&self) -> bool {
        self.s == 1
    }
    pub fn check(&self) -> Result<()> {
        check_kind(self.set, self.t, self.s)?;
        // 64 is dmax = 2^24. What is larger leaves no room for noise in any set
        let kappa = if self.is_single() { self.kappa == 0 } else { (40..=64).contains(&self.kappa) };
        if kappa { Ok(()) } else { Err(HeError::Set) }
    }
}

/// `t` other than 2^16 is for B12 and one person alone: B13 is there for multiplying, and both key switching and modulus switching need
/// every prime to be 1 modulo `t`.
fn check_kind(set: Set, t: u64, s: u32) -> Result<()> {
    let t_fits = t == T16 || (set == Set::B12 && s == 1 && (t == 1 << 24 || t == 1 << 32));
    // C(n, f) for n = 4, 7, 10, 13
    if set != Set::L10 && t_fits && [1, 4, 21, 120, 715].contains(&s) { Ok(()) } else { Err(HeError::Set) }
}

/// `40 + ⌈log2 dmax⌉` (§8.1); the logarithm, rounded up, is how many bits dmax − 1 has.
pub fn kappa(dmax: u32) -> Result<u32> {
    if dmax == 0 { Err(HeError::Budget) } else { Ok(40 + 32 - (dmax - 1).leading_zeros()) }
}

/// How many primes a ciphertext of a fresh encryption has: all of `Q`.
pub fn top_level(set: Set) -> u8 {
    params(set).q.len() as u8
}
/// The level at which shares are given (§8.3).
pub fn decryption_level(set: Set) -> u8 {
    match set {
        Set::B13 => 3,
        _ => top_level(set),
    }
}

/// It doesn't say `κ`, which nobody needs to encrypt: that is in the key's `KeyRequest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    set: Set,
    t: u64,
    s: u32,
    kid: [u8; 32],
    b: Poly,
}
impl PublicKey {
    /// `s` as in `KeyShape`.
    pub fn new(set: Set, t: u64, s: u32, kid: [u8; 32], b: Poly) -> Result<Self> {
        check_kind(set, t, s)?;
        check_poly(&b, set, top_level(set))?;
        Ok(PublicKey { set, t, s, kid, b })
    }
    pub fn set(&self) -> Set {
        self.set
    }
    pub fn t(&self) -> u64 {
        self.t
    }
    pub fn s(&self) -> u32 {
        self.s
    }
    pub fn kid(&self) -> &[u8; 32] {
        &self.kid
    }
    pub fn b(&self) -> &Poly {
        &self.b
    }
}

/// A person's own secret key. Everything in it follows from `seed`, the set and `t`.
#[derive(Clone)]
pub struct SecretKey {
    shape: KeyShape,
    kid: [u8; 32],
    seed: [u8; 32],
    sigma: [u8; 32],
    s: Vec<i8>,
}
impl SecretKey {
    /// `σ = PRF(seed, "own", set ‖ t)`, from which `kid`, `s`, `e` and the relinearisation key follow (§8.9).
    ///
    /// The set and `t` are in it because one seed may serve for two of them: with the same a, s and e, b − b' = (t − t')·e would say e, and with it
    /// s, to anybody who sees both keys.
    pub fn from_seed(set: Set, t: u64, seed: &[u8; 32]) -> Result<Self> {
        let shape = KeyShape::single(set, t)?;
        let sigma = prf(seed, "own", &[set.name().as_bytes(), &t.to_le_bytes()].concat());
        let (s, _) = subset_secret(set, &sigma);
        Ok(SecretKey { shape, kid: prf(&sigma, "kid", &[]), seed: *seed, sigma, s })
    }
    pub fn shape(&self) -> &KeyShape {
        &self.shape
    }
    pub fn kid(&self) -> &[u8; 32] {
        &self.kid
    }
    /// What the person keeps.
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }
    /// `σ`. It stands in place of `seed_{A,kid}`: a person is the one subset of their own key, for `bgv_part` and for `rkg` too.
    pub fn sigma(&self) -> &[u8; 32] {
        &self.sigma
    }
}

/// Coefficients in [−t/2, t/2 − 1], `N` of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plaintext {
    set: Set,
    t: u64,
    coeffs: Vec<i32>,
}
impl Plaintext {
    /// Coefficients that are not given are zero.
    pub fn new(set: Set, t: u64, coeffs: &[i32]) -> Result<Self> {
        let n = params(set).n;
        if set == Set::L10 || ![T16, 1 << 24, 1 << 32].contains(&t) {
            return Err(HeError::Set);
        }
        // Looks at all of them, whichever is out of range
        let half = (t / 2) as i64;
        let out = coeffs.iter().fold(0, |bad, c| bad | (*c as i64 + half) | (half - 1 - *c as i64));
        if coeffs.len() > n || out < 0 {
            return Err(HeError::NotCanonical);
        }
        let mut coeffs = coeffs.to_vec();
        coeffs.resize(n, 0);
        Ok(Plaintext { set, t, coeffs })
    }
    pub fn set(&self) -> Set {
        self.set
    }
    pub fn t(&self) -> u64 {
        self.t
    }
    pub fn coeffs(&self) -> &[i32] {
        &self.coeffs
    }
    /// At most 2^13·2^31.
    pub fn norm1(&self) -> u128 {
        self.coeffs.iter().map(|c| c.unsigned_abs() as u128).sum()
    }
}

/// Of degree 2 always, in the NTT domain. The fields are open because whoever holds one can write any bytes anyway: what makes a ciphertext
/// good is a proof (§9) or the work of those who made it, not this type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ciphertext {
    pub set: Set,
    pub t: u64,
    /// As in `KeyShape`.
    pub s: u32,
    pub kid: [u8; 32],
    pub level: u8,
    pub nu: Nu,
    pub c0: Poly,
    pub c1: Poly,
}
impl Ciphertext {
    /// Whether this is a ciphertext that could be one of some key, with a bound that allows decryption.
    pub fn check(&self) -> Result<()> {
        check_kind(self.set, self.t, self.s)?;
        check_poly(&self.c0, self.set, self.level)?;
        check_poly(&self.c1, self.set, self.level)?;
        admit(self.set, self.level, self.t, self.nu.0).map(|_| ())
    }
    pub fn is_of(&self, pk: &PublicKey) -> bool {
        (self.set, self.t, self.s, self.kid) == (pk.set, pk.t, pk.s, pk.kid)
    }
    fn params(&self) -> &'static Params {
        params(self.set)
    }
    fn with(&self, nu: u128, c0: Poly, c1: Poly) -> Result<Self> {
        Ok(Ciphertext { set: self.set, t: self.t, s: self.s, kid: self.kid, level: c0.level, nu: admit(self.set, c0.level, self.t, nu)?, c0, c1 })
    }
}

fn check_poly(p: &Poly, set: Set, level: u8) -> Result<()> {
    if p.set != set {
        return Err(HeError::Set);
    }
    if p.level != level || !(1..=top_level(set)).contains(&level) || !p.ntt || p.r.len() != level as usize * params(set).n {
        return Err(HeError::Level);
    }
    Ok(())
}

/// Relinearisation key of B13: `rlk_j0, rlk_j1` for each prime `j` of `Q`, over `QP`, in the NTT domain. Made in `rkg.rs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelinKey {
    pub(crate) kid: [u8; 32],
    pub(crate) r: Vec<[Poly; 2]>,
}
impl RelinKey {
    pub fn kid(&self) -> &[u8; 32] {
        &self.kid
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// Noise rules (§8.4)
//
// Each is a function of public whole numbers. They saturate at 2^128 − 1, and `admit` refuses that value at every level. The modulus alone
// wouldn't: at level 5 of B13 it is 2^150 and allows ν up to 2^133, so a bound that had stuck at 2^128 − 1 would pass although the noise may
// be larger, and modulus switching would then make a small and wrong bound of it.

fn ceil_div(a: u128, b: u128) -> u128 {
    a.div_ceil(b)
}

/// The largest `ν` with 2t·ν + t < Q, but at most 2^128 − 2.
pub fn nu_room(set: Set, level: u8, t: u64) -> u128 {
    // ν ≤ (Q − t − 1)/(2t), rounded down. Every Q here is larger than 2^26 for one prime; there may be no room at all then
    let q = moduli(set)[..level as usize].iter().fold(Wide::from_u128(1), |q, m| q.times(m.q));
    let free = q.minus(Wide::from_u128(t as u128 + 1));
    if free.negative() == 0 { free.shr(t.trailing_zeros() + 1).to_u128().min(u128::MAX - 1) } else { 0 }
}
fn admit(set: Set, level: u8, t: u64, nu: u128) -> Result<Nu> {
    if nu <= nu_room(set, level, t) { Ok(Nu(nu)) } else { Err(HeError::Bound) }
}

/// c0 + c1·s = b·u + t·e0 + m + (a·u + t·e1)·s, and b = −a·s + t·e, so it is m + t·(e·u + e0 + e1·s).
/// By (P) and (S): ‖e·u‖∞ ≤ ‖e‖_1·1 ≤ S·L_e, ‖e1·s‖∞ ≤ 21·S·L_s, ‖e0‖∞ ≤ 21.
pub fn nu_fresh(set: Set, s: u32) -> Nu {
    let (p, s) = (params(set), s as u128);
    Nu(s * p.l_e as u128 + ERR * s * p.l_s as u128 + ERR)
}
/// m1 ± m2 lies in [−t, t − 1], so by (W) with |x| ≤ t: |k| ≤ 3/2, which is 1 for a whole k. v = v1 ± v2 + k.
pub fn nu_add(a: u128, b: u128) -> u128 {
    a.saturating_add(b).saturating_add(1)
}
/// As `nu_add` with a plaintext that has no noise.
pub fn nu_add_plain(a: u128) -> u128 {
    a.saturating_add(1)
}
/// −m leaves the range for m = −t/2 alone: −(−t/2 + t·v) = t/2 − t·v = −t/2 + t·(1 − v). With v = −ν that is ν + 1.
pub fn nu_neg(a: u128) -> u128 {
    a.saturating_add(1)
}
/// Times an integer k, or a plaintext p (centered), of norm `w` = |k| or ‖p‖_1. By (P) the noise becomes at most w·ν and the message, over
/// the whole numbers, at most w·t/2, so by (W) wrapping it adds at most (w·t/2 + t/2)/t = (w + 1)/2.
pub fn nu_mul(w: u128, a: u128) -> u128 {
    w.saturating_mul(a).saturating_add(w / 2 + 1)
}
/// (m1 + t·v1)(m2 + t·v2) = m1·m2 + t·(m1·v2 + m2·v1 + t·v1·v2). By (P) with ‖m‖∞ ≤ t/2 the bracket is at most N·(t/2)·(ν1 + ν2) + N·t·ν1·ν2,
/// and ‖m1·m2‖∞ ≤ N·t²/4, so by (W) wrapping it adds at most N·t/4 + 1/2.
pub fn nu_tensor(n: u128, t: u128, a: u128, b: u128) -> u128 {
    let nt = n * t;
    (nt / 2).saturating_mul(a.saturating_add(b)).saturating_add(nt.saturating_mul(a).saturating_mul(b)).saturating_add(nt / 4 + 1)
}
/// What `divide` adds at most, whatever it divides (proved there).
pub fn nu_rounding(set: Set, s: u32, t: u128) -> u128 {
    ceil_div((s as u128 * params(set).l_s as u128 + 1) * (t + 1), 2 * t) + 1
}
/// The error of a relinearisation key, as `rlk_j0 + s·rlk_j1 = P·w_j·s² + t·E_j`, is E_j = s·e0 + u·e1 + e2 + e3 (`rkg.rs`), with each of the
/// four errors a sum of S samples and ‖s‖_1, ‖u‖_1 ≤ S·L_s. So ‖E_j‖∞ ≤ 2·S·L_s·21·S + 2·21·S.
pub fn nu_rlk(set: Set, s: u32) -> u128 {
    let (ls, s) = (params(set).l_s as u128, s as u128);
    ERR * s * (2 * s * ls + 2)
}
/// Σ_j D_j·rlk_j, with the digits |D_j| ≤ ⌊q_j/2⌋, is an encryption of P·c2·s² with the noise Σ_j D_j·E_j, at most ℓ·N·⌊q_max/2⌋·ε by (P).
/// Dividing by P divides that noise and adds the rounding; the whole is added to the tensor, whose message it leaves as it is.
pub fn nu_relinearise(set: Set, s: u32, level: u8, t: u128, tensor: u128) -> u128 {
    let p = params(set);
    let q_max = p.q[..level as usize].iter().max().copied().unwrap_or(0) as u128;
    let special = p.p.unwrap_or(1) as u128;
    let switched = (level as u128 * p.n as u128 * (q_max / 2)).saturating_mul(nu_rlk(set, s));
    tensor.saturating_add(ceil_div(switched, special)).saturating_add(nu_rounding(set, s, t))
}
pub fn nu_switch(set: Set, s: u32, q: u32, t: u128, a: u128) -> u128 {
    ceil_div(a, q as u128).saturating_add(nu_rounding(set, s, t))
}

/// The largest `ν` of which shares are given: 2t·(ν + S·2^(κ + bitlen ν)) + t < Q at the level of decryption. 0 if there is none, or if the
/// shape is none; no ciphertext has so small a bound. For a person's own key, who smudges nothing, all that decrypts.
///
/// The left side rises with ν, so the largest has the largest length for which a number of just that many bits fits.
pub fn nu_max(shape: &KeyShape) -> Nu {
    if shape.check().is_err() {
        return Nu(0);
    }
    let room = nu_room(shape.set, decryption_level(shape.set), shape.t);
    if shape.is_single() {
        return Nu(room);
    }
    let of_length = |bits: u32| {
        let smudging = 1u128.checked_shl(shape.kappa + bits)?.checked_mul(shape.s as u128)?;
        let nu = room.checked_sub(smudging)?.min((1 << bits) - 1);
        (nu >> (bits - 1) != 0).then_some(nu)
    };
    Nu((1..=100).rev().find_map(of_length).unwrap_or(0))
}
/// Whether a fresh ciphertext, taken down to the level of decryption, could be decrypted under a key of this shape. A request for a key that cannot do
/// even that is refused (§8.1).
pub fn possible(shape: &KeyShape) -> bool {
    let (set, s) = (shape.set, shape.s);
    let down = (decryption_level(set)..top_level(set)).rev();
    let nu = down.fold(nu_fresh(set, s).0, |nu, last| nu_switch(set, s, params(set).q[last as usize], shape.t as u128, nu));
    Nu(nu) <= nu_max(shape)
}
/// `b` of §8.6, `κ + bitlen(ν_max)`.
///
/// A share shifts by at most ν < 2^bitlen(ν_max) = 2^(b−κ) against one made from the plaintext alone, and a uniform variable on 2^(b+1) values
/// that is shifted by δ has distance δ/2^(b+1) from itself: below 2^(−κ−1).
pub fn smudge_bits(shape: &KeyShape) -> u32 {
    shape.kappa + (128 - nu_max(shape).0.leading_zeros())
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// Numbers modulo Q

/// A whole number of 192 bits in two's complement. Q has at most 150, so sums of five residues and their signs fit. No operation looks at a
/// value to decide what it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Wide([u64; 3]);

impl Wide {
    const ZERO: Wide = Wide([0; 3]);
    fn from_u128(x: u128) -> Self {
        Wide([x as u64, (x >> 64) as u64, 0])
    }
    fn from_i64(x: i64) -> Self {
        let sign = (x >> 63) as u64;
        Wide([x as u64, sign, sign])
    }
    fn plus(self, b: Wide) -> Self {
        let (mut out, mut carry) = ([0; 3], 0u128);
        for (i, o) in out.iter_mut().enumerate() {
            let x = self.0[i] as u128 + b.0[i] as u128 + carry;
            *o = x as u64;
            carry = x >> 64;
        }
        Wide(out)
    }
    fn minus(self, b: Wide) -> Self {
        // −b = !b + 1
        let (mut out, mut carry) = ([0; 3], 1u128);
        for (i, o) in out.iter_mut().enumerate() {
            let x = self.0[i] as u128 + !b.0[i] as u128 + carry;
            *o = x as u64;
            carry = x >> 64;
        }
        Wide(out)
    }
    fn times(self, k: u32) -> Self {
        let (mut out, mut carry) = ([0; 3], 0u128);
        for (i, o) in out.iter_mut().enumerate() {
            let x = self.0[i] as u128 * k as u128 + carry;
            *o = x as u64;
            carry = x >> 64;
        }
        Wide(out)
    }
    /// All ones if below zero, else 0.
    fn negative(self) -> u64 {
        ((self.0[2] as i64) >> 63) as u64
    }
    /// `a` where the mask is all ones, `b` where it is 0.
    fn choose(mask: u64, a: Wide, b: Wide) -> Self {
        Wide(core::array::from_fn(|i| (a.0[i] & mask) | (b.0[i] & !mask)))
    }
    fn abs(self) -> Self {
        Wide::choose(self.negative(), Wide::ZERO.minus(self), self)
    }
    /// For what is not below zero; 0 < by < 64, and `by` is public.
    fn shr(self, by: u32) -> Self {
        let [a, b, c] = self.0;
        Wide([a >> by | b << (64 - by), b >> by | c << (64 - by), c >> by])
    }
    /// What is not below zero, or 2^128 − 1 if it is more.
    fn to_u128(self) -> u128 {
        let [a, b, c] = self.0;
        // All ones unless c = 0
        let over = ((c | c.wrapping_neg()) as i64 >> 63) as u64;
        (a | over) as u128 | ((b | over) as u128) << 64
    }
}

/// From residues to the whole number between −Q/2 and Q/2.
struct Crt {
    m: &'static [Modulus],
    q: Wide,
    /// (Q − 1)/2.
    half: Wide,
    /// Q/q_i, and its inverse modulo q_i.
    parts: Vec<(Wide, u32)>,
}
impl Crt {
    fn new(set: Set, level: u8) -> Self {
        let m = &moduli(set)[..level as usize];
        let product = |skip: usize| m.iter().enumerate().filter(|(i, _)| *i != skip).fold(Wide::from_u128(1), |q, (_, m)| q.times(m.q));
        let parts = m.iter().enumerate().map(|(i, mi)| {
            let residue = m.iter().enumerate().filter(|(j, _)| *j != i).fold(1, |r, (_, mj)| mi.mul(r, mi.reduce(mj.q as u64)));
            (product(i), mi.inv(residue))
        });
        let q = product(usize::MAX);
        Crt { m, q, half: q.minus(Wide::from_u128(1)).shr(1), parts: parts.collect() }
    }
    /// Σ_i (r_i·(Q/q_i)^{-1} mod q_i)·(Q/q_i) is right modulo every q_i and below ℓ·Q, so ℓ − 1 subtractions bring it below Q.
    fn lift(&self, r: impl Fn(usize) -> u32) -> Wide {
        let mut x = Wide::ZERO;
        for (i, (hat, inv)) in self.parts.iter().enumerate() {
            x = x.plus(hat.times(self.m[i].mul(r(i), *inv)));
        }
        for _ in 1..self.parts.len() {
            let less = x.minus(self.q);
            x = Wide::choose(less.negative(), x, less);
        }
        Wide::choose(self.half.minus(x).negative(), x.minus(self.q), x)
    }
}

/// One coefficient from its residues, one for each of the first `level` primes: `[x]_t` of the representative x in (−Q/2, Q/2), and
/// |x − [x]_t|/t. For an LWE sample that is extracted from a ciphertext (`matching.rs`).
pub(crate) fn decode_residues(set: Set, level: u8, t: u64, r: &[u32]) -> (i64, u128) {
    decode(Crt::new(set, level).lift(|i| r[i]), t.trailing_zeros())
}

/// `[x]_t` and |x − [x]_t|/t, the latter at most 2^128 − 1.
fn decode(x: Wide, t_bits: u32) -> (i64, u128) {
    let m = centered(x.0[0] as i64, t_bits);
    (m, x.minus(Wide::from_i64(m)).abs().shr(t_bits).to_u128())
}
/// `[x]_t`: the low bits of x, read as a number in two's complement.
fn centered(x: i64, t_bits: u32) -> i64 {
    (x << (64 - t_bits)) >> (64 - t_bits)
}
/// The larger of two, without a branch.
fn max_u128(a: u128, b: u128) -> u128 {
    // The highest bit of the borrow of a − b: one if a < b
    let less = ((!a & b) | ((!a | b) & a.wrapping_sub(b))) >> 127;
    let mask = less.wrapping_neg();
    (b & mask) | (a & !mask)
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// Making keys (§8.1)

/// `â`, public, from the key's id.
fn crs(set: Set, kid: &[u8; 32]) -> Poly {
    Poly::uniform(set, top_level(set), |i| xof("bgv-crs", &[&kid[..], &[i]].concat()))
}
/// Short coefficients in the NTT domain.
pub(crate) fn lifted<T: Copy + Into<i64>>(set: Set, level: u8, v: &[T]) -> Poly {
    let mut p = Poly::lift(set, level, v);
    ntt(&mut p);
    p
}
/// `t·e`, in the NTT domain.
pub(crate) fn noise(set: Set, level: u8, t: u64, e: &[i8]) -> Poly {
    let mut p = lifted(set, level, e);
    p.scale(t as i64);
    p
}

/// `b̂_A` of a subset. `seed` is `seed_{A,kid}` (`ceremony::key_seed`), not `seed_A`.
pub fn bgv_part(shape: &KeyShape, kid: &[u8; 32], seed: &[u8; 32]) -> Result<Poly> {
    shape.check()?;
    let level = top_level(shape.set);
    let (s, e) = subset_secret(shape.set, seed);
    let mut minus_s = lifted(shape.set, level, &s);
    minus_s.negate();
    let mut b = noise(shape.set, level, shape.t, &e);
    b.add_product(&crs(shape.set, kid), &minus_s);
    Ok(b)
}

/// The sum of the parts of all subsets. Their order doesn't matter.
pub fn bgv_public(shape: &KeyShape, kid: &[u8; 32], parts: &[Poly]) -> Result<PublicKey> {
    shape.check()?;
    if parts.len() != shape.s as usize {
        return Err(HeError::Committee);
    }
    let mut b = Poly::zero(shape.set, top_level(shape.set), true);
    for p in parts {
        check_poly(p, shape.set, b.level)?;
        b.add_assign(p);
    }
    PublicKey::new(shape.set, shape.t, shape.s, *kid, b)
}

/// A person's own key (§8.9).
pub fn single_keygen(set: Set, t: u64, seed: &[u8; 32]) -> Result<(SecretKey, PublicKey)> {
    let sk = SecretKey::from_seed(set, t, seed)?;
    let part = bgv_part(&sk.shape, &sk.kid, &sk.sigma)?;
    let pk = bgv_public(&sk.shape, &sk.kid, &[part])?;
    Ok((sk, pk))
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// Encryption and operations

/// Encrypts with coins that are a function of `seed`, which has to be fresh. This is what `he-seal` proves (§9.1).
pub fn encrypt(pk: &PublicKey, m: &Plaintext, seed: &[u8; 32]) -> Result<Ciphertext> {
    let PublicKey { set, t, s, .. } = *pk;
    if (m.set, m.t) != (set, t) {
        return Err(HeError::Set);
    }
    let (n, level) = (params(set).n, top_level(set));
    let coins = |tag: &str| -> Xof { prf_xof(seed, tag, &[]) };
    let u = lifted(set, level, &ternary(n, &mut coins("enc-u")));
    // At most 21·2^32 + 2^31 in absolute value, far inside what `reduce_i64` takes
    let masked: Vec<i64> = cbd21(n, &mut coins("enc-e0")).iter().zip(&m.coeffs).map(|(e, m)| t as i64 * *e as i64 + *m as i64).collect();
    let mut c0 = lifted(set, level, &masked);
    c0.add_product(&pk.b, &u);
    let mut c1 = noise(set, level, t, &cbd21(n, &mut coins("enc-e1")));
    c1.add_product(&crs(set, &pk.kid), &u);
    let nu = admit(set, level, t, nu_fresh(set, s).0)?;
    Ok(Ciphertext { set, t, s, kid: pk.kid, level, nu, c0, c1 })
}

/// Two ciphertexts can go together if they are of one key and one level.
fn check_pair(a: &Ciphertext, b: &Ciphertext) -> Result<()> {
    a.check()?;
    b.check()?;
    if (a.set, a.t, a.s, a.kid) != (b.set, b.t, b.s, b.kid) {
        return Err(HeError::Set);
    }
    if a.level == b.level { Ok(()) } else { Err(HeError::Level) }
}

/// Adds `b` to `a` in place, for sums of many. If it refuses, `a` is as it was.
pub fn add_assign(a: &mut Ciphertext, b: &Ciphertext) -> Result<()> {
    check_pair(a, b)?;
    a.nu = admit(a.set, a.level, a.t, nu_add(a.nu.0, b.nu.0))?;
    a.c0.add_assign(&b.c0);
    a.c1.add_assign(&b.c1);
    Ok(())
}
pub fn add(a: &Ciphertext, b: &Ciphertext) -> Result<Ciphertext> {
    let mut r = a.clone();
    add_assign(&mut r, b)?;
    Ok(r)
}
pub fn sub(a: &Ciphertext, b: &Ciphertext) -> Result<Ciphertext> {
    check_pair(a, b)?;
    a.with(nu_add(a.nu.0, b.nu.0), crate::ring::sub(&a.c0, &b.c0), crate::ring::sub(&a.c1, &b.c1))
}
pub fn neg(a: &Ciphertext) -> Result<Ciphertext> {
    a.check()?;
    let (mut c0, mut c1) = (a.c0.clone(), a.c1.clone());
    c0.negate();
    c1.negate();
    a.with(nu_neg(a.nu.0), c0, c1)
}

fn check_plain(a: &Ciphertext, p: &Plaintext) -> Result<()> {
    a.check()?;
    if (a.set, a.t) == (p.set, p.t) { Ok(()) } else { Err(HeError::Set) }
}
pub fn add_plain(a: &Ciphertext, p: &Plaintext) -> Result<Ciphertext> {
    check_plain(a, p)?;
    a.with(nu_add_plain(a.nu.0), crate::ring::add(&a.c0, &lifted(a.set, a.level, &p.coeffs)), a.c1.clone())
}
/// `|k| ≤ 2^15`.
pub fn mul_scalar(a: &Ciphertext, k: i32) -> Result<Ciphertext> {
    a.check()?;
    if k.unsigned_abs() > MAX_SCALAR {
        return Err(HeError::NotCanonical);
    }
    let (mut c0, mut c1) = (a.c0.clone(), a.c1.clone());
    c0.scale(k as i64);
    c1.scale(k as i64);
    a.with(nu_mul(k.unsigned_abs() as u128, a.nu.0), c0, c1)
}
pub fn mul_plain(a: &Ciphertext, p: &Plaintext) -> Result<Ciphertext> {
    check_plain(a, p)?;
    let y = lifted(a.set, a.level, &p.coeffs);
    a.with(nu_mul(p.norm1(), a.nu.0), crate::ring::pointwise(&a.c0, &y), crate::ring::pointwise(&a.c1, &y))
}

/// Divides a component by the prime `d` with number `by`, which is not below `level`, and gives it modulo the first `level` primes.
///
/// For each coefficient c: r = [c]_d, k = [−r]_t, δ = r + d·k. Because d = 1 (mod t), δ = r − r = 0 (mod t); and δ = c (mod d). So c − δ is
/// divisible by d, and c' = (c − δ)/d. |r| ≤ (d − 1)/2 and |k| ≤ t/2, so |δ| ≤ (d·(t + 1) − 1)/2 < d·(t + 1)/2, which is below 2^48.
///
/// **What it does to the noise.** Let x0 + x1·s = m·g + t·w modulo d·Q', with Q' the product of what is left, and δ0, δ1 what was taken off.
/// As whole numbers z = (m·g + t·w − δ0 − δ1·s + K·d·Q')/d is whole, and modulo Q' it is (m·g + t·w − δ0 − δ1·s)/d, whole as well.
///
/// - Modulus switching, g = 1, w = v: d·z = m (mod t) and d = 1, so z = m + t·v' with
///   v' = v/d − (δ0 + δ1·s)/(d·t) − m·(d − 1)/(d·t). By (P) and (S) the middle is at most (1 + S·L_s)·(t + 1)/(2t), the last below 1/2.
/// - Key switching, d = P, where the message is P·c2·s²: P·c2·s² divides without remainder, and t·w − δ0 − δ1·s is divisible by P and by t,
///   which have no common factor. So the noise is w/P − (δ0 + δ1·s)/(P·t), with the same middle and no last term.
///
/// Both are at most ⌈|noise|/d⌉ + ρ, ρ = ⌈(1 + S·L_s)·(t + 1)/(2t)⌉ + 1, which is `nu_rounding`.
fn divide(x: &Poly, by: usize, level: u8) -> Poly {
    let d = &moduli(x.set)[by];
    let mut last = x.part(by).to_vec();
    d.inverse(&mut last);
    let delta: Vec<i64> = last
        .iter()
        .map(|c| {
            let r = d.center(*c) as i64;
            r + d.q as i64 * centered(-r, T16.trailing_zeros())
        })
        .collect();
    let mut out = x.truncated(level);
    out.sub_assign(&lifted(x.set, level, &delta));
    for (m, r) in out.parts_mut() {
        let inv = m.inv(m.reduce(d.q as u64));
        r.iter_mut().for_each(|r| *r = m.mul(*r, inv));
    }
    out
}

/// Drops the last `drop` primes, one after the other (§8.5).
pub fn mod_switch(a: &Ciphertext, drop: u8) -> Result<Ciphertext> {
    a.check()?;
    if a.t != T16 {
        return Err(HeError::Set);
    }
    if drop == 0 || drop >= a.level {
        return Err(HeError::Level);
    }
    let mut r = a.clone();
    for _ in 0..drop {
        let last = r.level as usize - 1;
        let nu = nu_switch(r.set, r.s, r.params().q[last], r.t as u128, r.nu.0);
        r = r.with(nu, divide(&r.c0, last, last as u8), divide(&r.c1, last, last as u8))?;
    }
    Ok(r)
}

/// The product, back at degree 2 at once. B13 alone.
///
/// The digits of c2 are D_j = [c2]_{q_j} for the primes of its level. With w_j = 1 modulo q_j and 0 modulo the other primes of Q,
/// Σ_j D_j·w_j = c2 modulo every prime of the level, whichever level it is; so one key does for all levels.
pub fn mul(a: &Ciphertext, b: &Ciphertext, rlk: &RelinKey) -> Result<Ciphertext> {
    check_pair(a, b)?;
    if a.params().p.is_none() || a.t != T16 || rlk.kid != a.kid || rlk.r.len() != a.params().q.len() {
        return Err(HeError::Set);
    }
    // Before the work, so that what is refused costs nothing
    let t = a.t as u128;
    let nu = nu_relinearise(a.set, a.s, a.level, t, nu_tensor(a.params().n as u128, t, a.nu.0, b.nu.0));
    admit(a.set, a.level, a.t, nu)?;

    let mut d0 = crate::ring::pointwise(&a.c0, &b.c0);
    let mut d1 = crate::ring::pointwise(&a.c0, &b.c1);
    d1.add_product(&a.c1, &b.c0);
    let mut d2 = crate::ring::pointwise(&a.c1, &b.c1);
    intt(&mut d2);

    let special = a.params().q.len();
    let all = special as u8 + 1;
    let mut x = [Poly::zero(a.set, all, true), Poly::zero(a.set, all, true)];
    for ((m, c), r) in d2.parts().zip(&rlk.r) {
        let digits: Vec<i32> = c.iter().map(|c| m.center(*c)).collect();
        let digits = lifted(a.set, all, &digits);
        x[0].add_product(&digits, &r[0]);
        x[1].add_product(&digits, &r[1]);
    }
    d0.add_assign(&divide(&x[0], special, a.level));
    d1.add_assign(&divide(&x[1], special, a.level));
    a.with(nu, d0, d1)
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// Decryption (§8.3)

/// `c0 + c1·s`, out of the NTT domain.
fn phase(ct: &Ciphertext, s: &[i8]) -> Poly {
    let mut x = ct.c0.clone();
    x.add_product(&ct.c1, &lifted(ct.set, ct.level, s));
    intt(&mut x);
    x
}

/// Every coefficient, and the noise `‖v‖∞` that the ciphertext really has (2^128 − 1 if it has more). It does not compare that with the bound in
/// the ciphertext, which says whatever its maker wrote: `decrypt_within` does, with a bound that the person knows.
pub fn decrypt_single(sk: &SecretKey, ct: &Ciphertext) -> Result<(Vec<i64>, u128)> {
    ct.check()?;
    if (ct.set, ct.t, ct.s, ct.kid) != (sk.shape.set, sk.shape.t, sk.shape.s, sk.kid) {
        return Err(HeError::Set);
    }
    let (x, crt, n) = (phase(ct, &sk.s), Crt::new(ct.set, ct.level), params(ct.set).n);
    let mut most = 0;
    let values = (0..n)
        .map(|j| {
            let (m, v) = decode(crt.lift(|i| x.r[i * n + j]), ct.t.trailing_zeros());
            most = max_u128(most, v);
            m
        })
        .collect();
    Ok((values, most))
}

/// Decrypts an answer, unless its noise is more than `allowed`, the bound that the person worked out for the computation they asked for. Beyond that its
/// numbers may be wrong.
///
/// **This is no defence against an answer that somebody made up** (§8.9). (0, 1) decrypts to `s` itself with no noise at all, and added to an honest
/// answer it changes the values and not the noise. An answer that can be worked out again is checked before it is decrypted. Of any other nobody may
/// learn from what the person does next what it decrypted to, and a key is for one session.
pub fn decrypt_within(sk: &SecretKey, ct: &Ciphertext, allowed: Nu) -> Result<Vec<i64>> {
    let (values, measured) = decrypt_single(sk, ct)?;
    if measured <= allowed.0 { Ok(values) } else { Err(HeError::Bound) }
}

/// Coefficients to decrypt: strictly rising, and there are such.
pub(crate) fn check_places(set: Set, j: &[u16]) -> Result<()> {
    crate::codec::ascending(j).map_err(|_| HeError::Job)?;
    if j.last().is_some_and(|j| (*j as usize) < params(set).n) { Ok(()) } else { Err(HeError::Job) }
}

/// The residues of `INTT(ĉ0)` at the coefficients `j`, for the first prime, then the second, and so on. Shares lie the same way.
pub fn residues_at(ct: &Ciphertext, j: &[u16]) -> Result<Vec<u32>> {
    ct.check()?;
    check_places(ct.set, j)?;
    let mut c0 = ct.c0.clone();
    intt(&mut c0);
    Ok(pick(&c0, j))
}
fn pick(x: &Poly, j: &[u16]) -> Vec<u32> {
    x.parts().flat_map(|(_, r)| j.iter().map(|j| r[*j as usize])).collect()
}

/// A subset's share of the coefficients `j`: |j| residues for each prime. `seed_k` is `seed_{A,kid}`.
///
/// Given the plaintext, all other shares, and `ĉ0`, this share is fixed by v + E, with v the noise of the ciphertext and E uniform on 2^(b+1)
/// values: `smudge_bits` says what that gives away. So it is refused unless ν ≤ ν_max, and for a person's own key, where nobody smudges.
/// Whether `ν` is true is for the caller, who evaluated the circuit, and so is counting coefficients against `dmax`.
pub fn share(shape: &KeyShape, ct: &Ciphertext, seed_k: &[u8; 32], j: &[u16]) -> Result<Vec<u32>> {
    shape.check()?;
    ct.check()?;
    if shape.is_single() || (ct.set, ct.t, ct.s) != (shape.set, shape.t, shape.s) {
        return Err(HeError::Set);
    }
    if ct.level != decryption_level(ct.set) {
        return Err(HeError::Level);
    }
    let most = nu_max(shape);
    if most == Nu(0) || ct.nu > most {
        return Err(HeError::Bound);
    }
    check_places(ct.set, j)?;
    let (bits, ctid) = (smudge_bits(shape), ct.id());
    let smudging: Vec<i128> = j.iter().map(|j| smudge(bits, &mut prf_xof(seed_k, "smudge", &[&ctid[..], &j.to_le_bytes()].concat()))).collect();
    let (s, _) = subset_secret(ct.set, seed_k);
    let mut x = Poly::zero(ct.set, ct.level, true);
    x.add_product(&ct.c1, &lifted(ct.set, ct.level, &s));
    intt(&mut x);
    let with_noise = |(m, r): (&'static Modulus, &[u32])| -> Vec<u32> {
        let t = m.reduce(ct.t);
        j.iter().zip(&smudging).map(|(j, e)| m.add(r[*j as usize], m.mul(m.reduce_i128(*e), t))).collect()
    };
    Ok(x.parts().flat_map(with_noise).collect())
}

/// The values from the shares of all subsets, one for each, in any order (§8.3): the representatives in [−2^15, 2^15 − 1].
///
/// What comes out is [m + t·(v + Σ E_A)]_Q with |v + Σ E_A| ≤ ν_max + S·2^b, so `nu_max` makes it `m` by (D).
pub fn combine(ct: &Ciphertext, j: &[u16], shares: &[&[u32]]) -> Result<Vec<i32>> {
    let c0 = residues_at(ct, j)?;
    combine_residues(ct.set, ct.level, ct.s, &c0, shares)
}
/// As `combine`, from the residues of `INTT(ĉ0)` that a `JobHeader` has.
pub fn combine_residues(set: Set, level: u8, subsets: u32, c0: &[u32], shares: &[&[u32]]) -> Result<Vec<i32>> {
    check_kind(set, T16, subsets)?;
    if level != decryption_level(set) {
        return Err(HeError::Level);
    }
    if subsets == 1 || shares.len() != subsets as usize {
        return Err(HeError::Committee);
    }
    let count = c0.len() / level as usize;
    let crt = Crt::new(set, level);
    let fits = |x: &[u32]| x.len() == count * level as usize && x.iter().enumerate().all(|(i, r)| *r < crt.m[i / count].q);
    if count == 0 || !fits(c0) || !shares.iter().all(|s| fits(s)) {
        return Err(HeError::NotCanonical);
    }
    let sum = |i: usize, j: usize| shares.iter().fold(c0[i * count + j], |x, s| crt.m[i].add(x, s[i * count + j]));
    Ok((0..count).map(|j| decode(crt.lift(|i| sum(i, j)), T16.trailing_zeros()).0 as i32).collect())
}

/// The digest that members of a subset post for its part (§8.1), its rank in it so that one subset's part cannot pass for another's.
pub fn part_digest(rank: u32, part: &Poly) -> [u8; 32] {
    crate::hash::h("bgv-part", &[&(rank as u16).to_le_bytes()[..], &pack(part)].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_modulo_q_come_back() {
        for (set, level) in [(Set::B12, 4), (Set::B12, 1), (Set::B13, 5), (Set::B13, 3)] {
            let crt = Crt::new(set, level);
            let of = |x: Wide| {
                // x mod q_i from its limbs, 2^64 = (2^32)^2
                let residue = |m: &Modulus, x: Wide| {
                    let below = x.0.iter().rev().flat_map(|l| [l >> 32, l & 0xffff_ffff]).fold(0u128, |r, d| ((r << 32) | d as u128) % m.q as u128);
                    below as u32
                };
                let neg = x.negative() != 0;
                let r: Vec<u32> = crt.m.iter().map(|m| if neg { m.neg(residue(m, x.abs())) } else { residue(m, x) }).collect();
                crt.lift(|i| r[i])
            };
            let one = Wide::from_u128(1);
            for x in [Wide::ZERO, one, crt.half, crt.half.minus(one), one.minus(Wide::from_u128(2)), Wide::ZERO.minus(crt.half)] {
                assert_eq!(of(x), x, "{set:?} level {level}");
            }
            // One past the middle is the lowest
            assert_eq!(of(crt.half.plus(one)), Wide::ZERO.minus(crt.half));
        }
    }

    #[test]
    fn decoding_splits_message_and_noise() {
        for (m, v) in [(0i64, 0i64), (-32768, 5), (-32768, -5), (32767, -1), (-1, 0), (1, 1 << 40)] {
            let x = Wide::from_i64(m + 65536 * v);
            assert_eq!(decode(x, 16), (m, v.unsigned_abs() as u128));
        }
        assert_eq!(Wide([7, 0, 1]).to_u128(), u128::MAX);
        assert_eq!(Wide([7, 9, 0]).to_u128(), 7 | 9 << 64);
        for (a, b) in [(0, 1), (1, 0), (u128::MAX, 0), (0, u128::MAX), (1 << 127, (1 << 127) - 1), (5, 5)] {
            assert_eq!(max_u128(a, b), a.max(b));
        }
    }

    #[test]
    fn the_largest_noise_is_the_largest() {
        // Against the definition of §8.6, one step further
        for set in [Set::B12, Set::B13] {
            for s in [4, 21, 120, 715] {
                for kappa in [40, 44, 50, 64] {
                    let shape = KeyShape { set, t: T16, s, kappa };
                    let room = nu_room(set, decryption_level(set), T16);
                    let fits = |nu: u128| {
                        let bits = 128 - nu.leading_zeros();
                        nu + ((s as u128) << (kappa + bits)) <= room
                    };
                    let most = nu_max(&shape).0;
                    assert!(most == 0 || fits(most));
                    assert!(!fits(most + 1), "{shape:?}");
                }
            }
        }
    }
}
