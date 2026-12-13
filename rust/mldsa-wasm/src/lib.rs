//! Chronolog's one ML-DSA-65 implementation (FIPS 204), as a zero-import `wasm32` module: the
//! RustCrypto `ml-dsa` crate at the version `proofs/sequence/core` pins, behind a small synchronous
//! ABI that `packages/protocol/src/mldsa65.ts` drives. Built by `tools/build-mldsa-wasm.mjs`.
//!
//! The host writes fixed-size inputs into the IO region (`io_ptr`) at the offsets below and message
//! bytes into the chunk region (`chunk_ptr`), at most `CHUNK_BYTES` per `absorb` call, so a message of
//! any length streams through a fixed amount of memory. One operation is in flight at a time:
//!
//! - `public_key()`: SEED -> OUT[..1952].
//! - `sign_begin(ctx_len)` (SEED, CTX), `absorb(len)`..., `sign_end()` (RND) -> OUT[..3309].
//!   Hedged signing: the host writes 32 fresh random bytes at RND before `sign_end`.
//! - `verify_begin(ctx_len)` (PUB, CTX), `absorb(len)`..., `verify_end()` (SIG) -> 1 accepted, 0 refused.
//! - `forget_signer()` (SEED) drops one cached signing key; `forget()` drops every cached key.
//! - `verify_mu()` (PUB, MU, SIG): verification with an externally computed µ (FIPS 204 Algorithm 3's
//!   pre-computed-µ variant), for sequence-proof representatives.
//!
//! µ = SHAKE256(tr ‖ 0 ‖ |ctx| ‖ ctx ‖ M, 64) with tr = SHAKE256(pk, 64), as FIPS 204 Algorithm 2/3
//! compute it. Expanded signing keys (by seed) and verifying keys with their expanded matrix (by
//! encoded key) are kept in small LRU caches; evicted and forgotten signing keys are zeroized, and the
//! seed and randomness are wiped from the IO region as soon as they are read.
#![allow(clippy::missing_safety_doc)]

use core::cell::RefCell;
use core::convert::Infallible;
use hybrid_array::{sizes::U64, Array};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa65, Seed, Signature, SigningKey,
    VerifyingKey,
};

type B64 = Array<u8, U64>;
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use zeroize::Zeroize;

pub const PUBLIC_KEY_BYTES: usize = 1952;
pub const SIGNATURE_BYTES: usize = 3309;
const PUB: usize = 0;
const SIG: usize = 2048;
const CTX: usize = 5376;
const SEED: usize = 5632;
const RND: usize = 5664;
const MU: usize = 5696;
const OUT: usize = 5760;
const IO_BYTES: usize = 9216;
pub const CHUNK_BYTES: usize = 65536;
const SIGNERS: usize = 32;
const VERIFIERS: usize = 128;
static mut EXPANSIONS: u32 = 0;

fn expanded() {
    unsafe { EXPANSIONS = EXPANSIONS.wrapping_add(1) }
}

#[repr(align(16))]
struct Buffers {
    io: [u8; IO_BYTES],
    chunk: [u8; CHUNK_BYTES],
}
static mut BUFFERS: Buffers = Buffers {
    io: [0; IO_BYTES],
    chunk: [0; CHUNK_BYTES],
};

fn io() -> &'static mut [u8; IO_BYTES] {
    // Single-threaded module, one call at a time: no aliasing across calls
    unsafe { &mut (*core::ptr::addr_of_mut!(BUFFERS)).io }
}
fn chunk() -> &'static [u8; CHUNK_BYTES] {
    unsafe { &(*core::ptr::addr_of!(BUFFERS)).chunk }
}

struct Signer {
    seed: [u8; 32],
    key: SigningKey<MlDsa65>,
    tr: [u8; 64],
}
impl Drop for Signer {
    fn drop(&mut self) {
        // `key` zeroizes itself (the crate's `zeroize` feature)
        self.seed.zeroize();
    }
}
struct Verifier {
    encoded: Box<[u8; PUBLIC_KEY_BYTES]>,
    key: VerifyingKey<MlDsa65>,
    tr: [u8; 64],
}
enum Pending {
    Idle,
    Sign { signer: usize, mu: Shake256 },
    Verify { verifier: usize, mu: Shake256 },
}
struct State {
    signers: Vec<Signer>,
    verifiers: Vec<Verifier>,
    pending: Pending,
}
thread_local! {
    static STATE: RefCell<State> = const { RefCell::new(State { signers: Vec::new(), verifiers: Vec::new(), pending: Pending::Idle }) };
}

fn tr_of(encoded: &[u8]) -> [u8; 64] {
    let mut h = Shake256::default();
    h.update(encoded);
    let mut tr = [0u8; 64];
    h.finalize_xof().read(&mut tr);
    tr
}

fn mu_hasher(tr: &[u8; 64], ctx: &[u8]) -> Shake256 {
    let mut h = Shake256::default();
    h.update(tr);
    h.update(&[0, ctx.len() as u8]);
    h.update(ctx);
    h
}

fn finish_mu(h: Shake256) -> B64 {
    let mut mu = B64::default();
    h.finalize_xof().read(&mut mu);
    mu
}

/// The signer for the seed at SEED (cached, most recent first); wipes SEED.
fn signer(state: &mut State) -> usize {
    let buf = io();
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&buf[SEED..SEED + 32]);
    buf[SEED..SEED + 32].zeroize();
    let found = state.signers.iter().position(|s| s.seed == seed);
    let entry = match found {
        Some(i) => state.signers.remove(i),
        None => {
            expanded();
            let key = SigningKey::<MlDsa65>::from_seed(&Seed::from(seed));
            let tr = tr_of(&key.verifying_key().encode());
            Signer { seed, key, tr }
        }
    };
    seed.zeroize();
    state.signers.insert(0, entry);
    state.signers.truncate(SIGNERS);
    0
}

/// The verifier for the key at PUB (cached, most recent first).
fn verifier(state: &mut State) -> usize {
    let buf = io();
    let encoded = &buf[PUB..PUB + PUBLIC_KEY_BYTES];
    let found = state
        .verifiers
        .iter()
        .position(|v| v.encoded[..32] == encoded[..32] && v.encoded[..] == encoded[..]);
    let entry = match found {
        Some(i) => state.verifiers.remove(i),
        None => {
            expanded();
            let enc = EncodedVerifyingKey::<MlDsa65>::try_from(encoded).expect("fixed length");
            let mut boxed = Box::new([0u8; PUBLIC_KEY_BYTES]);
            boxed.copy_from_slice(encoded);
            Verifier {
                tr: tr_of(encoded),
                key: VerifyingKey::decode(&enc),
                encoded: boxed,
            }
        }
    };
    state.verifiers.insert(0, entry);
    state.verifiers.truncate(VERIFIERS);
    0
}

fn decoded_signature() -> Option<Signature<MlDsa65>> {
    let enc = EncodedSignature::<MlDsa65>::try_from(&io()[SIG..SIG + SIGNATURE_BYTES]).ok()?;
    Signature::decode(&enc)
}

/// The host's 32 random bytes, handed to the crate's hedged signing as its RNG output.
struct HostRandomness([u8; 32]);
impl rand_core::TryRng for HostRandomness {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(u32::from_le_bytes([
            self.0[0], self.0[1], self.0[2], self.0[3],
        ]))
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.0[..8]);
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for (i, d) in dst.iter_mut().enumerate() {
            *d = self.0[i % 32];
        }
        Ok(())
    }
}
impl rand_core::TryCryptoRng for HostRandomness {}
impl Drop for HostRandomness {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[no_mangle]
pub extern "C" fn io_ptr() -> *mut u8 {
    io().as_mut_ptr()
}

#[no_mangle]
pub extern "C" fn chunk_ptr() -> *mut u8 {
    unsafe { (*core::ptr::addr_of_mut!(BUFFERS)).chunk.as_mut_ptr() }
}

/// SEED -> OUT[..1952]. Returns 1.
#[no_mangle]
pub extern "C" fn public_key() -> u32 {
    let buf = io();
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&buf[SEED..SEED + 32]);
    buf[SEED..SEED + 32].zeroize();
    expanded();
    let key = SigningKey::<MlDsa65>::from_seed(&Seed::from(seed));
    seed.zeroize();
    buf[OUT..OUT + PUBLIC_KEY_BYTES].copy_from_slice(&key.verifying_key().encode());
    1
}

/// Start signing with the seed at SEED under the context CTX[..ctx_len]. Returns 0 for a context over 255 bytes.
#[no_mangle]
pub extern "C" fn sign_begin(ctx_len: u32) -> u32 {
    if ctx_len > 255 {
        io()[SEED..SEED + 32].zeroize();
        return 0;
    }
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        let i = signer(&mut s);
        let mu = mu_hasher(&s.signers[i].tr, &io()[CTX..CTX + ctx_len as usize]);
        s.pending = Pending::Sign { signer: i, mu };
        1
    })
}

/// Absorb chunk[..len] into the pending operation's message. Returns 0 with nothing pending.
#[no_mangle]
pub extern "C" fn absorb(len: u32) -> u32 {
    if len as usize > CHUNK_BYTES {
        return 0;
    }
    STATE.with(|s| match &mut s.borrow_mut().pending {
        Pending::Sign { mu, .. } | Pending::Verify { mu, .. } => {
            mu.update(&chunk()[..len as usize]);
            1
        }
        Pending::Idle => 0,
    })
}

/// Finish signing with the randomness at RND: the signature goes to OUT[..3309]. Returns 1, or 0 when no signing is pending.
#[no_mangle]
pub extern "C" fn sign_end() -> u32 {
    let buf = io();
    let mut rnd = HostRandomness([0u8; 32]);
    rnd.0.copy_from_slice(&buf[RND..RND + 32]);
    buf[RND..RND + 32].zeroize();
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        let Pending::Sign { signer, mu } = core::mem::replace(&mut s.pending, Pending::Idle) else {
            return 0;
        };
        let mu = finish_mu(mu);
        match s.signers[signer]
            .key
            .expanded_key()
            .sign_mu_randomized(&mu, &mut rnd)
        {
            Ok(sig) => {
                buf[OUT..OUT + SIGNATURE_BYTES].copy_from_slice(&sig.encode());
                1
            }
            Err(_) => 0,
        }
    })
}

/// Start verifying under the key at PUB and the context CTX[..ctx_len]. Returns 0 for a context over 255 bytes.
#[no_mangle]
pub extern "C" fn verify_begin(ctx_len: u32) -> u32 {
    if ctx_len > 255 {
        return 0;
    }
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        let i = verifier(&mut s);
        let mu = mu_hasher(&s.verifiers[i].tr, &io()[CTX..CTX + ctx_len as usize]);
        s.pending = Pending::Verify { verifier: i, mu };
        1
    })
}

/// Finish verifying the signature at SIG: 1 accepted, 0 refused (malformed included).
#[no_mangle]
pub extern "C" fn verify_end() -> u32 {
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        let Pending::Verify { verifier, mu } = core::mem::replace(&mut s.pending, Pending::Idle)
        else {
            return 0;
        };
        let mu = finish_mu(mu);
        match decoded_signature() {
            Some(sig) => s.verifiers[verifier].key.verify_mu(&mu, &sig) as u32,
            None => 0,
        }
    })
}

/// Verify the signature at SIG over the µ at MU under the key at PUB: 1 accepted, 0 refused.
#[no_mangle]
pub extern "C" fn verify_mu() -> u32 {
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.pending = Pending::Idle;
        let i = verifier(&mut s);
        let mut mu = B64::default();
        mu.copy_from_slice(&io()[MU..MU + 64]);
        match decoded_signature() {
            Some(sig) => s.verifiers[i].key.verify_mu(&mu, &sig) as u32,
            None => 0,
        }
    })
}

/// Drop the cached signing key of the seed at SEED (zeroized), when there is one; wipes SEED.
#[no_mangle]
pub extern "C" fn forget_signer() {
    let buf = io();
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.pending = Pending::Idle;
        s.signers.retain(|k| k.seed[..] != buf[SEED..SEED + 32]);
    });
    buf[SEED..SEED + 32].zeroize();
}

/// How many keys this module has expanded (signing keys from seeds, verifying keys from encodings).
#[no_mangle]
pub extern "C" fn key_expansions() -> u32 {
    unsafe { EXPANSIONS }
}

/// Drop every cached key (signing keys are zeroized) and any pending operation.
#[no_mangle]
pub extern "C" fn forget() {
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.pending = Pending::Idle;
        s.signers.clear();
        s.verifiers.clear();
    });
    io().zeroize();
}
