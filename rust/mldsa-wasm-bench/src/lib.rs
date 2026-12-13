//! ML-DSA-65 sign/verify over raw pointers, for `bench/mldsa.bench.ts --wasm` (and a browser page).
//! Signing is hedged: the caller writes 32 fresh random bytes at `rnd_ptr()` before each call.
//! Messages are FIPS 204 external messages with a context: M' = 0 || |ctx| || ctx || M.
#![allow(clippy::missing_safety_doc)]
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa65, Seed, Signature, SigningKey, VerifyingKey, B32,
};
use std::cell::RefCell;

thread_local! {
    static SIGNER: RefCell<Option<SigningKey<MlDsa65>>> = const { RefCell::new(None) };
    static VERIFIER: RefCell<Option<VerifyingKey<MlDsa65>>> = const { RefCell::new(None) };
}
static mut RND: [u8; 32] = [0; 32];

#[no_mangle]
pub extern "C" fn alloc(n: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(n);
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

#[no_mangle]
pub extern "C" fn rnd_ptr() -> *mut u8 {
    core::ptr::addr_of_mut!(RND) as *mut u8
}

unsafe fn slice<'a>(p: *const u8, n: usize) -> &'a [u8] {
    core::slice::from_raw_parts(p, n)
}

fn sign_with(key: &SigningKey<MlDsa65>, msg: &[u8], ctx: &[u8], out: *mut u8) -> u32 {
    if ctx.len() > 255 {
        return 0;
    }
    let rnd = B32::try_from(unsafe { &*core::ptr::addr_of!(RND) }.as_slice()).unwrap();
    let sig = key
        .expanded_key()
        .sign_internal(&[&[0u8, ctx.len() as u8], ctx, msg], &rnd);
    let enc = sig.encode();
    unsafe { core::ptr::copy_nonoverlapping(enc.as_ptr(), out, enc.len()) };
    1
}

fn decode_key(pub_: *const u8) -> VerifyingKey<MlDsa65> {
    let enc = EncodedVerifyingKey::<MlDsa65>::try_from(unsafe { slice(pub_, 1952) }).unwrap();
    VerifyingKey::decode(&enc)
}

fn verify_with(key: &VerifyingKey<MlDsa65>, msg: &[u8], ctx: &[u8], sig: *const u8) -> u32 {
    let Ok(enc) = EncodedSignature::<MlDsa65>::try_from(unsafe { slice(sig, 3309) }) else {
        return 0;
    };
    let Some(sig) = Signature::decode(&enc) else {
        return 0;
    };
    key.verify_with_context(msg, ctx, &sig) as u32
}

#[no_mangle]
pub unsafe extern "C" fn sign(
    seed: *const u8,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    out: *mut u8,
) -> u32 {
    let seed = Seed::try_from(slice(seed, 32)).unwrap();
    sign_with(
        &SigningKey::<MlDsa65>::from_seed(&seed),
        slice(msg, msg_len),
        slice(ctx, ctx_len),
        out,
    )
}

#[no_mangle]
pub unsafe extern "C" fn prepare_signer(seed: *const u8) -> u32 {
    let seed = Seed::try_from(slice(seed, 32)).unwrap();
    SIGNER.with(|s| *s.borrow_mut() = Some(SigningKey::from_seed(&seed)));
    1
}

#[no_mangle]
pub unsafe extern "C" fn sign_prepared(
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    out: *mut u8,
) -> u32 {
    SIGNER.with(|s| {
        s.borrow().as_ref().map_or(0, |k| {
            sign_with(k, slice(msg, msg_len), slice(ctx, ctx_len), out)
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn verify(
    pub_: *const u8,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig: *const u8,
) -> u32 {
    verify_with(
        &decode_key(pub_),
        slice(msg, msg_len),
        slice(ctx, ctx_len),
        sig,
    )
}

#[no_mangle]
pub unsafe extern "C" fn prepare_verifier(pub_: *const u8) -> u32 {
    VERIFIER.with(|v| *v.borrow_mut() = Some(decode_key(pub_)));
    1
}

#[no_mangle]
pub unsafe extern "C" fn verify_prepared(
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig: *const u8,
) -> u32 {
    VERIFIER.with(|v| {
        v.borrow().as_ref().map_or(0, |k| {
            verify_with(k, slice(msg, msg_len), slice(ctx, ctx_len), sig)
        })
    })
}
