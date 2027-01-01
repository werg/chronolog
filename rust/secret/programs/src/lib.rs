//! Examples of docs/SECRET_PROGRAMS.md, and those that have to be refused. Built for wasm32-unknown-unknown:
//!   cargo build --release -p chronolog-secret-programs --target wasm32-unknown-unknown
#![cfg_attr(target_arch = "wasm32", no_std)]
#![allow(static_mut_refs)]

use chronolog_secret::{lookup, sort, Choice, Fixed, Pick, Secret, Word};

chronolog_secret::areas!(public: 256, secret: 4096, output: 4096);

const MOST: usize = 64;

/// Three numbers: (a + b) * c.
#[no_mangle]
pub extern "C" fn sum_times(_: usize, _: usize) -> usize {
    let (a, b, c) = (secret::<Secret<u64>>(0), secret::<Secret<u64>>(8), secret::<Secret<u64>>(16));
    output(0, (a + b) * c);
    8
}

/// A sealed auction at the second price: who wins, and the price. Nobody learns another bid.
#[no_mangle]
pub extern "C" fn second_price(_: usize, secret_len: usize) -> usize {
    let n = secret_len / 8;
    assert!(n >= 2 && n <= MOST);
    let (mut best, mut second) = (secret::<Secret<u64>>(0), Secret::<u64>::known(0));
    let mut winner = Secret::<u32>::known(0);
    for i in 1..n {
        let bid = secret::<Secret<u64>>(8 * i);
        let wins = best.lt(bid);
        second = Secret::pick(wins, best, second.max(bid));
        best = Secret::pick(wins, bid, best);
        winner = Secret::pick(wins, Secret::<u32>::known(i as u32), winner);
    }
    output(0, winner);
    output(4, second);
    12
}

/// Numbers of 32 bits, smallest first.
#[no_mangle]
pub extern "C" fn sorted(_: usize, secret_len: usize) -> usize {
    let n = secret_len / 4;
    assert!(n <= MOST);
    let mut all = [Secret::<u32>::known(0); MOST];
    for i in 0..n {
        all[i] = secret(4 * i);
    }
    sort(&mut all[..n]);
    for i in 0..n {
        output(4 * i, all[i]);
    }
    4 * n
}

/// The mean of numbers with a sign, and how many lie above a public limit.
#[no_mangle]
pub extern "C" fn mean_and_above(public_len: usize, secret_len: usize) -> usize {
    assert!(public_len == 4);
    let limit = Secret::<i32>::known(public_u32(0) as i32);
    let n = secret_len / 4;
    assert!(n >= 1);
    let (mut sum, mut above) = (Secret::<i64>::known(0), Secret::<u32>::known(0));
    for i in 0..n {
        let v = secret::<Secret<i32>>(4 * i);
        sum = sum + v.wide();
        above = above + v.gt(limit).bit();
    }
    output(0, sum.div_known(n as i64));
    output(8, above);
    12
}

/// Weights times values with 16 bits behind the point, one after the other.
#[no_mangle]
pub extern "C" fn weighted(_: usize, secret_len: usize) -> usize {
    let n = secret_len / 16;
    let mut sum = Fixed::<16>::known_whole(0);
    for i in 0..n {
        sum = sum + secret::<Fixed<16>>(16 * i) * secret(16 * i + 8);
    }
    output(0, sum);
    8
}

/// A hidden number divided by a hidden one, and the entry of a public table at a hidden place.
#[no_mangle]
pub extern "C" fn divided(_: usize, _: usize) -> usize {
    let (q, r) = secret::<Secret<u32>>(0).div_rem(secret(4));
    let squares: [Secret<u32>; 16] = core::array::from_fn(|i| Secret::<u32>::known((i * i) as u32));
    output(0, q);
    output(4, r);
    output(8, lookup(&squares, secret(8), Secret::<u32>::known(u32::MAX)));
    output(12, Secret::pick(q.eq(r) | Choice::NO, q, r));
    16
}

// --- Refused

#[inline(never)]
fn much_work(mut n: u64) -> u64 {
    while n & 0xffff != 0 {
        n = n.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ (n >> 7);
        output(8, Secret::<u64>::known(n));
    }
    n
}
/// It does more where a secret is large.
#[no_mangle]
pub extern "C" fn leaks_by_branch(_: usize, _: usize) -> usize {
    let a = secret::<Secret<u64>>(0).word();
    output(0, Secret::<u64>::known(if a > 1000 { much_work(7) } else { 3 }));
    8
}
/// It reads where a secret says.
#[no_mangle]
pub extern "C" fn leaks_by_address(_: usize, _: usize) -> usize {
    let at = secret::<Secret<u64>>(0).word() as usize % 64;
    output(0, Secret::<u32>::known(public_u32(at)));
    4
}
/// It divides by a secret, which shows whether that is 0.
#[no_mangle]
pub extern "C" fn leaks_by_division(_: usize, _: usize) -> usize {
    let d = secret::<Secret<u64>>(0).word();
    assert!(d != 0);
    output(0, Secret::<u64>::known(1000 / d));
    8
}
/// How much it gives depends on a secret.
#[no_mangle]
pub extern "C" fn leaks_by_length(_: usize, _: usize) -> usize {
    let a = secret::<Secret<u64>>(0);
    output(0, a);
    (a.word() & 8) as usize
}
