//! What a prover has in memory at once: as much for each word of a shard, however many shards there are.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

use chronolog_wasm_native::stated::{self, Question};
use rand::rng;

struct Counted;
static NOW: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);

// SAFETY: it only counts.
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        MOST.fetch_max(NOW.fetch_add(l.size(), Relaxed) + l.size(), Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        MOST.fetch_max(NOW.fetch_add(l.size(), Relaxed) + l.size(), Relaxed);
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        NOW.fetch_sub(l.size(), Relaxed);
        unsafe { System.dealloc(p, l) }
    }
}
#[global_allocator]
static ALL: Counted = Counted;

/// How many shards, and the most that was there at once while they were proved.
fn proved(rounds: u32, words: usize) -> (usize, usize) {
    let module = wat::parse_str(format!(
        r#"(module (memory (export "memory") 2) (func (export "_start") (local $n i32)
            (local.set $n (i32.const {rounds}))
            (loop $l
                (i32.store (i32.and (i32.mul (local.get $n) (i32.const 52)) (i32.const 0xfffc)) (local.get $n))
                (br_if $l (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))))"#
    ));
    let program = stated::program(&module.unwrap()).unwrap();
    let of = Question { max_fuel: 1 << 28, max_memory: 1 << 20, ..Default::default() };
    let (run, name, _) = stated::run(&program, None, &of, 1 << 24).unwrap();
    let before = NOW.load(Relaxed);
    MOST.store(before, Relaxed);
    let shards = stated::prove_run(&program, &run, true, words, rng()).unwrap();
    let most = MOST.load(Relaxed) - before;
    let n = shards.proofs.len();
    let proof = stated::Proof { run: name, program: None, shards };
    stated::verify(&program, &proof).unwrap();
    println!("{} steps, {n} shards of at most {words} words: {} MB, {} bytes a word", run.steps, most >> 20, most / words);
    (n, most)
}

#[test]
fn shards_take_no_more_than_one() {
    const WORDS: usize = 1 << 22;
    let (few, one) = proved(20_000, WORDS);
    let (many, all) = proved(200_000, WORDS);
    assert!(few <= 2 && many >= 8, "{few} and {many} shards");
    assert!(all < one * 5 / 4, "{all} bytes for {many} shards, {one} for {few}");
    // What each word of a shard takes, besides what is there for shards of any size. This program is a hard one: it has many short rows, and the bus holds what each puts on it
    let (_, larger) = proved(200_000, 2 * WORDS);
    let each = (larger - all) / WORDS;
    assert!(each < 90, "{each} bytes a word");
    println!("{each} bytes for each word more");
}
