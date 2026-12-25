//! SP1 Hypercube `v6.10.0` RV64IM recursive batch proof aggregator (`#![no_std] + alloc`).
//!
//! Verifies `N` (`1..=64`) child SP1 compressed proofs inside the zkVM via `VERIFY_SP1_PROOF`
//! (`0x00_00_00_1B`), chains their deferred-proof Poseidon2 digest into `COMMIT_DEFERRED_PROOFS`
//! (`0x00_00_00_1A`), and commits a single canonical `chronolog-wasi-process-batch/v1` JSON
//! journal enumerating every verified `(vk, journalSha256)` pair.
//!
//! Witness layout (fed via `SP1Stdin::write_slice`, paired with `N` `SP1Stdin::write_proof` calls):
//! - `magic`: `b"CHBA"` (4 bytes)
//! - `count`: `u32` little-endian (`1..=64`)
//! - `count` entries of 64 bytes each:
//!   - `vk_hash`: `[u8; 32]` (8 canonical KoalaBear `u32` limbs LE)
//!   - `journal_sha256`: `[u8; 32]` (SHA-256 of the child run's exact journal bytes)

#![no_std]
#![no_main]

extern crate alloc;

mod poseidon2;

use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::arch::{asm, global_asm};
use core::cell::UnsafeCell;
use core::panic::PanicInfo;
use poseidon2::{hash_deferred_proof, KOALABEAR_P};
use sha2::{Digest, Sha256};

const SYS_HALT: u64 = 0x0000_0000;
const SYS_WRITE: u64 = 0x0000_0002;
const SYS_COMMIT: u64 = 0x0000_0010;
const SYS_COMMIT_DEFERRED: u64 = 0x0000_001A;
const SYS_VERIFY_SP1_PROOF: u64 = 0x0000_001B;
const SYS_HINT_LEN: u64 = 0x0000_00F0;
const SYS_HINT_READ: u64 = 0x0000_00F1;
const FD_PUBLIC_VALUES: u64 = 13;

const BATCH_WITNESS_MAGIC: &[u8; 4] = b"CHBA";
const MAX_BATCH_RUNS: usize = 64;

global_asm!(
    r#"
    .section .text.entry, "ax"
    .globl _start
_start:
    li sp, 0x78000000
    la t0, __bss_start
    la t1, __bss_end
1:
    bgeu t0, t1, 2f
    sd zero, 0(t0)
    addi t0, t0, 8
    j 1b
2:
    call rust_main
    li t0, 0
    li a0, 1
    ecall
"#
);

struct BumpAlloc(UnsafeCell<usize>);
unsafe impl Sync for BumpAlloc {}

const HEAP_START: usize = 0x8000_0000;
const HEAP_END: usize = 0xF000_0000;

#[global_allocator]
static ALLOCATOR: BumpAlloc = BumpAlloc(UnsafeCell::new(HEAP_START));

unsafe impl GlobalAlloc for BumpAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = layout.align().max(16);
        let size = layout.size();
        let cur = *self.0.get();
        let aligned = (cur + align - 1) & !(align - 1);
        let next = aligned.saturating_add(size);
        if next > HEAP_END {
            return core::ptr::null_mut();
        }
        *self.0.get() = next;
        aligned as *mut u8
    }
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    syscall_halt(1)
}

#[inline(never)]
fn syscall_halt(code: u64) -> ! {
    unsafe {
        asm!("ecall", in("t0") SYS_HALT, in("a0") code, options(noreturn));
    }
}

fn read_input_bytes() -> Vec<u8> {
    let len: usize;
    unsafe {
        asm!("ecall", in("t0") SYS_HINT_LEN, lateout("t0") len);
    }
    let capacity = (len + 7) & !7;
    // SP1 `HINT_READ` writes oracle input into fresh, never-written memory (never pre-zero with `vec![0; ...]`).
    let mut words: Vec<u64> = Vec::with_capacity(capacity / 8);
    unsafe { words.set_len(capacity / 8) };
    if len > 0 {
        unsafe {
            asm!(
                "ecall",
                in("t0") SYS_HINT_READ,
                in("a0") words.as_mut_ptr(),
                in("a1") len,
            );
        }
    }
    let mut out = Vec::with_capacity(len);
    for (i, w) in words.iter().enumerate() {
        let bytes = w.to_le_bytes();
        let take = (len - i * 8).min(8);
        out.extend_from_slice(&bytes[..take]);
    }
    out
}

fn write_public_values(bytes: &[u8]) {
    unsafe {
        asm!(
            "ecall",
            in("t0") SYS_WRITE,
            in("a0") FD_PUBLIC_VALUES,
            in("a1") bytes.as_ptr(),
            in("a2") bytes.len(),
        );
    }
}

fn push_hex(out: &mut Vec<u8>, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize]);
        out.push(HEX[(b & 0x0f) as usize]);
    }
}

#[no_mangle]
pub extern "C" fn rust_main() -> ! {
    let input = read_input_bytes();
    if input.len() < 8 || &input[..4] != BATCH_WITNESS_MAGIC {
        syscall_halt(2);
    }
    let count = u32::from_le_bytes(input[4..8].try_into().unwrap()) as usize;
    if count == 0 || count > MAX_BATCH_RUNS || input.len() != 8 + count * 64 {
        syscall_halt(3);
    }

    let mut deferred_digest = [0u32; 8];
    let mut journal = Vec::with_capacity(64 + count * 170);
    journal.extend_from_slice(b"{\"format\":\"chronolog-wasi-process-batch/v1\",\"runs\":[");

    for i in 0..count {
        let base = 8 + i * 64;
        let vk_bytes: [u8; 32] = input[base..base + 32].try_into().unwrap();
        let pv_bytes: [u8; 32] = input[base + 32..base + 64].try_into().unwrap();

        let mut vk_u64 = [0u64; 4];
        let mut pv_u64 = [0u64; 4];
        for w in 0..4 {
            vk_u64[w] = u64::from_le_bytes(vk_bytes[w * 8..(w + 1) * 8].try_into().unwrap());
            pv_u64[w] = u64::from_le_bytes(pv_bytes[w * 8..(w + 1) * 8].try_into().unwrap());
        }

        // Verify the next deferred proof via SP1's recursive proof verification syscall.
        unsafe {
            asm!(
                "ecall",
                in("t0") SYS_VERIFY_SP1_PROOF,
                in("a0") vk_u64.as_ptr(),
                in("a1") pv_u64.as_ptr(),
            );
        }

        // Chain `deferred_digest = poseidon2(deferred_digest[8] || vk_kb[8] || pv_kb[32])`.
        let mut vk_limbs = [0u32; 8];
        for j in 0..8 {
            let limb = u32::from_le_bytes(vk_bytes[j * 4..(j + 1) * 4].try_into().unwrap());
            if limb >= KOALABEAR_P {
                syscall_halt(4);
            }
            vk_limbs[j] = limb;
        }
        deferred_digest = hash_deferred_proof(&deferred_digest, &vk_limbs, &pv_bytes);

        if i > 0 {
            journal.push(b',');
        }
        journal.extend_from_slice(b"{\"journalSha256\":\"");
        push_hex(&mut journal, &pv_bytes);
        journal.extend_from_slice(b"\",\"vk\":\"");
        push_hex(&mut journal, &vk_bytes);
        journal.extend_from_slice(b"\"}");
    }
    journal.extend_from_slice(b"]}");

    write_public_values(&journal);
    let pv_digest: [u8; 32] = Sha256::digest(&journal).into();
    for i in 0..8 {
        let word = u32::from_le_bytes(pv_digest[i * 4..(i + 1) * 4].try_into().unwrap()) as u64;
        unsafe {
            asm!("ecall", in("t0") SYS_COMMIT, in("a0") i, in("a1") word);
        }
    }
    for (i, &limb) in deferred_digest.iter().enumerate() {
        unsafe {
            asm!("ecall", in("t0") SYS_COMMIT_DEFERRED, in("a0") i, in("a1") limb as u64);
        }
    }
    syscall_halt(0)
}
