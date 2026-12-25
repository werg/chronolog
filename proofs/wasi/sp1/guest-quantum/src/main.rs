//! SP1 Hypercube `v6.10.0` RV64IM Merkle-paged resident Wasm continuation quantum guest
//! (`#![no_std] + alloc`).
//!
//! Executes one bounded Wasm fuel slice (`max_step_fuel`) over sparse 4 KiB Merkle linear memory
//! and canonical VM continuation checkpoints (`chronolog_wasm_compiler::exec::run_quantum_step`),
//! committing a canonical `chronolog-wasi-quantum-step/v1` JSON journal that chains directly into
//! `wasi-sp1-aggregator` (`CHCH`) and verifies in `wasi-sp1-verifier`.
//!
//! Witness layout (`CHQW` v1 or `CHQ2` v2):
//! - `b"CHQW"` or `b"CHQ2"` (4)
//! - `max_memory_bytes: u64 LE`
//! - `step_index: u64 LE`
//! - `max_step_fuel: u64 LE`
//! - `module_len: u32 LE` + `module`
//! - `prev_ram_len: u32 LE` + `prev_ram`
//! - `prev_ckpt_len: u32 LE` + `prev_ckpt` (`0` on `step_index == 0`)
//! - `stdin_len: u32 LE` + `stdin_chunk`
//! - (`CHQ2` only) `drive_count: u32 LE` + `(path_len: u32 LE || path_utf8 || data_len: u32 LE || data)*`

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use chronolog_wasm_compiler::exec::{decode_quantum_witness_v2, run_quantum_step_with_drive};
use core::alloc::{GlobalAlloc, Layout};
use core::arch::{asm, global_asm};
use core::cell::UnsafeCell;
use core::panic::PanicInfo;
use sha2::{Digest, Sha256};

const SYS_HALT: u64 = 0x0000_0000;
const SYS_WRITE: u64 = 0x0000_0002;
const SYS_COMMIT: u64 = 0x0000_0010;
const SYS_COMMIT_DEFERRED: u64 = 0x0000_001A;
const SYS_HINT_LEN: u64 = 0x0000_00F0;
const SYS_HINT_READ: u64 = 0x0000_00F1;
const FD_PUBLIC_VALUES: u64 = 13;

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

// SP1 RV64IM is single-threaded (no RISC-V `A` extension), so `Arc` inside `wasmparser`
// links against these trivial non-atomic libcalls.
#[no_mangle]
pub unsafe extern "C" fn __atomic_fetch_add_8(ptr: *mut u64, val: u64, _order: i32) -> u64 {
    let prev = *ptr;
    *ptr = prev.wrapping_add(val);
    prev
}
#[no_mangle]
pub unsafe extern "C" fn __atomic_fetch_sub_8(ptr: *mut u64, val: u64, _order: i32) -> u64 {
    let prev = *ptr;
    *ptr = prev.wrapping_sub(val);
    prev
}
#[no_mangle]
pub unsafe extern "C" fn __atomic_load_8(ptr: *const u64, _order: i32) -> u64 {
    *ptr
}
#[no_mangle]
pub unsafe extern "C" fn __atomic_store_8(ptr: *mut u64, val: u64, _order: i32) {
    *ptr = val;
}
#[no_mangle]
pub unsafe extern "C" fn __atomic_compare_exchange_8(
    ptr: *mut u64,
    expected: *mut u64,
    desired: u64,
    _weak: bool,
    _succ: i32,
    _fail: i32,
) -> bool {
    let cur = *ptr;
    if cur == *expected {
        *ptr = desired;
        true
    } else {
        *expected = cur;
        false
    }
}

#[inline(never)]
fn syscall_halt(code: u64) -> ! {
    unsafe {
        asm!("ecall", in("t0") SYS_HALT, in("a0") code, options(noreturn));
    }
}

fn read_witness_words() -> (Vec<u64>, usize) {
    let len: usize;
    unsafe {
        asm!("ecall", in("t0") SYS_HINT_LEN, lateout("t0") len);
    }
    let cap = (len + 7) & !7;
    // SP1 `HINT_READ` requires fresh, never-written memory (never pre-zero with `vec![0; ...]`).
    let mut words: Vec<u64> = Vec::with_capacity(cap / 8);
    unsafe { words.set_len(cap / 8) };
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
    (words, len)
}

fn commit_journal_and_halt(journal: &[u8]) -> ! {
    unsafe {
        asm!(
            "ecall",
            in("t0") SYS_WRITE,
            in("a0") FD_PUBLIC_VALUES,
            in("a1") journal.as_ptr(),
            in("a2") journal.len(),
        );
    }
    let digest = Sha256::digest(journal);
    for i in 0..8usize {
        let word = u32::from_le_bytes(digest[i * 4..i * 4 + 4].try_into().unwrap()) as u64;
        unsafe {
            asm!("ecall", in("t0") SYS_COMMIT, in("a0") i as u64, in("a1") word);
        }
    }
    for i in 0..8usize {
        unsafe {
            asm!("ecall", in("t0") SYS_COMMIT_DEFERRED, in("a0") i as u64, in("a1") 0u64);
        }
    }
    syscall_halt(0)
}

#[no_mangle]
pub extern "C" fn rust_main() -> ! {
    let (witness_words, witness_len) = read_witness_words();
    let input =
        unsafe { core::slice::from_raw_parts(witness_words.as_ptr() as *const u8, witness_len) };
    let witness = decode_quantum_witness_v2(input).unwrap_or_else(|_| syscall_halt(2));
    if witness.module.is_empty() {
        syscall_halt(2);
    }
    let result = run_quantum_step_with_drive(
        witness.module,
        witness.max_memory_bytes,
        witness.step_index,
        witness.max_step_fuel,
        witness.prev_ram,
        witness.prev_checkpoint,
        witness.stdin_chunk,
        witness.drive_files,
    )
    .unwrap_or_else(|_| syscall_halt(3));
    commit_journal_and_halt(&result.journal)
}
