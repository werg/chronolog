//! SP1 Hypercube `v6.10.0` RV64IM proof-carrying Mode B compiler guest (`#![no_std] + alloc`).
//!
//! Compiles 1..=16 Wasm modules with `chronolog_wasm_compiler` (`compile_module` + `emit_rv64im`
//! under strict SP1 alignment) and stamps them onto the supplied `wasi-sp1-base` ELF inside SP1,
//! committing the canonical `chronolog-wasi-sp1-compile/v1` JSON journal:
//!   `{"baseHost":"sha256:...","compiler":"...","format":"chronolog-wasi-sp1-compile/v1","maxMemoryBytes":...,"modules":[...],"stampedElfSha256":"..."}`
//!
//! Witness layout (fed via `SP1Stdin::write_slice`):
//! - `magic`: `b"CHCO"` (4 bytes)
//! - `base_elf_len`: `u32` LE, followed by `base_elf` bytes
//! - `max_memory_bytes`: `u64` LE
//! - `module_count`: `u32` LE (`1..=16`)
//! - Repeated `module_count` times:
//!   - `is_child`: `u8` (`0` = root, `1` = child)
//!   - `mem_limit`: `u64` LE
//!   - `wasm_len`: `u32` LE, followed by `wasm_bytes`

#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use chronolog_wasi_proof_core::cas::{blob_dag_hash, cas_ref};
use chronolog_wasm_compiler::abi::TargetArch;
use chronolog_wasm_compiler::frontend::compile_module;
use chronolog_wasm_compiler::rv64im::{emit_rv64im, Rv64Config};
use chronolog_wasm_compiler::sp1_elf::stamp_sp1_elf;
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

const COMPILER_ID: &str = "chronolog-wasm-compiler/0.1.0+rv64im-sp1-v6.10.0";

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
    // SP1 `HINT_READ` requires fresh, never-written memory.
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

fn push_hex(out: &mut Vec<u8>, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize]);
        out.push(HEX[(b & 0x0f) as usize]);
    }
}

fn push_u64(out: &mut Vec<u8>, mut n: u64) {
    if n == 0 {
        out.push(b'0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut i = 0;
    while n > 0 {
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        i += 1;
    }
    while i > 0 {
        i -= 1;
        out.push(buf[i]);
    }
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
    let (words, len) = read_witness_words();
    let input = unsafe { core::slice::from_raw_parts(words.as_ptr() as *const u8, len) };
    if input.len() < 20 || &input[..4] != b"CHCO" {
        syscall_halt(2);
    }
    let mut pos = 4usize;
    let base_len = u32::from_le_bytes(input[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    if pos.checked_add(base_len).and_then(|n| n.checked_add(12)).is_none_or(|end| end > input.len()) {
        syscall_halt(3);
    }
    let base_elf = &input[pos..pos + base_len];
    pos += base_len;
    let max_memory_bytes = u64::from_le_bytes(input[pos..pos + 8].try_into().unwrap());
    pos += 8;
    let module_count = u32::from_le_bytes(input[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    if module_count == 0 || module_count > 16 {
        syscall_halt(4);
    }

    let base_sha: [u8; 32] = Sha256::digest(base_elf).into();
    let cfg = Rv64Config { unaligned_memory: false };
    let mut compiled_list = Vec::with_capacity(module_count);
    let mut module_refs: BTreeSet<String> = BTreeSet::new();

    for idx in 0..module_count {
        if pos.checked_add(13).is_none_or(|end| end > input.len()) {
            syscall_halt(5);
        }
        // The first is the program that a run starts with. The base ELF asks of the others whether they can be stopped inside of a call
        let is_child = idx > 0;
        if (input[pos] != 0) != is_child {
            syscall_halt(5);
        }
        pos += 1;
        let mem_limit = u64::from_le_bytes(input[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let wasm_len = u32::from_le_bytes(input[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos.checked_add(wasm_len).is_none_or(|end| end > input.len()) {
            syscall_halt(6);
        }
        let wasm = &input[pos..pos + wasm_len];
        pos += wasm_len;

        let hash = blob_dag_hash(wasm);
        module_refs.insert(cas_ref(&hash));
        let compiled = compile_module(wasm, mem_limit, is_child, TargetArch::Rv64Im).unwrap_or_else(|_| syscall_halt(7));
        let img = emit_rv64im(&compiled, cfg);
        compiled_list.push((compiled, img));
    }
    if pos != input.len() {
        syscall_halt(9);
    }

    let refs: Vec<(&_, &_)> = compiled_list.iter().map(|(c, i)| (c, i)).collect();
    let stamped_elf = stamp_sp1_elf(base_elf, &refs).unwrap_or_else(|_| syscall_halt(8));
    let stamped_sha: [u8; 32] = Sha256::digest(&stamped_elf).into();

    // Canonical alphabetical JSON matching `stableJson`:
    // {"baseHost":"sha256:...","compiler":"...","format":"chronolog-wasi-sp1-compile/v1","maxMemoryBytes":...,"modules":[...],"stampedElfSha256":"..."}
    let mut journal = Vec::with_capacity(512);
    journal.extend_from_slice(b"{\"baseHost\":\"sha256:");
    push_hex(&mut journal, &base_sha);
    journal.extend_from_slice(b"\",\"compiler\":\"");
    journal.extend_from_slice(COMPILER_ID.as_bytes());
    journal.extend_from_slice(b"\",\"format\":\"chronolog-wasi-sp1-compile/v1\",\"maxMemoryBytes\":");
    push_u64(&mut journal, max_memory_bytes);
    journal.extend_from_slice(b",\"modules\":[");
    for (idx, m) in module_refs.iter().enumerate() {
        if idx > 0 {
            journal.push(b',');
        }
        journal.push(b'"');
        journal.extend_from_slice(m.as_bytes());
        journal.push(b'"');
    }
    journal.extend_from_slice(b"],\"stampedElfSha256\":\"");
    push_hex(&mut journal, &stamped_sha);
    journal.extend_from_slice(b"\"}");

    commit_journal_and_halt(&journal)
}
