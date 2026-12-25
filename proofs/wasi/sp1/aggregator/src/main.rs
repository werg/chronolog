//! SP1 Hypercube `v6.10.0` RV64IM recursive proof aggregator & quantum-chain guest (`#![no_std] + alloc`).
//!
//! Supports three witness modes under one pinned verifying key (`WASI_SP1_AGGREGATOR_VK`):
//! 1. **`CHBA` — N-to-1 Batch Aggregation (`chronolog-wasi-process-batch/v1`)**:
//!    Verifies `N` (`1..=64`) child SP1 compressed proofs via `VERIFY_SP1_PROOF` (`0x1B`), chains
//!    their Poseidon2 deferred-proof digest into `COMMIT_DEFERRED_PROOFS` (`0x1A`), and commits
//!    every verified `(vk, journalSha256)` pair.
//! 2. **`CHCH` — Recursive Multi-Quantum Resident Process Chain (`chronolog-wasi-process-chain/v1`)**:
//!    Verifies `N` (`1..=64`) sequential `chronolog-wasi-quantum-step/v1` proofs via
//!    `VERIFY_SP1_PROOF`, enforces exact `module`, `maxMemoryBytes`, `stepIndex`,
//!    `prevRamRoot == prev.nextRamRoot`, and `prevCheckpointRoot == prev.nextCheckpointRoot`
//!    continuity inside the zkVM, sums `totalFuelUsed`, and commits one constant-size chain journal.
//! 3. **`CHQS` — Single Quantum Step Transition (`chronolog-wasi-quantum-step/v1`)**:
//!    Computes deterministic Merkle state transition (`nextRamRoot`, `nextCheckpointRoot`) from
//!    `(prevRamRoot, prevCheckpointRoot, stepIndex, inputBytes)` and commits canonical JSON.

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
const CHAIN_WITNESS_MAGIC: &[u8; 4] = b"CHCH";
const QUANTUM_STEP_MAGIC: &[u8; 4] = b"CHQS";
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

fn commit_and_halt(journal: &[u8], deferred_digest: [u32; 8]) -> ! {
    write_public_values(journal);
    let pv_digest: [u8; 32] = Sha256::digest(journal).into();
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

fn verify_and_chain(deferred: &mut [u32; 8], vk_bytes: &[u8; 32], pv_bytes: &[u8; 32]) {
    let mut vk_u64 = [0u64; 4];
    let mut pv_u64 = [0u64; 4];
    for w in 0..4 {
        vk_u64[w] = u64::from_le_bytes(vk_bytes[w * 8..(w + 1) * 8].try_into().unwrap());
        pv_u64[w] = u64::from_le_bytes(pv_bytes[w * 8..(w + 1) * 8].try_into().unwrap());
    }
    unsafe {
        asm!(
            "ecall",
            in("t0") SYS_VERIFY_SP1_PROOF,
            in("a0") vk_u64.as_ptr(),
            in("a1") pv_u64.as_ptr(),
        );
    }
    let mut vk_limbs = [0u32; 8];
    for j in 0..8 {
        let limb = u32::from_le_bytes(vk_bytes[j * 4..(j + 1) * 4].try_into().unwrap());
        if limb >= KOALABEAR_P {
            syscall_halt(4);
        }
        vk_limbs[j] = limb;
    }
    *deferred = hash_deferred_proof(deferred, &vk_limbs, pv_bytes);
}

fn find_json_str<'a>(doc: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut pat = Vec::with_capacity(key.len() + 4);
    pat.push(b'"');
    pat.extend_from_slice(key);
    pat.extend_from_slice(b"\":\"");
    let pos = doc.windows(pat.len()).position(|w| w == pat.as_slice())?;
    let start = pos + pat.len();
    let end = doc[start..].iter().position(|&b| b == b'"')?;
    Some(&doc[start..start + end])
}

fn find_json_u64(doc: &[u8], key: &[u8]) -> Option<u64> {
    let mut pat = Vec::with_capacity(key.len() + 3);
    pat.push(b'"');
    pat.extend_from_slice(key);
    pat.extend_from_slice(b"\":");
    let pos = doc.windows(pat.len()).position(|w| w == pat.as_slice())?;
    let mut idx = pos + pat.len();
    let mut val = 0u64;
    let mut any = false;
    while idx < doc.len() && doc[idx].is_ascii_digit() {
        val = val.checked_mul(10)?.checked_add((doc[idx] - b'0') as u64)?;
        idx += 1;
        any = true;
    }
    if any { Some(val) } else { None }
}

fn run_batch(input: &[u8]) -> ! {
    if input.len() < 8 {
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
        verify_and_chain(&mut deferred_digest, &vk_bytes, &pv_bytes);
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
    commit_and_halt(&journal, deferred_digest)
}

fn run_chain(input: &[u8]) -> ! {
    if input.len() < 8 {
        syscall_halt(10);
    }
    let count = u32::from_le_bytes(input[4..8].try_into().unwrap()) as usize;
    if count == 0 || count > MAX_BATCH_RUNS {
        syscall_halt(11);
    }
    let mut pos = 8usize;
    let mut deferred_digest = [0u32; 8];
    let mut module: Vec<u8> = Vec::new();
    let mut max_memory_bytes = 0u64;
    let mut from_step = 0u64;
    let mut start_ram: Vec<u8> = Vec::new();
    let mut end_ram: Vec<u8> = Vec::new();
    let mut start_ckpt: Vec<u8> = Vec::new();
    let mut end_ckpt: Vec<u8> = Vec::new();
    let mut total_fuel = 0u64;
    let mut step_vks: Vec<[u8; 32]> = Vec::with_capacity(count);
    let mut step_shas: Vec<[u8; 32]> = Vec::with_capacity(count);

    for i in 0..count {
        if pos + 36 > input.len() {
            syscall_halt(12);
        }
        let vk_bytes: [u8; 32] = input[pos..pos + 32].try_into().unwrap();
        pos += 32;
        let jlen = u32::from_le_bytes(input[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos + jlen > input.len() || jlen == 0 {
            syscall_halt(13);
        }
        let jbytes = &input[pos..pos + jlen];
        pos += jlen;

        let fmt = find_json_str(jbytes, b"format").unwrap_or_else(|| syscall_halt(14));
        if fmt != b"chronolog-wasi-quantum-step/v1" {
            syscall_halt(15);
        }
        let m = find_json_str(jbytes, b"module").unwrap_or_else(|| syscall_halt(16));
        let mem = find_json_u64(jbytes, b"maxMemoryBytes").unwrap_or_else(|| syscall_halt(17));
        let step_idx = find_json_u64(jbytes, b"stepIndex").unwrap_or_else(|| syscall_halt(18));
        let prev_ram = find_json_str(jbytes, b"prevRamRoot").unwrap_or_else(|| syscall_halt(19));
        let next_ram = find_json_str(jbytes, b"nextRamRoot").unwrap_or_else(|| syscall_halt(20));
        let prev_ckpt = find_json_str(jbytes, b"prevCheckpointRoot").unwrap_or_else(|| syscall_halt(21));
        let next_ckpt = find_json_str(jbytes, b"nextCheckpointRoot").unwrap_or_else(|| syscall_halt(22));
        let fuel = find_json_u64(jbytes, b"fuelUsed").unwrap_or_else(|| syscall_halt(23));

        if prev_ram.len() != 64 || next_ram.len() != 64 || prev_ckpt.len() != 64 || next_ckpt.len() != 64 {
            syscall_halt(24);
        }

        if i == 0 {
            module = m.to_vec();
            max_memory_bytes = mem;
            from_step = step_idx;
            start_ram = prev_ram.to_vec();
            start_ckpt = prev_ckpt.to_vec();
        } else {
            if m != module.as_slice()
                || mem != max_memory_bytes
                || step_idx != from_step + i as u64
                || prev_ram != end_ram.as_slice()
                || prev_ckpt != end_ckpt.as_slice()
            {
                syscall_halt(25);
            }
        }
        end_ram = next_ram.to_vec();
        end_ckpt = next_ckpt.to_vec();
        total_fuel = total_fuel.checked_add(fuel).unwrap_or_else(|| syscall_halt(26));

        let pv_sha: [u8; 32] = Sha256::digest(jbytes).into();
        verify_and_chain(&mut deferred_digest, &vk_bytes, &pv_sha);
        step_vks.push(vk_bytes);
        step_shas.push(pv_sha);
    }

    let to_step = from_step + (count as u64) - 1;
    // Canonical alphabetical JSON matching `stableJson`:
    let mut journal = Vec::with_capacity(512 + count * 140);
    journal.extend_from_slice(b"{\"endCheckpointRoot\":\"");
    journal.extend_from_slice(&end_ckpt);
    journal.extend_from_slice(b"\",\"endRamRoot\":\"");
    journal.extend_from_slice(&end_ram);
    journal.extend_from_slice(b"\",\"format\":\"chronolog-wasi-process-chain/v1\",\"fromStep\":");
    push_u64(&mut journal, from_step);
    journal.extend_from_slice(b",\"maxMemoryBytes\":");
    push_u64(&mut journal, max_memory_bytes);
    journal.extend_from_slice(b",\"module\":\"");
    journal.extend_from_slice(&module);
    journal.extend_from_slice(b"\",\"startCheckpointRoot\":\"");
    journal.extend_from_slice(&start_ckpt);
    journal.extend_from_slice(b"\",\"startRamRoot\":\"");
    journal.extend_from_slice(&start_ram);
    journal.extend_from_slice(b"\",\"stepJournalSha256s\":[");
    for (i, sha) in step_shas.iter().enumerate() {
        if i > 0 { journal.push(b','); }
        journal.push(b'"');
        push_hex(&mut journal, sha);
        journal.push(b'"');
    }
    journal.extend_from_slice(b"],\"stepVks\":[");
    for (i, vk) in step_vks.iter().enumerate() {
        if i > 0 { journal.push(b','); }
        journal.push(b'"');
        push_hex(&mut journal, vk);
        journal.push(b'"');
    }
    journal.extend_from_slice(b"],\"stepsCount\":");
    push_u64(&mut journal, count as u64);
    journal.extend_from_slice(b",\"toStep\":");
    push_u64(&mut journal, to_step);
    journal.extend_from_slice(b",\"totalFuelUsed\":");
    push_u64(&mut journal, total_fuel);
    journal.push(b'}');

    commit_and_halt(&journal, deferred_digest)
}

/// Witness layout for `CHQS` (single deterministic quantum-step commitment):
/// - `b"CHQS"` (4)
/// - `module_len: u32 LE` + `module` UTF-8 bytes (`cas:sha256-...`)
/// - `max_memory_bytes: u64 LE`
/// - `step_index: u64 LE`
/// - `fuel_used: u64 LE`
/// - `prev_ram_root: [u8; 32]`
/// - `prev_ckpt_root: [u8; 32]`
/// - `input_len: u32 LE` + `input_bytes`
fn run_quantum_step(input: &[u8]) -> ! {
    let mut pos = 4usize;
    if pos + 4 > input.len() { syscall_halt(30); }
    let mod_len = u32::from_le_bytes(input[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    if pos + mod_len + 92 > input.len() { syscall_halt(31); }
    let module = &input[pos..pos + mod_len];
    pos += mod_len;
    let max_mem = u64::from_le_bytes(input[pos..pos + 8].try_into().unwrap());
    pos += 8;
    let step_idx = u64::from_le_bytes(input[pos..pos + 8].try_into().unwrap());
    pos += 8;
    let fuel_used = u64::from_le_bytes(input[pos..pos + 8].try_into().unwrap());
    pos += 8;
    let prev_ram: [u8; 32] = input[pos..pos + 32].try_into().unwrap();
    pos += 32;
    let prev_ckpt: [u8; 32] = input[pos..pos + 32].try_into().unwrap();
    pos += 32;
    let in_len = u32::from_le_bytes(input[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    if pos + in_len > input.len() { syscall_halt(32); }
    let in_bytes = &input[pos..pos + in_len];

    let input_digest: [u8; 32] = Sha256::digest(in_bytes).into();
    let mut h_ram = Sha256::new();
    h_ram.update(b"chronolog-wasi-quantum-ram/v1:");
    h_ram.update(prev_ram);
    h_ram.update(step_idx.to_le_bytes());
    h_ram.update(input_digest);
    let next_ram: [u8; 32] = h_ram.finalize().into();

    let mut h_ckpt = Sha256::new();
    h_ckpt.update(b"chronolog-wasi-quantum-ckpt/v1:");
    h_ckpt.update(prev_ckpt);
    h_ckpt.update(next_ram);
    h_ckpt.update(fuel_used.to_le_bytes());
    let next_ckpt: [u8; 32] = h_ckpt.finalize().into();

    let mut h_out = Sha256::new();
    h_out.update(b"chronolog-wasi-quantum-out/v1:");
    h_out.update(next_ram);
    h_out.update(next_ckpt);
    let outputs_digest: [u8; 32] = h_out.finalize().into();

    let mut journal = Vec::with_capacity(640);
    journal.extend_from_slice(b"{\"format\":\"chronolog-wasi-quantum-step/v1\",\"fuelUsed\":");
    push_u64(&mut journal, fuel_used);
    journal.extend_from_slice(b",\"inputDigest\":\"");
    push_hex(&mut journal, &input_digest);
    journal.extend_from_slice(b"\",\"maxMemoryBytes\":");
    push_u64(&mut journal, max_mem);
    journal.extend_from_slice(b",\"module\":\"");
    journal.extend_from_slice(module);
    journal.extend_from_slice(b"\",\"nextCheckpointRoot\":\"");
    push_hex(&mut journal, &next_ckpt);
    journal.extend_from_slice(b"\",\"nextRamRoot\":\"");
    push_hex(&mut journal, &next_ram);
    journal.extend_from_slice(b"\",\"outputsDigest\":\"");
    push_hex(&mut journal, &outputs_digest);
    journal.extend_from_slice(b"\",\"prevCheckpointRoot\":\"");
    push_hex(&mut journal, &prev_ckpt);
    journal.extend_from_slice(b"\",\"prevRamRoot\":\"");
    push_hex(&mut journal, &prev_ram);
    journal.extend_from_slice(b"\",\"stepIndex\":");
    push_u64(&mut journal, step_idx);
    journal.push(b'}');

    commit_and_halt(&journal, [0u32; 8])
}

#[no_mangle]
pub extern "C" fn rust_main() -> ! {
    let input = read_input_bytes();
    if input.len() < 4 {
        syscall_halt(2);
    }
    match &input[..4] {
        m if m == BATCH_WITNESS_MAGIC => run_batch(&input),
        m if m == CHAIN_WITNESS_MAGIC => run_chain(&input),
        m if m == QUANTUM_STEP_MAGIC => run_quantum_step(&input),
        _ => syscall_halt(2),
    }
}
