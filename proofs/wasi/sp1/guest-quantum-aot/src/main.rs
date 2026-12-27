//! SP1 Hypercube `v6.10.0` RV64IM Mode B AOT-compiled quantum continuation base guest
//! (`#![no_std] + alloc`).
//!
//! Compiled ONCE to a bare-metal RV64IM ELF (`wasi-sp1-quantum-aot`). Any Wasm module compiled
//! with `chronolog_wasm_compiler::emit_rv64im_quantum` can be stamped directly into this ELF
//! via `chronolog_wasm_compiler::stamp_sp1_elf` in ~1 ms with zero LLVM.
//!
//! Executes one bounded fuel quantum (`max_step_fuel`) natively on SP1 RV64IM hardware, yielding
//! cleanly at `ChargeFuel`/`ChargeFuelBulk` (`AOT_YIELD_FUEL`) and resuming via per-function
//! resume dispatch prologues from canonical `AQCK` v1 checkpoints, committing the exact canonical
//! `chronolog-wasi-quantum-step/v1` JSON journal foldable by `wasi-sp1-aggregator` (`CHCH`).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use chronolog_wasi_proof_core::cas::cas_ref;
use chronolog_wasi_proof_core::host::Stop;
use chronolog_wasi_proof_core::meter::WASM_MAX_CALL_DEPTH;
use chronolog_wasm_compiler::abi::TrapKind;
use chronolog_wasm_compiler::exec::{merkle_ram_root, QuantumOutcome};
use chronolog_wasm_compiler::ir::ValType;
use chronolog_wasm_compiler::quantum_aot::{
    aot_checkpoint_root, build_aot_quantum_journal, build_resume_plan, capture_native_call_stack,
    chain_aot_stream_hash, compute_aot_input_digest, compute_aot_outputs_digest,
    decode_aot_checkpoint, decode_aot_quantum_witness, encode_aot_checkpoint, eval_const_bytes,
    normalize_drive_key, AotCallFrame, AotQuantumHost, AotQuantumSnapshot, ResumePlanEntry,
};
use chronolog_wasm_compiler::rv64im::{
    ctx_off, eval_host_conv, eval_host_float_bin, eval_host_float_un, AOT_YIELD_FUEL,
    QUANTUM_CALL_FRAME_BYTES, SLOT_BYTES,
};
use chronolog_wasm_compiler::simd;
use chronolog_wasm_compiler::sp1_elf::{
    BundleMetaView, StampedModuleView, SENTINEL_BUNDLE_CODE_VADDR, SENTINEL_BUNDLE_META_LEN,
    SENTINEL_BUNDLE_META_VADDR,
};
use core::alloc::{GlobalAlloc, Layout};
use core::arch::{asm, global_asm};
use core::cell::UnsafeCell;
use core::panic::PanicInfo;
use sha2::{Digest, Sha256};

const PAGE_SIZE: usize = 65_536;
/// A record for every call that nests to the limit, and those on the way out. The frames themselves take `stack_bytes` of the program.
const FP_STACK_BYTES: usize = (WASM_MAX_CALL_DEPTH as usize + 4) * QUANTUM_CALL_FRAME_BYTES as usize;

// --- SP1 v6.10.0 syscalls --------------------------------------------------------------------
const SYS_HALT: u64 = 0x0000_0000;
const SYS_WRITE: u64 = 0x0000_0002;
const SYS_COMMIT: u64 = 0x0000_0010;
const SYS_COMMIT_DEFERRED: u64 = 0x0000_001A;
const SYS_HINT_LEN: u64 = 0x0000_00F0;
const SYS_HINT_READ: u64 = 0x0000_00F1;
const FD_PUBLIC_VALUES: u64 = 13;

/// Stamped by `chronolog_wasm_compiler::stamp_sp1_elf` (read via `read_volatile`).
#[used]
#[no_mangle]
#[link_section = ".rodata.chronolog_bundle"]
static BUNDLE_HEADER: [u64; 3] = [
    SENTINEL_BUNDLE_CODE_VADDR,
    SENTINEL_BUNDLE_META_VADDR,
    SENTINEL_BUNDLE_META_LEN,
];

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

// --- 16-byte-aligned bump allocator in `[0x8000_0000, 0xF000_0000)` --------------------------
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
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let at = self.alloc(layout);
        if !at.is_null() {
            zero(at, layout.size());
        }
        at
    }
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

/// Write `len` zeros at `at`, which is 8-byte aligned, sixteen words with a round: programs' whole memories are made so.
unsafe fn zero(at: *mut u8, len: usize) {
    let end = at.add(len & !127);
    let mut p = at;
    if p != end {
        asm!(
            "1:",
            "sd zero, 0({p})", "sd zero, 8({p})", "sd zero, 16({p})", "sd zero, 24({p})",
            "sd zero, 32({p})", "sd zero, 40({p})", "sd zero, 48({p})", "sd zero, 56({p})",
            "sd zero, 64({p})", "sd zero, 72({p})", "sd zero, 80({p})", "sd zero, 88({p})",
            "sd zero, 96({p})", "sd zero, 104({p})", "sd zero, 112({p})", "sd zero, 120({p})",
            "addi {p}, {p}, 128",
            "bne {p}, {end}, 1b",
            p = inout(reg) p, end = in(reg) end, options(nostack),
        );
    }
    core::ptr::write_bytes(p, 0, len & 127);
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

/// Memory that nothing was written to. SP1 doesn't say what stands there: the prover chooses it, for every address but 0
/// (`MemoryGlobalChip`). So this is only for what is written before it is read. Memory that a program expects to be zero is
/// `vec![0; n]`, which writes the zeros (`BumpAlloc::alloc_zeroed`).
fn alloc_unwritten<T: Copy>(len: usize) -> Vec<T> {
    let mut v = Vec::with_capacity(len);
    unsafe { v.set_len(len) };
    v
}

fn read_witness_words() -> (Vec<u64>, usize) {
    let len: usize;
    unsafe {
        asm!("ecall", in("t0") SYS_HINT_LEN, lateout("t0") len);
    }
    let cap = (len + 7) & !7;
    let mut words: Vec<u64> = alloc_unwritten(cap / 8);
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

// --- Native AOT Quantum InstanceCtx & HostAbi matching `rv64im::emit_rv64im_quantum` ---------

#[repr(C, align(16))]
struct QuantumCtx {
    mem_base: u64,          // 0
    mem_size: u64,          // 8
    fuel: i64,              // 16
    depth: i64,             // 24
    sp_wasm: u64,           // 32
    fp_stack: u64,          // 40
    resume_pc_off: u64,     // 48
    code_base: u64,         // 56
    status: u64,            // 64
    trap_kind: u64,         // 72
    br_tables_base: u64,    // 80
    globals_base: u64,      // 88
    fuel_initial: i64,      // 96
    resume_depth: u64,      // 104
    resume_plan_ptr: u64,   // 112
    yield_func_idx: u64,    // 120
    yield_site_id: u64,     // 128
    yield_frame_slots: u64, // 136
    rt: *mut QuantumRuntime,
}

const _: () = {
    assert!(core::mem::offset_of!(QuantumCtx, mem_base) == ctx_off::MEM_BASE as usize);
    assert!(core::mem::offset_of!(QuantumCtx, mem_size) == ctx_off::MEM_SIZE as usize);
    assert!(core::mem::offset_of!(QuantumCtx, fuel) == ctx_off::FUEL as usize);
    assert!(core::mem::offset_of!(QuantumCtx, depth) == ctx_off::DEPTH as usize);
    assert!(core::mem::offset_of!(QuantumCtx, sp_wasm) == ctx_off::SP_WASM as usize);
    assert!(core::mem::offset_of!(QuantumCtx, fp_stack) == ctx_off::FP_STACK as usize);
    assert!(core::mem::offset_of!(QuantumCtx, resume_pc_off) == ctx_off::RESUME_PC_OFF as usize);
    assert!(core::mem::offset_of!(QuantumCtx, code_base) == ctx_off::CODE_BASE as usize);
    assert!(core::mem::offset_of!(QuantumCtx, status) == ctx_off::STATUS as usize);
    assert!(core::mem::offset_of!(QuantumCtx, trap_kind) == ctx_off::TRAP_KIND as usize);
    assert!(core::mem::offset_of!(QuantumCtx, br_tables_base) == ctx_off::BR_TABLES_BASE as usize);
    assert!(core::mem::offset_of!(QuantumCtx, globals_base) == ctx_off::GLOBALS_BASE as usize);
    assert!(core::mem::offset_of!(QuantumCtx, fuel_initial) == ctx_off::FUEL_INITIAL as usize);
    assert!(core::mem::offset_of!(QuantumCtx, resume_depth) == ctx_off::RESUME_DEPTH as usize);
    assert!(core::mem::offset_of!(QuantumCtx, resume_plan_ptr) == ctx_off::RESUME_PLAN_PTR as usize);
    assert!(core::mem::offset_of!(QuantumCtx, yield_func_idx) == ctx_off::YIELD_FUNC_IDX as usize);
    assert!(core::mem::offset_of!(QuantumCtx, yield_site_id) == ctx_off::YIELD_SITE_ID as usize);
    assert!(core::mem::offset_of!(QuantumCtx, yield_frame_slots) == ctx_off::YIELD_FRAME_SLOTS as usize);
};

#[repr(C)]
struct HostAbiTable {
    call_import: extern "C" fn(*mut QuantumCtx, u64, *const u8, u64, *mut u8, u64, u64) -> u64,
    memory_grow: extern "C" fn(*mut QuantumCtx, u64) -> u64,
    memory_copy: extern "C" fn(*mut QuantumCtx, u64, u64, u64) -> u64,
    memory_fill: extern "C" fn(*mut QuantumCtx, u64, u64, u64) -> u64,
    memory_init: extern "C" fn(*mut QuantumCtx, u64, u64, u64, u64) -> u64,
    data_drop: extern "C" fn(*mut QuantumCtx, u64) -> u64,
    table_get: extern "C" fn(*mut QuantumCtx, u64, u64, *mut u8) -> u64,
    table_set: extern "C" fn(*mut QuantumCtx, u64, u64, *const u8) -> u64,
    global_get: extern "C" fn(*mut QuantumCtx, u64, *mut u8) -> u64,
    global_set: extern "C" fn(*mut QuantumCtx, u64, *const u8) -> u64,
    call_indirect: extern "C" fn(*mut QuantumCtx, u64, u64, u64) -> u64,
    float_un: extern "C" fn(u64, u64) -> u64,
    float_bin: extern "C" fn(u64, u64, u64) -> u64,
    conv: extern "C" fn(u64, u64, *mut u8) -> u64,
    simd_op: extern "C" fn(*mut QuantumCtx, u64, u64, *mut u8, *const u8, *const u8, u64, u64) -> u64,
}

static HOST_ABI: HostAbiTable = HostAbiTable {
    call_import: abi_call_import,
    memory_grow: abi_memory_grow,
    memory_copy: abi_memory_copy,
    memory_fill: abi_memory_fill,
    memory_init: abi_memory_init,
    data_drop: abi_data_drop,
    table_get: abi_table_get,
    table_set: abi_table_set,
    global_get: abi_global_get,
    global_set: abi_global_set,
    call_indirect: abi_call_indirect,
    float_un: abi_float_un,
    float_bin: abi_float_bin,
    conv: abi_conv,
    simd_op: abi_simd_op,
};

struct QuantumRuntime {
    meta: *const StampedModuleView<'static>,
    linear_mem: Vec<u8>,
    globals: Vec<[u8; 16]>,
    tables: Vec<Vec<Option<u32>>>,
    dropped_data: Vec<bool>,
    host: AotQuantumHost,
    last_stop: Option<Stop>,
}

extern "C" fn abi_call_import(
    ctx_ptr: *mut QuantumCtx,
    import_idx: u64,
    arg_ptr: *const u8,
    argc: u64,
    ret_ptr: *mut u8,
    retc: u64,
    _resume_pc_off: u64,
) -> u64 {
    let ctx = unsafe { &mut *ctx_ptr };
    let rt = unsafe { &mut *ctx.rt };
    let meta = unsafe { &*rt.meta };
    let (imp_mod, imp_name, type_idx) = &meta.imports[import_idx as usize];
    let sig = &meta.types[*type_idx as usize];
    let mut args = Vec::with_capacity(argc as usize);
    for i in 0..argc as usize {
        let p = unsafe { arg_ptr.add(i * SLOT_BYTES as usize) as *const u64 };
        let raw = unsafe { *p };
        let v = match sig.params[i] {
            ValType::I32 => u64::from(raw as u32),
            ValType::I64 => raw,
            _ => 0,
        };
        args.push(v);
    }
    let mem: &mut [u8] = if meta.has_memory_export {
        &mut rt.linear_mem
    } else {
        &mut []
    };
    match rt.host.call(mem, imp_mod, imp_name, &args) {
        Ok(v) => {
            if retc > 0 {
                unsafe { *(ret_ptr as *mut i64) = i64::from(v as i32) };
            }
            0
        }
        Err(stop) => {
            rt.last_stop = Some(stop);
            2
        }
    }
}

extern "C" fn abi_memory_grow(ctx_ptr: *mut QuantumCtx, delta: u64) -> u64 {
    let ctx = unsafe { &mut *ctx_ptr };
    let rt = unsafe { &mut *ctx.rt };
    let meta = unsafe { &*rt.meta };
    let d = u64::from(delta as u32);
    let cur = (rt.linear_mem.len() / PAGE_SIZE) as u64;
    let max_pages = meta.memory.as_ref().map_or(0, |m| u64::from(m.max_pages));
    if cur.checked_add(d).is_none_or(|next| next > max_pages) {
        (-1i64) as u64
    } else {
        if d == 0 {
            return cur;
        }
        let new_len = (cur + d) as usize * PAGE_SIZE;
        let old_len = rt.linear_mem.len();
        let mut next: Vec<u8> = alloc_unwritten(new_len);
        next[..old_len].copy_from_slice(&rt.linear_mem);
        unsafe { zero(next.as_mut_ptr().add(old_len), new_len - old_len) };
        rt.linear_mem = next;
        ctx.mem_base = rt.linear_mem.as_mut_ptr() as u64;
        ctx.mem_size = rt.linear_mem.len() as u64;
        cur
    }
}

extern "C" fn abi_memory_copy(ctx_ptr: *mut QuantumCtx, dst: u64, src: u64, len: u64) -> u64 {
    let rt = unsafe { &mut *(*ctx_ptr).rt };
    let (d, s, n) = (dst as u32 as usize, src as u32 as usize, len as u32 as usize);
    if d.checked_add(n).is_none_or(|e| e > rt.linear_mem.len())
        || s.checked_add(n).is_none_or(|e| e > rt.linear_mem.len())
    {
        1
    } else {
        rt.linear_mem.copy_within(s..s + n, d);
        0
    }
}

extern "C" fn abi_memory_fill(ctx_ptr: *mut QuantumCtx, dst: u64, val: u64, len: u64) -> u64 {
    let rt = unsafe { &mut *(*ctx_ptr).rt };
    let (d, v, n) = (dst as u32 as usize, val as u8, len as u32 as usize);
    if d.checked_add(n).is_none_or(|e| e > rt.linear_mem.len()) {
        1
    } else {
        rt.linear_mem[d..d + n].fill(v);
        0
    }
}

extern "C" fn abi_memory_init(
    ctx_ptr: *mut QuantumCtx,
    seg: u64,
    dst: u64,
    src: u64,
    len: u64,
) -> u64 {
    let rt = unsafe { &mut *(*ctx_ptr).rt };
    let meta = unsafe { &*rt.meta };
    let (seg, d, s, n) = (
        seg as usize,
        dst as u32 as usize,
        src as u32 as usize,
        len as u32 as usize,
    );
    let data: &[u8] = if rt.dropped_data[seg] {
        &[]
    } else {
        meta.data_segments[seg].bytes
    };
    if d.checked_add(n).is_none_or(|e| e > rt.linear_mem.len())
        || s.checked_add(n).is_none_or(|e| e > data.len())
    {
        1
    } else {
        rt.linear_mem[d..d + n].copy_from_slice(&data[s..s + n]);
        0
    }
}

extern "C" fn abi_data_drop(ctx_ptr: *mut QuantumCtx, seg: u64) -> u64 {
    let rt = unsafe { &mut *(*ctx_ptr).rt };
    rt.dropped_data[seg as usize] = true;
    0
}

extern "C" fn abi_table_get(
    ctx_ptr: *mut QuantumCtx,
    table: u64,
    idx: u64,
    dst_ptr: *mut u8,
) -> u64 {
    let rt = unsafe { &mut *(*ctx_ptr).rt };
    let Some(&val) = rt.tables[table as usize].get(idx as u32 as usize) else {
        return 1;
    };
    unsafe { *(dst_ptr as *mut i64) = val.map_or(-1i64, i64::from) };
    0
}

extern "C" fn abi_table_set(
    ctx_ptr: *mut QuantumCtx,
    table: u64,
    idx: u64,
    val_ptr: *const u8,
) -> u64 {
    let rt = unsafe { &mut *(*ctx_ptr).rt };
    let raw = unsafe { *(val_ptr as *const i64) };
    let Some(slot) = rt.tables[table as usize].get_mut(idx as u32 as usize) else {
        return 1;
    };
    *slot = if raw < 0 { None } else { Some(raw as u32) };
    0
}

extern "C" fn abi_global_get(ctx_ptr: *mut QuantumCtx, idx: u64, dst_ptr: *mut u8) -> u64 {
    let rt = unsafe { &mut *(*ctx_ptr).rt };
    unsafe { core::ptr::copy_nonoverlapping(rt.globals[idx as usize].as_ptr(), dst_ptr, 16) };
    0
}

extern "C" fn abi_global_set(ctx_ptr: *mut QuantumCtx, idx: u64, src_ptr: *const u8) -> u64 {
    let rt = unsafe { &mut *(*ctx_ptr).rt };
    unsafe { core::ptr::copy_nonoverlapping(src_ptr, rt.globals[idx as usize].as_mut_ptr(), 16) };
    0
}

extern "C" fn abi_call_indirect(
    ctx_ptr: *mut QuantumCtx,
    table: u64,
    idx: u64,
    type_idx: u64,
) -> u64 {
    let rt = unsafe { &mut *(*ctx_ptr).rt };
    let meta = unsafe { &*rt.meta };
    let Some(&Some(target_fn)) = rt.tables[table as usize].get(idx as u32 as usize) else {
        return u64::MAX;
    };
    if meta.types[meta.func_type_indices[target_fn as usize] as usize]
        != meta.types[type_idx as usize]
    {
        return u64::MAX;
    }
    let num_imports = meta.imports.len() as u32;
    if target_fn < num_imports {
        (1u64 << 63) | u64::from(target_fn)
    } else {
        u64::from(meta.func_offsets[(target_fn - num_imports) as usize])
    }
}

extern "C" fn abi_float_un(op_id: u64, src: u64) -> u64 {
    eval_host_float_un(op_id as u32, src)
}

extern "C" fn abi_float_bin(op_id: u64, lhs: u64, rhs: u64) -> u64 {
    eval_host_float_bin(op_id as u32, lhs, rhs)
}

extern "C" fn abi_conv(op_id: u64, src: u64, out_ptr: *mut u8) -> u64 {
    match eval_host_conv(op_id as u32, src) {
        Ok(v) => {
            unsafe { *(out_ptr as *mut u64) = v };
            0
        }
        Err(_) => 1,
    }
}

extern "C" fn abi_simd_op(
    ctx_ptr: *mut QuantumCtx,
    kind: u64,
    sub_and_lane: u64,
    dst_ptr: *mut u8,
    a_ptr: *const u8,
    b_ptr: *const u8,
    c_or_off: u64,
    extra: u64,
) -> u64 {
    let rt = unsafe { &mut *(*ctx_ptr).rt };
    let sub = (sub_and_lane & 0xff) as u8;
    let lane = ((sub_and_lane >> 8) & 0xff) as u8;
    let read_v128 = |p: *const u8| -> [u8; 16] {
        let mut out = [0u8; 16];
        unsafe { core::ptr::copy_nonoverlapping(p, out.as_mut_ptr(), 16) };
        out
    };
    let read_u64 = |p: *const u8| -> u64 { unsafe { *(p as *const u64) } };
    let write_v128 =
        |p: *mut u8, v: &[u8; 16]| unsafe { core::ptr::copy_nonoverlapping(v.as_ptr(), p, 16) };
    match kind as u32 {
        1 => {
            let addr = read_u64(a_ptr) as u32;
            let len = simd::simd_mem_bytes(sub);
            let Some(start) = u64::from(addr).checked_add(c_or_off) else { return 1 };
            let Some(end) = start.checked_add(len as u64) else { return 1 };
            if end > rt.linear_mem.len() as u64 { return 1; }
            write_v128(
                dst_ptr,
                &simd::eval_simd_load(sub, &rt.linear_mem[start as usize..end as usize]),
            );
            0
        }
        2 => {
            let addr = read_u64(a_ptr) as u32;
            let vec = read_v128(b_ptr);
            let len = simd::simd_mem_bytes(sub);
            let Some(start) = u64::from(addr).checked_add(c_or_off) else { return 1 };
            let Some(end) = start.checked_add(len as u64) else { return 1 };
            if end > rt.linear_mem.len() as u64 { return 1; }
            write_v128(
                dst_ptr,
                &simd::eval_simd_load_lane(sub, lane, vec, &rt.linear_mem[start as usize..end as usize]),
            );
            0
        }
        3 => {
            let addr = read_u64(dst_ptr as *const u8) as u32;
            let val = read_v128(a_ptr);
            let Some(start) = u64::from(addr).checked_add(c_or_off) else { return 1 };
            let Some(end) = start.checked_add(16) else { return 1 };
            if end > rt.linear_mem.len() as u64 { return 1; }
            rt.linear_mem[start as usize..end as usize].copy_from_slice(&val);
            0
        }
        4 => {
            let addr = read_u64(dst_ptr as *const u8) as u32;
            let vec = read_v128(a_ptr);
            let slice = simd::eval_simd_store_lane_slice(sub, lane, &vec);
            let Some(start) = u64::from(addr).checked_add(c_or_off) else { return 1 };
            let Some(end) = start.checked_add(slice.len() as u64) else { return 1 };
            if end > rt.linear_mem.len() as u64 { return 1; }
            rt.linear_mem[start as usize..end as usize].copy_from_slice(slice);
            0
        }
        5 => {
            let mut lanes = [0u8; 16];
            lanes[0..8].copy_from_slice(&c_or_off.to_le_bytes());
            lanes[8..16].copy_from_slice(&extra.to_le_bytes());
            write_v128(dst_ptr, &simd::eval_shuffle(read_v128(a_ptr), read_v128(b_ptr), lanes));
            0
        }
        6 => {
            write_v128(dst_ptr, &simd::eval_splat(sub, read_u64(a_ptr)));
            0
        }
        7 => {
            let v = read_v128(a_ptr);
            let out: u64 = match sub {
                0x1d => simd::eval_extract_i64(lane, v) as u64,
                0x1f => u64::from(simd::eval_extract_f32(lane, v)),
                0x21 => simd::eval_extract_f64(lane, v),
                _ => i64::from(simd::eval_extract_i32(sub, lane, v)) as u64,
            };
            unsafe { *(dst_ptr as *mut u64) = out };
            0
        }
        8 => {
            write_v128(
                dst_ptr,
                &simd::eval_replace_lane(sub, lane, read_v128(a_ptr), read_u64(b_ptr)),
            );
            0
        }
        9 => {
            unsafe { *(dst_ptr as *mut i64) = i64::from(simd::eval_to_i32(sub, read_v128(a_ptr))) };
            0
        }
        10 => {
            write_v128(
                dst_ptr,
                &simd::eval_shift(sub, read_v128(a_ptr), read_u64(b_ptr) as u32),
            );
            0
        }
        11 => {
            write_v128(dst_ptr, &simd::eval_unary(sub, read_v128(a_ptr)));
            0
        }
        12 => {
            write_v128(dst_ptr, &simd::eval_binary(sub, read_v128(a_ptr), read_v128(b_ptr)));
            0
        }
        13 => {
            write_v128(
                dst_ptr,
                &simd::eval_bitselect(read_v128(a_ptr), read_v128(b_ptr), read_v128(c_or_off as *const u8)),
            );
            0
        }
        _ => 1,
    }
}

#[no_mangle]
pub extern "C" fn rust_main() -> ! {
    let code_vaddr = unsafe { core::ptr::read_volatile(&BUNDLE_HEADER[0]) };
    let meta_vaddr = unsafe { core::ptr::read_volatile(&BUNDLE_HEADER[1]) };
    let meta_len = unsafe { core::ptr::read_volatile(&BUNDLE_HEADER[2]) } as usize;
    assert!((0x7800_0000..0x8000_0000).contains(&code_vaddr), "UNSTAMPED_AOT_QUANTUM_ELF");
    let meta_slice: &'static [u8] =
        unsafe { core::slice::from_raw_parts(meta_vaddr as *const u8, meta_len) };
    let bundle = BundleMetaView::decode(meta_slice).expect("BUNDLE_META_INVALID");
    let meta: &'static StampedModuleView<'static> =
        unsafe { &*(&bundle.modules[0] as *const StampedModuleView<'static>) };

    let (witness_words, witness_len) = read_witness_words();
    let input =
        unsafe { core::slice::from_raw_parts(witness_words.as_ptr() as *const u8, witness_len) };
    let witness = decode_aot_quantum_witness(input).unwrap_or_else(|_| syscall_halt(2));
    assert_eq!(witness.max_memory_bytes, meta.max_memory_bytes, "AOT_QUANTUM_MEMORY_MISMATCH");
    assert!(
        witness.max_step_fuel > 0 && witness.max_step_fuel <= i64::MAX as u64,
        "AOT_QUANTUM_FUEL_INVALID"
    );

    let mut normalized_drive = BTreeMap::new();
    for (raw_path, data) in witness.drive_files {
        let norm = normalize_drive_key(&raw_path).unwrap_or_else(|_| syscall_halt(2));
        if normalized_drive.insert(norm, data).is_some() {
            syscall_halt(2);
        }
    }

    let (
        linear_mem,
        globals,
        tables,
        dropped_data,
        prev_ram_root,
        prev_checkpoint_root,
        mut stdin_buf,
        stdout_hash,
        stderr_hash,
        open_fds,
        restored_call_stack,
        restored_depth,
        restored_grow_refused,
    ) = if witness.step_index == 0 {
        assert!(
            witness.prev_checkpoint.is_none_or(|b| b.is_empty()),
            "AOT_QUANTUM_STEP0_UNEXPECTED_CHECKPOINT"
        );
        assert!(meta.segments_fit, "AOT_QUANTUM_SEGMENTS_INVALID");
        let mut globals = Vec::with_capacity(meta.globals.len());
        for g in &meta.globals {
            globals.push(eval_const_bytes(&g.init, &globals));
        }
        let mut tables: Vec<Vec<Option<u32>>> =
            meta.tables.iter().map(|t| vec![None; t.initial as usize]).collect();
        for elem in &meta.elements {
            if let (Some(ti), Some(off_expr)) = (elem.table_idx, &elem.offset) {
                let off = u64::from_le_bytes(
                    eval_const_bytes(off_expr, &globals)[0..8].try_into().unwrap(),
                ) as u32 as usize;
                let table = &mut tables[ti as usize];
                assert!(off.checked_add(elem.items.len()).is_some_and(|e| e <= table.len()));
                table[off..off + elem.items.len()].copy_from_slice(&elem.items);
            }
        }
        let mut linear_mem = match &meta.memory {
            Some(m) => vec![0; m.initial_pages as usize * PAGE_SIZE],
            None => Vec::new(),
        };
        let mut dropped_data = vec![false; meta.data_segments.len()];
        for (i, seg) in meta.data_segments.iter().enumerate() {
            if let Some(off_expr) = &seg.offset {
                let off = u64::from_le_bytes(
                    eval_const_bytes(off_expr, &globals)[0..8].try_into().unwrap(),
                ) as u32 as usize;
                assert!(off.checked_add(seg.bytes.len()).is_some_and(|e| e <= linear_mem.len()));
                linear_mem[off..off + seg.bytes.len()].copy_from_slice(seg.bytes);
                dropped_data[i] = true;
            }
        }
        if !witness.prev_ram.is_empty() {
            assert_eq!(witness.prev_ram, linear_mem.as_slice(), "AOT_QUANTUM_STEP0_RAM_MISMATCH");
        }
        let prev_ram_root = merkle_ram_root(&linear_mem);
        let init_snap = AotQuantumSnapshot {
            memory_len: linear_mem.len() as u64,
            started: false,
            halted: false,
            exit_code: None,
            depth: 0,
            grow_refused: false,
            globals: globals.clone(),
            tables: tables.clone(),
            dropped_data: dropped_data.clone(),
            call_stack: Vec::new(),
            stdin_buf: Vec::new(),
            stdout_hash: [0u8; 32],
            stderr_hash: [0u8; 32],
            open_fds: BTreeMap::new(),
        };
        let init_ckpt = encode_aot_checkpoint(&init_snap);
        let prev_checkpoint_root = aot_checkpoint_root(&init_ckpt);
        (
            linear_mem,
            globals,
            tables,
            dropped_data,
            prev_ram_root,
            prev_checkpoint_root,
            Vec::new(),
            [0u8; 32],
            [0u8; 32],
            BTreeMap::new(),
            None,
            0i64,
            false,
        )
    } else {
        let ckpt_bytes = witness
            .prev_checkpoint
            .filter(|b| !b.is_empty())
            .unwrap_or_else(|| syscall_halt(3));
        let snap = decode_aot_checkpoint(ckpt_bytes).unwrap_or_else(|_| syscall_halt(3));
        assert!(!snap.halted, "AOT_QUANTUM_ALREADY_HALTED");
        assert_eq!(witness.prev_ram.len() as u64, snap.memory_len, "AOT_QUANTUM_RAM_LEN");
        match &meta.memory {
            None => assert!(witness.prev_ram.is_empty()),
            Some(m) => {
                assert!(witness.prev_ram.len().is_multiple_of(PAGE_SIZE));
                let pages = witness.prev_ram.len() / PAGE_SIZE;
                assert!(pages >= m.initial_pages as usize && pages <= m.max_pages as usize);
            }
        }
        assert!((0..=WASM_MAX_CALL_DEPTH).contains(&snap.depth));
        assert_eq!(snap.globals.len(), meta.globals.len());
        assert_eq!(snap.tables.len(), meta.tables.len());
        assert_eq!(snap.dropped_data.len(), meta.data_segments.len());
        for (path, _) in snap.open_fds.values() {
            assert!(normalized_drive.contains_key(path));
        }
        let prev_ram_root = merkle_ram_root(witness.prev_ram);
        let prev_checkpoint_root = aot_checkpoint_root(ckpt_bytes);
        let mut linear_mem: Vec<u8> = alloc_unwritten(witness.prev_ram.len());
        linear_mem.copy_from_slice(witness.prev_ram);
        (
            linear_mem,
            snap.globals,
            snap.tables,
            snap.dropped_data,
            prev_ram_root,
            prev_checkpoint_root,
            snap.stdin_buf,
            snap.stdout_hash,
            snap.stderr_hash,
            snap.open_fds,
            Some(snap.call_stack),
            snap.depth,
            snap.grow_refused,
        )
    };

    stdin_buf.extend_from_slice(witness.stdin_chunk);
    let host = AotQuantumHost::new(stdin_buf, normalized_drive, open_fds);

    // A program reads nothing of either that it has not written. A slot of a frame that it hasn't written goes into the
    // checkpoint as it is, whatever it holds
    let wasm_stack_bytes = (meta.stack_bytes as usize).next_multiple_of(8);
    let mut wasm_stack_words: Vec<u64> = alloc_unwritten(wasm_stack_bytes / 8);
    let mut fp_stack_words: Vec<u64> = alloc_unwritten(FP_STACK_BYTES / 8);
    let wasm_base = wasm_stack_words.as_mut_ptr() as u64;
    let fp_base = fp_stack_words.as_mut_ptr() as u64;

    // Push root sentinel onto `fp_stack[0]` (8 u64s = 64 bytes).
    fp_stack_words[0] = u64::from(meta.root_return_off);
    fp_stack_words[1] = wasm_base;
    fp_stack_words[2] = 0;
    fp_stack_words[3] = 0;
    fp_stack_words[4] = u64::MAX;
    fp_stack_words[5] = 0;
    fp_stack_words[6] = 0;
    fp_stack_words[7] = 0;

    let mut rt = QuantumRuntime {
        meta: meta as *const StampedModuleView<'static>,
        linear_mem,
        globals,
        tables,
        dropped_data,
        host,
        last_stop: None,
    };
    let fuel_init = witness.max_step_fuel as i64;
    let mod_code_base = code_vaddr + u64::from(meta.code_rel_off);
    let mut ctx = QuantumCtx {
        mem_base: rt.linear_mem.as_mut_ptr() as u64,
        mem_size: rt.linear_mem.len() as u64,
        fuel: fuel_init,
        depth: restored_depth,
        sp_wasm: wasm_base,
        fp_stack: fp_base + QUANTUM_CALL_FRAME_BYTES as u64,
        resume_pc_off: 0,
        code_base: mod_code_base,
        status: 0,
        trap_kind: 0,
        br_tables_base: meta.br_table_offsets.as_ptr() as u64,
        globals_base: rt.globals.as_mut_ptr() as u64,
        fuel_initial: fuel_init,
        resume_depth: 0,
        resume_plan_ptr: 0,
        yield_func_idx: 0,
        yield_site_id: 0,
        yield_frame_slots: 0,
        rt: &mut rt as *mut QuantumRuntime,
    };

    let mut resume_plan: Vec<ResumePlanEntry> = Vec::new();
    let enter_addr = mod_code_base + u64::from(meta.entry_trampoline_off);
    let enter: extern "C" fn(*const HostAbiTable, *mut QuantumCtx, u64) -> u64 =
        unsafe { core::mem::transmute(enter_addr as usize) };

    let num_imports = meta.imports.len() as u32;
    let (outcome, next_call_stack, fuel_used): (QuantumOutcome, Vec<AotCallFrame>, u64) =
        if let Some(call_stack) = restored_call_stack {
            let wasm_bytes = unsafe {
                core::slice::from_raw_parts_mut(
                    wasm_stack_words.as_mut_ptr() as *mut u8,
                    wasm_stack_bytes,
                )
            };
            resume_plan =
                build_resume_plan(meta.func_offsets, &call_stack, wasm_base, wasm_bytes)
                    .unwrap_or_else(|_| syscall_halt(3));
            let entry_pc_off = resume_plan[0].func_pc_off;
            ctx.resume_depth = resume_plan.len() as u64;
            ctx.resume_plan_ptr = resume_plan.as_ptr() as u64;
            let status = enter(&HOST_ABI, &mut ctx, entry_pc_off);
            let fuel_used = fuel_init.saturating_sub(ctx.fuel).max(0) as u64;
            classify_native_status(
                status,
                &mut ctx,
                &mut rt,
                fp_base,
                &fp_stack_words,
                wasm_base,
                &wasm_stack_words,
                fuel_used,
            )
        } else if let Some(start_fn) = meta.start_func {
            if start_fn < num_imports {
                let sig = &meta.types[meta.func_type_indices[start_fn as usize] as usize];
                let args = vec![0u64; sig.params.len()];
                let (imp_mod, imp_name, _) = &meta.imports[start_fn as usize];
                let mem: &mut [u8] = if meta.has_memory_export {
                    &mut rt.linear_mem
                } else {
                    &mut []
                };
                let outcome = match rt.host.call(mem, imp_mod, imp_name, &args) {
                    Ok(_) => QuantumOutcome::Exited(0),
                    Err(Stop::Exit(code)) => QuantumOutcome::Exited(code),
                    Err(Stop::Trapped) => QuantumOutcome::Trapped,
                    Err(_) => syscall_halt(3),
                };
                (outcome, Vec::new(), 0)
            } else {
                let entry_pc_off = u64::from(meta.func_offsets[(start_fn - num_imports) as usize]);
                // A host passes nothing, which is 0 for the one kind of parameter that gets this far
                let params = meta.types[meta.func_type_indices[start_fn as usize] as usize].params.len();
                wasm_stack_words[..params * (SLOT_BYTES as usize / 8)].fill(0);
                let status = enter(&HOST_ABI, &mut ctx, entry_pc_off);
                let fuel_used = fuel_init.saturating_sub(ctx.fuel).max(0) as u64;
                classify_native_status(
                    status,
                    &mut ctx,
                    &mut rt,
                    fp_base,
                    &fp_stack_words,
                    wasm_base,
                    &wasm_stack_words,
                    fuel_used,
                )
            }
        } else {
            (QuantumOutcome::ModuleRejected, Vec::new(), 0)
        };
    drop(resume_plan);

    let (halted, exit_code) = match outcome {
        QuantumOutcome::Suspended => (false, None),
        QuantumOutcome::Exited(code) => (true, Some(code)),
        QuantumOutcome::Trapped
        | QuantumOutcome::StackExhausted
        | QuantumOutcome::ModuleRejected => (true, None),
    };
    let next_depth = if halted { 0 } else { ctx.depth };
    let unread_stdin = rt.host.unread_stdin();
    let next_stdout_hash = chain_aot_stream_hash(stdout_hash, &rt.host.stdout);
    let next_stderr_hash = chain_aot_stream_hash(stderr_hash, &rt.host.stderr);
    let next_snap = AotQuantumSnapshot {
        memory_len: rt.linear_mem.len() as u64,
        started: true,
        halted,
        exit_code,
        depth: next_depth,
        grow_refused: restored_grow_refused,
        globals: rt.globals,
        tables: rt.tables,
        dropped_data: rt.dropped_data,
        call_stack: next_call_stack,
        stdin_buf: unread_stdin,
        stdout_hash: next_stdout_hash,
        stderr_hash: next_stderr_hash,
        open_fds: rt.host.open_fds,
    };
    let next_checkpoint = encode_aot_checkpoint(&next_snap);
    let next_checkpoint_root = aot_checkpoint_root(&next_checkpoint);
    let next_ram_root = merkle_ram_root(&rt.linear_mem);
    let input_digest = compute_aot_input_digest(witness.stdin_chunk, &rt.host.drive_files);
    let outputs_digest = compute_aot_outputs_digest(&outcome, &rt.host.stdout, &rt.host.stderr);
    let module_ref = cas_ref(&meta.module_hash);
    let journal = build_aot_quantum_journal(
        &module_ref,
        witness.max_memory_bytes,
        witness.step_index,
        fuel_used,
        &input_digest,
        &outputs_digest,
        &prev_ram_root,
        &next_ram_root,
        &prev_checkpoint_root,
        &next_checkpoint_root,
    );
    commit_journal_and_halt(&journal)
}

#[allow(clippy::too_many_arguments)]
fn classify_native_status(
    status: u64,
    ctx: &mut QuantumCtx,
    rt: &mut QuantumRuntime,
    fp_base: u64,
    fp_stack_words: &[u64],
    wasm_base: u64,
    wasm_stack_words: &[u64],
    fuel_used: u64,
) -> (QuantumOutcome, Vec<AotCallFrame>, u64) {
    match status {
        1 => (QuantumOutcome::Exited(0), Vec::new(), fuel_used),
        2 => match rt.last_stop.take() {
            Some(Stop::Exit(code)) => (QuantumOutcome::Exited(code), Vec::new(), fuel_used),
            Some(Stop::Trapped) => (QuantumOutcome::Trapped, Vec::new(), fuel_used),
            Some(_) => syscall_halt(3),
            None => (QuantumOutcome::Exited(0), Vec::new(), fuel_used),
        },
        3 => {
            let outcome = if ctx.trap_kind == TrapKind::StackExhausted as u64
                || ctx.depth > WASM_MAX_CALL_DEPTH
            {
                QuantumOutcome::StackExhausted
            } else {
                QuantumOutcome::Trapped
            };
            (outcome, Vec::new(), fuel_used)
        }
        AOT_YIELD_FUEL => {
            let wasm_bytes = unsafe {
                core::slice::from_raw_parts(
                    wasm_stack_words.as_ptr() as *const u8,
                    wasm_stack_words.len() * 8,
                )
            };
            let call_stack = capture_native_call_stack(
                fp_base,
                ctx.fp_stack,
                fp_stack_words,
                wasm_base,
                wasm_bytes,
                ctx.sp_wasm,
                ctx.yield_func_idx as u32,
                ctx.yield_site_id as u32,
                ctx.yield_frame_slots as usize,
            )
            .unwrap_or_else(|_| syscall_halt(3));
            (QuantumOutcome::Suspended, call_stack, fuel_used)
        }
        _ => syscall_halt(3),
    }
}
