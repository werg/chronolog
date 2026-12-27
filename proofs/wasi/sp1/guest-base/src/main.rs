//! SP1 Hypercube `v6.10.0` RV64IM Mode B base host guest (`#![no_std] + alloc`).
//!
//! Compiled ONCE to a bare-metal RV64IM ELF (`wasi-sp1-base`). `chronolog_wasm_compiler::stamp_sp1_elf`
//! stamps any compiled Wasm module (or multi-module bundle) directly into the end of `.text`
//! (`PF_R|PF_X`) and appends `BundleMeta` in a disjoint `PF_R` segment in ~1 ms with zero LLVM.

#![no_std]
#![no_main]

extern crate alloc;

#[path = "../../aggregator/src/poseidon2.rs"]
mod poseidon2;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use chronolog_wasi_proof_core::cas::blob_dag_hash;
use chronolog_wasi_proof_core::host::{
    Instance, Process, Shared, Spawner, Stop, Turn, HOST_BYTES_PER_FUEL,
    HOST_CALL_FUEL, SIGXCPU,
};
use chronolog_wasi_proof_core::meter::WASM_MAX_CALL_DEPTH;
use chronolog_wasi_proof_core::schedule::{Pick, ProcessEnd, ProcessSchedule, Refused, PROCESS_TURN_FUEL};
use chronolog_wasi_proof_core::statement::{Invocation, ModuleIdentity};
use chronolog_wasi_proof_core::{classify, conclude, root_process, setup_by, End};
use chronolog_wasm_compiler::ir::{ConstExpr, ValType};
use chronolog_wasm_compiler::rv64im::{
    eval_host_conv, eval_host_float_bin, eval_host_float_un, CALL_FRAME_BYTES, SLOT_BYTES,
};
use chronolog_wasm_compiler::simd;
use chronolog_wasm_compiler::sp1_elf::{
    BundleMetaView, StampedModuleView, MODE_B_HASH_MAGIC, SENTINEL_BUNDLE_CODE_VADDR,
    SENTINEL_BUNDLE_META_LEN, SENTINEL_BUNDLE_META_VADDR,
};
use core::alloc::{GlobalAlloc, Layout};
use core::arch::{asm, global_asm};
use core::cell::UnsafeCell;
use core::panic::PanicInfo;
use sha2::{Digest, Sha256};

const PAGE_SIZE: usize = 65_536;
const COPY_PAGE: usize = 4096;
const ERRNO_AGAIN: u32 = 6;
const ERRNO_NOMEM: u32 = 48;
const SIGKILL: i32 = 9;
/// A record for each call that nests, those of the first and of the one past the limit too.
const FP_STACK_BYTES: usize = (WASM_MAX_CALL_DEPTH as usize + 4) * CALL_FRAME_BYTES as usize;

// --- SP1 v6.10.0 syscalls --------------------------------------------------------------------
const SYS_HALT: u64 = 0x0000_0000;
const SYS_WRITE: u64 = 0x0000_0002;
const SYS_COMMIT: u64 = 0x0000_0010;
const SYS_COMMIT_DEFERRED: u64 = 0x0000_001A;
const SYS_VERIFY_SP1_PROOF: u64 = 0x0000_001B;
const SYS_HINT_LEN: u64 = 0x0000_00F0;
const SYS_HINT_READ: u64 = 0x0000_00F1;
const FD_PUBLIC_VALUES: u64 = 13;

/// Matches `ZK_VERIFY_FUEL` in `packages/materializer/src/wasi-process-verifier.ts`.
const ZK_VERIFY_FUEL: u64 = 20_000_000;
const BATCH_JOURNAL_PREFIX: &[u8] = b"{\"format\":\"chronolog-wasi-process-batch/v1\",";
const QUANTUM_STEP_PREFIX: &[u8] = b"{\"format\":\"chronolog-wasi-quantum-step/v1\",";
const COMPILE_FORMAT_MARKER: &[u8] = b",\"format\":\"chronolog-wasi-sp1-compile/v1\",";
const CHAIN_FORMAT_MARKER: &[u8] = b",\"format\":\"chronolog-wasi-process-chain/v1\",";

/// Running KoalaBear Poseidon2 digest of all recursive `chronolog_proc.zk_verify` proofs verified
/// during this SP1 execution (stays `[0; 8]` when no `zk_verify` call ran).
static mut DEFERRED_DIGEST: [u32; 8] = [0u32; 8];

/// Stamped by `chronolog_wasm_compiler::stamp_sp1_elf` (read via `read_volatile`).
#[used]
#[no_mangle]
#[link_section = ".rodata.chronolog_bundle"]
static BUNDLE_HEADER: [u64; 3] = [
    SENTINEL_BUNDLE_CODE_VADDR,
    SENTINEL_BUNDLE_META_VADDR,
    SENTINEL_BUNDLE_META_LEN,
];

// --- Bare-metal RV64IM entry point (`sp = 0x7800_0000`, zero `.bss`, call `rust_main`) -------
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

// --- Simple 16-byte-aligned bump allocator in `[0x8000_0000, 0xF000_0000)` ---------------------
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
fn panic(info: &PanicInfo) -> ! {
    // Told to who runs it; no proof comes of it
    say(&alloc::format!("{info}"));
    syscall_halt(1)
}

#[inline(never)]
fn syscall_halt(code: u64) -> ! {
    unsafe {
        asm!("ecall", in("t0") SYS_HALT, in("a0") code, options(noreturn));
    }
}

fn syscall_hint_len() -> usize {
    let len: usize;
    unsafe {
        asm!("ecall", in("t0") SYS_HINT_LEN, lateout("t0") len);
    }
    len
}

fn syscall_hint_read(ptr: *mut u8, len: usize) {
    unsafe {
        asm!("ecall", in("t0") SYS_HINT_READ, in("a0") ptr, in("a1") len);
    }
}

fn syscall_write(fd: u64, ptr: *const u8, len: usize) {
    unsafe {
        asm!("ecall", in("t0") SYS_WRITE, in("a0") fd, in("a1") ptr, in("a2") len);
    }
}

fn say(text: &str) {
    syscall_write(2, text.as_ptr(), text.len());
    syscall_write(2, b"\n".as_ptr(), 1);
}

fn commit_journal_and_halt(journal: &[u8]) -> ! {
    syscall_write(FD_PUBLIC_VALUES, journal.as_ptr(), journal.len());
    let digest = Sha256::digest(journal);
    for i in 0..8usize {
        let word = u32::from_le_bytes(digest[i * 4..i * 4 + 4].try_into().unwrap()) as u64;
        unsafe {
            asm!("ecall", in("t0") SYS_COMMIT, in("a0") i as u64, in("a1") word);
        }
    }
    let deferred = unsafe { DEFERRED_DIGEST };
    for (i, &limb) in deferred.iter().enumerate() {
        unsafe {
            asm!("ecall", in("t0") SYS_COMMIT_DEFERRED, in("a0") i as u64, in("a1") limb as u64);
        }
    }
    syscall_halt(0)
}

/// Charge non-`wasmOps` host fuel units identically to `Shared::pay` without modifying `core/`.
fn charge_host_units(sh: &mut Shared, inst: &mut dyn Instance, units: u64) -> Result<(), Stop> {
    if units == 0 {
        return Ok(());
    }
    sh.sync_from(inst)?;
    let before_ops = sh.wasm_ops;
    let res = sh.charge_work(units);
    sh.wasm_ops = before_ops;
    res?;
    sh.sync_to(inst);
    Ok(())
}

fn host_bytes_units(bytes: u64) -> u64 {
    let extra = if bytes > 0 { HOST_CALL_FUEL + bytes / HOST_BYTES_PER_FUEL } else { 0 };
    HOST_CALL_FUEL + extra
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// A run's journal is its name; of the others the beginning says what they are.
fn allowed_sp1_journal(journal: &[u8]) -> bool {
    journal.len() == 32
        || journal.starts_with(BATCH_JOURNAL_PREFIX)
        || journal.starts_with(QUANTUM_STEP_PREFIX)
        || (journal.starts_with(b"{\"baseHost\":\"sha256:") && contains_subslice(journal, COMPILE_FORMAT_MARKER))
        || (journal.starts_with(b"{\"endCheckpointRoot\":\"") && contains_subslice(journal, CHAIN_FORMAT_MARKER))
}

/// `chronolog_proc.zk_verify` for proofs by SP1, and every other call as the core has it.
///
/// The guest shows that there is a proof of `journal` by `image` (`VERIFY_SP1_PROOF`, and the digest that `COMMIT_DEFERRED` ends with).
/// It never sees the proof, so nothing tells whether the receipt that the program holds is one: where a device would answer 0, no run
/// is proved, and a run that was answered 1 says so (`given`).
fn call_import_with_sp1_ext(
    sh: &mut Shared,
    proc: &mut Process,
    sp: &mut dyn Spawner,
    inst: &mut NativeInstance<'_>,
    imp_mod: &str,
    imp_name: &str,
    args: &[u64],
) -> Result<u32, Stop> {
    if imp_mod == "chronolog_proc" {
        match imp_name {
            "zk_verify" => {
                let rp = args.first().copied().unwrap_or(0) as u32 as usize;
                let rl = args.get(1).copied().unwrap_or(0) as u32 as usize;
                let jp = args.get(2).copied().unwrap_or(0) as u32 as usize;
                let jl = args.get(3).copied().unwrap_or(0) as u32 as usize;
                let ip = args.get(4).copied().unwrap_or(0) as u32 as usize;
                let mem_len = inst.memory().len();
                if rl == 0
                    || rl > 1024 * 1024
                    || jl > 32_768
                    || rp.checked_add(rl).is_none_or(|e| e > mem_len)
                    || jp.checked_add(jl).is_none_or(|e| e > mem_len)
                    || (ip != 0 && ip.checked_add(32).is_none_or(|e| e > mem_len))
                {
                    return Ok((-2i32) as u32);
                }
                let is_sp1 = rl >= 8 && &inst.memory()[rp..rp + 4] == b"CGZ1";
                if is_sp1 && ip == 0 {
                    return Ok((-2i32) as u32);
                }
                charge_host_units(sh, inst, host_bytes_units((rl + jl) as u64))?;
                charge_host_units(sh, inst, ZK_VERIFY_FUEL)?;
                // Up to here it is what every runtime does, also where the fuel is out
                let unprovable = || Err(Stop::Unsupported(String::from("chronolog_proc.zk_verify")));
                if !is_sp1 {
                    return unprovable();
                }
                let vk_bytes: [u8; 32] = inst.memory()[ip..ip + 32].try_into().unwrap();
                if vk_bytes == [0u8; 32] {
                    return unprovable();
                }
                let mut vk_limbs = [0u32; 8];
                for j in 0..8 {
                    let limb = u32::from_le_bytes(vk_bytes[j * 4..(j + 1) * 4].try_into().unwrap());
                    if limb >= poseidon2::KOALABEAR_P {
                        return unprovable();
                    }
                    vk_limbs[j] = limb;
                }
                let journal = inst.memory()[jp..jp + jl].to_vec();
                if !allowed_sp1_journal(&journal) {
                    return unprovable();
                }
                let pv_bytes: [u8; 32] = Sha256::digest(&journal).into();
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
                    let prev = DEFERRED_DIGEST;
                    DEFERRED_DIGEST = poseidon2::hash_deferred_proof(&prev, &vk_limbs, &pv_bytes);
                }
                sh.take_proof(vk_bytes, &journal);
                return Ok(1);
            }
            _ => {}
        }
    }
    proc.call(sh, sp, inst, imp_mod, imp_name, args)
}

/// Memory that nothing was written to. SP1 doesn't say what stands there: the prover chooses it, for every address but 0
/// (`MemoryGlobalChip`). So this is only for what is written before it is read. Memory that a program expects to be zero is
/// `vec![0; n]`, which writes the zeros (`BumpAlloc::alloc_zeroed`).
fn alloc_unwritten<T: Copy>(len: usize) -> Vec<T> {
    let mut v = Vec::with_capacity(len);
    unsafe { v.set_len(len) };
    v
}

/// Read the `chronolog-wasi-proof-input/v3` witness blob directly into 8-byte-aligned words
/// (zero second allocation / memcpy).
fn read_witness_words() -> (Vec<u64>, usize) {
    let len = syscall_hint_len();
    let cap = (len + 7) & !7;
    let mut words: Vec<u64> = alloc_unwritten(cap / 8);
    if len > 0 {
        syscall_hint_read(words.as_mut_ptr() as *mut u8, len);
    }
    (words, len)
}

/// Extract a pre-hashed Mode B module hash (`CHMH || hash[32]`) if present and bound in `bundle`,
/// otherwise fall back to computing `blob_dag_hash(raw)`.
fn resolve_exe_hash(bundle: &BundleMetaView<'_>, module_field: &[u8]) -> [u8; 32] {
    if module_field.len() == 36 && &module_field[..4] == MODE_B_HASH_MAGIC {
        let hash: [u8; 32] = module_field[4..36].try_into().unwrap();
        assert!(
            bundle.modules.iter().any(|m| m.module_hash == hash),
            "SP1_MODE_B_UNBOUND_EXE_HASH"
        );
        return hash;
    }
    blob_dag_hash(module_field)
}

// --- Runtime InstanceCtx & HostAbi matching `chronolog_wasm_compiler::rv64im` ----------------

/// Exact C layout expected by `rv64im::ctx_off::*` (pointed to by `s1`).
#[repr(C, align(16))]
struct NativeCtx {
    mem_base: u64,      // 0
    mem_size: u64,      // 8
    fuel: i64,          // 16
    depth: i64,         // 24
    sp_wasm: u64,       // 32
    fp_stack: u64,      // 40
    resume_pc_off: u64, // 48
    code_base: u64,     // 56
    status: u64,          // 64
    trap_kind: u64,       // 72
    br_tables_base: u64,  // 80
    globals_base: u64,    // 88
    // Rust runtime pointers (accessed only by HostAbi helpers, never by emitted RV64IM)
    rt: *mut RuntimeState,
}

/// Exact C layout expected by `rv64im::host_abi_off::*` (pointed to by `s0`).
#[repr(C)]
struct HostAbiTable {
    call_import: extern "C" fn(*mut NativeCtx, u64, *const u8, u64, *mut u8, u64, u64) -> u64,
    memory_grow: extern "C" fn(*mut NativeCtx, u64) -> u64,
    memory_copy: extern "C" fn(*mut NativeCtx, u64, u64, u64) -> u64,
    memory_fill: extern "C" fn(*mut NativeCtx, u64, u64, u64) -> u64,
    memory_init: extern "C" fn(*mut NativeCtx, u64, u64, u64, u64) -> u64,
    data_drop: extern "C" fn(*mut NativeCtx, u64) -> u64,
    table_get: extern "C" fn(*mut NativeCtx, u64, u64, *mut u8) -> u64,
    table_set: extern "C" fn(*mut NativeCtx, u64, u64, *const u8) -> u64,
    global_get: extern "C" fn(*mut NativeCtx, u64, *mut u8) -> u64,
    global_set: extern "C" fn(*mut NativeCtx, u64, *const u8) -> u64,
    call_indirect: extern "C" fn(*mut NativeCtx, u64, u64, u64) -> u64,
    float_un: extern "C" fn(u64, u64) -> u64,
    float_bin: extern "C" fn(u64, u64, u64) -> u64,
    conv: extern "C" fn(u64, u64, *mut u8) -> u64,
    simd_op: extern "C" fn(*mut NativeCtx, u64, u64, *mut u8, *const u8, *const u8, u64, u64) -> u64,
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

#[derive(Clone)]
struct PendingImport {
    import_idx: usize,
    args: Vec<u64>,
    /// Byte offset from `wasm_stack` base to the return slot (`retc > 0`).
    ret_off: usize,
    retc: u64,
    /// `u64::MAX` when `_start` itself is an imported function.
    resume_pc_off: u64,
    /// `None` => call must be re-invoked (`Turn::Again`); `Some(v)` => resume with `v`.
    answer: Option<u32>,
}

struct RuntimeState {
    bundle_code_base: u64,
    bundle: *const BundleMetaView<'static>,
    meta: *const StampedModuleView<'static>,
    sh: *mut Shared,
    proc: *mut Process,
    wasm_stack_base: u64,
    linear_mem: Vec<u8>,
    globals: Vec<[u8; 16]>,
    tables: Vec<Vec<Option<u32>>>,
    dropped_data: Vec<bool>,
    last_stop: Option<Stop>,
    pending_import: Option<PendingImport>,
}

struct NativeInstance<'a> {
    ctx: &'a mut NativeCtx,
    rt: &'a mut RuntimeState,
}

impl Instance for NativeInstance<'_> {
    fn memory(&mut self) -> &mut [u8] {
        let meta = unsafe { &*self.rt.meta };
        if meta.has_memory_export {
            &mut self.rt.linear_mem
        } else {
            &mut []
        }
    }
    fn fuel(&mut self) -> i64 {
        self.ctx.fuel
    }
    fn set_fuel(&mut self, value: i64) {
        self.ctx.fuel = value;
    }
}

struct BundleSpawner {
    bundle_code_base: u64,
    bundle: *const BundleMetaView<'static>,
}

fn find_module<'a>(bundle: &'a BundleMetaView<'static>, sh: &Shared, exe: usize) -> Result<&'a StampedModuleView<'static>, Stop> {
    let of = &sh.executables[exe];
    let hash = resolve_exe_hash(bundle, &of.module);
    let max_mem = sh.program_memory(&of.limits);
    bundle
        .modules
        .iter()
        .find(|m| m.module_hash == hash && m.max_memory_bytes == max_mem)
        .ok_or_else(|| Stop::Unsupported(String::from("child module not in Mode B bundle")))
}

impl Spawner for BundleSpawner {
    fn spawn(&mut self, sh: &mut Shared, exe: usize, child: Process, caller: Option<usize>) -> Result<ProcessEnd, Stop> {
        let bundle = unsafe { &*self.bundle };
        let meta = find_module(bundle, sh, exe)?;
        let schedule = core::mem::take(&mut sh.schedule);
        let (result, mut owned) = run_native_job(self.bundle_code_base, bundle, core::mem::take(sh), meta, child, caller);
        owned.schedule = schedule;
        *sh = owned;
        result
    }
}

extern "C" fn abi_call_import(
    ctx_ptr: *mut NativeCtx,
    import_idx: u64,
    arg_ptr: *const u8,
    argc: u64,
    ret_ptr: *mut u8,
    retc: u64,
    resume_pc_off: u64,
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
    let sh = unsafe { &mut *rt.sh };
    let proc = unsafe { &mut *rt.proc };
    let mut sp = BundleSpawner { bundle_code_base: rt.bundle_code_base, bundle: rt.bundle };
    let mut inst = NativeInstance { ctx, rt };
    match call_import_with_sp1_ext(sh, proc, &mut sp, &mut inst, imp_mod, imp_name, &args) {
        Ok(v) => {
            if retc > 0 {
                unsafe { *(ret_ptr as *mut i64) = i64::from(v as i32) };
            }
            0
        }
        Err(Stop::Turn(how)) => {
            let answer = (*how == Turn::After).then_some(0);
            let ret_off = if retc > 0 {
                (ret_ptr as u64).wrapping_sub(inst.rt.wasm_stack_base) as usize
            } else {
                0
            };
            inst.ctx.resume_pc_off = resume_pc_off;
            inst.rt.pending_import = Some(PendingImport {
                import_idx: import_idx as usize,
                args,
                ret_off,
                retc,
                resume_pc_off,
                answer,
            });
            inst.rt.last_stop = Some(Stop::Turn(how));
            2
        }
        Err(stop) => {
            inst.ctx.resume_pc_off = resume_pc_off;
            inst.rt.last_stop = Some(stop);
            2
        }
    }
}

extern "C" fn abi_memory_grow(ctx_ptr: *mut NativeCtx, delta: u64) -> u64 {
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

extern "C" fn abi_memory_copy(ctx_ptr: *mut NativeCtx, dst: u64, src: u64, len: u64) -> u64 {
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

extern "C" fn abi_memory_fill(ctx_ptr: *mut NativeCtx, dst: u64, val: u64, len: u64) -> u64 {
    let rt = unsafe { &mut *(*ctx_ptr).rt };
    let (d, v, n) = (dst as u32 as usize, val as u8, len as u32 as usize);
    if d.checked_add(n).is_none_or(|e| e > rt.linear_mem.len()) {
        1
    } else {
        rt.linear_mem[d..d + n].fill(v);
        0
    }
}

extern "C" fn abi_memory_init(ctx_ptr: *mut NativeCtx, seg: u64, dst: u64, src: u64, len: u64) -> u64 {
    let rt = unsafe { &mut *(*ctx_ptr).rt };
    let meta = unsafe { &*rt.meta };
    let (seg, d, s, n) = (seg as usize, dst as u32 as usize, src as u32 as usize, len as u32 as usize);
    let data: &[u8] = if rt.dropped_data[seg] { &[] } else { &meta.data_segments[seg].bytes };
    if d.checked_add(n).is_none_or(|e| e > rt.linear_mem.len())
        || s.checked_add(n).is_none_or(|e| e > data.len())
    {
        1
    } else {
        rt.linear_mem[d..d + n].copy_from_slice(&data[s..s + n]);
        0
    }
}

extern "C" fn abi_data_drop(ctx_ptr: *mut NativeCtx, seg: u64) -> u64 {
    let rt = unsafe { &mut *(*ctx_ptr).rt };
    rt.dropped_data[seg as usize] = true;
    0
}

extern "C" fn abi_table_get(ctx_ptr: *mut NativeCtx, table: u64, idx: u64, dst_ptr: *mut u8) -> u64 {
    let rt = unsafe { &mut *(*ctx_ptr).rt };
    let Some(&val) = rt.tables[table as usize].get(idx as u32 as usize) else { return 1 };
    unsafe { *(dst_ptr as *mut i64) = val.map_or(-1i64, i64::from) };
    0
}

extern "C" fn abi_table_set(ctx_ptr: *mut NativeCtx, table: u64, idx: u64, val_ptr: *const u8) -> u64 {
    let rt = unsafe { &mut *(*ctx_ptr).rt };
    let raw = unsafe { *(val_ptr as *const i64) };
    let Some(slot) = rt.tables[table as usize].get_mut(idx as u32 as usize) else { return 1 };
    *slot = if raw < 0 { None } else { Some(raw as u32) };
    0
}

extern "C" fn abi_global_get(ctx_ptr: *mut NativeCtx, idx: u64, dst_ptr: *mut u8) -> u64 {
    let rt = unsafe { &mut *(*ctx_ptr).rt };
    unsafe { core::ptr::copy_nonoverlapping(rt.globals[idx as usize].as_ptr(), dst_ptr, 16) };
    0
}

extern "C" fn abi_global_set(ctx_ptr: *mut NativeCtx, idx: u64, src_ptr: *const u8) -> u64 {
    let rt = unsafe { &mut *(*ctx_ptr).rt };
    unsafe { core::ptr::copy_nonoverlapping(src_ptr, rt.globals[idx as usize].as_mut_ptr(), 16) };
    0
}

extern "C" fn abi_call_indirect(ctx_ptr: *mut NativeCtx, table: u64, idx: u64, type_idx: u64) -> u64 {
    let rt = unsafe { &mut *(*ctx_ptr).rt };
    let meta = unsafe { &*rt.meta };
    let Some(&Some(target_fn)) = rt.tables[table as usize].get(idx as u32 as usize) else { return u64::MAX };
    if meta.types[meta.func_type_indices[target_fn as usize] as usize] != meta.types[type_idx as usize] {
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
    ctx_ptr: *mut NativeCtx,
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
    let write_v128 = |p: *mut u8, v: &[u8; 16]| unsafe { core::ptr::copy_nonoverlapping(v.as_ptr(), p, 16) };
    match kind as u32 {
        1 => {
            let addr = read_u64(a_ptr) as u32;
            let len = simd::simd_mem_bytes(sub);
            let Some(start) = u64::from(addr).checked_add(c_or_off) else { return 1 };
            let Some(end) = start.checked_add(len as u64) else { return 1 };
            if end > rt.linear_mem.len() as u64 { return 1; }
            write_v128(dst_ptr, &simd::eval_simd_load(sub, &rt.linear_mem[start as usize..end as usize]));
            0
        }
        2 => {
            let addr = read_u64(a_ptr) as u32;
            let vec = read_v128(b_ptr);
            let len = simd::simd_mem_bytes(sub);
            let Some(start) = u64::from(addr).checked_add(c_or_off) else { return 1 };
            let Some(end) = start.checked_add(len as u64) else { return 1 };
            if end > rt.linear_mem.len() as u64 { return 1; }
            write_v128(dst_ptr, &simd::eval_simd_load_lane(sub, lane, vec, &rt.linear_mem[start as usize..end as usize]));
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
        6 => { write_v128(dst_ptr, &simd::eval_splat(sub, read_u64(a_ptr))); 0 }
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
        8 => { write_v128(dst_ptr, &simd::eval_replace_lane(sub, lane, read_v128(a_ptr), read_u64(b_ptr))); 0 }
        9 => { unsafe { *(dst_ptr as *mut i64) = i64::from(simd::eval_to_i32(sub, read_v128(a_ptr))) }; 0 }
        10 => { write_v128(dst_ptr, &simd::eval_shift(sub, read_v128(a_ptr), read_u64(b_ptr) as u32)); 0 }
        11 => { write_v128(dst_ptr, &simd::eval_unary(sub, read_v128(a_ptr))); 0 }
        12 => { write_v128(dst_ptr, &simd::eval_binary(sub, read_v128(a_ptr), read_v128(b_ptr))); 0 }
        13 => { write_v128(dst_ptr, &simd::eval_bitselect(read_v128(a_ptr), read_v128(b_ptr), read_v128(c_or_off as *const u8))); 0 }
        _ => 1,
    }
}

fn eval_const_bytes(c: &ConstExpr, globals: &[[u8; 16]]) -> [u8; 16] {
    let mut b = [0u8; 16];
    match c {
        ConstExpr::I32(v) => b[0..8].copy_from_slice(&i64::from(*v).to_le_bytes()),
        ConstExpr::I64(v) => b[0..8].copy_from_slice(&v.to_le_bytes()),
        ConstExpr::F32(bits) => b[0..8].copy_from_slice(&u64::from(*bits).to_le_bytes()),
        ConstExpr::F64(bits) => b[0..8].copy_from_slice(&bits.to_le_bytes()),
        ConstExpr::V128(v) => b = *v,
        ConstExpr::RefNull(_) => b[0..8].copy_from_slice(&(-1i64).to_le_bytes()),
        ConstExpr::RefFunc(i) => b[0..8].copy_from_slice(&u64::from(*i).to_le_bytes()),
        ConstExpr::GlobalGet(i) => b = globals[*i as usize],
    }
    b
}

/// The stacks of processes that have ended: the heap gives nothing back. A program reads nothing of one that it has not written.
static mut STACKS: Vec<Vec<u64>> = Vec::new();
fn take_stack(bytes: usize) -> Vec<u64> {
    let stacks = unsafe { &mut *core::ptr::addr_of_mut!(STACKS) };
    let words = bytes.div_ceil(8);
    match stacks.iter().position(|s| s.len() == words) {
        Some(i) => stacks.swap_remove(i),
        None => alloc_unwritten(words),
    }
}
impl Drop for NativeLive {
    fn drop(&mut self) {
        let stacks = unsafe { &mut *core::ptr::addr_of_mut!(STACKS) };
        stacks.push(core::mem::take(&mut self.wasm_stack));
        stacks.push(core::mem::take(&mut self.fp_stack));
    }
}

/// Complete live state of one native RV64IM coroutine process.
struct NativeLive {
    bundle_code_base: u64,
    bundle: *const BundleMetaView<'static>,
    meta: *const StampedModuleView<'static>,
    wasm_stack: Vec<u64>,
    fp_stack: Vec<u64>,
    rt: RuntimeState,
    ctx: NativeCtx,
    started: bool,
}

impl NativeLive {
    fn instantiate(
        bundle_code_base: u64,
        bundle: *const BundleMetaView<'static>,
        meta: *const StampedModuleView<'static>,
    ) -> Result<Self, Stop> {
        let meta_ref = unsafe { &*meta };
        if !meta_ref.segments_fit {
            return Err(Stop::Trapped);
        }
        let mut globals = Vec::with_capacity(meta_ref.globals.len());
        for g in &meta_ref.globals {
            globals.push(eval_const_bytes(&g.init, &globals));
        }
        let mut tables: Vec<Vec<Option<u32>>> =
            meta_ref.tables.iter().map(|t| vec![None; t.initial as usize]).collect();
        for elem in &meta_ref.elements {
            if let (Some(ti), Some(off_expr)) = (elem.table_idx, &elem.offset) {
                let off = u64::from_le_bytes(eval_const_bytes(off_expr, &globals)[0..8].try_into().unwrap()) as u32 as usize;
                let table = &mut tables[ti as usize];
                if off.checked_add(elem.items.len()).is_none_or(|end| end > table.len()) {
                    return Err(Stop::Trapped);
                }
                table[off..off + elem.items.len()].copy_from_slice(&elem.items);
            }
        }
        let mut linear_mem = match &meta_ref.memory {
            Some(m) => vec![0; m.initial_pages as usize * PAGE_SIZE],
            None => Vec::new(),
        };
        let mut dropped_data = vec![false; meta_ref.data_segments.len()];
        for (i, seg) in meta_ref.data_segments.iter().enumerate() {
            if let Some(off_expr) = &seg.offset {
                let off = u64::from_le_bytes(eval_const_bytes(off_expr, &globals)[0..8].try_into().unwrap()) as u32 as usize;
                if off.checked_add(seg.bytes.len()).is_none_or(|end| end > linear_mem.len()) {
                    return Err(Stop::Trapped);
                }
                linear_mem[off..off + seg.bytes.len()].copy_from_slice(&seg.bytes);
                dropped_data[i] = true;
            }
        }

        let mut wasm_stack = take_stack(meta_ref.stack_bytes as usize);
        let mut fp_stack = take_stack(FP_STACK_BYTES);
        let wasm_base = wasm_stack.as_mut_ptr() as u64;
        let fp_base = fp_stack.as_mut_ptr() as u64;

        let mem_base = linear_mem.as_mut_ptr() as u64;
        let mem_size = linear_mem.len() as u64;

        let rt = RuntimeState {
            bundle_code_base,
            bundle,
            meta,
            sh: core::ptr::null_mut(),
            proc: core::ptr::null_mut(),
            wasm_stack_base: wasm_base,
            linear_mem,
            globals,
            tables,
            dropped_data,
            last_stop: None,
            pending_import: None,
        };
        let ctx = NativeCtx {
            mem_base,
            mem_size,
            fuel: 0,
            depth: 0,
            sp_wasm: wasm_base,
            fp_stack: fp_base,
            resume_pc_off: 0,
            code_base: bundle_code_base + u64::from(meta_ref.code_rel_off),
            status: 0,
            trap_kind: 0,
            br_tables_base: meta_ref.br_table_offsets.as_ptr() as u64,
            globals_base: 0,
            rt: core::ptr::null_mut(),
        };
        Ok(Self {
            bundle_code_base,
            bundle,
            meta,
            wasm_stack,
            fp_stack,
            rt,
            ctx,
            started: false,
        })
    }

    fn memory_bytes(&self) -> u64 {
        let meta = unsafe { &*self.meta };
        if meta.has_memory_export {
            self.rt.linear_mem.len() as u64
        } else {
            0
        }
    }

    fn answer_pending(&mut self, value: u32, writes: &[(usize, &[u8])]) {
        for (from, bytes) in writes {
            self.rt.linear_mem[*from..*from + bytes.len()].copy_from_slice(bytes);
        }
        if let Some(p) = &mut self.rt.pending_import {
            p.answer = Some(value);
        }
    }

    /// `fork()` of the state itself, with nothing run again: the memory, the stack as far as it is in use
    /// (`sp_wasm + max_frame_slots * 16`), and the records of the calls, whose addresses are moved to the child's.
    fn fork_clone(&self) -> Self {
        let mut linear_mem: Vec<u8> = alloc_unwritten(self.rt.linear_mem.len());
        linear_mem.copy_from_slice(&self.rt.linear_mem);

        let parent_wasm_base = self.wasm_stack.as_ptr() as u64;
        let parent_fp_base = self.fp_stack.as_ptr() as u64;
        let meta = unsafe { &*self.meta };
        let frame_slack = (meta.max_frame_slots as usize).saturating_mul(SLOT_BYTES as usize);

        let used_wasm_bytes = (self.ctx.sp_wasm.wrapping_sub(parent_wasm_base) as usize)
            .saturating_add(frame_slack)
            .min(meta.stack_bytes as usize);
        let used_wasm_words = (used_wasm_bytes + 7) / 8;
        let mut wasm_stack = take_stack(meta.stack_bytes as usize);
        wasm_stack[..used_wasm_words].copy_from_slice(&self.wasm_stack[..used_wasm_words]);

        let used_fp_bytes = (self.ctx.fp_stack.wrapping_sub(parent_fp_base) as usize).min(FP_STACK_BYTES);
        let used_fp_words = (used_fp_bytes + 7) / 8;
        let mut fp_stack = take_stack(FP_STACK_BYTES);
        fp_stack[..used_fp_words].copy_from_slice(&self.fp_stack[..used_fp_words]);

        let child_wasm_base = wasm_stack.as_mut_ptr() as u64;
        let child_fp_base = fp_stack.as_mut_ptr() as u64;
        let wasm_delta = child_wasm_base.wrapping_sub(parent_wasm_base);
        let fp_delta = child_fp_base.wrapping_sub(parent_fp_base);

        // Relocate `saved_s11` (word 1) and `ret_dst_ptr` (word 2 when `ret_count > 0`) on `fp_stack`.
        let num_frames = used_fp_bytes / (CALL_FRAME_BYTES as usize);
        for f in 0..num_frames {
            fp_stack[f * 4 + 1] = fp_stack[f * 4 + 1].wrapping_add(wasm_delta);
            if fp_stack[f * 4 + 3] != 0 {
                fp_stack[f * 4 + 2] = fp_stack[f * 4 + 2].wrapping_add(wasm_delta);
            }
        }

        let mem_base = linear_mem.as_mut_ptr() as u64;
        let mem_size = linear_mem.len() as u64;
        let rt = RuntimeState {
            bundle_code_base: self.bundle_code_base,
            bundle: self.bundle,
            meta: self.meta,
            sh: core::ptr::null_mut(),
            proc: core::ptr::null_mut(),
            wasm_stack_base: child_wasm_base,
            linear_mem,
            globals: self.rt.globals.clone(),
            tables: self.rt.tables.clone(),
            dropped_data: self.rt.dropped_data.clone(),
            last_stop: None,
            pending_import: self.rt.pending_import.clone(),
        };
        let ctx = NativeCtx {
            mem_base,
            mem_size,
            fuel: self.ctx.fuel,
            depth: self.ctx.depth,
            sp_wasm: self.ctx.sp_wasm.wrapping_add(wasm_delta),
            fp_stack: self.ctx.fp_stack.wrapping_add(fp_delta),
            resume_pc_off: self.ctx.resume_pc_off,
            code_base: self.ctx.code_base,
            status: 0,
            trap_kind: 0,
            br_tables_base: self.ctx.br_tables_base,
            globals_base: 0,
            rt: core::ptr::null_mut(),
        };
        Self {
            bundle_code_base: self.bundle_code_base,
            bundle: self.bundle,
            meta: self.meta,
            wasm_stack,
            fp_stack,
            rt,
            ctx,
            started: self.started,
        }
    }

    fn step(&mut self, sh: &mut Shared, proc: &mut Process) -> Result<Option<Turn>, End> {
        let meta = unsafe { &*self.meta };
        self.rt.sh = sh as *mut Shared;
        self.rt.proc = proc as *mut Process;
        self.rt.wasm_stack_base = self.wasm_stack.as_ptr() as u64;
        self.ctx.mem_base = self.rt.linear_mem.as_mut_ptr() as u64;
        self.ctx.mem_size = self.rt.linear_mem.len() as u64;
        self.ctx.br_tables_base = meta.br_table_offsets.as_ptr() as u64;
        self.ctx.globals_base = self.rt.globals.as_mut_ptr() as u64;
        self.ctx.rt = &mut self.rt as *mut RuntimeState;

        let resume_off = if !self.started {
            self.started = true;
            let Some(start_fn) = meta.start_func else {
                return Err(End::Rejected);
            };
            let num_imports = meta.imports.len() as u32;
            if start_fn < num_imports {
                let sig = &meta.types[meta.func_type_indices[start_fn as usize] as usize];
                let args = vec![0u64; sig.params.len()];
                let (imp_mod, imp_name, _) = &meta.imports[start_fn as usize];
                let mut sp = BundleSpawner { bundle_code_base: self.bundle_code_base, bundle: self.bundle };
                let mut inst = NativeInstance { ctx: &mut self.ctx, rt: &mut self.rt };
                return match call_import_with_sp1_ext(sh, proc, &mut sp, &mut inst, imp_mod, imp_name, &args) {
                    Ok(_) => Err(End::Returned),
                    Err(Stop::Turn(how)) => {
                        let answer = (*how == Turn::After).then_some(0);
                        self.rt.pending_import = Some(PendingImport {
                            import_idx: start_fn as usize,
                            args,
                            ret_off: 0,
                            retc: 0,
                            resume_pc_off: u64::MAX,
                            answer,
                        });
                        Ok(Some(*how))
                    }
                    Err(stop) => Err(End::Stopped(stop)),
                };
            }
            // A host passes nothing, which is 0 for the one kind of parameter that gets this far
            let params = meta.types[meta.func_type_indices[start_fn as usize] as usize].params.len();
            self.wasm_stack[..params * (SLOT_BYTES as usize / 8)].fill(0);
            // Push root frame onto `fp_stack`.
            self.fp_stack[0] = u64::from(meta.root_return_off);
            self.fp_stack[1] = self.wasm_stack.as_mut_ptr() as u64;
            self.fp_stack[2] = 0;
            self.fp_stack[3] = 0;
            self.ctx.fp_stack = (self.fp_stack.as_mut_ptr() as u64) + CALL_FRAME_BYTES as u64;
            u64::from(meta.func_offsets[(start_fn - num_imports) as usize])
        } else if let Some(pending) = self.rt.pending_import.take() {
            let value = match pending.answer {
                Some(v) => v,
                None => {
                    let (imp_mod, imp_name, _) = &meta.imports[pending.import_idx];
                    let mut sp = BundleSpawner { bundle_code_base: self.bundle_code_base, bundle: self.bundle };
                    let mut inst = NativeInstance { ctx: &mut self.ctx, rt: &mut self.rt };
                    match call_import_with_sp1_ext(sh, proc, &mut sp, &mut inst, imp_mod, imp_name, &pending.args) {
                        Ok(v) => v,
                        Err(Stop::Turn(how)) => {
                            let answer = (*how == Turn::After).then_some(0);
                            self.rt.pending_import = Some(PendingImport { answer, ..pending });
                            return Ok(Some(*how));
                        }
                        Err(stop) => return Err(End::Stopped(stop)),
                    }
                }
            };
            if pending.retc > 0 {
                let dst = (self.rt.wasm_stack_base + pending.ret_off as u64) as *mut i64;
                unsafe { *dst = i64::from(value as i32) };
            }
            if pending.resume_pc_off == u64::MAX {
                return Err(End::Returned);
            }
            pending.resume_pc_off
        } else {
            return Err(End::Returned);
        };

        let mod_code_base = self.bundle_code_base + u64::from(meta.code_rel_off);
        let enter_addr = mod_code_base + u64::from(meta.entry_trampoline_off);
        let enter: extern "C" fn(*const HostAbiTable, *mut NativeCtx, u64) -> u64 =
            unsafe { core::mem::transmute(enter_addr as usize) };
        let status = enter(&HOST_ABI, &mut self.ctx, resume_off);
        match status {
            1 => Err(End::Returned),
            2 => match self.rt.last_stop.take() {
                Some(Stop::Turn(how)) => Ok(Some(*how)),
                Some(stop) => Err(End::Stopped(stop)),
                None => Err(End::Returned),
            },
            3 => Err(End::Trap { depth: self.ctx.depth, grow_refused: false }),
            _ => Err(End::Trap { depth: self.ctx.depth, grow_refused: false }),
        }
    }
}

fn errno(refused: Refused) -> u32 {
    match refused {
        Refused::Again => ERRNO_AGAIN,
        Refused::NoMemory => ERRNO_NOMEM,
    }
}

struct NativeJobProcess {
    meta: *const StampedModuleView<'static>,
    budget: Option<usize>,
    process: Process,
    live: Option<NativeLive>,
}

struct NativeJob {
    bundle_code_base: u64,
    bundle: *const BundleMetaView<'static>,
    sh: Shared,
    procs: BTreeMap<u32, NativeJobProcess>,
    caller: Option<usize>,
}

fn run_native_job(
    bundle_code_base: u64,
    bundle: *const BundleMetaView<'static>,
    mut sh: Shared,
    root_meta: *const StampedModuleView<'static>,
    first: Process,
    caller: Option<usize>,
) -> (Result<ProcessEnd, Stop>, Shared) {
    sh.schedule = ProcessSchedule::default();
    let first = NativeJobProcess { meta: root_meta, budget: sh.budget, process: first, live: None };
    let mut job = NativeJob {
        bundle_code_base,
        bundle,
        sh,
        procs: BTreeMap::from([(1, first)]),
        caller,
    };
    let ended = loop {
        match job.sh.next() {
            Pick::Done(end) => break Ok(end),
            Pick::Deadlock => break Err(Stop::Deadlock),
            Pick::Run(pid, _) => {
                if let Err(stop) = job.turn(pid) {
                    break Err(stop);
                }
            }
        }
    };
    (ended, job.sh)
}

impl NativeJob {
    fn finish(&mut self, pid: u32, proc: Option<NativeJobProcess>, end: ProcessEnd) {
        let parent = self.sh.schedule.parent_of(pid);
        self.sh.schedule.end(pid, end);
        if let Some(p) = parent {
            self.sh.queue_signal(p as i32, 17); // SIGCHLD
        }
        if let Some(mut jp) = proc {
            self.sh.close_handles(jp.process.table_mut());
        }
        self.sh.drop_maps(pid as i32);
        self.sh.drop_signals(pid as i32);
    }

    fn drain_killed(&mut self) {
        let killed = core::mem::take(&mut self.sh.killed_pids);
        for kpid in killed {
            if let Some(mut jp) = self.procs.remove(&kpid) {
                self.sh.close_handles(jp.process.table_mut());
            }
            self.sh.drop_maps(kpid as i32);
            self.sh.drop_signals(kpid as i32);
        }
    }

    fn flush_shares(&mut self, pid: u32, live: &mut NativeLive, ends: bool) -> Result<bool, Stop> {
        if !self.sh.schedule.live(pid) || (!ends && self.sh.schedule.living_count() == 1) {
            return Ok(false);
        }
        let mut inst = NativeInstance { ctx: &mut live.ctx, rt: &mut live.rt };
        let rc = self.sh.give_shared(pid as i32, &mut inst, None)?;
        Ok(rc != 0)
    }

    fn measure(&mut self, pid: u32, bytes: u64) -> bool {
        let mut youngest = self.sh.schedule.holds(pid, bytes);
        while let Some(victim) = youngest {
            let proc = self.procs.remove(&victim);
            self.finish(victim, proc, ProcessEnd { exit_code: 0, signal: Some(SIGKILL) });
            youngest = self.sh.schedule.over();
        }
        self.sh.schedule.live(pid)
    }

    fn turn(&mut self, pid: u32) -> Result<(), Stop> {
        let mut proc = self.procs.remove(&pid).expect("a process that runs");
        self.sh.run_for(proc.budget);
        let from = self.sh.remaining();
        let result = self.run(pid, &mut proc);
        self.drain_killed();
        if self.sh.schedule.crowded() && from - self.sh.remaining() >= PROCESS_TURN_FUEL {
            return Err(Stop::Unsupported(alloc::string::String::from("a long turn of a process that others wait for")));
        }
        let ended = match result {
            Ok(None) => {
                if self.sh.schedule.live(pid) {
                    self.procs.insert(pid, proc);
                } else {
                    self.sh.close_handles(proc.process.table_mut());
                }
                return Ok(());
            }
            Ok(Some(end)) => end,
            Err(Stop::FuelLimit) => return self.spent(pid, proc),
            Err(stop) => return Err(stop),
        };
        self.finish(pid, Some(proc), ended);
        Ok(())
    }

    fn spent(&mut self, pid: u32, proc: NativeJobProcess) -> Result<(), Stop> {
        self.sh.run_for(proc.budget);
        let out = self.sh.used_up(proc.budget).filter(|&out| !self.sh.budgets(self.caller).any(|b| b == out)).ok_or(Stop::FuelLimit)?;
        self.procs.insert(pid, proc);
        let users: Vec<u32> = self.procs.iter().filter(|(_, p)| self.sh.budgets(p.budget).any(|b| b == out)).map(|(&pid, _)| pid).collect();
        for pid in users.into_iter().rev() {
            let proc = self.procs.remove(&pid);
            self.finish(pid, proc, ProcessEnd { exit_code: 0, signal: Some(SIGXCPU) });
        }
        Ok(())
    }

    fn run(&mut self, pid: u32, proc: &mut NativeJobProcess) -> Result<Option<ProcessEnd>, Stop> {
        const SIGBUS: i32 = 7;
        if proc.live.is_none() {
            proc.live = Some(NativeLive::instantiate(self.bundle_code_base, self.bundle, proc.meta)?);
        }
        let bytes = proc.live.as_ref().map_or(0, NativeLive::memory_bytes);
        if !self.measure(pid, bytes) {
            return Ok(None);
        }
        let live = proc.live.as_mut().expect("live");
        {
            let mut inst = NativeInstance { ctx: &mut live.ctx, rt: &mut live.rt };
            self.sh.sync_to(&mut inst);
            self.sh.take_shared(pid as i32, &mut inst)?;
        }
        let ran = loop {
            let ran = live.step(&mut self.sh, &mut proc.process);
            self.drain_killed();
            if !matches!(ran, Ok(Some(Turn::Killed))) {
                break ran;
            }
            live.answer_pending(0, &[]);
        };
        let how = match ran {
            Ok(Some(how)) => how,
            Ok(None) => return Ok(None),
            Err(end) => {
                let is_child = self.sh.posix_processes && (proc.process.depth() > 0 || pid > 1);
                let ended = {
                    let mut inst = NativeInstance { ctx: &mut live.ctx, rt: &mut live.rt };
                    match classify(&mut self.sh, &mut inst, end) {
                        Ok(code) => ProcessEnd { exit_code: code, signal: None },
                        Err(Stop::StackExhausted) if is_child => ProcessEnd { exit_code: 0, signal: Some(11) }, // SIGSEGV
                        Err(Stop::Trapped) if is_child => ProcessEnd { exit_code: 0, signal: Some(4) }, // SIGILL
                        Err(stop) => return Err(stop),
                    }
                };
                if self.flush_shares(pid, live, true)? {
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                }
                return Ok(Some(ended));
            }
        };
        let meta = unsafe { &*proc.meta };
        // Taking its place or killing itself ends the program, so one that cannot stop may
        if meta.whole && !matches!(how, Turn::Exec { .. } | Turn::KillSelf(_)) {
            let call = match how {
                Turn::Again | Turn::After | Turn::Ended | Turn::Exec { .. } | Turn::KillSelf(_) | Turn::Killed => "wait",
                Turn::Start { .. } => "posix_spawn",
                Turn::Fork { .. } => "fork",
            };
            return Err(Stop::Unsupported(alloc::format!("{call} of a program that cannot stop")));
        }
        match how {
            // No program starts threads on this engine (`Instance::has_threads`)
            Turn::Again | Turn::After | Turn::Ended | Turn::Killed => {
                self.measure(pid, live.memory_bytes());
                if self.flush_shares(pid, live, false)? {
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                }
            }
            Turn::KillSelf(sig) => {
                if self.flush_shares(pid, live, true)? {
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                }
                return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(sig) }));
            }
            Turn::Start { exe, launch, mut table, max_fuel, group, pid_out } => {
                let bundle = unsafe { &*self.bundle };
                let child_meta = find_module(bundle, &self.sh, exe);
                let child_meta = self.sh.started(child_meta, |m| m.segments_fit && m.start_func.is_some())? as *const StampedModuleView<'static>;
                let ends = self.sh.pipe_ends(&table);
                match self.sh.schedule.start(pid, Some(&ends)) {
                    Err(refused) => {
                        self.sh.close_handles(&mut table);
                        live.answer_pending(errno(refused), &[]);
                    }
                    Ok(child) => {
                        if let Some(group) = group {
                            self.sh.schedule.starts_in(child, group);
                        }
                        self.sh.belongs_to(&mut table, child as i32);
                        let limits = self.sh.executables[exe].limits.max_fuel;
                        let budget = self.sh.within(proc.budget, limits.into_iter().chain(max_fuel).min());
                        let (sink, depth) = (proc.process.sink, proc.process.depth());
                        self.procs.insert(child, NativeJobProcess {
                            meta: child_meta,
                            budget,
                            process: Process::build(launch, table, sink, depth),
                            live: None,
                        });
                        live.answer_pending(0, &[(pid_out as usize, &child.to_le_bytes())]);
                    }
                }
                self.measure(pid, live.memory_bytes());
                if self.flush_shares(pid, live, false)? {
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                }
            }
            Turn::Exec { exe, launch, mut table, max_fuel } => {
                let bundle = unsafe { &*self.bundle };
                let meta = find_module(bundle, &self.sh, exe);
                let meta = self.sh.started(meta, |m| m.segments_fit && m.start_func.is_some())? as *const StampedModuleView<'static>;
                if self.flush_shares(pid, live, true)? {
                    self.sh.close_handles(&mut table);
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                }
                self.sh.schedule.holds(pid, 0);
                self.sh.drop_maps(pid as i32);
                self.sh.exec_signals(pid as i32);
                // The new ends first: a pipe that only this process holds stays
                for end in self.sh.pipe_ends(&table) {
                    self.sh.schedule.open(pid, end);
                }
                table.pid = pid as i32;
                let limits = self.sh.executables[exe].limits.max_fuel;
                let budget = self.sh.within(proc.budget, limits.into_iter().chain(max_fuel).min());
                let (sink, depth) = (proc.process.sink, proc.process.depth());
                let new = NativeJobProcess { meta, budget, process: Process::build(launch, table, sink, depth), live: None };
                let mut was = core::mem::replace(proc, new).process;
                self.sh.close_handles(was.table_mut());
                proc.process.keep(&was);
            }
            Turn::Fork { pid_out } => {
                if self.measure(pid, live.memory_bytes()) {
                    let memory = live.memory_bytes();
                    let pages = live.rt.linear_mem.chunks(COPY_PAGE).filter(|page| page.iter().any(|&b| b != 0)).count();
                    if self.sh.posix_processes {
                        self.sh.charge_work(1_000_000)?;
                    }
                    self.sh.charge_work((pages * COPY_PAGE) as u64 + memory / 64)?;
                    match self.sh.schedule.start(pid, None) {
                        Err(refused) => {
                            live.answer_pending(errno(refused), &[]);
                        }
                        Ok(child) => {
                            let mut child_live = live.fork_clone();
                            child_live.answer_pending(0, &[(pid_out as usize, &[0u8; 4])]);
                            let child_process = proc.process.fork_clone(&mut self.sh, child as i32);
                            self.sh.fork_maps(pid as i32, child as i32);
                            self.sh.fork_signals(pid as i32, child as i32);
                            self.procs.insert(child, NativeJobProcess {
                                meta: proc.meta,
                                budget: proc.budget,
                                process: child_process,
                                live: Some(child_live),
                            });
                            live.answer_pending(0, &[(pid_out as usize, &child.to_le_bytes())]);
                        }
                    }
                    if self.flush_shares(pid, live, false)? {
                        return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                    }
                }
            }
        }
        Ok(None)
    }
}

#[no_mangle]
pub extern "C" fn rust_main() -> ! {
    let code_vaddr = unsafe { core::ptr::read_volatile(&BUNDLE_HEADER[0]) };
    let meta_vaddr = unsafe { core::ptr::read_volatile(&BUNDLE_HEADER[1]) };
    let meta_len = unsafe { core::ptr::read_volatile(&BUNDLE_HEADER[2]) } as usize;
    assert!((0x7800_0000..0x8000_0000).contains(&code_vaddr), "UNSTAMPED_BASE_ELF");
    let meta_slice: &'static [u8] = unsafe { core::slice::from_raw_parts(meta_vaddr as *const u8, meta_len) };
    let bundle = BundleMetaView::decode(meta_slice).expect("BUNDLE_META_INVALID");

    let (witness_words, witness_len) = read_witness_words();
    let input = unsafe { core::slice::from_raw_parts(witness_words.as_ptr() as *const u8, witness_len) };
    let (inv, module, rest) = Invocation::decode_first(input).expect("WASI_PROCESS_INPUT_INVALID");
    // An SP1 proof does not hide, and whatever proofs its run takes the run names itself: the journal is the name alone
    assert!(inv.salt == [0; 32] && inv.by == [0; 32], "SP1_PROOFS_DO_NOT_HIDE");
    assert!(rest.is_empty(), "WASI_PROCESS_INPUT_INVALID");
    assert!(module.is_empty(), "SP1 Mode B bundle carries its compiled module(s)");
    let root_meta = &bundle.modules[0];
    assert_eq!(inv.program_memory(), root_meta.max_memory_bytes, "SP1_BUNDLE_PROGRAM_MEMORY_MISMATCH");

    // The children's programs stand here by the hash that the key binds in `BundleMeta`, so that they needn't be hashed again
    let (header, mut sh, launch, stdin) = setup_by(inv, &|module| resolve_exe_hash(&bundle, module)).expect("WASI_PROCESS_INPUT_INVALID");
    let root = root_process(&mut sh, launch, stdin);
    let sink = root.sink;
    let (result, mut sh) = run_native_job(code_vaddr, &bundle, sh, root_meta, root, None);
    let res = result.and_then(|end| match end.signal {
        None => Ok(end.exit_code),
        Some(sig) if sig == SIGXCPU => Err(Stop::FuelLimit),
        Some(sig) => {
            sh.root_signal = Some(sig);
            Ok(128 + sig)
        }
    });
    let id = ModuleIdentity { module: root_meta.module_hash };
    let finished = conclude(&header, &id, &mut sh, Some(sink), res).unwrap_or_else(|stop| {
        say(&alloc::format!("{stop:?}"));
        syscall_halt(2)
    });
    commit_journal_and_halt(&finished.journal)
}
