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
mod fflate_deflate;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use chronolog_wasi_proof_core::cas::{blob_dag_hash, cas_node_hash, cas_ref, domain_hasher, hex};
use chronolog_wasi_proof_core::host::{
    Executable, Instance, Launch, Limits, Process, Shared, Spawner, Stop, Turn, HOST_BYTES_PER_FUEL,
    HOST_CALL_FUEL, SIGXCPU,
};
use chronolog_wasi_proof_core::json::{js_cmp, parse as parse_json, Json};
use chronolog_wasi_proof_core::meter::WASM_MAX_CALL_DEPTH;
use chronolog_wasi_proof_core::schedule::{Pick, ProcessEnd, ProcessSchedule, Refused, PROCESS_TURN_FUEL};
use chronolog_wasi_proof_core::statement::{Header, Invocation, ModuleIdentity, IO_PROFILE};
use chronolog_wasi_proof_core::{classify, conclude, root_process, End};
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
/// Matches `MAX_COMPRESS_BYTES` in `packages/materializer/src/wasi-proc-v3.ts`.
const MAX_COMPRESS_BYTES: usize = 16 * 1024 * 1024;
/// Maximum single CAS chunk payload for `chronolog_proc.cas_put` inside `wasi-sp1-base`.
const DEFAULT_CAS_MAX_CHUNK_BYTES: usize = 1024 * 1024;
/// Optional `SP1X` witness trailer magic carrying admitted CAS nodes for `cas_get` / `cas_put`.
const SP1X_MAGIC: &[u8; 4] = b"SP1X";
/// Matches `MAX_RECEIPT_BYTES` in `proofs/wasi/sp1/verifier/src/lib.rs`.
const MAX_SP1_RECEIPT_BYTES: usize = 2 * 1024 * 1024;
const RUN_JOURNAL_PREFIX: &[u8] = b"{\"format\":\"chronolog-wasi-process-run/v3\",";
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
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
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

fn allowed_sp1_journal(journal: &[u8]) -> bool {
    journal.starts_with(RUN_JOURNAL_PREFIX)
        || journal.starts_with(BATCH_JOURNAL_PREFIX)
        || journal.starts_with(QUANTUM_STEP_PREFIX)
        || (journal.starts_with(b"{\"baseHost\":\"sha256:") && contains_subslice(journal, COMPILE_FORMAT_MARKER))
        || (journal.starts_with(b"{\"endCheckpointRoot\":\"") && contains_subslice(journal, CHAIN_FORMAT_MARKER))
}

fn adler32(bytes: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for chunk in bytes.chunks(5552) {
        for &b in chunk {
            s1 += b as u32;
            s2 += s1;
        }
        s1 %= MOD;
        s2 %= MOD;
    }
    (s2 << 16) | s1
}

/// Strictly validate a `CGZ1 || u32_le(declared_len) || rfc1951_deflate || u32_le(adler32)`
/// container in guest memory so corrupted, truncated, or bad-Adler receipts genuinely prove
/// `zk_verify(...) == 0` without invoking `SYS_VERIFY_SP1_PROOF`, matching JS `wasi-proc-v3.ts`.
fn validate_cgz1_container(receipt: &[u8]) -> bool {
    if receipt.len() <= 12 || &receipt[..4] != b"CGZ1" {
        return false;
    }
    let declared_len = u32::from_le_bytes(receipt[4..8].try_into().unwrap()) as usize;
    if !(4..=MAX_SP1_RECEIPT_BYTES).contains(&declared_len) {
        return false;
    }
    let expected_adler = u32::from_le_bytes(receipt[receipt.len() - 4..].try_into().unwrap());
    let payload = &receipt[8..receipt.len() - 4];
    let mut out = alloc_fresh_zeroed(declared_len);
    let mut decomp = miniz_oxide::inflate::core::DecompressorOxide::new();
    let (status, consumed, written) = miniz_oxide::inflate::core::decompress(
        &mut decomp,
        payload,
        &mut out,
        0,
        miniz_oxide::inflate::core::inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
    );
    status == miniz_oxide::inflate::TINFLStatus::Done
        && consumed == payload.len()
        && written == declared_len
        && out[..4] == [1, 0, 0, 0]
        && adler32(&out) == expected_adler
}

/// Run-wide admitted CAS state populated from the optional `SP1X` witness trailer and extended
/// deterministically by `chronolog_proc.cas_get` (transitive link admission) and `cas_put`.
#[derive(Default)]
struct Sp1CasState {
    admitted_cas: BTreeMap<[u8; 32], (Vec<u8>, Vec<[u8; 32]>)>,
    admitted_set: BTreeSet<[u8; 32]>,
}

/// Parse an exact 64-char lowercase ASCII hex digest (`HEX64_RE = /^[0-9a-f]{64}$/u`).
fn parse_hex64(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let hex_nibble = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(b[i * 2])?;
        let lo = hex_nibble(b[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

/// Parse either a 64-hex string or a `cas:sha256-<64-hex>` reference (`tryParseCasRef(raw) ?? raw`).
fn parse_cas_ref_or_hex64(s: &str) -> Option<[u8; 32]> {
    let body = s.strip_prefix("cas:sha256-").unwrap_or(s);
    parse_hex64(body)
}

/// Compute the exact byte length of the leading `CWPI3` invocation framing so an optional `SP1X`
/// trailer can be split cleanly before calling `Invocation::decode` (which rejects trailing bytes).
fn cwpi3_prefix_len(bytes: &[u8]) -> Option<usize> {
    struct Skip<'a> {
        b: &'a [u8],
        p: usize,
    }
    impl<'a> Skip<'a> {
        fn take(&mut self, n: usize) -> Option<&'a [u8]> {
            let end = self.p.checked_add(n)?;
            let out = self.b.get(self.p..end)?;
            self.p = end;
            Some(out)
        }
        fn u32(&mut self) -> Option<u32> {
            Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
        }
        fn flag(&mut self) -> Option<bool> {
            match self.take(1)?[0] {
                0 => Some(false),
                1 => Some(true),
                _ => None,
            }
        }
        fn skip_bytes(&mut self) -> Option<()> {
            let n = self.u32()? as usize;
            self.take(n)?;
            Some(())
        }
        fn skip_strs(&mut self) -> Option<()> {
            for _ in 0..self.u32()? {
                self.skip_bytes()?;
            }
            Some(())
        }
        fn skip_pairs(&mut self) -> Option<()> {
            for _ in 0..self.u32()? {
                self.skip_bytes()?;
                self.skip_bytes()?;
            }
            Some(())
        }
        fn skip_opt_int(&mut self) -> Option<()> {
            if self.flag()? {
                self.take(8)?;
            }
            Some(())
        }
        fn skip_opt_str(&mut self) -> Option<()> {
            if self.flag()? {
                self.skip_bytes()?;
            }
            Some(())
        }
        fn skip_limits(&mut self) -> Option<()> {
            self.skip_opt_int()?;
            self.skip_opt_int()?;
            Some(())
        }
    }

    let mut r = Skip { b: bytes, p: 0 };
    if r.take(5)? != b"CWPI3" {
        return None;
    }
    r.skip_bytes()?; // module
    r.skip_strs()?; // args
    r.skip_pairs()?; // env
    r.skip_bytes()?; // cwd
    r.skip_bytes()?; // stdin
    r.take(8)?; // time_ms
    r.skip_bytes()?; // intent_id
    r.take(8)?; // max_fuel
    r.take(8)?; // max_memory_bytes
    r.take(32)?; // salt
    r.flag()?; // package_inodes
    r.flag()?; // queries_log
    r.skip_pairs()?; // packages
    for _ in 0..r.u32()? {
        r.skip_bytes()?; // package
        r.skip_bytes()?; // bin
        r.skip_bytes()?; // module
        r.skip_pairs()?; // env
        r.skip_limits()?; // limits
    }
    r.skip_limits()?; // program_limits
    r.skip_strs()?; // writes
    r.flag()?; // drive.mounted
    for _ in 0..r.u32()? {
        r.skip_bytes()?; // path
        if r.flag()? {
            r.skip_bytes()?; // kind
            for _ in 0..4 {
                r.skip_opt_int()?; // ino, version, mode, size
            }
            r.skip_opt_str()?; // page_root
            r.skip_opt_int()?; // page_size
            r.skip_opt_str()?; // target
            r.skip_opt_int()?; // updated_at_ms
        }
    }
    for _ in 0..r.u32()? {
        r.skip_bytes()?; // dir
        r.skip_strs()?; // names
    }
    for _ in 0..r.u32()? {
        r.skip_bytes()?; // node.bytes
        let links = r.u32()? as usize;
        r.take(links.checked_mul(32)?)?;
    }
    for _ in 0..r.u32()? {
        r.skip_bytes()?; // key
        r.skip_bytes()?; // answer json
    }
    for _ in 0..r.u32()? {
        r.skip_bytes()?; // key
        r.take(1)?; // kind
        for _ in 0..r.u32()? {
            r.skip_bytes()?; // user
            r.take(8)?; // uid
        }
    }
    if r.p < bytes.len() && bytes[r.p..].get(..4) != Some(SP1X_MAGIC.as_slice()) {
        if r.flag()? {
            r.skip_bytes()?; // processes
        }
    }
    Some(r.p)
}

/// Decode and cryptographically verify an `SP1X` witness trailer carrying admitted CAS nodes:
/// `b"SP1X" || count: u32 LE || (hash: [u8; 32] || bytes_len: u32 LE || bytes || links_count: u32 LE || links: [[u8; 32]; links_count])*`.
/// Halts immediately if the trailer is malformed or any node fails `cas_node_hash(&bytes, &links) == hash`.
fn parse_sp1x_trailer(trailer: &[u8]) -> Sp1CasState {
    assert!(trailer.len() >= 8 && &trailer[..4] == SP1X_MAGIC, "SP1X_BAD_MAGIC");
    let mut pos = 4usize;
    let take = |pos: &mut usize, n: usize| -> &[u8] {
        let end = pos.checked_add(n).expect("SP1X_OVERFLOW");
        assert!(end <= trailer.len(), "SP1X_TRUNCATED");
        let slice = &trailer[*pos..end];
        *pos = end;
        slice
    };
    let count = u32::from_le_bytes(take(&mut pos, 4).try_into().unwrap()) as usize;
    let mut state = Sp1CasState::default();
    for _ in 0..count {
        let hash: [u8; 32] = take(&mut pos, 32).try_into().unwrap();
        let bytes_len = u32::from_le_bytes(take(&mut pos, 4).try_into().unwrap()) as usize;
        let bytes = take(&mut pos, bytes_len).to_vec();
        let links_count = u32::from_le_bytes(take(&mut pos, 4).try_into().unwrap()) as usize;
        let mut links = Vec::with_capacity(links_count);
        for _ in 0..links_count {
            let link: [u8; 32] = take(&mut pos, 32).try_into().unwrap();
            links.push(link);
        }
        assert_eq!(cas_node_hash(&bytes, &links), hash, "SP1X_CAS_NODE_HASH_MISMATCH");
        state.admitted_set.insert(hash);
        state.admitted_cas.insert(hash, (bytes, links));
    }
    assert_eq!(pos, trailer.len(), "SP1X_TRAILING_BYTES");
    state
}

/// SP1-native host extensions layered cleanly over `chronolog_wasi_proof_core`:
/// - `chronolog_proc.zk_verify`: recursive SP1 `CGZ1` receipt verification via `VERIFY_SP1_PROOF`
///   (`0x1B`) + KoalaBear Poseidon2 `COMMIT_DEFERRED` (`0x1A`), with bit-exact `wasi-proc-v3.ts`
///   fuel accounting (`chargeHost(rl + jl)` + `ZK_VERIFY_FUEL`).
/// - `chronolog_proc.deflate_raw`: bit-exact `fflate` level-6 raw DEFLATE (`fflate_deflate.rs`).
/// - `chronolog_proc.inflate_raw`: deterministic RFC 1951 raw inflate via `miniz_oxide`.
/// - `chronolog_proc.cas_get` & `chronolog_proc.cas_put`: verified content-addressed CAS reads/writes
///   backed by the optional `SP1X` witness trailer with bit-exact `wasi-proc-v3.ts` admission and fuel.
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
                if !is_sp1 {
                    return Err(Stop::Unsupported(String::from(
                        "chronolog_proc.zk_verify (non-SP1 receipt inside SP1 guest)",
                    )));
                }
                if ip == 0 {
                    return Ok((-2i32) as u32);
                }
                let vk_bytes: [u8; 32] = inst.memory()[ip..ip + 32].try_into().unwrap();
                charge_host_units(sh, inst, host_bytes_units((rl + jl) as u64))?;
                charge_host_units(sh, inst, ZK_VERIFY_FUEL)?;
                if vk_bytes == [0u8; 32] {
                    return Ok(0);
                }
                let mut vk_limbs = [0u32; 8];
                for j in 0..8 {
                    let limb = u32::from_le_bytes(vk_bytes[j * 4..(j + 1) * 4].try_into().unwrap());
                    if limb >= poseidon2::KOALABEAR_P {
                        return Ok(0);
                    }
                    vk_limbs[j] = limb;
                }
                let pv_bytes: [u8; 32] = {
                    let mem = inst.memory();
                    let journal = &mem[jp..jp + jl];
                    let receipt = &mem[rp..rp + rl];
                    if !allowed_sp1_journal(journal) || !validate_cgz1_container(receipt) {
                        return Ok(0);
                    }
                    Sha256::digest(journal).into()
                };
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
                return Ok(1);
            }
            "inflate_raw" => {
                let ptr = args.first().copied().unwrap_or(0) as u32 as usize;
                let len = args.get(1).copied().unwrap_or(0) as u32 as usize;
                let out_ptr = args.get(2).copied().unwrap_or(0) as u32 as usize;
                let out_cap = args.get(3).copied().unwrap_or(0) as u32 as usize;
                let mem_len = inst.memory().len();
                if ptr.checked_add(len).is_none_or(|e| e > mem_len) {
                    return Ok((-2i32) as u32);
                }
                if len > MAX_COMPRESS_BYTES {
                    return Ok((-1i32) as u32);
                }
                let data = inst.memory()[ptr..ptr + len].to_vec();
                charge_host_units(sh, inst, host_bytes_units(len as u64))?;
                let Ok(plain) = miniz_oxide::inflate::decompress_to_vec_with_limit(&data, MAX_COMPRESS_BYTES) else {
                    return Ok((-1i32) as u32);
                };
                let copy_len = plain.len().min(out_cap);
                if out_ptr.checked_add(copy_len).is_none_or(|e| e > inst.memory().len()) {
                    return Ok((-2i32) as u32);
                }
                if copy_len > 0 {
                    inst.memory()[out_ptr..out_ptr + copy_len].copy_from_slice(&plain[..copy_len]);
                }
                let plain_len = plain.len() as u32;
                inst.rt.inflate_last_out = Some(plain);
                return Ok(plain_len);
            }
            "cas_get" => {
                let hash_ptr = args.first().copied().unwrap_or(0) as u32 as usize;
                let hash_len = args.get(1).copied().unwrap_or(0) as u32 as usize;
                let out_ptr = args.get(2).copied().unwrap_or(0) as u32 as usize;
                let out_cap = args.get(3).copied().unwrap_or(0) as u32 as usize;
                let mem_len = inst.memory().len();
                if hash_ptr.checked_add(hash_len).is_none_or(|e| e > mem_len) {
                    return Ok((-2i32) as u32);
                }
                let Ok(raw_hash) = core::str::from_utf8(&inst.memory()[hash_ptr..hash_ptr + hash_len]) else {
                    return Ok((-2i32) as u32);
                };
                let Some(hash) = parse_cas_ref_or_hex64(raw_hash) else {
                    return Ok((-2i32) as u32);
                };
                let sp1_cas = unsafe { &mut *inst.rt.sp1_cas };
                if !sp1_cas.admitted_set.contains(&hash) {
                    return Ok((-3i32) as u32);
                }
                let Some((node_bytes, node_links)) = sp1_cas.admitted_cas.get(&hash).cloned() else {
                    return Err(Stop::Unsupported(String::from("cas_get missing node")));
                };
                for link in node_links {
                    sp1_cas.admitted_set.insert(link);
                }
                charge_host_units(sh, inst, host_bytes_units(node_bytes.len() as u64))?;
                let copy_len = node_bytes.len().min(out_cap);
                if out_ptr.checked_add(copy_len).is_none_or(|e| e > inst.memory().len()) {
                    return Ok((-2i32) as u32);
                }
                if copy_len > 0 {
                    inst.memory()[out_ptr..out_ptr + copy_len].copy_from_slice(&node_bytes[..copy_len]);
                }
                let total_len = node_bytes.len() as u32;
                inst.rt.inflate_last_out = Some(node_bytes);
                return Ok(total_len);
            }
            "cas_put" => {
                let bytes_ptr = args.first().copied().unwrap_or(0) as u32 as usize;
                let bytes_len = args.get(1).copied().unwrap_or(0) as u32 as usize;
                let links_ptr = args.get(2).copied().unwrap_or(0) as u32 as usize;
                let links_len = args.get(3).copied().unwrap_or(0) as u32 as usize;
                let out_hash_ptr = args.get(4).copied().unwrap_or(0) as u32 as usize;
                let mem_len = inst.memory().len();
                if bytes_ptr.checked_add(bytes_len).is_none_or(|e| e > mem_len)
                    || links_ptr.checked_add(links_len).is_none_or(|e| e > mem_len)
                {
                    return Ok((-2i32) as u32);
                }
                let mut links: Vec<[u8; 32]> = Vec::new();
                if links_len > 0 {
                    let Ok(links_str) = core::str::from_utf8(&inst.memory()[links_ptr..links_ptr + links_len]) else {
                        return Ok((-2i32) as u32);
                    };
                    let Ok(Json::Array(items)) = parse_json(links_str) else {
                        return Ok((-2i32) as u32);
                    };
                    links.reserve(items.len());
                    for item in items {
                        let Json::Str(s) = item else {
                            return Ok((-2i32) as u32);
                        };
                        let Some(h) = parse_hex64(&s) else {
                            return Ok((-2i32) as u32);
                        };
                        links.push(h);
                    }
                }
                let sp1_cas = unsafe { &mut *inst.rt.sp1_cas };
                for link in &links {
                    if !sp1_cas.admitted_set.contains(link) {
                        return Ok((-3i32) as u32);
                    }
                }
                if bytes_len > DEFAULT_CAS_MAX_CHUNK_BYTES {
                    return Ok((-2i32) as u32);
                }
                if out_hash_ptr.checked_add(64).is_none_or(|e| e > mem_len) {
                    return Ok((-2i32) as u32);
                }
                let bytes = inst.memory()[bytes_ptr..bytes_ptr + bytes_len].to_vec();
                charge_host_units(sh, inst, host_bytes_units(bytes_len as u64))?;
                links.sort();
                links.dedup();
                let h = cas_node_hash(&bytes, &links);
                let sp1_cas = unsafe { &mut *inst.rt.sp1_cas };
                sp1_cas.admitted_cas.insert(h, (bytes, links));
                sp1_cas.admitted_set.insert(h);
                let hex_str = hex(&h);
                inst.memory()[out_hash_ptr..out_hash_ptr + 64].copy_from_slice(hex_str.as_bytes());
                return Ok(64);
            }
            "deflate_raw" => {
                let ptr = args.first().copied().unwrap_or(0) as u32 as usize;
                let len = args.get(1).copied().unwrap_or(0) as u32 as usize;
                let out_ptr = args.get(2).copied().unwrap_or(0) as u32 as usize;
                let out_cap = args.get(3).copied().unwrap_or(0) as u32 as usize;
                let mem_len = inst.memory().len();
                if ptr.checked_add(len).is_none_or(|e| e > mem_len) {
                    return Ok((-2i32) as u32);
                }
                if len > MAX_COMPRESS_BYTES {
                    return Ok((-1i32) as u32);
                }
                let data = inst.memory()[ptr..ptr + len].to_vec();
                charge_host_units(sh, inst, host_bytes_units(len as u64))?;
                let compressed = fflate_deflate::deflate_raw_level6(&data);
                let copy_len = compressed.len().min(out_cap);
                if out_ptr.checked_add(copy_len).is_none_or(|e| e > inst.memory().len()) {
                    return Ok((-2i32) as u32);
                }
                if copy_len > 0 {
                    inst.memory()[out_ptr..out_ptr + copy_len].copy_from_slice(&compressed[..copy_len]);
                }
                let compressed_len = compressed.len() as u32;
                inst.rt.inflate_last_out = Some(compressed);
                return Ok(compressed_len);
            }
            "last_out_len" => {
                if let Some(buf) = &inst.rt.inflate_last_out {
                    return Ok(buf.len() as u32);
                }
            }
            "read_last_out" => {
                if let Some(buf) = inst.rt.inflate_last_out.clone() {
                    let out_ptr = args.first().copied().unwrap_or(0) as u32 as usize;
                    let out_cap = args.get(1).copied().unwrap_or(0) as u32 as usize;
                    let n = buf.len().min(out_cap);
                    charge_host_units(sh, inst, host_bytes_units(n as u64))?;
                    if out_ptr.checked_add(n).is_none_or(|e| e > inst.memory().len()) {
                        return Ok((-2i32) as u32);
                    }
                    if n > 0 {
                        inst.memory()[out_ptr..out_ptr + n].copy_from_slice(&buf[..n]);
                    }
                    return Ok(n as u32);
                }
            }
            _ => {
                inst.rt.inflate_last_out = None;
            }
        }
    }
    proc.call(sh, sp, inst, imp_mod, imp_name, args)
}

/// Allocate `len` bytes from the monotonically-increasing bump heap without touching them.
/// SP1's `MemoryGlobalInit` AIR guarantees every never-written address reads as 0.
fn alloc_fresh_zeroed(len: usize) -> Vec<u8> {
    if len == 0 {
        return Vec::new();
    }
    let mut v = Vec::with_capacity(len);
    unsafe { v.set_len(len) };
    v
}

/// Allocate `len` zeroed `u64` words from the monotonic bump heap without touching them.
fn alloc_fresh_zeroed_u64(len: usize) -> Vec<u64> {
    if len == 0 {
        return Vec::new();
    }
    let mut v = Vec::with_capacity(len);
    unsafe { v.set_len(len) };
    v
}

/// Read the `chronolog-wasi-proof-input/v2` witness blob directly into 8-byte-aligned words
/// (zero second allocation / memcpy).
fn read_witness_words() -> (Vec<u64>, usize) {
    let len = syscall_hint_len();
    let cap = (len + 7) & !7;
    let mut words = alloc_fresh_zeroed_u64(cap / 8);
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

/// Mode B `setup`: identical to `chronolog_wasi_proof_core::setup`, except pre-hashed child
/// executables (`CHMH || hash`) skip redundant SHA-256 hashing because their `module_hash` is
/// already cryptographically bound in the ELF's `BundleMeta` (committed by the SP1 VK).
fn mode_b_setup(mut inv: Invocation, bundle: &BundleMetaView<'_>) -> (Header, Shared, Launch, Vec<u8>) {
    let pre_state = {
        let mut executables: Vec<&Executable> = inv.executables.iter().collect();
        executables.sort_by(|a, b| js_cmp(&a.package, &b.package).then_with(|| js_cmp(&a.bin, &b.bin)));
        let mut writes = inv.writes.clone();
        writes.sort_by(|a, b| js_cmp(a, b));
        writes.dedup();
        let str_list = |items: &[alloc::string::String]| -> Json {
            Json::Array(items.iter().map(|s| Json::Str(s.clone())).collect())
        };
        let obj = |entries: Vec<(&str, Json)>| -> Json {
            Json::Object(entries.into_iter().map(|(k, v)| (alloc::string::String::from(k), v)).collect())
        };
        let limits_json = |l: &Limits| -> Option<Json> {
            if l.is_empty() { return None; }
            let mut entries = Vec::new();
            if let Some(f) = l.max_fuel { entries.push(("maxFuel", Json::Int(f as i64))); }
            if let Some(m) = l.max_memory_bytes { entries.push(("maxMemoryBytes", Json::Int(m as i64))); }
            Some(obj(entries))
        };
        let mut doc = obj(vec![
            ("args", str_list(&inv.args)),
            ("cwd", Json::Str(inv.cwd.clone())),
            ("env", str_list(&inv.env_list())),
            (
                "executables",
                Json::Array(
                    executables
                        .iter()
                        .map(|e| {
                            let mut entries = vec![
                                ("bin", Json::Str(e.bin.clone())),
                                ("env", Json::Object(e.env.iter().map(|(k, v)| (k.clone(), Json::Str(v.clone()))).collect())),
                            ];
                            if let Some(l) = limits_json(&e.limits) {
                                entries.push(("limits", l));
                            }
                            let hash = resolve_exe_hash(bundle, &e.module);
                            entries.push(("module", Json::Str(cas_ref(&hash))));
                            entries.push(("package", Json::Str(e.package.clone())));
                            obj(entries)
                        })
                        .collect(),
                ),
            ),
            ("intentId", Json::Str(inv.intent_id.clone())),
            ("io", Json::Str(alloc::string::String::from(IO_PROFILE))),
            ("maxFuel", Json::Int(inv.max_fuel as i64)),
            ("maxMemoryBytes", Json::Int(inv.max_memory_bytes as i64)),
            ("packageInodes", Json::Bool(inv.package_inodes)),
            ("packages", Json::Object(inv.packages.iter().map(|(k, v)| (k.clone(), Json::Str(v.clone()))).collect())),
            ("queriesLog", Json::Bool(inv.queries_log)),
            ("timeMs", Json::Int(inv.time_ms)),
            ("writes", str_list(&writes)),
        ]);
        if let (Some(l), Json::Object(entries)) = (limits_json(&inv.program_limits), &mut doc) {
            entries.push((alloc::string::String::from("programLimits"), l));
        }
        if let (Some(p), Json::Object(entries)) = (&inv.processes, &mut doc) {
            entries.push((alloc::string::String::from("processes"), Json::Str(p.clone())));
        }
        let mut h = domain_hasher("chronolog-wasi-pre-state/v2");
        h.update(inv.salt);
        h.update(doc.canonical_string().as_bytes());
        h.finalize().into()
    };
    let header = Header {
        pre_state,
        input: inv.input_digest(),
        salt: inv.salt,
        max_fuel: inv.max_fuel,
        max_memory_bytes: inv.max_memory_bytes,
    };
    let names = inv.packages.iter().map(|(n, _)| n.clone()).collect();
    let mut sh = Shared::default();
    sh.time_ms = inv.time_ms;
    sh.intent_id = core::mem::take(&mut inv.intent_id);
    sh.max_memory_bytes = inv.max_memory_bytes;
    sh.vfs = chronolog_wasi_proof_core::vfs::Vfs::new(core::mem::take(&mut inv.drive), names, inv.package_inodes, inv.time_ms);
    sh.packages = core::mem::take(&mut inv.packages);
    sh.executables = core::mem::take(&mut inv.executables);
    sh.writes_allowed = core::mem::take(&mut inv.writes);
    sh.queries_log = inv.queries_log;
    sh.answers = core::mem::take(&mut inv.answers).into_iter().collect();
    sh.users = core::mem::take(&mut inv.users).into_iter().collect();
    sh.vfs.log_files = inv.queries_log;
    sh.posix_processes = inv.processes.as_deref() == Some("posix-processes-v1");
    if sh.posix_processes {
        sh.vfs.enable_posix();
    }
    sh.superuser = inv.env.iter().any(|(name, value)| name == "UID" && value == "0");
    sh.set_limit(inv.max_fuel);
    let own = sh.within(None, inv.program_limits.max_fuel);
    sh.run_for(own);
    let launch = Launch { args: core::mem::take(&mut inv.args), env: core::mem::take(&mut inv.env), cwd: core::mem::take(&mut inv.cwd) };
    (header, sh, launch, core::mem::take(&mut inv.stdin))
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
    sp1_cas: *mut Sp1CasState,
    wasm_stack_base: u64,
    linear_mem: Vec<u8>,
    globals: Vec<[u8; 16]>,
    tables: Vec<Vec<Option<u32>>>,
    dropped_data: Vec<bool>,
    last_stop: Option<Stop>,
    pending_import: Option<PendingImport>,
    inflate_last_out: Option<Vec<u8>>,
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
    sp1_cas: *mut Sp1CasState,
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
        let (result, mut owned) = run_native_job(self.bundle_code_base, bundle, self.sp1_cas, core::mem::take(sh), meta, child, caller);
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
    let mut sp = BundleSpawner { bundle_code_base: rt.bundle_code_base, bundle: rt.bundle, sp1_cas: rt.sp1_cas };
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
        let new_len = (cur + d) as usize * PAGE_SIZE;
        let mut next = alloc_fresh_zeroed(new_len);
        next[..rt.linear_mem.len()].copy_from_slice(&rt.linear_mem);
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
        None => alloc_fresh_zeroed_u64(words),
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
        sp1_cas: *mut Sp1CasState,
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
            Some(m) => alloc_fresh_zeroed(m.initial_pages as usize * PAGE_SIZE),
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
            sp1_cas,
            wasm_stack_base: wasm_base,
            linear_mem,
            globals,
            tables,
            dropped_data,
            last_stop: None,
            pending_import: None,
            inflate_last_out: None,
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

    /// True O(state) `fork()`: sparse-copies only non-zero 4 KiB linear-memory pages (fresh SP1
    /// bump memory is already zeroed by `MemoryGlobalInit`) and only the exact live `wasm_stack`
    /// prefix (`sp_wasm + max_frame_slots * 16`) with `fp_stack` pointer relocation and ZERO replay.
    fn fork_clone(&self) -> Self {
        let mut linear_mem = alloc_fresh_zeroed(self.rt.linear_mem.len());
        for (page_idx, src_page) in self.rt.linear_mem.chunks(COPY_PAGE).enumerate() {
            let non_zero = if src_page.len() == COPY_PAGE && (src_page.as_ptr() as usize & 7) == 0 {
                let words = unsafe { core::slice::from_raw_parts(src_page.as_ptr() as *const u64, COPY_PAGE / 8) };
                words.iter().any(|&w| w != 0)
            } else {
                src_page.iter().any(|&b| b != 0)
            };
            if non_zero {
                let start = page_idx * COPY_PAGE;
                linear_mem[start..start + src_page.len()].copy_from_slice(src_page);
            }
        }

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
            sp1_cas: self.rt.sp1_cas,
            wasm_stack_base: child_wasm_base,
            linear_mem,
            globals: self.rt.globals.clone(),
            tables: self.rt.tables.clone(),
            dropped_data: self.rt.dropped_data.clone(),
            last_stop: None,
            pending_import: self.rt.pending_import.clone(),
            inflate_last_out: self.rt.inflate_last_out.clone(),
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
                let mut sp = BundleSpawner { bundle_code_base: self.bundle_code_base, bundle: self.bundle, sp1_cas: self.rt.sp1_cas };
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
                    let mut sp = BundleSpawner { bundle_code_base: self.bundle_code_base, bundle: self.bundle, sp1_cas: self.rt.sp1_cas };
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
    sp1_cas: *mut Sp1CasState,
    sh: Shared,
    procs: BTreeMap<u32, NativeJobProcess>,
    caller: Option<usize>,
}

fn run_native_job(
    bundle_code_base: u64,
    bundle: *const BundleMetaView<'static>,
    sp1_cas: *mut Sp1CasState,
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
        sp1_cas,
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
            proc.live = Some(NativeLive::instantiate(self.bundle_code_base, self.bundle, self.sp1_cas, proc.meta)?);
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
    let cwpi_len = cwpi3_prefix_len(input).expect("WASI_PROCESS_INPUT_INVALID");
    let (inv, module) = Invocation::decode(&input[..cwpi_len]).expect("WASI_PROCESS_INPUT_INVALID");
    let mut sp1_cas = if cwpi_len < input.len() {
        parse_sp1x_trailer(&input[cwpi_len..])
    } else {
        Sp1CasState::default()
    };
    assert!(module.is_empty(), "SP1 Mode B bundle carries its compiled module(s)");
    let root_meta = &bundle.modules[0];
    assert_eq!(inv.program_memory(), root_meta.max_memory_bytes, "SP1_BUNDLE_PROGRAM_MEMORY_MISMATCH");

    let (header, mut sh, launch, stdin) = mode_b_setup(inv, &bundle);
    let root = root_process(&mut sh, launch, stdin);
    let sink = root.sink;
    let (result, mut sh) = run_native_job(code_vaddr, &bundle, &mut sp1_cas, sh, root_meta, root, None);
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
