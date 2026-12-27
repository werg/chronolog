//! Mode B AOT-compiled RV64IM quantum execution engine (`#![no_std] + alloc`).
//!
//! Executes Wasm modules compiled with [`crate::rv64im::emit_rv64im_quantum`] in bounded fuel
//! slices (`max_step_fuel`), pausing cleanly at exact `ChargeFuel`/`ChargeFuelBulk` yield sites
//! (`AOT_YIELD_FUEL`) and resuming via deterministic per-function resume dispatch prologues with
//! zero interpreter loop overhead and zero lost or double-executed Wasm instructions.
//!
//! Produces:
//! - Canonical `AQCK` v1 checkpoints (`checkpoint_root = domain_hash("chronolog-wasi-quantum-ckpt/v1", bytes)`),
//! - Identical sparse 4 KiB SHA-256 Merkle RAM roots (`merkle_ram_root`),
//! - Identical canonical alphabetical `chronolog-wasi-quantum-step/v1` JSON journals directly
//!   consumable by `wasi-sp1-aggregator` (`CHCH`) and `wasi-sp1-verifier`,
//! - `CHQA` Mode B witnesses (no raw Wasm module bytes needed because the compiled module is
//!   already stamped into `wasi-sp1-quantum-aot` via `stamp_sp1_elf`).

use crate::abi::{TargetArch, TrapKind};
use crate::exec::{checkpoint_root, merkle_ram_root, QuantumOutcome, QUANTUM_STEP_JOURNAL_FORMAT};
use crate::frontend::compile_module;
use crate::ir::{CompiledModule, ConstExpr, ValType};
use crate::rv64im::{
    ctx_off, emit_rv64im_quantum, eval_host_conv, eval_host_float_bin, eval_host_float_un,
    host_abi_off, Rv64Config, Rv64Image, AOT_YIELD_FUEL, QUANTUM_CALL_FRAME_BYTES,
    RESUME_PLAN_ENTRY_BYTES, SLOT_BYTES,
};
use crate::simd;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use chronolog_wasi_proof_core::cas::{blob_dag_hash, cas_ref, domain_hash, hex};
use chronolog_wasi_proof_core::host::Stop;
use chronolog_wasi_proof_core::meter::WASM_MAX_CALL_DEPTH;

pub const AOT_QUANTUM_CKPT_MAGIC: &[u8; 4] = b"AQCK";
pub const AOT_QUANTUM_CKPT_VERSION: u32 = 1;
pub const AOT_QUANTUM_WITNESS_MAGIC: &[u8; 4] = b"CHQA";

const QUANTUM_INPUT_DOMAIN: &str = "chronolog-wasi-quantum-input/v1";
const QUANTUM_INPUT_V2_DOMAIN: &str = "chronolog-wasi-quantum-input/v2";
const QUANTUM_DRIVE_DOMAIN: &str = "chronolog-wasi-quantum-drive/v1";
const QUANTUM_OUT_DOMAIN: &str = "chronolog-wasi-quantum-out/v1";
const QUANTUM_STREAM_DOMAIN: &str = "chronolog-wasi-quantum-stream/v1";

const PAGE_SIZE: usize = 65_536;
const MAX_QUANTUM_FDS: u32 = 1024;
const WASI_PREOPEN_MNT_FD: i32 = 3;
const WASI_ERRNO_SUCCESS: u32 = 0;
const WASI_ERRNO_ACCES: u32 = 2;
const WASI_ERRNO_BADF: u32 = 8;
const WASI_ERRNO_EXIST: u32 = 20;
const WASI_ERRNO_INVAL: u32 = 28;
const WASI_ERRNO_ISDIR: u32 = 31;
const WASI_ERRNO_MFILE: u32 = 33;
const WASI_ERRNO_NOENT: u32 = 44;
const WASI_ERRNO_NOTDIR: u32 = 54;
const WASI_ERRNO_ROFS: u32 = 69;
const WASI_FILETYPE_CHARACTER_DEVICE: u8 = 2;
const WASI_FILETYPE_DIRECTORY: u8 = 3;
const WASI_FILETYPE_REGULAR_FILE: u8 = 4;
const WASI_RO_FILE_RIGHTS: u64 = (1 << 1) | (1 << 2) | (1 << 5) | (1 << 7) | (1 << 21);
const WASI_RO_DIR_RIGHTS: u64 = WASI_RO_FILE_RIGHTS | (1 << 13) | (1 << 14) | (1 << 18);

/// One entry in the flat resume plan array consumed by the compiled RV64IM resume dispatch
/// prologues (`ctx_off::RESUME_PLAN_PTR`, 56 bytes/entry).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResumePlanEntry {
    pub func_pc_off: u64,
    pub site_id: u64,
    pub frame_slots: u64,
    pub s11_base: u64,
    pub ret_base_slot: u64,
    pub ret_count: u64,
    pub func_idx: u64,
}

const _: () = assert!(core::mem::size_of::<ResumePlanEntry>() == RESUME_PLAN_ENTRY_BYTES as usize);

/// One active Wasm call frame persisted in an `AQCK` v1 checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AotCallFrame {
    pub func_idx: u32,
    pub yield_site_id: u32,
    pub ret_base_slot: u32,
    pub ret_count: u32,
    pub frame_slots: Vec<[u8; 16]>,
}

/// Complete deterministic snapshot of live AOT RV64IM VM state outside linear memory (`AQCK` v1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AotQuantumSnapshot {
    pub memory_len: u64,
    pub started: bool,
    pub halted: bool,
    pub exit_code: Option<i32>,
    pub depth: i64,
    pub grow_refused: bool,
    pub globals: Vec<[u8; 16]>,
    pub tables: Vec<Vec<Option<u32>>>,
    pub dropped_data: Vec<bool>,
    pub call_stack: Vec<AotCallFrame>,
    pub stdin_buf: Vec<u8>,
    pub stdout_hash: [u8; 32],
    pub stderr_hash: [u8; 32],
    pub open_fds: BTreeMap<u32, (String, u64)>,
}

/// Complete output of one AOT-compiled quantum step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AotQuantumStepResult {
    pub journal: Vec<u8>,
    pub module_ref: String,
    pub max_memory_bytes: u64,
    pub step_index: u64,
    pub prev_ram_root: [u8; 32],
    pub next_ram_root: [u8; 32],
    pub prev_checkpoint_root: [u8; 32],
    pub next_checkpoint_root: [u8; 32],
    pub input_digest: [u8; 32],
    pub outputs_digest: [u8; 32],
    pub fuel_used: u64,
    pub outcome: QuantumOutcome,
    pub halted: bool,
    pub exit_code: Option<i32>,
    pub next_ram: Vec<u8>,
    pub next_checkpoint: Vec<u8>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Total RV64IM instructions executed during this quantum step (`Rv64Sim` counter).
    pub rv64_instructions: u64,
    /// Total `HostAbi` helper invocations during this quantum step.
    pub host_helper_calls: u64,
    /// Active `(func_idx, yield_site_id)` when `outcome == QuantumOutcome::Suspended`.
    pub yield_site: Option<(u32, u32)>,
    /// Number of active frames on the paused call stack when suspended.
    pub call_stack_depth: usize,
}

/// Decoded `CHQA` witness for the Mode B `wasi-sp1-quantum-aot` SP1 guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AotQuantumWitness<'a> {
    pub max_memory_bytes: u64,
    pub step_index: u64,
    pub max_step_fuel: u64,
    pub prev_ram: &'a [u8],
    pub prev_checkpoint: Option<&'a [u8]>,
    pub stdin_chunk: &'a [u8],
    pub drive_files: BTreeMap<String, Vec<u8>>,
}

/// Pure `#![no_std]` FIPS 180-4 SHA-256 (for `chronolog_proc.sha256` without extra crate deps).
fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let compress = |h: &mut [u32; 8], block: &[u8; 64]| {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    };

    let mut chunks = data.chunks_exact(64);
    for chunk in chunks.by_ref() {
        compress(&mut h, chunk.try_into().unwrap());
    }
    let rem = chunks.remainder();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut last = [0u8; 64];
    last[..rem.len()].copy_from_slice(rem);
    last[rem.len()] = 0x80;
    if rem.len() >= 56 {
        compress(&mut h, &last);
        last = [0u8; 64];
    }
    last[56..64].copy_from_slice(&bit_len.to_be_bytes());
    compress(&mut h, &last);

    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

/// Evaluate a constant expression into the canonical 16-byte RV64IM slot representation.
pub fn eval_const_bytes(c: &ConstExpr, globals: &[[u8; 16]]) -> [u8; 16] {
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

/// Normalize a caller-supplied `/mnt` drive key into canonical `"/mnt/..."`.
pub fn normalize_drive_key(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(String::from("QUANTUM_DRIVE_INVALID_PATH"));
    }
    let stripped = raw
        .strip_prefix("/mnt/")
        .or_else(|| raw.strip_prefix('/'))
        .unwrap_or(raw);
    let mut parts: Vec<&str> = Vec::new();
    for seg in stripped.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(String::from("QUANTUM_DRIVE_PATH_TRAVERSAL"));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(String::from("QUANTUM_DRIVE_EMPTY_PATH"));
    }
    let mut out = String::from("/mnt");
    for seg in parts {
        out.push('/');
        out.push_str(seg);
    }
    Ok(out)
}

fn resolve_mnt_path(raw: &str) -> Result<String, u32> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(WASI_ERRNO_INVAL);
    }
    let rel = if raw.starts_with('/') {
        if raw == "/mnt" {
            ""
        } else if let Some(rest) = raw.strip_prefix("/mnt/") {
            rest
        } else {
            return Err(WASI_ERRNO_NOENT);
        }
    } else {
        raw
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if parts.pop().is_none() {
                return Err(WASI_ERRNO_ACCES);
            }
        } else {
            parts.push(seg);
        }
    }
    let mut out = String::from("/mnt");
    for seg in parts {
        out.push('/');
        out.push_str(seg);
    }
    Ok(out)
}

fn drive_files_root(drive_files: &BTreeMap<String, Vec<u8>>) -> [u8; 32] {
    let mut buf = Vec::with_capacity(4 + drive_files.len() * 64);
    buf.extend_from_slice(&(drive_files.len() as u32).to_le_bytes());
    for (path, data) in drive_files {
        buf.extend_from_slice(&(path.len() as u32).to_le_bytes());
        buf.extend_from_slice(path.as_bytes());
        buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
        buf.extend_from_slice(data);
    }
    domain_hash(QUANTUM_DRIVE_DOMAIN, &buf)
}

/// Domain-separated SHA-256 commitment to canonical `AQCK` v1 checkpoint bytes
/// (exact same domain as `exec::quantum::checkpoint_root`).
pub fn aot_checkpoint_root(bytes: &[u8]) -> [u8; 32] {
    checkpoint_root(bytes)
}

pub fn chain_aot_stream_hash(prev: [u8; 32], chunk: &[u8]) -> [u8; 32] {
    if chunk.is_empty() {
        return prev;
    }
    let mut buf = Vec::with_capacity(32 + chunk.len());
    buf.extend_from_slice(&prev);
    buf.extend_from_slice(chunk);
    domain_hash(QUANTUM_STREAM_DOMAIN, &buf)
}

pub fn compute_aot_input_digest(
    stdin_chunk: &[u8],
    drive_files: &BTreeMap<String, Vec<u8>>,
) -> [u8; 32] {
    if drive_files.is_empty() {
        domain_hash(QUANTUM_INPUT_DOMAIN, stdin_chunk)
    } else {
        let drive_root = drive_files_root(drive_files);
        let mut buf = Vec::with_capacity(4 + stdin_chunk.len() + 32);
        buf.extend_from_slice(&(stdin_chunk.len() as u32).to_le_bytes());
        buf.extend_from_slice(stdin_chunk);
        buf.extend_from_slice(&drive_root);
        domain_hash(QUANTUM_INPUT_V2_DOMAIN, &buf)
    }
}

pub fn compute_aot_outputs_digest(
    outcome: &QuantumOutcome,
    stdout: &[u8],
    stderr: &[u8],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(16 + stdout.len() + stderr.len());
    match *outcome {
        QuantumOutcome::Suspended => buf.push(0),
        QuantumOutcome::Exited(code) => {
            buf.push(1);
            buf.extend_from_slice(&code.to_le_bytes());
        }
        QuantumOutcome::Trapped => buf.push(2),
        QuantumOutcome::StackExhausted => buf.push(3),
        QuantumOutcome::ModuleRejected => buf.push(4),
    }
    buf.extend_from_slice(&(stdout.len() as u32).to_le_bytes());
    buf.extend_from_slice(stdout);
    buf.extend_from_slice(&(stderr.len() as u32).to_le_bytes());
    buf.extend_from_slice(stderr);
    domain_hash(QUANTUM_OUT_DOMAIN, &buf)
}

fn push_u64_dec(out: &mut String, mut n: u64) {
    if n == 0 {
        out.push('0');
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
        out.push(buf[i] as char);
    }
}

/// Build the canonical alphabetical `chronolog-wasi-quantum-step/v1` JSON journal identical to
/// `exec::quantum` so `wasi-sp1-aggregator` (`CHCH`) folds AOT quanta with zero changes.
#[allow(clippy::too_many_arguments)]
pub fn build_aot_quantum_journal(
    module_ref: &str,
    max_memory_bytes: u64,
    max_step_fuel: u64,
    step_index: u64,
    fuel_used: u64,
    input_digest: &[u8; 32],
    outputs_digest: &[u8; 32],
    prev_ram_root: &[u8; 32],
    next_ram_root: &[u8; 32],
    prev_checkpoint_root: &[u8; 32],
    next_checkpoint_root: &[u8; 32],
) -> Vec<u8> {
    let mut j = String::with_capacity(640);
    j.push_str("{\"format\":\"");
    j.push_str(QUANTUM_STEP_JOURNAL_FORMAT);
    j.push_str("\",\"fuelUsed\":");
    push_u64_dec(&mut j, fuel_used);
    j.push_str(",\"inputDigest\":\"");
    j.push_str(&hex(input_digest));
    j.push_str("\",\"maxMemoryBytes\":");
    push_u64_dec(&mut j, max_memory_bytes);
    j.push_str(",\"maxStepFuel\":");
    push_u64_dec(&mut j, max_step_fuel);
    j.push_str(",\"module\":\"");
    j.push_str(module_ref);
    j.push_str("\",\"nextCheckpointRoot\":\"");
    j.push_str(&hex(next_checkpoint_root));
    j.push_str("\",\"nextRamRoot\":\"");
    j.push_str(&hex(next_ram_root));
    j.push_str("\",\"outputsDigest\":\"");
    j.push_str(&hex(outputs_digest));
    j.push_str("\",\"prevCheckpointRoot\":\"");
    j.push_str(&hex(prev_checkpoint_root));
    j.push_str("\",\"prevRamRoot\":\"");
    j.push_str(&hex(prev_ram_root));
    j.push_str("\",\"stepIndex\":");
    push_u64_dec(&mut j, step_index);
    j.push('}');
    j.into_bytes()
}

// --- Canonical `AQCK` v1 Checkpoint Codec ---------------------------------------------------

fn write_opt_u32(out: &mut Vec<u8>, v: Option<u32>) {
    match v {
        None => out.push(0),
        Some(x) => {
            out.push(1);
            out.extend_from_slice(&x.to_le_bytes());
        }
    }
}

/// Deterministic canonical binary encoding of [`AotQuantumSnapshot`] (`AQCK` v1).
pub fn encode_aot_checkpoint(snap: &AotQuantumSnapshot) -> Vec<u8> {
    let frame_bytes: usize = snap
        .call_stack
        .iter()
        .map(|f| 20 + f.frame_slots.len() * 16)
        .sum();
    let mut out = Vec::with_capacity(
        128 + snap.globals.len() * 16
            + frame_bytes
            + snap.stdin_buf.len()
            + snap.open_fds.len() * 32,
    );
    out.extend_from_slice(AOT_QUANTUM_CKPT_MAGIC);
    out.extend_from_slice(&AOT_QUANTUM_CKPT_VERSION.to_le_bytes());
    out.extend_from_slice(&snap.memory_len.to_le_bytes());
    let flags = u8::from(snap.started)
        | (u8::from(snap.halted) << 1)
        | (u8::from(snap.grow_refused) << 2)
        | (u8::from(snap.exit_code.is_some()) << 3);
    out.push(flags);
    if let Some(code) = snap.exit_code {
        out.extend_from_slice(&code.to_le_bytes());
    }
    out.extend_from_slice(&snap.depth.to_le_bytes());

    out.extend_from_slice(&(snap.globals.len() as u32).to_le_bytes());
    for g in &snap.globals {
        out.extend_from_slice(g);
    }

    out.extend_from_slice(&(snap.tables.len() as u32).to_le_bytes());
    for table in &snap.tables {
        out.extend_from_slice(&(table.len() as u32).to_le_bytes());
        for &elem in table {
            write_opt_u32(&mut out, elem);
        }
    }

    out.extend_from_slice(&(snap.dropped_data.len() as u32).to_le_bytes());
    for &d in &snap.dropped_data {
        out.push(u8::from(d));
    }

    out.extend_from_slice(&(snap.call_stack.len() as u32).to_le_bytes());
    for frame in &snap.call_stack {
        out.extend_from_slice(&frame.func_idx.to_le_bytes());
        out.extend_from_slice(&frame.yield_site_id.to_le_bytes());
        out.extend_from_slice(&frame.ret_base_slot.to_le_bytes());
        out.extend_from_slice(&frame.ret_count.to_le_bytes());
        out.extend_from_slice(&(frame.frame_slots.len() as u32).to_le_bytes());
        for slot in &frame.frame_slots {
            out.extend_from_slice(slot);
        }
    }

    out.extend_from_slice(&(snap.stdin_buf.len() as u32).to_le_bytes());
    out.extend_from_slice(&snap.stdin_buf);
    out.extend_from_slice(&snap.stdout_hash);
    out.extend_from_slice(&snap.stderr_hash);

    out.extend_from_slice(&(snap.open_fds.len() as u32).to_le_bytes());
    for (&fd, (path, offset)) in &snap.open_fds {
        out.extend_from_slice(&fd.to_le_bytes());
        out.extend_from_slice(&(path.len() as u32).to_le_bytes());
        out.extend_from_slice(path.as_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
    }
    out
}

struct BinReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| String::from("AOT_QUANTUM_BIN_OVERFLOW"))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| String::from("AOT_QUANTUM_BIN_TRUNCATED"))?;
        self.pos = end;
        Ok(slice)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn i32(&mut self) -> Result<i32, String> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn i64(&mut self) -> Result<i64, String> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn opt_u32(&mut self) -> Result<Option<u32>, String> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.u32()?)),
            _ => Err(String::from("AOT_QUANTUM_BIN_INVALID_OPTION")),
        }
    }
    fn bytes_u32(&mut self) -> Result<&'a [u8], String> {
        let len = self.u32()? as usize;
        self.take(len)
    }
}

/// Decode a canonical `AQCK` v1 checkpoint produced by [`encode_aot_checkpoint`].
pub fn decode_aot_checkpoint(bytes: &[u8]) -> Result<AotQuantumSnapshot, String> {
    let mut r = BinReader::new(bytes);
    if r.take(4)? != AOT_QUANTUM_CKPT_MAGIC {
        return Err(String::from("AOT_QUANTUM_CKPT_BAD_MAGIC"));
    }
    if r.u32()? != AOT_QUANTUM_CKPT_VERSION {
        return Err(String::from("AOT_QUANTUM_CKPT_BAD_VERSION"));
    }
    let memory_len = r.u64()?;
    let flags = r.u8()?;
    if flags & !0x0f != 0 {
        return Err(String::from("AOT_QUANTUM_CKPT_BAD_FLAGS"));
    }
    let started = (flags & 1) != 0;
    let halted = (flags & 2) != 0;
    let grow_refused = (flags & 4) != 0;
    let exit_code = if (flags & 8) != 0 { Some(r.i32()?) } else { None };
    let depth = r.i64()?;

    let globals_len = r.u32()? as usize;
    let mut globals = Vec::with_capacity(globals_len.min(4096));
    for _ in 0..globals_len {
        let b: [u8; 16] = r.take(16)?.try_into().unwrap();
        globals.push(b);
    }

    let tables_len = r.u32()? as usize;
    let mut tables = Vec::with_capacity(tables_len.min(64));
    for _ in 0..tables_len {
        let tlen = r.u32()? as usize;
        let mut table = Vec::with_capacity(tlen.min(4096));
        for _ in 0..tlen {
            table.push(r.opt_u32()?);
        }
        tables.push(table);
    }

    let dropped_len = r.u32()? as usize;
    let mut dropped_data = Vec::with_capacity(dropped_len.min(4096));
    for _ in 0..dropped_len {
        match r.u8()? {
            0 => dropped_data.push(false),
            1 => dropped_data.push(true),
            _ => return Err(String::from("AOT_QUANTUM_CKPT_BAD_BOOL")),
        }
    }

    let frames_len = r.u32()? as usize;
    if frames_len > (WASM_MAX_CALL_DEPTH as usize) + 1 {
        return Err(String::from("AOT_QUANTUM_CKPT_FRAMES_OOB"));
    }
    let mut call_stack = Vec::with_capacity(frames_len);
    for _ in 0..frames_len {
        let func_idx = r.u32()?;
        let yield_site_id = r.u32()?;
        let ret_base_slot = r.u32()?;
        let ret_count = r.u32()?;
        let slots_len = r.u32()? as usize;
        let mut frame_slots = Vec::with_capacity(slots_len.min(4096));
        for _ in 0..slots_len {
            let s: [u8; 16] = r.take(16)?.try_into().unwrap();
            frame_slots.push(s);
        }
        call_stack.push(AotCallFrame {
            func_idx,
            yield_site_id,
            ret_base_slot,
            ret_count,
            frame_slots,
        });
    }

    let stdin_buf = r.bytes_u32()?.to_vec();
    let stdout_hash: [u8; 32] = r.take(32)?.try_into().unwrap();
    let stderr_hash: [u8; 32] = r.take(32)?.try_into().unwrap();

    let fd_count = r.u32()? as usize;
    if fd_count > MAX_QUANTUM_FDS as usize {
        return Err(String::from("AOT_QUANTUM_CKPT_BAD_FD_COUNT"));
    }
    let mut open_fds = BTreeMap::new();
    let mut prev_fd: Option<u32> = None;
    for _ in 0..fd_count {
        let fd = r.u32()?;
        if !(4..MAX_QUANTUM_FDS).contains(&fd) {
            return Err(String::from("AOT_QUANTUM_CKPT_FD_OOB"));
        }
        if prev_fd.is_some_and(|p| fd <= p) {
            return Err(String::from("AOT_QUANTUM_CKPT_FD_ORDER"));
        }
        prev_fd = Some(fd);
        let path_bytes = r.bytes_u32()?;
        let path = core::str::from_utf8(path_bytes)
            .map_err(|_| String::from("AOT_QUANTUM_CKPT_FD_BAD_UTF8"))?;
        let norm = normalize_drive_key(path)?;
        if norm != path {
            return Err(String::from("AOT_QUANTUM_CKPT_FD_NONCANONICAL_PATH"));
        }
        let offset = r.u64()?;
        if offset > i64::MAX as u64 {
            return Err(String::from("AOT_QUANTUM_CKPT_FD_OFFSET_OOB"));
        }
        open_fds.insert(fd, (norm, offset));
    }

    if r.pos != bytes.len() {
        return Err(String::from("AOT_QUANTUM_CKPT_TRAILING_BYTES"));
    }

    Ok(AotQuantumSnapshot {
        memory_len,
        started,
        halted,
        exit_code,
        depth,
        grow_refused,
        globals,
        tables,
        dropped_data,
        call_stack,
        stdin_buf,
        stdout_hash,
        stderr_hash,
        open_fds,
    })
}

// --- `CHQA` Witness Codec for `wasi-sp1-quantum-aot` ----------------------------------------

/// Encode a `CHQA` binary witness for the Mode B `wasi-sp1-quantum-aot` SP1 guest.
#[allow(clippy::too_many_arguments)]
pub fn encode_aot_quantum_witness(
    max_memory_bytes: u64,
    step_index: u64,
    max_step_fuel: u64,
    prev_ram: &[u8],
    prev_checkpoint: Option<&[u8]>,
    stdin_chunk: &[u8],
    drive_files: &BTreeMap<String, Vec<u8>>,
) -> Vec<u8> {
    let ckpt = prev_checkpoint.unwrap_or(&[]);
    let drive_bytes: usize = drive_files.iter().map(|(p, d)| 8 + p.len() + d.len()).sum();
    let mut out = Vec::with_capacity(
        4 + 24 + 16 + prev_ram.len() + ckpt.len() + stdin_chunk.len() + drive_bytes,
    );
    out.extend_from_slice(AOT_QUANTUM_WITNESS_MAGIC);
    out.extend_from_slice(&max_memory_bytes.to_le_bytes());
    out.extend_from_slice(&step_index.to_le_bytes());
    out.extend_from_slice(&max_step_fuel.to_le_bytes());
    out.extend_from_slice(&(prev_ram.len() as u32).to_le_bytes());
    out.extend_from_slice(prev_ram);
    out.extend_from_slice(&(ckpt.len() as u32).to_le_bytes());
    out.extend_from_slice(ckpt);
    out.extend_from_slice(&(stdin_chunk.len() as u32).to_le_bytes());
    out.extend_from_slice(stdin_chunk);
    out.extend_from_slice(&(drive_files.len() as u32).to_le_bytes());
    for (path, data) in drive_files {
        out.extend_from_slice(&(path.len() as u32).to_le_bytes());
        out.extend_from_slice(path.as_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
    }
    out
}

/// Decode a `CHQA` binary witness for the Mode B `wasi-sp1-quantum-aot` SP1 guest.
pub fn decode_aot_quantum_witness(bytes: &[u8]) -> Result<AotQuantumWitness<'_>, String> {
    let mut r = BinReader::new(bytes);
    if r.take(4)? != AOT_QUANTUM_WITNESS_MAGIC {
        return Err(String::from("AOT_QUANTUM_WITNESS_BAD_MAGIC"));
    }
    let max_memory_bytes = r.u64()?;
    let step_index = r.u64()?;
    let max_step_fuel = r.u64()?;
    let prev_ram = r.bytes_u32()?;
    let ckpt = r.bytes_u32()?;
    let stdin_chunk = r.bytes_u32()?;
    let drive_count = r.u32()? as usize;
    let mut drive_files = BTreeMap::new();
    for _ in 0..drive_count {
        let path_bytes = r.bytes_u32()?;
        let path = core::str::from_utf8(path_bytes)
            .map_err(|_| String::from("AOT_QUANTUM_WITNESS_BAD_DRIVE_PATH_UTF8"))?;
        let data = r.bytes_u32()?.to_vec();
        if drive_files.insert(String::from(path), data).is_some() {
            return Err(String::from("AOT_QUANTUM_WITNESS_DUPLICATE_DRIVE_PATH"));
        }
    }
    if r.pos != bytes.len() {
        return Err(String::from("AOT_QUANTUM_WITNESS_TRAILING_BYTES"));
    }
    Ok(AotQuantumWitness {
        max_memory_bytes,
        step_index,
        max_step_fuel,
        prev_ram,
        prev_checkpoint: if ckpt.is_empty() { None } else { Some(ckpt) },
        stdin_chunk,
        drive_files,
    })
}

// --- Deterministic WASI + `/mnt` Drive Host (shared by `Rv64Sim` & `guest-quantum-aot`) ------

fn mem_read_u32(mem: &[u8], ptr: u32) -> Result<u32, Stop> {
    let start = ptr as usize;
    let end = start.checked_add(4).ok_or(Stop::Trapped)?;
    let slice = mem.get(start..end).ok_or(Stop::Trapped)?;
    Ok(u32::from_le_bytes(slice.try_into().unwrap()))
}

fn mem_write_u32(mem: &mut [u8], ptr: u32, val: u32) -> Result<(), Stop> {
    let start = ptr as usize;
    let end = start.checked_add(4).ok_or(Stop::Trapped)?;
    let slice = mem.get_mut(start..end).ok_or(Stop::Trapped)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn mem_write_u64(mem: &mut [u8], ptr: u32, val: u64) -> Result<(), Stop> {
    let start = ptr as usize;
    let end = start.checked_add(8).ok_or(Stop::Trapped)?;
    let slice = mem.get_mut(start..end).ok_or(Stop::Trapped)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

/// Deterministic WASI + `chronolog_proc.sha256` host for bounded single-quantum AOT execution.
pub struct AotQuantumHost {
    pub stdin: Vec<u8>,
    pub stdin_pos: usize,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub drive_files: BTreeMap<String, Vec<u8>>,
    pub open_fds: BTreeMap<u32, (String, u64)>,
}

impl AotQuantumHost {
    pub fn new(
        stdin: Vec<u8>,
        drive_files: BTreeMap<String, Vec<u8>>,
        open_fds: BTreeMap<u32, (String, u64)>,
    ) -> Self {
        Self {
            stdin,
            stdin_pos: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            drive_files,
            open_fds,
        }
    }

    pub fn unread_stdin(&self) -> Vec<u8> {
        self.stdin[self.stdin_pos..].to_vec()
    }

    fn alloc_fd(&self) -> Option<u32> {
        (4..MAX_QUANTUM_FDS).find(|fd| !self.open_fds.contains_key(fd))
    }

    pub fn call(
        &mut self,
        mem: &mut [u8],
        module: &str,
        field: &str,
        args: &[u64],
    ) -> Result<u32, Stop> {
        let arg_u32 = |i: usize| -> Result<u32, Stop> {
            args.get(i).map(|&v| v as u32).ok_or(Stop::Trapped)
        };
        if module == "chronolog_proc" {
            return match field {
                "sha256" => {
                    let ptr = arg_u32(0)? as usize;
                    let len = arg_u32(1)? as usize;
                    let out_hex_ptr = arg_u32(2)? as usize;
                    let end = ptr.checked_add(len).ok_or(Stop::Trapped)?;
                    let out_end = out_hex_ptr.checked_add(64).ok_or(Stop::Trapped)?;
                    if end > mem.len() || out_end > mem.len() {
                        return Err(Stop::Trapped);
                    }
                    let digest = sha256_bytes(&mem[ptr..end]);
                    let hex_str = hex(&digest);
                    mem[out_hex_ptr..out_end].copy_from_slice(hex_str.as_bytes());
                    Ok(64)
                }
                _ => Err(Stop::Unsupported(format!("{module}.{field}"))),
            };
        }
        if module != "wasi_snapshot_preview1" {
            return Err(Stop::Unsupported(format!("{module}.{field}")));
        }
        match field {
            "proc_exit" => {
                let code = arg_u32(0)? as i32;
                Err(Stop::Exit(code))
            }
            "fd_prestat_get" => {
                let fd = arg_u32(0)? as i32;
                let buf_ptr = arg_u32(1)?;
                if fd != WASI_PREOPEN_MNT_FD {
                    return Ok(WASI_ERRNO_BADF);
                }
                let start = buf_ptr as usize;
                let end = start.checked_add(8).ok_or(Stop::Trapped)?;
                let dst = mem.get_mut(start..end).ok_or(Stop::Trapped)?;
                dst.fill(0);
                dst[0] = 0;
                dst[4..8].copy_from_slice(&(4u32).to_le_bytes());
                Ok(WASI_ERRNO_SUCCESS)
            }
            "fd_prestat_dir_name" => {
                let fd = arg_u32(0)? as i32;
                let path_ptr = arg_u32(1)? as usize;
                let path_len = arg_u32(2)? as usize;
                if fd != WASI_PREOPEN_MNT_FD {
                    return Ok(WASI_ERRNO_BADF);
                }
                let name = b"/mnt";
                let n = path_len.min(name.len());
                let end = path_ptr.checked_add(n).ok_or(Stop::Trapped)?;
                let dst = mem.get_mut(path_ptr..end).ok_or(Stop::Trapped)?;
                dst.copy_from_slice(&name[..n]);
                Ok(WASI_ERRNO_SUCCESS)
            }
            "path_open" => {
                let dir_fd = arg_u32(0)? as i32;
                let _dirflags = arg_u32(1)?;
                let path_ptr = arg_u32(2)? as usize;
                let path_len = arg_u32(3)? as usize;
                let oflags = arg_u32(4)?;
                let _rights_base = args.get(5).copied().ok_or(Stop::Trapped)?;
                let _rights_inh = args.get(6).copied().ok_or(Stop::Trapped)?;
                let _fdflags = arg_u32(7)?;
                let out_fd_ptr = arg_u32(8)?;
                if dir_fd != WASI_PREOPEN_MNT_FD {
                    if dir_fd >= 4 && self.open_fds.contains_key(&(dir_fd as u32)) {
                        return Ok(WASI_ERRNO_NOTDIR);
                    }
                    return Ok(WASI_ERRNO_BADF);
                }
                let path_end = path_ptr.checked_add(path_len).ok_or(Stop::Trapped)?;
                let slice = mem.get(path_ptr..path_end).ok_or(Stop::Trapped)?;
                let path_raw = match core::str::from_utf8(slice) {
                    Ok(s) => String::from(s),
                    Err(_) => return Ok(WASI_ERRNO_INVAL),
                };
                let resolved = match resolve_mnt_path(&path_raw) {
                    Ok(p) => p,
                    Err(errno) => return Ok(errno),
                };
                let creat = (oflags & 1) != 0;
                let want_dir = (oflags & 2) != 0;
                let excl = (oflags & 4) != 0;
                let trunc = (oflags & 8) != 0;
                if resolved == "/mnt" {
                    return Ok(if creat || trunc { WASI_ERRNO_ROFS } else { WASI_ERRNO_ISDIR });
                }
                let exists = self.drive_files.contains_key(&resolved);
                if exists && creat && excl {
                    return Ok(WASI_ERRNO_EXIST);
                }
                if creat || trunc {
                    return Ok(WASI_ERRNO_ROFS);
                }
                if !exists {
                    return Ok(WASI_ERRNO_NOENT);
                }
                if want_dir {
                    return Ok(WASI_ERRNO_NOTDIR);
                }
                let Some(new_fd) = self.alloc_fd() else {
                    return Ok(WASI_ERRNO_MFILE);
                };
                mem_write_u32(mem, out_fd_ptr, new_fd)?;
                self.open_fds.insert(new_fd, (resolved, 0));
                Ok(WASI_ERRNO_SUCCESS)
            }
            "fd_read" => {
                let fd = arg_u32(0)? as i32;
                let iovs_ptr = arg_u32(1)?;
                let iovs_len = arg_u32(2)?;
                let nread_ptr = arg_u32(3)?;
                if fd == 0 {
                    let mut total: u32 = 0;
                    for i in 0..iovs_len {
                        let entry = iovs_ptr
                            .checked_add(i.checked_mul(8).ok_or(Stop::Trapped)?)
                            .ok_or(Stop::Trapped)?;
                        let buf_ptr = mem_read_u32(mem, entry)?;
                        let buf_len =
                            mem_read_u32(mem, entry.checked_add(4).ok_or(Stop::Trapped)?)?;
                        let start = buf_ptr as usize;
                        let end = start.checked_add(buf_len as usize).ok_or(Stop::Trapped)?;
                        if end > mem.len() {
                            return Err(Stop::Trapped);
                        }
                        let avail = self.stdin.len().saturating_sub(self.stdin_pos);
                        let take = (buf_len as usize).min(avail);
                        if take > 0 {
                            mem[start..start + take].copy_from_slice(
                                &self.stdin[self.stdin_pos..self.stdin_pos + take],
                            );
                            self.stdin_pos += take;
                            total = total.checked_add(take as u32).ok_or(Stop::Trapped)?;
                        }
                        if take < buf_len as usize {
                            break;
                        }
                    }
                    mem_write_u32(mem, nread_ptr, total)?;
                    return Ok(WASI_ERRNO_SUCCESS);
                }
                if fd < 4 {
                    return Ok(WASI_ERRNO_BADF);
                }
                let Some((path, offset)) = self.open_fds.get_mut(&(fd as u32)) else {
                    return Ok(WASI_ERRNO_BADF);
                };
                let Some(file_bytes) = self.drive_files.get(path.as_str()) else {
                    return Ok(WASI_ERRNO_BADF);
                };
                let mut total: u32 = 0;
                for i in 0..iovs_len {
                    let entry = iovs_ptr
                        .checked_add(i.checked_mul(8).ok_or(Stop::Trapped)?)
                        .ok_or(Stop::Trapped)?;
                    let buf_ptr = mem_read_u32(mem, entry)?;
                    let buf_len =
                        mem_read_u32(mem, entry.checked_add(4).ok_or(Stop::Trapped)?)?;
                    let start = buf_ptr as usize;
                    let end = start.checked_add(buf_len as usize).ok_or(Stop::Trapped)?;
                    if end > mem.len() {
                        return Err(Stop::Trapped);
                    }
                    let pos = (*offset).min(file_bytes.len() as u64) as usize;
                    let avail = file_bytes.len().saturating_sub(pos);
                    let take = (buf_len as usize).min(avail);
                    if take > 0 {
                        mem[start..start + take].copy_from_slice(&file_bytes[pos..pos + take]);
                        *offset = offset.saturating_add(take as u64);
                        total = total.checked_add(take as u32).ok_or(Stop::Trapped)?;
                    }
                    if take < buf_len as usize {
                        break;
                    }
                }
                mem_write_u32(mem, nread_ptr, total)?;
                Ok(WASI_ERRNO_SUCCESS)
            }
            "fd_pread" => {
                let fd = arg_u32(0)? as i32;
                let iovs_ptr = arg_u32(1)?;
                let iovs_len = arg_u32(2)?;
                let pread_off = args.get(3).copied().ok_or(Stop::Trapped)?;
                let nread_ptr = arg_u32(4)?;
                if fd < 4 {
                    return Ok(WASI_ERRNO_BADF);
                }
                if pread_off > i64::MAX as u64 {
                    return Ok(WASI_ERRNO_INVAL);
                }
                let Some((path, _)) = self.open_fds.get(&(fd as u32)) else {
                    return Ok(WASI_ERRNO_BADF);
                };
                let Some(file_bytes) = self.drive_files.get(path.as_str()) else {
                    return Ok(WASI_ERRNO_BADF);
                };
                let mut cur = pread_off;
                let mut total: u32 = 0;
                for i in 0..iovs_len {
                    let entry = iovs_ptr
                        .checked_add(i.checked_mul(8).ok_or(Stop::Trapped)?)
                        .ok_or(Stop::Trapped)?;
                    let buf_ptr = mem_read_u32(mem, entry)?;
                    let buf_len =
                        mem_read_u32(mem, entry.checked_add(4).ok_or(Stop::Trapped)?)?;
                    let start = buf_ptr as usize;
                    let end = start.checked_add(buf_len as usize).ok_or(Stop::Trapped)?;
                    if end > mem.len() {
                        return Err(Stop::Trapped);
                    }
                    let pos = cur.min(file_bytes.len() as u64) as usize;
                    let avail = file_bytes.len().saturating_sub(pos);
                    let take = (buf_len as usize).min(avail);
                    if take > 0 {
                        mem[start..start + take].copy_from_slice(&file_bytes[pos..pos + take]);
                        cur = cur.saturating_add(take as u64);
                        total = total.checked_add(take as u32).ok_or(Stop::Trapped)?;
                    }
                    if take < buf_len as usize {
                        break;
                    }
                }
                mem_write_u32(mem, nread_ptr, total)?;
                Ok(WASI_ERRNO_SUCCESS)
            }
            "fd_seek" => {
                let fd = arg_u32(0)? as i32;
                let delta = args.get(1).copied().ok_or(Stop::Trapped)? as i64;
                let whence = arg_u32(2)?;
                let newoffset_ptr = arg_u32(3)?;
                if fd < 4 {
                    return Ok(WASI_ERRNO_BADF);
                }
                let Some((path, offset)) = self.open_fds.get_mut(&(fd as u32)) else {
                    return Ok(WASI_ERRNO_BADF);
                };
                let Some(file_bytes) = self.drive_files.get(path.as_str()) else {
                    return Ok(WASI_ERRNO_BADF);
                };
                let base = match whence {
                    0 => Some(0i64),
                    1 => Some(*offset as i64),
                    2 => i64::try_from(file_bytes.len()).ok(),
                    _ => None,
                };
                let Some(next) = base.and_then(|b| b.checked_add(delta)).filter(|&n| n >= 0) else {
                    return Ok(WASI_ERRNO_INVAL);
                };
                *offset = next as u64;
                mem_write_u64(mem, newoffset_ptr, *offset)?;
                Ok(WASI_ERRNO_SUCCESS)
            }
            "fd_tell" => {
                let fd = arg_u32(0)? as i32;
                let offset_ptr = arg_u32(1)?;
                if fd < 4 {
                    return Ok(WASI_ERRNO_BADF);
                }
                let Some((_, offset)) = self.open_fds.get(&(fd as u32)) else {
                    return Ok(WASI_ERRNO_BADF);
                };
                mem_write_u64(mem, offset_ptr, *offset)?;
                Ok(WASI_ERRNO_SUCCESS)
            }
            "fd_write" => {
                let fd = arg_u32(0)? as i32;
                let iovs_ptr = arg_u32(1)?;
                let iovs_len = arg_u32(2)?;
                let nwritten_ptr = arg_u32(3)?;
                if fd != 1 && fd != 2 {
                    return Ok(WASI_ERRNO_BADF);
                }
                let mut total: u32 = 0;
                for i in 0..iovs_len {
                    let entry = iovs_ptr
                        .checked_add(i.checked_mul(8).ok_or(Stop::Trapped)?)
                        .ok_or(Stop::Trapped)?;
                    let buf_ptr = mem_read_u32(mem, entry)?;
                    let buf_len =
                        mem_read_u32(mem, entry.checked_add(4).ok_or(Stop::Trapped)?)?;
                    let start = buf_ptr as usize;
                    let end = start.checked_add(buf_len as usize).ok_or(Stop::Trapped)?;
                    let slice = mem.get(start..end).ok_or(Stop::Trapped)?;
                    if fd == 1 {
                        self.stdout.extend_from_slice(slice);
                    } else {
                        self.stderr.extend_from_slice(slice);
                    }
                    total = total.checked_add(buf_len).ok_or(Stop::Trapped)?;
                }
                mem_write_u32(mem, nwritten_ptr, total)?;
                Ok(WASI_ERRNO_SUCCESS)
            }
            "args_sizes_get" | "environ_sizes_get" => {
                let count_ptr = arg_u32(0)?;
                let buf_size_ptr = arg_u32(1)?;
                mem_write_u32(mem, count_ptr, 0)?;
                mem_write_u32(mem, buf_size_ptr, 0)?;
                Ok(WASI_ERRNO_SUCCESS)
            }
            "args_get" | "environ_get" | "sched_yield" => Ok(WASI_ERRNO_SUCCESS),
            "clock_time_get" => {
                let time_out_ptr = arg_u32(2)?;
                mem_write_u64(mem, time_out_ptr, 0)?;
                Ok(WASI_ERRNO_SUCCESS)
            }
            "clock_res_get" => {
                let res_out_ptr = arg_u32(1)?;
                mem_write_u64(mem, res_out_ptr, 1_000_000)?;
                Ok(WASI_ERRNO_SUCCESS)
            }
            "fd_fdstat_get" => {
                let fd = arg_u32(0)? as i32;
                let buf_ptr = arg_u32(1)? as usize;
                let end = buf_ptr.checked_add(24).ok_or(Stop::Trapped)?;
                if (0..=2).contains(&fd) {
                    let dst = mem.get_mut(buf_ptr..end).ok_or(Stop::Trapped)?;
                    dst.fill(0);
                    dst[0] = WASI_FILETYPE_CHARACTER_DEVICE;
                    Ok(WASI_ERRNO_SUCCESS)
                } else if fd == WASI_PREOPEN_MNT_FD {
                    let dst = mem.get_mut(buf_ptr..end).ok_or(Stop::Trapped)?;
                    dst.fill(0);
                    dst[0] = WASI_FILETYPE_DIRECTORY;
                    dst[8..16].copy_from_slice(&WASI_RO_DIR_RIGHTS.to_le_bytes());
                    dst[16..24].copy_from_slice(&WASI_RO_FILE_RIGHTS.to_le_bytes());
                    Ok(WASI_ERRNO_SUCCESS)
                } else if fd >= 4 && self.open_fds.contains_key(&(fd as u32)) {
                    let dst = mem.get_mut(buf_ptr..end).ok_or(Stop::Trapped)?;
                    dst.fill(0);
                    dst[0] = WASI_FILETYPE_REGULAR_FILE;
                    dst[8..16].copy_from_slice(&WASI_RO_FILE_RIGHTS.to_le_bytes());
                    Ok(WASI_ERRNO_SUCCESS)
                } else {
                    Ok(WASI_ERRNO_BADF)
                }
            }
            "fd_filestat_get" => {
                let fd = arg_u32(0)? as i32;
                let buf_ptr = arg_u32(1)? as usize;
                let end = buf_ptr.checked_add(64).ok_or(Stop::Trapped)?;
                let (ft, size) = if (0..=2).contains(&fd) {
                    (WASI_FILETYPE_CHARACTER_DEVICE, 0u64)
                } else if fd == WASI_PREOPEN_MNT_FD {
                    (WASI_FILETYPE_DIRECTORY, 0u64)
                } else if fd >= 4 {
                    let Some((path, _)) = self.open_fds.get(&(fd as u32)) else {
                        return Ok(WASI_ERRNO_BADF);
                    };
                    let Some(file_bytes) = self.drive_files.get(path.as_str()) else {
                        return Ok(WASI_ERRNO_BADF);
                    };
                    (WASI_FILETYPE_REGULAR_FILE, file_bytes.len() as u64)
                } else {
                    return Ok(WASI_ERRNO_BADF);
                };
                let dst = mem.get_mut(buf_ptr..end).ok_or(Stop::Trapped)?;
                dst.fill(0);
                dst[16] = ft;
                dst[24..32].copy_from_slice(&1u64.to_le_bytes());
                dst[32..40].copy_from_slice(&size.to_le_bytes());
                Ok(WASI_ERRNO_SUCCESS)
            }
            "fd_close" => {
                let fd = arg_u32(0)? as i32;
                if (0..=2).contains(&fd)
                    || (fd >= 4 && self.open_fds.remove(&(fd as u32)).is_some())
                {
                    Ok(WASI_ERRNO_SUCCESS)
                } else {
                    Ok(WASI_ERRNO_BADF)
                }
            }
            _ => Err(Stop::Unsupported(format!("{module}.{field}"))),
        }
    }
}

// --- `#![no_std]` Hardware-Exact RV64IM Simulator (`Rv64Sim`) for AOT Quantum Execution ------

const SIM_CODE_BASE: u64 = 0x1000_0000;
const SIM_BR_TABLES_BASE: u64 = 0x1800_0000;
const SIM_GLOBALS_BASE: u64 = 0x1900_0000;
const SIM_RESUME_PLAN_BASE: u64 = 0x1A00_0000;
const SIM_HOST_ABI_BASE: u64 = 0x2000_0000;
const SIM_HOST_TRAMPOLINE_BASE: u64 = 0x2000_1000;
const SIM_CTX_BASE: u64 = 0x3000_0000;
const SIM_HOST_STACK_BASE: u64 = 0x4000_0000;
const SIM_HOST_STACK_SIZE: usize = 64 * 1024;
const SIM_WASM_STACK_BASE: u64 = 0x5000_0000;
const SIM_FP_STACK_BASE: u64 = 0x6000_0000;
/// As the guest has it (`FP_STACK_BYTES`).
const SIM_FP_STACK_SIZE: usize = (WASM_MAX_CALL_DEPTH as usize + 4) * QUANTUM_CALL_FRAME_BYTES as usize;
const SIM_LINEAR_MEM_BASE: u64 = 0x8000_0000;
const SIM_EXIT_SENTINEL_PC: u64 = 0xFFFF_FFFF_FFFF_FFF0;

struct Rv64Sim<'a> {
    module: &'a CompiledModule,
    image: &'a Rv64Image,
    cfg: Rv64Config,
    ctx_mem: [u8; 160],
    host_stack: Vec<u8>,
    wasm_stack: Vec<u8>,
    fp_stack: Vec<u8>,
    resume_plan: Vec<u8>,
    linear_mem: Vec<u8>,
    globals: Vec<[u8; 16]>,
    tables: Vec<Vec<Option<u32>>>,
    dropped_data: Vec<bool>,
    last_stop: Option<Stop>,
    rv64_instructions: u64,
    host_helper_calls: u64,
}

impl<'a> Rv64Sim<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        module: &'a CompiledModule,
        image: &'a Rv64Image,
        cfg: Rv64Config,
        linear_mem: Vec<u8>,
        globals: Vec<[u8; 16]>,
        tables: Vec<Vec<Option<u32>>>,
        dropped_data: Vec<bool>,
    ) -> Self {
        let mut sim = Self {
            module,
            image,
            cfg,
            ctx_mem: [0u8; 160],
            host_stack: vec![0u8; SIM_HOST_STACK_SIZE],
            wasm_stack: vec![0u8; (crate::sp1_elf::stack_bytes(&module.funcs) as usize).next_multiple_of(8)],
            fp_stack: vec![0u8; SIM_FP_STACK_SIZE],
            resume_plan: Vec::new(),
            linear_mem,
            globals,
            tables,
            dropped_data,
            last_stop: None,
            rv64_instructions: 0,
            host_helper_calls: 0,
        };
        sim.sync_mem_ctx();
        sim.write_ctx_u64(ctx_off::SP_WASM, SIM_WASM_STACK_BASE);
        sim.write_ctx_u64(ctx_off::FP_STACK, SIM_FP_STACK_BASE);
        sim.write_ctx_u64(ctx_off::BR_TABLES_BASE, SIM_BR_TABLES_BASE);
        sim.write_ctx_u64(ctx_off::GLOBALS_BASE, SIM_GLOBALS_BASE);
        sim
    }

    fn sync_mem_ctx(&mut self) {
        self.write_ctx_u64(ctx_off::MEM_BASE, SIM_LINEAR_MEM_BASE);
        self.write_ctx_u64(ctx_off::MEM_SIZE, self.linear_mem.len() as u64);
    }

    fn read_ctx_u64(&self, off: i32) -> u64 {
        let o = off as usize;
        u64::from_le_bytes(self.ctx_mem[o..o + 8].try_into().unwrap())
    }
    fn read_ctx_i64(&self, off: i32) -> i64 {
        self.read_ctx_u64(off) as i64
    }
    fn write_ctx_u64(&mut self, off: i32, val: u64) {
        let o = off as usize;
        self.ctx_mem[o..o + 8].copy_from_slice(&val.to_le_bytes());
    }
    fn write_ctx_i64(&mut self, off: i32, val: i64) {
        self.write_ctx_u64(off, val as u64);
    }

    fn check_align(&self, addr: u64, size: usize, is_linear: bool) {
        if !self.cfg.unaligned_memory && is_linear && size > 1 {
            assert_eq!(
                addr % (size as u64),
                0,
                "UNALIGNED RV64IM access size={size} addr=0x{addr:x} with unaligned_memory=false"
            );
        }
    }

    fn mem_read_bytes(&self, addr: u64, len: usize) -> Vec<u8> {
        if addr >= SIM_LINEAR_MEM_BASE && addr < SIM_LINEAR_MEM_BASE + self.linear_mem.len() as u64 {
            self.check_align(addr, len, true);
            let o = (addr - SIM_LINEAR_MEM_BASE) as usize;
            return self.linear_mem[o..o + len].to_vec();
        }
        if addr >= SIM_FP_STACK_BASE && addr < SIM_FP_STACK_BASE + self.fp_stack.len() as u64 {
            let o = (addr - SIM_FP_STACK_BASE) as usize;
            return self.fp_stack[o..o + len].to_vec();
        }
        if addr >= SIM_WASM_STACK_BASE && addr < SIM_WASM_STACK_BASE + self.wasm_stack.len() as u64 {
            let o = (addr - SIM_WASM_STACK_BASE) as usize;
            return self.wasm_stack[o..o + len].to_vec();
        }
        if addr >= SIM_HOST_STACK_BASE && addr < SIM_HOST_STACK_BASE + self.host_stack.len() as u64 {
            let o = (addr - SIM_HOST_STACK_BASE) as usize;
            return self.host_stack[o..o + len].to_vec();
        }
        if addr >= SIM_CTX_BASE && addr < SIM_CTX_BASE + self.ctx_mem.len() as u64 {
            let o = (addr - SIM_CTX_BASE) as usize;
            return self.ctx_mem[o..o + len].to_vec();
        }
        if addr >= SIM_RESUME_PLAN_BASE && addr < SIM_RESUME_PLAN_BASE + self.resume_plan.len() as u64 {
            let o = (addr - SIM_RESUME_PLAN_BASE) as usize;
            return self.resume_plan[o..o + len].to_vec();
        }
        if (SIM_HOST_ABI_BASE..SIM_HOST_ABI_BASE + 256).contains(&addr) {
            assert_eq!(len, 8);
            let idx = (addr - SIM_HOST_ABI_BASE) / 8;
            let tramp = SIM_HOST_TRAMPOLINE_BASE + idx * 4;
            return tramp.to_le_bytes().to_vec();
        }
        if addr >= SIM_BR_TABLES_BASE
            && addr < SIM_BR_TABLES_BASE + (self.image.br_table_offsets.len() * 4) as u64
        {
            let o = (addr - SIM_BR_TABLES_BASE) as usize;
            let mut out = Vec::with_capacity(len);
            for i in 0..len {
                let w = self.image.br_table_offsets[(o + i) / 4];
                out.push(((w >> (((o + i) % 4) * 8)) & 0xff) as u8);
            }
            return out;
        }
        if addr >= SIM_GLOBALS_BASE && addr < SIM_GLOBALS_BASE + (self.globals.len() * 16) as u64 {
            let o = (addr - SIM_GLOBALS_BASE) as usize;
            let g = o / 16;
            let off = o % 16;
            return self.globals[g][off..off + len].to_vec();
        }
        if addr >= SIM_CODE_BASE && addr < SIM_CODE_BASE + (self.image.words.len() * 4) as u64 {
            let o = (addr - SIM_CODE_BASE) as usize;
            let mut out = Vec::with_capacity(len);
            for i in 0..len {
                let w = self.image.words[(o + i) / 4];
                out.push(((w >> (((o + i) % 4) * 8)) & 0xff) as u8);
            }
            return out;
        }
        panic!("RV64IM AOT read out of mapped memory: addr=0x{addr:x} len={len}");
    }

    fn mem_write_bytes(&mut self, addr: u64, bytes: &[u8]) {
        let len = bytes.len();
        if addr >= SIM_LINEAR_MEM_BASE
            && addr + len as u64 <= SIM_LINEAR_MEM_BASE + self.linear_mem.len() as u64
        {
            self.check_align(addr, len, true);
            let o = (addr - SIM_LINEAR_MEM_BASE) as usize;
            self.linear_mem[o..o + len].copy_from_slice(bytes);
            return;
        }
        if addr >= SIM_FP_STACK_BASE
            && addr + len as u64 <= SIM_FP_STACK_BASE + self.fp_stack.len() as u64
        {
            let o = (addr - SIM_FP_STACK_BASE) as usize;
            self.fp_stack[o..o + len].copy_from_slice(bytes);
            return;
        }
        if addr >= SIM_WASM_STACK_BASE
            && addr + len as u64 <= SIM_WASM_STACK_BASE + self.wasm_stack.len() as u64
        {
            let o = (addr - SIM_WASM_STACK_BASE) as usize;
            self.wasm_stack[o..o + len].copy_from_slice(bytes);
            return;
        }
        if addr >= SIM_HOST_STACK_BASE
            && addr + len as u64 <= SIM_HOST_STACK_BASE + self.host_stack.len() as u64
        {
            let o = (addr - SIM_HOST_STACK_BASE) as usize;
            self.host_stack[o..o + len].copy_from_slice(bytes);
            return;
        }
        if addr >= SIM_CTX_BASE && addr + len as u64 <= SIM_CTX_BASE + self.ctx_mem.len() as u64 {
            let o = (addr - SIM_CTX_BASE) as usize;
            self.ctx_mem[o..o + len].copy_from_slice(bytes);
            return;
        }
        if addr >= SIM_GLOBALS_BASE
            && addr + len as u64 <= SIM_GLOBALS_BASE + (self.globals.len() * 16) as u64
        {
            let o = (addr - SIM_GLOBALS_BASE) as usize;
            let g = o / 16;
            let off = o % 16;
            self.globals[g][off..off + len].copy_from_slice(bytes);
            return;
        }
        panic!("RV64IM AOT write out of mapped memory: addr=0x{addr:x} len={len}");
    }

    fn execute(&mut self, target_pc_off: u64, host: &mut AotQuantumHost) -> u64 {
        let mut regs = [0u64; 32];
        regs[1] = SIM_EXIT_SENTINEL_PC; // ra
        regs[2] = SIM_HOST_STACK_BASE + SIM_HOST_STACK_SIZE as u64; // sp
        regs[10] = SIM_HOST_ABI_BASE; // a0
        regs[11] = SIM_CTX_BASE; // a1
        regs[12] = target_pc_off; // a2
        let mut pc = SIM_CODE_BASE + u64::from(self.image.entry_trampoline_off);

        loop {
            if pc == SIM_EXIT_SENTINEL_PC {
                break;
            }
            if (SIM_HOST_TRAMPOLINE_BASE..SIM_HOST_TRAMPOLINE_BASE + 256).contains(&pc) {
                let abi_off = (((pc - SIM_HOST_TRAMPOLINE_BASE) / 4) * 8) as i32;
                self.host_helper_calls += 1;
                let ret = self.dispatch_host_abi(abi_off, &regs, host);
                // Clobber caller-saved regs (`t0..t6`, `a1..a7`) to catch ABI bugs.
                for &r in &[5usize, 6, 7, 11, 12, 13, 14, 15, 16, 17, 28, 29, 30, 31] {
                    regs[r] = 0xDEAD_BEEF_CAFE_0000 ^ (r as u64);
                }
                regs[10] = ret;
                pc = regs[1];
                continue;
            }

            assert!(
                pc >= SIM_CODE_BASE && (pc - SIM_CODE_BASE).is_multiple_of(4),
                "bad RV64IM pc=0x{pc:x}"
            );
            let word = self.image.words[((pc - SIM_CODE_BASE) / 4) as usize];
            self.rv64_instructions += 1;

            let opcode = word & 0x7f;
            let rd = ((word >> 7) & 0x1f) as usize;
            let funct3 = (word >> 12) & 0x7;
            let rs1 = ((word >> 15) & 0x1f) as usize;
            let rs2 = ((word >> 20) & 0x1f) as usize;
            let funct7 = (word >> 25) & 0x7f;

            let mut next_pc = pc + 4;
            match opcode {
                0x37 => regs[rd] = ((word & 0xffff_f000) as i32) as i64 as u64,
                0x17 => regs[rd] = pc.wrapping_add(((word & 0xffff_f000) as i32) as i64 as u64),
                0x6f => {
                    let imm = (((word >> 31) & 1) << 20)
                        | (((word >> 12) & 0xff) << 12)
                        | (((word >> 20) & 1) << 11)
                        | (((word >> 21) & 0x3ff) << 1);
                    let simm = ((imm << 11) as i32 >> 11) as i64;
                    regs[rd] = next_pc;
                    next_pc = pc.wrapping_add(simm as u64);
                }
                0x67 => {
                    let imm = ((word as i32) >> 20) as i64;
                    let target = regs[rs1].wrapping_add(imm as u64) & !1;
                    regs[rd] = next_pc;
                    next_pc = target;
                }
                0x63 => {
                    let imm = (((word >> 31) & 1) << 12)
                        | (((word >> 7) & 1) << 11)
                        | (((word >> 25) & 0x3f) << 5)
                        | (((word >> 8) & 0xf) << 1);
                    let simm = ((imm << 19) as i32 >> 19) as i64;
                    let take = match funct3 {
                        0 => regs[rs1] == regs[rs2],
                        1 => regs[rs1] != regs[rs2],
                        4 => (regs[rs1] as i64) < (regs[rs2] as i64),
                        5 => (regs[rs1] as i64) >= (regs[rs2] as i64),
                        6 => regs[rs1] < regs[rs2],
                        7 => regs[rs1] >= regs[rs2],
                        _ => panic!("bad branch funct3={funct3}"),
                    };
                    if take {
                        next_pc = pc.wrapping_add(simm as u64);
                    }
                }
                0x03 => {
                    let imm = ((word as i32) >> 20) as i64;
                    let addr = regs[rs1].wrapping_add(imm as u64);
                    regs[rd] = match funct3 {
                        0 => i64::from(self.mem_read_bytes(addr, 1)[0] as i8) as u64,
                        1 => {
                            let b = self.mem_read_bytes(addr, 2);
                            i64::from(i16::from_le_bytes([b[0], b[1]])) as u64
                        }
                        2 => {
                            let b = self.mem_read_bytes(addr, 4);
                            i64::from(i32::from_le_bytes(b.try_into().unwrap())) as u64
                        }
                        3 => {
                            let b = self.mem_read_bytes(addr, 8);
                            u64::from_le_bytes(b.try_into().unwrap())
                        }
                        4 => u64::from(self.mem_read_bytes(addr, 1)[0]),
                        5 => {
                            let b = self.mem_read_bytes(addr, 2);
                            u64::from(u16::from_le_bytes([b[0], b[1]]))
                        }
                        6 => {
                            let b = self.mem_read_bytes(addr, 4);
                            u64::from(u32::from_le_bytes(b.try_into().unwrap()))
                        }
                        _ => panic!("bad load funct3={funct3}"),
                    };
                }
                0x23 => {
                    let imm = (((word >> 25) & 0x7f) << 5) | ((word >> 7) & 0x1f);
                    let simm = ((imm << 20) as i32 >> 20) as i64;
                    let addr = regs[rs1].wrapping_add(simm as u64);
                    let v = regs[rs2];
                    match funct3 {
                        0 => self.mem_write_bytes(addr, &[v as u8]),
                        1 => self.mem_write_bytes(addr, &(v as u16).to_le_bytes()),
                        2 => self.mem_write_bytes(addr, &(v as u32).to_le_bytes()),
                        3 => self.mem_write_bytes(addr, &v.to_le_bytes()),
                        _ => panic!("bad store funct3={funct3}"),
                    }
                }
                0x13 => {
                    let imm = ((word as i32) >> 20) as i64;
                    let shamt = (word >> 20) & 0x3f;
                    let a = regs[rs1];
                    regs[rd] = match funct3 {
                        0 => a.wrapping_add(imm as u64),
                        1 => a << shamt,
                        2 => u64::from((a as i64) < imm),
                        3 => u64::from(a < (imm as u64)),
                        4 => a ^ (imm as u64),
                        5 => {
                            if (word >> 30) & 1 != 0 {
                                ((a as i64) >> shamt) as u64
                            } else {
                                a >> shamt
                            }
                        }
                        6 => a | (imm as u64),
                        7 => a & (imm as u64),
                        _ => unreachable!(),
                    };
                }
                0x1b => {
                    let imm = (word as i32) >> 20;
                    let shamt = (word >> 20) & 0x1f;
                    let a = regs[rs1] as i32;
                    let res = match funct3 {
                        0 => a.wrapping_add(imm),
                        1 => a.wrapping_shl(shamt),
                        5 => {
                            if (word >> 30) & 1 != 0 {
                                a.wrapping_shr(shamt)
                            } else {
                                (a as u32).wrapping_shr(shamt) as i32
                            }
                        }
                        _ => panic!("bad op-imm-32 funct3={funct3}"),
                    };
                    regs[rd] = i64::from(res) as u64;
                }
                0x33 => {
                    let (a, b) = (regs[rs1], regs[rs2]);
                    regs[rd] = match (funct7, funct3) {
                        (0x00, 0) => a.wrapping_add(b),
                        (0x20, 0) => a.wrapping_sub(b),
                        (0x00, 1) => a << (b & 63),
                        (0x00, 2) => u64::from((a as i64) < (b as i64)),
                        (0x00, 3) => u64::from(a < b),
                        (0x00, 4) => a ^ b,
                        (0x00, 5) => a >> (b & 63),
                        (0x20, 5) => ((a as i64) >> (b & 63)) as u64,
                        (0x00, 6) => a | b,
                        (0x00, 7) => a & b,
                        (0x01, 0) => a.wrapping_mul(b),
                        (0x01, 4) => {
                            let (ai, bi) = (a as i64, b as i64);
                            if bi == 0 {
                                u64::MAX
                            } else if ai == i64::MIN && bi == -1 {
                                ai as u64
                            } else {
                                ai.wrapping_div(bi) as u64
                            }
                        }
                        (0x01, 5) => {
                            if b == 0 {
                                u64::MAX
                            } else {
                                a / b
                            }
                        }
                        (0x01, 6) => {
                            let (ai, bi) = (a as i64, b as i64);
                            if bi == 0 {
                                a
                            } else if ai == i64::MIN && bi == -1 {
                                0
                            } else {
                                ai.wrapping_rem(bi) as u64
                            }
                        }
                        (0x01, 7) => {
                            if b == 0 {
                                a
                            } else {
                                a % b
                            }
                        }
                        _ => panic!("bad OP funct7=0x{funct7:x} funct3={funct3}"),
                    };
                }
                0x3b => {
                    let (a, b) = (regs[rs1] as i32, regs[rs2] as i32);
                    let (au, bu) = (a as u32, b as u32);
                    let res = match (funct7, funct3) {
                        (0x00, 0) => a.wrapping_add(b),
                        (0x20, 0) => a.wrapping_sub(b),
                        (0x00, 1) => a.wrapping_shl(bu & 31),
                        (0x00, 5) => au.wrapping_shr(bu & 31) as i32,
                        (0x20, 5) => a.wrapping_shr(bu & 31),
                        (0x01, 0) => a.wrapping_mul(b),
                        (0x01, 4) => {
                            if b == 0 {
                                -1
                            } else if a == i32::MIN && b == -1 {
                                a
                            } else {
                                a.wrapping_div(b)
                            }
                        }
                        (0x01, 5) => {
                            if bu == 0 {
                                -1
                            } else {
                                (au / bu) as i32
                            }
                        }
                        (0x01, 6) => {
                            if b == 0 {
                                a
                            } else if a == i32::MIN && b == -1 {
                                0
                            } else {
                                a.wrapping_rem(b)
                            }
                        }
                        (0x01, 7) => {
                            if bu == 0 {
                                a
                            } else {
                                (au % bu) as i32
                            }
                        }
                        _ => panic!("bad OP-32 funct7=0x{funct7:x} funct3={funct3}"),
                    };
                    regs[rd] = i64::from(res) as u64;
                }
                _ => panic!("unsupported RV64IM opcode 0x{opcode:02x} at pc=0x{pc:x}"),
            }
            regs[0] = 0;
            pc = next_pc;
        }

        self.read_ctx_u64(ctx_off::STATUS)
    }

    fn dispatch_host_abi(
        &mut self,
        abi_off: i32,
        regs: &[u64; 32],
        host: &mut AotQuantumHost,
    ) -> u64 {
        let (a0, a1, a2, a3, a4, a5, a6, a7) = (
            regs[10], regs[11], regs[12], regs[13], regs[14], regs[15], regs[16], regs[17],
        );
        match abi_off {
            host_abi_off::CALL_IMPORT => {
                let import_idx = a1 as usize;
                let arg_addr = a2;
                let argc = a3 as usize;
                let ret_addr = a4;
                let retc = a5 as u32;
                let sig = &self.module.types[self.module.imports[import_idx].type_idx as usize];
                let mut args = Vec::with_capacity(argc);
                for i in 0..argc {
                    let b = self.mem_read_bytes(arg_addr + (i as u64) * SLOT_BYTES as u64, 8);
                    let raw = u64::from_le_bytes(b.try_into().unwrap());
                    let v = match sig.params[i] {
                        ValType::I32 => u64::from(raw as u32),
                        ValType::I64 => raw,
                        _ => 0,
                    };
                    args.push(v);
                }
                let imp = &self.module.imports[import_idx];
                let mem: &mut [u8] = if self.module.header.has_memory_export {
                    &mut self.linear_mem
                } else {
                    &mut []
                };
                match host.call(mem, &imp.module, &imp.name, &args) {
                    Ok(v) => {
                        if retc > 0 {
                            self.mem_write_bytes(ret_addr, &i64::from(v as i32).to_le_bytes());
                        }
                        0
                    }
                    Err(stop) => {
                        self.last_stop = Some(stop);
                        2
                    }
                }
            }
            host_abi_off::MEMORY_GROW => {
                let d = u64::from(a1 as u32);
                let cur = (self.linear_mem.len() / PAGE_SIZE) as u64;
                let max_pages = self.module.memory.as_ref().map_or(0, |m| u64::from(m.max_pages));
                if cur.checked_add(d).is_none_or(|next| next > max_pages) {
                    (-1i64) as u64
                } else {
                    self.linear_mem.resize((cur + d) as usize * PAGE_SIZE, 0);
                    self.sync_mem_ctx();
                    cur
                }
            }
            host_abi_off::MEMORY_COPY => {
                let (d, s, n) = (a1 as u32 as usize, a2 as u32 as usize, a3 as u32 as usize);
                if d.checked_add(n).is_none_or(|e| e > self.linear_mem.len())
                    || s.checked_add(n).is_none_or(|e| e > self.linear_mem.len())
                {
                    1
                } else {
                    self.linear_mem.copy_within(s..s + n, d);
                    0
                }
            }
            host_abi_off::MEMORY_FILL => {
                let (d, v, n) = (a1 as u32 as usize, a2 as u8, a3 as u32 as usize);
                if d.checked_add(n).is_none_or(|e| e > self.linear_mem.len()) {
                    1
                } else {
                    self.linear_mem[d..d + n].fill(v);
                    0
                }
            }
            host_abi_off::MEMORY_INIT => {
                let (seg, d, s, n) = (
                    a1 as usize,
                    a2 as u32 as usize,
                    a3 as u32 as usize,
                    a4 as u32 as usize,
                );
                let data: &[u8] = if self.dropped_data[seg] {
                    &[]
                } else {
                    &self.module.data_segments[seg].bytes
                };
                if d.checked_add(n).is_none_or(|e| e > self.linear_mem.len())
                    || s.checked_add(n).is_none_or(|e| e > data.len())
                {
                    1
                } else {
                    self.linear_mem[d..d + n].copy_from_slice(&data[s..s + n]);
                    0
                }
            }
            host_abi_off::DATA_DROP => {
                self.dropped_data[a1 as usize] = true;
                0
            }
            host_abi_off::TABLE_GET => {
                let (table, idx, dst_addr) = (a1 as usize, a2 as u32 as usize, a3);
                let Some(&val) = self.tables[table].get(idx) else {
                    return 1;
                };
                let enc = val.map_or(-1i64, i64::from);
                self.mem_write_bytes(dst_addr, &enc.to_le_bytes());
                0
            }
            host_abi_off::TABLE_SET => {
                let (table, idx, val_addr) = (a1 as usize, a2 as u32 as usize, a3);
                let raw = i64::from_le_bytes(self.mem_read_bytes(val_addr, 8).try_into().unwrap());
                let Some(slot) = self.tables[table].get_mut(idx) else {
                    return 1;
                };
                *slot = if raw < 0 { None } else { Some(raw as u32) };
                0
            }
            host_abi_off::GLOBAL_GET => {
                let (idx, dst_addr) = (a1 as usize, a2);
                let val = self.globals[idx];
                self.mem_write_bytes(dst_addr, &val);
                0
            }
            host_abi_off::GLOBAL_SET => {
                let (idx, src_addr) = (a1 as usize, a2);
                let bytes = self.mem_read_bytes(src_addr, 16);
                self.globals[idx].copy_from_slice(&bytes);
                0
            }
            host_abi_off::CALL_INDIRECT => {
                let (table, idx, type_idx) = (a1 as usize, a2 as u32 as usize, a3 as usize);
                let Some(&Some(target_fn)) = self.tables[table].get(idx) else {
                    return u64::MAX;
                };
                if self.module.types[self.module.func_type_indices[target_fn as usize] as usize]
                    != self.module.types[type_idx]
                {
                    return u64::MAX;
                }
                let num_imports = self.module.imports.len() as u32;
                if target_fn < num_imports {
                    (1u64 << 63) | u64::from(target_fn)
                } else {
                    u64::from(self.image.func_offsets[(target_fn - num_imports) as usize])
                }
            }
            host_abi_off::FLOAT_UN => eval_host_float_un(a0 as u32, a1),
            host_abi_off::FLOAT_BIN => eval_host_float_bin(a0 as u32, a1, a2),
            host_abi_off::CONV => match eval_host_conv(a0 as u32, a1) {
                Ok(v) => {
                    self.mem_write_bytes(a2, &v.to_le_bytes());
                    0
                }
                Err(_) => 1,
            },
            host_abi_off::SIMD_OP => {
                self.dispatch_simd_abi(a1 as u32, a2 as u32, a3, a4, a5, a6, a7)
            }
            other => panic!("unknown HostAbi offset {other}"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_simd_abi(
        &mut self,
        kind: u32,
        sub_and_lane: u32,
        dst_addr: u64,
        a_addr: u64,
        b_addr: u64,
        c_or_off: u64,
        extra: u64,
    ) -> u64 {
        let sub = (sub_and_lane & 0xff) as u8;
        let lane = ((sub_and_lane >> 8) & 0xff) as u8;
        let read_v128 = |s: &Self, addr: u64| -> [u8; 16] {
            s.mem_read_bytes(addr, 16).try_into().unwrap()
        };
        let read_u64 = |s: &Self, addr: u64| -> u64 {
            u64::from_le_bytes(s.mem_read_bytes(addr, 8).try_into().unwrap())
        };
        match kind {
            1 => {
                let addr = read_u64(self, a_addr) as u32;
                let len = simd::simd_mem_bytes(sub);
                let Some(start) = u64::from(addr).checked_add(c_or_off) else { return 1 };
                let Some(end) = start.checked_add(len as u64) else { return 1 };
                if end > self.linear_mem.len() as u64 { return 1; }
                let v = simd::eval_simd_load(sub, &self.linear_mem[start as usize..end as usize]);
                self.mem_write_bytes(dst_addr, &v);
                0
            }
            2 => {
                let addr = read_u64(self, a_addr) as u32;
                let vec = read_v128(self, b_addr);
                let len = simd::simd_mem_bytes(sub);
                let Some(start) = u64::from(addr).checked_add(c_or_off) else { return 1 };
                let Some(end) = start.checked_add(len as u64) else { return 1 };
                if end > self.linear_mem.len() as u64 { return 1; }
                let v = simd::eval_simd_load_lane(
                    sub,
                    lane,
                    vec,
                    &self.linear_mem[start as usize..end as usize],
                );
                self.mem_write_bytes(dst_addr, &v);
                0
            }
            3 => {
                let addr = read_u64(self, dst_addr) as u32;
                let val = read_v128(self, a_addr);
                let Some(start) = u64::from(addr).checked_add(c_or_off) else { return 1 };
                let Some(end) = start.checked_add(16) else { return 1 };
                if end > self.linear_mem.len() as u64 { return 1; }
                self.linear_mem[start as usize..end as usize].copy_from_slice(&val);
                0
            }
            4 => {
                let addr = read_u64(self, dst_addr) as u32;
                let vec = read_v128(self, a_addr);
                let slice = simd::eval_simd_store_lane_slice(sub, lane, &vec);
                let Some(start) = u64::from(addr).checked_add(c_or_off) else { return 1 };
                let Some(end) = start.checked_add(slice.len() as u64) else { return 1 };
                if end > self.linear_mem.len() as u64 { return 1; }
                self.linear_mem[start as usize..end as usize].copy_from_slice(slice);
                0
            }
            5 => {
                let va = read_v128(self, a_addr);
                let vb = read_v128(self, b_addr);
                let mut lanes = [0u8; 16];
                lanes[0..8].copy_from_slice(&c_or_off.to_le_bytes());
                lanes[8..16].copy_from_slice(&extra.to_le_bytes());
                self.mem_write_bytes(dst_addr, &simd::eval_shuffle(va, vb, lanes));
                0
            }
            6 => {
                let sc = read_u64(self, a_addr);
                self.mem_write_bytes(dst_addr, &simd::eval_splat(sub, sc));
                0
            }
            7 => {
                let v = read_v128(self, a_addr);
                let out: u64 = match sub {
                    0x1d => simd::eval_extract_i64(lane, v) as u64,
                    0x1f => u64::from(simd::eval_extract_f32(lane, v)),
                    0x21 => simd::eval_extract_f64(lane, v),
                    _ => i64::from(simd::eval_extract_i32(sub, lane, v)) as u64,
                };
                self.mem_write_bytes(dst_addr, &out.to_le_bytes());
                0
            }
            8 => {
                let v = read_v128(self, a_addr);
                let sc = read_u64(self, b_addr);
                self.mem_write_bytes(dst_addr, &simd::eval_replace_lane(sub, lane, v, sc));
                0
            }
            9 => {
                let v = read_v128(self, a_addr);
                let out = i64::from(simd::eval_to_i32(sub, v));
                self.mem_write_bytes(dst_addr, &out.to_le_bytes());
                0
            }
            10 => {
                let v = read_v128(self, a_addr);
                let sh = read_u64(self, b_addr) as u32;
                self.mem_write_bytes(dst_addr, &simd::eval_shift(sub, v, sh));
                0
            }
            11 => {
                let v = read_v128(self, a_addr);
                self.mem_write_bytes(dst_addr, &simd::eval_unary(sub, v));
                0
            }
            12 => {
                let va = read_v128(self, a_addr);
                let vb = read_v128(self, b_addr);
                self.mem_write_bytes(dst_addr, &simd::eval_binary(sub, va, vb));
                0
            }
            13 => {
                let va = read_v128(self, a_addr);
                let vb = read_v128(self, b_addr);
                let vm = read_v128(self, c_or_off);
                self.mem_write_bytes(dst_addr, &simd::eval_bitselect(va, vb, vm));
                0
            }
            _ => 1,
        }
    }

    /// Capture the exact paused `call_stack` from `fp_stack` + `ctx` after `AOT_YIELD_FUEL`.
    fn capture_call_stack(&self) -> Result<Vec<AotCallFrame>, String> {
        let fp_top = self.read_ctx_u64(ctx_off::FP_STACK);
        if fp_top < SIM_FP_STACK_BASE + QUANTUM_CALL_FRAME_BYTES as u64 {
            return Err(String::from("AOT_QUANTUM_FP_STACK_UNDERFLOW"));
        }
        let fp_bytes = (fp_top - SIM_FP_STACK_BASE) as usize;
        let frame_stride = QUANTUM_CALL_FRAME_BYTES as usize;
        if !fp_bytes.is_multiple_of(frame_stride) || fp_bytes > self.fp_stack.len() {
            return Err(String::from("AOT_QUANTUM_FP_STACK_CORRUPT"));
        }
        let fp_count = fp_bytes / frame_stride;
        let mut frames = Vec::with_capacity(fp_count);

        // Index 0 is the root sentinel; indices 1..fp_count are active caller frames bottom-to-top.
        for idx in 1..fp_count {
            let base = idx * frame_stride;
            let r_u64 = |off: usize| -> u64 {
                u64::from_le_bytes(self.fp_stack[base + off..base + off + 8].try_into().unwrap())
            };
            let saved_s11 = r_u64(8);
            let ret_count = r_u64(24) as u32;
            let func_idx = r_u64(32) as u32;
            let site_id = r_u64(40) as u32;
            let frame_slots_count = r_u64(48) as usize;
            let ret_base_slot = r_u64(56) as u32;
            let slots = self.read_wasm_slots(saved_s11, frame_slots_count)?;
            frames.push(AotCallFrame {
                func_idx,
                yield_site_id: site_id,
                ret_base_slot,
                ret_count,
                frame_slots: slots,
            });
        }

        // Topmost frame from `ctx` yield fields + `ctx.sp_wasm`.
        let top_s11 = self.read_ctx_u64(ctx_off::SP_WASM);
        let top_func_idx = self.read_ctx_u64(ctx_off::YIELD_FUNC_IDX) as u32;
        let top_site_id = self.read_ctx_u64(ctx_off::YIELD_SITE_ID) as u32;
        let top_slots_count = self.read_ctx_u64(ctx_off::YIELD_FRAME_SLOTS) as usize;
        let top_slots = self.read_wasm_slots(top_s11, top_slots_count)?;
        frames.push(AotCallFrame {
            func_idx: top_func_idx,
            yield_site_id: top_site_id,
            ret_base_slot: 0,
            ret_count: 0,
            frame_slots: top_slots,
        });
        Ok(frames)
    }

    fn read_wasm_slots(&self, s11_addr: u64, count: usize) -> Result<Vec<[u8; 16]>, String> {
        if s11_addr < SIM_WASM_STACK_BASE {
            return Err(String::from("AOT_QUANTUM_WASM_STACK_OOB"));
        }
        let start = (s11_addr - SIM_WASM_STACK_BASE) as usize;
        let byte_len = count
            .checked_mul(16)
            .ok_or_else(|| String::from("AOT_QUANTUM_WASM_STACK_OVERFLOW"))?;
        let end = start
            .checked_add(byte_len)
            .ok_or_else(|| String::from("AOT_QUANTUM_WASM_STACK_OVERFLOW"))?;
        if end > self.wasm_stack.len() {
            return Err(String::from("AOT_QUANTUM_WASM_STACK_OOB"));
        }
        let mut slots = Vec::with_capacity(count);
        for i in 0..count {
            let o = start + i * 16;
            slots.push(self.wasm_stack[o..o + 16].try_into().unwrap());
        }
        Ok(slots)
    }
}

/// Capture paused `AotCallFrame` stack directly from native memory slices (shared by `guest-quantum-aot`).
#[allow(clippy::too_many_arguments)]
pub fn capture_native_call_stack(
    fp_stack_base: u64,
    fp_stack_ptr: u64,
    fp_stack_words: &[u64],
    wasm_stack_base: u64,
    wasm_stack_bytes: &[u8],
    top_s11: u64,
    top_func_idx: u32,
    top_site_id: u32,
    top_frame_slots: usize,
) -> Result<Vec<AotCallFrame>, String> {
    let frame_stride = QUANTUM_CALL_FRAME_BYTES as usize;
    if fp_stack_ptr < fp_stack_base + frame_stride as u64 {
        return Err(String::from("AOT_QUANTUM_FP_STACK_UNDERFLOW"));
    }
    let fp_bytes = (fp_stack_ptr - fp_stack_base) as usize;
    if !fp_bytes.is_multiple_of(frame_stride) || fp_bytes > fp_stack_words.len() * 8 {
        return Err(String::from("AOT_QUANTUM_FP_STACK_CORRUPT"));
    }
    let read_slots = |s11: u64, count: usize| -> Result<Vec<[u8; 16]>, String> {
        if s11 < wasm_stack_base {
            return Err(String::from("AOT_QUANTUM_WASM_STACK_OOB"));
        }
        let start = (s11 - wasm_stack_base) as usize;
        let byte_len = count
            .checked_mul(16)
            .ok_or_else(|| String::from("AOT_QUANTUM_WASM_STACK_OVERFLOW"))?;
        let end = start
            .checked_add(byte_len)
            .ok_or_else(|| String::from("AOT_QUANTUM_WASM_STACK_OVERFLOW"))?;
        if end > wasm_stack_bytes.len() {
            return Err(String::from("AOT_QUANTUM_WASM_STACK_OOB"));
        }
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let o = start + i * 16;
            out.push(wasm_stack_bytes[o..o + 16].try_into().unwrap());
        }
        Ok(out)
    };
    let fp_count = fp_bytes / frame_stride;
    let mut frames = Vec::with_capacity(fp_count);
    for idx in 1..fp_count {
        let w = idx * 8;
        let saved_s11 = fp_stack_words[w + 1];
        let ret_count = fp_stack_words[w + 3] as u32;
        let func_idx = fp_stack_words[w + 4] as u32;
        let site_id = fp_stack_words[w + 5] as u32;
        let frame_slots_count = fp_stack_words[w + 6] as usize;
        let ret_base_slot = fp_stack_words[w + 7] as u32;
        frames.push(AotCallFrame {
            func_idx,
            yield_site_id: site_id,
            ret_base_slot,
            ret_count,
            frame_slots: read_slots(saved_s11, frame_slots_count)?,
        });
    }
    frames.push(AotCallFrame {
        func_idx: top_func_idx,
        yield_site_id: top_site_id,
        ret_base_slot: 0,
        ret_count: 0,
        frame_slots: read_slots(top_s11, top_frame_slots)?,
    });
    Ok(frames)
}

/// Validate and lay out `call_stack` onto `wasm_stack`, returning the exact `ResumePlanEntry` table.
/// A frame counts towards `depth` from its entry to its return, and a program yields only between them. The stacks are as large as
/// the calls that `depth` still allows need, so a checkpoint that says less than its frames weigh would lead out of them.
pub fn build_resume_plan(
    func_offsets: &[u32],
    depth_weights: &[u32],
    depth: i64,
    call_stack: &[AotCallFrame],
    wasm_stack_base: u64,
    wasm_stack: &mut [u8],
) -> Result<Vec<ResumePlanEntry>, String> {
    if call_stack.is_empty() {
        return Err(String::from("AOT_QUANTUM_EMPTY_CALL_STACK"));
    }
    if call_stack.len() > (WASM_MAX_CALL_DEPTH as usize) + 1 {
        return Err(String::from("AOT_QUANTUM_CALL_STACK_TOO_DEEP"));
    }
    let mut plan = Vec::with_capacity(call_stack.len());
    let mut cursor = 0usize;
    let mut weighed = 0i64;
    for (idx, frame) in call_stack.iter().enumerate() {
        let Some(&func_pc_off) = func_offsets.get(frame.func_idx as usize) else {
            return Err(String::from("AOT_QUANTUM_FRAME_FUNC_OOB"));
        };
        weighed += i64::from(*depth_weights.get(frame.func_idx as usize).ok_or_else(|| String::from("AOT_QUANTUM_FRAME_FUNC_OOB"))?);
        if idx + 1 < call_stack.len()
            && (frame.ret_base_slot as usize)
                .checked_add(frame.ret_count as usize)
                .is_none_or(|end| end > frame.frame_slots.len())
        {
            return Err(String::from("AOT_QUANTUM_FRAME_RET_OOB"));
        }
        let byte_len = frame
            .frame_slots
            .len()
            .checked_mul(16)
            .ok_or_else(|| String::from("AOT_QUANTUM_WASM_STACK_OVERFLOW"))?;
        let end = cursor
            .checked_add(byte_len)
            .ok_or_else(|| String::from("AOT_QUANTUM_WASM_STACK_OVERFLOW"))?;
        if end > wasm_stack.len() {
            return Err(String::from("AOT_QUANTUM_WASM_STACK_OOB"));
        }
        let s11_base = wasm_stack_base + cursor as u64;
        for (si, slot) in frame.frame_slots.iter().enumerate() {
            let o = cursor + si * 16;
            wasm_stack[o..o + 16].copy_from_slice(slot);
        }
        cursor = end;
        plan.push(ResumePlanEntry {
            func_pc_off: u64::from(func_pc_off),
            site_id: u64::from(frame.yield_site_id),
            frame_slots: frame.frame_slots.len() as u64,
            s11_base,
            ret_base_slot: u64::from(frame.ret_base_slot),
            ret_count: u64::from(frame.ret_count),
            func_idx: u64::from(frame.func_idx),
        });
    }
    if weighed != depth {
        return Err(String::from("AOT_QUANTUM_FRAME_DEPTH"));
    }
    Ok(plan)
}

/// Execute one bounded Mode B AOT-compiled quantum step (compiling `module` with
/// `emit_rv64im_quantum` and running via `Rv64Sim` with strict alignment).
pub fn run_aot_quantum_step(
    module: &[u8],
    max_memory_bytes: u64,
    step_index: u64,
    max_step_fuel: u64,
    prev_ram: &[u8],
    prev_checkpoint: Option<&[u8]>,
    stdin_chunk: &[u8],
) -> Result<AotQuantumStepResult, String> {
    run_aot_quantum_step_with_drive(
        module,
        max_memory_bytes,
        step_index,
        max_step_fuel,
        prev_ram,
        prev_checkpoint,
        stdin_chunk,
        BTreeMap::new(),
    )
}

/// Execute one bounded Mode B AOT-compiled quantum step with an optional read-only `/mnt` drive.
#[allow(clippy::too_many_arguments)]
pub fn run_aot_quantum_step_with_drive(
    module: &[u8],
    max_memory_bytes: u64,
    step_index: u64,
    max_step_fuel: u64,
    prev_ram: &[u8],
    prev_checkpoint: Option<&[u8]>,
    stdin_chunk: &[u8],
    drive_files: BTreeMap<String, Vec<u8>>,
) -> Result<AotQuantumStepResult, String> {
    if max_memory_bytes == 0 {
        return Err(String::from("QUANTUM_MAX_MEMORY_ZERO"));
    }
    let compiled = compile_module(module, max_memory_bytes, false, TargetArch::Rv64Im)
        .map_err(|stop| format!("QUANTUM_COMPILE_FAILED: {stop:?}"))?;
    let cfg = Rv64Config { unaligned_memory: false };
    let image = emit_rv64im_quantum(&compiled, cfg);
    let module_ref = cas_ref(&blob_dag_hash(module));
    run_aot_quantum_step_compiled(
        &compiled,
        &image,
        cfg,
        &module_ref,
        max_memory_bytes,
        step_index,
        max_step_fuel,
        prev_ram,
        prev_checkpoint,
        stdin_chunk,
        drive_files,
    )
}

/// Execute one bounded Mode B AOT-compiled quantum step on a pre-compiled `(CompiledModule, Rv64Image)`
/// via the built-in `#![no_std]` `Rv64Sim`.
#[allow(clippy::too_many_arguments)]
pub fn run_aot_quantum_step_compiled(
    compiled: &CompiledModule,
    image: &Rv64Image,
    cfg: Rv64Config,
    module_ref: &str,
    max_memory_bytes: u64,
    step_index: u64,
    max_step_fuel: u64,
    prev_ram: &[u8],
    prev_checkpoint: Option<&[u8]>,
    stdin_chunk: &[u8],
    drive_files: BTreeMap<String, Vec<u8>>,
) -> Result<AotQuantumStepResult, String> {
    if max_memory_bytes == 0 {
        return Err(String::from("QUANTUM_MAX_MEMORY_ZERO"));
    }
    if max_step_fuel == 0 || max_step_fuel > i64::MAX as u64 {
        return Err(String::from("QUANTUM_MAX_STEP_FUEL_INVALID"));
    }
    let mut normalized_drive = BTreeMap::new();
    for (raw_path, data) in drive_files {
        let norm = normalize_drive_key(&raw_path)?;
        if normalized_drive.insert(norm, data).is_some() {
            return Err(String::from("QUANTUM_DRIVE_DUPLICATE_PATH"));
        }
    }

    let (
        mut sim,
        prev_ram_root,
        prev_checkpoint_root,
        mut stdin_buf,
        stdout_hash,
        stderr_hash,
        open_fds,
        restored_call_stack,
        restored_depth,
        restored_grow_refused,
    ) = if step_index == 0 {
        if prev_checkpoint.is_some_and(|b| !b.is_empty()) {
            return Err(String::from("QUANTUM_STEP0_UNEXPECTED_CHECKPOINT"));
        }
        if !compiled.header.segments_fit {
            return Err(String::from("QUANTUM_INSTANTIATE_FAILED: Trapped"));
        }
        let mut globals = Vec::with_capacity(compiled.globals.len());
        for g in &compiled.globals {
            globals.push(eval_const_bytes(&g.init, &globals));
        }
        let mut tables: Vec<Vec<Option<u32>>> = compiled
            .tables
            .iter()
            .map(|t| vec![None; t.initial as usize])
            .collect();
        for elem in &compiled.elements {
            if let (Some(ti), Some(off_expr)) = (elem.table_idx, &elem.offset) {
                let off = u64::from_le_bytes(
                    eval_const_bytes(off_expr, &globals)[0..8].try_into().unwrap(),
                ) as u32 as usize;
                let table = &mut tables[ti as usize];
                if off.checked_add(elem.items.len()).is_none_or(|end| end > table.len()) {
                    return Err(String::from("QUANTUM_INSTANTIATE_FAILED: Trapped"));
                }
                table[off..off + elem.items.len()].copy_from_slice(&elem.items);
            }
        }
        let mut linear_mem = match &compiled.memory {
            Some(m) => vec![0u8; m.initial_pages as usize * PAGE_SIZE],
            None => Vec::new(),
        };
        let mut dropped_data = vec![false; compiled.data_segments.len()];
        for (i, seg) in compiled.data_segments.iter().enumerate() {
            if let Some(off_expr) = &seg.offset {
                let off = u64::from_le_bytes(
                    eval_const_bytes(off_expr, &globals)[0..8].try_into().unwrap(),
                ) as u32 as usize;
                if off.checked_add(seg.bytes.len()).is_none_or(|end| end > linear_mem.len()) {
                    return Err(String::from("QUANTUM_INSTANTIATE_FAILED: Trapped"));
                }
                linear_mem[off..off + seg.bytes.len()].copy_from_slice(&seg.bytes);
                dropped_data[i] = true;
            }
        }
        if !prev_ram.is_empty() && prev_ram != linear_mem.as_slice() {
            return Err(String::from("QUANTUM_STEP0_RAM_MISMATCH"));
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
        let sim = Rv64Sim::new(compiled, image, cfg, linear_mem, globals, tables, dropped_data);
        (
            sim,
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
        let ckpt_bytes = prev_checkpoint
            .filter(|b| !b.is_empty())
            .ok_or_else(|| String::from("QUANTUM_MISSING_PREV_CHECKPOINT"))?;
        let snap = decode_aot_checkpoint(ckpt_bytes)?;
        if snap.halted {
            return Err(String::from("QUANTUM_ALREADY_HALTED"));
        }
        if prev_ram.len() as u64 != snap.memory_len {
            return Err(String::from("QUANTUM_SNAPSHOT_MEMORY_LEN_MISMATCH"));
        }
        match &compiled.memory {
            None => {
                if !prev_ram.is_empty() {
                    return Err(String::from("QUANTUM_SNAPSHOT_UNEXPECTED_MEMORY"));
                }
            }
            Some(m) => {
                if !prev_ram.len().is_multiple_of(PAGE_SIZE) {
                    return Err(String::from("QUANTUM_SNAPSHOT_UNALIGNED_MEMORY"));
                }
                let pages = prev_ram.len() / PAGE_SIZE;
                if pages < m.initial_pages as usize || pages > m.max_pages as usize {
                    return Err(String::from("QUANTUM_SNAPSHOT_MEMORY_PAGES_OOB"));
                }
            }
        }
        if snap.depth < 0 || snap.depth > WASM_MAX_CALL_DEPTH {
            return Err(String::from("QUANTUM_SNAPSHOT_DEPTH_OOB"));
        }
        if snap.globals.len() != compiled.globals.len() {
            return Err(String::from("QUANTUM_SNAPSHOT_GLOBALS_LEN"));
        }
        if snap.tables.len() != compiled.tables.len() {
            return Err(String::from("QUANTUM_SNAPSHOT_TABLES_LEN"));
        }
        let total_funcs = compiled.func_type_indices.len();
        for (tdef, t) in compiled.tables.iter().zip(snap.tables.iter()) {
            if t.len() < tdef.initial as usize {
                return Err(String::from("QUANTUM_SNAPSHOT_TABLE_LEN"));
            }
            if let Some(max) = tdef.maximum {
                if t.len() > max as usize {
                    return Err(String::from("QUANTUM_SNAPSHOT_TABLE_MAX"));
                }
            }
            if tdef.elem_ty == ValType::FuncRef {
                for entry in t {
                    if let Some(fidx) = *entry {
                        if (fidx as usize) >= total_funcs {
                            return Err(String::from("QUANTUM_SNAPSHOT_TABLE_FUNC_OOB"));
                        }
                    }
                }
            }
        }
        if snap.dropped_data.len() != compiled.data_segments.len() {
            return Err(String::from("QUANTUM_SNAPSHOT_DROPPED_DATA_LEN"));
        }
        for (path, _) in snap.open_fds.values() {
            if !normalized_drive.contains_key(path) {
                return Err(String::from("QUANTUM_SNAPSHOT_OPEN_FD_MISSING_FILE"));
            }
        }
        let prev_ram_root = merkle_ram_root(prev_ram);
        let prev_checkpoint_root = aot_checkpoint_root(ckpt_bytes);
        let sim = Rv64Sim::new(
            compiled,
            image,
            cfg,
            prev_ram.to_vec(),
            snap.globals,
            snap.tables,
            snap.dropped_data,
        );
        (
            sim,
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

    stdin_buf.extend_from_slice(stdin_chunk);
    let mut host = AotQuantumHost::new(stdin_buf, normalized_drive, open_fds);

    let fuel_init = max_step_fuel as i64;
    sim.write_ctx_i64(ctx_off::FUEL, fuel_init);
    sim.write_ctx_i64(ctx_off::FUEL_INITIAL, fuel_init);
    sim.write_ctx_i64(ctx_off::DEPTH, restored_depth);

    // Push root sentinel onto `fp_stack[0]` (64 bytes).
    let root_ret = u64::from(image.root_return_off);
    sim.fp_stack[0..8].copy_from_slice(&root_ret.to_le_bytes());
    sim.fp_stack[8..16].copy_from_slice(&SIM_WASM_STACK_BASE.to_le_bytes());
    sim.fp_stack[16..24].copy_from_slice(&0u64.to_le_bytes());
    sim.fp_stack[24..32].copy_from_slice(&0u64.to_le_bytes());
    sim.fp_stack[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
    sim.fp_stack[40..48].copy_from_slice(&0u64.to_le_bytes());
    sim.fp_stack[48..56].copy_from_slice(&0u64.to_le_bytes());
    sim.fp_stack[56..64].copy_from_slice(&0u64.to_le_bytes());
    sim.write_ctx_u64(
        ctx_off::FP_STACK,
        SIM_FP_STACK_BASE + QUANTUM_CALL_FRAME_BYTES as u64,
    );
    sim.write_ctx_u64(ctx_off::SP_WASM, SIM_WASM_STACK_BASE);

    let num_imports = compiled.imports.len() as u32;
    let classified = if let Some(call_stack) = restored_call_stack {
        let plan = build_resume_plan(
            &image.func_offsets,
            &crate::sp1_elf::depth_weights(&compiled.funcs),
            restored_depth,
            &call_stack,
            SIM_WASM_STACK_BASE,
            &mut sim.wasm_stack,
        )?;
        let entry_pc_off = plan[0].func_pc_off;
        let mut plan_bytes = Vec::with_capacity(plan.len() * RESUME_PLAN_ENTRY_BYTES as usize);
        for e in &plan {
            plan_bytes.extend_from_slice(&e.func_pc_off.to_le_bytes());
            plan_bytes.extend_from_slice(&e.site_id.to_le_bytes());
            plan_bytes.extend_from_slice(&e.frame_slots.to_le_bytes());
            plan_bytes.extend_from_slice(&e.s11_base.to_le_bytes());
            plan_bytes.extend_from_slice(&e.ret_base_slot.to_le_bytes());
            plan_bytes.extend_from_slice(&e.ret_count.to_le_bytes());
            plan_bytes.extend_from_slice(&e.func_idx.to_le_bytes());
        }
        sim.resume_plan = plan_bytes;
        sim.write_ctx_u64(ctx_off::RESUME_DEPTH, plan.len() as u64);
        sim.write_ctx_u64(ctx_off::RESUME_PLAN_PTR, SIM_RESUME_PLAN_BASE);
        let status = sim.execute(entry_pc_off, &mut host);
        classify_aot_status(&mut sim, fuel_init, status)?
    } else {
        let Some(start_fn) = compiled.header.start_func else {
            return Ok(finish_aot_result(
                module_ref,
                max_memory_bytes,
                max_step_fuel,
                step_index,
                prev_ram_root,
                prev_checkpoint_root,
                stdin_chunk,
                stdout_hash,
                stderr_hash,
                restored_grow_refused,
                sim,
                host,
                QuantumOutcome::ModuleRejected,
                Vec::new(),
                0,
                None,
            ));
        };
        if start_fn < num_imports {
            let sig = &compiled.types[compiled.func_type_indices[start_fn as usize] as usize];
            let args = vec![0u64; sig.params.len()];
            let imp = &compiled.imports[start_fn as usize];
            let mem: &mut [u8] = if compiled.header.has_memory_export {
                &mut sim.linear_mem
            } else {
                &mut []
            };
            let outcome = match host.call(mem, &imp.module, &imp.name, &args) {
                Ok(_) => QuantumOutcome::Exited(0),
                Err(Stop::Exit(code)) => QuantumOutcome::Exited(code),
                Err(Stop::Trapped) => QuantumOutcome::Trapped,
                Err(other) => return Err(format!("QUANTUM_HOST_STOPPED: {other:?}")),
            };
            ClassifiedAotStatus {
                outcome,
                call_stack: Vec::new(),
                fuel_used: 0,
                yield_site: None,
            }
        } else {
            let sig = &compiled.types[compiled.func_type_indices[start_fn as usize] as usize];
            for i in 0..sig.params.len() {
                let off = i * SLOT_BYTES as usize;
                sim.wasm_stack[off..off + 16].fill(0);
            }
            sim.write_ctx_u64(ctx_off::RESUME_DEPTH, 0);
            sim.write_ctx_u64(ctx_off::RESUME_PLAN_PTR, 0);
            let entry_pc_off = u64::from(image.func_offsets[(start_fn - num_imports) as usize]);
            let status = sim.execute(entry_pc_off, &mut host);
            classify_aot_status(&mut sim, fuel_init, status)?
        }
    };

    Ok(finish_aot_result(
        module_ref,
        max_memory_bytes,
        max_step_fuel,
        step_index,
        prev_ram_root,
        prev_checkpoint_root,
        stdin_chunk,
        stdout_hash,
        stderr_hash,
        restored_grow_refused,
        sim,
        host,
        classified.outcome,
        classified.call_stack,
        classified.fuel_used,
        classified.yield_site,
    ))
}

struct ClassifiedAotStatus {
    outcome: QuantumOutcome,
    call_stack: Vec<AotCallFrame>,
    fuel_used: u64,
    yield_site: Option<(u32, u32)>,
}

fn classify_aot_status(
    sim: &mut Rv64Sim<'_>,
    fuel_init: i64,
    status: u64,
) -> Result<ClassifiedAotStatus, String> {
    let fuel_remaining = sim.read_ctx_i64(ctx_off::FUEL);
    let fuel_used = fuel_init.saturating_sub(fuel_remaining).max(0) as u64;
    match status {
        1 => Ok(ClassifiedAotStatus {
            outcome: QuantumOutcome::Exited(0),
            call_stack: Vec::new(),
            fuel_used,
            yield_site: None,
        }),
        2 => match sim.last_stop.take() {
            Some(Stop::Exit(code)) => Ok(ClassifiedAotStatus {
                outcome: QuantumOutcome::Exited(code),
                call_stack: Vec::new(),
                fuel_used,
                yield_site: None,
            }),
            Some(Stop::Trapped) => Ok(ClassifiedAotStatus {
                outcome: QuantumOutcome::Trapped,
                call_stack: Vec::new(),
                fuel_used,
                yield_site: None,
            }),
            Some(other) => Err(format!("QUANTUM_HOST_STOPPED: {other:?}")),
            None => Ok(ClassifiedAotStatus {
                outcome: QuantumOutcome::Exited(0),
                call_stack: Vec::new(),
                fuel_used,
                yield_site: None,
            }),
        },
        3 => {
            let trap_kind = sim.read_ctx_u64(ctx_off::TRAP_KIND);
            let depth = sim.read_ctx_i64(ctx_off::DEPTH);
            let outcome = if trap_kind == TrapKind::StackExhausted as u64 || depth > WASM_MAX_CALL_DEPTH {
                QuantumOutcome::StackExhausted
            } else {
                QuantumOutcome::Trapped
            };
            Ok(ClassifiedAotStatus {
                outcome,
                call_stack: Vec::new(),
                fuel_used,
                yield_site: None,
            })
        }
        AOT_YIELD_FUEL => {
            let call_stack = sim.capture_call_stack()?;
            let yield_site = call_stack.last().map(|f| (f.func_idx, f.yield_site_id));
            Ok(ClassifiedAotStatus {
                outcome: QuantumOutcome::Suspended,
                call_stack,
                fuel_used,
                yield_site,
            })
        }
        other => Err(format!("AOT_QUANTUM_UNEXPECTED_STATUS: {other}")),
    }
}

#[allow(clippy::too_many_arguments)]
fn finish_aot_result(
    module_ref: &str,
    max_memory_bytes: u64,
    max_step_fuel: u64,
    step_index: u64,
    prev_ram_root: [u8; 32],
    prev_checkpoint_root: [u8; 32],
    stdin_chunk: &[u8],
    stdout_hash: [u8; 32],
    stderr_hash: [u8; 32],
    grow_refused: bool,
    sim: Rv64Sim<'_>,
    host: AotQuantumHost,
    outcome: QuantumOutcome,
    call_stack: Vec<AotCallFrame>,
    fuel_used: u64,
    yield_site: Option<(u32, u32)>,
) -> AotQuantumStepResult {
    let (halted, exit_code) = match outcome {
        QuantumOutcome::Suspended => (false, None),
        QuantumOutcome::Exited(code) => (true, Some(code)),
        QuantumOutcome::Trapped
        | QuantumOutcome::StackExhausted
        | QuantumOutcome::ModuleRejected => (true, None),
    };
    let depth = if halted { 0 } else { sim.read_ctx_i64(ctx_off::DEPTH) };
    let call_stack_depth = call_stack.len();
    let unread_stdin = host.unread_stdin();
    let next_stdout_hash = chain_aot_stream_hash(stdout_hash, &host.stdout);
    let next_stderr_hash = chain_aot_stream_hash(stderr_hash, &host.stderr);
    let next_snap = AotQuantumSnapshot {
        memory_len: sim.linear_mem.len() as u64,
        started: true,
        halted,
        exit_code,
        depth,
        grow_refused,
        globals: sim.globals,
        tables: sim.tables,
        dropped_data: sim.dropped_data,
        call_stack,
        stdin_buf: unread_stdin,
        stdout_hash: next_stdout_hash,
        stderr_hash: next_stderr_hash,
        open_fds: host.open_fds,
    };
    let next_checkpoint = encode_aot_checkpoint(&next_snap);
    let next_checkpoint_root = aot_checkpoint_root(&next_checkpoint);
    let next_ram = sim.linear_mem;
    let next_ram_root = merkle_ram_root(&next_ram);
    let input_digest = compute_aot_input_digest(stdin_chunk, &host.drive_files);
    let outputs_digest = compute_aot_outputs_digest(&outcome, &host.stdout, &host.stderr);
    let journal = build_aot_quantum_journal(
        module_ref,
        max_memory_bytes,
        max_step_fuel,
        step_index,
        fuel_used,
        &input_digest,
        &outputs_digest,
        &prev_ram_root,
        &next_ram_root,
        &prev_checkpoint_root,
        &next_checkpoint_root,
    );
    AotQuantumStepResult {
        journal,
        module_ref: String::from(module_ref),
        max_memory_bytes,
        step_index,
        prev_ram_root,
        next_ram_root,
        prev_checkpoint_root,
        next_checkpoint_root,
        input_digest,
        outputs_digest,
        fuel_used,
        outcome,
        halted,
        exit_code,
        next_ram,
        next_checkpoint,
        stdout: host.stdout,
        stderr: host.stderr,
        rv64_instructions: sim.rv64_instructions,
        host_helper_calls: sim.host_helper_calls,
        yield_site,
        call_stack_depth,
    }
}
