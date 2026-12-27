//! Single-pass RV64IM Position-Independent Code (PIC) emitter for `chronolog-wasm-compiler`.
//!
//! Lowers `CompiledModule` (`ir::Op`) into flat, relocatable 32-bit RV64IM instruction words
//! (`Vec<u32>`) adhering to the pinned register & explicit-stack ABI (`abi::regs`):
//! - `s0` (`x8`):  `HostAbi*` jump table pointer
//! - `s1` (`x9`):  `InstanceCtx*` pointer
//! - `s2` (`x18`): signed 64-bit `__chronolog_fuel` counter (2-instruction stretch check!)
//! - `s3` (`x19`): signed 64-bit `__chronolog_depth` counter (2-instruction entry check!)
//! - `s4` (`x20`): cached linear memory base pointer
//! - `s5` (`x21`): cached linear memory byte length
//! - `s6` (`x22`): PIC code buffer base address (for relative intra-module calls/jumps)
//! - `s7` (`x23`): `WASM_MAX_CALL_DEPTH` constant
//! - `s10` (`x26`): explicit call-frame stack pointer (`fp_stack`, 32 B/frame, separate from host `sp`)
//! - `s11` (`x27`): explicit Wasm operand/local slot frame base (`sp_wasm`, 16 B/slot)
//!
//! Because Wasm call frames and slots live exclusively on `s10`/`s11` in guest RAM (never on
//! the Rust host stack `sp`), blocking host imports yield in O(1) and `fork()` clones live
//! processes in O(state) with zero replay.

use crate::abi::TrapKind;
use crate::ir::*;
use alloc::vec;
use alloc::vec::Vec;

/// Stride in bytes of one Wasm frame slot on `sp_wasm` (`s11`).
/// 16-byte uniform stride natively aligns `i32`, `i64`, `f32`, `f64`, `v128`, and references.
pub const SLOT_BYTES: i32 = 16;

/// Size in bytes of one explicit call-frame record on `fp_stack` (`s10`):
/// `[0]: return_pc_offset (u64)`, `[8]: saved_s11 (u64)`, `[16]: ret_dst_ptr (u64)`, `[24]: ret_count (u64)`.
pub const CALL_FRAME_BYTES: i32 = 32;

/// Size in bytes of one explicit call-frame record on `fp_stack` (`s10`) in AOT quantum mode
/// (`emit_rv64im_quantum`):
/// `[0]: return_pc_offset`, `[8]: saved_s11`, `[16]: ret_dst_ptr`, `[24]: ret_count`,
/// `[32]: caller_func_idx`, `[40]: caller_call_site_id`, `[48]: caller_frame_slots`, `[56]: ret_base_slot`.
pub const QUANTUM_CALL_FRAME_BYTES: i32 = 64;

/// Size in bytes of one entry in the AOT quantum resume plan array pointed to by `ctx_off::RESUME_PLAN_PTR`:
/// `[0]: func_pc_off`, `[8]: site_id`, `[16]: frame_slots`, `[24]: s11_base`,
/// `[32]: ret_base_slot`, `[40]: ret_count`, `[48]: func_idx`.
pub const RESUME_PLAN_ENTRY_BYTES: i32 = 56;

/// Status returned by `enter()` when an AOT quantum yields cleanly at a `ChargeFuel`/`ChargeFuelBulk` boundary.
pub const AOT_YIELD_FUEL: u64 = 4;

/// Fixed byte offsets inside `InstanceCtx` (pointed to by `s1`).
pub mod ctx_off {
    pub const MEM_BASE: i32 = 0;
    pub const MEM_SIZE: i32 = 8;
    pub const FUEL: i32 = 16;
    pub const DEPTH: i32 = 24;
    pub const SP_WASM: i32 = 32;
    pub const FP_STACK: i32 = 40;
    pub const RESUME_PC_OFF: i32 = 48;
    pub const CODE_BASE: i32 = 56;
    pub const STATUS: i32 = 64; // 0=running, 1=returned, 2=yielded, 3=trapped, 4=aot_yield_fuel
    pub const TRAP_KIND: i32 = 72;
    pub const BR_TABLES_BASE: i32 = 80;
    pub const GLOBALS_BASE: i32 = 88;
    // Extended fields used exclusively by `emit_rv64im_quantum` (never touched by `emit_rv64im`).
    pub const FUEL_INITIAL: i32 = 96;
    pub const RESUME_DEPTH: i32 = 104;
    pub const RESUME_PLAN_PTR: i32 = 112;
    pub const YIELD_FUNC_IDX: i32 = 120;
    pub const YIELD_SITE_ID: i32 = 128;
    pub const YIELD_FRAME_SLOTS: i32 = 136;
}

/// Fixed byte offsets inside `HostAbi` jump table (pointed to by `s0`, 8 bytes per entry).
pub mod host_abi_off {
    pub const CALL_IMPORT: i32 = 0;
    pub const MEMORY_GROW: i32 = 8;
    pub const MEMORY_COPY: i32 = 2 * 8;
    pub const MEMORY_FILL: i32 = 3 * 8;
    pub const MEMORY_INIT: i32 = 4 * 8;
    pub const DATA_DROP: i32 = 5 * 8;
    pub const TABLE_GET: i32 = 6 * 8;
    pub const TABLE_SET: i32 = 7 * 8;
    pub const GLOBAL_GET: i32 = 8 * 8;
    pub const GLOBAL_SET: i32 = 9 * 8;
    pub const CALL_INDIRECT: i32 = 10 * 8;
    pub const FLOAT_UN: i32 = 11 * 8;
    pub const FLOAT_BIN: i32 = 12 * 8;
    pub const CONV: i32 = 13 * 8;
    pub const SIMD_OP: i32 = 14 * 8;
}

/// Configuration for RV64IM code generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rv64Config {
    /// If `true`, emit native `lh`/`lw`/`ld`/`sh`/`sw`/`sd` for Wasm memory accesses.
    /// If `false`, emit byte-by-byte loads/stores for strict-alignment RV64IM targets.
    pub unaligned_memory: bool,
}

impl Default for Rv64Config {
    fn default() -> Self {
        Self { unaligned_memory: true }
    }
}

/// Compiled RV64IM PIC code artifact for one Wasm module.
#[derive(Debug, Clone)]
pub struct Rv64Image {
    /// Little-endian 32-bit RV64IM instructions (starts at byte offset 0).
    pub words: Vec<u32>,
    /// Byte offset of the universal entry trampoline:
    /// `extern "C" fn enter(host_abi: *const HostAbi, ctx: *mut InstanceCtx, target_pc_off: u64) -> u64`
    pub entry_trampoline_off: u32,
    /// Byte offset of the root-return sentinel (pushed as `return_pc_off` on the root `_start` frame).
    pub root_return_off: u32,
    /// Byte offset of each defined function `0..module.funcs.len()`.
    pub func_offsets: Vec<u32>,
    /// Read-only `u32` code-offset table for `Op::BrTable` (placed in `PF_R` data, never in `.text`,
    /// because zkVMs like SP1 disassemble every 32-bit word of `PF_R|PF_X`).
    pub br_table_offsets: Vec<u32>,
    /// Total RV64IM instructions emitted.
    pub instruction_count: usize,
}

impl Rv64Image {
    /// Raw little-endian machine code bytes ready for `mprotect(PROT_READ | PROT_EXEC)` or ELF `.text`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.words.len() * 4);
        for &w in &self.words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out
    }
}

// --- RV64IM register constants ---------------------------------------------------------------
const ZERO: u32 = 0;
const RA: u32 = 1;
const SP: u32 = 2;
const T0: u32 = 5;
const T1: u32 = 6;
const T2: u32 = 7;
const S0: u32 = 8; // HOST_ABI
const S1: u32 = 9; // INST_CTX
const A0: u32 = 10;
const A1: u32 = 11;
const A2: u32 = 12;
const A3: u32 = 13;
const A4: u32 = 14;
const A5: u32 = 15;
const A6: u32 = 16;
const A7: u32 = 17;
const S2: u32 = 18; // FUEL
const S3: u32 = 19; // DEPTH
const S4: u32 = 20; // MEM_BASE
const S5: u32 = 21; // MEM_SIZE
const S6: u32 = 22; // CODE_BASE
const S7: u32 = 23; // SlotCache[0] (callee-saved)
const S8: u32 = 24; // SlotCache[1] (callee-saved)
const S9: u32 = 25; // SlotCache[2] (callee-saved)
const S10: u32 = 26; // FP_STACK
const S11: u32 = 27; // SP_WASM (current frame base)
const T3: u32 = 28;
const T4: u32 = 29;
const T5: u32 = 30;
const T6: u32 = 31;

/// 6-register single-pass basic-block operand slot cache (`S7, S8, S9, A5, A6, A7`).
const CACHE_REGS: [u32; 6] = [S7, S8, S9, A5, A6, A7];

#[derive(Clone, Copy)]
struct CacheEntry {
    slot: Slot,
    dirty: bool,
    /// True when the upper 32 bits are guaranteed sign-extension of bit 31 (valid as both `i32` and `u64` low32).
    sext32: bool,
    last_use: u32,
}

// --- RV64IM instruction encoders -------------------------------------------------------------
#[inline]
fn enc_r(opcode: u32, rd: u32, funct3: u32, rs1: u32, rs2: u32, funct7: u32) -> u32 {
    (funct7 << 25) | (rs2 << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | opcode
}
#[inline]
fn enc_i(opcode: u32, rd: u32, funct3: u32, rs1: u32, imm: i32) -> u32 {
    assert!((-2048..=2047).contains(&imm), "I-type imm out of range: {imm}");
    (((imm as u32) & 0xfff) << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | opcode
}
#[inline]
fn enc_s(opcode: u32, funct3: u32, rs1: u32, rs2: u32, imm: i32) -> u32 {
    assert!((-2048..=2047).contains(&imm), "S-type imm out of range: {imm}");
    let u = (imm as u32) & 0xfff;
    ((u >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (funct3 << 12) | ((u & 0x1f) << 7) | opcode
}
#[inline]
fn enc_b(opcode: u32, funct3: u32, rs1: u32, rs2: u32, imm: i32) -> u32 {
    assert!((-4096..=4094).contains(&imm) && (imm & 1) == 0, "B-type imm out of range: {imm}");
    let u = imm as u32;
    let b12 = (u >> 12) & 1;
    let b11 = (u >> 11) & 1;
    let b10_5 = (u >> 5) & 0x3f;
    let b4_1 = (u >> 1) & 0xf;
    (b12 << 31) | (b10_5 << 25) | (rs2 << 20) | (rs1 << 15) | (funct3 << 12) | (b4_1 << 8) | (b11 << 7) | opcode
}
#[inline]
fn enc_u(opcode: u32, rd: u32, imm20: u32) -> u32 {
    (imm20 & 0xffff_f000) | (rd << 7) | opcode
}
#[inline]
fn enc_j(opcode: u32, rd: u32, imm: i32) -> u32 {
    assert!((-1_048_576..=1_048_574).contains(&imm) && (imm & 1) == 0, "J-type imm out of range: {imm}");
    let u = imm as u32;
    let b20 = (u >> 20) & 1;
    let b10_1 = (u >> 1) & 0x3ff;
    let b11 = (u >> 11) & 1;
    let b19_12 = (u >> 12) & 0xff;
    (b20 << 31) | (b10_1 << 21) | (b11 << 20) | (b19_12 << 12) | (rd << 7) | opcode
}

const OP_REG: u32 = 0x33;
const OP_REG32: u32 = 0x3b;
const OP_IMM: u32 = 0x13;
const OP_IMM32: u32 = 0x1b;
const OP_LOAD: u32 = 0x03;
const OP_STORE: u32 = 0x23;
const OP_BRANCH: u32 = 0x63;
const OP_JALR: u32 = 0x67;
const OP_JAL: u32 = 0x6f;
const OP_LUI: u32 = 0x37;
const OP_AUIPC: u32 = 0x17;

struct Asm {
    words: Vec<u32>,
    cache: [Option<CacheEntry>; 6],
    cache_tick: u32,
    cache_enabled: bool,
    cur_pc: usize,
    /// For each slot: `usize::MAX` if live across blocks / local / opaque; else its exact last read `ir_pc`
    /// within its single basic block (proven dead after that PC => never spilled to `sp_wasm` RAM!).
    dead_after_pc: Vec<usize>,
}

impl Asm {
    fn new() -> Self {
        Self {
            words: Vec::new(),
            cache: [None; 6],
            cache_tick: 0,
            cache_enabled: false,
            cur_pc: 0,
            dead_after_pc: Vec::new(),
        }
    }

    /// Whether nothing reads `slot` any more. The operation at `cur_pc` may still be reading it, also where it is the last to.
    #[inline]
    fn is_dead_now(&self, slot: Slot) -> bool {
        self.dead_after_pc
            .get(slot as usize)
            .is_some_and(|&pc| self.cur_pc > pc)
    }

    /// Free cache registers holding single-BB temporaries whose last read was at or before `pc`.
    fn drop_dead_temps(&mut self, pc: usize) {
        self.cur_pc = pc;
        for slot_opt in &mut self.cache {
            if let Some(e) = *slot_opt {
                if self.dead_after_pc.get(e.slot as usize).is_some_and(|&d| pc >= d) {
                    *slot_opt = None;
                }
            }
        }
    }
    #[inline]
    fn pc_off(&self) -> u32 {
        (self.words.len() * 4) as u32
    }
    #[inline]
    fn emit(&mut self, w: u32) {
        self.words.push(w);
    }

    // ALU 64-bit
    fn add(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG, rd, 0, rs1, rs2, 0x00)); }
    fn sub(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG, rd, 0, rs1, rs2, 0x20)); }
    fn sll(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG, rd, 1, rs1, rs2, 0x00)); }
    fn slt(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG, rd, 2, rs1, rs2, 0x00)); }
    fn sltu(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG, rd, 3, rs1, rs2, 0x00)); }
    fn xor(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG, rd, 4, rs1, rs2, 0x00)); }
    fn srl(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG, rd, 5, rs1, rs2, 0x00)); }
    fn sra(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG, rd, 5, rs1, rs2, 0x20)); }
    fn or(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG, rd, 6, rs1, rs2, 0x00)); }
    fn and(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG, rd, 7, rs1, rs2, 0x00)); }
    fn mul(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG, rd, 0, rs1, rs2, 0x01)); }
    fn div(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG, rd, 4, rs1, rs2, 0x01)); }
    fn divu(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG, rd, 5, rs1, rs2, 0x01)); }
    fn rem(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG, rd, 6, rs1, rs2, 0x01)); }
    fn remu(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG, rd, 7, rs1, rs2, 0x01)); }

    // ALU 32-bit (sign-extended into 64-bit register)
    fn addw(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG32, rd, 0, rs1, rs2, 0x00)); }
    fn subw(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG32, rd, 0, rs1, rs2, 0x20)); }
    fn sllw(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG32, rd, 1, rs1, rs2, 0x00)); }
    fn srlw(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG32, rd, 5, rs1, rs2, 0x00)); }
    fn sraw(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG32, rd, 5, rs1, rs2, 0x20)); }
    fn mulw(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG32, rd, 0, rs1, rs2, 0x01)); }
    fn divw(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG32, rd, 4, rs1, rs2, 0x01)); }
    fn divuw(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG32, rd, 5, rs1, rs2, 0x01)); }
    fn remw(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG32, rd, 6, rs1, rs2, 0x01)); }
    fn remuw(&mut self, rd: u32, rs1: u32, rs2: u32) { self.emit(enc_r(OP_REG32, rd, 7, rs1, rs2, 0x01)); }

    // Immediate ALU
    fn addi(&mut self, rd: u32, rs1: u32, imm: i32) { self.emit(enc_i(OP_IMM, rd, 0, rs1, imm)); }
    fn addiw(&mut self, rd: u32, rs1: u32, imm: i32) { self.emit(enc_i(OP_IMM32, rd, 0, rs1, imm)); }
    fn sltiu(&mut self, rd: u32, rs1: u32, imm: i32) { self.emit(enc_i(OP_IMM, rd, 3, rs1, imm)); }
    fn xori(&mut self, rd: u32, rs1: u32, imm: i32) { self.emit(enc_i(OP_IMM, rd, 4, rs1, imm)); }
    fn andi(&mut self, rd: u32, rs1: u32, imm: i32) { self.emit(enc_i(OP_IMM, rd, 7, rs1, imm)); }
    fn slli(&mut self, rd: u32, rs1: u32, shamt: u32) { self.emit(enc_i(OP_IMM, rd, 1, rs1, (shamt & 63) as i32)); }
    fn srli(&mut self, rd: u32, rs1: u32, shamt: u32) { self.emit(enc_i(OP_IMM, rd, 5, rs1, (shamt & 63) as i32)); }
    fn srai(&mut self, rd: u32, rs1: u32, shamt: u32) { self.emit(enc_i(OP_IMM, rd, 5, rs1, (0x400 | (shamt & 63)) as i32)); }

    // Loads & stores
    fn lb(&mut self, rd: u32, rs1: u32, imm: i32) { self.emit(enc_i(OP_LOAD, rd, 0, rs1, imm)); }
    fn lh(&mut self, rd: u32, rs1: u32, imm: i32) { self.emit(enc_i(OP_LOAD, rd, 1, rs1, imm)); }
    fn lw(&mut self, rd: u32, rs1: u32, imm: i32) { self.emit(enc_i(OP_LOAD, rd, 2, rs1, imm)); }
    fn ld(&mut self, rd: u32, rs1: u32, imm: i32) { self.emit(enc_i(OP_LOAD, rd, 3, rs1, imm)); }
    fn lbu(&mut self, rd: u32, rs1: u32, imm: i32) { self.emit(enc_i(OP_LOAD, rd, 4, rs1, imm)); }
    fn lhu(&mut self, rd: u32, rs1: u32, imm: i32) { self.emit(enc_i(OP_LOAD, rd, 5, rs1, imm)); }
    fn lwu(&mut self, rd: u32, rs1: u32, imm: i32) { self.emit(enc_i(OP_LOAD, rd, 6, rs1, imm)); }
    fn sb(&mut self, rs2: u32, rs1: u32, imm: i32) { self.emit(enc_s(OP_STORE, 0, rs1, rs2, imm)); }
    fn sh(&mut self, rs2: u32, rs1: u32, imm: i32) { self.emit(enc_s(OP_STORE, 1, rs1, rs2, imm)); }
    fn sw(&mut self, rs2: u32, rs1: u32, imm: i32) { self.emit(enc_s(OP_STORE, 2, rs1, rs2, imm)); }
    fn sd(&mut self, rs2: u32, rs1: u32, imm: i32) { self.emit(enc_s(OP_STORE, 3, rs1, rs2, imm)); }

    // Branches & jumps
    fn beq(&mut self, rs1: u32, rs2: u32, imm: i32) { self.emit(enc_b(OP_BRANCH, 0, rs1, rs2, imm)); }
    fn bne(&mut self, rs1: u32, rs2: u32, imm: i32) { self.emit(enc_b(OP_BRANCH, 1, rs1, rs2, imm)); }
    fn blt(&mut self, rs1: u32, rs2: u32, imm: i32) { self.emit(enc_b(OP_BRANCH, 4, rs1, rs2, imm)); }
    fn bge(&mut self, rs1: u32, rs2: u32, imm: i32) { self.emit(enc_b(OP_BRANCH, 5, rs1, rs2, imm)); }
    fn bltu(&mut self, rs1: u32, rs2: u32, imm: i32) { self.emit(enc_b(OP_BRANCH, 6, rs1, rs2, imm)); }
    fn bgeu(&mut self, rs1: u32, rs2: u32, imm: i32) { self.emit(enc_b(OP_BRANCH, 7, rs1, rs2, imm)); }
    fn jal(&mut self, rd: u32, imm: i32) { self.emit(enc_j(OP_JAL, rd, imm)); }
    fn jalr(&mut self, rd: u32, rs1: u32, imm: i32) { self.emit(enc_i(OP_JALR, rd, 0, rs1, imm)); }
    fn lui(&mut self, rd: u32, imm20: u32) { self.emit(enc_u(OP_LUI, rd, imm20)); }
    fn auipc(&mut self, rd: u32, imm20: u32) { self.emit(enc_u(OP_AUIPC, rd, imm20)); }

    /// Materialize a 32-bit sign-extended constant into `rd`.
    fn li32(&mut self, rd: u32, val: i32) {
        if (-2048..=2047).contains(&val) {
            self.addi(rd, ZERO, val);
        } else {
            let lo = (val << 20) >> 20;
            let hi = (val.wrapping_sub(lo)) as u32;
            self.lui(rd, hi);
            if lo != 0 {
                self.addiw(rd, rd, lo);
            }
        }
    }

    /// Materialize an arbitrary 64-bit constant into `rd` (using `rd` only, no extra scratch).
    fn li64(&mut self, rd: u32, val: i64) {
        if let Ok(v32) = i32::try_from(val) {
            self.li32(rd, v32);
            return;
        }
        // Split into 4 chunks (top 20 + 12 + 12 + 12 + 8 -> or exact 2-step hi32 << 32 + lo32).
        let lo12 = ((val << 52) >> 52) as i32;
        let v1 = val.wrapping_sub(i64::from(lo12)) >> 12;
        let mid12 = ((v1 << 52) >> 52) as i32;
        let v2 = v1.wrapping_sub(i64::from(mid12)) >> 12;
        let mid2_12 = ((v2 << 52) >> 52) as i32;
        let hi28 = (v2.wrapping_sub(i64::from(mid2_12)) >> 12) as i32;
        self.li32(rd, hi28);
        self.slli(rd, rd, 12);
        if mid2_12 != 0 {
            self.addi(rd, rd, mid2_12);
        }
        self.slli(rd, rd, 12);
        if mid12 != 0 {
            self.addi(rd, rd, mid12);
        }
        self.slli(rd, rd, 12);
        if lo12 != 0 {
            self.addi(rd, rd, lo12);
        }
    }

    /// Materialize a fixed 2-instruction patchable 32-bit offset into `rd` (`lui + addi` = 8 bytes).
    fn emit_patchable_u32(&mut self, rd: u32) -> usize {
        let idx = self.words.len();
        self.lui(rd, 0);
        self.addi(rd, rd, 0);
        idx
    }

    fn patch_u32(&mut self, idx: usize, rd: u32, val: u32) {
        let v = val as i32;
        let lo = (v << 20) >> 20;
        let hi = (v.wrapping_sub(lo)) as u32;
        self.words[idx] = enc_u(OP_LUI, rd, hi);
        self.words[idx + 1] = enc_i(OP_IMM, rd, 0, rd, lo);
    }

    /// Compute address of slot `slot` on `s11` into `dst`.
    fn slot_addr(&mut self, dst: u32, slot: Slot) {
        let off = (slot as i64) * i64::from(SLOT_BYTES);
        if let Ok(imm) = i32::try_from(off) {
            if (-2048..=2047).contains(&imm) {
                self.addi(dst, S11, imm);
                return;
            }
        }
        self.li64(dst, off);
        self.add(dst, S11, dst);
    }

    fn raw_load_slot_u64(&mut self, rd: u32, slot: Slot) {
        let off = (slot as i64) * i64::from(SLOT_BYTES);
        if (-2048..=2047).contains(&off) {
            self.ld(rd, S11, off as i32);
        } else {
            self.slot_addr(T6, slot);
            self.ld(rd, T6, 0);
        }
    }

    fn raw_store_slot_u64(&mut self, rs: u32, slot: Slot) {
        let off = (slot as i64) * i64::from(SLOT_BYTES);
        if (-2048..=2047).contains(&off) {
            self.sd(rs, S11, off as i32);
        } else {
            self.slot_addr(T6, slot);
            self.sd(rs, T6, 0);
        }
    }

    /// Find `slot` in the 6-register cache, updating its LRU timestamp on hit.
    fn cache_find(&mut self, slot: Slot) -> Option<usize> {
        for i in 0..CACHE_REGS.len() {
            if let Some(e) = &mut self.cache[i] {
                if e.slot == slot {
                    self.cache_tick = self.cache_tick.wrapping_add(1);
                    e.last_use = self.cache_tick;
                    return Some(i);
                }
            }
        }
        None
    }

    /// Allocate a cache register for `slot`, spilling the LRU dirty entry only if still live.
    fn cache_alloc(&mut self, slot: Slot, dirty: bool, sext32: bool, pin0: u32, pin1: u32) -> usize {
        if let Some(i) = self.cache_find(slot) {
            let e = self.cache[i].as_mut().unwrap();
            if dirty {
                e.dirty = true;
                e.sext32 = sext32;
            }
            return i;
        }
        let idx = if let Some(free) = self.cache.iter().enumerate().position(|(i, e)| e.is_none() && CACHE_REGS[i] != pin0 && CACHE_REGS[i] != pin1) {
            free
        } else {
            let mut victim = 0usize;
            let mut oldest = u32::MAX;
            for (i, &reg) in CACHE_REGS.iter().enumerate() {
                if reg == pin0 || reg == pin1 {
                    continue;
                }
                let e = self.cache[i].unwrap();
                // Prefer evicting dead or clean entries first.
                let score = if self.is_dead_now(e.slot) { 0 } else if !e.dirty { e.last_use / 2 } else { e.last_use };
                if score < oldest {
                    oldest = score;
                    victim = i;
                }
            }
            let evicted = self.cache[victim].take().unwrap();
            if evicted.dirty && !self.is_dead_now(evicted.slot) {
                self.raw_store_slot_u64(CACHE_REGS[victim], evicted.slot);
            }
            victim
        };
        self.cache_tick = self.cache_tick.wrapping_add(1);
        self.cache[idx] = Some(CacheEntry { slot, dirty, sext32, last_use: self.cache_tick });
        idx
    }

    /// Flush all live dirty cached slots back to `sp_wasm` memory and clear the cache.
    fn flush_and_clear(&mut self) {
        for (i, &reg) in CACHE_REGS.iter().enumerate() {
            if let Some(e) = self.cache[i].take() {
                if e.dirty && !self.is_dead_now(e.slot) {
                    self.raw_store_slot_u64(reg, e.slot);
                }
            }
        }
    }

    /// Read `slot` as sign-extended `i32`, returning the register holding it directly (0 moves on hit!).
    fn read_i32_reg(&mut self, slot: Slot, fallback: u32, pin: u32) -> u32 {
        if self.cache_enabled {
            if let Some(i) = self.cache_find(slot) {
                let r = CACHE_REGS[i];
                if self.cache[i].unwrap().sext32 {
                    return r;
                }
                self.addiw(fallback, r, 0);
                return fallback;
            }
            let i = self.cache_alloc(slot, false, false, pin, 0);
            let r = CACHE_REGS[i];
            self.raw_load_slot_u64(r, slot);
            self.addiw(fallback, r, 0);
            return fallback;
        }
        self.load_slot_i32(fallback, slot);
        fallback
    }

    /// Read `slot` as 64-bit value, returning the register holding it directly (0 moves on hit!).
    fn read_u64_reg(&mut self, slot: Slot, fallback: u32, pin: u32) -> u32 {
        if self.cache_enabled {
            if let Some(i) = self.cache_find(slot) {
                return CACHE_REGS[i];
            }
            let i = self.cache_alloc(slot, false, false, pin, 0);
            let r = CACHE_REGS[i];
            self.raw_load_slot_u64(r, slot);
            return r;
        }
        self.raw_load_slot_u64(fallback, slot);
        fallback
    }

    /// Allocate a destination register for `slot` (marks dirty; avoids `pin0`/`pin1`).
    fn write_reg(&mut self, slot: Slot, sext32: bool, pin0: u32, pin1: u32) -> u32 {
        if self.cache_enabled {
            let i = self.cache_alloc(slot, true, sext32, pin0, pin1);
            return CACHE_REGS[i];
        }
        T0
    }

    fn load_slot_i32(&mut self, rd: u32, slot: Slot) {
        if self.cache_enabled {
            let (reg, sext) = if let Some(i) = self.cache_find(slot) {
                (CACHE_REGS[i], self.cache[i].unwrap().sext32)
            } else {
                let i = self.cache_alloc(slot, false, false, 0, 0);
                let r = CACHE_REGS[i];
                self.raw_load_slot_u64(r, slot);
                (r, false)
            };
            if sext {
                if rd != reg { self.addi(rd, reg, 0); }
            } else {
                self.addiw(rd, reg, 0);
            }
            return;
        }
        let off = (slot as i64) * i64::from(SLOT_BYTES);
        if (-2048..=2047).contains(&off) {
            self.lw(rd, S11, off as i32);
        } else {
            self.slot_addr(T6, slot);
            self.lw(rd, T6, 0);
        }
    }

    fn load_slot_u32(&mut self, rd: u32, slot: Slot) {
        if self.cache_enabled {
            let reg = if let Some(i) = self.cache_find(slot) {
                CACHE_REGS[i]
            } else {
                let i = self.cache_alloc(slot, false, false, 0, 0);
                let r = CACHE_REGS[i];
                self.raw_load_slot_u64(r, slot);
                r
            };
            self.slli(rd, reg, 32);
            self.srli(rd, rd, 32);
            return;
        }
        let off = (slot as i64) * i64::from(SLOT_BYTES);
        if (-2048..=2047).contains(&off) {
            self.lwu(rd, S11, off as i32);
        } else {
            self.slot_addr(T6, slot);
            self.lwu(rd, T6, 0);
        }
    }

    fn load_slot_u64(&mut self, rd: u32, slot: Slot) {
        if self.cache_enabled {
            let reg = if let Some(i) = self.cache_find(slot) {
                CACHE_REGS[i]
            } else {
                let i = self.cache_alloc(slot, false, false, 0, 0);
                let r = CACHE_REGS[i];
                self.raw_load_slot_u64(r, slot);
                r
            };
            if rd != reg {
                self.addi(rd, reg, 0);
            }
            return;
        }
        self.raw_load_slot_u64(rd, slot);
    }

    fn store_slot_u64(&mut self, rs: u32, slot: Slot) {
        self.store_slot_typed(rs, slot, false);
    }

    fn store_slot_typed(&mut self, rs: u32, slot: Slot, sext32: bool) {
        if self.cache_enabled {
            let i = self.cache_alloc(slot, true, sext32, rs, 0);
            let reg = CACHE_REGS[i];
            if reg != rs {
                self.addi(reg, rs, 0);
            }
            return;
        }
        self.raw_store_slot_u64(rs, slot);
    }

    /// Copy `count` whole slots from where `src` points to where `dst` does. `dst` is as before afterwards, `src`, `T0` and `T1` aren't.
    fn copy_slots(&mut self, dst: u32, src: u32, count: u32) {
        // As far as an immediate reaches from one address
        const STRETCH: u32 = 64;
        for i in 0..count {
            if i > 0 && i % STRETCH == 0 {
                self.addi(src, src, STRETCH as i32 * SLOT_BYTES);
                self.addi(dst, dst, STRETCH as i32 * SLOT_BYTES);
            }
            let off = (i % STRETCH) as i32 * SLOT_BYTES;
            self.ld(T0, src, off);
            self.ld(T1, src, off + 8);
            self.sd(T0, dst, off);
            self.sd(T1, dst, off + 8);
        }
        for _ in 0..count.saturating_sub(1) / STRETCH {
            self.addi(dst, dst, -(STRETCH as i32) * SLOT_BYTES);
        }
    }

    fn copy_slot_16(&mut self, dst: Slot, src: Slot) {
        if dst == src {
            return;
        }
        // Fast path: if `src` is in the scalar register cache, copy in-register with zero RAM ops!
        if self.cache_enabled {
            if let Some(i) = self.cache_find(src) {
                let src_reg = CACHE_REGS[i];
                let sext = self.cache[i].unwrap().sext32;
                self.store_slot_typed(src_reg, dst, sext);
                return;
            }
        }
        self.flush_and_clear();
        self.slot_addr(T4, src);
        self.slot_addr(T5, dst);
        self.ld(T0, T4, 0);
        self.ld(T1, T4, 8);
        self.sd(T0, T5, 0);
        self.sd(T1, T5, 8);
    }

    /// Emit an indirect jump to `CODE_BASE + offset_in_t6` via a patchable 32-bit offset.
    fn emit_jump_to_code_off_patch(&mut self) -> usize {
        let idx = self.emit_patchable_u32(T6);
        self.add(T6, S6, T6);
        self.jalr(ZERO, T6, 0);
        idx
    }

    /// Jump unconditionally to known code byte offset `target_off`.
    fn jump_to_code_off(&mut self, target_off: u32) {
        let cur = self.pc_off();
        let delta = (target_off as i64) - (cur as i64);
        if (-1_048_576..=1_048_574).contains(&delta) {
            self.jal(ZERO, delta as i32);
        } else {
            self.li32(T6, target_off as i32);
            self.add(T6, S6, T6);
            self.jalr(ZERO, T6, 0);
        }
    }

    /// Invoke a `HostAbi` helper at `host_abi_off::*`.
    fn call_host(&mut self, abi_off: i32) {
        self.ld(T6, S0, abi_off);
        self.jalr(RA, T6, 0);
    }

    /// Jump to the shared trap epilogue with `kind`.
    fn emit_trap(&mut self, kind: TrapKind, trap_epilogue_off: u32) {
        self.li32(A0, kind as u32 as i32);
        self.jump_to_code_off(trap_epilogue_off);
    }
}

/// Emit a complete PIC RV64IM machine code image for `module`.
pub fn emit_rv64im(module: &CompiledModule, cfg: Rv64Config) -> Rv64Image {
    emit_rv64im_inner(module, cfg, false)
}

/// Emit a complete PIC RV64IM machine code image with deterministic AOT quantum fuel-yielding
/// (`AOT_YIELD_FUEL`) and per-function resume dispatch prologues.
pub fn emit_rv64im_quantum(module: &CompiledModule, cfg: Rv64Config) -> Rv64Image {
    emit_rv64im_inner(module, cfg, true)
}

fn emit_rv64im_inner(module: &CompiledModule, cfg: Rv64Config, quantum_yield: bool) -> Rv64Image {
    let mut a = Asm::new();

    // -----------------------------------------------------------------------------------------
    // 1. Shared Entry Trampoline & Exit / Yield / Trap Epilogues (at byte offset 0)
    //
    // extern "C" fn enter(a0: *const HostAbi, a1: *mut InstanceCtx, a2: u64 target_pc_off) -> u64
    //   Returns status code: 1 = Returned, 2 = Yielded, 3 = Trapped, 4 = AOT Quantum Fuel Yield
    // -----------------------------------------------------------------------------------------
    let entry_trampoline_off = a.pc_off();
    // Save callee-saved registers & `ra` on host stack `sp` (13 * 8 = 104 -> 112 bytes, 16-byte aligned).
    a.addi(SP, SP, -112);
    a.sd(RA, SP, 0);
    a.sd(S0, SP, 8);
    a.sd(S1, SP, 16);
    a.sd(S2, SP, 24);
    a.sd(S3, SP, 32);
    a.sd(S4, SP, 40);
    a.sd(S5, SP, 48);
    a.sd(S6, SP, 56);
    a.sd(S7, SP, 64);
    a.sd(S8, SP, 72);
    a.sd(S9, SP, 80);
    a.sd(S10, SP, 88);
    a.sd(S11, SP, 96);

    // Load pinned machine state from `a0` (`HostAbi*`) and `a1` (`InstanceCtx*`).
    a.addi(S0, A0, 0);
    a.addi(S1, A1, 0);
    a.ld(S4, S1, ctx_off::MEM_BASE);
    a.ld(S5, S1, ctx_off::MEM_SIZE);
    a.ld(S2, S1, ctx_off::FUEL);
    a.ld(S3, S1, ctx_off::DEPTH);
    a.ld(S11, S1, ctx_off::SP_WASM);
    a.ld(S10, S1, ctx_off::FP_STACK);
    // Compute PIC `CODE_BASE` via `auipc` relative to offset 0!
    let auipc_off = a.pc_off() as i32;
    a.auipc(S6, 0);
    a.addi(S6, S6, -auipc_off);
    a.sd(S6, S1, ctx_off::CODE_BASE);

    // Jump to `CODE_BASE + target_pc_off` (`a2`).
    a.add(T6, S6, A2);
    a.jalr(ZERO, T6, 0);

    // --- Shared Epilogue: return status in `a0` (1=Returned, 2=Yielded, 3=Trapped, 4=AOT Fuel Yield) ---
    let exit_epilogue_off = a.pc_off();
    a.sd(S2, S1, ctx_off::FUEL);
    a.sd(S3, S1, ctx_off::DEPTH);
    a.sd(S11, S1, ctx_off::SP_WASM);
    a.sd(S10, S1, ctx_off::FP_STACK);
    a.sd(A0, S1, ctx_off::STATUS);
    a.ld(RA, SP, 0);
    a.ld(S0, SP, 8);
    a.ld(S1, SP, 16);
    a.ld(S2, SP, 24);
    a.ld(S3, SP, 32);
    a.ld(S4, SP, 40);
    a.ld(S5, SP, 48);
    a.ld(S6, SP, 56);
    a.ld(S7, SP, 64);
    a.ld(S8, SP, 72);
    a.ld(S9, SP, 80);
    a.ld(S10, SP, 88);
    a.ld(S11, SP, 96);
    a.addi(SP, SP, 112);
    a.jalr(ZERO, RA, 0);

    // --- Shared Trap Epilogue: trap kind in `a0` ---
    let trap_epilogue_off = a.pc_off();
    a.sd(A0, S1, ctx_off::TRAP_KIND);
    a.addi(A0, ZERO, 3);
    a.jump_to_code_off(exit_epilogue_off);

    // --- Shared Root-Return Sentinel: when root `_start` frame returns ---
    let root_return_off = a.pc_off();
    a.addi(A0, ZERO, 1);
    a.jump_to_code_off(exit_epilogue_off);

    // --- Shared AOT Quantum Fuel-Yield Epilogue (emitted ONLY when `quantum_yield == true`) ---
    let yield_epilogue_off = if quantum_yield {
        let off = a.pc_off();
        a.addi(A0, ZERO, AOT_YIELD_FUEL as i32);
        a.jump_to_code_off(exit_epilogue_off);
        off
    } else {
        0
    };

    // -----------------------------------------------------------------------------------------
    // 2. Emit every defined function in one linear pass (backpatching inter-function calls)
    // -----------------------------------------------------------------------------------------
    let num_imports = module.imports.len() as u32;
    let mut func_offsets = vec![0u32; module.funcs.len()];
    let mut br_table_offsets: Vec<u32> = Vec::new();
    let mut direct_call_patches: Vec<(usize, usize)> = Vec::new(); // (patch_word_idx, defined_func_idx)

    for (def_idx, func) in module.funcs.iter().enumerate() {
        func_offsets[def_idx] = a.pc_off();
        emit_function(
            &mut a,
            module,
            def_idx,
            func,
            num_imports,
            cfg,
            quantum_yield,
            trap_epilogue_off,
            exit_epilogue_off,
            yield_epilogue_off,
            &mut direct_call_patches,
            &mut br_table_offsets,
        );
    }

    // Backpatch all direct call targets now that all `func_offsets` are known.
    for (patch_idx, target_def_idx) in direct_call_patches {
        a.patch_u32(patch_idx, T6, func_offsets[target_def_idx]);
    }

    let instruction_count = a.words.len();
    Rv64Image {
        words: a.words,
        entry_trampoline_off,
        root_return_off,
        func_offsets,
        br_table_offsets,
        instruction_count,
    }
}

/// Evaluate `HostAbi::float_un(op_id, src_bits) -> u64`.
pub fn eval_host_float_un(op_id: u32, src: u64) -> u64 {
    use crate::softfloat;
    match op_id {
        0 => u64::from(softfloat::f32_abs(src as u32)),
        1 => u64::from(softfloat::f32_neg(src as u32)),
        2 => u64::from(softfloat::f32_ceil(src as u32)),
        3 => u64::from(softfloat::f32_floor(src as u32)),
        4 => u64::from(softfloat::f32_trunc(src as u32)),
        5 => u64::from(softfloat::f32_nearest(src as u32)),
        6 => u64::from(softfloat::f32_sqrt(src as u32)),
        7 => softfloat::f64_abs(src),
        8 => softfloat::f64_neg(src),
        9 => softfloat::f64_ceil(src),
        10 => softfloat::f64_floor(src),
        11 => softfloat::f64_trunc(src),
        12 => softfloat::f64_nearest(src),
        13 => softfloat::f64_sqrt(src),
        _ => unreachable!("float_un_id {op_id}"),
    }
}

/// Evaluate `HostAbi::float_bin(op_id, lhs_bits, rhs_bits) -> u64`.
pub fn eval_host_float_bin(op_id: u32, lhs: u64, rhs: u64) -> u64 {
    use crate::softfloat;
    match op_id {
        0 => u64::from(f32::from_bits(lhs as u32) == f32::from_bits(rhs as u32)),
        1 => u64::from(f32::from_bits(lhs as u32) != f32::from_bits(rhs as u32)),
        2 => u64::from(f32::from_bits(lhs as u32) < f32::from_bits(rhs as u32)),
        3 => u64::from(f32::from_bits(lhs as u32) > f32::from_bits(rhs as u32)),
        4 => u64::from(f32::from_bits(lhs as u32) <= f32::from_bits(rhs as u32)),
        5 => u64::from(f32::from_bits(lhs as u32) >= f32::from_bits(rhs as u32)),
        6 => u64::from(softfloat::f32_add(lhs as u32, rhs as u32)),
        7 => u64::from(softfloat::f32_sub(lhs as u32, rhs as u32)),
        8 => u64::from(softfloat::f32_mul(lhs as u32, rhs as u32)),
        9 => u64::from(softfloat::f32_div(lhs as u32, rhs as u32)),
        10 => u64::from(softfloat::f32_min(lhs as u32, rhs as u32)),
        11 => u64::from(softfloat::f32_max(lhs as u32, rhs as u32)),
        12 => u64::from(softfloat::f32_copysign(lhs as u32, rhs as u32)),
        13 => u64::from(f64::from_bits(lhs) == f64::from_bits(rhs)),
        14 => u64::from(f64::from_bits(lhs) != f64::from_bits(rhs)),
        15 => u64::from(f64::from_bits(lhs) < f64::from_bits(rhs)),
        16 => u64::from(f64::from_bits(lhs) > f64::from_bits(rhs)),
        17 => u64::from(f64::from_bits(lhs) <= f64::from_bits(rhs)),
        18 => u64::from(f64::from_bits(lhs) >= f64::from_bits(rhs)),
        19 => softfloat::f64_add(lhs, rhs),
        20 => softfloat::f64_sub(lhs, rhs),
        21 => softfloat::f64_mul(lhs, rhs),
        22 => softfloat::f64_div(lhs, rhs),
        23 => softfloat::f64_min(lhs, rhs),
        24 => softfloat::f64_max(lhs, rhs),
        25 => softfloat::f64_copysign(lhs, rhs),
        _ => unreachable!("float_bin_id {op_id}"),
    }
}

/// Evaluate `HostAbi::conv(op_id, src_bits) -> Result<u64, TrapKind>`.
pub fn eval_host_conv(op_id: u32, src: u64) -> Result<u64, TrapKind> {
    use crate::softfloat;
    Ok(match op_id {
        0 => softfloat::i32_trunc_f32_s(src as u32)? as i64 as u64,
        1 => u64::from(softfloat::i32_trunc_f32_u(src as u32)?),
        2 => softfloat::i32_trunc_f64_s(src)? as i64 as u64,
        3 => u64::from(softfloat::i32_trunc_f64_u(src)?),
        4 => softfloat::i64_trunc_f32_s(src as u32)? as u64,
        5 => softfloat::i64_trunc_f32_u(src as u32)?,
        6 => softfloat::i64_trunc_f64_s(src)? as u64,
        7 => softfloat::i64_trunc_f64_u(src)?,
        8 => u64::from(((src as i32) as f32).to_bits()),
        9 => u64::from(((src as u32) as f32).to_bits()),
        10 => u64::from(((src as i64) as f32).to_bits()),
        11 => u64::from((src as f32).to_bits()),
        12 => u64::from(softfloat::f32_demote_f64(src)),
        13 => ((src as i32) as f64).to_bits(),
        14 => ((src as u32) as f64).to_bits(),
        15 => ((src as i64) as f64).to_bits(),
        16 => (src as f64).to_bits(),
        17 => softfloat::f64_promote_f32(src as u32),
        18 => softfloat::i32_trunc_sat_f32_s(src as u32) as i64 as u64,
        19 => u64::from(softfloat::i32_trunc_sat_f32_u(src as u32)),
        20 => softfloat::i32_trunc_sat_f64_s(src) as i64 as u64,
        21 => u64::from(softfloat::i32_trunc_sat_f64_u(src)),
        22 => softfloat::i64_trunc_sat_f32_s(src as u32) as u64,
        23 => softfloat::i64_trunc_sat_f32_u(src as u32),
        24 => softfloat::i64_trunc_sat_f64_s(src) as u64,
        25 => softfloat::i64_trunc_sat_f64_u(src),
        _ => unreachable!("conv_id {op_id}"),
    })
}

#[allow(clippy::too_many_arguments)]
fn emit_function(
    a: &mut Asm,
    module: &CompiledModule,
    def_idx: usize,
    func: &CompiledFunc,
    num_imports: u32,
    cfg: Rv64Config,
    quantum_yield: bool,
    trap_epilogue_off: u32,
    exit_epilogue_off: u32,
    yield_epilogue_off: u32,
    direct_call_patches: &mut Vec<(usize, usize)>,
    br_table_offsets: &mut Vec<u32>,
) {
    // A function may pass a vector on that it got from a call, with no operation that says so (`select`)
    let gives_v128 = |type_idx: u32| module.types[type_idx as usize].results.contains(&ValType::V128);
    let has_v128 = func.local_types.contains(&ValType::V128)
        || module.types[func.type_idx as usize].params.contains(&ValType::V128)
        || func.ops.iter().any(|op| {
            matches!(
                op,
                Op::ConstV128(..)
                    | Op::SimdLoad { .. }
                    | Op::SimdLoadLane { .. }
                    | Op::SimdStore { .. }
                    | Op::SimdStoreLane { .. }
                    | Op::SimdShuffle { .. }
                    | Op::SimdSplat { .. }
                    | Op::SimdExtractLane { .. }
                    | Op::SimdReplaceLane { .. }
                    | Op::SimdToI32 { .. }
                    | Op::SimdShift { .. }
                    | Op::SimdUnary { .. }
                    | Op::SimdBinary { .. }
                    | Op::SimdBitselect { .. }
            ) || match *op {
                Op::GlobalGet { idx, .. } | Op::GlobalSet { idx, .. } => {
                    module.globals.get(idx as usize).is_some_and(|g| g.ty == ValType::V128)
                }
                Op::CallDirect { func: target, .. } if target >= num_imports => gives_v128(module.funcs[(target - num_imports) as usize].type_idx),
                Op::CallIndirect { type_idx, .. } => gives_v128(type_idx),
                _ => false,
            }
        });
    let n_ops = func.ops.len();
    let mut op_offsets = vec![0u32; n_ops + 1];
    let mut intra_patches: Vec<(usize, usize)> = Vec::new(); // (patch_word_idx, target_ir_op_idx)
    let mut br_table_patches: Vec<(usize, usize)> = Vec::new(); // (table_data_word_idx, target_ir_op_idx)

    // Pre-mark all intra-function branch targets so the basic-block register cache flushes before them.
    let mut is_target = vec![false; n_ops + 1];
    for op in &func.ops {
        match *op {
            Op::Br(t) | Op::BrIf { target: t, .. } | Op::BrIfNot { target: t, .. } => {
                is_target[t as usize] = true;
            }
            Op::BrTable { start, len, default, .. } => {
                is_target[default as usize] = true;
                for i in 0..len {
                    is_target[func.br_tables[(start + i) as usize] as usize] = true;
                }
            }
            _ => {}
        }
    }

    // Compute single-BB temporary liveness for `slot >= num_locals`:
    // A temporary slot whose writes and reads all occur in ONE basic block (and never in opaque
    // calls/returns/SIMD) is proven dead after its last read `ir_pc` and NEVER spilled to RAM!
    let num_locals = func.param_count as usize + func.local_types.len();
    let n_slots = func.frame_slots as usize;
    struct BbLive {
        num_locals: usize,
        n_slots: usize,
        bb: Vec<Option<u32>>,
        multi: Vec<bool>,
        last_read: Vec<usize>,
    }
    impl BbLive {
        fn rw(&mut self, s: Slot, bb: u32, pc: usize, is_read: bool) {
            let idx = s as usize;
            if idx < self.num_locals || idx >= self.n_slots {
                return;
            }
            match self.bb[idx] {
                None => self.bb[idx] = Some(bb),
                Some(prev) if prev != bb => self.multi[idx] = true,
                _ => {}
            }
            if is_read && pc > self.last_read[idx] {
                self.last_read[idx] = pc;
            }
        }
        fn opaque(&mut self, base: Slot, count: u32) {
            for i in 0..count {
                let idx = (base + i) as usize;
                if idx < self.n_slots {
                    self.multi[idx] = true;
                }
            }
        }
    }
    let mut lv = BbLive {
        num_locals,
        n_slots,
        bb: vec![None; n_slots],
        multi: vec![false; n_slots],
        last_read: vec![0; n_slots],
    };
    let mut cur_bb: u32 = 0;
    for (ir_pc, op) in func.ops.iter().enumerate() {
        if is_target[ir_pc] {
            cur_bb += 1;
        }
        match *op {
            Op::ChargeFuelBulk(s) => {
                if quantum_yield {
                    cur_bb += 1;
                }
                lv.rw(s, cur_bb, ir_pc, true);
            }
            Op::ConstI32(d, _) | Op::ConstI64(d, _) | Op::ConstF32(d, _) | Op::ConstF64(d, _)
            | Op::ConstRef(d, _, _) | Op::MemorySize(d) => lv.rw(d, cur_bb, ir_pc, false),
            Op::ConstV128(d, _) => lv.opaque(d, 1),
            Op::Copy(d, s) | Op::RefIsNull { dst: d, src: s }
            | Op::I32Un { dst: d, src: s, .. } | Op::I64Un { dst: d, src: s, .. }
            | Op::FloatUn { dst: d, src: s, .. } | Op::Conv { dst: d, src: s, .. }
            | Op::Load { dst: d, addr: s, .. } | Op::MemoryGrow { dst: d, delta: s } => {
                lv.rw(s, cur_bb, ir_pc, true);
                lv.rw(d, cur_bb, ir_pc, false);
            }
            Op::Store { addr, val, .. } => {
                lv.rw(addr, cur_bb, ir_pc, true);
                lv.rw(val, cur_bb, ir_pc, true);
            }
            Op::I32Bin { dst: d, lhs, rhs, .. } | Op::I64Bin { dst: d, lhs, rhs, .. }
            | Op::FloatBin { dst: d, lhs, rhs, .. } => {
                lv.rw(lhs, cur_bb, ir_pc, true);
                lv.rw(rhs, cur_bb, ir_pc, true);
                lv.rw(d, cur_bb, ir_pc, false);
            }
            Op::Select { dst, a: sa, b: sb, cond } => {
                lv.rw(cond, cur_bb, ir_pc, true);
                if has_v128 {
                    lv.opaque(sa, 1);
                    lv.opaque(sb, 1);
                    lv.opaque(dst, 1);
                } else {
                    lv.rw(sa, cur_bb, ir_pc, true);
                    lv.rw(sb, cur_bb, ir_pc, true);
                    lv.rw(dst, cur_bb, ir_pc, false);
                }
            }
            Op::GlobalGet { dst, idx } => {
                if module.globals.get(idx as usize).is_some_and(|g| g.ty == ValType::V128) {
                    lv.opaque(dst, 1);
                } else {
                    lv.rw(dst, cur_bb, ir_pc, false);
                }
            }
            Op::GlobalSet { src, idx } => {
                if module.globals.get(idx as usize).is_some_and(|g| g.ty == ValType::V128) {
                    lv.opaque(src, 1);
                } else {
                    lv.rw(src, cur_bb, ir_pc, true);
                }
            }
            Op::TableGet { dst, idx, .. } => { lv.rw(idx, cur_bb, ir_pc, true); lv.opaque(dst, 1); }
            Op::TableSet { idx, val, .. } => { lv.rw(idx, cur_bb, ir_pc, true); lv.opaque(val, 1); }
            Op::Br(_) => { cur_bb += 1; }
            Op::BrIf { cond, .. } | Op::BrIfNot { cond, .. } => { lv.rw(cond, cur_bb, ir_pc, true); cur_bb += 1; }
            Op::BrTable { idx, .. } => { lv.rw(idx, cur_bb, ir_pc, true); cur_bb += 1; }
            Op::Return { src_base, count } => { lv.opaque(src_base, count); cur_bb += 1; }
            Op::CallDirect { arg_base, argc, ret_base, retc, .. } => {
                lv.opaque(arg_base, argc);
                lv.opaque(ret_base, retc);
                cur_bb += 1;
            }
            Op::CallIndirect { idx, arg_base, argc, ret_base, retc, .. } => {
                lv.rw(idx, cur_bb, ir_pc, true);
                lv.opaque(arg_base, argc);
                lv.opaque(ret_base, retc);
                cur_bb += 1;
            }
            Op::MemoryCopy { dst, src, len } | Op::MemoryFill { dst, val: src, len }
            | Op::MemoryInit { dst, src, len, .. } => {
                lv.rw(dst, cur_bb, ir_pc, true);
                lv.rw(src, cur_bb, ir_pc, true);
                lv.rw(len, cur_bb, ir_pc, true);
            }
            Op::SimdLoad { dst, addr, .. } | Op::SimdSplat { dst, scalar: addr, .. }
            | Op::SimdExtractLane { dst, vec: addr, .. } | Op::SimdToI32 { dst, vec: addr, .. }
            | Op::SimdUnary { dst, src: addr, .. } => {
                lv.opaque(addr, 1);
                lv.opaque(dst, 1);
            }
            Op::SimdStore { addr, val, .. } => { lv.opaque(addr, 1); lv.opaque(val, 1); }
            Op::SimdLoadLane { dst, addr, vec, .. } | Op::SimdReplaceLane { dst, vec: addr, scalar: vec, .. }
            | Op::SimdShift { dst, vec: addr, shift: vec, .. } | Op::SimdBinary { dst, lhs: addr, rhs: vec, .. }
            | Op::SimdShuffle { dst, a: addr, b: vec, .. } => {
                lv.opaque(addr, 1);
                lv.opaque(vec, 1);
                lv.opaque(dst, 1);
            }
            Op::SimdStoreLane { addr, vec, .. } => { lv.opaque(addr, 1); lv.opaque(vec, 1); }
            Op::SimdBitselect { dst, a: sa, b: sb, mask } => {
                lv.opaque(sa, 1);
                lv.opaque(sb, 1);
                lv.opaque(mask, 1);
                lv.opaque(dst, 1);
            }
            Op::ChargeFuel(cost) => {
                if quantum_yield && cost > 0 {
                    cur_bb += 1;
                }
            }
            Op::EnterDepth(_) | Op::ExitDepth(_) | Op::DataDrop(_) | Op::Trap(_) => {}
        }
    }
    a.dead_after_pc = (0..n_slots)
        .map(|idx| {
            if idx >= num_locals && !lv.multi[idx] && lv.bb[idx].is_some() {
                lv.last_read[idx]
            } else {
                usize::MAX
            }
        })
        .collect();
    a.cur_pc = 0;
    // Which register is freed follows from the function alone, wherever in the module it stands
    a.cache_tick = 0;

    let caller_frame_bytes = (func.frame_slots as i64) * i64::from(SLOT_BYTES);

    // Reserve per-function resume dispatch table entries (`0..num_yield_sites` for fuel-yield
    // sites, `num_yield_sites..total_sites` for call-return sites) and emit the deterministic
    // resume dispatch prologue when `quantum_yield == true`.
    let (resume_table_start, num_yield_sites, total_sites) = if quantum_yield {
        let mut n_yield = 0usize;
        let mut n_call = 0usize;
        for op in &func.ops {
            match *op {
                Op::ChargeFuel(cost) if cost > 0 => n_yield += 1,
                Op::ChargeFuelBulk(_) => n_yield += 1,
                Op::CallDirect { func: target_fn, .. } if target_fn >= num_imports => n_call += 1,
                Op::CallIndirect { .. } => n_call += 1,
                _ => {}
            }
        }
        let table_start = br_table_offsets.len();
        let total = n_yield + n_call;
        br_table_offsets.resize(table_start + total, 0);
        let resume_table_byte_off = (table_start * 4) as i32;

        a.cache_enabled = false;
        // Fast path on normal calls: 2 instructions (branch taken when RESUME_DEPTH == 0).
        a.ld(T0, S1, ctx_off::RESUME_DEPTH);
        let normal_entry_br = a.words.len();
        a.beq(T0, ZERO, 0);

        // --- Resume dispatch slow path (`RESUME_DEPTH > 0`) ---
        a.ld(T1, S1, ctx_off::RESUME_PLAN_PTR);

        // Verify `plan.frame_slots == func.frame_slots`.
        a.ld(T3, T1, 16);
        a.li32(T4, func.frame_slots as i32);
        let slots_ok = a.words.len();
        a.beq(T3, T4, 0);
        a.emit_trap(TrapKind::Unreachable, trap_epilogue_off);
        let after_slots_ok = a.pc_off();
        a.words[slots_ok] = enc_b(OP_BRANCH, 0, T3, T4, (after_slots_ok - (slots_ok as u32 * 4)) as i32);

        // Verify `plan.func_idx == def_idx`.
        a.ld(T3, T1, 48);
        a.li32(T4, def_idx as i32);
        let fidx_ok = a.words.len();
        a.beq(T3, T4, 0);
        a.emit_trap(TrapKind::Unreachable, trap_epilogue_off);
        let after_fidx_ok = a.pc_off();
        a.words[fidx_ok] = enc_b(OP_BRANCH, 0, T3, T4, (after_fidx_ok - (fidx_ok as u32 * 4)) as i32);

        // Load `site_id` into `T2` and decrement `RESUME_DEPTH`.
        a.ld(T2, T1, 8);
        a.addi(T0, T0, -1);
        a.sd(T0, S1, ctx_off::RESUME_DEPTH);
        let is_caller_br = a.words.len();
        a.bne(T0, ZERO, 0);

        // Topmost frame (`RESUME_DEPTH == 0`): `site_id` must be `< num_yield_sites`.
        a.li32(T3, n_yield as i32);
        let top_ok = a.words.len();
        a.bltu(T2, T3, 0);
        a.emit_trap(TrapKind::Unreachable, trap_epilogue_off);
        let after_top_ok = a.pc_off();
        a.words[top_ok] = enc_b(OP_BRANCH, 6, T2, T3, (after_top_ok - (top_ok as u32 * 4)) as i32);
        a.ld(T4, S1, ctx_off::BR_TABLES_BASE);
        a.li32(T5, resume_table_byte_off);
        a.add(T4, T4, T5);
        a.slli(T5, T2, 2);
        a.add(T4, T4, T5);
        a.lwu(T6, T4, 0);
        a.add(T6, S6, T6);
        a.jalr(ZERO, T6, 0);

        // Caller frame (`RESUME_DEPTH > 0`): `site_id` must be in `num_yield_sites..total_sites`.
        let caller_pc = a.pc_off();
        a.words[is_caller_br] = enc_b(OP_BRANCH, 1, T0, ZERO, (caller_pc - (is_caller_br as u32 * 4)) as i32);
        a.li32(T3, n_yield as i32);
        let ge_yield_ok = a.words.len();
        a.bgeu(T2, T3, 0);
        a.emit_trap(TrapKind::Unreachable, trap_epilogue_off);
        let after_ge_yield = a.pc_off();
        a.words[ge_yield_ok] = enc_b(OP_BRANCH, 7, T2, T3, (after_ge_yield - (ge_yield_ok as u32 * 4)) as i32);
        a.li32(T3, total as i32);
        let lt_total_ok = a.words.len();
        a.bltu(T2, T3, 0);
        a.emit_trap(TrapKind::Unreachable, trap_epilogue_off);
        let after_lt_total = a.pc_off();
        a.words[lt_total_ok] = enc_b(OP_BRANCH, 6, T2, T3, (after_lt_total - (lt_total_ok as u32 * 4)) as i32);

        // Lookup `return_pc_off` into `T6`.
        a.ld(T4, S1, ctx_off::BR_TABLES_BASE);
        a.li32(T5, resume_table_byte_off);
        a.add(T4, T4, T5);
        a.slli(T5, T2, 2);
        a.add(T4, T4, T5);
        a.lwu(T6, T4, 0);

        // Push 64-byte frame onto `S10`.
        a.sd(T6, S10, 0);
        a.sd(S11, S10, 8);
        a.ld(T3, T1, 40); // ret_count
        a.sd(T3, S10, 24);
        a.ld(T4, T1, 32); // ret_base_slot
        a.sd(T4, S10, 56);
        a.addi(T5, ZERO, 0);
        let no_ret_br = a.words.len();
        a.beq(T3, ZERO, 0);
        a.slli(T5, T4, 4);
        a.add(T5, S11, T5);
        let after_ret_dst = a.pc_off();
        a.words[no_ret_br] = enc_b(OP_BRANCH, 0, T3, ZERO, (after_ret_dst - (no_ret_br as u32 * 4)) as i32);
        a.sd(T5, S10, 16);
        a.li32(T4, def_idx as i32);
        a.sd(T4, S10, 32);
        a.sd(T2, S10, 40);
        a.li32(T4, func.frame_slots as i32);
        a.sd(T4, S10, 48);
        a.addi(S10, S10, QUANTUM_CALL_FRAME_BYTES);

        // Advance `RESUME_PLAN_PTR` by 56 bytes, load next frame's `S11` and `func_pc_off`, and jump.
        a.addi(T1, T1, RESUME_PLAN_ENTRY_BYTES);
        a.sd(T1, S1, ctx_off::RESUME_PLAN_PTR);
        a.ld(S11, T1, 24);
        a.ld(T6, T1, 0);
        a.add(T6, S6, T6);
        a.jalr(ZERO, T6, 0);

        let normal_entry_pc = a.pc_off();
        a.words[normal_entry_br] = enc_b(OP_BRANCH, 0, T0, ZERO, (normal_entry_pc - (normal_entry_br as u32 * 4)) as i32);
        (table_start, n_yield, total)
    } else {
        (0, 0, 0)
    };
    let mut next_yield_site = 0usize;
    let mut next_call_site = num_yield_sites;

    // Initialize declared locals (`param_count..num_locals`) to their Wasm default values
    // (`0` for numbers/v128, `-1` for `funcref`/`externref`).
    a.cache_enabled = false;
    let mut ref_neg1_loaded = false;
    for (i, &vt) in func.local_types.iter().enumerate() {
        let slot = func.param_count + i as u32;
        match vt {
            ValType::FuncRef | ValType::ExternRef => {
                if !ref_neg1_loaded {
                    a.addi(T0, ZERO, -1);
                    ref_neg1_loaded = true;
                }
                a.raw_store_slot_u64(T0, slot);
            }
            ValType::V128 => {
                a.slot_addr(T5, slot);
                a.sd(ZERO, T5, 0);
                a.sd(ZERO, T5, 8);
            }
            _ => a.raw_store_slot_u64(ZERO, slot),
        }
    }
    a.cache_enabled = true;

    for (ir_pc, op) in func.ops.iter().enumerate() {
        a.cur_pc = ir_pc;
        if is_target[ir_pc] {
            a.flush_and_clear();
        }
        op_offsets[ir_pc] = a.pc_off();
        match *op {
            Op::EnterDepth(w) => {
                if (-2048..=2047).contains(&w) {
                    a.addi(S3, S3, w as i32);
                } else {
                    a.li64(T0, w);
                    a.add(S3, S3, T0);
                }
                // If `S3 > WASM_MAX_CALL_DEPTH`, trap StackExhausted.
                a.li32(T0, chronolog_wasi_proof_core::meter::WASM_MAX_CALL_DEPTH as i32);
                let skip = a.words.len();
                a.bge(T0, S3, 0); // if limit >= depth -> ok
                a.emit_trap(TrapKind::StackExhausted, trap_epilogue_off);
                let after = a.pc_off();
                a.words[skip] = enc_b(OP_BRANCH, 5, T0, S3, (after - (skip as u32 * 4)) as i32);
            }
            Op::ExitDepth(w) => {
                if (-2048..=2047).contains(&(-w)) {
                    a.addi(S3, S3, (-w) as i32);
                } else {
                    a.li64(T0, w);
                    a.sub(S3, S3, T0);
                }
            }
            Op::ChargeFuel(cost) => {
                if cost > 0 {
                    if quantum_yield {
                        a.flush_and_clear();
                        let yield_pc_off = a.pc_off();
                        let site_id = next_yield_site;
                        next_yield_site += 1;
                        br_table_offsets[resume_table_start + site_id] = yield_pc_off;

                        // 2-instruction fast path when S2 >= cost: subtract cost & branch if S2 >= 0.
                        if (-2048..=2047).contains(&(-cost)) {
                            a.addi(S2, S2, (-cost) as i32);
                        } else {
                            a.li64(T0, cost);
                            a.sub(S2, S2, T0);
                        }
                        let skip = a.words.len();
                        a.bge(S2, ZERO, 0);
                        // Slow path: S2 < 0 (old_S2 < cost). Recompute T0 = old_S2 = S2 + cost.
                        if (-2048..=2047).contains(&cost) {
                            a.addi(T0, S2, cost as i32);
                        } else {
                            a.li64(T0, cost);
                            a.add(T0, S2, T0);
                        }
                        a.ld(T1, S1, ctx_off::FUEL_INITIAL);
                        // Avoid 0-progress livelock: if old_S2 >= FUEL_INITIAL (0 fuel spent), continue.
                        let no_yield = a.words.len();
                        a.bge(T0, T1, 0);
                        // Fuel spent > 0: restore S2 = old_S2, record yield marker, and unwind cleanly.
                        a.addi(S2, T0, 0);
                        a.li32(T0, def_idx as i32);
                        a.sd(T0, S1, ctx_off::YIELD_FUNC_IDX);
                        a.li32(T0, site_id as i32);
                        a.sd(T0, S1, ctx_off::YIELD_SITE_ID);
                        a.li32(T0, func.frame_slots as i32);
                        a.sd(T0, S1, ctx_off::YIELD_FRAME_SLOTS);
                        a.li32(T0, yield_pc_off as i32);
                        a.sd(T0, S1, ctx_off::RESUME_PC_OFF);
                        a.jump_to_code_off(yield_epilogue_off);
                        let after = a.pc_off();
                        a.words[skip] = enc_b(OP_BRANCH, 5, S2, ZERO, (after - (skip as u32 * 4)) as i32);
                        a.words[no_yield] = enc_b(OP_BRANCH, 5, T0, T1, (after - (no_yield as u32 * 4)) as i32);
                    } else {
                        if (-2048..=2047).contains(&(-cost)) {
                            a.addi(S2, S2, (-cost) as i32);
                        } else {
                            a.li64(T0, cost);
                            a.sub(S2, S2, T0);
                        }
                        let skip = a.words.len();
                        a.bge(S2, ZERO, 0);
                        a.emit_trap(TrapKind::FuelExhausted, trap_epilogue_off);
                        let after = a.pc_off();
                        a.words[skip] = enc_b(OP_BRANCH, 5, S2, ZERO, (after - (skip as u32 * 4)) as i32);
                    }
                }
            }
            Op::ChargeFuelBulk(len_slot) => {
                if quantum_yield {
                    a.flush_and_clear();
                    a.cache_enabled = false;
                    let yield_pc_off = a.pc_off();
                    let site_id = next_yield_site;
                    next_yield_site += 1;
                    br_table_offsets[resume_table_start + site_id] = yield_pc_off;

                    a.load_slot_u32(T0, len_slot);
                    a.srli(T0, T0, 6);
                    // If S2 <= 0 -> slow check.
                    let slow_br = a.words.len();
                    a.bge(ZERO, S2, 0);
                    // S2 > 0: if S2 >= cost -> charge_ok.
                    let fast_ok = a.words.len();
                    a.bge(S2, T0, 0);
                    let slow_pc = a.pc_off();
                    a.words[slow_br] = enc_b(OP_BRANCH, 5, ZERO, S2, (slow_pc - (slow_br as u32 * 4)) as i32);
                    // Slow check: if S2 >= FUEL_INITIAL (0 fuel spent), do not yield.
                    a.ld(T1, S1, ctx_off::FUEL_INITIAL);
                    let zero_spent_ok = a.words.len();
                    a.bge(S2, T1, 0);
                    a.li32(T0, def_idx as i32);
                    a.sd(T0, S1, ctx_off::YIELD_FUNC_IDX);
                    a.li32(T0, site_id as i32);
                    a.sd(T0, S1, ctx_off::YIELD_SITE_ID);
                    a.li32(T0, func.frame_slots as i32);
                    a.sd(T0, S1, ctx_off::YIELD_FRAME_SLOTS);
                    a.li32(T0, yield_pc_off as i32);
                    a.sd(T0, S1, ctx_off::RESUME_PC_OFF);
                    a.jump_to_code_off(yield_epilogue_off);

                    let charge_ok_pc = a.pc_off();
                    a.words[fast_ok] = enc_b(OP_BRANCH, 5, S2, T0, (charge_ok_pc - (fast_ok as u32 * 4)) as i32);
                    a.words[zero_spent_ok] = enc_b(OP_BRANCH, 5, S2, T1, (charge_ok_pc - (zero_spent_ok as u32 * 4)) as i32);
                    a.sub(S2, S2, T0);
                    a.cache_enabled = true;
                } else {
                    a.load_slot_u32(T0, len_slot);
                    a.srli(T0, T0, 6);
                    a.sub(S2, S2, T0);
                    let skip = a.words.len();
                    a.bge(S2, ZERO, 0);
                    a.emit_trap(TrapKind::FuelExhausted, trap_epilogue_off);
                    let after = a.pc_off();
                    a.words[skip] = enc_b(OP_BRANCH, 5, S2, ZERO, (after - (skip as u32 * 4)) as i32);
                }
            }
            Op::ConstI32(dst, v) => {
                let r = a.write_reg(dst, true, 0, 0);
                a.li32(r, v);
                if !a.cache_enabled { a.raw_store_slot_u64(r, dst); }
            }
            Op::ConstI64(dst, v) => {
                let r = a.write_reg(dst, false, 0, 0);
                a.li64(r, v);
                if !a.cache_enabled { a.raw_store_slot_u64(r, dst); }
            }
            Op::ConstF32(dst, b) => {
                let r = a.write_reg(dst, false, 0, 0);
                a.li64(r, i64::from(b));
                if !a.cache_enabled { a.raw_store_slot_u64(r, dst); }
            }
            Op::ConstF64(dst, b) => {
                let r = a.write_reg(dst, false, 0, 0);
                a.li64(r, b as i64);
                if !a.cache_enabled { a.raw_store_slot_u64(r, dst); }
            }
            Op::ConstV128(dst, bytes) => {
                a.flush_and_clear();
                let lo = u64::from_le_bytes(bytes[0..8].try_into().unwrap()) as i64;
                let hi = u64::from_le_bytes(bytes[8..16].try_into().unwrap()) as i64;
                a.slot_addr(T5, dst);
                a.li64(T0, lo);
                a.sd(T0, T5, 0);
                a.li64(T0, hi);
                a.sd(T0, T5, 8);
            }
            Op::ConstRef(dst, _, r) => {
                // Encode `Option<u32>` as `u64`: `None => u64::MAX`, `Some(i) => i as u64`.
                let enc: i64 = match r {
                    None => -1,
                    Some(idx) => i64::from(idx),
                };
                a.li64(T0, enc);
                a.store_slot_u64(T0, dst);
            }
            Op::Copy(dst, src) => {
                if !has_v128 && a.cache_enabled {
                    if dst != src {
                        let (r, sext) = if let Some(i) = a.cache_find(src) {
                            (CACHE_REGS[i], a.cache[i].unwrap().sext32)
                        } else {
                            let r = a.read_u64_reg(src, T0, 0);
                            (r, false)
                        };
                        a.store_slot_typed(r, dst, sext);
                    }
                } else {
                    a.copy_slot_16(dst, src);
                }
            }
            Op::Select { dst, a: sa, b: sb, cond } => {
                if !has_v128 && a.cache_enabled {
                    let rc = a.read_i32_reg(cond, T2, 0);
                    if rc != T2 { a.addi(T2, rc, 0); }
                    let ra = a.read_u64_reg(sa, T0, 0);
                    let rb = a.read_u64_reg(sb, T1, ra);
                    let rd = a.write_reg(dst, false, ra, rb);
                    if rd != ra { a.addi(rd, ra, 0); }
                    let skip = a.words.len();
                    a.bne(T2, ZERO, 0);
                    if rd != rb { a.addi(rd, rb, 0); }
                    let after = a.pc_off();
                    a.words[skip] = enc_b(OP_BRANCH, 1, T2, ZERO, (after - (skip as u32 * 4)) as i32);
                } else {
                    a.load_slot_i32(T2, cond);
                    a.flush_and_clear();
                    a.slot_addr(T4, sa);
                    let skip = a.words.len();
                    a.bne(T2, ZERO, 0);
                    a.slot_addr(T4, sb);
                    let after = a.pc_off();
                    a.words[skip] = enc_b(OP_BRANCH, 1, T2, ZERO, (after - (skip as u32 * 4)) as i32);
                    a.slot_addr(T5, dst);
                    a.ld(T0, T4, 0);
                    a.ld(T1, T4, 8);
                    a.sd(T0, T5, 0);
                    a.sd(T1, T5, 8);
                }
            }
            Op::RefIsNull { dst, src } => {
                a.load_slot_u64(T0, src);
                a.addi(T0, T0, 1); // -1 + 1 == 0 iff null!
                a.sltiu(T0, T0, 1);
                a.store_slot_u64(T0, dst);
            }
            Op::GlobalGet { dst, idx } => {
                let gty = module.globals.get(idx as usize).map(|g| g.ty);
                if gty == Some(ValType::V128) {
                    a.flush_and_clear();
                    a.addi(A0, S1, 0);
                    a.li32(A1, idx as i32);
                    a.slot_addr(A2, dst);
                    a.call_host(host_abi_off::GLOBAL_GET);
                } else {
                    let is_i32 = gty == Some(ValType::I32);
                    let off = (idx as i32) * 16;
                    a.ld(T0, S1, ctx_off::GLOBALS_BASE);
                    let rd = a.write_reg(dst, is_i32, 0, 0);
                    if (-2048..=2047).contains(&off) {
                        if is_i32 { a.lw(rd, T0, off); } else { a.ld(rd, T0, off); }
                    } else {
                        a.li32(T1, off);
                        a.add(T0, T0, T1);
                        if is_i32 { a.lw(rd, T0, 0); } else { a.ld(rd, T0, 0); }
                    }
                    if !a.cache_enabled { a.raw_store_slot_u64(rd, dst); }
                }
            }
            Op::GlobalSet { idx, src } => {
                let gty = module.globals.get(idx as usize).map(|g| g.ty);
                if gty == Some(ValType::V128) {
                    a.flush_and_clear();
                    a.addi(A0, S1, 0);
                    a.li32(A1, idx as i32);
                    a.slot_addr(A2, src);
                    a.call_host(host_abi_off::GLOBAL_SET);
                } else {
                    let is_i32 = gty == Some(ValType::I32);
                    let rs = if is_i32 { a.read_i32_reg(src, T1, 0) } else { a.read_u64_reg(src, T1, 0) };
                    let off = (idx as i32) * 16;
                    a.ld(T0, S1, ctx_off::GLOBALS_BASE);
                    if (-2048..=2047).contains(&off) {
                        a.sd(rs, T0, off);
                    } else {
                        a.li32(T2, off);
                        a.add(T0, T0, T2);
                        a.sd(rs, T0, 0);
                    }
                }
            }
            Op::TableGet { dst, table, idx } => {
                a.load_slot_u32(A2, idx);
                a.flush_and_clear();
                a.addi(A0, S1, 0);
                a.li32(A1, table as i32);
                a.slot_addr(A3, dst);
                a.call_host(host_abi_off::TABLE_GET);
                emit_trap_if_nonzero(a, A0, TrapKind::UndefinedElement, trap_epilogue_off);
            }
            Op::TableSet { table, idx, val } => {
                a.load_slot_u32(A2, idx);
                a.flush_and_clear();
                a.addi(A0, S1, 0);
                a.li32(A1, table as i32);
                a.slot_addr(A3, val);
                a.call_host(host_abi_off::TABLE_SET);
                emit_trap_if_nonzero(a, A0, TrapKind::UndefinedElement, trap_epilogue_off);
            }
            Op::Br(target) => {
                a.flush_and_clear();
                let p = a.emit_jump_to_code_off_patch();
                intra_patches.push((p, target as usize));
            }
            Op::BrIf { cond, target } => {
                let rc = a.read_i32_reg(cond, T0, 0);
                if rc != T0 { a.addi(T0, rc, 0); }
                a.flush_and_clear();
                let skip = a.words.len();
                a.beq(T0, ZERO, 0);
                let p = a.emit_jump_to_code_off_patch();
                intra_patches.push((p, target as usize));
                let after = a.pc_off();
                a.words[skip] = enc_b(OP_BRANCH, 0, T0, ZERO, (after - (skip as u32 * 4)) as i32);
            }
            Op::BrIfNot { cond, target } => {
                let rc = a.read_i32_reg(cond, T0, 0);
                if rc != T0 { a.addi(T0, rc, 0); }
                a.flush_and_clear();
                let skip = a.words.len();
                a.bne(T0, ZERO, 0);
                let p = a.emit_jump_to_code_off_patch();
                intra_patches.push((p, target as usize));
                let after = a.pc_off();
                a.words[skip] = enc_b(OP_BRANCH, 1, T0, ZERO, (after - (skip as u32 * 4)) as i32);
            }
            Op::BrTable { idx, start, len, default } => {
                a.load_slot_u32(T0, idx);
                a.flush_and_clear();
                a.li32(T1, len as i32);
                let in_range = a.words.len();
                a.bltu(T0, T1, 0);
                // Default target
                let p_def = a.emit_jump_to_code_off_patch();
                intra_patches.push((p_def, default as usize));
                // In-range jump via out-of-band PF_R `br_table_offsets` (keeps `.text` 100% pure instructions!).
                let table_dispatch_off = a.pc_off();
                a.words[in_range] = enc_b(OP_BRANCH, 6, T0, T1, (table_dispatch_off - (in_range as u32 * 4)) as i32);
                let table_byte_off = (br_table_offsets.len() * 4) as i32;
                a.ld(T2, S1, ctx_off::BR_TABLES_BASE);
                a.li32(T3, table_byte_off);
                a.add(T2, T2, T3);
                a.slli(T0, T0, 2);
                a.add(T2, T2, T0);
                a.lwu(T6, T2, 0);
                a.add(T6, S6, T6);
                a.jalr(ZERO, T6, 0);
                for i in 0..len {
                    let entry_idx = br_table_offsets.len();
                    br_table_offsets.push(0);
                    br_table_patches.push((entry_idx, func.br_tables[(start + i) as usize] as usize));
                }
            }
            Op::Return { src_base, count } => {
                a.flush_and_clear();
                // Pop explicit call frame from `s10`:
                // [0]: ret_pc_off, [8]: saved_s11, [16]: ret_dst_ptr, [24]: ret_count
                let frame_bytes = if quantum_yield { QUANTUM_CALL_FRAME_BYTES } else { CALL_FRAME_BYTES };
                a.addi(S10, S10, -frame_bytes);
                a.ld(T6, S10, 0);  // return_pc_offset
                a.ld(T4, S10, 8);  // saved_s11
                a.ld(T5, S10, 16); // ret_dst_ptr
                if count > 0 {
                    // Copy `count` return slots (16 B each) to caller's `ret_dst_ptr`.
                    a.bne(T5, ZERO, 8); // root frame has ret_dst_ptr == 0
                    let skip_copy = a.words.len();
                    a.emit(0); // over the copies, which may be more than a branch reaches
                    a.slot_addr(T3, src_base);
                    a.copy_slots(T5, T3, count);
                    let after = a.pc_off();
                    a.words[skip_copy] = enc_j(OP_JAL, ZERO, (after - (skip_copy as u32 * 4)) as i32);
                }
                a.addi(S11, T4, 0);
                a.add(T6, S6, T6);
                a.jalr(ZERO, T6, 0);
            }
            Op::Trap(kind) => a.emit_trap(kind, trap_epilogue_off),
            Op::CallDirect { func: target_fn, arg_base, argc, ret_base, retc } => {
                a.flush_and_clear();
                if target_fn < num_imports {
                    emit_import_call(a, target_fn, arg_base, argc, ret_base, retc, exit_epilogue_off);
                } else {
                    let qmeta = if quantum_yield {
                        let site_id = next_call_site;
                        next_call_site += 1;
                        Some((def_idx, site_id, func.frame_slots))
                    } else {
                        None
                    };
                    let ret_pc = emit_defined_call(
                        a,
                        (target_fn - num_imports) as usize,
                        caller_frame_bytes,
                        arg_base,
                        argc,
                        ret_base,
                        retc,
                        qmeta,
                        direct_call_patches,
                    );
                    if let Some((_, site_id, _)) = qmeta {
                        br_table_offsets[resume_table_start + site_id] = ret_pc;
                    }
                }
            }
            Op::CallIndirect { type_idx, table, idx, arg_base, argc, ret_base, retc } => {
                a.load_slot_u32(A2, idx);
                a.flush_and_clear();
                // Ask HostAbi to validate table bounds, non-null, and signature match.
                // Returns: u64::MAX => trap; bit 63 == 1 => import index (low 32 bits); bit 63 == 0 => defined func code offset.
                a.addi(A0, S1, 0);
                a.li32(A1, table as i32);
                a.li32(A3, type_idx as i32);
                a.call_host(host_abi_off::CALL_INDIRECT);
                // If A0 == -1 -> trap
                a.addi(T0, A0, 1);
                let ok_idx = a.words.len();
                a.bne(T0, ZERO, 0);
                a.emit_trap(TrapKind::IndirectCallTypeMismatch, trap_epilogue_off);
                let after_trap = a.pc_off();
                a.words[ok_idx] = enc_b(OP_BRANCH, 1, T0, ZERO, (after_trap - (ok_idx as u32 * 4)) as i32);

                // Branch on bit 63: negative => import, non-negative => defined code offset.
                let is_defined = a.words.len();
                a.bge(A0, ZERO, 0);
                // Import path (low 32 bits of A0 = import_idx)
                a.slli(A1, A0, 32);
                a.srli(A1, A1, 32);
                emit_import_call_dynamic(a, arg_base, argc, ret_base, retc, exit_epilogue_off);
                let done_import = a.emit_jump_to_code_off_patch();

                // Defined path (A0 = target code byte offset)
                let def_pc = a.pc_off();
                a.words[is_defined] = enc_b(OP_BRANCH, 5, A0, ZERO, (def_pc - (is_defined as u32 * 4)) as i32);
                a.addi(T6, A0, 0); // target code offset in T6
                let qmeta = if quantum_yield {
                    let site_id = next_call_site;
                    next_call_site += 1;
                    Some((def_idx, site_id, func.frame_slots))
                } else {
                    None
                };
                let ret_pc = emit_defined_call_target_in_t6(a, caller_frame_bytes, arg_base, argc, ret_base, retc, qmeta);
                if let Some((_, site_id, _)) = qmeta {
                    br_table_offsets[resume_table_start + site_id] = ret_pc;
                }

                let after_call = a.pc_off();
                a.patch_u32(done_import, T6, after_call);
            }
            Op::Load { kind, dst, addr, offset } => {
                emit_load(a, kind, dst, addr, offset, cfg, trap_epilogue_off);
            }
            Op::Store { kind, addr, val, offset } => {
                emit_store(a, kind, addr, val, offset, cfg, trap_epilogue_off);
            }
            Op::MemorySize(dst) => {
                a.srli(T0, S5, 16);
                a.store_slot_u64(T0, dst);
            }
            Op::MemoryGrow { dst, delta } => {
                a.load_slot_u32(A1, delta);
                a.flush_and_clear();
                a.addi(A0, S1, 0);
                a.call_host(host_abi_off::MEMORY_GROW);
                // Reload cached `MEM_BASE` (`s4`) and `MEM_SIZE` (`s5`).
                a.ld(S4, S1, ctx_off::MEM_BASE);
                a.ld(S5, S1, ctx_off::MEM_SIZE);
                a.store_slot_u64(A0, dst);
            }
            Op::MemoryCopy { dst, src, len } => {
                a.load_slot_u32(A1, dst);
                a.load_slot_u32(A2, src);
                a.load_slot_u32(A3, len);
                a.flush_and_clear();
                a.addi(A0, S1, 0);
                a.call_host(host_abi_off::MEMORY_COPY);
                emit_trap_if_nonzero(a, A0, TrapKind::MemoryOutOfBounds, trap_epilogue_off);
            }
            Op::MemoryFill { dst, val, len } => {
                a.load_slot_u32(A1, dst);
                a.load_slot_u32(A2, val);
                a.load_slot_u32(A3, len);
                a.flush_and_clear();
                a.addi(A0, S1, 0);
                a.call_host(host_abi_off::MEMORY_FILL);
                emit_trap_if_nonzero(a, A0, TrapKind::MemoryOutOfBounds, trap_epilogue_off);
            }
            Op::MemoryInit { seg, dst, src, len } => {
                a.load_slot_u32(A2, dst);
                a.load_slot_u32(A3, src);
                a.load_slot_u32(A4, len);
                a.flush_and_clear();
                a.addi(A0, S1, 0);
                a.li32(A1, seg as i32);
                a.call_host(host_abi_off::MEMORY_INIT);
                emit_trap_if_nonzero(a, A0, TrapKind::MemoryOutOfBounds, trap_epilogue_off);
            }
            Op::DataDrop(seg) => {
                a.flush_and_clear();
                a.addi(A0, S1, 0);
                a.li32(A1, seg as i32);
                a.call_host(host_abi_off::DATA_DROP);
            }
            Op::I32Un { op: uop, dst, src } => emit_i32_un(a, uop, dst, src),
            Op::I32Bin { op: bop, dst, lhs, rhs } => emit_i32_bin(a, bop, dst, lhs, rhs, trap_epilogue_off),
            Op::I64Un { op: uop, dst, src } => emit_i64_un(a, uop, dst, src),
            Op::I64Bin { op: bop, dst, lhs, rhs } => emit_i64_bin(a, bop, dst, lhs, rhs, trap_epilogue_off),
            Op::FloatUn { op: fop, dst, src } => {
                a.load_slot_u64(A1, src);
                a.flush_and_clear();
                a.li32(A0, float_un_id(fop) as i32);
                a.call_host(host_abi_off::FLOAT_UN);
                a.store_slot_u64(A0, dst);
            }
            Op::FloatBin { op: fop, dst, lhs, rhs } => {
                a.load_slot_u64(A1, lhs);
                a.load_slot_u64(A2, rhs);
                a.flush_and_clear();
                a.li32(A0, float_bin_id(fop) as i32);
                a.call_host(host_abi_off::FLOAT_BIN);
                a.store_slot_u64(A0, dst);
            }
            Op::Conv { op: cop, dst, src } => {
                if matches!(
                    cop,
                    ConvOp::I32WrapI64
                        | ConvOp::I64ExtendI32S
                        | ConvOp::I64ExtendI32U
                        | ConvOp::I32ReinterpretF32
                        | ConvOp::F32ReinterpretI32
                        | ConvOp::I64ReinterpretF64
                        | ConvOp::F64ReinterpretI64
                ) {
                    emit_conv_fast(a, cop, dst, src);
                } else {
                    a.flush_and_clear();
                    a.cache_enabled = false;
                    emit_conv(a, cop, dst, src, trap_epilogue_off);
                    a.cache_enabled = true;
                }
            }

            // --- SIMD ops delegated cleanly through `HostAbi::simd_op` ---
            Op::SimdLoad { sub, dst, addr, offset } => {
                a.flush_and_clear();
                emit_simd_call(a, 1, u32::from(sub), dst, Some(addr), None, offset, trap_epilogue_off);
            }
            Op::SimdLoadLane { sub, lane, dst, addr, vec, offset } => {
                a.flush_and_clear();
                emit_simd_call(a, 2, u32::from(sub) | (u32::from(lane) << 8), dst, Some(addr), Some(vec), offset, trap_epilogue_off);
            }
            Op::SimdStore { addr, val, offset } => {
                a.flush_and_clear();
                emit_simd_call(a, 3, 0x0b, addr, Some(val), None, offset, trap_epilogue_off);
            }
            Op::SimdStoreLane { sub, lane, addr, vec, offset } => {
                a.flush_and_clear();
                emit_simd_call(a, 4, u32::from(sub) | (u32::from(lane) << 8), addr, Some(vec), None, offset, trap_epilogue_off);
            }
            Op::SimdShuffle { dst, a: sa, b: sb, lanes } => {
                a.flush_and_clear();
                // Pack 16 lane bytes (each 0..31 -> 5 bits) or 2 u64s? Even cleaner: pack 2 u64s in a6/a7!
                let lo = u64::from_le_bytes(lanes[0..8].try_into().unwrap());
                let hi = u64::from_le_bytes(lanes[8..16].try_into().unwrap());
                a.addi(A0, S1, 0);
                a.li32(A1, 5);
                a.li32(A2, 0x0d);
                a.slot_addr(A3, dst);
                a.slot_addr(A4, sa);
                a.slot_addr(A5, sb);
                a.li64(A6, lo as i64);
                a.li64(A7, hi as i64);
                a.call_host(host_abi_off::SIMD_OP);
            }
            Op::SimdSplat { sub, dst, scalar } => {
                a.flush_and_clear();
                emit_simd_call(a, 6, u32::from(sub), dst, Some(scalar), None, 0, trap_epilogue_off);
            }
            Op::SimdExtractLane { sub, lane, dst, vec } => {
                a.flush_and_clear();
                emit_simd_call(a, 7, u32::from(sub) | (u32::from(lane) << 8), dst, Some(vec), None, 0, trap_epilogue_off);
            }
            Op::SimdReplaceLane { sub, lane, dst, vec, scalar } => {
                a.flush_and_clear();
                emit_simd_call(a, 8, u32::from(sub) | (u32::from(lane) << 8), dst, Some(vec), Some(scalar), 0, trap_epilogue_off);
            }
            Op::SimdToI32 { sub, dst, vec } => {
                a.flush_and_clear();
                emit_simd_call(a, 9, u32::from(sub), dst, Some(vec), None, 0, trap_epilogue_off);
            }
            Op::SimdShift { sub, dst, vec, shift } => {
                a.flush_and_clear();
                emit_simd_call(a, 10, u32::from(sub), dst, Some(vec), Some(shift), 0, trap_epilogue_off);
            }
            Op::SimdUnary { sub, dst, src } => {
                a.flush_and_clear();
                emit_simd_call(a, 11, u32::from(sub), dst, Some(src), None, 0, trap_epilogue_off);
            }
            Op::SimdBinary { sub, dst, lhs, rhs } => {
                a.flush_and_clear();
                emit_simd_call(a, 12, u32::from(sub), dst, Some(lhs), Some(rhs), 0, trap_epilogue_off);
            }
            Op::SimdBitselect { dst, a: sa, b: sb, mask } => {
                a.flush_and_clear();
                a.addi(A0, S1, 0);
                a.li32(A1, 13);
                a.li32(A2, 0x52);
                a.slot_addr(A3, dst);
                a.slot_addr(A4, sa);
                a.slot_addr(A5, sb);
                a.slot_addr(A6, mask);
                a.call_host(host_abi_off::SIMD_OP);
            }
        }
        a.drop_dead_temps(ir_pc);
    }
    a.cur_pc = n_ops;
    a.flush_and_clear();
    a.cache_enabled = false;
    a.dead_after_pc.clear();
    op_offsets[n_ops] = a.pc_off();
    if quantum_yield {
        debug_assert_eq!(next_yield_site, num_yield_sites);
        debug_assert_eq!(next_call_site, total_sites);
    }

    for (patch_idx, target_ir) in intra_patches {
        a.patch_u32(patch_idx, T6, op_offsets[target_ir]);
    }
    for (entry_idx, target_ir) in br_table_patches {
        br_table_offsets[entry_idx] = op_offsets[target_ir];
    }
}

fn emit_trap_if_nonzero(a: &mut Asm, reg: u32, kind: TrapKind, trap_epilogue_off: u32) {
    let skip = a.words.len();
    a.beq(reg, ZERO, 0);
    a.emit_trap(kind, trap_epilogue_off);
    let after = a.pc_off();
    a.words[skip] = enc_b(OP_BRANCH, 0, reg, ZERO, (after - (skip as u32 * 4)) as i32);
}

#[allow(clippy::too_many_arguments)]
fn emit_simd_call(
    a: &mut Asm,
    kind: i32,
    sub_and_lane: u32,
    dst: Slot,
    a_slot: Option<Slot>,
    b_slot: Option<Slot>,
    offset: u64,
    trap_epilogue_off: u32,
) {
    a.addi(A0, S1, 0);
    a.li32(A1, kind);
    a.li32(A2, sub_and_lane as i32);
    a.slot_addr(A3, dst);
    if let Some(s) = a_slot { a.slot_addr(A4, s); } else { a.addi(A4, ZERO, 0); }
    if let Some(s) = b_slot { a.slot_addr(A5, s); } else { a.addi(A5, ZERO, 0); }
    a.li64(A6, offset as i64);
    a.call_host(host_abi_off::SIMD_OP);
    if kind <= 4 {
        emit_trap_if_nonzero(a, A0, TrapKind::MemoryOutOfBounds, trap_epilogue_off);
    }
}

fn emit_import_call(
    a: &mut Asm,
    import_idx: u32,
    arg_base: Slot,
    argc: u32,
    ret_base: Slot,
    retc: u32,
    exit_epilogue_off: u32,
) {
    a.li32(A1, import_idx as i32);
    emit_import_call_dynamic(a, arg_base, argc, ret_base, retc, exit_epilogue_off);
}

/// Expects `import_idx` already in `A1`.
fn emit_import_call_dynamic(
    a: &mut Asm,
    arg_base: Slot,
    argc: u32,
    ret_base: Slot,
    retc: u32,
    exit_epilogue_off: u32,
) {
    // Flush `FUEL` and `DEPTH` to `InstanceCtx` before host call (host reads/modifies fuel!).
    a.sd(S2, S1, ctx_off::FUEL);
    a.sd(S3, S1, ctx_off::DEPTH);
    a.addi(A0, S1, 0);
    a.slot_addr(A2, arg_base);
    a.li32(A3, argc as i32);
    a.slot_addr(A4, ret_base);
    a.li32(A5, retc as i32);
    let resume_patch = a.emit_patchable_u32(A6);
    a.call_host(host_abi_off::CALL_IMPORT);
    // Reload `FUEL`, `MEM_BASE`, `MEM_SIZE`.
    a.ld(S2, S1, ctx_off::FUEL);
    a.ld(S4, S1, ctx_off::MEM_BASE);
    a.ld(S5, S1, ctx_off::MEM_SIZE);
    // If host returned non-zero (yielded/exited/stopped), exit cleanly to Rust!
    let cont = a.words.len();
    a.beq(A0, ZERO, 0);
    a.jump_to_code_off(exit_epilogue_off);
    let resume_pc = a.pc_off();
    a.words[cont] = enc_b(OP_BRANCH, 0, A0, ZERO, (resume_pc - (cont as u32 * 4)) as i32);
    a.patch_u32(resume_patch, A6, resume_pc);
}

#[allow(clippy::too_many_arguments)]
fn emit_defined_call(
    a: &mut Asm,
    target_def_idx: usize,
    caller_frame_bytes: i64,
    arg_base: Slot,
    argc: u32,
    ret_base: Slot,
    retc: u32,
    quantum_call_meta: Option<(usize, usize, u32)>,
    direct_call_patches: &mut Vec<(usize, usize)>,
) -> u32 {
    let p = a.emit_patchable_u32(T6);
    direct_call_patches.push((p, target_def_idx));
    emit_defined_call_target_in_t6(a, caller_frame_bytes, arg_base, argc, ret_base, retc, quantum_call_meta)
}

fn emit_defined_call_target_in_t6(
    a: &mut Asm,
    caller_frame_bytes: i64,
    arg_base: Slot,
    argc: u32,
    ret_base: Slot,
    retc: u32,
    quantum_call_meta: Option<(usize, usize, u32)>,
) -> u32 {
    // 1. Compute `callee_base = s11 + caller_frame_bytes` into `T3`.
    if (-2048..=2047).contains(&caller_frame_bytes) {
        a.addi(T3, S11, caller_frame_bytes as i32);
    } else {
        a.li64(T3, caller_frame_bytes);
        a.add(T3, S11, T3);
    }
    // 2. Copy `argc` argument slots (16 B each) to `callee_base`.
    if argc > 0 {
        a.slot_addr(T4, arg_base);
        a.copy_slots(T3, T4, argc);
    }
    // 3. Push explicit call-frame record onto `s10`:
    //    [0]: return_pc_off, [8]: saved_s11, [16]: ret_dst_ptr, [24]: retc
    //    (and in AOT quantum mode: [32]: caller_func_idx, [40]: site_id, [48]: caller_frame_slots, [56]: ret_base)
    let ret_patch = a.emit_patchable_u32(T0);
    a.sd(T0, S10, 0);
    a.sd(S11, S10, 8);
    if retc > 0 {
        a.slot_addr(T1, ret_base);
    } else {
        a.addi(T1, ZERO, 0);
    }
    a.sd(T1, S10, 16);
    a.li32(T2, retc as i32);
    a.sd(T2, S10, 24);
    if let Some((caller_func_idx, site_id, caller_frame_slots)) = quantum_call_meta {
        a.li32(T0, caller_func_idx as i32);
        a.sd(T0, S10, 32);
        a.li32(T0, site_id as i32);
        a.sd(T0, S10, 40);
        a.li32(T0, caller_frame_slots as i32);
        a.sd(T0, S10, 48);
        a.li32(T0, ret_base as i32);
        a.sd(T0, S10, 56);
        a.addi(S10, S10, QUANTUM_CALL_FRAME_BYTES);
    } else {
        a.addi(S10, S10, CALL_FRAME_BYTES);
    }
    // 4. Switch `s11 = callee_base` and jump to `CODE_BASE + T6`!
    a.addi(S11, T3, 0);
    a.add(T6, S6, T6);
    a.jalr(ZERO, T6, 0);
    // 5. Return point:
    let ret_pc = a.pc_off();
    a.patch_u32(ret_patch, T0, ret_pc);
    ret_pc
}

fn emit_bounds_check(a: &mut Asm, addr_slot: Slot, offset: u64, width: u64, trap_epilogue_off: u32) {
    // T0 = u64(addr_u32) + offset (cannot overflow u64 since addr <= u32::MAX and offset <= u32::MAX in wasm32)
    a.load_slot_u32(T0, addr_slot);
    if offset != 0 {
        if let Ok(imm) = i32::try_from(offset) {
            if (-2048..=2047).contains(&imm) {
                a.addi(T0, T0, imm);
            } else {
                a.li64(T1, offset as i64);
                a.add(T0, T0, T1);
            }
        } else {
            a.li64(T1, offset as i64);
            a.add(T0, T0, T1);
        }
    }
    a.addi(T1, T0, width as i32);
    // Check `end <= mem_size` (and `end >= start` to guard u64 wrap if offset was huge).
    let oob_check = a.words.len();
    a.bgeu(S5, T1, 0); // if mem_size >= end -> ok
    a.emit_trap(TrapKind::MemoryOutOfBounds, trap_epilogue_off);
    let ok = a.pc_off();
    a.words[oob_check] = enc_b(OP_BRANCH, 7, S5, T1, (ok - (oob_check as u32 * 4)) as i32);
    // Compute effective host pointer `T0 = MEM_BASE + effective_addr`.
    a.add(T0, S4, T0);
}

fn emit_load(a: &mut Asm, kind: LoadKind, dst: Slot, addr: Slot, offset: u64, cfg: Rv64Config, trap_epilogue_off: u32) {
    let width: u64 = match kind {
        LoadKind::I32Load8S | LoadKind::I32Load8U | LoadKind::I64Load8S | LoadKind::I64Load8U => 1,
        LoadKind::I32Load16S | LoadKind::I32Load16U | LoadKind::I64Load16S | LoadKind::I64Load16U => 2,
        LoadKind::I32 | LoadKind::F32 | LoadKind::I64Load32S | LoadKind::I64Load32U => 4,
        LoadKind::I64 | LoadKind::F64 => 8,
    };
    let is_sext32 = matches!(
        kind,
        LoadKind::I32 | LoadKind::I32Load8S | LoadKind::I32Load8U | LoadKind::I32Load16S | LoadKind::I32Load16U
    );
    emit_bounds_check(a, addr, offset, width, trap_epilogue_off);
    let rd = a.write_reg(dst, is_sext32, 0, 0);
    if cfg.unaligned_memory || width == 1 {
        match kind {
            LoadKind::I32 | LoadKind::I64Load32S => a.lw(rd, T0, 0),
            LoadKind::F32 | LoadKind::I64Load32U => a.lwu(rd, T0, 0),
            LoadKind::I64 | LoadKind::F64 => a.ld(rd, T0, 0),
            LoadKind::I32Load8S | LoadKind::I64Load8S => a.lb(rd, T0, 0),
            LoadKind::I32Load8U | LoadKind::I64Load8U => a.lbu(rd, T0, 0),
            LoadKind::I32Load16S | LoadKind::I64Load16S => a.lh(rd, T0, 0),
            LoadKind::I32Load16U | LoadKind::I64Load16U => a.lhu(rd, T0, 0),
        }
    } else {
        // Strict-alignment target: 2-instruction natural-alignment fast path (`(T0 & (width - 1)) == 0`)
        // executes native `lh`/`lw`/`ld` for ~99.9% of Wasm loads, with byte-wise fallback for unaligned.
        a.andi(T2, T0, (width - 1) as i32);
        let br_unaligned = a.words.len();
        a.bne(T2, ZERO, 0);
        match kind {
            LoadKind::I32 | LoadKind::I64Load32S => a.lw(rd, T0, 0),
            LoadKind::F32 | LoadKind::I64Load32U => a.lwu(rd, T0, 0),
            LoadKind::I64 | LoadKind::F64 => a.ld(rd, T0, 0),
            LoadKind::I32Load16S | LoadKind::I64Load16S => a.lh(rd, T0, 0),
            LoadKind::I32Load16U | LoadKind::I64Load16U => a.lhu(rd, T0, 0),
            _ => unreachable!(),
        }
        let br_done = a.words.len();
        a.jal(ZERO, 0);
        let unaligned_pc = a.pc_off();
        a.words[br_unaligned] = enc_b(OP_BRANCH, 1, T2, ZERO, (unaligned_pc - (br_unaligned as u32 * 4)) as i32);

        a.lbu(rd, T0, 0);
        for b in 1..width as i32 {
            a.lbu(T2, T0, b);
            a.slli(T2, T2, (b * 8) as u32);
            a.or(rd, rd, T2);
        }
        match kind {
            LoadKind::I32Load16S | LoadKind::I64Load16S => {
                a.slli(rd, rd, 48);
                a.srai(rd, rd, 48);
            }
            LoadKind::I32 | LoadKind::I64Load32S => {
                a.addiw(rd, rd, 0);
            }
            _ => {}
        }
        let done_pc = a.pc_off();
        a.words[br_done] = enc_j(OP_JAL, ZERO, (done_pc - (br_done as u32 * 4)) as i32);
    }
    if !a.cache_enabled { a.raw_store_slot_u64(rd, dst); }
}

fn emit_store(a: &mut Asm, kind: StoreKind, addr: Slot, val: Slot, offset: u64, cfg: Rv64Config, trap_epilogue_off: u32) {
    let width: u64 = match kind {
        StoreKind::I32Store8 | StoreKind::I64Store8 => 1,
        StoreKind::I32Store16 | StoreKind::I64Store16 => 2,
        StoreKind::I32 | StoreKind::F32 | StoreKind::I64Store32 => 4,
        StoreKind::I64 | StoreKind::F64 => 8,
    };
    emit_bounds_check(a, addr, offset, width, trap_epilogue_off);
    let rv = a.read_u64_reg(val, T1, 0);
    if cfg.unaligned_memory || width == 1 {
        match kind {
            StoreKind::I32Store8 | StoreKind::I64Store8 => a.sb(rv, T0, 0),
            StoreKind::I32Store16 | StoreKind::I64Store16 => a.sh(rv, T0, 0),
            StoreKind::I32 | StoreKind::F32 | StoreKind::I64Store32 => a.sw(rv, T0, 0),
            StoreKind::I64 | StoreKind::F64 => a.sd(rv, T0, 0),
        }
    } else {
        a.andi(T2, T0, (width - 1) as i32);
        let br_unaligned = a.words.len();
        a.bne(T2, ZERO, 0);
        match kind {
            StoreKind::I32Store16 | StoreKind::I64Store16 => a.sh(rv, T0, 0),
            StoreKind::I32 | StoreKind::F32 | StoreKind::I64Store32 => a.sw(rv, T0, 0),
            StoreKind::I64 | StoreKind::F64 => a.sd(rv, T0, 0),
            _ => unreachable!(),
        }
        let br_done = a.words.len();
        a.jal(ZERO, 0);
        let unaligned_pc = a.pc_off();
        a.words[br_unaligned] = enc_b(OP_BRANCH, 1, T2, ZERO, (unaligned_pc - (br_unaligned as u32 * 4)) as i32);
        for b in 0..width as i32 {
            if b > 0 {
                a.srli(T2, rv, (b * 8) as u32);
                a.sb(T2, T0, b);
            } else {
                a.sb(rv, T0, 0);
            }
        }
        let done_pc = a.pc_off();
        a.words[br_done] = enc_j(OP_JAL, ZERO, (done_pc - (br_done as u32 * 4)) as i32);
    }
}

fn emit_i32_un(a: &mut Asm, op: I32UnOp, dst: Slot, src: Slot) {
    if a.cache_enabled && matches!(op, I32UnOp::Eqz | I32UnOp::Extend8S | I32UnOp::Extend16S) {
        let rs = a.read_i32_reg(src, T0, 0);
        let rd = a.write_reg(dst, true, rs, 0);
        match op {
            I32UnOp::Eqz => a.sltiu(rd, rs, 1),
            I32UnOp::Extend8S => { a.slli(rd, rs, 56); a.srai(rd, rd, 56); }
            I32UnOp::Extend16S => { a.slli(rd, rs, 48); a.srai(rd, rd, 48); }
            _ => unreachable!(),
        }
        return;
    }
    a.load_slot_u32(T0, src);
    match op {
        I32UnOp::Eqz => a.sltiu(T0, T0, 1),
        I32UnOp::Extend8S => {
            a.slli(T0, T0, 56);
            a.srai(T0, T0, 56);
        }
        I32UnOp::Extend16S => {
            a.slli(T0, T0, 48);
            a.srai(T0, T0, 48);
        }
        I32UnOp::Clz => emit_clz_loop(a, T0, T1, 32),
        I32UnOp::Ctz => emit_ctz_loop(a, T0, T1, 32),
        I32UnOp::Popcnt => emit_popcnt_loop(a, T0, T1),
    }
    a.store_slot_u64(T0, dst);
}

fn emit_i64_un(a: &mut Asm, op: I64UnOp, dst: Slot, src: Slot) {
    if a.cache_enabled && matches!(op, I64UnOp::Eqz | I64UnOp::Extend8S | I64UnOp::Extend16S | I64UnOp::Extend32S) {
        let rs = a.read_u64_reg(src, T0, 0);
        let rd = a.write_reg(dst, matches!(op, I64UnOp::Eqz), rs, 0);
        match op {
            I64UnOp::Eqz => a.sltiu(rd, rs, 1),
            I64UnOp::Extend8S => { a.slli(rd, rs, 56); a.srai(rd, rd, 56); }
            I64UnOp::Extend16S => { a.slli(rd, rs, 48); a.srai(rd, rd, 48); }
            I64UnOp::Extend32S => a.addiw(rd, rs, 0),
            _ => unreachable!(),
        }
        return;
    }
    a.load_slot_u64(T0, src);
    match op {
        I64UnOp::Eqz => a.sltiu(T0, T0, 1),
        I64UnOp::Extend8S => {
            a.slli(T0, T0, 56);
            a.srai(T0, T0, 56);
        }
        I64UnOp::Extend16S => {
            a.slli(T0, T0, 48);
            a.srai(T0, T0, 48);
        }
        I64UnOp::Extend32S => a.addiw(T0, T0, 0),
        I64UnOp::Clz => emit_clz_loop(a, T0, T1, 64),
        I64UnOp::Ctz => emit_ctz_loop(a, T0, T1, 64),
        I64UnOp::Popcnt => emit_popcnt_loop(a, T0, T1),
    }
    a.store_slot_u64(T0, dst);
}

fn emit_clz_loop(a: &mut Asm, val: u32, cnt: u32, bits: i32) {
    a.li32(cnt, bits);
    let done = a.words.len();
    a.beq(val, ZERO, 0);
    if bits == 32 {
        a.slli(val, val, 32);
    }
    a.addi(cnt, ZERO, 0);
    let loop_pc = a.pc_off();
    let exit_loop = a.words.len();
    a.blt(val, ZERO, 0); // MSB set => done
    a.slli(val, val, 1);
    a.addi(cnt, cnt, 1);
    a.jump_to_code_off(loop_pc);
    let end = a.pc_off();
    a.words[done] = enc_b(OP_BRANCH, 0, val, ZERO, (end - (done as u32 * 4)) as i32);
    a.words[exit_loop] = enc_b(OP_BRANCH, 4, val, ZERO, (end - (exit_loop as u32 * 4)) as i32);
    a.addi(val, cnt, 0);
}

fn emit_ctz_loop(a: &mut Asm, val: u32, cnt: u32, bits: i32) {
    a.li32(cnt, bits);
    let done = a.words.len();
    a.beq(val, ZERO, 0);
    a.addi(cnt, ZERO, 0);
    let loop_pc = a.pc_off();
    a.andi(T2, val, 1);
    let exit_loop = a.words.len();
    a.bne(T2, ZERO, 0);
    a.srli(val, val, 1);
    a.addi(cnt, cnt, 1);
    a.jump_to_code_off(loop_pc);
    let end = a.pc_off();
    a.words[done] = enc_b(OP_BRANCH, 0, val, ZERO, (end - (done as u32 * 4)) as i32);
    a.words[exit_loop] = enc_b(OP_BRANCH, 1, T2, ZERO, (end - (exit_loop as u32 * 4)) as i32);
    a.addi(val, cnt, 0);
}

fn emit_popcnt_loop(a: &mut Asm, val: u32, cnt: u32) {
    a.addi(cnt, ZERO, 0);
    let loop_pc = a.pc_off();
    let done = a.words.len();
    a.beq(val, ZERO, 0);
    a.addi(T2, val, -1);
    a.and(val, val, T2);
    a.addi(cnt, cnt, 1);
    a.jump_to_code_off(loop_pc);
    let end = a.pc_off();
    a.words[done] = enc_b(OP_BRANCH, 0, val, ZERO, (end - (done as u32 * 4)) as i32);
    a.addi(val, cnt, 0);
}

fn emit_i32_bin(a: &mut Asm, op: I32BinOp, dst: Slot, lhs: Slot, rhs: Slot, trap_epilogue_off: u32) {
    // Fast direct-register path for the hot signed/bitwise/arithmetic ops (1 RV64 insn on cache hit!).
    if a.cache_enabled
        && matches!(
            op,
            I32BinOp::Eq | I32BinOp::Ne | I32BinOp::LtS | I32BinOp::GtS | I32BinOp::LeS | I32BinOp::GeS
                | I32BinOp::Add | I32BinOp::Sub | I32BinOp::Mul
                | I32BinOp::And | I32BinOp::Or | I32BinOp::Xor
                | I32BinOp::Shl | I32BinOp::ShrS | I32BinOp::ShrU
        )
    {
        let r0 = a.read_i32_reg(lhs, T0, 0);
        let r1 = a.read_i32_reg(rhs, T1, r0);
        let rd = a.write_reg(dst, true, r0, r1);
        match op {
            I32BinOp::Eq => { a.xor(rd, r0, r1); a.sltiu(rd, rd, 1); }
            I32BinOp::Ne => { a.xor(rd, r0, r1); a.sltu(rd, ZERO, rd); }
            I32BinOp::LtS => a.slt(rd, r0, r1),
            I32BinOp::GtS => a.slt(rd, r1, r0),
            I32BinOp::LeS => { a.slt(rd, r1, r0); a.xori(rd, rd, 1); }
            I32BinOp::GeS => { a.slt(rd, r0, r1); a.xori(rd, rd, 1); }
            I32BinOp::Add => a.addw(rd, r0, r1),
            I32BinOp::Sub => a.subw(rd, r0, r1),
            I32BinOp::Mul => a.mulw(rd, r0, r1),
            I32BinOp::And => { a.and(rd, r0, r1); a.addiw(rd, rd, 0); }
            I32BinOp::Or => { a.or(rd, r0, r1); a.addiw(rd, rd, 0); }
            I32BinOp::Xor => { a.xor(rd, r0, r1); a.addiw(rd, rd, 0); }
            I32BinOp::Shl => a.sllw(rd, r0, r1),
            I32BinOp::ShrS => a.sraw(rd, r0, r1),
            I32BinOp::ShrU => a.srlw(rd, r0, r1),
            _ => unreachable!(),
        }
        return;
    }
    let unsigned = matches!(op, I32BinOp::LtU | I32BinOp::GtU | I32BinOp::LeU | I32BinOp::GeU | I32BinOp::DivU | I32BinOp::RemU | I32BinOp::Rotl | I32BinOp::Rotr);
    if unsigned {
        a.load_slot_u32(T0, lhs);
        a.load_slot_u32(T1, rhs);
    } else {
        a.load_slot_i32(T0, lhs);
        a.load_slot_i32(T1, rhs);
    }
    match op {
        I32BinOp::Eq => { a.xor(T0, T0, T1); a.sltiu(T0, T0, 1); }
        I32BinOp::Ne => { a.xor(T0, T0, T1); a.sltu(T0, ZERO, T0); }
        I32BinOp::LtS => a.slt(T0, T0, T1),
        I32BinOp::LtU => a.sltu(T0, T0, T1),
        I32BinOp::GtS => a.slt(T0, T1, T0),
        I32BinOp::GtU => a.sltu(T0, T1, T0),
        I32BinOp::LeS => { a.slt(T0, T1, T0); a.xori(T0, T0, 1); }
        I32BinOp::LeU => { a.sltu(T0, T1, T0); a.xori(T0, T0, 1); }
        I32BinOp::GeS => { a.slt(T0, T0, T1); a.xori(T0, T0, 1); }
        I32BinOp::GeU => { a.sltu(T0, T0, T1); a.xori(T0, T0, 1); }
        I32BinOp::Add => a.addw(T0, T0, T1),
        I32BinOp::Sub => a.subw(T0, T0, T1),
        I32BinOp::Mul => a.mulw(T0, T0, T1),
        I32BinOp::DivS => {
            let nz = a.words.len();
            a.bne(T1, ZERO, 0);
            a.emit_trap(TrapKind::IntegerDivideByZero, trap_epilogue_off);
            let after_z = a.pc_off();
            a.words[nz] = enc_b(OP_BRANCH, 1, T1, ZERO, (after_z - (nz as u32 * 4)) as i32);
            // Check INT32_MIN / -1
            a.li32(T2, i32::MIN);
            let ok1 = a.words.len();
            a.bne(T0, T2, 0);
            a.addi(T2, ZERO, -1);
            let ok2 = a.words.len();
            a.bne(T1, T2, 0);
            a.emit_trap(TrapKind::IntegerOverflow, trap_epilogue_off);
            let ok = a.pc_off();
            a.words[ok1] = enc_b(OP_BRANCH, 1, T0, T2, (ok - (ok1 as u32 * 4)) as i32);
            // Patch ok1 used T2=INT_MIN before T2 was overwritten; ok2 used T2=-1:
            a.words[ok2] = enc_b(OP_BRANCH, 1, T1, T2, (ok - (ok2 as u32 * 4)) as i32);
            a.divw(T0, T0, T1);
        }
        I32BinOp::DivU => {
            let nz = a.words.len();
            a.bne(T1, ZERO, 0);
            a.emit_trap(TrapKind::IntegerDivideByZero, trap_epilogue_off);
            let after_z = a.pc_off();
            a.words[nz] = enc_b(OP_BRANCH, 1, T1, ZERO, (after_z - (nz as u32 * 4)) as i32);
            a.divuw(T0, T0, T1);
        }
        I32BinOp::RemS => {
            let nz = a.words.len();
            a.bne(T1, ZERO, 0);
            a.emit_trap(TrapKind::IntegerDivideByZero, trap_epilogue_off);
            let after_z = a.pc_off();
            a.words[nz] = enc_b(OP_BRANCH, 1, T1, ZERO, (after_z - (nz as u32 * 4)) as i32);
            // RV64IM `remw` defines INT32_MIN % -1 == 0 — exact match with Wasm!
            a.remw(T0, T0, T1);
        }
        I32BinOp::RemU => {
            let nz = a.words.len();
            a.bne(T1, ZERO, 0);
            a.emit_trap(TrapKind::IntegerDivideByZero, trap_epilogue_off);
            let after_z = a.pc_off();
            a.words[nz] = enc_b(OP_BRANCH, 1, T1, ZERO, (after_z - (nz as u32 * 4)) as i32);
            a.remuw(T0, T0, T1);
        }
        I32BinOp::And => { a.and(T0, T0, T1); a.addiw(T0, T0, 0); }
        I32BinOp::Or => { a.or(T0, T0, T1); a.addiw(T0, T0, 0); }
        I32BinOp::Xor => { a.xor(T0, T0, T1); a.addiw(T0, T0, 0); }
        I32BinOp::Shl => a.sllw(T0, T0, T1),
        I32BinOp::ShrS => a.sraw(T0, T0, T1),
        I32BinOp::ShrU => a.srlw(T0, T0, T1),
        I32BinOp::Rotl => {
            a.andi(T1, T1, 31);
            a.sllw(T2, T0, T1);
            a.sub(T3, ZERO, T1);
            a.srlw(T0, T0, T3);
            a.or(T0, T2, T0);
        }
        I32BinOp::Rotr => {
            a.andi(T1, T1, 31);
            a.srlw(T2, T0, T1);
            a.sub(T3, ZERO, T1);
            a.sllw(T0, T0, T3);
            a.or(T0, T2, T0);
        }
    }
    a.store_slot_typed(T0, dst, true);
}

fn emit_i64_bin(a: &mut Asm, op: I64BinOp, dst: Slot, lhs: Slot, rhs: Slot, trap_epilogue_off: u32) {
    if a.cache_enabled
        && !matches!(op, I64BinOp::DivS | I64BinOp::DivU | I64BinOp::RemS | I64BinOp::RemU | I64BinOp::Rotl | I64BinOp::Rotr)
    {
        let r0 = a.read_u64_reg(lhs, T0, 0);
        let r1 = a.read_u64_reg(rhs, T1, r0);
        let is_cmp = matches!(
            op,
            I64BinOp::Eq | I64BinOp::Ne | I64BinOp::LtS | I64BinOp::LtU | I64BinOp::GtS
                | I64BinOp::GtU | I64BinOp::LeS | I64BinOp::LeU | I64BinOp::GeS | I64BinOp::GeU
        );
        let rd = a.write_reg(dst, is_cmp, r0, r1);
        match op {
            I64BinOp::Eq => { a.xor(rd, r0, r1); a.sltiu(rd, rd, 1); }
            I64BinOp::Ne => { a.xor(rd, r0, r1); a.sltu(rd, ZERO, rd); }
            I64BinOp::LtS => a.slt(rd, r0, r1),
            I64BinOp::LtU => a.sltu(rd, r0, r1),
            I64BinOp::GtS => a.slt(rd, r1, r0),
            I64BinOp::GtU => a.sltu(rd, r1, r0),
            I64BinOp::LeS => { a.slt(rd, r1, r0); a.xori(rd, rd, 1); }
            I64BinOp::LeU => { a.sltu(rd, r1, r0); a.xori(rd, rd, 1); }
            I64BinOp::GeS => { a.slt(rd, r0, r1); a.xori(rd, rd, 1); }
            I64BinOp::GeU => { a.sltu(rd, r0, r1); a.xori(rd, rd, 1); }
            I64BinOp::Add => a.add(rd, r0, r1),
            I64BinOp::Sub => a.sub(rd, r0, r1),
            I64BinOp::Mul => a.mul(rd, r0, r1),
            I64BinOp::And => a.and(rd, r0, r1),
            I64BinOp::Or => a.or(rd, r0, r1),
            I64BinOp::Xor => a.xor(rd, r0, r1),
            I64BinOp::Shl => a.sll(rd, r0, r1),
            I64BinOp::ShrS => a.sra(rd, r0, r1),
            I64BinOp::ShrU => a.srl(rd, r0, r1),
            _ => unreachable!(),
        }
        return;
    }
    a.load_slot_u64(T0, lhs);
    a.load_slot_u64(T1, rhs);
    match op {
        I64BinOp::Eq => { a.xor(T0, T0, T1); a.sltiu(T0, T0, 1); }
        I64BinOp::Ne => { a.xor(T0, T0, T1); a.sltu(T0, ZERO, T0); }
        I64BinOp::LtS => a.slt(T0, T0, T1),
        I64BinOp::LtU => a.sltu(T0, T0, T1),
        I64BinOp::GtS => a.slt(T0, T1, T0),
        I64BinOp::GtU => a.sltu(T0, T1, T0),
        I64BinOp::LeS => { a.slt(T0, T1, T0); a.xori(T0, T0, 1); }
        I64BinOp::LeU => { a.sltu(T0, T1, T0); a.xori(T0, T0, 1); }
        I64BinOp::GeS => { a.slt(T0, T0, T1); a.xori(T0, T0, 1); }
        I64BinOp::GeU => { a.sltu(T0, T0, T1); a.xori(T0, T0, 1); }
        I64BinOp::Add => a.add(T0, T0, T1),
        I64BinOp::Sub => a.sub(T0, T0, T1),
        I64BinOp::Mul => a.mul(T0, T0, T1),
        I64BinOp::DivS => {
            let nz = a.words.len();
            a.bne(T1, ZERO, 0);
            a.emit_trap(TrapKind::IntegerDivideByZero, trap_epilogue_off);
            let after_z = a.pc_off();
            a.words[nz] = enc_b(OP_BRANCH, 1, T1, ZERO, (after_z - (nz as u32 * 4)) as i32);
            a.li64(T2, i64::MIN);
            let ok1 = a.words.len();
            a.bne(T0, T2, 0);
            a.addi(T2, ZERO, -1);
            let ok2 = a.words.len();
            a.bne(T1, T2, 0);
            a.emit_trap(TrapKind::IntegerOverflow, trap_epilogue_off);
            let ok = a.pc_off();
            a.words[ok1] = enc_b(OP_BRANCH, 1, T0, T2, (ok - (ok1 as u32 * 4)) as i32);
            a.words[ok2] = enc_b(OP_BRANCH, 1, T1, T2, (ok - (ok2 as u32 * 4)) as i32);
            a.div(T0, T0, T1);
        }
        I64BinOp::DivU => {
            let nz = a.words.len();
            a.bne(T1, ZERO, 0);
            a.emit_trap(TrapKind::IntegerDivideByZero, trap_epilogue_off);
            let after_z = a.pc_off();
            a.words[nz] = enc_b(OP_BRANCH, 1, T1, ZERO, (after_z - (nz as u32 * 4)) as i32);
            a.divu(T0, T0, T1);
        }
        I64BinOp::RemS => {
            let nz = a.words.len();
            a.bne(T1, ZERO, 0);
            a.emit_trap(TrapKind::IntegerDivideByZero, trap_epilogue_off);
            let after_z = a.pc_off();
            a.words[nz] = enc_b(OP_BRANCH, 1, T1, ZERO, (after_z - (nz as u32 * 4)) as i32);
            a.rem(T0, T0, T1);
        }
        I64BinOp::RemU => {
            let nz = a.words.len();
            a.bne(T1, ZERO, 0);
            a.emit_trap(TrapKind::IntegerDivideByZero, trap_epilogue_off);
            let after_z = a.pc_off();
            a.words[nz] = enc_b(OP_BRANCH, 1, T1, ZERO, (after_z - (nz as u32 * 4)) as i32);
            a.remu(T0, T0, T1);
        }
        I64BinOp::And => a.and(T0, T0, T1),
        I64BinOp::Or => a.or(T0, T0, T1),
        I64BinOp::Xor => a.xor(T0, T0, T1),
        I64BinOp::Shl => a.sll(T0, T0, T1),
        I64BinOp::ShrS => a.sra(T0, T0, T1),
        I64BinOp::ShrU => a.srl(T0, T0, T1),
        I64BinOp::Rotl => {
            a.andi(T1, T1, 63);
            a.sll(T2, T0, T1);
            a.sub(T3, ZERO, T1);
            a.srl(T0, T0, T3);
            a.or(T0, T2, T0);
        }
        I64BinOp::Rotr => {
            a.andi(T1, T1, 63);
            a.srl(T2, T0, T1);
            a.sub(T3, ZERO, T1);
            a.sll(T0, T0, T3);
            a.or(T0, T2, T0);
        }
    }
    a.store_slot_u64(T0, dst);
}

fn emit_conv_fast(a: &mut Asm, op: ConvOp, dst: Slot, src: Slot) {
    match op {
        ConvOp::I32WrapI64 | ConvOp::I64ExtendI32S => {
            let rs = a.read_i32_reg(src, T0, 0);
            let rd = a.write_reg(dst, true, rs, 0);
            a.addiw(rd, rs, 0);
            if !a.cache_enabled { a.raw_store_slot_u64(rd, dst); }
        }
        ConvOp::I64ExtendI32U | ConvOp::I32ReinterpretF32 | ConvOp::F32ReinterpretI32 => {
            let rs = a.read_u64_reg(src, T0, 0);
            let rd = a.write_reg(dst, false, rs, 0);
            a.slli(rd, rs, 32);
            a.srli(rd, rd, 32);
            if !a.cache_enabled { a.raw_store_slot_u64(rd, dst); }
        }
        ConvOp::I64ReinterpretF64 | ConvOp::F64ReinterpretI64 => {
            let rs = a.read_u64_reg(src, T0, 0);
            let rd = a.write_reg(dst, false, rs, 0);
            if rd != rs { a.addi(rd, rs, 0); }
            if !a.cache_enabled { a.raw_store_slot_u64(rd, dst); }
        }
        _ => unreachable!(),
    }
}

fn emit_conv(a: &mut Asm, op: ConvOp, dst: Slot, src: Slot, trap_epilogue_off: u32) {
    match op {
        ConvOp::I32WrapI64 | ConvOp::I64ExtendI32S => {
            a.load_slot_i32(T0, src);
            a.store_slot_u64(T0, dst);
        }
        ConvOp::I64ExtendI32U | ConvOp::I32ReinterpretF32 | ConvOp::F32ReinterpretI32 => {
            a.load_slot_u32(T0, src);
            a.store_slot_u64(T0, dst);
        }
        ConvOp::I64ReinterpretF64 | ConvOp::F64ReinterpretI64 => {
            a.load_slot_u64(T0, src);
            a.store_slot_u64(T0, dst);
        }
        _ => {
            a.li32(A0, conv_id(op) as i32);
            a.load_slot_u64(A1, src);
            a.slot_addr(A2, dst);
            a.call_host(host_abi_off::CONV);
            emit_trap_if_nonzero(a, A0, TrapKind::InvalidConversionToInteger, trap_epilogue_off);
        }
    }
}

/// Stable opcode IDs shared with `HostAbi::float_un` / `float_bin` / `conv`.
pub fn float_un_id(op: FloatUnOp) -> u32 {
    match op {
        FloatUnOp::F32Abs => 0, FloatUnOp::F32Neg => 1, FloatUnOp::F32Ceil => 2,
        FloatUnOp::F32Floor => 3, FloatUnOp::F32Trunc => 4, FloatUnOp::F32Nearest => 5, FloatUnOp::F32Sqrt => 6,
        FloatUnOp::F64Abs => 7, FloatUnOp::F64Neg => 8, FloatUnOp::F64Ceil => 9,
        FloatUnOp::F64Floor => 10, FloatUnOp::F64Trunc => 11, FloatUnOp::F64Nearest => 12, FloatUnOp::F64Sqrt => 13,
    }
}

pub fn float_bin_id(op: FloatBinOp) -> u32 {
    match op {
        FloatBinOp::F32Eq => 0, FloatBinOp::F32Ne => 1, FloatBinOp::F32Lt => 2,
        FloatBinOp::F32Gt => 3, FloatBinOp::F32Le => 4, FloatBinOp::F32Ge => 5,
        FloatBinOp::F32Add => 6, FloatBinOp::F32Sub => 7, FloatBinOp::F32Mul => 8,
        FloatBinOp::F32Div => 9, FloatBinOp::F32Min => 10, FloatBinOp::F32Max => 11, FloatBinOp::F32Copysign => 12,
        FloatBinOp::F64Eq => 13, FloatBinOp::F64Ne => 14, FloatBinOp::F64Lt => 15,
        FloatBinOp::F64Gt => 16, FloatBinOp::F64Le => 17, FloatBinOp::F64Ge => 18,
        FloatBinOp::F64Add => 19, FloatBinOp::F64Sub => 20, FloatBinOp::F64Mul => 21,
        FloatBinOp::F64Div => 22, FloatBinOp::F64Min => 23, FloatBinOp::F64Max => 24, FloatBinOp::F64Copysign => 25,
    }
}

pub fn conv_id(op: ConvOp) -> u32 {
    match op {
        ConvOp::I32TruncF32S => 0, ConvOp::I32TruncF32U => 1, ConvOp::I32TruncF64S => 2, ConvOp::I32TruncF64U => 3,
        ConvOp::I64TruncF32S => 4, ConvOp::I64TruncF32U => 5, ConvOp::I64TruncF64S => 6, ConvOp::I64TruncF64U => 7,
        ConvOp::F32ConvertI32S => 8, ConvOp::F32ConvertI32U => 9, ConvOp::F32ConvertI64S => 10, ConvOp::F32ConvertI64U => 11,
        ConvOp::F32DemoteF64 => 12,
        ConvOp::F64ConvertI32S => 13, ConvOp::F64ConvertI32U => 14, ConvOp::F64ConvertI64S => 15, ConvOp::F64ConvertI64U => 16,
        ConvOp::F64PromoteF32 => 17,
        ConvOp::I32TruncSatF32S => 18, ConvOp::I32TruncSatF32U => 19, ConvOp::I32TruncSatF64S => 20, ConvOp::I32TruncSatF64U => 21,
        ConvOp::I64TruncSatF32S => 22, ConvOp::I64TruncSatF32U => 23, ConvOp::I64TruncSatF64S => 24, ConvOp::I64TruncSatF64U => 25,
        _ => unreachable!("inline conv"),
    }
}
