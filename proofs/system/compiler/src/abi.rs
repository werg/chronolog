//! Shared ABI, PIC slot header, register contract, and explicit coroutine frame definitions
//! shared between the compiler frontend, the portable IR executor, and RISC-V (RV32IM / RV64IM)
//! codegen backends.

use alloc::string::String;
use alloc::vec::Vec;

/// Magic header for a Position-Independent Code (PIC) compiled Wasm slot (`"CWJP"`).
pub const SLOT_MAGIC: [u8; 4] = *b"CWJP";
/// Version of the PIC slot header & HostAbi calling convention.
pub const SLOT_ABI_VERSION: u32 = 1;

/// Compilation target architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetArch {
    /// Portable typed register/slot IR (executable directly by `exec` for verification).
    PortableIr,
    /// 64-bit RISC-V (`RV64IM`) — native 64-bit `fuel`, `mem_size`, `i64` registers.
    Rv64Im,
    /// 32-bit RISC-V (`RV32IM`) — register-pair `i64`/`fuel` for RISC Zero Mode A PIC slots.
    Rv32Im,
}

/// Pinned RISC-V register assignments shared by RV64IM and RV32IM backends.
///
/// Keeping these fixed eliminates dynamic linking/relocations and makes fuel checks,
/// bounds checks, cooperative yields, and O(state) `fork()` uniform across all modules.
pub mod regs {
    /// Fixed jump table pointer in `BASE_HOST_IMAGE` (`s0` / `x8`).
    pub const HOST_ABI: u8 = 8;
    /// Per-instance mutable state (`InstanceCtx*`) (`s1` / `x9`).
    pub const INST_CTX: u8 = 9;
    /// Signed 64-bit fuel counter (`__chronolog_fuel`, `s2` / `x18`; low word on RV32IM).
    pub const FUEL_LO: u8 = 18;
    /// High word of fuel counter on RV32IM (`s6` / `x22`; unused scratch on RV64IM).
    pub const FUEL_HI_RV32: u8 = 22;
    /// Weighted call depth (`__chronolog_depth`, `s3` / `x19`).
    pub const DEPTH: u8 = 19;
    /// Cached linear memory base pointer (`s4` / `x20`).
    pub const MEM_BASE: u8 = 20;
    /// Cached linear memory byte length (`s5` / `x21`).
    pub const MEM_SIZE: u8 = 21;
    /// Explicit Wasm frame & operand stack pointer, separate from Rust host `sp` (`s11` / `x27`).
    pub const SP_WASM: u8 = 27;
}

/// Fixed function-table indices in `BASE_HOST_IMAGE`'s `HostAbi` jump table.
///
/// Compiled PIC Wasm code invokes host services, canonical softfloat, 128-bit SIMD,
/// memory bulk ops, traps, and cooperative yields exclusively through `[s0 + id * PTR_SIZE]`.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostHelperId {
    /// Dispatch a WASI / `chronolog_proc` / `wasi_ext` host import (may yield or fork).
    CallImport = 0,
    /// `memory.grow(delta)` clamped to `max_pages`.
    MemoryGrow = 1,
    /// `memory.copy(dst, src, len)` with bulk fuel already charged.
    MemoryCopy = 2,
    /// `memory.fill(dst, val, len)` with bulk fuel already charged.
    MemoryFill = 3,
    /// `memory.init(seg, dst, src, len)` with bulk fuel already charged.
    MemoryInit = 4,
    /// `data.drop(seg)`.
    DataDrop = 5,
    /// Raise a deterministic trap (`TrapKind`), reading `FUEL` and `DEPTH` immediately.
    Trap = 6,
    /// Canonical IEEE-754 `f32`/`f64` helper (softfloat + `chronolog-wasm-rules/v3` NaNs).
    SoftFloat = 7,
    /// Fixed-width 128-bit SIMD (`0xfd`) helper.
    Simd = 8,
    /// Indirect call type check and code address lookup.
    CallIndirectLookup = 9,
}

/// Deterministic trap causes matching `chronolog-wasm-rules/v3`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapKind {
    Unreachable = 1,
    FuelExhausted = 2,
    StackExhausted = 3,
    MemoryOutOfBounds = 4,
    IntegerDivideByZero = 5,
    IntegerOverflow = 6,
    InvalidConversionToInteger = 7,
    UndefinedElement = 8,
    UninitializedElement = 9,
    IndirectCallTypeMismatch = 10,
    GrowRefusedHostFault = 11,
}

/// Fixed-layout PIC slot header placed at offset 0 of every compiled module slot.
///
/// In Mode A (Compositional Merkle-Subtree PIC Jets), the host reads this header directly
/// from `SLOT_BASE + i * SLOT_SIZE` without needing any extra patched directory page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotHeader {
    pub magic: [u8; 4],
    pub abi_version: u32,
    pub target: TargetArch,
    /// Blob DAG root of the raw input module (`chronolog_wasi_proof_core::cas::blob_dag_hash`).
    pub module_hash: [u8; 32],
    /// Effective clamped memory maximum in bytes (from invocation / package limits).
    pub max_memory_bytes: u64,
    /// Declared initial memory pages (0 when the module has no memory).
    pub memory_min_pages: u32,
    /// Clamped maximum memory pages (`min(declared_max, max_memory_bytes / 65536)`).
    pub memory_max_pages: u32,
    pub has_memory: bool,
    pub has_memory_export: bool,
    /// Exported `_start` function index (defined or imported), if any.
    pub start_func: Option<u32>,
    /// Of a program that can ask for libraries: how many entries its own table has, which they would share.
    pub linker_table: Option<u32>,
    pub num_imports: u32,
    pub num_defined_funcs: u32,
    pub num_globals: u32,
    pub num_tables: u32,
    /// Whether all active data/element segments lie within initial bounds.
    pub segments_fit: bool,
    /// Whether `admission::may_run_whole` marks this program as non-stoppable in TS.
    pub whole: bool,
    /// Whether the module imports `wasi_ext.fork`.
    pub imports_fork: bool,
}

/// One call frame on the explicit `sp_wasm` stack.
///
/// Because every Wasm call frame lives in plain guest RAM rather than on the Rust host stack,
/// suspending at a blocking host call is O(1) and `fork()` clones live processes without replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoroutineFrame {
    /// Defined function index (`0..module.funcs.len()`).
    pub func_idx: usize,
    /// Instruction pointer inside `module.funcs[func_idx].ops`.
    pub pc: usize,
    /// Base index into the process's flat explicit slot stack (`sp_wasm`).
    pub slot_base: usize,
    /// Number of slots reserved by this frame (`func.frame_slots`).
    pub slot_count: usize,
    /// Caller slot index where this callee writes its return values on return.
    pub caller_ret_base: usize,
    /// Number of return values expected by caller.
    pub caller_ret_count: usize,
    /// Weighted call depth added on entry (subtracted on return).
    pub depth_weight: i64,
}

/// Summary statistics from compiling a module.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompileStats {
    pub wasm_bytes: usize,
    pub defined_funcs: usize,
    pub ir_ops: usize,
    pub fuel_stretches: usize,
    pub max_frame_slots: u32,
    pub simd_ops: usize,
    pub float_ops: usize,
}

/// Import descriptor recorded in a compiled module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportFunc {
    pub module: String,
    pub name: String,
    pub type_idx: u32,
    pub param_count: u32,
    pub result_count: u32,
}

/// Compile-time error (distinct from Wasm admission rejection, which maps to `Stop`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompileError(pub String);

impl core::fmt::Display for CompileError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Helper: serialize a compact deterministic summary of `SlotHeader` for commitment hashing.
pub fn encode_slot_header_meta(h: &SlotHeader) -> Vec<u8> {
    let mut out = Vec::with_capacity(88);
    out.extend_from_slice(&h.magic);
    out.extend_from_slice(&h.abi_version.to_le_bytes());
    let arch_id: u32 = match h.target {
        TargetArch::PortableIr => 0,
        TargetArch::Rv64Im => 1,
        TargetArch::Rv32Im => 2,
    };
    out.extend_from_slice(&arch_id.to_le_bytes());
    out.extend_from_slice(&h.module_hash);
    out.extend_from_slice(&h.max_memory_bytes.to_le_bytes());
    out.extend_from_slice(&h.memory_min_pages.to_le_bytes());
    out.extend_from_slice(&h.memory_max_pages.to_le_bytes());
    out.push(u8::from(h.has_memory));
    out.push(u8::from(h.has_memory_export));
    out.push(u8::from(h.segments_fit));
    out.push(u8::from(h.whole));
    out.extend_from_slice(&h.start_func.map_or(u32::MAX, |f| f).to_le_bytes());
    out.extend_from_slice(&h.num_imports.to_le_bytes());
    out.extend_from_slice(&h.num_defined_funcs.to_le_bytes());
    out.extend_from_slice(&h.num_globals.to_le_bytes());
    out.extend_from_slice(&h.num_tables.to_le_bytes());
    out
}
