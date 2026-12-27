//! Typed, flat, explicit-slot 3-address Register IR produced in a single O(n) pass.
//!
//! Each `Op` operates on explicit frame slots (`Slot = u32` inside the current function's
//! explicit `sp_wasm` frame) plus pinned machine state (`FUEL`, `DEPTH`, `MEM_BASE`, `MEM_SIZE`,
//! `HOST_ABI`, `INST_CTX`). Every op lowers directly to 1–4 RV64IM/RV32IM instructions or a
//! `HostAbi` call, and can be executed directly by `exec.rs` for bit-exact differential testing.

use crate::abi::{CompileStats, ImportFunc, SlotHeader, TrapKind};
use alloc::string::String;
use alloc::vec::Vec;

/// Slot index inside the current function's explicit `sp_wasm` frame.
pub type Slot = u32;

/// WebAssembly value types admitted under `chronolog-wasm-rules/v3`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValType {
    I32,
    I64,
    F32,
    F64,
    V128,
    FuncRef,
    ExternRef,
}

impl ValType {
    #[inline]
    pub fn depth_weight(self) -> u64 {
        if self == ValType::V128 { 4 } else { 1 }
    }
}

/// Concrete 16-byte-capable runtime value stored in a slot, global, or table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Val {
    I32(i32),
    I64(i64),
    F32(u32),
    F64(u64),
    V128([u8; 16]),
    FuncRef(Option<u32>),
    ExternRef(Option<u32>),
}

impl Val {
    #[inline]
    pub fn default_for(ty: ValType) -> Self {
        match ty {
            ValType::I32 => Val::I32(0),
            ValType::I64 => Val::I64(0),
            ValType::F32 => Val::F32(0),
            ValType::F64 => Val::F64(0),
            ValType::V128 => Val::V128([0; 16]),
            ValType::FuncRef => Val::FuncRef(None),
            ValType::ExternRef => Val::ExternRef(None),
        }
    }
    #[inline]
    pub fn as_i32(self) -> i32 {
        match self {
            Val::I32(v) => v,
            _ => unreachable!("expected i32, got {self:?}"),
        }
    }
    #[inline]
    pub fn as_u32(self) -> u32 {
        self.as_i32() as u32
    }
    #[inline]
    pub fn as_i64(self) -> i64 {
        match self {
            Val::I64(v) => v,
            _ => unreachable!("expected i64, got {self:?}"),
        }
    }
    #[inline]
    pub fn as_u64(self) -> u64 {
        self.as_i64() as u64
    }
    #[inline]
    pub fn as_f32_bits(self) -> u32 {
        match self {
            Val::F32(v) => v,
            _ => unreachable!("expected f32, got {self:?}"),
        }
    }
    #[inline]
    pub fn as_f64_bits(self) -> u64 {
        match self {
            Val::F64(v) => v,
            _ => unreachable!("expected f64, got {self:?}"),
        }
    }
    #[inline]
    pub fn as_v128(self) -> [u8; 16] {
        match self {
            Val::V128(v) => v,
            _ => unreachable!("expected v128, got {self:?}"),
        }
    }
    #[inline]
    pub fn as_ref(self) -> Option<u32> {
        match self {
            Val::FuncRef(r) | Val::ExternRef(r) => r,
            _ => unreachable!("expected ref, got {self:?}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuncSig {
    pub params: Vec<ValType>,
    pub results: Vec<ValType>,
}

/// Constant expression evaluated at instantiation (globals, active data/element offsets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConstExpr {
    I32(i32),
    I64(i64),
    F32(u32),
    F64(u64),
    V128([u8; 16]),
    RefNull(ValType),
    RefFunc(u32),
    GlobalGet(u32),
    /// What an imported global has, and so much more. Only libraries have these.
    Plus(u32, i32),
}

/// A name under which others find a function or a global of a module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportDef {
    pub name: String,
    pub function: bool,
    pub index: u32,
}

/// Of an imported global `init` names the global itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalDef {
    pub ty: ValType,
    pub mutable: bool,
    pub init: ConstExpr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableDef {
    pub elem_ty: ValType,
    pub initial: u32,
    pub maximum: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElemSegment {
    pub table_idx: Option<u32>,
    pub offset: Option<ConstExpr>,
    pub items: Vec<Option<u32>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataSegment {
    pub offset: Option<ConstExpr>,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryDef {
    pub initial_pages: u32,
    pub max_pages: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadKind {
    I32,
    I64,
    F32,
    F64,
    I32Load8S,
    I32Load8U,
    I32Load16S,
    I32Load16U,
    I64Load8S,
    I64Load8U,
    I64Load16S,
    I64Load16U,
    I64Load32S,
    I64Load32U,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreKind {
    I32,
    I64,
    F32,
    F64,
    I32Store8,
    I32Store16,
    I64Store8,
    I64Store16,
    I64Store32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I32UnOp {
    Eqz,
    Clz,
    Ctz,
    Popcnt,
    Extend8S,
    Extend16S,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I32BinOp {
    Eq, Ne, LtS, LtU, GtS, GtU, LeS, LeU, GeS, GeU,
    Add, Sub, Mul, DivS, DivU, RemS, RemU,
    And, Or, Xor, Shl, ShrS, ShrU, Rotl, Rotr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I64UnOp {
    Eqz,
    Clz,
    Ctz,
    Popcnt,
    Extend8S,
    Extend16S,
    Extend32S,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I64BinOp {
    Eq, Ne, LtS, LtU, GtS, GtU, LeS, LeU, GeS, GeU,
    Add, Sub, Mul, DivS, DivU, RemS, RemU,
    And, Or, Xor, Shl, ShrS, ShrU, Rotl, Rotr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloatUnOp {
    F32Abs, F32Neg, F32Ceil, F32Floor, F32Trunc, F32Nearest, F32Sqrt,
    F64Abs, F64Neg, F64Ceil, F64Floor, F64Trunc, F64Nearest, F64Sqrt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloatBinOp {
    F32Eq, F32Ne, F32Lt, F32Gt, F32Le, F32Ge,
    F32Add, F32Sub, F32Mul, F32Div, F32Min, F32Max, F32Copysign,
    F64Eq, F64Ne, F64Lt, F64Gt, F64Le, F64Ge,
    F64Add, F64Sub, F64Mul, F64Div, F64Min, F64Max, F64Copysign,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConvOp {
    I32WrapI64,
    I32TruncF32S, I32TruncF32U, I32TruncF64S, I32TruncF64U,
    I64ExtendI32S, I64ExtendI32U,
    I64TruncF32S, I64TruncF32U, I64TruncF64S, I64TruncF64U,
    F32ConvertI32S, F32ConvertI32U, F32ConvertI64S, F32ConvertI64U,
    F32DemoteF64,
    F64ConvertI32S, F64ConvertI32U, F64ConvertI64S, F64ConvertI64U,
    F64PromoteF32,
    I32ReinterpretF32, I64ReinterpretF64, F32ReinterpretI32, F64ReinterpretI64,
    I32TruncSatF32S, I32TruncSatF32U, I32TruncSatF64S, I32TruncSatF64U,
    I64TruncSatF32S, I64TruncSatF32U, I64TruncSatF64S, I64TruncSatF64U,
}

/// Low-level single-pass Register/Slot IR instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    // --- Metering & Call Depth (pinned FUEL / DEPTH registers) ---
    EnterDepth(i64),
    ExitDepth(i64),
    ChargeFuel(i64),
    ChargeFuelBulk(Slot),

    // --- Constants & Data Movement ---
    ConstI32(Slot, i32),
    ConstI64(Slot, i64),
    ConstF32(Slot, u32),
    ConstF64(Slot, u64),
    ConstV128(Slot, [u8; 16]),
    ConstRef(Slot, ValType, Option<u32>),
    Copy(Slot, Slot),
    Select { dst: Slot, a: Slot, b: Slot, cond: Slot },
    RefIsNull { dst: Slot, src: Slot },

    // --- Globals & Tables ---
    GlobalGet { dst: Slot, idx: u32 },
    GlobalSet { idx: u32, src: Slot },
    TableGet { dst: Slot, table: u32, idx: Slot },
    TableSet { table: u32, idx: Slot, val: Slot },

    // --- Control Flow ---
    Br(u32),
    BrIf { cond: Slot, target: u32 },
    BrIfNot { cond: Slot, target: u32 },
    /// Jump table indexing into `CompiledFunc::br_tables[start..start+len]`.
    BrTable { idx: Slot, start: u32, len: u32, default: u32 },
    Return { src_base: Slot, count: u32 },
    Trap(TrapKind),

    // --- Calls ---
    CallDirect { func: u32, arg_base: Slot, argc: u32, ret_base: Slot, retc: u32 },
    CallIndirect { type_idx: u32, table: u32, idx: Slot, arg_base: Slot, argc: u32, ret_base: Slot, retc: u32 },

    // --- Linear Memory ---
    Load { kind: LoadKind, dst: Slot, addr: Slot, offset: u64 },
    Store { kind: StoreKind, addr: Slot, val: Slot, offset: u64 },
    MemorySize(Slot),
    MemoryGrow { dst: Slot, delta: Slot },
    MemoryCopy { dst: Slot, src: Slot, len: Slot },
    MemoryFill { dst: Slot, val: Slot, len: Slot },
    MemoryInit { seg: u32, dst: Slot, src: Slot, len: Slot },
    DataDrop(u32),

    // --- Scalar ALU & Conversions ---
    I32Un { op: I32UnOp, dst: Slot, src: Slot },
    I32Bin { op: I32BinOp, dst: Slot, lhs: Slot, rhs: Slot },
    I64Un { op: I64UnOp, dst: Slot, src: Slot },
    I64Bin { op: I64BinOp, dst: Slot, lhs: Slot, rhs: Slot },
    FloatUn { op: FloatUnOp, dst: Slot, src: Slot },
    FloatBin { op: FloatBinOp, dst: Slot, lhs: Slot, rhs: Slot },
    Conv { op: ConvOp, dst: Slot, src: Slot },

    // --- Fixed-Width 128-bit SIMD (0xfd 0x00..=0xff) ---
    SimdLoad { sub: u8, dst: Slot, addr: Slot, offset: u64 },
    SimdLoadLane { sub: u8, lane: u8, dst: Slot, addr: Slot, vec: Slot, offset: u64 },
    SimdStore { addr: Slot, val: Slot, offset: u64 },
    SimdStoreLane { sub: u8, lane: u8, addr: Slot, vec: Slot, offset: u64 },
    SimdShuffle { dst: Slot, a: Slot, b: Slot, lanes: [u8; 16] },
    SimdSplat { sub: u8, dst: Slot, scalar: Slot },
    SimdExtractLane { sub: u8, lane: u8, dst: Slot, vec: Slot },
    SimdReplaceLane { sub: u8, lane: u8, dst: Slot, vec: Slot, scalar: Slot },
    SimdToI32 { sub: u8, dst: Slot, vec: Slot },
    SimdShift { sub: u8, dst: Slot, vec: Slot, shift: Slot },
    SimdUnary { sub: u8, dst: Slot, src: Slot },
    SimdBinary { sub: u8, dst: Slot, lhs: Slot, rhs: Slot },
    SimdBitselect { dst: Slot, a: Slot, b: Slot, mask: Slot },
}

/// One compiled defined function in flat Register/Slot IR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledFunc {
    pub type_idx: u32,
    pub param_count: u32,
    pub result_count: u32,
    /// Declared local types after parameters (`0..param_count` come from `FuncSig::params`).
    pub local_types: Vec<ValType>,
    /// Total frame slots needed on `sp_wasm` (params + declared locals + peak operand stack).
    pub frame_slots: u32,
    /// Weighted call depth per `chronolog-wasm-rules/v3`.
    pub depth_weight: i64,
    /// Flat instruction stream with resolved branch targets.
    pub ops: Vec<Op>,
    /// Flat jump target pool for `Op::BrTable`.
    pub br_tables: Vec<u32>,
    /// For each loop and each call that a way leads to: the op where it begins, and where its instruction begins in the module. For whoever has to know where a program can stop.
    pub places: Vec<(u32, u32)>,
    /// The charges, by their ops, behind which a process of a job asks whether its turn is over (`stops::asks`). In order.
    pub asks: Vec<u32>,
}

/// Complete compiled module produced by the single-pass frontend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledModule {
    pub header: SlotHeader,
    pub types: Vec<FuncSig>,
    pub imports: Vec<ImportFunc>,
    /// Type index of every function (imports followed by defined functions).
    pub func_type_indices: Vec<u32>,
    pub funcs: Vec<CompiledFunc>,
    pub globals: Vec<GlobalDef>,
    /// Module and name of each imported global. They come first among all.
    pub imported_globals: Vec<(String, String)>,
    /// Its functions and globals that others may use, in the order of their names.
    pub exports: Vec<ExportDef>,
    pub tables: Vec<TableDef>,
    pub elements: Vec<ElemSegment>,
    pub data_segments: Vec<DataSegment>,
    pub memory: Option<MemoryDef>,
    pub stats: CompileStats,
}
