//! Single-pass O(n) Wasm → Register/Slot IR frontend conforming to `chronolog-wasm-rules/v3`.
//!
//! Admissions and limits delegate directly to `chronolog_wasi_proof_core::admission::admit`,
//! guaranteeing identical acceptance/rejection with the TypeScript runtime and `wasmi` reference.
//! Stretch fuel accounting and weighted call depth are backpatched in a single linear pass to
//! match `chronolog_wasi_proof_core::meter` instruction-for-instruction, including unreachable
//! code and trap-time fuel.

use crate::abi::{CompileStats, ImportFunc, SlotHeader, TargetArch, TrapKind, SLOT_ABI_VERSION, SLOT_MAGIC};
use crate::ir::*;
use crate::simd::simd_fuel_weight;
use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use chronolog_wasi_proof_core::stops::Asks;
use chronolog_wasi_proof_core::{admission, dylink};
use chronolog_wasi_proof_core::cas::blob_dag_hash;
use chronolog_wasi_proof_core::host::Stop;
use chronolog_wasi_proof_core::dylink::{SideModule, Unloadable};
use chronolog_wasi_proof_core::meter::{self, frame_weight, LinkingMode, Rejected, WASM_STRETCH_OVERRUN};
use wasmparser::{
    BlockType, CompositeInnerType, ConstExpr as WpConstExpr, DataKind, ElementItems, ElementKind,
    ExternalKind, Operator, Parser, Payload, TypeRef, ValType as WpValType,
};

fn map_val_type(t: WpValType) -> Result<ValType, Stop> {
    match t {
        WpValType::I32 => Ok(ValType::I32),
        WpValType::I64 => Ok(ValType::I64),
        WpValType::F32 => Ok(ValType::F32),
        WpValType::F64 => Ok(ValType::F64),
        WpValType::V128 => Ok(ValType::V128),
        WpValType::Ref(r) if r.is_func_ref() => Ok(ValType::FuncRef),
        WpValType::Ref(r) if r.is_extern_ref() => Ok(ValType::ExternRef),
        other => Err(Stop::Fault(format!("COMPILER_UNSUPPORTED_VALTYPE: {other:?}"))),
    }
}

/// A constant expression with its sums and products worked out. `globals` are those before it.
fn eval_const_expr_ast(expr: WpConstExpr<'_>, globals: &[GlobalDef]) -> Result<ConstExpr, Stop> {
    let mut stack: Vec<ConstExpr> = Vec::new();
    let mut reader = expr.get_operators_reader();
    loop {
        let op = reader.read().map_err(|e| Stop::Fault(format!("CONST_EXPR: {e}")))?;
        let value = match op {
            Operator::End => break,
            Operator::I32Const { value } => ConstExpr::I32(value),
            Operator::I64Const { value } => ConstExpr::I64(value),
            Operator::F32Const { value } => ConstExpr::F32(value.bits()),
            Operator::F64Const { value } => ConstExpr::F64(value.bits()),
            Operator::V128Const { value } => ConstExpr::V128(*value.bytes()),
            Operator::RefNull { hty } => match hty {
                wasmparser::HeapType::Abstract { ty: wasmparser::AbstractHeapType::Func, .. } => ConstExpr::RefNull(ValType::FuncRef),
                wasmparser::HeapType::Abstract { ty: wasmparser::AbstractHeapType::Extern, .. } => ConstExpr::RefNull(ValType::ExternRef),
                other => return Err(Stop::Fault(format!("CONST_EXPR_REFNULL: {other:?}"))),
            },
            Operator::RefFunc { function_index } => ConstExpr::RefFunc(function_index),
            Operator::GlobalGet { global_index } => ConstExpr::GlobalGet(global_index),
            other => {
                let (b, a) = (operand(stack.pop(), globals), operand(stack.pop(), globals));
                match (&other, a, b) {
                    (Operator::I32Add, Some(ConstExpr::I32(a)), Some(ConstExpr::I32(b))) => ConstExpr::I32(a.wrapping_add(b)),
                    (Operator::I32Add, Some(ConstExpr::Plus(g, a)), Some(ConstExpr::I32(b))) | (Operator::I32Add, Some(ConstExpr::I32(a)), Some(ConstExpr::Plus(g, b))) => ConstExpr::Plus(g, a.wrapping_add(b)),
                    (Operator::I32Sub, Some(ConstExpr::Plus(g, a)), Some(ConstExpr::I32(b))) => ConstExpr::Plus(g, a.wrapping_sub(b)),
                    (Operator::I32Sub, Some(ConstExpr::I32(a)), Some(ConstExpr::I32(b))) => ConstExpr::I32(a.wrapping_sub(b)),
                    (Operator::I32Mul, Some(ConstExpr::I32(a)), Some(ConstExpr::I32(b))) => ConstExpr::I32(a.wrapping_mul(b)),
                    (Operator::I64Add, Some(ConstExpr::I64(a)), Some(ConstExpr::I64(b))) => ConstExpr::I64(a.wrapping_add(b)),
                    (Operator::I64Sub, Some(ConstExpr::I64(a)), Some(ConstExpr::I64(b))) => ConstExpr::I64(a.wrapping_sub(b)),
                    (Operator::I64Mul, Some(ConstExpr::I64(a)), Some(ConstExpr::I64(b))) => ConstExpr::I64(a.wrapping_mul(b)),
                    _ => return Err(Stop::Fault(format!("CONST_EXPR_OP: {other:?}"))),
                }
            }
        };
        stack.push(value);
    }
    stack.pop().ok_or_else(|| Stop::Fault("CONST_EXPR: empty".into()))
}

/// What a number in a sum is: itself, or what the global before it holds.
fn operand(value: Option<ConstExpr>, globals: &[GlobalDef]) -> Option<ConstExpr> {
    match value? {
        ConstExpr::GlobalGet(index) => match &globals.get(index as usize)?.init {
            ConstExpr::GlobalGet(itself) if *itself == index => Some(ConstExpr::Plus(index, 0)),
            before => operand(Some(before.clone()), globals),
        },
        value => Some(value),
    }
}

/// Compile a raw WebAssembly module into `CompiledModule` in a single pass.
///
/// `child` indicates whether this module is compiled as a child process (matching
/// `admission::may_run_whole`).
pub fn compile_module(bytes: &[u8], max_memory_bytes: u64, child: bool, target: TargetArch) -> Result<CompiledModule, Stop> {
    let admitted = admission::admit(bytes, max_memory_bytes)?;
    let asks = admission::asks(bytes, admitted.dynamic, child);
    let part = Part { whole: asks.is_none(), segments_fit: admitted.segments_fit, dynamic: admitted.dynamic, library: false };
    translate(bytes, blob_dag_hash(bytes), max_memory_bytes, asks.unwrap_or_default(), part, target)
}

/// Why there is no library.
#[derive(Debug, Clone)]
pub enum NoLibrary {
    /// `dlopen` says so, behind the file's name.
    Refused(String),
    /// It says so too, but only once every name is found that the library wants (`dylink::Unloadable::Refused`).
    Unbuilt(Box<SideModule>, String),
    /// The runtime may have it, or refuse it in other words: such a run has no result here.
    Unlike(String),
}
/// A module that a program can load, as the linker sees it, and its functions.
#[derive(Debug, Clone)]
pub struct CompiledLibrary {
    pub side: SideModule,
    pub module: CompiledModule,
}

/// The same for a library. `exceptions`: whether the program has the global by which functions say that they threw, as `lower_side` wants it.
pub fn compile_library(bytes: &[u8], max_memory_bytes: u64, exceptions: bool, target: TargetArch) -> Result<CompiledLibrary, NoLibrary> {
    let side = dylink::parse_side_module(bytes).map_err(NoLibrary::Refused)?;
    let unlike = |Rejected(why)| NoLibrary::Unlike(why.to_string());
    let plain = &match dylink::lower_side(&side.prepared, exceptions) {
        Ok(plain) => plain,
        Err(Unloadable::Refused(why)) => return Err(NoLibrary::Unbuilt(Box::new(side), why)),
        Err(Unloadable::Unlike(why)) => return Err(NoLibrary::Unlike(why)),
    };
    let metered = meter::instrument_with(plain, max_memory_bytes, LinkingMode::Side, meter::validate).map_err(unlike)?;
    let stop = |stop: Stop| NoLibrary::Unlike(format!("{stop:?}"));
    admission::check_side_limits(&metered.bytes).map_err(stop)?;
    let asks = chronolog_wasi_proof_core::stops::asks(plain, LinkingMode::Side).map_err(NoLibrary::Unlike)?;
    let part = Part { whole: false, segments_fit: true, dynamic: false, library: true };
    let module = translate(plain, blob_dag_hash(bytes), max_memory_bytes, asks, part, target).map_err(stop)?;
    Ok(CompiledLibrary { side, module })
}

/// What was found out about a module before.
struct Part {
    whole: bool,
    segments_fit: bool,
    dynamic: bool,
    library: bool,
}

fn translate(bytes: &[u8], module_hash: [u8; 32], max_memory_bytes: u64, asks: Vec<Asks>, part: Part, target: TargetArch) -> Result<CompiledModule, Stop> {
    let clamp_pages = (max_memory_bytes / 65_536) as u32;

    let mut types: Vec<FuncSig> = Vec::new();
    let mut imports: Vec<ImportFunc> = Vec::new();
    let mut func_type_indices: Vec<u32> = Vec::new();
    let mut tables: Vec<TableDef> = Vec::new();
    let mut memory: Option<MemoryDef> = None;
    let mut globals: Vec<GlobalDef> = Vec::new();
    let mut imported_globals: Vec<(String, String)> = Vec::new();
    let mut exports: Vec<ExportDef> = Vec::new();
    let mut elements: Vec<ElemSegment> = Vec::new();
    let mut data_segments: Vec<DataSegment> = Vec::new();
    let mut start_func: Option<u32> = None;
    let mut has_memory_export = false;
    let mut table_export = None;
    let mut imports_fork = false;
    let mut funcs: Vec<CompiledFunc> = Vec::new();
    let mut stats = CompileStats { wasm_bytes: bytes.len(), ..Default::default() };

    let mut defined_idx = 0usize;

    for payload in Parser::new(0).parse_all(bytes) {
        let payload = payload.map_err(|e| Stop::Fault(format!("COMPILER_PARSE: {e}")))?;
        match payload {
            Payload::TypeSection(reader) => {
                for rec in reader {
                    let rec = rec.map_err(|e| Stop::Fault(format!("TYPE_SEC: {e}")))?;
                    for sub in rec.into_types() {
                        match sub.composite_type.inner {
                            CompositeInnerType::Func(f) => {
                                let params = f.params().iter().map(|&t| map_val_type(t)).collect::<Result<Vec<_>, _>>()?;
                                let results = f.results().iter().map(|&t| map_val_type(t)).collect::<Result<Vec<_>, _>>()?;
                                types.push(FuncSig { params, results });
                            }
                            _ => return Err(Stop::ModuleRejected),
                        }
                    }
                }
            }
            Payload::ImportSection(reader) => {
                for imp in reader {
                    let imp = imp.map_err(|e| Stop::Fault(format!("IMPORT_SEC: {e}")))?;
                    match imp.ty {
                        TypeRef::Func(type_idx) => {
                            if imp.module == "wasi_ext" && imp.name == "fork" {
                                imports_fork = true;
                            }
                            let sig = &types[type_idx as usize];
                            imports.push(ImportFunc {
                                module: imp.module.to_string(),
                                name: imp.name.to_string(),
                                type_idx,
                                param_count: sig.params.len() as u32,
                                result_count: sig.results.len() as u32,
                            });
                            func_type_indices.push(type_idx);
                        }
                        // A library has the memory and the table of the program that loads it
                        TypeRef::Global(of) if part.library => {
                            let itself = globals.len() as u32;
                            globals.push(GlobalDef { ty: map_val_type(of.content_type)?, mutable: of.mutable, init: ConstExpr::GlobalGet(itself) });
                            imported_globals.push((imp.module.to_string(), imp.name.to_string()));
                        }
                        TypeRef::Table(of) if part.library => {
                            tables.push(TableDef { elem_ty: map_val_type(WpValType::Ref(of.element_type))?, initial: 0, maximum: None });
                        }
                        TypeRef::Memory(_) if part.library => memory = Some(MemoryDef { initial_pages: 0, max_pages: clamp_pages }),
                        _ => return Err(Stop::Fault(format!("LinkError: non-function import {}.{}", imp.module, imp.name))),
                    }
                }
            }
            Payload::FunctionSection(reader) => {
                for ty in reader {
                    func_type_indices.push(ty.map_err(|e| Stop::Fault(format!("FUNC_SEC: {e}")))?);
                }
            }
            Payload::TableSection(reader) => {
                for t in reader {
                    let t = t.map_err(|e| Stop::Fault(format!("TABLE_SEC: {e}")))?;
                    let elem_ty = map_val_type(WpValType::Ref(t.ty.element_type))?;
                    tables.push(TableDef {
                        elem_ty,
                        initial: t.ty.initial as u32,
                        maximum: t.ty.maximum.map(|m| m as u32),
                    });
                }
            }
            Payload::MemorySection(reader) => {
                for m in reader {
                    let m = m.map_err(|e| Stop::Fault(format!("MEM_SEC: {e}")))?;
                    let max_pages = m.maximum.map_or(clamp_pages, |x| (x as u32).min(clamp_pages));
                    memory = Some(MemoryDef { initial_pages: m.initial as u32, max_pages });
                }
            }
            Payload::GlobalSection(reader) => {
                for g in reader {
                    let g = g.map_err(|e| Stop::Fault(format!("GLOBAL_SEC: {e}")))?;
                    globals.push(GlobalDef {
                        ty: map_val_type(g.ty.content_type)?,
                        mutable: g.ty.mutable,
                        init: eval_const_expr_ast(g.init_expr, &globals)?,
                    });
                }
            }
            Payload::ExportSection(reader) => {
                for e in reader {
                    let e = e.map_err(|e| Stop::Fault(format!("EXPORT_SEC: {e}")))?;
                    if matches!(e.kind, ExternalKind::Func | ExternalKind::Global) {
                        exports.push(ExportDef { name: e.name.to_string(), function: e.kind == ExternalKind::Func, index: e.index });
                    }
                    if e.name == "_start" && e.kind == ExternalKind::Func {
                        start_func = Some(e.index);
                    } else if e.name == "memory" && e.kind == ExternalKind::Memory {
                        has_memory_export = true;
                    } else if e.name == "__indirect_function_table" && e.kind == ExternalKind::Table {
                        table_export = Some(e.index);
                    }
                }
            }
            Payload::ElementSection(reader) => {
                for elem in reader {
                    let elem = elem.map_err(|e| Stop::Fault(format!("ELEM_SEC: {e}")))?;
                    let (table_idx, offset) = match elem.kind {
                        ElementKind::Active { table_index, offset_expr } => {
                            (Some(table_index.unwrap_or(0)), Some(eval_const_expr_ast(offset_expr, &globals)?))
                        }
                        ElementKind::Passive | ElementKind::Declared => (None, None),
                    };
                    let mut items = Vec::new();
                    match elem.items {
                        ElementItems::Functions(r) => {
                            for f in r {
                                items.push(Some(f.map_err(|e| Stop::Fault(format!("ELEM_FN: {e}")))?));
                            }
                        }
                        ElementItems::Expressions(_, r) => {
                            for expr in r {
                                let c = eval_const_expr_ast(expr.map_err(|e| Stop::Fault(format!("ELEM_EXPR: {e}")))?, &globals)?;
                                match c {
                                    ConstExpr::RefFunc(i) => items.push(Some(i)),
                                    ConstExpr::RefNull(_) => items.push(None),
                                    other => return Err(Stop::Fault(format!("ELEM_EXPR_KIND: {other:?}"))),
                                }
                            }
                        }
                    }
                    elements.push(ElemSegment { table_idx, offset, items });
                }
            }
            Payload::CodeSectionEntry(body) => {
                let func_idx = imports.len() + defined_idx;
                let type_idx = func_type_indices[func_idx];
                let compiled = compile_function(body, type_idx, &types, &func_type_indices, asks.get(defined_idx).copied().unwrap_or_default(), &mut stats)?;
                stats.defined_funcs += 1;
                stats.ir_ops += compiled.ops.len();
                stats.max_frame_slots = stats.max_frame_slots.max(compiled.frame_slots);
                funcs.push(compiled);
                defined_idx += 1;
            }
            Payload::DataSection(reader) => {
                for d in reader {
                    let d = d.map_err(|e| Stop::Fault(format!("DATA_SEC: {e}")))?;
                    let offset = match d.kind {
                        DataKind::Active { offset_expr, .. } => Some(eval_const_expr_ast(offset_expr, &globals)?),
                        DataKind::Passive => None,
                    };
                    data_segments.push(DataSegment { offset, bytes: d.data.to_vec() });
                }
            }
            _ => {}
        }
    }

    exports.sort_unstable_by(|a, b| a.name.cmp(&b.name));

    let (has_memory, memory_min_pages, memory_max_pages) = match &memory {
        Some(m) => (true, m.initial_pages, m.max_pages),
        None => (false, 0, 0),
    };
    let header = SlotHeader {
        magic: SLOT_MAGIC,
        abi_version: SLOT_ABI_VERSION,
        target,
        module_hash,
        max_memory_bytes,
        memory_min_pages,
        memory_max_pages,
        has_memory,
        has_memory_export,
        start_func,
        linker_table: table_export.filter(|_| part.dynamic).and_then(|t| tables.get(t as usize)).map(|t| t.initial),
        num_imports: imports.len() as u32,
        num_defined_funcs: funcs.len() as u32,
        num_globals: globals.len() as u32,
        num_tables: tables.len() as u32,
        segments_fit: part.segments_fit,
        whole: part.whole,
        imports_fork,
    };

    Ok(CompiledModule {
        header,
        types,
        imports,
        func_type_indices,
        funcs,
        globals,
        imported_globals,
        exports,
        tables,
        elements,
        data_segments,
        memory,
        stats,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CtrlKind {
    Function,
    Block,
    Loop,
    If,
}

struct CtrlFrame {
    kind: CtrlKind,
    param_count: u32,
    result_count: u32,
    /// Operand stack height (relative to `num_locals`) on entry, before block params.
    entry_height: u32,
    /// Jump target for `Loop` (already known when opened).
    loop_label: Option<u32>,
    /// Indices of `Op::Br` / `Op::BrIf` / `br_tables` entries waiting to be patched to `end_label`.
    end_patches: Vec<Patch>,
    /// For `If`: index of `Op::BrIfNot` waiting for `else_label` (or `end_label` if no `else`).
    if_false_patch: Option<usize>,
    /// Whether this frame's body is currently unreachable (polymorphic stack).
    unreachable: bool,
    /// Whether the enclosing control frame was already unreachable when this frame opened.
    outer_unreachable: bool,
}

impl CtrlFrame {
    fn br_arity(&self) -> u32 {
        if self.kind == CtrlKind::Loop { self.param_count } else { self.result_count }
    }
}

enum Patch {
    OpTarget(usize),
    BrTableEntry(usize),
}

struct FuncCompiler<'a> {
    types: &'a [FuncSig],
    func_type_indices: &'a [u32],
    num_locals: u32,
    depth_weight: i64,
    result_count: u32,
    stack_height: u32,
    max_frame_slots: u32,
    ops: Vec<Op>,
    br_tables: Vec<u32>,
    places: Vec<(u32, u32)>,
    asks: Vec<u32>,
    ctrl: Vec<CtrlFrame>,
    /// Index of the current stretch's `Op::ChargeFuel(0)` placeholder to backpatch on stretch close.
    stretch_charge_idx: usize,
    /// What the pieces of the stretch read so far charge, and those but the first of them (`meter.rs`: a stretch is one
    /// piece, or several with a `br_if` or an `if` between them). `piece_*` is the piece being read.
    stretch_cost: i64,
    stretch_overrun: i64,
    piece_charge_idx: usize,
    piece_cost: i64,
    stats: &'a mut CompileStats,
}

impl<'a> FuncCompiler<'a> {
    #[inline]
    fn push(&mut self) -> Slot {
        let slot = self.num_locals + self.stack_height;
        self.stack_height += 1;
        if slot + 1 > self.max_frame_slots {
            self.max_frame_slots = slot + 1;
        }
        slot
    }

    #[inline]
    fn pop(&mut self) -> Slot {
        self.stack_height -= 1;
        self.num_locals + self.stack_height
    }

    #[inline]
    fn peek(&self) -> Slot {
        self.num_locals + self.stack_height - 1
    }

    #[inline]
    fn is_unreachable(&self) -> bool {
        self.ctrl.last().is_some_and(|f| f.unreachable)
    }

    fn start_stretch(&mut self) {
        self.stretch_charge_idx = self.ops.len();
        self.stretch_overrun = -1;
        self.stats.fuel_stretches += 1;
        self.start_piece();
    }

    fn start_piece(&mut self) {
        self.piece_charge_idx = self.ops.len();
        self.ops.push(Op::ChargeFuel(0));
        self.piece_cost = 0;
    }

    /// The piece read last goes to the stretch, or begins one of its own. A placeholder of a piece that joined charges nothing.
    fn close_piece(&mut self) {
        if self.stretch_overrun >= 0 && self.stretch_overrun + self.piece_cost <= WASM_STRETCH_OVERRUN {
            self.stretch_cost += self.piece_cost;
            self.stretch_overrun += self.piece_cost;
            return;
        }
        if self.stretch_overrun >= 0 {
            self.ops[self.stretch_charge_idx] = Op::ChargeFuel(self.stretch_cost);
            self.stats.fuel_stretches += 1;
        }
        self.stretch_charge_idx = self.piece_charge_idx;
        self.stretch_cost = self.piece_cost;
        self.stretch_overrun = 0;
    }

    fn close_stretch(&mut self) {
        self.close_piece();
        self.ops[self.stretch_charge_idx] = Op::ChargeFuel(self.stretch_cost);
    }

    fn block_arity(&self, bt: BlockType) -> (u32, u32) {
        match bt {
            BlockType::Empty => (0, 0),
            BlockType::Type(_) => (0, 1),
            BlockType::FuncType(idx) => {
                let s = &self.types[idx as usize];
                (s.params.len() as u32, s.results.len() as u32)
            }
        }
    }

    fn patch_all(&mut self, patches: Vec<Patch>, target: u32) {
        for p in patches {
            match p {
                Patch::OpTarget(idx) => match &mut self.ops[idx] {
                    Op::Br(t) | Op::BrIf { target: t, .. } | Op::BrIfNot { target: t, .. } => *t = target,
                    other => unreachable!("bad patch op {other:?}"),
                },
                Patch::BrTableEntry(idx) => self.br_tables[idx] = target,
            }
        }
    }

    /// Emit moves for a branch to relative depth `rel_depth` and record the branch op.
    fn emit_br_unconditional(&mut self, rel_depth: u32) {
        let target_idx = self.ctrl.len() - 1 - rel_depth as usize;
        let arity = self.ctrl[target_idx].br_arity();
        let dst_base = self.num_locals + self.ctrl[target_idx].entry_height;
        let src_base = self.num_locals + self.stack_height - arity;
        if src_base != dst_base {
            for i in 0..arity {
                self.ops.push(Op::Copy(dst_base + i, src_base + i));
            }
        }
        if let Some(lbl) = self.ctrl[target_idx].loop_label {
            self.ops.push(Op::Br(lbl));
        } else {
            let patch_idx = self.ops.len();
            self.ops.push(Op::Br(0));
            self.ctrl[target_idx].end_patches.push(Patch::OpTarget(patch_idx));
        }
        self.ctrl.last_mut().unwrap().unreachable = true;
    }

    fn emit_br_if(&mut self, rel_depth: u32) {
        let cond = self.pop();
        let target_idx = self.ctrl.len() - 1 - rel_depth as usize;
        let arity = self.ctrl[target_idx].br_arity();
        let dst_base = self.num_locals + self.ctrl[target_idx].entry_height;
        let src_base = self.num_locals + self.stack_height - arity;
        if arity == 0 || src_base == dst_base {
            if let Some(lbl) = self.ctrl[target_idx].loop_label {
                self.ops.push(Op::BrIf { cond, target: lbl });
            } else {
                let patch_idx = self.ops.len();
                self.ops.push(Op::BrIf { cond, target: 0 });
                self.ctrl[target_idx].end_patches.push(Patch::OpTarget(patch_idx));
            }
        } else {
            let skip_idx = self.ops.len();
            self.ops.push(Op::BrIfNot { cond, target: 0 });
            for i in 0..arity {
                self.ops.push(Op::Copy(dst_base + i, src_base + i));
            }
            if let Some(lbl) = self.ctrl[target_idx].loop_label {
                self.ops.push(Op::Br(lbl));
            } else {
                let patch_idx = self.ops.len();
                self.ops.push(Op::Br(0));
                self.ctrl[target_idx].end_patches.push(Patch::OpTarget(patch_idx));
            }
            let after = self.ops.len() as u32;
            if let Op::BrIfNot { target, .. } = &mut self.ops[skip_idx] {
                *target = after;
            }
        }
    }

    fn emit_br_table(&mut self, targets: wasmparser::BrTable<'_>) -> Result<(), Stop> {
        let idx = self.pop();
        let default_depth = targets.default();
        let depths: Vec<u32> = targets.targets().collect::<Result<Vec<_>, _>>().map_err(|e| Stop::Fault(format!("BR_TABLE: {e}")))?;

        let start = self.br_tables.len() as u32;
        let len = depths.len() as u32;
        for _ in 0..depths.len() {
            self.br_tables.push(0);
        }
        let br_table_op_idx = self.ops.len();
        self.ops.push(Op::BrTable { idx, start, len, default: 0 });

        // Helper to resolve a single depth either directly or via an inline copy stub.
        let mut resolve = |rel_depth: u32, patch_slot: Option<usize>| -> u32 {
            let target_idx = self.ctrl.len() - 1 - rel_depth as usize;
            let arity = self.ctrl[target_idx].br_arity();
            let dst_base = self.num_locals + self.ctrl[target_idx].entry_height;
            let src_base = self.num_locals + self.stack_height - arity;
            if arity == 0 || src_base == dst_base {
                if let Some(lbl) = self.ctrl[target_idx].loop_label {
                    if let Some(slot) = patch_slot {
                        self.br_tables[slot] = lbl;
                    }
                    return lbl;
                }
                if let Some(slot) = patch_slot {
                    self.ctrl[target_idx].end_patches.push(Patch::BrTableEntry(slot));
                    return 0;
                }
                // Default needs an Op::Br stub so it can be patched cleanly via OpTarget.
            }
            let stub_pc = self.ops.len() as u32;
            if src_base != dst_base {
                for i in 0..arity {
                    self.ops.push(Op::Copy(dst_base + i, src_base + i));
                }
            }
            if let Some(lbl) = self.ctrl[target_idx].loop_label {
                self.ops.push(Op::Br(lbl));
            } else {
                let p = self.ops.len();
                self.ops.push(Op::Br(0));
                self.ctrl[target_idx].end_patches.push(Patch::OpTarget(p));
            }
            if let Some(slot) = patch_slot {
                self.br_tables[slot] = stub_pc;
            }
            stub_pc
        };

        for (i, d) in depths.iter().enumerate() {
            resolve(*d, Some(start as usize + i));
        }
        let default_pc = resolve(default_depth, None);
        if let Op::BrTable { default, .. } = &mut self.ops[br_table_op_idx] {
            *default = default_pc;
        }
        self.ctrl.last_mut().unwrap().unreachable = true;
        Ok(())
    }

    fn emit_i32_un(&mut self, op: I32UnOp) {
        let src = self.pop();
        let dst = self.push();
        self.ops.push(Op::I32Un { op, dst, src });
    }
    fn emit_i32_bin(&mut self, op: I32BinOp) {
        let rhs = self.pop();
        let lhs = self.pop();
        let dst = self.push();
        self.ops.push(Op::I32Bin { op, dst, lhs, rhs });
    }
    fn emit_i64_un(&mut self, op: I64UnOp) {
        let src = self.pop();
        let dst = self.push();
        self.ops.push(Op::I64Un { op, dst, src });
    }
    fn emit_i64_bin(&mut self, op: I64BinOp) {
        let rhs = self.pop();
        let lhs = self.pop();
        let dst = self.push();
        self.ops.push(Op::I64Bin { op, dst, lhs, rhs });
    }
    fn emit_float_un(&mut self, op: FloatUnOp) {
        self.stats.float_ops += 1;
        let src = self.pop();
        let dst = self.push();
        self.ops.push(Op::FloatUn { op, dst, src });
    }
    fn emit_float_bin(&mut self, op: FloatBinOp) {
        self.stats.float_ops += 1;
        let rhs = self.pop();
        let lhs = self.pop();
        let dst = self.push();
        self.ops.push(Op::FloatBin { op, dst, lhs, rhs });
    }
    fn emit_conv(&mut self, op: ConvOp) {
        let src = self.pop();
        let dst = self.push();
        self.ops.push(Op::Conv { op, dst, src });
    }
    fn emit_load(&mut self, kind: LoadKind, offset: u64) {
        let addr = self.pop();
        let dst = self.push();
        self.ops.push(Op::Load { kind, dst, addr, offset });
    }
    fn emit_store(&mut self, kind: StoreKind, offset: u64) {
        let val = self.pop();
        let addr = self.pop();
        self.ops.push(Op::Store { kind, addr, val, offset });
    }
    fn emit_simd_un(&mut self, sub: u8) {
        self.stats.simd_ops += 1;
        let src = self.pop();
        let dst = self.push();
        self.ops.push(Op::SimdUnary { sub, dst, src });
    }
    fn emit_simd_bin(&mut self, sub: u8) {
        self.stats.simd_ops += 1;
        let rhs = self.pop();
        let lhs = self.pop();
        let dst = self.push();
        self.ops.push(Op::SimdBinary { sub, dst, lhs, rhs });
    }
    fn emit_simd_shift(&mut self, sub: u8) {
        self.stats.simd_ops += 1;
        let shift = self.pop();
        let vec = self.pop();
        let dst = self.push();
        self.ops.push(Op::SimdShift { sub, dst, vec, shift });
    }
    fn emit_simd_to_i32(&mut self, sub: u8) {
        self.stats.simd_ops += 1;
        let vec = self.pop();
        let dst = self.push();
        self.ops.push(Op::SimdToI32 { sub, dst, vec });
    }
    fn emit_simd_splat(&mut self, sub: u8) {
        self.stats.simd_ops += 1;
        let scalar = self.pop();
        let dst = self.push();
        self.ops.push(Op::SimdSplat { sub, dst, scalar });
    }
    fn emit_simd_extract(&mut self, sub: u8, lane: u8) {
        self.stats.simd_ops += 1;
        let vec = self.pop();
        let dst = self.push();
        self.ops.push(Op::SimdExtractLane { sub, lane, dst, vec });
    }
    fn emit_simd_replace(&mut self, sub: u8, lane: u8) {
        self.stats.simd_ops += 1;
        let scalar = self.pop();
        let vec = self.pop();
        let dst = self.push();
        self.ops.push(Op::SimdReplaceLane { sub, lane, dst, vec, scalar });
    }
    fn emit_simd_load(&mut self, sub: u8, offset: u64) {
        self.stats.simd_ops += 1;
        let addr = self.pop();
        let dst = self.push();
        self.ops.push(Op::SimdLoad { sub, dst, addr, offset });
    }
    fn emit_simd_load_lane(&mut self, sub: u8, lane: u8, offset: u64) {
        self.stats.simd_ops += 1;
        let vec = self.pop();
        let addr = self.pop();
        let dst = self.push();
        self.ops.push(Op::SimdLoadLane { sub, lane, dst, addr, vec, offset });
    }
    fn emit_simd_store_lane(&mut self, sub: u8, lane: u8, offset: u64) {
        self.stats.simd_ops += 1;
        let vec = self.pop();
        let addr = self.pop();
        self.ops.push(Op::SimdStoreLane { sub, lane, addr, vec, offset });
    }
}

/// Returns the SIMD sub-opcode `0x00..=0xff` for any fixed-width 128-bit SIMD operator, or `None`.
fn simd_sub_opcode(op: &Operator<'_>) -> Option<u8> {
    use Operator::*;
    Some(match op {
        V128Load { .. } => 0x00,
        V128Load8x8S { .. } => 0x01,
        V128Load8x8U { .. } => 0x02,
        V128Load16x4S { .. } => 0x03,
        V128Load16x4U { .. } => 0x04,
        V128Load32x2S { .. } => 0x05,
        V128Load32x2U { .. } => 0x06,
        V128Load8Splat { .. } => 0x07,
        V128Load16Splat { .. } => 0x08,
        V128Load32Splat { .. } => 0x09,
        V128Load64Splat { .. } => 0x0a,
        V128Store { .. } => 0x0b,
        V128Const { .. } => 0x0c,
        I8x16Shuffle { .. } => 0x0d,
        I8x16Swizzle => 0x0e,
        I8x16Splat => 0x0f,
        I16x8Splat => 0x10,
        I32x4Splat => 0x11,
        I64x2Splat => 0x12,
        F32x4Splat => 0x13,
        F64x2Splat => 0x14,
        I8x16ExtractLaneS { .. } => 0x15,
        I8x16ExtractLaneU { .. } => 0x16,
        I8x16ReplaceLane { .. } => 0x17,
        I16x8ExtractLaneS { .. } => 0x18,
        I16x8ExtractLaneU { .. } => 0x19,
        I16x8ReplaceLane { .. } => 0x1a,
        I32x4ExtractLane { .. } => 0x1b,
        I32x4ReplaceLane { .. } => 0x1c,
        I64x2ExtractLane { .. } => 0x1d,
        I64x2ReplaceLane { .. } => 0x1e,
        F32x4ExtractLane { .. } => 0x1f,
        F32x4ReplaceLane { .. } => 0x20,
        F64x2ExtractLane { .. } => 0x21,
        F64x2ReplaceLane { .. } => 0x22,
        I8x16Eq => 0x23, I8x16Ne => 0x24, I8x16LtS => 0x25, I8x16LtU => 0x26,
        I8x16GtS => 0x27, I8x16GtU => 0x28, I8x16LeS => 0x29, I8x16LeU => 0x2a,
        I8x16GeS => 0x2b, I8x16GeU => 0x2c,
        I16x8Eq => 0x2d, I16x8Ne => 0x2e, I16x8LtS => 0x2f, I16x8LtU => 0x30,
        I16x8GtS => 0x31, I16x8GtU => 0x32, I16x8LeS => 0x33, I16x8LeU => 0x34,
        I16x8GeS => 0x35, I16x8GeU => 0x36,
        I32x4Eq => 0x37, I32x4Ne => 0x38, I32x4LtS => 0x39, I32x4LtU => 0x3a,
        I32x4GtS => 0x3b, I32x4GtU => 0x3c, I32x4LeS => 0x3d, I32x4LeU => 0x3e,
        I32x4GeS => 0x3f, I32x4GeU => 0x40,
        F32x4Eq => 0x41, F32x4Ne => 0x42, F32x4Lt => 0x43, F32x4Gt => 0x44, F32x4Le => 0x45, F32x4Ge => 0x46,
        F64x2Eq => 0x47, F64x2Ne => 0x48, F64x2Lt => 0x49, F64x2Gt => 0x4a, F64x2Le => 0x4b, F64x2Ge => 0x4c,
        V128Not => 0x4d, V128And => 0x4e, V128AndNot => 0x4f, V128Or => 0x50, V128Xor => 0x51,
        V128Bitselect => 0x52, V128AnyTrue => 0x53,
        V128Load8Lane { .. } => 0x54, V128Load16Lane { .. } => 0x55, V128Load32Lane { .. } => 0x56, V128Load64Lane { .. } => 0x57,
        V128Store8Lane { .. } => 0x58, V128Store16Lane { .. } => 0x59, V128Store32Lane { .. } => 0x5a, V128Store64Lane { .. } => 0x5b,
        V128Load32Zero { .. } => 0x5c, V128Load64Zero { .. } => 0x5d,
        F32x4DemoteF64x2Zero => 0x5e, F64x2PromoteLowF32x4 => 0x5f,
        I8x16Abs => 0x60, I8x16Neg => 0x61, I8x16Popcnt => 0x62, I8x16AllTrue => 0x63, I8x16Bitmask => 0x64,
        I8x16NarrowI16x8S => 0x65, I8x16NarrowI16x8U => 0x66,
        F32x4Ceil => 0x67, F32x4Floor => 0x68, F32x4Trunc => 0x69, F32x4Nearest => 0x6a,
        I8x16Shl => 0x6b, I8x16ShrS => 0x6c, I8x16ShrU => 0x6d,
        I8x16Add => 0x6e, I8x16AddSatS => 0x6f, I8x16AddSatU => 0x70, I8x16Sub => 0x71, I8x16SubSatS => 0x72, I8x16SubSatU => 0x73,
        F64x2Ceil => 0x74, F64x2Floor => 0x75,
        I8x16MinS => 0x76, I8x16MinU => 0x77, I8x16MaxS => 0x78, I8x16MaxU => 0x79,
        F64x2Trunc => 0x7a, I8x16AvgrU => 0x7b,
        I16x8ExtAddPairwiseI8x16S => 0x7c, I16x8ExtAddPairwiseI8x16U => 0x7d,
        I32x4ExtAddPairwiseI16x8S => 0x7e, I32x4ExtAddPairwiseI16x8U => 0x7f,
        I16x8Abs => 0x80, I16x8Neg => 0x81, I16x8Q15MulrSatS => 0x82, I16x8AllTrue => 0x83, I16x8Bitmask => 0x84,
        I16x8NarrowI32x4S => 0x85, I16x8NarrowI32x4U => 0x86,
        I16x8ExtendLowI8x16S => 0x87, I16x8ExtendHighI8x16S => 0x88, I16x8ExtendLowI8x16U => 0x89, I16x8ExtendHighI8x16U => 0x8a,
        I16x8Shl => 0x8b, I16x8ShrS => 0x8c, I16x8ShrU => 0x8d,
        I16x8Add => 0x8e, I16x8AddSatS => 0x8f, I16x8AddSatU => 0x90, I16x8Sub => 0x91, I16x8SubSatS => 0x92, I16x8SubSatU => 0x93,
        F64x2Nearest => 0x94, I16x8Mul => 0x95,
        I16x8MinS => 0x96, I16x8MinU => 0x97, I16x8MaxS => 0x98, I16x8MaxU => 0x99, I16x8AvgrU => 0x9b,
        I16x8ExtMulLowI8x16S => 0x9c, I16x8ExtMulHighI8x16S => 0x9d, I16x8ExtMulLowI8x16U => 0x9e, I16x8ExtMulHighI8x16U => 0x9f,
        I32x4Abs => 0xa0, I32x4Neg => 0xa1, I32x4AllTrue => 0xa3, I32x4Bitmask => 0xa4,
        I32x4ExtendLowI16x8S => 0xa7, I32x4ExtendHighI16x8S => 0xa8, I32x4ExtendLowI16x8U => 0xa9, I32x4ExtendHighI16x8U => 0xaa,
        I32x4Shl => 0xab, I32x4ShrS => 0xac, I32x4ShrU => 0xad,
        I32x4Add => 0xae, I32x4Sub => 0xb1, I32x4Mul => 0xb5,
        I32x4MinS => 0xb6, I32x4MinU => 0xb7, I32x4MaxS => 0xb8, I32x4MaxU => 0xb9, I32x4DotI16x8S => 0xba,
        I32x4ExtMulLowI16x8S => 0xbc, I32x4ExtMulHighI16x8S => 0xbd, I32x4ExtMulLowI16x8U => 0xbe, I32x4ExtMulHighI16x8U => 0xbf,
        I64x2Abs => 0xc0, I64x2Neg => 0xc1, I64x2AllTrue => 0xc3, I64x2Bitmask => 0xc4,
        I64x2ExtendLowI32x4S => 0xc7, I64x2ExtendHighI32x4S => 0xc8, I64x2ExtendLowI32x4U => 0xc9, I64x2ExtendHighI32x4U => 0xca,
        I64x2Shl => 0xcb, I64x2ShrS => 0xcc, I64x2ShrU => 0xcd,
        I64x2Add => 0xce, I64x2Sub => 0xd1, I64x2Mul => 0xd5,
        I64x2Eq => 0xd6, I64x2Ne => 0xd7, I64x2LtS => 0xd8, I64x2GtS => 0xd9, I64x2LeS => 0xda, I64x2GeS => 0xdb,
        I64x2ExtMulLowI32x4S => 0xdc, I64x2ExtMulHighI32x4S => 0xdd, I64x2ExtMulLowI32x4U => 0xde, I64x2ExtMulHighI32x4U => 0xdf,
        F32x4Abs => 0xe0, F32x4Neg => 0xe1, F32x4Sqrt => 0xe3,
        F32x4Add => 0xe4, F32x4Sub => 0xe5, F32x4Mul => 0xe6, F32x4Div => 0xe7,
        F32x4Min => 0xe8, F32x4Max => 0xe9, F32x4PMin => 0xea, F32x4PMax => 0xeb,
        F64x2Abs => 0xec, F64x2Neg => 0xed, F64x2Sqrt => 0xef,
        F64x2Add => 0xf0, F64x2Sub => 0xf1, F64x2Mul => 0xf2, F64x2Div => 0xf3,
        F64x2Min => 0xf4, F64x2Max => 0xf5, F64x2PMin => 0xf6, F64x2PMax => 0xf7,
        I32x4TruncSatF32x4S => 0xf8, I32x4TruncSatF32x4U => 0xf9,
        F32x4ConvertI32x4S => 0xfa, F32x4ConvertI32x4U => 0xfb,
        I32x4TruncSatF64x2SZero => 0xfc, I32x4TruncSatF64x2UZero => 0xfd,
        F64x2ConvertLowI32x4S => 0xfe, F64x2ConvertLowI32x4U => 0xff,
        _ => return None,
    })
}

fn compile_function(
    body: wasmparser::FunctionBody<'_>,
    type_idx: u32,
    types: &[FuncSig],
    func_type_indices: &[u32],
    asks: Asks,
    stats: &mut CompileStats,
) -> Result<CompiledFunc, Stop> {
    let sig = &types[type_idx as usize];
    let param_count = sig.params.len() as u32;
    let result_count = sig.results.len() as u32;
    let mut local_weight: u64 = sig.params.iter().map(|t| t.depth_weight()).sum();
    let mut local_types = Vec::new();
    let locals_reader = body.get_locals_reader().map_err(|e| Stop::Fault(format!("LOCALS: {e}")))?;
    for entry in locals_reader {
        let (count, ty) = entry.map_err(|e| Stop::Fault(format!("LOCAL: {e}")))?;
        let vt = map_val_type(ty)?;
        local_weight += u64::from(count) * vt.depth_weight();
        for _ in 0..count {
            local_types.push(vt);
        }
    }
    let num_locals = param_count + local_types.len() as u32;
    let depth_weight = frame_weight(local_weight);

    let mut fc = FuncCompiler {
        types,
        func_type_indices,
        num_locals,
        depth_weight,
        result_count,
        stack_height: 0,
        max_frame_slots: num_locals + result_count,
        ops: Vec::new(),
        br_tables: Vec::new(),
        places: Vec::new(),
        asks: Vec::new(),
        ctrl: vec![CtrlFrame {
            kind: CtrlKind::Function,
            param_count: 0,
            result_count,
            entry_height: 0,
            loop_label: None,
            end_patches: Vec::new(),
            if_false_patch: None,
            unreachable: false,
            outer_unreachable: false,
        }],
        stretch_charge_idx: 0,
        stretch_cost: 0,
        stretch_overrun: -1,
        piece_charge_idx: 0,
        piece_cost: 0,
        stats,
    };

    fc.ops.push(Op::EnterDepth(depth_weight));
    if asks.entry {
        fc.asks.push(fc.ops.len() as u32);
    }
    fc.start_stretch();

    let mut ops_reader = body.get_operators_reader().map_err(|e| Stop::Fault(format!("OPS: {e}")))?;
    while !ops_reader.eof() {
        let at = ops_reader.original_position() as u32;
        let op = ops_reader.read().map_err(|e| Stop::Fault(format!("OP: {e}")))?;
        let simd_sub = simd_sub_opcode(&op);
        let op_weight = simd_sub.map_or(i64::from(!matches!(op, Operator::Nop | Operator::Block { .. } | Operator::Else | Operator::End)), simd_fuel_weight);
        fc.piece_cost += op_weight;

        // Control structure opcodes must always update control nesting and fuel stretches,
        // even inside unreachable code, to match `meter.rs` syntactically.
        match &op {
            Operator::Block { blockty } => {
                let (p, r) = fc.block_arity(*blockty);
                let unreach = fc.is_unreachable();
                let entry_height = if unreach { 0 } else { fc.stack_height - p };
                fc.ctrl.push(CtrlFrame {
                    kind: CtrlKind::Block,
                    param_count: p,
                    result_count: r,
                    entry_height,
                    loop_label: None,
                    end_patches: Vec::new(),
                    if_false_patch: None,
                    unreachable: unreach,
                    outer_unreachable: unreach,
                });
                continue;
            }
            Operator::Loop { blockty } => {
                let (p, r) = fc.block_arity(*blockty);
                let unreach = fc.is_unreachable();
                let entry_height = if unreach { 0 } else { fc.stack_height - p };
                fc.close_stretch();
                let loop_label = fc.ops.len() as u32;
                if !unreach {
                    fc.places.push((loop_label, at));
                }
                if asks.loops {
                    fc.asks.push(loop_label);
                }
                fc.start_stretch();
                fc.ctrl.push(CtrlFrame {
                    kind: CtrlKind::Loop,
                    param_count: p,
                    result_count: r,
                    entry_height,
                    loop_label: Some(loop_label),
                    end_patches: Vec::new(),
                    if_false_patch: None,
                    unreachable: unreach,
                    outer_unreachable: unreach,
                });
                continue;
            }
            Operator::If { blockty } => {
                let (p, r) = fc.block_arity(*blockty);
                let unreach = fc.is_unreachable();
                let (entry_height, if_false_patch) = if unreach {
                    (0, None)
                } else {
                    let cond = fc.pop();
                    let eh = fc.stack_height - p;
                    let patch_idx = fc.ops.len();
                    fc.ops.push(Op::BrIfNot { cond, target: 0 });
                    (eh, Some(patch_idx))
                };
                fc.ctrl.push(CtrlFrame {
                    kind: CtrlKind::If,
                    param_count: p,
                    result_count: r,
                    entry_height,
                    loop_label: None,
                    end_patches: Vec::new(),
                    if_false_patch,
                    unreachable: unreach,
                    outer_unreachable: unreach,
                });
                fc.close_piece();
                fc.start_piece();
                continue;
            }
            Operator::Else => {
                fc.close_stretch();
                let frame = fc.ctrl.last_mut().expect("else inside if");
                if !frame.unreachable {
                    let br_idx = fc.ops.len();
                    fc.ops.push(Op::Br(0));
                    frame.end_patches.push(Patch::OpTarget(br_idx));
                }
                let else_label = fc.ops.len() as u32;
                if let Some(patch_idx) = frame.if_false_patch.take() {
                    if let Op::BrIfNot { target, .. } = &mut fc.ops[patch_idx] {
                        *target = else_label;
                    }
                }
                if !frame.outer_unreachable {
                    frame.unreachable = false;
                    fc.stack_height = frame.entry_height + frame.param_count;
                }
                fc.start_stretch();
                continue;
            }
            Operator::End => {
                fc.close_stretch();
                let frame = fc.ctrl.pop().expect("balanced end");
                let end_label = fc.ops.len() as u32;
                if let Some(patch_idx) = frame.if_false_patch {
                    if let Op::BrIfNot { target, .. } = &mut fc.ops[patch_idx] {
                        *target = end_label;
                    }
                }
                fc.patch_all(frame.end_patches, end_label);
                if fc.ctrl.is_empty() {
                    // Final function end: exit depth and return results at `num_locals..`.
                    fc.ops.push(Op::ExitDepth(fc.depth_weight));
                    fc.ops.push(Op::Return { src_base: fc.num_locals, count: fc.result_count });
                    break;
                } else {
                    if !frame.outer_unreachable {
                        fc.stack_height = frame.entry_height + frame.result_count;
                    }
                    fc.start_stretch();
                }
                continue;
            }
            _ => {}
        }

        if fc.is_unreachable() {
            if matches!(op, Operator::BrIf { .. }) {
                fc.close_piece();
                fc.start_piece();
            }
            continue;
        }

        // Every call is one op
        if matches!(op, Operator::Call { .. } | Operator::CallIndirect { .. }) {
            fc.places.push((fc.ops.len() as u32, at));
        }

        // Emit IR for reachable operators.
        use Operator::*;
        match op {
            Unreachable => {
                fc.ops.push(Op::Trap(TrapKind::Unreachable));
                fc.ctrl.last_mut().unwrap().unreachable = true;
            }
            Nop => {}
            Br { relative_depth } => fc.emit_br_unconditional(relative_depth),
            BrIf { relative_depth } => {
                fc.emit_br_if(relative_depth);
                fc.close_piece();
                fc.start_piece();
            }
            BrTable { targets } => fc.emit_br_table(targets)?,
            Return => {
                let count = fc.result_count;
                let src_base = fc.num_locals + fc.stack_height - count;
                fc.ops.push(Op::ExitDepth(fc.depth_weight));
                fc.ops.push(Op::Return { src_base, count });
                fc.ctrl.last_mut().unwrap().unreachable = true;
            }
            Call { function_index } => {
                let sig = &fc.types[fc.func_type_indices[function_index as usize] as usize];
                let (argc, retc) = (sig.params.len() as u32, sig.results.len() as u32);
                fc.stack_height -= argc;
                let base = fc.num_locals + fc.stack_height;
                fc.stack_height += retc;
                if base + retc > fc.max_frame_slots {
                    fc.max_frame_slots = base + retc;
                }
                fc.ops.push(Op::CallDirect { func: function_index, arg_base: base, argc, ret_base: base, retc });
            }
            CallIndirect { type_index, table_index, .. } => {
                let idx = fc.pop();
                let sig = &fc.types[type_index as usize];
                let (argc, retc) = (sig.params.len() as u32, sig.results.len() as u32);
                fc.stack_height -= argc;
                let base = fc.num_locals + fc.stack_height;
                fc.stack_height += retc;
                if base + retc > fc.max_frame_slots {
                    fc.max_frame_slots = base + retc;
                }
                fc.ops.push(Op::CallIndirect {
                    type_idx: type_index,
                    table: table_index,
                    idx,
                    arg_base: base,
                    argc,
                    ret_base: base,
                    retc,
                });
            }
            Drop => {
                fc.pop();
            }
            Select | TypedSelect { .. } => {
                let cond = fc.pop();
                let b = fc.pop();
                let a = fc.pop();
                let dst = fc.push();
                fc.ops.push(Op::Select { dst, a, b, cond });
            }
            LocalGet { local_index } => {
                let dst = fc.push();
                fc.ops.push(Op::Copy(dst, local_index));
            }
            LocalSet { local_index } => {
                let src = fc.pop();
                fc.ops.push(Op::Copy(local_index, src));
            }
            LocalTee { local_index } => {
                let src = fc.peek();
                fc.ops.push(Op::Copy(local_index, src));
            }
            GlobalGet { global_index } => {
                let dst = fc.push();
                fc.ops.push(Op::GlobalGet { dst, idx: global_index });
            }
            GlobalSet { global_index } => {
                let src = fc.pop();
                fc.ops.push(Op::GlobalSet { idx: global_index, src });
            }
            TableGet { table } => {
                let idx = fc.pop();
                let dst = fc.push();
                fc.ops.push(Op::TableGet { dst, table, idx });
            }
            TableSet { table } => {
                let val = fc.pop();
                let idx = fc.pop();
                fc.ops.push(Op::TableSet { table, idx, val });
            }
            RefNull { hty } => {
                let vt = match hty {
                    wasmparser::HeapType::Abstract { ty: wasmparser::AbstractHeapType::Func, .. } => ValType::FuncRef,
                    _ => ValType::ExternRef,
                };
                let dst = fc.push();
                fc.ops.push(Op::ConstRef(dst, vt, None));
            }
            RefIsNull => {
                let src = fc.pop();
                let dst = fc.push();
                fc.ops.push(Op::RefIsNull { dst, src });
            }
            RefFunc { function_index } => {
                let dst = fc.push();
                fc.ops.push(Op::ConstRef(dst, ValType::FuncRef, Some(function_index)));
            }

            // --- Memory ---
            I32Load { memarg } => fc.emit_load(LoadKind::I32, memarg.offset),
            I64Load { memarg } => fc.emit_load(LoadKind::I64, memarg.offset),
            F32Load { memarg } => fc.emit_load(LoadKind::F32, memarg.offset),
            F64Load { memarg } => fc.emit_load(LoadKind::F64, memarg.offset),
            I32Load8S { memarg } => fc.emit_load(LoadKind::I32Load8S, memarg.offset),
            I32Load8U { memarg } => fc.emit_load(LoadKind::I32Load8U, memarg.offset),
            I32Load16S { memarg } => fc.emit_load(LoadKind::I32Load16S, memarg.offset),
            I32Load16U { memarg } => fc.emit_load(LoadKind::I32Load16U, memarg.offset),
            I64Load8S { memarg } => fc.emit_load(LoadKind::I64Load8S, memarg.offset),
            I64Load8U { memarg } => fc.emit_load(LoadKind::I64Load8U, memarg.offset),
            I64Load16S { memarg } => fc.emit_load(LoadKind::I64Load16S, memarg.offset),
            I64Load16U { memarg } => fc.emit_load(LoadKind::I64Load16U, memarg.offset),
            I64Load32S { memarg } => fc.emit_load(LoadKind::I64Load32S, memarg.offset),
            I64Load32U { memarg } => fc.emit_load(LoadKind::I64Load32U, memarg.offset),
            I32Store { memarg } => fc.emit_store(StoreKind::I32, memarg.offset),
            I64Store { memarg } => fc.emit_store(StoreKind::I64, memarg.offset),
            F32Store { memarg } => fc.emit_store(StoreKind::F32, memarg.offset),
            F64Store { memarg } => fc.emit_store(StoreKind::F64, memarg.offset),
            I32Store8 { memarg } => fc.emit_store(StoreKind::I32Store8, memarg.offset),
            I32Store16 { memarg } => fc.emit_store(StoreKind::I32Store16, memarg.offset),
            I64Store8 { memarg } => fc.emit_store(StoreKind::I64Store8, memarg.offset),
            I64Store16 { memarg } => fc.emit_store(StoreKind::I64Store16, memarg.offset),
            I64Store32 { memarg } => fc.emit_store(StoreKind::I64Store32, memarg.offset),
            MemorySize { .. } => {
                let dst = fc.push();
                fc.ops.push(Op::MemorySize(dst));
            }
            MemoryGrow { .. } => {
                let delta = fc.pop();
                let dst = fc.push();
                fc.ops.push(Op::MemoryGrow { dst, delta });
            }
            MemoryCopy { .. } => {
                let len = fc.pop();
                let src = fc.pop();
                let dst = fc.pop();
                fc.ops.push(Op::ChargeFuelBulk(len));
                fc.ops.push(Op::MemoryCopy { dst, src, len });
            }
            MemoryFill { .. } => {
                let len = fc.pop();
                let val = fc.pop();
                let dst = fc.pop();
                fc.ops.push(Op::ChargeFuelBulk(len));
                fc.ops.push(Op::MemoryFill { dst, val, len });
            }
            MemoryInit { data_index, .. } => {
                let len = fc.pop();
                let src = fc.pop();
                let dst = fc.pop();
                fc.ops.push(Op::ChargeFuelBulk(len));
                fc.ops.push(Op::MemoryInit { seg: data_index, dst, src, len });
            }
            DataDrop { data_index } => {
                fc.ops.push(Op::DataDrop(data_index));
            }

            // --- Constants ---
            I32Const { value } => {
                let dst = fc.push();
                fc.ops.push(Op::ConstI32(dst, value));
            }
            I64Const { value } => {
                let dst = fc.push();
                fc.ops.push(Op::ConstI64(dst, value));
            }
            F32Const { value } => {
                let dst = fc.push();
                fc.ops.push(Op::ConstF32(dst, value.bits()));
            }
            F64Const { value } => {
                let dst = fc.push();
                fc.ops.push(Op::ConstF64(dst, value.bits()));
            }

            // --- i32 ops ---
            I32Eqz => fc.emit_i32_un(I32UnOp::Eqz),
            I32Clz => fc.emit_i32_un(I32UnOp::Clz),
            I32Ctz => fc.emit_i32_un(I32UnOp::Ctz),
            I32Popcnt => fc.emit_i32_un(I32UnOp::Popcnt),
            I32Extend8S => fc.emit_i32_un(I32UnOp::Extend8S),
            I32Extend16S => fc.emit_i32_un(I32UnOp::Extend16S),
            I32Eq => fc.emit_i32_bin(I32BinOp::Eq),
            I32Ne => fc.emit_i32_bin(I32BinOp::Ne),
            I32LtS => fc.emit_i32_bin(I32BinOp::LtS),
            I32LtU => fc.emit_i32_bin(I32BinOp::LtU),
            I32GtS => fc.emit_i32_bin(I32BinOp::GtS),
            I32GtU => fc.emit_i32_bin(I32BinOp::GtU),
            I32LeS => fc.emit_i32_bin(I32BinOp::LeS),
            I32LeU => fc.emit_i32_bin(I32BinOp::LeU),
            I32GeS => fc.emit_i32_bin(I32BinOp::GeS),
            I32GeU => fc.emit_i32_bin(I32BinOp::GeU),
            I32Add => fc.emit_i32_bin(I32BinOp::Add),
            I32Sub => fc.emit_i32_bin(I32BinOp::Sub),
            I32Mul => fc.emit_i32_bin(I32BinOp::Mul),
            I32DivS => fc.emit_i32_bin(I32BinOp::DivS),
            I32DivU => fc.emit_i32_bin(I32BinOp::DivU),
            I32RemS => fc.emit_i32_bin(I32BinOp::RemS),
            I32RemU => fc.emit_i32_bin(I32BinOp::RemU),
            I32And => fc.emit_i32_bin(I32BinOp::And),
            I32Or => fc.emit_i32_bin(I32BinOp::Or),
            I32Xor => fc.emit_i32_bin(I32BinOp::Xor),
            I32Shl => fc.emit_i32_bin(I32BinOp::Shl),
            I32ShrS => fc.emit_i32_bin(I32BinOp::ShrS),
            I32ShrU => fc.emit_i32_bin(I32BinOp::ShrU),
            I32Rotl => fc.emit_i32_bin(I32BinOp::Rotl),
            I32Rotr => fc.emit_i32_bin(I32BinOp::Rotr),

            // --- i64 ops ---
            I64Eqz => fc.emit_i64_un(I64UnOp::Eqz),
            I64Clz => fc.emit_i64_un(I64UnOp::Clz),
            I64Ctz => fc.emit_i64_un(I64UnOp::Ctz),
            I64Popcnt => fc.emit_i64_un(I64UnOp::Popcnt),
            I64Extend8S => fc.emit_i64_un(I64UnOp::Extend8S),
            I64Extend16S => fc.emit_i64_un(I64UnOp::Extend16S),
            I64Extend32S => fc.emit_i64_un(I64UnOp::Extend32S),
            I64Eq => fc.emit_i64_bin(I64BinOp::Eq),
            I64Ne => fc.emit_i64_bin(I64BinOp::Ne),
            I64LtS => fc.emit_i64_bin(I64BinOp::LtS),
            I64LtU => fc.emit_i64_bin(I64BinOp::LtU),
            I64GtS => fc.emit_i64_bin(I64BinOp::GtS),
            I64GtU => fc.emit_i64_bin(I64BinOp::GtU),
            I64LeS => fc.emit_i64_bin(I64BinOp::LeS),
            I64LeU => fc.emit_i64_bin(I64BinOp::LeU),
            I64GeS => fc.emit_i64_bin(I64BinOp::GeS),
            I64GeU => fc.emit_i64_bin(I64BinOp::GeU),
            I64Add => fc.emit_i64_bin(I64BinOp::Add),
            I64Sub => fc.emit_i64_bin(I64BinOp::Sub),
            I64Mul => fc.emit_i64_bin(I64BinOp::Mul),
            I64DivS => fc.emit_i64_bin(I64BinOp::DivS),
            I64DivU => fc.emit_i64_bin(I64BinOp::DivU),
            I64RemS => fc.emit_i64_bin(I64BinOp::RemS),
            I64RemU => fc.emit_i64_bin(I64BinOp::RemU),
            I64And => fc.emit_i64_bin(I64BinOp::And),
            I64Or => fc.emit_i64_bin(I64BinOp::Or),
            I64Xor => fc.emit_i64_bin(I64BinOp::Xor),
            I64Shl => fc.emit_i64_bin(I64BinOp::Shl),
            I64ShrS => fc.emit_i64_bin(I64BinOp::ShrS),
            I64ShrU => fc.emit_i64_bin(I64BinOp::ShrU),
            I64Rotl => fc.emit_i64_bin(I64BinOp::Rotl),
            I64Rotr => fc.emit_i64_bin(I64BinOp::Rotr),

            // --- Float ops ---
            F32Abs => fc.emit_float_un(FloatUnOp::F32Abs),
            F32Neg => fc.emit_float_un(FloatUnOp::F32Neg),
            F32Ceil => fc.emit_float_un(FloatUnOp::F32Ceil),
            F32Floor => fc.emit_float_un(FloatUnOp::F32Floor),
            F32Trunc => fc.emit_float_un(FloatUnOp::F32Trunc),
            F32Nearest => fc.emit_float_un(FloatUnOp::F32Nearest),
            F32Sqrt => fc.emit_float_un(FloatUnOp::F32Sqrt),
            F32Eq => fc.emit_float_bin(FloatBinOp::F32Eq),
            F32Ne => fc.emit_float_bin(FloatBinOp::F32Ne),
            F32Lt => fc.emit_float_bin(FloatBinOp::F32Lt),
            F32Gt => fc.emit_float_bin(FloatBinOp::F32Gt),
            F32Le => fc.emit_float_bin(FloatBinOp::F32Le),
            F32Ge => fc.emit_float_bin(FloatBinOp::F32Ge),
            F32Add => fc.emit_float_bin(FloatBinOp::F32Add),
            F32Sub => fc.emit_float_bin(FloatBinOp::F32Sub),
            F32Mul => fc.emit_float_bin(FloatBinOp::F32Mul),
            F32Div => fc.emit_float_bin(FloatBinOp::F32Div),
            F32Min => fc.emit_float_bin(FloatBinOp::F32Min),
            F32Max => fc.emit_float_bin(FloatBinOp::F32Max),
            F32Copysign => fc.emit_float_bin(FloatBinOp::F32Copysign),

            F64Abs => fc.emit_float_un(FloatUnOp::F64Abs),
            F64Neg => fc.emit_float_un(FloatUnOp::F64Neg),
            F64Ceil => fc.emit_float_un(FloatUnOp::F64Ceil),
            F64Floor => fc.emit_float_un(FloatUnOp::F64Floor),
            F64Trunc => fc.emit_float_un(FloatUnOp::F64Trunc),
            F64Nearest => fc.emit_float_un(FloatUnOp::F64Nearest),
            F64Sqrt => fc.emit_float_un(FloatUnOp::F64Sqrt),
            F64Eq => fc.emit_float_bin(FloatBinOp::F64Eq),
            F64Ne => fc.emit_float_bin(FloatBinOp::F64Ne),
            F64Lt => fc.emit_float_bin(FloatBinOp::F64Lt),
            F64Gt => fc.emit_float_bin(FloatBinOp::F64Gt),
            F64Le => fc.emit_float_bin(FloatBinOp::F64Le),
            F64Ge => fc.emit_float_bin(FloatBinOp::F64Ge),
            F64Add => fc.emit_float_bin(FloatBinOp::F64Add),
            F64Sub => fc.emit_float_bin(FloatBinOp::F64Sub),
            F64Mul => fc.emit_float_bin(FloatBinOp::F64Mul),
            F64Div => fc.emit_float_bin(FloatBinOp::F64Div),
            F64Min => fc.emit_float_bin(FloatBinOp::F64Min),
            F64Max => fc.emit_float_bin(FloatBinOp::F64Max),
            F64Copysign => fc.emit_float_bin(FloatBinOp::F64Copysign),

            // --- Conversions ---
            I32WrapI64 => fc.emit_conv(ConvOp::I32WrapI64),
            I32TruncF32S => fc.emit_conv(ConvOp::I32TruncF32S),
            I32TruncF32U => fc.emit_conv(ConvOp::I32TruncF32U),
            I32TruncF64S => fc.emit_conv(ConvOp::I32TruncF64S),
            I32TruncF64U => fc.emit_conv(ConvOp::I32TruncF64U),
            I64ExtendI32S => fc.emit_conv(ConvOp::I64ExtendI32S),
            I64ExtendI32U => fc.emit_conv(ConvOp::I64ExtendI32U),
            I64TruncF32S => fc.emit_conv(ConvOp::I64TruncF32S),
            I64TruncF32U => fc.emit_conv(ConvOp::I64TruncF32U),
            I64TruncF64S => fc.emit_conv(ConvOp::I64TruncF64S),
            I64TruncF64U => fc.emit_conv(ConvOp::I64TruncF64U),
            F32ConvertI32S => fc.emit_conv(ConvOp::F32ConvertI32S),
            F32ConvertI32U => fc.emit_conv(ConvOp::F32ConvertI32U),
            F32ConvertI64S => fc.emit_conv(ConvOp::F32ConvertI64S),
            F32ConvertI64U => fc.emit_conv(ConvOp::F32ConvertI64U),
            F32DemoteF64 => fc.emit_conv(ConvOp::F32DemoteF64),
            F64ConvertI32S => fc.emit_conv(ConvOp::F64ConvertI32S),
            F64ConvertI32U => fc.emit_conv(ConvOp::F64ConvertI32U),
            F64ConvertI64S => fc.emit_conv(ConvOp::F64ConvertI64S),
            F64ConvertI64U => fc.emit_conv(ConvOp::F64ConvertI64U),
            F64PromoteF32 => fc.emit_conv(ConvOp::F64PromoteF32),
            I32ReinterpretF32 => fc.emit_conv(ConvOp::I32ReinterpretF32),
            I64ReinterpretF64 => fc.emit_conv(ConvOp::I64ReinterpretF64),
            F32ReinterpretI32 => fc.emit_conv(ConvOp::F32ReinterpretI32),
            F64ReinterpretI64 => fc.emit_conv(ConvOp::F64ReinterpretI64),
            I32TruncSatF32S => fc.emit_conv(ConvOp::I32TruncSatF32S),
            I32TruncSatF32U => fc.emit_conv(ConvOp::I32TruncSatF32U),
            I32TruncSatF64S => fc.emit_conv(ConvOp::I32TruncSatF64S),
            I32TruncSatF64U => fc.emit_conv(ConvOp::I32TruncSatF64U),
            I64TruncSatF32S => fc.emit_conv(ConvOp::I64TruncSatF32S),
            I64TruncSatF32U => fc.emit_conv(ConvOp::I64TruncSatF32U),
            I64TruncSatF64S => fc.emit_conv(ConvOp::I64TruncSatF64S),
            I64TruncSatF64U => fc.emit_conv(ConvOp::I64TruncSatF64U),

            // --- Fixed-width 128-bit SIMD (0xfd 0x00..=0xff) ---
            V128Load { memarg }
            | V128Load8x8S { memarg }
            | V128Load8x8U { memarg }
            | V128Load16x4S { memarg }
            | V128Load16x4U { memarg }
            | V128Load32x2S { memarg }
            | V128Load32x2U { memarg }
            | V128Load8Splat { memarg }
            | V128Load16Splat { memarg }
            | V128Load32Splat { memarg }
            | V128Load64Splat { memarg }
            | V128Load32Zero { memarg }
            | V128Load64Zero { memarg } => fc.emit_simd_load(simd_sub.unwrap(), memarg.offset),

            V128Store { memarg } => {
                fc.stats.simd_ops += 1;
                let val = fc.pop();
                let addr = fc.pop();
                fc.ops.push(Op::SimdStore { addr, val, offset: memarg.offset });
            }
            V128Load8Lane { memarg, lane }
            | V128Load16Lane { memarg, lane }
            | V128Load32Lane { memarg, lane }
            | V128Load64Lane { memarg, lane } => fc.emit_simd_load_lane(simd_sub.unwrap(), lane, memarg.offset),

            V128Store8Lane { memarg, lane }
            | V128Store16Lane { memarg, lane }
            | V128Store32Lane { memarg, lane }
            | V128Store64Lane { memarg, lane } => fc.emit_simd_store_lane(simd_sub.unwrap(), lane, memarg.offset),

            V128Const { value } => {
                fc.stats.simd_ops += 1;
                let dst = fc.push();
                fc.ops.push(Op::ConstV128(dst, *value.bytes()));
            }
            I8x16Shuffle { lanes } => {
                fc.stats.simd_ops += 1;
                let b = fc.pop();
                let a = fc.pop();
                let dst = fc.push();
                fc.ops.push(Op::SimdShuffle { dst, a, b, lanes });
            }
            I8x16Splat | I16x8Splat | I32x4Splat | I64x2Splat | F32x4Splat | F64x2Splat => {
                fc.emit_simd_splat(simd_sub.unwrap());
            }
            I8x16ExtractLaneS { lane }
            | I8x16ExtractLaneU { lane }
            | I16x8ExtractLaneS { lane }
            | I16x8ExtractLaneU { lane }
            | I32x4ExtractLane { lane }
            | I64x2ExtractLane { lane }
            | F32x4ExtractLane { lane }
            | F64x2ExtractLane { lane } => fc.emit_simd_extract(simd_sub.unwrap(), lane),

            I8x16ReplaceLane { lane }
            | I16x8ReplaceLane { lane }
            | I32x4ReplaceLane { lane }
            | I64x2ReplaceLane { lane }
            | F32x4ReplaceLane { lane }
            | F64x2ReplaceLane { lane } => fc.emit_simd_replace(simd_sub.unwrap(), lane),

            V128Bitselect => {
                fc.stats.simd_ops += 1;
                let mask = fc.pop();
                let b = fc.pop();
                let a = fc.pop();
                let dst = fc.push();
                fc.ops.push(Op::SimdBitselect { dst, a, b, mask });
            }
            V128AnyTrue
            | I8x16AllTrue | I8x16Bitmask
            | I16x8AllTrue | I16x8Bitmask
            | I32x4AllTrue | I32x4Bitmask
            | I64x2AllTrue | I64x2Bitmask => fc.emit_simd_to_i32(simd_sub.unwrap()),

            I8x16Shl | I8x16ShrS | I8x16ShrU
            | I16x8Shl | I16x8ShrS | I16x8ShrU
            | I32x4Shl | I32x4ShrS | I32x4ShrU
            | I64x2Shl | I64x2ShrS | I64x2ShrU => fc.emit_simd_shift(simd_sub.unwrap()),

            // Unary v128 -> v128
            V128Not
            | F32x4DemoteF64x2Zero | F64x2PromoteLowF32x4
            | I8x16Abs | I8x16Neg | I8x16Popcnt
            | F32x4Ceil | F32x4Floor | F32x4Trunc | F32x4Nearest
            | F64x2Ceil | F64x2Floor | F64x2Trunc | F64x2Nearest
            | I16x8ExtAddPairwiseI8x16S | I16x8ExtAddPairwiseI8x16U
            | I32x4ExtAddPairwiseI16x8S | I32x4ExtAddPairwiseI16x8U
            | I16x8Abs | I16x8Neg
            | I16x8ExtendLowI8x16S | I16x8ExtendHighI8x16S | I16x8ExtendLowI8x16U | I16x8ExtendHighI8x16U
            | I32x4Abs | I32x4Neg
            | I32x4ExtendLowI16x8S | I32x4ExtendHighI16x8S | I32x4ExtendLowI16x8U | I32x4ExtendHighI16x8U
            | I64x2Abs | I64x2Neg
            | I64x2ExtendLowI32x4S | I64x2ExtendHighI32x4S | I64x2ExtendLowI32x4U | I64x2ExtendHighI32x4U
            | F32x4Abs | F32x4Neg | F32x4Sqrt
            | F64x2Abs | F64x2Neg | F64x2Sqrt
            | I32x4TruncSatF32x4S | I32x4TruncSatF32x4U
            | F32x4ConvertI32x4S | F32x4ConvertI32x4U
            | I32x4TruncSatF64x2SZero | I32x4TruncSatF64x2UZero
            | F64x2ConvertLowI32x4S | F64x2ConvertLowI32x4U => fc.emit_simd_un(simd_sub.unwrap()),

            // All remaining admitted SIMD ops are binary (v128, v128) -> v128.
            _ if simd_sub.is_some() => fc.emit_simd_bin(simd_sub.unwrap()),

            other => return Err(Stop::Fault(format!("COMPILER_UNSUPPORTED_OP: {other:?}"))),
        }
    }

    Ok(CompiledFunc {
        type_idx,
        param_count,
        result_count,
        local_types,
        frame_slots: fc.max_frame_slots,
        depth_weight,
        ops: fc.ops,
        br_tables: fc.br_tables,
        places: fc.places,
        asks: fc.asks,
    })
}
