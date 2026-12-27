//! Direct `#![no_std]` executor for compiled Register/Slot IR over `chronolog-wasi-proof-core`.
//!
//! Provides two entry points:
//! - [`run`]: Executes a compiled module against `chronolog_wasi_proof_core::host` (`posix/v1`)
//!   using only `core`'s existing public API (keeping `WASI_PROCESS_JET_SOURCES` unchanged).
//! - [`LiveInstance`] + [`HostDispatch`]: Exposes the explicit `sp_wasm` coroutine instance
//!   directly, supporting **O(1) suspend/resume** on blocking calls and **true O(state) `fork()`**
//!   via `LiveInstance::clone()` with zero replay of prior host calls.

use crate::abi::{CoroutineFrame, TargetArch, TrapKind};
use crate::frontend::compile_module;
use crate::ir::*;
use crate::{simd, softfloat};
use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
use chronolog_wasi_proof_core::host::{Instance, Process, Shared, Spawner, Stop, Turn, SIGCHLD, SIGXCPU};
use chronolog_wasi_proof_core::meter::WASM_MAX_CALL_DEPTH;
use chronolog_wasi_proof_core::schedule::{Pick, ProcessEnd, ProcessSchedule, Refused, PROCESS_TURN_FUEL};
use chronolog_wasi_proof_core::statement::{Invocation, ModuleIdentity};
use chronolog_wasi_proof_core::{classify, conclude, fit, setup, End};

const PAGE_SIZE: usize = 65_536;
const COPY_PAGE: usize = 4096;
const ERRNO_AGAIN: u32 = 6;
const ERRNO_NOMEM: u32 = 48;
const SIGKILL: i32 = 9;

/// Observable counters for differential and performance testing.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ExecCounters {
    pub host_calls: u64,
    pub forks: u64,
    pub yields: u64,
    pub ir_ops_executed: u64,
}

/// Host call dispatch abstraction used by [`LiveInstance::step`].
///
/// Decoupling host dispatch lets [`LiveInstance`] run identically over `chronolog-wasi-proof-core`
/// (`posix/v1`) and over lightweight cooperative-scheduler test harnesses for `fork()` / pipes.
pub trait HostDispatch {
    fn call(&mut self, inst: &mut dyn Instance, module: &str, field: &str, args: &[u64]) -> Result<u32, Stop>;
    /// The process has used its turn, at a place where it can stop. Whether it does.
    fn turn_over(&mut self, _inst: &mut dyn Instance) -> bool {
        false
    }
}

/// Complete mutable state of one live compiled Wasm instance.
///
/// Implementing `Clone` gives true O(state) `fork()`: cloning this struct duplicates linear
/// memory, globals, tables, and the explicit `sp_wasm` frame & slot stack without any replay.
#[derive(Clone)]
pub struct LiveInstance {
    module: Rc<CompiledModule>,
    memory: Vec<u8>,
    globals: Vec<Val>,
    tables: Vec<Vec<Option<u32>>>,
    dropped_data: Vec<bool>,
    /// Explicit `sp_wasm` slot stack (flat across all active call frames).
    slots: Vec<Val>,
    /// Explicit call frame stack (separate from Rust host stack).
    frames: Vec<CoroutineFrame>,
    fuel: i64,
    depth: i64,
    grow_refused: bool,
    pending_import: Option<PendingImport>,
    started: bool,
    /// It asks whether its turn is over once no more fuel than this is left.
    turn_end: i64,
}

#[derive(Clone)]
struct PendingImport {
    import_idx: usize,
    args: Vec<u64>,
    ret_slot: Option<usize>,
    /// `None` => call must be re-invoked (`Turn::Again`); `Some(v)` => resume with answer `v`.
    answer: Option<u32>,
}

impl Instance for LiveInstance {
    fn memory(&mut self) -> &mut [u8] {
        if self.module.header.has_memory_export { &mut self.memory } else { &mut [] }
    }
    fn fuel(&mut self) -> i64 {
        self.fuel
    }
    fn set_fuel(&mut self, value: i64) {
        self.fuel = value;
    }
    fn set_turn_end(&mut self, fuel: i64) {
        self.turn_end = fuel;
    }
    fn stays(&mut self) -> bool {
        self.module.header.whole
    }
}

fn eval_const(c: &ConstExpr, globals: &[Val]) -> Val {
    match c {
        ConstExpr::I32(v) => Val::I32(*v),
        ConstExpr::I64(v) => Val::I64(*v),
        ConstExpr::F32(b) => Val::F32(*b),
        ConstExpr::F64(b) => Val::F64(*b),
        ConstExpr::V128(b) => Val::V128(*b),
        ConstExpr::RefNull(ValType::ExternRef) => Val::ExternRef(None),
        ConstExpr::RefNull(_) => Val::FuncRef(None),
        ConstExpr::RefFunc(idx) => Val::FuncRef(Some(*idx)),
        ConstExpr::GlobalGet(idx) => globals[*idx as usize],
        ConstExpr::Plus(..) => unreachable!("only a library has an imported global"),
    }
}

impl LiveInstance {
    /// It stops where its turn is over (`Instance::set_turn_end`). A job refuses a long turn of one that doesn't.
    const CUTS: bool = true;

    pub fn instantiate(module: Rc<CompiledModule>) -> Result<Self, Stop> {
        if !module.header.segments_fit {
            return Err(Stop::Trapped);
        }
        let mut globals = Vec::with_capacity(module.globals.len());
        for g in &module.globals {
            globals.push(eval_const(&g.init, &globals));
        }
        let mut tables: Vec<Vec<Option<u32>>> = module
            .tables
            .iter()
            .map(|t| vec![None; t.initial as usize])
            .collect();
        for elem in &module.elements {
            if let (Some(ti), Some(off_expr)) = (elem.table_idx, &elem.offset) {
                let off = eval_const(off_expr, &globals).as_u32() as usize;
                let table = &mut tables[ti as usize];
                if off.checked_add(elem.items.len()).is_none_or(|end| end > table.len()) {
                    return Err(Stop::Trapped);
                }
                table[off..off + elem.items.len()].copy_from_slice(&elem.items);
            }
        }
        let mut memory = match &module.memory {
            Some(m) => vec![0u8; m.initial_pages as usize * PAGE_SIZE],
            None => Vec::new(),
        };
        let mut dropped_data = vec![false; module.data_segments.len()];
        for (i, seg) in module.data_segments.iter().enumerate() {
            if let Some(off_expr) = &seg.offset {
                let off = eval_const(off_expr, &globals).as_u32() as usize;
                if off.checked_add(seg.bytes.len()).is_none_or(|end| end > memory.len()) {
                    return Err(Stop::Trapped);
                }
                memory[off..off + seg.bytes.len()].copy_from_slice(&seg.bytes);
                dropped_data[i] = true;
            }
        }
        Ok(Self {
            module,
            memory,
            globals,
            tables,
            dropped_data,
            slots: Vec::new(),
            frames: Vec::new(),
            fuel: 0,
            depth: 0,
            grow_refused: false,
            pending_import: None,
            started: false,
            turn_end: -1,
        })
    }

    pub fn memory_bytes(&self) -> u64 {
        self.memory.len() as u64
    }

    pub fn active_frames(&self) -> usize {
        self.frames.len()
    }

    pub fn answer_pending(&mut self, value: u32, writes: &[(usize, &[u8])]) {
        for (from, bytes) in writes {
            self.memory[*from..*from + bytes.len()].copy_from_slice(bytes);
        }
        if let Some(p) = &mut self.pending_import {
            p.answer = Some(value);
        }
    }

    fn push_defined_frame(&mut self, def_idx: usize, args: &[Val], caller_ret_base: usize, caller_ret_count: usize) {
        let f = &self.module.funcs[def_idx];
        let slot_base = self.slots.len();
        self.slots.resize(slot_base + f.frame_slots as usize, Val::I32(0));
        for (i, &v) in args.iter().enumerate() {
            self.slots[slot_base + i] = v;
        }
        for (i, &vt) in f.local_types.iter().enumerate() {
            self.slots[slot_base + f.param_count as usize + i] = Val::default_for(vt);
        }
        self.frames.push(CoroutineFrame {
            func_idx: def_idx,
            pc: 0,
            slot_base,
            slot_count: f.frame_slots as usize,
            caller_ret_base,
            caller_ret_count,
            depth_weight: f.depth_weight,
        });
    }

    fn trap(&self) -> End {
        End::Trap { depth: self.depth, grow_refused: self.grow_refused }
    }

    fn mem_range(&self, addr: u32, offset: u64, len: usize) -> Result<core::ops::Range<usize>, TrapKind> {
        let start = u64::from(addr).checked_add(offset).ok_or(TrapKind::MemoryOutOfBounds)?;
        let end = start.checked_add(len as u64).ok_or(TrapKind::MemoryOutOfBounds)?;
        if end > self.memory.len() as u64 {
            return Err(TrapKind::MemoryOutOfBounds);
        }
        Ok(fit(start)..fit(end))
    }

    /// Execute until the instance returns, traps, exits, or yields a cooperative [`Turn`].
    pub fn step(&mut self, host: &mut dyn HostDispatch, counters: &mut ExecCounters) -> Result<Option<Turn>, End> {
        let module = self.module.clone();
        let num_imports = module.imports.len() as u32;

        if !self.started {
            self.started = true;
            let Some(start_fn) = module.header.start_func else {
                return Err(End::Rejected);
            };
            let sig = &module.types[module.func_type_indices[start_fn as usize] as usize];
            let default_args: Vec<Val> = sig.params.iter().map(|&t| Val::default_for(t)).collect();
            if start_fn < num_imports {
                let args: Vec<u64> = default_args
                    .iter()
                    .map(|v| match *v {
                        Val::I32(x) => u64::from(x as u32),
                        Val::I64(x) => x as u64,
                        _ => 0,
                    })
                    .collect();
                let imp = &module.imports[start_fn as usize];
                counters.host_calls += 1;
                match host.call(self, &imp.module, &imp.name, &args) {
                    Ok(_) => return Err(End::Returned),
                    Err(Stop::Turn(how)) => {
                        let answer = (*how == Turn::After).then_some(0);
                        self.pending_import = Some(PendingImport {
                            import_idx: start_fn as usize,
                            args,
                            ret_slot: None,
                            answer,
                        });
                        counters.yields += 1;
                        return Ok(Some(*how));
                    }
                    Err(stop) => return Err(End::Stopped(stop)),
                }
            } else {
                self.push_defined_frame((start_fn - num_imports) as usize, &default_args, 0, 0);
            }
        } else if let Some(pending) = self.pending_import.take() {
            let value = match pending.answer {
                Some(v) => v,
                None => {
                    let imp = &module.imports[pending.import_idx];
                    counters.host_calls += 1;
                    match host.call(self, &imp.module, &imp.name, &pending.args) {
                        Ok(v) => v,
                        Err(Stop::Turn(how)) => {
                            let answer = (*how == Turn::After).then_some(0);
                            self.pending_import = Some(PendingImport { answer, ..pending });
                            counters.yields += 1;
                            return Ok(Some(*how));
                        }
                        Err(stop) => return Err(End::Stopped(stop)),
                    }
                }
            };
            if let Some(slot) = pending.ret_slot {
                self.slots[slot] = Val::I32(value as i32);
            }
            if self.frames.is_empty() {
                return Err(End::Returned);
            }
        }

        let mut ops_ran = 0u64;
        loop {
            let Some(frame) = self.frames.last_mut() else {
                counters.ir_ops_executed += ops_ran;
                return Err(End::Returned);
            };
            let func = &module.funcs[frame.func_idx];
            let base = frame.slot_base;
            let op = &func.ops[frame.pc];
            frame.pc += 1;
            ops_ran += 1;

            match *op {
                Op::EnterDepth(w) => {
                    self.depth += w;
                    if self.depth > WASM_MAX_CALL_DEPTH {
                        counters.ir_ops_executed += ops_ran;
                        return Err(self.trap());
                    }
                }
                Op::ExitDepth(w) => self.depth -= w,
                // A charge of 0 was joined to an earlier one. A slice that ended there would end elsewhere than in a translated program
                Op::ChargeFuel(0) if self.fuel > self.turn_end => {}
                Op::ChargeFuel(cost) => {
                    self.fuel -= cost;
                    if self.fuel < 0 {
                        counters.ir_ops_executed += ops_ran;
                        return Err(self.trap());
                    }
                    if self.fuel <= self.turn_end && func.asks.binary_search(&(frame.pc as u32 - 1)).is_ok() && host.turn_over(self) {
                        counters.ir_ops_executed += ops_ran;
                        counters.yields += 1;
                        return Ok(Some(Turn::After));
                    }
                }
                Op::ChargeFuelBulk(len_slot) => {
                    let len = u64::from(self.slots[base + len_slot as usize].as_u32());
                    let cost = (len >> 6) as i64;
                    self.fuel -= cost;
                    if self.fuel < 0 {
                        counters.ir_ops_executed += ops_ran;
                        return Err(self.trap());
                    }
                }
                Op::ConstI32(dst, v) => self.slots[base + dst as usize] = Val::I32(v),
                Op::ConstI64(dst, v) => self.slots[base + dst as usize] = Val::I64(v),
                Op::ConstF32(dst, b) => self.slots[base + dst as usize] = Val::F32(b),
                Op::ConstF64(dst, b) => self.slots[base + dst as usize] = Val::F64(b),
                Op::ConstV128(dst, b) => self.slots[base + dst as usize] = Val::V128(b),
                Op::ConstRef(dst, vt, r) => {
                    self.slots[base + dst as usize] = match vt {
                        ValType::ExternRef => Val::ExternRef(r),
                        _ => Val::FuncRef(r),
                    };
                }
                Op::Copy(dst, src) => {
                    self.slots[base + dst as usize] = self.slots[base + src as usize];
                }
                Op::Select { dst, a, b, cond } => {
                    let c = self.slots[base + cond as usize].as_i32();
                    self.slots[base + dst as usize] = self.slots[base + if c != 0 { a } else { b } as usize];
                }
                Op::RefIsNull { dst, src } => {
                    let is_null = self.slots[base + src as usize].as_ref().is_none();
                    self.slots[base + dst as usize] = Val::I32(i32::from(is_null));
                }
                Op::GlobalGet { dst, idx } => self.slots[base + dst as usize] = self.globals[idx as usize],
                Op::GlobalSet { idx, src } => self.globals[idx as usize] = self.slots[base + src as usize],
                Op::TableGet { dst, table, idx } => {
                    let i = self.slots[base + idx as usize].as_u32() as usize;
                    let Some(&val) = self.tables[table as usize].get(i) else {
                        counters.ir_ops_executed += ops_ran;
                        return Err(self.trap());
                    };
                    self.slots[base + dst as usize] = match module.tables[table as usize].elem_ty {
                        ValType::ExternRef => Val::ExternRef(val),
                        _ => Val::FuncRef(val),
                    };
                }
                Op::TableSet { table, idx, val } => {
                    let i = self.slots[base + idx as usize].as_u32() as usize;
                    let r = self.slots[base + val as usize].as_ref();
                    let Some(slot) = self.tables[table as usize].get_mut(i) else {
                        counters.ir_ops_executed += ops_ran;
                        return Err(self.trap());
                    };
                    *slot = r;
                }
                Op::Br(target) => self.frames.last_mut().unwrap().pc = target as usize,
                Op::BrIf { cond, target } => {
                    if self.slots[base + cond as usize].as_i32() != 0 {
                        self.frames.last_mut().unwrap().pc = target as usize;
                    }
                }
                Op::BrIfNot { cond, target } => {
                    if self.slots[base + cond as usize].as_i32() == 0 {
                        self.frames.last_mut().unwrap().pc = target as usize;
                    }
                }
                Op::BrTable { idx, start, len, default } => {
                    let i = self.slots[base + idx as usize].as_u32();
                    let target = if i < len { func.br_tables[(start + i) as usize] } else { default };
                    self.frames.last_mut().unwrap().pc = target as usize;
                }
                Op::Return { src_base, count } => {
                    let finished = self.frames.pop().unwrap();
                    let count = count as usize;
                    if !self.frames.is_empty() && count > 0 {
                        let from = finished.slot_base + src_base as usize;
                        for i in 0..count {
                            self.slots[finished.caller_ret_base + i] = self.slots[from + i];
                        }
                    }
                    self.slots.truncate(finished.slot_base);
                }
                Op::Trap(_) => {
                    counters.ir_ops_executed += ops_ran;
                    return Err(self.trap());
                }
                Op::CallDirect { func: target_fn, arg_base, argc, ret_base, retc } => {
                    if target_fn < num_imports {
                        let ret_slot = (retc > 0).then_some(base + ret_base as usize);
                        if let Some(turn) = self.invoke_import(&module, target_fn as usize, base + arg_base as usize, argc as usize, ret_slot, host, counters)? {
                            counters.ir_ops_executed += ops_ran;
                            return Ok(Some(turn));
                        }
                    } else {
                        let args: Vec<Val> = self.slots[base + arg_base as usize..base + arg_base as usize + argc as usize].to_vec();
                        self.push_defined_frame((target_fn - num_imports) as usize, &args, base + ret_base as usize, retc as usize);
                    }
                }
                Op::CallIndirect { type_idx, table, idx, arg_base, argc, ret_base, retc } => {
                    let i = self.slots[base + idx as usize].as_u32() as usize;
                    let Some(&Some(target_fn)) = self.tables[table as usize].get(i) else {
                        counters.ir_ops_executed += ops_ran;
                        return Err(self.trap());
                    };
                    if module.types[module.func_type_indices[target_fn as usize] as usize] != module.types[type_idx as usize] {
                        counters.ir_ops_executed += ops_ran;
                        return Err(self.trap());
                    }
                    if target_fn < num_imports {
                        let ret_slot = (retc > 0).then_some(base + ret_base as usize);
                        if let Some(turn) = self.invoke_import(&module, target_fn as usize, base + arg_base as usize, argc as usize, ret_slot, host, counters)? {
                            counters.ir_ops_executed += ops_ran;
                            return Ok(Some(turn));
                        }
                    } else {
                        let args: Vec<Val> = self.slots[base + arg_base as usize..base + arg_base as usize + argc as usize].to_vec();
                        self.push_defined_frame((target_fn - num_imports) as usize, &args, base + ret_base as usize, retc as usize);
                    }
                }
                Op::Load { kind, dst, addr, offset } => {
                    let a = self.slots[base + addr as usize].as_u32();
                    let Ok(val) = self.exec_load(kind, a, offset) else {
                        counters.ir_ops_executed += ops_ran;
                        return Err(self.trap());
                    };
                    self.slots[base + dst as usize] = val;
                }
                Op::Store { kind, addr, val, offset } => {
                    let a = self.slots[base + addr as usize].as_u32();
                    let v = self.slots[base + val as usize];
                    if self.exec_store(kind, a, offset, v).is_err() {
                        counters.ir_ops_executed += ops_ran;
                        return Err(self.trap());
                    }
                }
                Op::MemorySize(dst) => {
                    self.slots[base + dst as usize] = Val::I32((self.memory.len() / PAGE_SIZE) as i32);
                }
                Op::MemoryGrow { dst, delta } => {
                    let d = u64::from(self.slots[base + delta as usize].as_u32());
                    let cur = (self.memory.len() / PAGE_SIZE) as u64;
                    let max_pages = module.memory.as_ref().map_or(0, |m| u64::from(m.max_pages));
                    if cur.checked_add(d).is_none_or(|next| next > max_pages) {
                        self.slots[base + dst as usize] = Val::I32(-1);
                    } else {
                        self.memory.resize(fit(cur + d) * PAGE_SIZE, 0);
                        self.slots[base + dst as usize] = Val::I32(cur as i32);
                    }
                }
                Op::MemoryCopy { dst, src, len } => {
                    let d = self.slots[base + dst as usize].as_u32();
                    let s = self.slots[base + src as usize].as_u32();
                    let n = self.slots[base + len as usize].as_u32() as usize;
                    let (Ok(dr), Ok(sr)) = (self.mem_range(d, 0, n), self.mem_range(s, 0, n)) else {
                        counters.ir_ops_executed += ops_ran;
                        return Err(self.trap());
                    };
                    self.memory.copy_within(sr, dr.start);
                }
                Op::MemoryFill { dst, val, len } => {
                    let d = self.slots[base + dst as usize].as_u32();
                    let b = self.slots[base + val as usize].as_u32() as u8;
                    let n = self.slots[base + len as usize].as_u32() as usize;
                    let Ok(dr) = self.mem_range(d, 0, n) else {
                        counters.ir_ops_executed += ops_ran;
                        return Err(self.trap());
                    };
                    self.memory[dr].fill(b);
                }
                Op::MemoryInit { seg, dst, src, len } => {
                    let d = self.slots[base + dst as usize].as_u32();
                    let s = self.slots[base + src as usize].as_u32() as usize;
                    let n = self.slots[base + len as usize].as_u32() as usize;
                    let data: &[u8] = if self.dropped_data[seg as usize] { &[] } else { &module.data_segments[seg as usize].bytes };
                    let Ok(dr) = self.mem_range(d, 0, n) else {
                        counters.ir_ops_executed += ops_ran;
                        return Err(self.trap());
                    };
                    if s.checked_add(n).is_none_or(|end| end > data.len()) {
                        counters.ir_ops_executed += ops_ran;
                        return Err(self.trap());
                    }
                    self.memory[dr].copy_from_slice(&data[s..s + n]);
                }
                Op::DataDrop(seg) => self.dropped_data[seg as usize] = true,
                Op::I32Un { op: uop, dst, src } => {
                    let x = self.slots[base + src as usize].as_i32();
                    let out = match uop {
                        I32UnOp::Eqz => i32::from(x == 0),
                        I32UnOp::Clz => x.leading_zeros() as i32,
                        I32UnOp::Ctz => x.trailing_zeros() as i32,
                        I32UnOp::Popcnt => x.count_ones() as i32,
                        I32UnOp::Extend8S => i32::from(x as i8),
                        I32UnOp::Extend16S => i32::from(x as i16),
                    };
                    self.slots[base + dst as usize] = Val::I32(out);
                }
                Op::I32Bin { op: bop, dst, lhs, rhs } => {
                    let a = self.slots[base + lhs as usize].as_i32();
                    let b = self.slots[base + rhs as usize].as_i32();
                    let Ok(out) = exec_i32_bin(bop, a, b) else {
                        counters.ir_ops_executed += ops_ran;
                        return Err(self.trap());
                    };
                    self.slots[base + dst as usize] = Val::I32(out);
                }
                Op::I64Un { op: uop, dst, src } => {
                    let x = self.slots[base + src as usize].as_i64();
                    self.slots[base + dst as usize] = match uop {
                        I64UnOp::Eqz => Val::I32(i32::from(x == 0)),
                        I64UnOp::Clz => Val::I64(i64::from(x.leading_zeros())),
                        I64UnOp::Ctz => Val::I64(i64::from(x.trailing_zeros())),
                        I64UnOp::Popcnt => Val::I64(i64::from(x.count_ones())),
                        I64UnOp::Extend8S => Val::I64(i64::from(x as i8)),
                        I64UnOp::Extend16S => Val::I64(i64::from(x as i16)),
                        I64UnOp::Extend32S => Val::I64(i64::from(x as i32)),
                    };
                }
                Op::I64Bin { op: bop, dst, lhs, rhs } => {
                    let a = self.slots[base + lhs as usize].as_i64();
                    let b = self.slots[base + rhs as usize].as_i64();
                    let Ok(out) = exec_i64_bin(bop, a, b) else {
                        counters.ir_ops_executed += ops_ran;
                        return Err(self.trap());
                    };
                    self.slots[base + dst as usize] = out;
                }
                Op::FloatUn { op: fop, dst, src } => {
                    let v = self.slots[base + src as usize];
                    self.slots[base + dst as usize] = exec_float_un(fop, v);
                }
                Op::FloatBin { op: fop, dst, lhs, rhs } => {
                    let a = self.slots[base + lhs as usize];
                    let b = self.slots[base + rhs as usize];
                    self.slots[base + dst as usize] = exec_float_bin(fop, a, b);
                }
                Op::Conv { op: cop, dst, src } => {
                    let v = self.slots[base + src as usize];
                    let Ok(out) = exec_conv(cop, v) else {
                        counters.ir_ops_executed += ops_ran;
                        return Err(self.trap());
                    };
                    self.slots[base + dst as usize] = out;
                }
                Op::SimdLoad { sub, dst, addr, offset } => {
                    let a = self.slots[base + addr as usize].as_u32();
                    let len = simd::simd_mem_bytes(sub);
                    let Ok(r) = self.mem_range(a, offset, len) else {
                        counters.ir_ops_executed += ops_ran;
                        return Err(self.trap());
                    };
                    self.slots[base + dst as usize] = Val::V128(simd::eval_simd_load(sub, &self.memory[r]));
                }
                Op::SimdLoadLane { sub, lane, dst, addr, vec, offset } => {
                    let a = self.slots[base + addr as usize].as_u32();
                    let v = self.slots[base + vec as usize].as_v128();
                    let len = simd::simd_mem_bytes(sub);
                    let Ok(r) = self.mem_range(a, offset, len) else {
                        counters.ir_ops_executed += ops_ran;
                        return Err(self.trap());
                    };
                    self.slots[base + dst as usize] = Val::V128(simd::eval_simd_load_lane(sub, lane, v, &self.memory[r]));
                }
                Op::SimdStore { addr, val, offset } => {
                    let a = self.slots[base + addr as usize].as_u32();
                    let v = self.slots[base + val as usize].as_v128();
                    let Ok(r) = self.mem_range(a, offset, 16) else {
                        counters.ir_ops_executed += ops_ran;
                        return Err(self.trap());
                    };
                    self.memory[r].copy_from_slice(&v);
                }
                Op::SimdStoreLane { sub, lane, addr, vec, offset } => {
                    let a = self.slots[base + addr as usize].as_u32();
                    let v = self.slots[base + vec as usize].as_v128();
                    let slice = simd::eval_simd_store_lane_slice(sub, lane, &v);
                    let Ok(r) = self.mem_range(a, offset, slice.len()) else {
                        counters.ir_ops_executed += ops_ran;
                        return Err(self.trap());
                    };
                    self.memory[r].copy_from_slice(slice);
                }
                Op::SimdShuffle { dst, a, b, lanes } => {
                    let va = self.slots[base + a as usize].as_v128();
                    let vb = self.slots[base + b as usize].as_v128();
                    self.slots[base + dst as usize] = Val::V128(simd::eval_shuffle(va, vb, lanes));
                }
                Op::SimdSplat { sub, dst, scalar } => {
                    let sc = val_bits_u64(self.slots[base + scalar as usize]);
                    self.slots[base + dst as usize] = Val::V128(simd::eval_splat(sub, sc));
                }
                Op::SimdExtractLane { sub, lane, dst, vec } => {
                    let v = self.slots[base + vec as usize].as_v128();
                    self.slots[base + dst as usize] = match sub {
                        0x1d => Val::I64(simd::eval_extract_i64(lane, v)),
                        0x1f => Val::F32(simd::eval_extract_f32(lane, v)),
                        0x21 => Val::F64(simd::eval_extract_f64(lane, v)),
                        _ => Val::I32(simd::eval_extract_i32(sub, lane, v)),
                    };
                }
                Op::SimdReplaceLane { sub, lane, dst, vec, scalar } => {
                    let v = self.slots[base + vec as usize].as_v128();
                    let sc = val_bits_u64(self.slots[base + scalar as usize]);
                    self.slots[base + dst as usize] = Val::V128(simd::eval_replace_lane(sub, lane, v, sc));
                }
                Op::SimdToI32 { sub, dst, vec } => {
                    let v = self.slots[base + vec as usize].as_v128();
                    self.slots[base + dst as usize] = Val::I32(simd::eval_to_i32(sub, v));
                }
                Op::SimdShift { sub, dst, vec, shift } => {
                    let v = self.slots[base + vec as usize].as_v128();
                    let s = self.slots[base + shift as usize].as_u32();
                    self.slots[base + dst as usize] = Val::V128(simd::eval_shift(sub, v, s));
                }
                Op::SimdUnary { sub, dst, src } => {
                    let v = self.slots[base + src as usize].as_v128();
                    self.slots[base + dst as usize] = Val::V128(simd::eval_unary(sub, v));
                }
                Op::SimdBinary { sub, dst, lhs, rhs } => {
                    let a = self.slots[base + lhs as usize].as_v128();
                    let b = self.slots[base + rhs as usize].as_v128();
                    self.slots[base + dst as usize] = Val::V128(simd::eval_binary(sub, a, b));
                }
                Op::SimdBitselect { dst, a, b, mask } => {
                    let va = self.slots[base + a as usize].as_v128();
                    let vb = self.slots[base + b as usize].as_v128();
                    let vm = self.slots[base + mask as usize].as_v128();
                    self.slots[base + dst as usize] = Val::V128(simd::eval_bitselect(va, vb, vm));
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn invoke_import(
        &mut self,
        module: &CompiledModule,
        import_idx: usize,
        arg_base: usize,
        argc: usize,
        ret_slot: Option<usize>,
        host: &mut dyn HostDispatch,
        counters: &mut ExecCounters,
    ) -> Result<Option<Turn>, End> {
        let args: Vec<u64> = self.slots[arg_base..arg_base + argc]
            .iter()
            .map(|v| match *v {
                Val::I32(x) => u64::from(x as u32),
                Val::I64(x) => x as u64,
                _ => 0,
            })
            .collect();
        let imp = &module.imports[import_idx];
        counters.host_calls += 1;
        match host.call(self, &imp.module, &imp.name, &args) {
            Ok(v) => {
                if let Some(slot) = ret_slot {
                    self.slots[slot] = Val::I32(v as i32);
                }
                Ok(None)
            }
            Err(Stop::Turn(how)) => {
                let answer = (*how == Turn::After).then_some(0);
                self.pending_import = Some(PendingImport { import_idx, args, ret_slot, answer });
                counters.yields += 1;
                Ok(Some(*how))
            }
            Err(stop) => Err(End::Stopped(stop)),
        }
    }

    fn exec_load(&self, kind: LoadKind, addr: u32, offset: u64) -> Result<Val, TrapKind> {
        let len = match kind {
            LoadKind::I32Load8S | LoadKind::I32Load8U | LoadKind::I64Load8S | LoadKind::I64Load8U => 1,
            LoadKind::I32Load16S | LoadKind::I32Load16U | LoadKind::I64Load16S | LoadKind::I64Load16U => 2,
            LoadKind::I32 | LoadKind::F32 | LoadKind::I64Load32S | LoadKind::I64Load32U => 4,
            LoadKind::I64 | LoadKind::F64 => 8,
        };
        let r = self.mem_range(addr, offset, len)?;
        let s = &self.memory[r];
        Ok(match kind {
            LoadKind::I32 => Val::I32(i32::from_le_bytes(s.try_into().unwrap())),
            LoadKind::I64 => Val::I64(i64::from_le_bytes(s.try_into().unwrap())),
            LoadKind::F32 => Val::F32(u32::from_le_bytes(s.try_into().unwrap())),
            LoadKind::F64 => Val::F64(u64::from_le_bytes(s.try_into().unwrap())),
            LoadKind::I32Load8S => Val::I32(i32::from(s[0] as i8)),
            LoadKind::I32Load8U => Val::I32(i32::from(s[0])),
            LoadKind::I32Load16S => Val::I32(i32::from(i16::from_le_bytes([s[0], s[1]]))),
            LoadKind::I32Load16U => Val::I32(i32::from(u16::from_le_bytes([s[0], s[1]]))),
            LoadKind::I64Load8S => Val::I64(i64::from(s[0] as i8)),
            LoadKind::I64Load8U => Val::I64(i64::from(s[0])),
            LoadKind::I64Load16S => Val::I64(i64::from(i16::from_le_bytes([s[0], s[1]]))),
            LoadKind::I64Load16U => Val::I64(i64::from(u16::from_le_bytes([s[0], s[1]]))),
            LoadKind::I64Load32S => Val::I64(i64::from(i32::from_le_bytes(s.try_into().unwrap()))),
            LoadKind::I64Load32U => Val::I64(i64::from(u32::from_le_bytes(s.try_into().unwrap()))),
        })
    }

    fn exec_store(&mut self, kind: StoreKind, addr: u32, offset: u64, val: Val) -> Result<(), TrapKind> {
        let len = match kind {
            StoreKind::I32Store8 | StoreKind::I64Store8 => 1,
            StoreKind::I32Store16 | StoreKind::I64Store16 => 2,
            StoreKind::I32 | StoreKind::F32 | StoreKind::I64Store32 => 4,
            StoreKind::I64 | StoreKind::F64 => 8,
        };
        let r = self.mem_range(addr, offset, len)?;
        let dst = &mut self.memory[r];
        match kind {
            StoreKind::I32 => dst.copy_from_slice(&val.as_i32().to_le_bytes()),
            StoreKind::I64 => dst.copy_from_slice(&val.as_i64().to_le_bytes()),
            StoreKind::F32 => dst.copy_from_slice(&val.as_f32_bits().to_le_bytes()),
            StoreKind::F64 => dst.copy_from_slice(&val.as_f64_bits().to_le_bytes()),
            StoreKind::I32Store8 => dst[0] = val.as_u32() as u8,
            StoreKind::I32Store16 => dst.copy_from_slice(&(val.as_u32() as u16).to_le_bytes()),
            StoreKind::I64Store8 => dst[0] = val.as_u64() as u8,
            StoreKind::I64Store16 => dst.copy_from_slice(&(val.as_u64() as u16).to_le_bytes()),
            StoreKind::I64Store32 => dst.copy_from_slice(&(val.as_u64() as u32).to_le_bytes()),
        }
        Ok(())
    }
}

fn val_bits_u64(v: Val) -> u64 {
    match v {
        Val::I32(x) => u64::from(x as u32),
        Val::I64(x) => x as u64,
        Val::F32(b) => u64::from(b),
        Val::F64(b) => b,
        _ => unreachable!("scalar expected, got {v:?}"),
    }
}

fn exec_i32_bin(op: I32BinOp, a: i32, b: i32) -> Result<i32, TrapKind> {
    let (au, bu) = (a as u32, b as u32);
    Ok(match op {
        I32BinOp::Eq => i32::from(a == b),
        I32BinOp::Ne => i32::from(a != b),
        I32BinOp::LtS => i32::from(a < b),
        I32BinOp::LtU => i32::from(au < bu),
        I32BinOp::GtS => i32::from(a > b),
        I32BinOp::GtU => i32::from(au > bu),
        I32BinOp::LeS => i32::from(a <= b),
        I32BinOp::LeU => i32::from(au <= bu),
        I32BinOp::GeS => i32::from(a >= b),
        I32BinOp::GeU => i32::from(au >= bu),
        I32BinOp::Add => a.wrapping_add(b),
        I32BinOp::Sub => a.wrapping_sub(b),
        I32BinOp::Mul => a.wrapping_mul(b),
        I32BinOp::DivS => {
            if b == 0 { return Err(TrapKind::IntegerDivideByZero); }
            if a == i32::MIN && b == -1 { return Err(TrapKind::IntegerOverflow); }
            a.wrapping_div(b)
        }
        I32BinOp::DivU => {
            if bu == 0 { return Err(TrapKind::IntegerDivideByZero); }
            (au / bu) as i32
        }
        I32BinOp::RemS => {
            if b == 0 { return Err(TrapKind::IntegerDivideByZero); }
            if a == i32::MIN && b == -1 { 0 } else { a.wrapping_rem(b) }
        }
        I32BinOp::RemU => {
            if bu == 0 { return Err(TrapKind::IntegerDivideByZero); }
            (au % bu) as i32
        }
        I32BinOp::And => a & b,
        I32BinOp::Or => a | b,
        I32BinOp::Xor => a ^ b,
        I32BinOp::Shl => a.wrapping_shl(bu),
        I32BinOp::ShrS => a.wrapping_shr(bu),
        I32BinOp::ShrU => au.wrapping_shr(bu) as i32,
        I32BinOp::Rotl => au.rotate_left(bu & 31) as i32,
        I32BinOp::Rotr => au.rotate_right(bu & 31) as i32,
    })
}

fn exec_i64_bin(op: I64BinOp, a: i64, b: i64) -> Result<Val, TrapKind> {
    let (au, bu) = (a as u64, b as u64);
    Ok(match op {
        I64BinOp::Eq => Val::I32(i32::from(a == b)),
        I64BinOp::Ne => Val::I32(i32::from(a != b)),
        I64BinOp::LtS => Val::I32(i32::from(a < b)),
        I64BinOp::LtU => Val::I32(i32::from(au < bu)),
        I64BinOp::GtS => Val::I32(i32::from(a > b)),
        I64BinOp::GtU => Val::I32(i32::from(au > bu)),
        I64BinOp::LeS => Val::I32(i32::from(a <= b)),
        I64BinOp::LeU => Val::I32(i32::from(au <= bu)),
        I64BinOp::GeS => Val::I32(i32::from(a >= b)),
        I64BinOp::GeU => Val::I32(i32::from(au >= bu)),
        I64BinOp::Add => Val::I64(a.wrapping_add(b)),
        I64BinOp::Sub => Val::I64(a.wrapping_sub(b)),
        I64BinOp::Mul => Val::I64(a.wrapping_mul(b)),
        I64BinOp::DivS => {
            if b == 0 { return Err(TrapKind::IntegerDivideByZero); }
            if a == i64::MIN && b == -1 { return Err(TrapKind::IntegerOverflow); }
            Val::I64(a.wrapping_div(b))
        }
        I64BinOp::DivU => {
            if bu == 0 { return Err(TrapKind::IntegerDivideByZero); }
            Val::I64((au / bu) as i64)
        }
        I64BinOp::RemS => {
            if b == 0 { return Err(TrapKind::IntegerDivideByZero); }
            Val::I64(if a == i64::MIN && b == -1 { 0 } else { a.wrapping_rem(b) })
        }
        I64BinOp::RemU => {
            if bu == 0 { return Err(TrapKind::IntegerDivideByZero); }
            Val::I64((au % bu) as i64)
        }
        I64BinOp::And => Val::I64(a & b),
        I64BinOp::Or => Val::I64(a | b),
        I64BinOp::Xor => Val::I64(a ^ b),
        I64BinOp::Shl => Val::I64(a.wrapping_shl(bu as u32)),
        I64BinOp::ShrS => Val::I64(a.wrapping_shr(bu as u32)),
        I64BinOp::ShrU => Val::I64(au.wrapping_shr(bu as u32) as i64),
        I64BinOp::Rotl => Val::I64(au.rotate_left((bu & 63) as u32) as i64),
        I64BinOp::Rotr => Val::I64(au.rotate_right((bu & 63) as u32) as i64),
    })
}

fn exec_float_un(op: FloatUnOp, v: Val) -> Val {
    match op {
        FloatUnOp::F32Abs => Val::F32(softfloat::f32_abs(v.as_f32_bits())),
        FloatUnOp::F32Neg => Val::F32(softfloat::f32_neg(v.as_f32_bits())),
        FloatUnOp::F32Ceil => Val::F32(softfloat::f32_ceil(v.as_f32_bits())),
        FloatUnOp::F32Floor => Val::F32(softfloat::f32_floor(v.as_f32_bits())),
        FloatUnOp::F32Trunc => Val::F32(softfloat::f32_trunc(v.as_f32_bits())),
        FloatUnOp::F32Nearest => Val::F32(softfloat::f32_nearest(v.as_f32_bits())),
        FloatUnOp::F32Sqrt => Val::F32(softfloat::f32_sqrt(v.as_f32_bits())),
        FloatUnOp::F64Abs => Val::F64(softfloat::f64_abs(v.as_f64_bits())),
        FloatUnOp::F64Neg => Val::F64(softfloat::f64_neg(v.as_f64_bits())),
        FloatUnOp::F64Ceil => Val::F64(softfloat::f64_ceil(v.as_f64_bits())),
        FloatUnOp::F64Floor => Val::F64(softfloat::f64_floor(v.as_f64_bits())),
        FloatUnOp::F64Trunc => Val::F64(softfloat::f64_trunc(v.as_f64_bits())),
        FloatUnOp::F64Nearest => Val::F64(softfloat::f64_nearest(v.as_f64_bits())),
        FloatUnOp::F64Sqrt => Val::F64(softfloat::f64_sqrt(v.as_f64_bits())),
    }
}

fn exec_float_bin(op: FloatBinOp, a: Val, b: Val) -> Val {
    match op {
        FloatBinOp::F32Eq => Val::I32(i32::from(f32::from_bits(a.as_f32_bits()) == f32::from_bits(b.as_f32_bits()))),
        FloatBinOp::F32Ne => Val::I32(i32::from(f32::from_bits(a.as_f32_bits()) != f32::from_bits(b.as_f32_bits()))),
        FloatBinOp::F32Lt => Val::I32(i32::from(f32::from_bits(a.as_f32_bits()) < f32::from_bits(b.as_f32_bits()))),
        FloatBinOp::F32Gt => Val::I32(i32::from(f32::from_bits(a.as_f32_bits()) > f32::from_bits(b.as_f32_bits()))),
        FloatBinOp::F32Le => Val::I32(i32::from(f32::from_bits(a.as_f32_bits()) <= f32::from_bits(b.as_f32_bits()))),
        FloatBinOp::F32Ge => Val::I32(i32::from(f32::from_bits(a.as_f32_bits()) >= f32::from_bits(b.as_f32_bits()))),
        FloatBinOp::F32Add => Val::F32(softfloat::f32_add(a.as_f32_bits(), b.as_f32_bits())),
        FloatBinOp::F32Sub => Val::F32(softfloat::f32_sub(a.as_f32_bits(), b.as_f32_bits())),
        FloatBinOp::F32Mul => Val::F32(softfloat::f32_mul(a.as_f32_bits(), b.as_f32_bits())),
        FloatBinOp::F32Div => Val::F32(softfloat::f32_div(a.as_f32_bits(), b.as_f32_bits())),
        FloatBinOp::F32Min => Val::F32(softfloat::f32_min(a.as_f32_bits(), b.as_f32_bits())),
        FloatBinOp::F32Max => Val::F32(softfloat::f32_max(a.as_f32_bits(), b.as_f32_bits())),
        FloatBinOp::F32Copysign => Val::F32(softfloat::f32_copysign(a.as_f32_bits(), b.as_f32_bits())),
        FloatBinOp::F64Eq => Val::I32(i32::from(f64::from_bits(a.as_f64_bits()) == f64::from_bits(b.as_f64_bits()))),
        FloatBinOp::F64Ne => Val::I32(i32::from(f64::from_bits(a.as_f64_bits()) != f64::from_bits(b.as_f64_bits()))),
        FloatBinOp::F64Lt => Val::I32(i32::from(f64::from_bits(a.as_f64_bits()) < f64::from_bits(b.as_f64_bits()))),
        FloatBinOp::F64Gt => Val::I32(i32::from(f64::from_bits(a.as_f64_bits()) > f64::from_bits(b.as_f64_bits()))),
        FloatBinOp::F64Le => Val::I32(i32::from(f64::from_bits(a.as_f64_bits()) <= f64::from_bits(b.as_f64_bits()))),
        FloatBinOp::F64Ge => Val::I32(i32::from(f64::from_bits(a.as_f64_bits()) >= f64::from_bits(b.as_f64_bits()))),
        FloatBinOp::F64Add => Val::F64(softfloat::f64_add(a.as_f64_bits(), b.as_f64_bits())),
        FloatBinOp::F64Sub => Val::F64(softfloat::f64_sub(a.as_f64_bits(), b.as_f64_bits())),
        FloatBinOp::F64Mul => Val::F64(softfloat::f64_mul(a.as_f64_bits(), b.as_f64_bits())),
        FloatBinOp::F64Div => Val::F64(softfloat::f64_div(a.as_f64_bits(), b.as_f64_bits())),
        FloatBinOp::F64Min => Val::F64(softfloat::f64_min(a.as_f64_bits(), b.as_f64_bits())),
        FloatBinOp::F64Max => Val::F64(softfloat::f64_max(a.as_f64_bits(), b.as_f64_bits())),
        FloatBinOp::F64Copysign => Val::F64(softfloat::f64_copysign(a.as_f64_bits(), b.as_f64_bits())),
    }
}

fn exec_conv(op: ConvOp, v: Val) -> Result<Val, TrapKind> {
    Ok(match op {
        ConvOp::I32WrapI64 => Val::I32(v.as_i64() as i32),
        ConvOp::I32TruncF32S => Val::I32(softfloat::i32_trunc_f32_s(v.as_f32_bits())?),
        ConvOp::I32TruncF32U => Val::I32(softfloat::i32_trunc_f32_u(v.as_f32_bits())? as i32),
        ConvOp::I32TruncF64S => Val::I32(softfloat::i32_trunc_f64_s(v.as_f64_bits())?),
        ConvOp::I32TruncF64U => Val::I32(softfloat::i32_trunc_f64_u(v.as_f64_bits())? as i32),
        ConvOp::I64ExtendI32S => Val::I64(i64::from(v.as_i32())),
        ConvOp::I64ExtendI32U => Val::I64(i64::from(v.as_u32())),
        ConvOp::I64TruncF32S => Val::I64(softfloat::i64_trunc_f32_s(v.as_f32_bits())?),
        ConvOp::I64TruncF32U => Val::I64(softfloat::i64_trunc_f32_u(v.as_f32_bits())? as i64),
        ConvOp::I64TruncF64S => Val::I64(softfloat::i64_trunc_f64_s(v.as_f64_bits())?),
        ConvOp::I64TruncF64U => Val::I64(softfloat::i64_trunc_f64_u(v.as_f64_bits())? as i64),
        ConvOp::F32ConvertI32S => Val::F32((v.as_i32() as f32).to_bits()),
        ConvOp::F32ConvertI32U => Val::F32((v.as_u32() as f32).to_bits()),
        ConvOp::F32ConvertI64S => Val::F32((v.as_i64() as f32).to_bits()),
        ConvOp::F32ConvertI64U => Val::F32((v.as_u64() as f32).to_bits()),
        ConvOp::F32DemoteF64 => Val::F32(softfloat::f32_demote_f64(v.as_f64_bits())),
        ConvOp::F64ConvertI32S => Val::F64((v.as_i32() as f64).to_bits()),
        ConvOp::F64ConvertI32U => Val::F64((v.as_u32() as f64).to_bits()),
        ConvOp::F64ConvertI64S => Val::F64((v.as_i64() as f64).to_bits()),
        ConvOp::F64ConvertI64U => Val::F64((v.as_u64() as f64).to_bits()),
        ConvOp::F64PromoteF32 => Val::F64(softfloat::f64_promote_f32(v.as_f32_bits())),
        ConvOp::I32ReinterpretF32 => Val::I32(v.as_f32_bits() as i32),
        ConvOp::I64ReinterpretF64 => Val::I64(v.as_f64_bits() as i64),
        ConvOp::F32ReinterpretI32 => Val::F32(v.as_u32()),
        ConvOp::F64ReinterpretI64 => Val::F64(v.as_u64()),
        ConvOp::I32TruncSatF32S => Val::I32(softfloat::i32_trunc_sat_f32_s(v.as_f32_bits())),
        ConvOp::I32TruncSatF32U => Val::I32(softfloat::i32_trunc_sat_f32_u(v.as_f32_bits()) as i32),
        ConvOp::I32TruncSatF64S => Val::I32(softfloat::i32_trunc_sat_f64_s(v.as_f64_bits())),
        ConvOp::I32TruncSatF64U => Val::I32(softfloat::i32_trunc_sat_f64_u(v.as_f64_bits()) as i32),
        ConvOp::I64TruncSatF32S => Val::I64(softfloat::i64_trunc_sat_f32_s(v.as_f32_bits())),
        ConvOp::I64TruncSatF32U => Val::I64(softfloat::i64_trunc_sat_f32_u(v.as_f32_bits()) as i64),
        ConvOp::I64TruncSatF64S => Val::I64(softfloat::i64_trunc_sat_f64_s(v.as_f64_bits())),
        ConvOp::I64TruncSatF64U => Val::I64(softfloat::i64_trunc_sat_f64_u(v.as_f64_bits()) as i64),
    })
}

// --- Adapter over `chronolog_wasi_proof_core::host` (using only public API) ------------------

struct CoreCtx {
    programs: RefCell<BTreeMap<usize, Result<Rc<CompiledModule>, Stop>>>,
    counters: RefCell<ExecCounters>,
}

impl CoreCtx {
    fn new() -> Self {
        Self { programs: RefCell::new(BTreeMap::new()), counters: RefCell::new(ExecCounters::default()) }
    }
    fn compile(&self, bytes: &[u8], memory: u64, child: bool) -> Result<Rc<CompiledModule>, Stop> {
        compile_module(bytes, memory, child, TargetArch::PortableIr).map(Rc::new)
    }
    fn child(&self, sh: &Shared, exe: usize) -> Result<Rc<CompiledModule>, Stop> {
        let of = &sh.executables[exe];
        self.programs
            .borrow_mut()
            .entry(exe)
            .or_insert_with(|| self.compile(&of.module, sh.program_memory(&of.limits), true))
            .clone()
    }
}

struct CoreSpawner {
    ctx: Rc<CoreCtx>,
}

impl Spawner for CoreSpawner {
    fn spawn(&mut self, sh: &mut Shared, exe: usize, child: Process, caller: Option<usize>) -> Result<ProcessEnd, Stop> {
        let program = self.ctx.child(sh, exe)?;
        let schedule = core::mem::take(&mut sh.schedule);
        let (result, mut owned) = run_job(&self.ctx, core::mem::take(sh), program, child, caller);
        owned.schedule = schedule;
        *sh = owned;
        result
    }
}

struct CoreHost<'a> {
    sh: &'a mut Shared,
    proc: &'a mut Process,
    ctx: Rc<CoreCtx>,
    /// How long the table is that a library would share, and whether the program has asked the linker for anything.
    linker: (Option<u32>, &'a mut bool),
}

impl HostDispatch for CoreHost<'_> {
    fn call(&mut self, inst: &mut dyn Instance, module: &str, field: &str, args: &[u64]) -> Result<u32, Stop> {
        if let (Some(table), "env", "dl_param_counts") = (self.linker.0, module, field) {
            // No library is there: this is all of the linker that a program needs which loads none
            *self.linker.1 = true;
            return self.sh.param_counts_of_none(inst, table, args);
        }
        let mut sp = CoreSpawner { ctx: self.ctx.clone() };
        self.proc.call(self.sh, &mut sp, inst, module, field, args)
    }
    fn turn_over(&mut self, inst: &mut dyn Instance) -> bool {
        self.sh.turn_over(self.proc.pid() as u32, inst)
    }
}

struct JobProcess {
    program: Rc<CompiledModule>,
    budget: Option<usize>,
    process: Process,
    live: Option<LiveInstance>,
    asked_linker: bool,
}

impl JobProcess {
    fn new(program: Rc<CompiledModule>, budget: Option<usize>, process: Process) -> Self {
        Self { program, budget, process, live: None, asked_linker: false }
    }
}

struct Job {
    ctx: Rc<CoreCtx>,
    sh: Shared,
    procs: BTreeMap<u32, JobProcess>,
    caller: Option<usize>,
}

fn errno(refused: Refused) -> u32 {
    match refused {
        Refused::Again => ERRNO_AGAIN,
        Refused::NoMemory => ERRNO_NOMEM,
    }
}

fn run_job(ctx: &Rc<CoreCtx>, mut sh: Shared, program: Rc<CompiledModule>, first: Process, caller: Option<usize>) -> (Result<ProcessEnd, Stop>, Shared) {
    sh.schedule = ProcessSchedule::default();
    let first = JobProcess::new(program, sh.budget, first);
    let mut job = Job { ctx: ctx.clone(), sh, procs: BTreeMap::from([(1, first)]), caller };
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

impl Job {
    fn finish(&mut self, pid: u32, proc: Option<JobProcess>, end: ProcessEnd) {
        let parent = self.sh.schedule.parent_of(pid);
        self.sh.schedule.end(pid, end);
        if let Some(p) = parent {
            self.sh.send_signal(p as i32, SIGCHLD);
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

    fn flush_shares(&mut self, pid: u32, live: &mut LiveInstance, ends: bool) -> Result<bool, Stop> {
        if !self.sh.schedule.live(pid) || (!ends && self.sh.schedule.living_count() == 1) {
            return Ok(false);
        }
        let rc = self.sh.give_shared(pid as i32, live, None)?;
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
        if (proc.program.header.whole || !LiveInstance::CUTS) && self.sh.schedule.crowded() && from - self.sh.remaining() >= PROCESS_TURN_FUEL {
            return Err(Stop::Unsupported(alloc::string::String::from("a long turn of a program that cannot stop")));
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

    fn spent(&mut self, pid: u32, proc: JobProcess) -> Result<(), Stop> {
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

    fn run(&mut self, pid: u32, proc: &mut JobProcess) -> Result<Option<ProcessEnd>, Stop> {
        const SIGBUS: i32 = 7;
        if proc.live.is_none() {
            proc.live = Some(LiveInstance::instantiate(proc.program.clone())?);
        }
        let bytes = proc.live.as_mut().map_or(0, |l| l.memory().len() as u64);
        if !self.measure(pid, bytes) {
            return Ok(None);
        }
        let live = proc.live.as_mut().expect("an instance");
        self.sh.sync_to(live);
        self.sh.take_shared(pid as i32, live)?;
        self.sh.begin_turn(live);
        let mut counters = core::mem::take(&mut *self.ctx.counters.borrow_mut());
        let ran = loop {
            let mut host = CoreHost {
                sh: &mut self.sh,
                proc: &mut proc.process,
                ctx: self.ctx.clone(),
                linker: (proc.program.header.linker_table, &mut proc.asked_linker),
            };
            let ran = live.step(&mut host, &mut counters);
            self.drain_killed();
            if !matches!(ran, Ok(Some(Turn::Killed))) {
                break ran;
            }
            live.answer_pending(0, &[]);
        };
        *self.ctx.counters.borrow_mut() = counters;
        let how = match ran {
            Ok(Some(how)) => how,
            Ok(None) => return Ok(None),
            Err(end) => {
                let is_child = self.sh.posix_processes && (proc.process.depth() > 0 || pid > 1);
                let ended = match classify(&mut self.sh, live, end) {
                    Ok(code) => ProcessEnd { exit_code: code, signal: None },
                    Err(Stop::StackExhausted) if is_child => ProcessEnd { exit_code: 0, signal: Some(11) }, // SIGSEGV
                    Err(Stop::Trapped) if is_child => ProcessEnd { exit_code: 0, signal: Some(4) }, // SIGILL
                    Err(stop) => return Err(stop),
                };
                if self.flush_shares(pid, live, true)? {
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                }
                return Ok(Some(ended));
            }
        };
        // Taking its place or killing itself ends the program, so one that cannot stop may
        if proc.program.header.whole && !matches!(how, Turn::Exec { .. } | Turn::KillSelf(_)) {
            let call = match how {
                Turn::Again | Turn::After | Turn::Ended | Turn::Exec { .. } | Turn::KillSelf(_) | Turn::Killed => "wait",
                Turn::Start { .. } => "posix_spawn",
                Turn::Fork { .. } => "fork",
            };
            return Err(Stop::Unsupported(alloc::format!("{call} of a program that cannot stop")));
        }
        match how {
            // No program of this engine starts threads (`Instance::has_threads`), but one that has this loop from here may know them (proofs/wasm-native)
            Turn::Ended => {
                self.sh.sync_from(live)?;
                self.sh.schedule.end_thread(pid);
                self.measure(pid, live.memory().len() as u64);
                if self.flush_shares(pid, live, false)? {
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                }
            }
            Turn::Again | Turn::After | Turn::Killed => {
                self.measure(pid, live.memory().len() as u64);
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
                let program = self.ctx.child(&self.sh, exe);
                let program = self.sh.started(program, |p| p.header.segments_fit && p.header.start_func.is_some())?;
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
                        self.sh.start_signals(child as i32, table.begins());
                        let limits = self.sh.executables[exe].limits.max_fuel;
                        let budget = self.sh.within(proc.budget, limits.into_iter().chain(max_fuel).min());
                        let (sink, depth) = (proc.process.sink, proc.process.depth());
                        self.procs.insert(child, JobProcess::new(program, budget, Process::build(launch, table, sink, depth)));
                        live.answer_pending(0, &[(pid_out as usize, &child.to_le_bytes())]);
                    }
                }
                self.measure(pid, live.memory().len() as u64);
                if self.flush_shares(pid, live, false)? {
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                }
            }
            Turn::Exec { exe, launch, mut table, max_fuel } => {
                let program = self.ctx.child(&self.sh, exe);
                let program = self.sh.started(program, |p| p.header.segments_fit && p.header.start_func.is_some())?;
                if self.flush_shares(pid, live, true)? {
                    self.sh.close_handles(&mut table);
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                }
                self.sh.schedule.holds(pid, 0);
                self.sh.drop_maps(pid as i32);
                let ends = self.sh.exec_signals(pid as i32, table.begins());
                // The new ends first: a pipe that only this process holds stays
                for end in self.sh.pipe_ends(&table) {
                    self.sh.schedule.open(pid, end);
                }
                table.pid = pid as i32;
                let limits = self.sh.executables[exe].limits.max_fuel;
                let budget = self.sh.within(proc.budget, limits.into_iter().chain(max_fuel).min());
                let (sink, depth) = (proc.process.sink, proc.process.depth());
                let new = JobProcess::new(program, budget, Process::build(launch, table, sink, depth));
                let mut was = core::mem::replace(proc, new).process;
                self.sh.close_handles(was.table_mut());
                proc.process.keep(&was);
                // One that waited for it, and that it no longer takes itself
                if let Some(signal) = ends {
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(signal) }));
                }
            }
            Turn::Fork { pid_out } => {
                // The reference with libraries repeats a parent's steps for its copy, and what the linker did is not among them
                if proc.asked_linker {
                    return Err(Stop::Unsupported(alloc::string::String::from("fork of a program with loaded libraries")));
                }
                if self.measure(pid, live.memory().len() as u64) {
                    self.fork(pid, proc, pid_out as usize)?;
                    let live = proc.live.as_mut().expect("an instance");
                    if self.flush_shares(pid, live, false)? {
                        return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                    }
                }
            }
        }
        Ok(None)
    }

    /// True O(state) `fork()`: clones `LiveInstance` directly with zero host-call replay!
    fn fork(&mut self, pid: u32, parent: &mut JobProcess, pid_out: usize) -> Result<(), Stop> {
        let live = parent.live.as_mut().expect("parent live");
        let memory = live.memory().len() as u64;
        let pages = live.memory().chunks(COPY_PAGE).filter(|page| page.iter().any(|&b| b != 0)).count();
        if self.sh.posix_processes {
            self.sh.charge_work(1_000_000)?;
        }
        self.sh.charge_work((pages * COPY_PAGE) as u64 + memory / 64)?;
        let child = match self.sh.schedule.start(pid, None) {
            Ok(child) => child,
            Err(refused) => {
                live.answer_pending(errno(refused), &[]);
                return Ok(());
            }
        };
        let mut child_live = live.clone();
        child_live.answer_pending(0, &[(pid_out, &[0u8; 4])]);
        let child_process = parent.process.fork_clone(&mut self.sh, child as i32);
        self.sh.fork_maps(pid as i32, child as i32);
        self.sh.fork_signals(pid as i32, pid, child as i32);
        self.procs.insert(
            child,
            JobProcess {
                program: parent.program.clone(),
                budget: parent.budget,
                process: child_process,
                live: Some(child_live),
                asked_linker: false,
            },
        );
        self.ctx.counters.borrow_mut().forks += 1;
        live.answer_pending(0, &[(pid_out, &child.to_le_bytes())]);
        Ok(())
    }
}

/// Execute an invocation via the single-pass compiler + Register/Slot IR executor,
/// including full cooperative multi-process `posix_spawn`, pipes, `setsid`, and direct
/// O(state) `fork()` without replay.
pub fn run(inv: Invocation, module: &[u8]) -> Result<chronolog_wasi_proof_core::Finished, String> {
    run_with_counters(inv, module).map(|(f, _)| f)
}

pub fn run_with_counters(inv: Invocation, module: &[u8]) -> Result<(chronolog_wasi_proof_core::Finished, ExecCounters), String> {
    let id = ModuleIdentity { module: chronolog_wasi_proof_core::cas::blob_dag_hash(module) };
    let max_memory = inv.program_memory();
    let (header, mut sh, launch, stdin) = setup(inv)?;
    let ctx = Rc::new(CoreCtx::new());
    let program = match ctx.compile(module, max_memory, false) {
        Ok(program) => program,
        Err(stop) => return conclude(&header, &id, &mut sh, None, Err(stop)).map(|f| (f, ctx.counters.borrow().clone())),
    };
    let root = chronolog_wasi_proof_core::root_process(&mut sh, launch, stdin);
    let sink = root.sink;
    let (result, mut sh) = run_job(&ctx, sh, program, root, None);
    let result = result.and_then(|end| match end.signal {
        None => Ok(end.exit_code),
        Some(sig) if sig == SIGXCPU => Err(Stop::FuelLimit),
        Some(sig) => {
            sh.root_signal = Some(sig);
            Ok(128 + sig)
        }
    });
    let finished = conclude(&header, &id, &mut sh, Some(sink), result)?;
    let counters = ctx.counters.borrow().clone();
    Ok((finished, counters))
}
