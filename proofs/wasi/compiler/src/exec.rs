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
use chronolog_wasi_proof_core::host::{Instance, Process, Shared, Spawner, Stop, Turn, SIGXCPU};
use chronolog_wasi_proof_core::meter::WASM_MAX_CALL_DEPTH;
use chronolog_wasi_proof_core::schedule::{Pick, ProcessEnd, ProcessSchedule, Refused, PROCESS_TURN_FUEL};
use chronolog_wasi_proof_core::statement::{Invocation, ModuleIdentity};
use chronolog_wasi_proof_core::{classify, conclude, setup, End};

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
    }
}

/// Outcome of a single internal step of [`LiveInstance`].
#[allow(clippy::large_enum_variant)] enum StepSignal {
    Turn(Turn),
    FuelSuspended,
}

impl LiveInstance {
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
        Ok(start as usize..end as usize)
    }

    /// Execute until the instance returns, traps, exits, or yields a cooperative [`Turn`].
    pub fn step(&mut self, host: &mut dyn HostDispatch, counters: &mut ExecCounters) -> Result<Option<Turn>, End> {
        let mut _fuel_spent = 0u64;
        match self.step_inner(host, counters, false, &mut _fuel_spent)? {
            StepSignal::Turn(how) => Ok(Some(how)),
            StepSignal::FuelSuspended => unreachable!("step() never suspends on fuel"),
        }
    }

    /// Execute up to the instance's current `fuel` slice, suspending cleanly at an exact
    /// instruction boundary when fuel is exhausted instead of trapping.
    fn step_quantum(
        &mut self,
        host: &mut dyn HostDispatch,
        counters: &mut ExecCounters,
        fuel_spent: &mut u64,
    ) -> Result<StepSignal, End> {
        self.step_inner(host, counters, true, fuel_spent)
    }

    fn step_inner(
        &mut self,
        host: &mut dyn HostDispatch,
        counters: &mut ExecCounters,
        quantum_suspend: bool,
        fuel_spent: &mut u64,
    ) -> Result<StepSignal, End> {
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
                        return Ok(StepSignal::Turn(*how));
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
                            return Ok(StepSignal::Turn(*how));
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
                Op::ChargeFuel(0) => {}
                Op::ChargeFuel(cost) => {
                    if quantum_suspend {
                        if self.fuel < cost && *fuel_spent > 0 {
                            self.frames.last_mut().unwrap().pc -= 1;
                            counters.ir_ops_executed += ops_ran - 1;
                            return Ok(StepSignal::FuelSuspended);
                        }
                        self.fuel -= cost;
                        *fuel_spent = fuel_spent.saturating_add(cost.max(0) as u64);
                    } else {
                        self.fuel -= cost;
                        if self.fuel < 0 {
                            counters.ir_ops_executed += ops_ran;
                            return Err(self.trap());
                        }
                    }
                }
                Op::ChargeFuelBulk(len_slot) => {
                    let len = u64::from(self.slots[base + len_slot as usize].as_u32());
                    let cost = (len >> 6) as i64;
                    if quantum_suspend {
                        if self.fuel < cost && *fuel_spent > 0 {
                            self.frames.last_mut().unwrap().pc -= 1;
                            counters.ir_ops_executed += ops_ran - 1;
                            return Ok(StepSignal::FuelSuspended);
                        }
                        self.fuel -= cost;
                        *fuel_spent = fuel_spent.saturating_add(cost.max(0) as u64);
                    } else {
                        self.fuel -= cost;
                        if self.fuel < 0 {
                            counters.ir_ops_executed += ops_ran;
                            return Err(self.trap());
                        }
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
                            return Ok(StepSignal::Turn(turn));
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
                            return Ok(StepSignal::Turn(turn));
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
                        self.memory.resize((cur + d) as usize * PAGE_SIZE, 0);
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
}

impl HostDispatch for CoreHost<'_> {
    fn call(&mut self, inst: &mut dyn Instance, module: &str, field: &str, args: &[u64]) -> Result<u32, Stop> {
        let mut sp = CoreSpawner { ctx: self.ctx.clone() };
        self.proc.call(self.sh, &mut sp, inst, module, field, args)
    }
}

struct JobProcess {
    program: Rc<CompiledModule>,
    budget: Option<usize>,
    process: Process,
    live: Option<LiveInstance>,
}

impl JobProcess {
    fn new(program: Rc<CompiledModule>, budget: Option<usize>, process: Process) -> Self {
        Self { program, budget, process, live: None }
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
        let mut counters = core::mem::take(&mut *self.ctx.counters.borrow_mut());
        let ran = loop {
            let mut host = CoreHost { sh: &mut self.sh, proc: &mut proc.process, ctx: self.ctx.clone() };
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
            // No program starts threads on this engine (`Instance::has_threads`)
            Turn::Again | Turn::After | Turn::Ended | Turn::Killed => {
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
                self.sh.exec_signals(pid as i32);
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
            }
            Turn::Fork { pid_out } => {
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
        self.sh.fork_signals(pid as i32, child as i32);
        self.procs.insert(
            child,
            JobProcess {
                program: parent.program.clone(),
                budget: parent.budget,
                process: child_process,
                live: Some(child_live),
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

// --- Merkle-Paged Resident Quantum Continuation Engine (`chronolog-wasi-quantum-step/v1`) ---

pub use quantum::{
    checkpoint_root, decode_checkpoint, decode_quantum_witness, decode_quantum_witness_v2,
    encode_checkpoint, encode_quantum_witness, encode_quantum_witness_v2, merkle_ram_root,
    run_quantum_step, run_quantum_step_with_drive, LiveSnapshot, PendingImportSnapshot,
    QuantumOutcome, QuantumStepResult, QuantumWitness, QuantumWitnessV2, EMPTY_PAGE_HASH,
    QUANTUM_STEP_JOURNAL_FORMAT, QUANTUM_WITNESS_MAGIC, QUANTUM_WITNESS_V2_MAGIC, RAM_PAGE_BYTES,
};

/// `#![no_std]` continuation quantum executor + sparse 4 KiB Merkle linear memory.
///
/// Executes real compiled Wasm instructions in bounded fuel slices (`max_step_fuel`), pausing
/// cleanly at an exact instruction boundary (`QuantumOutcome::Suspended`), committing linear
/// memory via a sparse binary SHA-256 Merkle tree over 4 KiB pages (`merkle_ram_root`) and all
/// remaining live VM state via a canonical snapshot (`checkpoint_root`), and emitting canonical
/// `chronolog-wasi-quantum-step/v1` JSON journals directly consumable by `wasi-sp1-aggregator`
/// (`CHCH`) and `wasi-sp1-verifier`.
pub mod quantum {
    use super::*;
    use chronolog_wasi_proof_core::cas::{blob_dag_hash, cas_ref, domain_hash, hex};

    pub const RAM_PAGE_BYTES: usize = 4096;
    pub const QUANTUM_STEP_JOURNAL_FORMAT: &str = "chronolog-wasi-quantum-step/v1";
    pub const QUANTUM_WITNESS_MAGIC: &[u8; 4] = b"CHQW";
    pub const QUANTUM_WITNESS_V2_MAGIC: &[u8; 4] = b"CHQ2";
    pub const QUANTUM_CKPT_MAGIC: &[u8; 4] = b"CQCK";
    pub const QUANTUM_CKPT_VERSION: u32 = 1;
    pub const QUANTUM_CKPT_VERSION_V2: u32 = 2;

    pub const QUANTUM_PAGE_DOMAIN: &str = "chronolog-wasi-quantum-page/v1";
    pub const QUANTUM_NODE_DOMAIN: &str = "chronolog-wasi-quantum-node/v1";
    pub const QUANTUM_CKPT_DOMAIN: &str = "chronolog-wasi-quantum-ckpt/v1";
    pub const QUANTUM_INPUT_DOMAIN: &str = "chronolog-wasi-quantum-input/v1";
    pub const QUANTUM_INPUT_V2_DOMAIN: &str = "chronolog-wasi-quantum-input/v2";
    pub const QUANTUM_DRIVE_DOMAIN: &str = "chronolog-wasi-quantum-drive/v1";
    pub const QUANTUM_OUT_DOMAIN: &str = "chronolog-wasi-quantum-out/v1";
    pub const QUANTUM_STREAM_DOMAIN: &str = "chronolog-wasi-quantum-stream/v1";

    /// Precomputed `domain_hash("chronolog-wasi-quantum-page/v1", &[0u8; 4096])` so zero pages
    /// incur zero SHA-256 compressions inside SP1.
    pub const EMPTY_PAGE_HASH: [u8; 32] = [
        0x17, 0xf9, 0xef, 0xf1, 0xb8, 0xc4, 0x9b, 0xb0, 0x54, 0xe9, 0x77, 0xa5, 0x3c, 0xdc, 0xe8,
        0x47, 0x12, 0x54, 0x28, 0xe6, 0x8d, 0x82, 0x55, 0x05, 0x75, 0x4f, 0x4d, 0x5b, 0x8d, 0x2a,
        0xda, 0x43,
    ];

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
    const WASI_PREOPEN_MNT_FD: i32 = 3;
    const MAX_QUANTUM_FDS: u32 = 1024;
    const WASI_RO_FILE_RIGHTS: u64 = (1 << 1) | (1 << 2) | (1 << 5) | (1 << 7) | (1 << 21);
    const WASI_RO_DIR_RIGHTS: u64 = WASI_RO_FILE_RIGHTS | (1 << 13) | (1 << 14) | (1 << 18);

    /// Pure `#![no_std]` FIPS 180-4 SHA-256 (avoids adding a new direct dependency to `compiler/Cargo.toml`).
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

    /// Normalize a caller-supplied `/mnt` drive key (e.g. `"foo/bar.txt"`, `"/foo/bar.txt"`,
    /// `"/mnt/foo/bar.txt"`) into canonical `"/mnt/foo/bar.txt"`.
    fn normalize_drive_key(raw: &str) -> Result<String, String> {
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

    /// Resolve a guest `path_open` path relative to `/mnt` (preopen `fd = 3`), enforcing read-only
    /// containment under `/mnt`.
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

    #[inline]
    fn is_all_zero(bytes: &[u8]) -> bool {
        let mut chunks = bytes.chunks_exact(8);
        for c in chunks.by_ref() {
            if u64::from_ne_bytes(c.try_into().unwrap()) != 0 {
                return false;
            }
        }
        chunks.remainder().iter().all(|&b| b == 0)
    }

    #[inline]
    fn merkle_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(left);
        buf[32..].copy_from_slice(right);
        domain_hash(QUANTUM_NODE_DOMAIN, &buf)
    }

    /// Deterministic binary SHA-256 Merkle root over 4 KiB (`4096`-byte) linear memory pages,
    /// padded to the next power-of-two pages (minimum 1 page).
    ///
    /// Sparse: all-zero 4 KiB pages and all-zero subtrees use [`EMPTY_PAGE_HASH`] without hashing
    /// zero bytes, running in `O(non_zero_pages * log(total_pages))` SHA-256 calls.
    pub fn merkle_ram_root(mem: &[u8]) -> [u8; 32] {
        let raw_pages = mem.len().div_ceil(RAM_PAGE_BYTES).max(1);
        let tree_pages = raw_pages.next_power_of_two();
        let height = tree_pages.trailing_zeros() as usize;

        let mut level: Vec<(usize, [u8; 32])> = Vec::new();
        for (page_idx, chunk) in mem.chunks(RAM_PAGE_BYTES).enumerate() {
            if is_all_zero(chunk) {
                continue;
            }
            let leaf = if chunk.len() == RAM_PAGE_BYTES {
                domain_hash(QUANTUM_PAGE_DOMAIN, chunk)
            } else {
                let mut padded = [0u8; RAM_PAGE_BYTES];
                padded[..chunk.len()].copy_from_slice(chunk);
                domain_hash(QUANTUM_PAGE_DOMAIN, &padded)
            };
            level.push((page_idx, leaf));
        }

        let mut empty = EMPTY_PAGE_HASH;
        for _ in 0..height {
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            let mut i = 0;
            while i < level.len() {
                let (idx, hash) = level[i];
                let parent = idx >> 1;
                if idx & 1 == 0 {
                    let right = if i + 1 < level.len() && level[i + 1].0 == idx + 1 {
                        i += 2;
                        level[i - 1].1
                    } else {
                        i += 1;
                        empty
                    };
                    next.push((parent, merkle_node_hash(&hash, &right)));
                } else {
                    i += 1;
                    next.push((parent, merkle_node_hash(&empty, &hash)));
                }
            }
            level = next;
            empty = merkle_node_hash(&empty, &empty);
        }

        level.first().map_or(empty, |&(_, h)| h)
    }

    /// Snapshot of a pending cooperative import call inside [`LiveSnapshot`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PendingImportSnapshot {
        pub import_idx: u32,
        pub args: Vec<u64>,
        pub ret_slot: Option<u32>,
        pub answer: Option<u32>,
    }

    /// Complete deterministic snapshot of live VM state outside linear memory.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct LiveSnapshot {
        pub memory_len: u64,
        pub started: bool,
        pub halted: bool,
        pub exit_code: Option<i32>,
        pub depth: i64,
        pub grow_refused: bool,
        pub globals: Vec<Val>,
        pub tables: Vec<Vec<Option<u32>>>,
        pub dropped_data: Vec<bool>,
        pub slots: Vec<Val>,
        pub frames: Vec<CoroutineFrame>,
        pub pending_import: Option<PendingImportSnapshot>,
        pub stdin_buf: Vec<u8>,
        pub stdout_hash: [u8; 32],
        pub stderr_hash: [u8; 32],
        /// Open read-only `/mnt` file descriptors (`fd >= 4 -> (canonical_path, offset)`).
        pub open_fds: BTreeMap<u32, (String, u64)>,
    }

    impl LiveSnapshot {
        /// Active `(func_idx, pc)` at the top of the call stack, if any.
        pub fn active_pc(&self) -> Option<(usize, usize)> {
            self.frames.last().map(|f| (f.func_idx, f.pc))
        }
    }

    impl LiveInstance {
        /// Capture all live VM state outside linear memory into a canonical [`LiveSnapshot`].
        pub fn to_snapshot(
            &self,
            halted: bool,
            exit_code: Option<i32>,
            stdin_buf: Vec<u8>,
            stdout_hash: [u8; 32],
            stderr_hash: [u8; 32],
        ) -> LiveSnapshot {
            self.to_snapshot_with_fds(
                halted,
                exit_code,
                stdin_buf,
                stdout_hash,
                stderr_hash,
                BTreeMap::new(),
            )
        }

        /// Capture all live VM state outside linear memory, including open `/mnt` file descriptors.
        pub fn to_snapshot_with_fds(
            &self,
            halted: bool,
            exit_code: Option<i32>,
            stdin_buf: Vec<u8>,
            stdout_hash: [u8; 32],
            stderr_hash: [u8; 32],
            open_fds: BTreeMap<u32, (String, u64)>,
        ) -> LiveSnapshot {
            LiveSnapshot {
                memory_len: self.memory.len() as u64,
                started: self.started,
                halted,
                exit_code,
                depth: self.depth,
                grow_refused: self.grow_refused,
                globals: self.globals.clone(),
                tables: self.tables.clone(),
                dropped_data: self.dropped_data.clone(),
                slots: self.slots.clone(),
                frames: self.frames.clone(),
                pending_import: self.pending_import.as_ref().map(|p| PendingImportSnapshot {
                    import_idx: p.import_idx as u32,
                    args: p.args.clone(),
                    ret_slot: p.ret_slot.map(|s| s as u32),
                    answer: p.answer,
                }),
                stdin_buf,
                stdout_hash,
                stderr_hash,
                open_fds,
            }
        }

        /// Restore a [`LiveInstance`] from linear memory bytes and a validated [`LiveSnapshot`].
        pub fn from_snapshot(
            module: Rc<CompiledModule>,
            memory: Vec<u8>,
            snap: &LiveSnapshot,
        ) -> Result<Self, String> {
            if memory.len() as u64 != snap.memory_len {
                return Err(String::from("QUANTUM_SNAPSHOT_MEMORY_LEN_MISMATCH"));
            }
            match &module.memory {
                None => {
                    if !memory.is_empty() {
                        return Err(String::from("QUANTUM_SNAPSHOT_UNEXPECTED_MEMORY"));
                    }
                }
                Some(m) => {
                    if !memory.len().is_multiple_of(PAGE_SIZE) {
                        return Err(String::from("QUANTUM_SNAPSHOT_UNALIGNED_MEMORY"));
                    }
                    let pages = memory.len() / PAGE_SIZE;
                    if pages < m.initial_pages as usize || pages > m.max_pages as usize {
                        return Err(String::from("QUANTUM_SNAPSHOT_MEMORY_PAGES_OOB"));
                    }
                }
            }
            if snap.depth < 0 || snap.depth > WASM_MAX_CALL_DEPTH {
                return Err(String::from("QUANTUM_SNAPSHOT_DEPTH_OOB"));
            }
            if snap.globals.len() != module.globals.len() {
                return Err(String::from("QUANTUM_SNAPSHOT_GLOBALS_LEN"));
            }
            for (g, v) in module.globals.iter().zip(snap.globals.iter()) {
                let ok = matches!(
                    (g.ty, v),
                    (ValType::I32, Val::I32(_))
                        | (ValType::I64, Val::I64(_))
                        | (ValType::F32, Val::F32(_))
                        | (ValType::F64, Val::F64(_))
                        | (ValType::V128, Val::V128(_))
                        | (ValType::FuncRef, Val::FuncRef(_))
                        | (ValType::ExternRef, Val::ExternRef(_))
                );
                if !ok {
                    return Err(String::from("QUANTUM_SNAPSHOT_GLOBAL_TYPE"));
                }
            }
            if snap.tables.len() != module.tables.len() {
                return Err(String::from("QUANTUM_SNAPSHOT_TABLES_LEN"));
            }
            let total_funcs = module.func_type_indices.len();
            for (tdef, t) in module.tables.iter().zip(snap.tables.iter()) {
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
            if snap.dropped_data.len() != module.data_segments.len() {
                return Err(String::from("QUANTUM_SNAPSHOT_DROPPED_DATA_LEN"));
            }
            for (fi, frame) in snap.frames.iter().enumerate() {
                let Some(func) = module.funcs.get(frame.func_idx) else {
                    return Err(String::from("QUANTUM_SNAPSHOT_FRAME_FUNC_OOB"));
                };
                if frame.pc > func.ops.len() {
                    return Err(String::from("QUANTUM_SNAPSHOT_FRAME_PC_OOB"));
                }
                if frame.slot_count != func.frame_slots as usize {
                    return Err(String::from("QUANTUM_SNAPSHOT_FRAME_SLOTS"));
                }
                if frame.depth_weight != func.depth_weight {
                    return Err(String::from("QUANTUM_SNAPSHOT_FRAME_DEPTH_WEIGHT"));
                }
                if frame
                    .slot_base
                    .checked_add(frame.slot_count)
                    .is_none_or(|end| end > snap.slots.len())
                {
                    return Err(String::from("QUANTUM_SNAPSHOT_SLOT_RANGE_OOB"));
                }
                if fi > 0
                    && frame
                        .caller_ret_base
                        .checked_add(frame.caller_ret_count)
                        .is_none_or(|end| end > snap.slots.len())
                {
                    return Err(String::from("QUANTUM_SNAPSHOT_CALLER_RET_OOB"));
                }
            }
            let pending_import = match &snap.pending_import {
                None => None,
                Some(p) => {
                    if (p.import_idx as usize) >= module.imports.len() {
                        return Err(String::from("QUANTUM_SNAPSHOT_PENDING_IMPORT_OOB"));
                    }
                    if let Some(slot) = p.ret_slot {
                        if (slot as usize) >= snap.slots.len() {
                            return Err(String::from("QUANTUM_SNAPSHOT_PENDING_SLOT_OOB"));
                        }
                    }
                    Some(PendingImport {
                        import_idx: p.import_idx as usize,
                        args: p.args.clone(),
                        ret_slot: p.ret_slot.map(|s| s as usize),
                        answer: p.answer,
                    })
                }
            };
            Ok(Self {
                module,
                memory,
                globals: snap.globals.clone(),
                tables: snap.tables.clone(),
                dropped_data: snap.dropped_data.clone(),
                slots: snap.slots.clone(),
                frames: snap.frames.clone(),
                fuel: 0,
                depth: snap.depth,
                grow_refused: snap.grow_refused,
                pending_import,
                started: snap.started,
            })
        }
    }

    fn write_opt_u32(out: &mut Vec<u8>, v: Option<u32>) {
        match v {
            None => out.push(0),
            Some(x) => {
                out.push(1);
                out.extend_from_slice(&x.to_le_bytes());
            }
        }
    }

    fn write_val(out: &mut Vec<u8>, v: Val) {
        match v {
            Val::I32(x) => {
                out.push(0);
                out.extend_from_slice(&x.to_le_bytes());
            }
            Val::I64(x) => {
                out.push(1);
                out.extend_from_slice(&x.to_le_bytes());
            }
            Val::F32(b) => {
                out.push(2);
                out.extend_from_slice(&b.to_le_bytes());
            }
            Val::F64(b) => {
                out.push(3);
                out.extend_from_slice(&b.to_le_bytes());
            }
            Val::V128(b) => {
                out.push(4);
                out.extend_from_slice(&b);
            }
            Val::FuncRef(r) => {
                out.push(5);
                write_opt_u32(out, r);
            }
            Val::ExternRef(r) => {
                out.push(6);
                write_opt_u32(out, r);
            }
        }
    }

    /// Deterministic canonical binary encoding of [`LiveSnapshot`].
    ///
    /// Emits `CQCK` v1 bytes identically when `open_fds` is empty (preserving exact backward
    /// compatibility with existing `CHQW` chains), and `CQCK` v2 with canonical sorted
    /// `(fd, path, offset)` entries whenever open `/mnt` descriptors exist.
    pub fn encode_checkpoint(snap: &LiveSnapshot) -> Vec<u8> {
        let version = if snap.open_fds.is_empty() {
            QUANTUM_CKPT_VERSION
        } else {
            QUANTUM_CKPT_VERSION_V2
        };
        let mut out = Vec::with_capacity(
            128 + snap.globals.len() * 9
                + snap.slots.len() * 9
                + snap.frames.len() * 32
                + snap.stdin_buf.len()
                + snap.open_fds.len() * 32,
        );
        out.extend_from_slice(QUANTUM_CKPT_MAGIC);
        out.extend_from_slice(&version.to_le_bytes());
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
        for &g in &snap.globals {
            write_val(&mut out, g);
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

        out.extend_from_slice(&(snap.slots.len() as u32).to_le_bytes());
        for &s in &snap.slots {
            write_val(&mut out, s);
        }

        out.extend_from_slice(&(snap.frames.len() as u32).to_le_bytes());
        for f in &snap.frames {
            out.extend_from_slice(&(f.func_idx as u32).to_le_bytes());
            out.extend_from_slice(&(f.pc as u32).to_le_bytes());
            out.extend_from_slice(&(f.slot_base as u32).to_le_bytes());
            out.extend_from_slice(&(f.slot_count as u32).to_le_bytes());
            out.extend_from_slice(&(f.caller_ret_base as u32).to_le_bytes());
            out.extend_from_slice(&(f.caller_ret_count as u32).to_le_bytes());
            out.extend_from_slice(&f.depth_weight.to_le_bytes());
        }

        match &snap.pending_import {
            None => out.push(0),
            Some(p) => {
                out.push(1);
                out.extend_from_slice(&p.import_idx.to_le_bytes());
                out.extend_from_slice(&(p.args.len() as u32).to_le_bytes());
                for &a in &p.args {
                    out.extend_from_slice(&a.to_le_bytes());
                }
                write_opt_u32(&mut out, p.ret_slot);
                write_opt_u32(&mut out, p.answer);
            }
        }

        out.extend_from_slice(&(snap.stdin_buf.len() as u32).to_le_bytes());
        out.extend_from_slice(&snap.stdin_buf);
        out.extend_from_slice(&snap.stdout_hash);
        out.extend_from_slice(&snap.stderr_hash);
        if !snap.open_fds.is_empty() {
            out.extend_from_slice(&(snap.open_fds.len() as u32).to_le_bytes());
            for (&fd, (path, offset)) in &snap.open_fds {
                out.extend_from_slice(&fd.to_le_bytes());
                out.extend_from_slice(&(path.len() as u32).to_le_bytes());
                out.extend_from_slice(path.as_bytes());
                out.extend_from_slice(&offset.to_le_bytes());
            }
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
                .ok_or_else(|| String::from("QUANTUM_BIN_OVERFLOW"))?;
            let slice = self
                .bytes
                .get(self.pos..end)
                .ok_or_else(|| String::from("QUANTUM_BIN_TRUNCATED"))?;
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
                _ => Err(String::from("QUANTUM_BIN_INVALID_OPTION")),
            }
        }
        fn val(&mut self) -> Result<Val, String> {
            match self.u8()? {
                0 => Ok(Val::I32(self.i32()?)),
                1 => Ok(Val::I64(self.i64()?)),
                2 => Ok(Val::F32(self.u32()?)),
                3 => Ok(Val::F64(self.u64()?)),
                4 => Ok(Val::V128(self.take(16)?.try_into().unwrap())),
                5 => Ok(Val::FuncRef(self.opt_u32()?)),
                6 => Ok(Val::ExternRef(self.opt_u32()?)),
                _ => Err(String::from("QUANTUM_BIN_INVALID_VAL")),
            }
        }
        fn bytes_u32(&mut self) -> Result<&'a [u8], String> {
            let len = self.u32()? as usize;
            self.take(len)
        }
    }

    /// Decode a canonical checkpoint produced by [`encode_checkpoint`] (supports both v1 and v2).
    pub fn decode_checkpoint(bytes: &[u8]) -> Result<LiveSnapshot, String> {
        let mut r = BinReader::new(bytes);
        if r.take(4)? != QUANTUM_CKPT_MAGIC {
            return Err(String::from("QUANTUM_CKPT_BAD_MAGIC"));
        }
        let version = r.u32()?;
        if version != QUANTUM_CKPT_VERSION && version != QUANTUM_CKPT_VERSION_V2 {
            return Err(String::from("QUANTUM_CKPT_BAD_VERSION"));
        }
        let memory_len = r.u64()?;
        let flags = r.u8()?;
        if flags & !0x0f != 0 {
            return Err(String::from("QUANTUM_CKPT_BAD_FLAGS"));
        }
        let started = (flags & 1) != 0;
        let halted = (flags & 2) != 0;
        let grow_refused = (flags & 4) != 0;
        let exit_code = if (flags & 8) != 0 { Some(r.i32()?) } else { None };
        let depth = r.i64()?;

        let globals_len = r.u32()? as usize;
        let mut globals = Vec::with_capacity(globals_len.min(4096));
        for _ in 0..globals_len {
            globals.push(r.val()?);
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
                _ => return Err(String::from("QUANTUM_CKPT_BAD_BOOL")),
            }
        }

        let slots_len = r.u32()? as usize;
        let mut slots = Vec::with_capacity(slots_len.min(65536));
        for _ in 0..slots_len {
            slots.push(r.val()?);
        }

        let frames_len = r.u32()? as usize;
        let mut frames = Vec::with_capacity(frames_len.min(4096));
        for _ in 0..frames_len {
            frames.push(CoroutineFrame {
                func_idx: r.u32()? as usize,
                pc: r.u32()? as usize,
                slot_base: r.u32()? as usize,
                slot_count: r.u32()? as usize,
                caller_ret_base: r.u32()? as usize,
                caller_ret_count: r.u32()? as usize,
                depth_weight: r.i64()?,
            });
        }

        let pending_import = match r.u8()? {
            0 => None,
            1 => {
                let import_idx = r.u32()?;
                let args_len = r.u32()? as usize;
                let mut args = Vec::with_capacity(args_len.min(64));
                for _ in 0..args_len {
                    args.push(r.u64()?);
                }
                let ret_slot = r.opt_u32()?;
                let answer = r.opt_u32()?;
                Some(PendingImportSnapshot { import_idx, args, ret_slot, answer })
            }
            _ => return Err(String::from("QUANTUM_CKPT_BAD_PENDING")),
        };

        let stdin_buf = r.bytes_u32()?.to_vec();
        let stdout_hash: [u8; 32] = r.take(32)?.try_into().unwrap();
        let stderr_hash: [u8; 32] = r.take(32)?.try_into().unwrap();

        let mut open_fds = BTreeMap::new();
        if version == QUANTUM_CKPT_VERSION_V2 {
            let count = r.u32()? as usize;
            if count == 0 || count > MAX_QUANTUM_FDS as usize {
                return Err(String::from("QUANTUM_CKPT_BAD_FD_COUNT"));
            }
            let mut prev_fd: Option<u32> = None;
            for _ in 0..count {
                let fd = r.u32()?;
                if !(4..MAX_QUANTUM_FDS).contains(&fd) {
                    return Err(String::from("QUANTUM_CKPT_FD_OOB"));
                }
                if prev_fd.is_some_and(|p| fd <= p) {
                    return Err(String::from("QUANTUM_CKPT_FD_ORDER"));
                }
                prev_fd = Some(fd);
                let path_bytes = r.bytes_u32()?;
                let path = core::str::from_utf8(path_bytes)
                    .map_err(|_| String::from("QUANTUM_CKPT_FD_BAD_UTF8"))?;
                let norm = normalize_drive_key(path)?;
                if norm != path {
                    return Err(String::from("QUANTUM_CKPT_FD_NONCANONICAL_PATH"));
                }
                let offset = r.u64()?;
                if offset > i64::MAX as u64 {
                    return Err(String::from("QUANTUM_CKPT_FD_OFFSET_OOB"));
                }
                open_fds.insert(fd, (norm, offset));
            }
        }

        if r.pos != bytes.len() {
            return Err(String::from("QUANTUM_CKPT_TRAILING_BYTES"));
        }

        Ok(LiveSnapshot {
            memory_len,
            started,
            halted,
            exit_code,
            depth,
            grow_refused,
            globals,
            tables,
            dropped_data,
            slots,
            frames,
            pending_import,
            stdin_buf,
            stdout_hash,
            stderr_hash,
            open_fds,
        })
    }

    /// Domain-separated SHA-256 commitment to canonical checkpoint bytes.
    pub fn checkpoint_root(bytes: &[u8]) -> [u8; 32] {
        domain_hash(QUANTUM_CKPT_DOMAIN, bytes)
    }

    fn chain_stream_hash(prev: [u8; 32], chunk: &[u8]) -> [u8; 32] {
        if chunk.is_empty() {
            return prev;
        }
        let mut buf = Vec::with_capacity(32 + chunk.len());
        buf.extend_from_slice(&prev);
        buf.extend_from_slice(chunk);
        domain_hash(QUANTUM_STREAM_DOMAIN, &buf)
    }

    fn compute_outputs_digest(outcome: &QuantumOutcome, stdout: &[u8], stderr: &[u8]) -> [u8; 32] {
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

    /// Deterministic WASI + `chronolog_proc.sha256` host for bounded single-quantum execution,
    /// including read-only `/mnt` preopen (`fd = 3`) with persistent open file descriptors.
    struct QuantumHost {
        stdin: Vec<u8>,
        stdin_pos: usize,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        drive_files: BTreeMap<String, Vec<u8>>,
        open_fds: BTreeMap<u32, (String, u64)>,
    }

    impl QuantumHost {
        fn alloc_fd(&self) -> Option<u32> {
            (4..MAX_QUANTUM_FDS).find(|fd| !self.open_fds.contains_key(fd))
        }
    }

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

    impl HostDispatch for QuantumHost {
        fn call(
            &mut self,
            inst: &mut dyn Instance,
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
                        let mem = inst.memory();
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
                    _ => Err(Stop::Unsupported(alloc::format!("{module}.{field}"))),
                };
            }
            if module != "wasi_snapshot_preview1" {
                return Err(Stop::Unsupported(alloc::format!("{module}.{field}")));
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
                    let mem = inst.memory();
                    let dst = mem.get_mut(start..end).ok_or(Stop::Trapped)?;
                    dst.fill(0);
                    dst[0] = 0; // __WASI_PREOPENTYPE_DIR
                    dst[4..8].copy_from_slice(&(4u32).to_le_bytes()); // "/mnt".len()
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
                    let mem = inst.memory();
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
                    let path_raw = {
                        let mem = inst.memory();
                        let slice = mem.get(path_ptr..path_end).ok_or(Stop::Trapped)?;
                        match core::str::from_utf8(slice) {
                            Ok(s) => String::from(s),
                            Err(_) => return Ok(WASI_ERRNO_INVAL),
                        }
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
                    mem_write_u32(inst.memory(), out_fd_ptr, new_fd)?;
                    self.open_fds.insert(new_fd, (resolved, 0));
                    Ok(WASI_ERRNO_SUCCESS)
                }
                "fd_read" => {
                    let fd = arg_u32(0)? as i32;
                    let iovs_ptr = arg_u32(1)?;
                    let iovs_len = arg_u32(2)?;
                    let nread_ptr = arg_u32(3)?;
                    if fd == 0 {
                        let mem = inst.memory();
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
                    let mem = inst.memory();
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
                    let mem = inst.memory();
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
                    mem_write_u64(inst.memory(), newoffset_ptr, *offset)?;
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
                    mem_write_u64(inst.memory(), offset_ptr, *offset)?;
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
                    let mem = inst.memory();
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
                    let mem = inst.memory();
                    mem_write_u32(mem, count_ptr, 0)?;
                    mem_write_u32(mem, buf_size_ptr, 0)?;
                    Ok(WASI_ERRNO_SUCCESS)
                }
                "args_get" | "environ_get" | "sched_yield" => Ok(WASI_ERRNO_SUCCESS),
                "clock_time_get" => {
                    let time_out_ptr = arg_u32(2)?;
                    mem_write_u64(inst.memory(), time_out_ptr, 0)?;
                    Ok(WASI_ERRNO_SUCCESS)
                }
                "clock_res_get" => {
                    let res_out_ptr = arg_u32(1)?;
                    mem_write_u64(inst.memory(), res_out_ptr, 1_000_000)?;
                    Ok(WASI_ERRNO_SUCCESS)
                }
                "fd_fdstat_get" => {
                    let fd = arg_u32(0)? as i32;
                    let buf_ptr = arg_u32(1)? as usize;
                    let end = buf_ptr.checked_add(24).ok_or(Stop::Trapped)?;
                    if (0..=2).contains(&fd) {
                        let mem = inst.memory();
                        let dst = mem.get_mut(buf_ptr..end).ok_or(Stop::Trapped)?;
                        dst.fill(0);
                        dst[0] = WASI_FILETYPE_CHARACTER_DEVICE;
                        Ok(WASI_ERRNO_SUCCESS)
                    } else if fd == WASI_PREOPEN_MNT_FD {
                        let mem = inst.memory();
                        let dst = mem.get_mut(buf_ptr..end).ok_or(Stop::Trapped)?;
                        dst.fill(0);
                        dst[0] = WASI_FILETYPE_DIRECTORY;
                        dst[8..16].copy_from_slice(&WASI_RO_DIR_RIGHTS.to_le_bytes());
                        dst[16..24].copy_from_slice(&WASI_RO_FILE_RIGHTS.to_le_bytes());
                        Ok(WASI_ERRNO_SUCCESS)
                    } else if fd >= 4 && self.open_fds.contains_key(&(fd as u32)) {
                        let mem = inst.memory();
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
                    let mem = inst.memory();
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
                _ => Err(Stop::Unsupported(alloc::format!("{module}.{field}"))),
            }
        }
    }

    /// Outcome of one bounded execution quantum.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum QuantumOutcome {
        Suspended,
        Exited(i32),
        Trapped,
        StackExhausted,
        ModuleRejected,
    }

    /// Complete output of [`run_quantum_step`], including the canonical `chronolog-wasi-quantum-step/v1`
    /// journal, next linear memory + checkpoint, and per-quantum stdout/stderr.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct QuantumStepResult {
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

    #[allow(clippy::too_many_arguments)]
    fn build_quantum_journal(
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
        // Exact alphabetical key order matching `stableJson`, `wasi-sp1-verifier`, and `wasi-sp1-aggregator` (`CHCH`):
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

    /// Execute one bounded Wasm continuation quantum (`max_step_fuel`) over sparse 4 KiB Merkle
    /// linear memory and canonical VM checkpoints (with an empty read-only `/mnt` drive).
    ///
    /// - On `step_index == 0`: instantiates a fresh [`LiveInstance`], computes `prev_ram_root`
    ///   and `prev_checkpoint_root` from the initial instantiated state (accepting either empty
    ///   `prev_ram` or exact initial linear memory bytes, and requiring `prev_checkpoint` to be
    ///   `None` or empty).
    /// - On `step_index > 0`: restores [`LiveInstance`] from `(prev_ram, prev_checkpoint)`,
    ///   computing `prev_ram_root = merkle_ram_root(prev_ram)` and
    ///   `prev_checkpoint_root = checkpoint_root(prev_checkpoint)`.
    pub fn run_quantum_step(
        module: &[u8],
        max_memory_bytes: u64,
        step_index: u64,
        max_step_fuel: u64,
        prev_ram: &[u8],
        prev_checkpoint: Option<&[u8]>,
        stdin_chunk: &[u8],
    ) -> Result<QuantumStepResult, String> {
        run_quantum_step_with_drive(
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

    /// Execute one bounded Wasm continuation quantum with an optional read-only `/mnt` drive
    /// (`drive_files`: map of file paths under `/mnt` to bytes), persisting open file descriptors
    /// across `CQCK` checkpoints.
    #[allow(clippy::too_many_arguments)]
    pub fn run_quantum_step_with_drive(
        module: &[u8],
        max_memory_bytes: u64,
        step_index: u64,
        max_step_fuel: u64,
        prev_ram: &[u8],
        prev_checkpoint: Option<&[u8]>,
        stdin_chunk: &[u8],
        drive_files: BTreeMap<String, Vec<u8>>,
    ) -> Result<QuantumStepResult, String> {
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
        let module_ref = cas_ref(&blob_dag_hash(module));
        let compiled = Rc::new(
            compile_module(module, max_memory_bytes, false, TargetArch::Rv64Im)
                .map_err(|stop| alloc::format!("QUANTUM_COMPILE_FAILED: {stop:?}"))?,
        );

        let (
            mut live,
            prev_ram_root,
            prev_checkpoint_root,
            mut stdin_buf,
            stdout_hash,
            stderr_hash,
            open_fds,
        ) = if step_index == 0 {
            if prev_checkpoint.is_some_and(|b| !b.is_empty()) {
                return Err(String::from("QUANTUM_STEP0_UNEXPECTED_CHECKPOINT"));
            }
            let live = LiveInstance::instantiate(compiled)
                .map_err(|stop| alloc::format!("QUANTUM_INSTANTIATE_FAILED: {stop:?}"))?;
            if !prev_ram.is_empty() && prev_ram != live.memory.as_slice() {
                return Err(String::from("QUANTUM_STEP0_RAM_MISMATCH"));
            }
            let prev_ram_root = merkle_ram_root(&live.memory);
            let init_snap =
                live.to_snapshot(false, None, Vec::new(), [0u8; 32], [0u8; 32]);
            let init_ckpt = encode_checkpoint(&init_snap);
            let prev_checkpoint_root = checkpoint_root(&init_ckpt);
            (
                live,
                prev_ram_root,
                prev_checkpoint_root,
                Vec::new(),
                [0u8; 32],
                [0u8; 32],
                BTreeMap::new(),
            )
        } else {
            let ckpt_bytes = prev_checkpoint
                .filter(|b| !b.is_empty())
                .ok_or_else(|| String::from("QUANTUM_MISSING_PREV_CHECKPOINT"))?;
            let snap = decode_checkpoint(ckpt_bytes)?;
            if snap.halted {
                return Err(String::from("QUANTUM_ALREADY_HALTED"));
            }
            for (path, _) in snap.open_fds.values() {
                if !normalized_drive.contains_key(path) {
                    return Err(String::from("QUANTUM_SNAPSHOT_OPEN_FD_MISSING_FILE"));
                }
            }
            let prev_ram_root = merkle_ram_root(prev_ram);
            let prev_checkpoint_root = checkpoint_root(ckpt_bytes);
            let live = LiveInstance::from_snapshot(compiled, prev_ram.to_vec(), &snap)?;
            (
                live,
                prev_ram_root,
                prev_checkpoint_root,
                snap.stdin_buf,
                snap.stdout_hash,
                snap.stderr_hash,
                snap.open_fds,
            )
        };

        stdin_buf.extend_from_slice(stdin_chunk);
        let mut host = QuantumHost {
            stdin: stdin_buf,
            stdin_pos: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            drive_files: normalized_drive,
            open_fds,
        };
        let mut counters = ExecCounters::default();
        let mut fuel_used = 0u64;
        live.fuel = max_step_fuel as i64;

        let outcome = match live.step_quantum(&mut host, &mut counters, &mut fuel_used) {
            Ok(StepSignal::FuelSuspended) => QuantumOutcome::Suspended,
            Ok(StepSignal::Turn(_)) => {
                return Err(String::from("QUANTUM_UNEXPECTED_COOPERATIVE_TURN"));
            }
            Err(End::Returned) => QuantumOutcome::Exited(0),
            Err(End::Stopped(Stop::Exit(code))) => QuantumOutcome::Exited(code),
            Err(End::Trap { depth, .. }) if depth > WASM_MAX_CALL_DEPTH => {
                QuantumOutcome::StackExhausted
            }
            Err(End::Trap { .. }) => QuantumOutcome::Trapped,
            Err(End::Rejected) => QuantumOutcome::ModuleRejected,
            Err(End::Stopped(other)) => {
                return Err(alloc::format!("QUANTUM_HOST_STOPPED: {other:?}"));
            }
        };

        let (halted, exit_code) = match outcome {
            QuantumOutcome::Suspended => (false, None),
            QuantumOutcome::Exited(code) => (true, Some(code)),
            QuantumOutcome::Trapped
            | QuantumOutcome::StackExhausted
            | QuantumOutcome::ModuleRejected => (true, None),
        };

        let unread_stdin = host.stdin[host.stdin_pos..].to_vec();
        let next_stdout_hash = chain_stream_hash(stdout_hash, &host.stdout);
        let next_stderr_hash = chain_stream_hash(stderr_hash, &host.stderr);
        let next_snap = live.to_snapshot_with_fds(
            halted,
            exit_code,
            unread_stdin,
            next_stdout_hash,
            next_stderr_hash,
            host.open_fds,
        );
        let next_checkpoint = encode_checkpoint(&next_snap);
        let next_checkpoint_root = checkpoint_root(&next_checkpoint);
        let next_ram = live.memory;
        let next_ram_root = merkle_ram_root(&next_ram);
        let input_digest = if host.drive_files.is_empty() {
            domain_hash(QUANTUM_INPUT_DOMAIN, stdin_chunk)
        } else {
            let drive_root = drive_files_root(&host.drive_files);
            let mut buf = Vec::with_capacity(4 + stdin_chunk.len() + 32);
            buf.extend_from_slice(&(stdin_chunk.len() as u32).to_le_bytes());
            buf.extend_from_slice(stdin_chunk);
            buf.extend_from_slice(&drive_root);
            domain_hash(QUANTUM_INPUT_V2_DOMAIN, &buf)
        };
        let outputs_digest = compute_outputs_digest(&outcome, &host.stdout, &host.stderr);

        let journal = build_quantum_journal(
            &module_ref,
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

        Ok(QuantumStepResult {
            journal,
            module_ref,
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
        })
    }

    /// Decoded `CHQW` SP1 quantum witness view borrowing directly from the input slice.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct QuantumWitness<'a> {
        pub max_memory_bytes: u64,
        pub step_index: u64,
        pub max_step_fuel: u64,
        pub module: &'a [u8],
        pub prev_ram: &'a [u8],
        pub prev_checkpoint: Option<&'a [u8]>,
        pub stdin_chunk: &'a [u8],
    }

    /// Decoded `CHQW` v1 or `CHQ2` v2 SP1 quantum witness (with optional read-only `/mnt` drive).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct QuantumWitnessV2<'a> {
        pub max_memory_bytes: u64,
        pub step_index: u64,
        pub max_step_fuel: u64,
        pub module: &'a [u8],
        pub prev_ram: &'a [u8],
        pub prev_checkpoint: Option<&'a [u8]>,
        pub stdin_chunk: &'a [u8],
        pub drive_files: BTreeMap<String, Vec<u8>>,
    }

    /// Encode a `CHQW` binary witness for the `wasi-sp1-quantum` SP1 guest.
    pub fn encode_quantum_witness(
        max_memory_bytes: u64,
        step_index: u64,
        max_step_fuel: u64,
        module: &[u8],
        prev_ram: &[u8],
        prev_checkpoint: Option<&[u8]>,
        stdin_chunk: &[u8],
    ) -> Vec<u8> {
        let ckpt = prev_checkpoint.unwrap_or(&[]);
        let mut out = Vec::with_capacity(
            4 + 24 + 16 + module.len() + prev_ram.len() + ckpt.len() + stdin_chunk.len(),
        );
        out.extend_from_slice(QUANTUM_WITNESS_MAGIC);
        out.extend_from_slice(&max_memory_bytes.to_le_bytes());
        out.extend_from_slice(&step_index.to_le_bytes());
        out.extend_from_slice(&max_step_fuel.to_le_bytes());
        out.extend_from_slice(&(module.len() as u32).to_le_bytes());
        out.extend_from_slice(module);
        out.extend_from_slice(&(prev_ram.len() as u32).to_le_bytes());
        out.extend_from_slice(prev_ram);
        out.extend_from_slice(&(ckpt.len() as u32).to_le_bytes());
        out.extend_from_slice(ckpt);
        out.extend_from_slice(&(stdin_chunk.len() as u32).to_le_bytes());
        out.extend_from_slice(stdin_chunk);
        out
    }

    /// Encode a `CHQ2` v2 binary witness with read-only `/mnt` drive files for `wasi-sp1-quantum`.
    #[allow(clippy::too_many_arguments)]
    pub fn encode_quantum_witness_v2(
        max_memory_bytes: u64,
        step_index: u64,
        max_step_fuel: u64,
        module: &[u8],
        prev_ram: &[u8],
        prev_checkpoint: Option<&[u8]>,
        stdin_chunk: &[u8],
        drive_files: &BTreeMap<String, Vec<u8>>,
    ) -> Vec<u8> {
        let ckpt = prev_checkpoint.unwrap_or(&[]);
        let drive_bytes: usize = drive_files
            .iter()
            .map(|(p, d)| 8 + p.len() + d.len())
            .sum();
        let mut out = Vec::with_capacity(
            4 + 24 + 16 + module.len() + prev_ram.len() + ckpt.len() + stdin_chunk.len() + 4 + drive_bytes,
        );
        out.extend_from_slice(QUANTUM_WITNESS_V2_MAGIC);
        out.extend_from_slice(&max_memory_bytes.to_le_bytes());
        out.extend_from_slice(&step_index.to_le_bytes());
        out.extend_from_slice(&max_step_fuel.to_le_bytes());
        out.extend_from_slice(&(module.len() as u32).to_le_bytes());
        out.extend_from_slice(module);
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

    /// Decode a `CHQW` binary witness for the `wasi-sp1-quantum` SP1 guest.
    pub fn decode_quantum_witness(bytes: &[u8]) -> Result<QuantumWitness<'_>, String> {
        let mut r = BinReader::new(bytes);
        if r.take(4)? != QUANTUM_WITNESS_MAGIC {
            return Err(String::from("QUANTUM_WITNESS_BAD_MAGIC"));
        }
        let max_memory_bytes = r.u64()?;
        let step_index = r.u64()?;
        let max_step_fuel = r.u64()?;
        let module = r.bytes_u32()?;
        let prev_ram = r.bytes_u32()?;
        let ckpt = r.bytes_u32()?;
        let stdin_chunk = r.bytes_u32()?;
        if r.pos != bytes.len() {
            return Err(String::from("QUANTUM_WITNESS_TRAILING_BYTES"));
        }
        Ok(QuantumWitness {
            max_memory_bytes,
            step_index,
            max_step_fuel,
            module,
            prev_ram,
            prev_checkpoint: if ckpt.is_empty() { None } else { Some(ckpt) },
            stdin_chunk,
        })
    }

    /// Decode either a `CHQW` v1 witness (empty drive) or a `CHQ2` v2 witness (with `/mnt` drive).
    pub fn decode_quantum_witness_v2(bytes: &[u8]) -> Result<QuantumWitnessV2<'_>, String> {
        let mut r = BinReader::new(bytes);
        let magic = r.take(4)?;
        let is_v2 = if magic == QUANTUM_WITNESS_MAGIC {
            false
        } else if magic == QUANTUM_WITNESS_V2_MAGIC {
            true
        } else {
            return Err(String::from("QUANTUM_WITNESS_BAD_MAGIC"));
        };
        let max_memory_bytes = r.u64()?;
        let step_index = r.u64()?;
        let max_step_fuel = r.u64()?;
        let module = r.bytes_u32()?;
        let prev_ram = r.bytes_u32()?;
        let ckpt = r.bytes_u32()?;
        let stdin_chunk = r.bytes_u32()?;
        let mut drive_files = BTreeMap::new();
        if is_v2 {
            let drive_count = r.u32()? as usize;
            for _ in 0..drive_count {
                let path_bytes = r.bytes_u32()?;
                let path = core::str::from_utf8(path_bytes)
                    .map_err(|_| String::from("QUANTUM_WITNESS_BAD_DRIVE_PATH_UTF8"))?;
                let data = r.bytes_u32()?.to_vec();
                if drive_files.insert(String::from(path), data).is_some() {
                    return Err(String::from("QUANTUM_WITNESS_DUPLICATE_DRIVE_PATH"));
                }
            }
        }
        if r.pos != bytes.len() {
            return Err(String::from("QUANTUM_WITNESS_TRAILING_BYTES"));
        }
        Ok(QuantumWitnessV2 {
            max_memory_bytes,
            step_index,
            max_step_fuel,
            module,
            prev_ram,
            prev_checkpoint: if ckpt.is_empty() { None } else { Some(ckpt) },
            stdin_chunk,
            drive_files,
        })
    }
}
