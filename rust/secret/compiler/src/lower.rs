//! From the form that Chronolog's frontend gives a module to the interpreter's. Each instruction becomes one, so that places stay the same.

use crate::Refused;
use chronolog_wasm_compiler::ir::{self, ConstExpr, I32BinOp, I32UnOp, I64BinOp, I64UnOp, LoadKind, StoreKind, ValType};
use chronolog_wasm_compiler::{compile_module, CompiledModule, TargetArch};
use chronolog_wires::{Bin, Func, Op, Program, Un};

pub struct Module {
    pub program: Program,
    /// Functions that others may call, by name.
    exports: Vec<(String, u32)>,
    signatures: Vec<(usize, usize)>,
    /// Of each function: some of its instructions, and where they are in the module.
    places: Vec<Vec<(u32, u32)>>,
}

impl Module {
    pub fn read(wasm: &[u8], max_memory: u64) -> Result<Module, Refused> {
        let from = compile_module(wasm, max_memory, false, TargetArch::PortableIr).map_err(|stop| Refused::Module(format!("{stop:?}")))?;
        lower(&from)
    }
    pub fn export(&self, name: &str, params: usize, results: usize) -> Result<u32, Refused> {
        let found = self.exports.iter().find(|(n, _)| n == name);
        let (_, func) = found.ok_or_else(|| Refused::Export(format!("it exports no function `{name}`")))?;
        if self.signatures[*func as usize] != (params, results) {
            return Err(Refused::Export(format!("`{name}` has to take {params} numbers and give {results}")));
        }
        Ok(*func)
    }
    pub fn name(&self, func: u32) -> String {
        match self.exports.iter().find(|(_, f)| *f == func) {
            Some((name, _)) => name.clone(),
            None => format!("function {func}"),
        }
    }
    /// For people: the function, and the last loop or call before the instruction as its byte in the module, which tools like `wasm-tools addr2line` turn into a line of source.
    pub fn place(&self, func: u32, pc: u32) -> String {
        let before = self.places[func as usize].iter().rev().find(|(op, _)| *op <= pc);
        match before {
            Some((_, at)) => format!("{}, instruction {pc}, after byte 0x{at:x}", self.name(func)),
            None => format!("{}, instruction {pc}", self.name(func)),
        }
    }
}

fn number(e: &ConstExpr, before: &[u64]) -> Option<u64> {
    match e {
        ConstExpr::I32(n) => Some(u64::from(*n as u32)),
        ConstExpr::I64(n) => Some(*n as u64),
        ConstExpr::GlobalGet(i) => before.get(*i as usize).copied(),
        _ => None,
    }
}

fn put<T: Copy>(to: &mut [T], at: usize, what: &[T]) -> Result<(), Refused> {
    match at.checked_add(what.len()) {
        Some(end) if end <= to.len() => {
            to[at..end].copy_from_slice(what);
            Ok(())
        }
        _ => Err(Refused::Module("its data or functions don't fit where it puts them".into())),
    }
}

fn lower(from: &CompiledModule) -> Result<Module, Refused> {
    if !from.header.segments_fit {
        return Err(Refused::Module("its data doesn't fit into its memory".into()));
    }
    // Two types with the same parameters and results are one
    let ty = |i: u32| from.types.iter().position(|t| *t == from.types[i as usize]).unwrap_or(i as usize) as u32;
    let whole: Vec<bool> = from.globals.iter().map(|g| matches!(g.ty, ValType::I32 | ValType::I64)).collect();
    let mut globals = Vec::new();
    for (g, whole) in from.globals.iter().zip(&whole) {
        let value = number(&g.init, &globals);
        if *whole && value.is_none() {
            return Err(Refused::Module("a global that begins with something unknown".into()));
        }
        // One of another type can't be read: see `GlobalGet`
        globals.push(value.unwrap_or(0));
    }
    let mut memory = vec![0u8; from.memory.as_ref().map_or(0, |m| m.initial_pages as usize * chronolog_wires::run::PAGE)];
    for data in &from.data_segments {
        let Some(offset) = &data.offset else { continue };
        let at = number(offset, &globals).ok_or_else(|| Refused::Module("data at an unknown place".into()))? as usize;
        put(&mut memory, at, &data.bytes)?;
    }
    let mut table: Vec<Option<u32>> = vec![None; from.tables.first().map_or(0, |t| t.initial as usize)];
    for part in &from.elements {
        let (Some(0), Some(offset)) = (part.table_idx, &part.offset) else { continue };
        let at = number(offset, &globals).ok_or_else(|| Refused::Module("functions at an unknown place".into()))? as usize;
        put(&mut table, at, &part.items)?;
    }
    let mut funcs = Vec::new();
    let mut places = Vec::new();
    for import in &from.imports {
        funcs.push(Func { ty: ty(import.type_idx), params: import.param_count, results: import.result_count, slots: import.param_count, ops: vec![Op::CallsOut], targets: Vec::new() });
        places.push(Vec::new());
    }
    for f in &from.funcs {
        let ops = f.ops.iter().map(|o| op(o, &ty, &whole)).collect();
        funcs.push(Func { ty: ty(f.type_idx), params: f.param_count, results: f.result_count, slots: f.frame_slots, ops, targets: f.br_tables.clone() });
        places.push(f.places.clone());
    }
    let signatures = funcs.iter().map(|f| (f.params as usize, f.results as usize)).collect();
    let exports = from.exports.iter().filter(|e| e.function).map(|e| (e.name.clone(), e.index)).collect();
    let program = Program { funcs, table, globals, memory, max_pages: from.memory.as_ref().map_or(0, |m| m.max_pages) };
    Ok(Module { program, exports, signatures, places })
}

fn op(o: &ir::Op, ty: &impl Fn(u32) -> u32, whole: &[bool]) -> Op {
    match *o {
        ir::Op::EnterDepth(_) | ir::Op::ExitDepth(_) | ir::Op::ChargeFuel(_) | ir::Op::ChargeFuelBulk(_) => Op::Nothing,
        ir::Op::ConstI32(dst, n) => Op::Const { dst, value: u64::from(n as u32) },
        ir::Op::ConstI64(dst, n) => Op::Const { dst, value: n as u64 },
        ir::Op::Copy(dst, src) => Op::Copy { dst, src },
        ir::Op::Select { dst, a, b, cond } => Op::Select { dst, a, b, cond },
        ir::Op::GlobalGet { dst, idx } if whole[idx as usize] => Op::GlobalGet { dst, idx },
        ir::Op::GlobalSet { idx, src } if whole[idx as usize] => Op::GlobalSet { idx, src },
        ir::Op::Br(target) => Op::Br { target },
        ir::Op::BrIf { cond, target } => Op::BrIf { cond, target, when: true },
        ir::Op::BrIfNot { cond, target } => Op::BrIf { cond, target, when: false },
        ir::Op::BrTable { idx, start, len, default } => Op::BrTable { idx, start, len, default },
        ir::Op::Return { src_base, count } => Op::Return { src: src_base, count },
        ir::Op::Trap(_) => Op::Trap,
        ir::Op::CallDirect { func, arg_base, ret_base, .. } => Op::Call { func, args: arg_base, rets: ret_base },
        ir::Op::CallIndirect { type_idx, table: 0, idx, arg_base, ret_base, .. } => Op::CallIndirect { ty: ty(type_idx), idx, args: arg_base, rets: ret_base },
        ir::Op::Load { kind, dst, addr, offset } => {
            let (bytes, signed, width) = match kind {
                LoadKind::I32 => (4, false, 32),
                LoadKind::I64 => (8, false, 64),
                LoadKind::I32Load8S => (1, true, 32),
                LoadKind::I32Load8U => (1, false, 32),
                LoadKind::I32Load16S => (2, true, 32),
                LoadKind::I32Load16U => (2, false, 32),
                LoadKind::I64Load8S => (1, true, 64),
                LoadKind::I64Load8U => (1, false, 64),
                LoadKind::I64Load16S => (2, true, 64),
                LoadKind::I64Load16U => (2, false, 64),
                LoadKind::I64Load32S => (4, true, 64),
                LoadKind::I64Load32U => (4, false, 64),
                LoadKind::F32 | LoadKind::F64 => return Op::Unsupported,
            };
            Op::Load { bytes, signed, width, dst, addr, offset }
        }
        ir::Op::Store { kind, addr, val, offset } => {
            let bytes = match kind {
                StoreKind::I32Store8 | StoreKind::I64Store8 => 1,
                StoreKind::I32Store16 | StoreKind::I64Store16 => 2,
                StoreKind::I32 | StoreKind::I64Store32 => 4,
                StoreKind::I64 => 8,
                StoreKind::F32 | StoreKind::F64 => return Op::Unsupported,
            };
            Op::Store { bytes, addr, val, offset }
        }
        ir::Op::MemorySize(dst) => Op::MemorySize { dst },
        ir::Op::MemoryGrow { dst, delta } => Op::MemoryGrow { dst, delta },
        ir::Op::MemoryCopy { dst, src, len } => Op::MemoryCopy { dst, src, len },
        ir::Op::MemoryFill { dst, val, len } => Op::MemoryFill { dst, val, len },
        ir::Op::I32Un { op, dst, src } => {
            let op = match op {
                I32UnOp::Eqz => Un::Eqz,
                I32UnOp::Clz => Un::Clz,
                I32UnOp::Ctz => Un::Ctz,
                I32UnOp::Popcnt => Un::Popcnt,
                I32UnOp::Extend8S => Un::SignFrom(8),
                I32UnOp::Extend16S => Un::SignFrom(16),
            };
            Op::Un { op, width: 32, dst, src }
        }
        ir::Op::I64Un { op, dst, src } => {
            let op = match op {
                I64UnOp::Eqz => Un::Eqz,
                I64UnOp::Clz => Un::Clz,
                I64UnOp::Ctz => Un::Ctz,
                I64UnOp::Popcnt => Un::Popcnt,
                I64UnOp::Extend8S => Un::SignFrom(8),
                I64UnOp::Extend16S => Un::SignFrom(16),
                I64UnOp::Extend32S => Un::SignFrom(32),
            };
            Op::Un { op, width: 64, dst, src }
        }
        ir::Op::Conv { op: ir::ConvOp::I32WrapI64, dst, src } => Op::Un { op: Un::Low(32), width: 64, dst, src },
        ir::Op::Conv { op: ir::ConvOp::I64ExtendI32S, dst, src } => Op::Un { op: Un::SignFrom(32), width: 64, dst, src },
        // A register has zeros above an `i32` already
        ir::Op::Conv { op: ir::ConvOp::I64ExtendI32U, dst, src } => Op::Copy { dst, src },
        ir::Op::I32Bin { op, dst, lhs, rhs } => Op::Bin { op: bin32(op), width: 32, dst, lhs, rhs },
        ir::Op::I64Bin { op, dst, lhs, rhs } => Op::Bin { op: bin64(op), width: 64, dst, lhs, rhs },
        _ => Op::Unsupported,
    }
}

macro_rules! same_names {
    ($name:ident, $from:ident) => {
        fn $name(op: $from) -> Bin {
            match op {
                $from::Eq => Bin::Eq,
                $from::Ne => Bin::Ne,
                $from::LtS => Bin::LtS,
                $from::LtU => Bin::LtU,
                $from::GtS => Bin::GtS,
                $from::GtU => Bin::GtU,
                $from::LeS => Bin::LeS,
                $from::LeU => Bin::LeU,
                $from::GeS => Bin::GeS,
                $from::GeU => Bin::GeU,
                $from::Add => Bin::Add,
                $from::Sub => Bin::Sub,
                $from::Mul => Bin::Mul,
                $from::DivS => Bin::DivS,
                $from::DivU => Bin::DivU,
                $from::RemS => Bin::RemS,
                $from::RemU => Bin::RemU,
                $from::And => Bin::And,
                $from::Or => Bin::Or,
                $from::Xor => Bin::Xor,
                $from::Shl => Bin::Shl,
                $from::ShrS => Bin::ShrS,
                $from::ShrU => Bin::ShrU,
                $from::Rotl => Bin::Rotl,
                $from::Rotr => Bin::Rotr,
            }
        }
    };
}
same_names!(bin32, I32BinOp);
same_names!(bin64, I64BinOp);
