//! The interpreter. Its instructions are those of `proofs/system/compiler` (`ir::Op`) that a circuit can have: registers in frames, and jumps to places that are worked out.

use crate::gate::Values;
use crate::word::{self, Bin, Un};
use crate::{Gate, Why};
use alloc::vec::Vec;

pub type Slot = u32;
pub const PAGE: usize = 65_536;
/// Calls in each other.
const DEEPEST: usize = 65_536;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Const { dst: Slot, value: u64 },
    Copy { dst: Slot, src: Slot },
    /// `a` where `cond` isn't 0.
    Select { dst: Slot, a: Slot, b: Slot, cond: Slot },
    GlobalGet { dst: Slot, idx: u32 },
    GlobalSet { idx: u32, src: Slot },
    Br { target: u32 },
    /// Jumps where `cond` isn't 0, if `when`; where it is, if not.
    BrIf { cond: Slot, target: u32, when: bool },
    /// To one of `Func::targets[start..start + len]`.
    BrTable { idx: Slot, start: u32, len: u32, default: u32 },
    Return { src: Slot, count: u32 },
    Trap,
    Call { func: u32, args: Slot, rets: Slot },
    CallIndirect { ty: u32, idx: Slot, args: Slot, rets: Slot },
    /// Of `bytes` bytes to a number of `width` bits.
    Load { bytes: u8, signed: bool, width: u8, dst: Slot, addr: Slot, offset: u64 },
    Store { bytes: u8, addr: Slot, val: Slot, offset: u64 },
    MemorySize { dst: Slot },
    MemoryGrow { dst: Slot, delta: Slot },
    MemoryCopy { dst: Slot, src: Slot, len: Slot },
    MemoryFill { dst: Slot, val: Slot, len: Slot },
    Un { op: Un, width: u8, dst: Slot, src: Slot },
    Bin { op: Bin, width: u8, dst: Slot, lhs: Slot, rhs: Slot },
    /// Only fuel or depth in the frontend's form.
    Nothing,
    CallsOut,
    Unsupported,
}

#[derive(Clone, Debug)]
pub struct Func {
    /// Equal numbers, equal types.
    pub ty: u32,
    pub params: u32,
    pub results: u32,
    /// How many registers it has. The first are its parameters.
    pub slots: u32,
    pub ops: Vec<Op>,
    pub targets: Vec<u32>,
}

#[derive(Clone, Debug)]
pub struct Program {
    pub funcs: Vec<Func>,
    pub table: Vec<Option<u32>>,
    pub globals: Vec<u64>,
    pub memory: Vec<u8>,
    pub max_pages: u32,
}

struct Frame {
    func: u32,
    pc: u32,
    base: usize,
    /// Where the caller wants its results.
    rets: usize,
}

/// What stopped it, and at which instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stop {
    pub why: Why,
    pub func: u32,
    pub pc: u32,
}

pub struct Machine<V> {
    slots: Vec<V>,
    frames: Vec<Frame>,
    globals: Vec<V>,
    /// Each a value of 8 bits.
    pub memory: Vec<V>,
    /// How many more steps it may make.
    pub left: u64,
}

/// The one rule about secrets: what steers a run is known, or the run stops.
fn steer<X: Values>(x: &X, v: X::V, why: Why) -> Result<u64, Why> {
    match x.known(v) {
        Some(n) => Ok(n),
        None => Err(why),
    }
}

/// `value` in `bytes` pieces of 8 bits, or as many of them as there are.
pub fn piece<X: Values>(x: &mut X, value: X::V, i: u8) -> X::V {
    word::slice(x, value, 8 * i, 8)
}

/// Where a branch table goes: to its `i`th place, or past its end to `default`.
fn table_target(targets: &[u32], start: u32, len: u32, default: u32, i: u64) -> u32 {
    if i < len as u64 {
        return targets[start as usize + i as usize];
    }
    default
}

impl<V: Copy> Machine<V> {
    pub fn new<X: Values<V = V>>(x: &mut X, program: &Program, steps: u64) -> Self {
        let mut memory = Vec::with_capacity(program.memory.len());
        let mut i = 0usize;
        while i < program.memory.len() {
            let byte = x.number(program.memory[i] as u64);
            memory.push(byte);
            i += 1;
        }
        let mut globals = Vec::with_capacity(program.globals.len());
        i = 0;
        while i < program.globals.len() {
            let global = x.number(program.globals[i]);
            globals.push(global);
            i += 1;
        }
        Machine { slots: Vec::new(), frames: Vec::new(), globals, memory, left: steps }
    }

    /// Calls a function and runs until it returns.
    pub fn call<X: Values<V = V>>(&mut self, x: &mut X, program: &Program, func: u32, args: &[V]) -> Result<Vec<V>, Stop> {
        self.slots.clear();
        self.frames.clear();
        let zero = x.number(0);
        let mut i = 0usize;
        // The arguments lie below the first frame, and the results come to the same place
        while i < args.len() {
            self.slots.push(args[i]);
            i += 1;
        }
        let results = program.funcs[func as usize].results as usize;
        while self.slots.len() < results {
            self.slots.push(zero);
        }
        if let Err(why) = self.enter(program, func, 0, 0, zero) {
            return Err(Stop { why, func, pc: 0 });
        }
        loop {
            let (at, pc) = match self.frames.last() {
                Some(frame) => (frame.func, frame.pc),
                None => break,
            };
            if let Err(why) = self.step(x, program, zero) {
                return Err(Stop { why, func: at, pc });
            }
        }
        self.slots.truncate(results);
        Ok(self.slots.clone())
    }

    fn enter(&mut self, program: &Program, func: u32, args: usize, rets: usize, zero: V) -> Result<(), Why> {
        if self.frames.len() >= DEEPEST {
            return Err(Why::TooLong);
        }
        let callee = &program.funcs[func as usize];
        let base = self.slots.len();
        let mut i = 0usize;
        while i < callee.params as usize {
            let arg = self.slots[args + i];
            self.slots.push(arg);
            i += 1;
        }
        while i < callee.slots as usize {
            self.slots.push(zero);
            i += 1;
        }
        self.frames.push(Frame { func, pc: 0, base, rets });
        Ok(())
    }

    /// Where `len` bytes begin, if they are all there.
    fn range(&self, start: u64, len: u64) -> Result<usize, Why> {
        match start.checked_add(len) {
            Some(end) if end <= self.memory.len() as u64 => Ok(start as usize),
            _ => Err(Why::OutOfBounds),
        }
    }

    /// `memory.grow`: the pages there were, or `u32::MAX` where there may be no more.
    fn grow<X: Values<V = V>>(&mut self, x: &mut X, more: u64, max_pages: u32, zero: V) -> V {
        let now = (self.memory.len() / PAGE) as u64;
        if now + more > max_pages as u64 {
            return x.number(u32::MAX as u64);
        }
        self.memory.resize((now + more) as usize * PAGE, zero);
        x.number(now)
    }

    fn step<X: Values<V = V>>(&mut self, x: &mut X, program: &Program, zero: V) -> Result<(), Why> {
        if self.left == 0 || x.full() {
            return Err(Why::TooLong);
        }
        self.left -= 1;
        let top = self.frames.len() - 1;
        let base = self.frames[top].base;
        let func = &program.funcs[self.frames[top].func as usize];
        let op = func.ops[self.frames[top].pc as usize];
        self.frames[top].pc += 1;
        match op {
            Op::Nothing => {}
            Op::Trap => return Err(Why::Unreachable),
            Op::CallsOut => return Err(Why::CallsOut),
            Op::Unsupported => return Err(Why::Unsupported),
            Op::Const { dst, value } => {
                let v = x.number(value);
                self.slots[base + dst as usize] = v;
            }
            Op::Copy { dst, src } => {
                let v = self.slots[base + src as usize];
                self.slots[base + dst as usize] = v;
            }
            Op::Select { dst, a, b, cond } => {
                let then = self.slots[base + a as usize];
                let other = self.slots[base + b as usize];
                let on = word::holds(x, self.slots[base + cond as usize]);
                let v = x.gate(Gate::Select { width: 64, on, then, other });
                self.slots[base + dst as usize] = v;
            }
            Op::GlobalGet { dst, idx } => {
                let v = self.globals[idx as usize];
                self.slots[base + dst as usize] = v;
            }
            Op::GlobalSet { idx, src } => {
                let v = self.slots[base + src as usize];
                self.globals[idx as usize] = v;
            }
            Op::Br { target } => self.frames[top].pc = target,
            Op::BrIf { cond, target, when } => {
                // Of a hidden value it can be known whether it is 0
                let on = word::holds(x, self.slots[base + cond as usize]);
                let on = steer(x, on, Why::Branch)?;
                if (on != 0) == when {
                    self.frames[top].pc = target;
                }
            }
            Op::BrTable { idx, start, len, default } => {
                let i = steer(x, self.slots[base + idx as usize], Why::Branch)?;
                self.frames[top].pc = table_target(&func.targets, start, len, default, i);
            }
            Op::Return { src, count } => {
                let rets = self.frames[top].rets;
                let mut i = 0usize;
                while i < count as usize {
                    let v = self.slots[base + src as usize + i];
                    self.slots[rets + i] = v;
                    i += 1;
                }
                self.slots.truncate(base);
                self.frames.pop();
            }
            Op::Call { func, args, rets } => self.enter(program, func, base + args as usize, base + rets as usize, zero)?,
            Op::CallIndirect { ty, idx, args, rets } => {
                let i = steer(x, self.slots[base + idx as usize], Why::Callee)?;
                if i >= program.table.len() as u64 {
                    return Err(Why::BadCallee);
                }
                let func = match program.table[i as usize] {
                    Some(func) => func,
                    None => return Err(Why::BadCallee),
                };
                if program.funcs[func as usize].ty != ty {
                    return Err(Why::BadCallee);
                }
                self.enter(program, func, base + args as usize, base + rets as usize, zero)?;
            }
            Op::Load { bytes, signed, width, dst, addr, offset } => {
                let addr = steer(x, self.slots[base + addr as usize], Why::Address)?;
                let at = self.range(addr + offset, bytes as u64)?;
                let mut v = self.memory[at];
                let mut i = 1u8;
                while i < bytes {
                    v = word::concat(x, v, 8 * i, self.memory[at + i as usize], 8);
                    i += 1;
                }
                let mut v = word::widen(x, v, 8 * bytes);
                if signed {
                    v = word::un(x, Un::SignFrom(8 * bytes), width, v);
                }
                self.slots[base + dst as usize] = v;
            }
            Op::Store { bytes, addr, val, offset } => {
                let addr = steer(x, self.slots[base + addr as usize], Why::Address)?;
                let at = self.range(addr + offset, bytes as u64)?;
                let v = self.slots[base + val as usize];
                let mut i = 0u8;
                while i < bytes {
                    let byte = piece(x, v, i);
                    self.memory[at + i as usize] = byte;
                    i += 1;
                }
            }
            Op::MemorySize { dst } => {
                let v = x.number((self.memory.len() / PAGE) as u64);
                self.slots[base + dst as usize] = v;
            }
            Op::MemoryGrow { dst, delta } => {
                let more = steer(x, self.slots[base + delta as usize], Why::Length)?;
                let v = self.grow(x, more, program.max_pages, zero);
                self.slots[base + dst as usize] = v;
            }
            Op::MemoryCopy { dst, src, len } => {
                let to = steer(x, self.slots[base + dst as usize], Why::Address)?;
                let from = steer(x, self.slots[base + src as usize], Why::Address)?;
                let len = steer(x, self.slots[base + len as usize], Why::Length)?;
                let to = self.range(to, len)?;
                let from = self.range(from, len)?;
                self.memory.copy_within(from..from + len as usize, to);
            }
            Op::MemoryFill { dst, val, len } => {
                let to = steer(x, self.slots[base + dst as usize], Why::Address)?;
                let len = steer(x, self.slots[base + len as usize], Why::Length)?;
                let to = self.range(to, len)?;
                let byte = piece(x, self.slots[base + val as usize], 0);
                let mut i = 0usize;
                while i < len as usize {
                    self.memory[to + i] = byte;
                    i += 1;
                }
            }
            Op::Un { op, width, dst, src } => {
                let v = word::un(x, op, width, self.slots[base + src as usize]);
                self.slots[base + dst as usize] = v;
            }
            Op::Bin { op, width, dst, lhs, rhs } => {
                let v = word::bin(x, op, width, self.slots[base + lhs as usize], self.slots[base + rhs as usize])?;
                self.slots[base + dst as usize] = v;
            }
        }
        Ok(())
    }
}
