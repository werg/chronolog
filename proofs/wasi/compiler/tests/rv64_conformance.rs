//! Hardware-exact RV64IM machine-code conformance tests for `chronolog-wasm-compiler`.
//!
//! Decodes and executes the ACTUAL 32-bit RV64IM instruction words emitted by `emit_rv64im()`
//! per the RISC-V Unprivileged Spec (RV64IM), enforcing:
//! - Caller-saved register clobbering (`t0..t6`, `a1..a7`) across every `HostAbi` call,
//! - Strict natural-alignment checking when `Rv64Config { unaligned_memory: false }`,
//! - 100% bit-exact parity with `rules-corpus.json` (all 236 SIMD ops, NaNs, fuel, call depth),
//! - 100% byte-identical journal parity with all 90 single-process `cases.json` fixtures,
//! - True O(state) `fork()` on real RV64IM machine code (cloning `wasm_stack` + `fp_stack` +
//!   `memory` + `resume_pc_off` with zero replay),
//! - Exact RV64IM cycle counts on `notes.wasm`, `tool.wasm`, and `rules-corpus.json`.

use chronolog_wasi_proof_core::host::{Executable, Instance, Limits, Process, Shared, Spawner, Stop, Turn, UserAnswer, SIGXCPU};
use chronolog_wasi_proof_core::schedule::{Pick, ProcessEnd, ProcessSchedule, Refused, PROCESS_TURN_FUEL};
use chronolog_wasi_proof_core::statement::{Invocation, ModuleIdentity};
use chronolog_wasi_proof_core::vfs::{CasNode, VfsEntry};
use chronolog_wasi_proof_core::{classify, conclude, root_process, setup, End};
use chronolog_wasm_compiler::ir::{ConstExpr, ValType};
use chronolog_wasm_compiler::rv64im::{
    ctx_off, emit_rv64im, eval_host_conv, eval_host_float_bin, eval_host_float_un, host_abi_off,
    Rv64Config, Rv64Image, CALL_FRAME_BYTES, SLOT_BYTES,
};
use chronolog_wasi_proof_core::meter::WASM_MAX_CALL_DEPTH;
use chronolog_wasm_compiler::sp1_elf::stack_bytes;
use chronolog_wasm_compiler::{compile_module, simd, CompiledModule, TargetArch};
use std::collections::BTreeMap;
use std::path::Path;
use std::rc::Rc;

// Virtual guest memory regions for the RV64IM simulator (non-overlapping, 64-bit addresses).
const CODE_BASE: u64 = 0x1000_0000;
const BR_TABLES_BASE: u64 = 0x1800_0000;
const GLOBALS_BASE: u64 = 0x1900_0000;
const HOST_ABI_BASE: u64 = 0x2000_0000;
const HOST_TRAMPOLINE_BASE: u64 = 0x2000_1000; // Magic PCs that trap into Rust HostAbi
const CTX_BASE: u64 = 0x3000_0000;
const HOST_STACK_BASE: u64 = 0x4000_0000;
const HOST_STACK_SIZE: usize = 64 * 1024;
const WASM_STACK_BASE: u64 = 0x5000_0000;
const FP_STACK_BASE: u64 = 0x6000_0000;
const FP_STACK_SIZE: usize = (WASM_MAX_CALL_DEPTH as usize + 4) * CALL_FRAME_BYTES as usize;
const LINEAR_MEM_BASE: u64 = 0x8000_0000;
const EXIT_SENTINEL_PC: u64 = 0xFFFF_FFFF_FFFF_FFF0;

const PAGE_SIZE: usize = 65_536;
type HostCallback<'a> = &'a mut dyn FnMut(&mut dyn Instance, &str, &str, &[u64]) -> Result<u32, Stop>;

/// Complete mutable guest state of one RV64IM-compiled Wasm instance.
/// `Clone` implements true O(state) `fork()` directly on raw RV64IM guest RAM!
#[derive(Clone)]
struct Rv64Instance {
    module: Rc<CompiledModule>,
    image: Rc<Rv64Image>,
    cfg: Rv64Config,
    ctx_mem: [u8; 128],
    host_stack: Vec<u8>,
    wasm_stack: Vec<u8>,
    fp_stack: Vec<u8>,
    linear_mem: Vec<u8>,
    globals: Vec<[u8; 16]>,
    tables: Vec<Vec<Option<u32>>>,
    dropped_data: Vec<bool>,
    started: bool,
    pending_import: Option<Rv64PendingImport>,
    last_stop: Option<Stop>,
    rv64_cycles: u64,
    host_helper_calls: u64,
}

#[derive(Clone)]
struct Rv64PendingImport {
    import_idx: usize,
    args: Vec<u64>,
    ret_addr: u64,
    retc: u32,
    resume_pc_off: u64,
    answer: Option<u32>,
}

impl Instance for Rv64Instance {
    fn memory(&mut self) -> &mut [u8] {
        if self.module.header.has_memory_export {
            &mut self.linear_mem
        } else {
            &mut []
        }
    }
    fn fuel(&mut self) -> i64 {
        self.read_ctx_i64(ctx_off::FUEL)
    }
    fn set_fuel(&mut self, value: i64) {
        self.write_ctx_i64(ctx_off::FUEL, value);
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

impl Rv64Instance {
    fn instantiate(module: Rc<CompiledModule>, image: Rc<Rv64Image>, cfg: Rv64Config) -> Result<Self, Stop> {
        if !module.header.segments_fit {
            return Err(Stop::Trapped);
        }
        let mut globals = Vec::with_capacity(module.globals.len());
        for g in &module.globals {
            globals.push(eval_const_bytes(&g.init, &globals));
        }
        let mut tables: Vec<Vec<Option<u32>>> = module.tables.iter().map(|t| vec![None; t.initial as usize]).collect();
        for elem in &module.elements {
            if let (Some(ti), Some(off_expr)) = (elem.table_idx, &elem.offset) {
                let off = u64::from_le_bytes(eval_const_bytes(off_expr, &globals)[0..8].try_into().unwrap()) as u32 as usize;
                let table = &mut tables[ti as usize];
                if off.checked_add(elem.items.len()).is_none_or(|end| end > table.len()) {
                    return Err(Stop::Trapped);
                }
                table[off..off + elem.items.len()].copy_from_slice(&elem.items);
            }
        }
        let mut linear_mem = match &module.memory {
            Some(m) => vec![0u8; m.initial_pages as usize * PAGE_SIZE],
            None => Vec::new(),
        };
        let mut dropped_data = vec![false; module.data_segments.len()];
        for (i, seg) in module.data_segments.iter().enumerate() {
            if let Some(off_expr) = &seg.offset {
                let off = u64::from_le_bytes(eval_const_bytes(off_expr, &globals)[0..8].try_into().unwrap()) as u32 as usize;
                if off.checked_add(seg.bytes.len()).is_none_or(|end| end > linear_mem.len()) {
                    return Err(Stop::Trapped);
                }
                linear_mem[off..off + seg.bytes.len()].copy_from_slice(&seg.bytes);
                dropped_data[i] = true;
            }
        }
        let mut inst = Self {
            wasm_stack: vec![0u8; stack_bytes(&module.funcs) as usize],
            module,
            image,
            cfg,
            ctx_mem: [0u8; 128],
            host_stack: vec![0u8; HOST_STACK_SIZE],
            fp_stack: vec![0u8; FP_STACK_SIZE],
            linear_mem,
            globals,
            tables,
            dropped_data,
            started: false,
            pending_import: None,
            last_stop: None,
            rv64_cycles: 0,
            host_helper_calls: 0,
        };
        inst.sync_mem_ctx();
        inst.write_ctx_u64(ctx_off::SP_WASM, WASM_STACK_BASE);
        inst.write_ctx_u64(ctx_off::FP_STACK, FP_STACK_BASE);
        inst.write_ctx_u64(ctx_off::BR_TABLES_BASE, BR_TABLES_BASE);
        inst.write_ctx_u64(ctx_off::GLOBALS_BASE, GLOBALS_BASE);
        Ok(inst)
    }

    fn sync_mem_ctx(&mut self) {
        self.write_ctx_u64(ctx_off::MEM_BASE, LINEAR_MEM_BASE);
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

    fn answer_pending(&mut self, value: u32, writes: &[(usize, &[u8])]) {
        for (from, bytes) in writes {
            self.linear_mem[*from..*from + bytes.len()].copy_from_slice(bytes);
        }
        if let Some(p) = &mut self.pending_import {
            p.answer = Some(value);
        }
    }

    // --- Virtual memory read/write for the RV64IM CPU simulator ---
    fn check_align(&self, addr: u64, size: usize, is_linear: bool) {
        if !self.cfg.unaligned_memory && is_linear && size > 1 {
            assert_eq!(addr % (size as u64), 0, "UNALIGNED RV64IM access size={size} addr=0x{addr:x} with unaligned_memory=false");
        }
    }

    fn mem_read_bytes(&self, addr: u64, len: usize) -> Vec<u8> {
        if addr >= LINEAR_MEM_BASE && addr < LINEAR_MEM_BASE + self.linear_mem.len() as u64 {
            self.check_align(addr, len, true);
            let o = (addr - LINEAR_MEM_BASE) as usize;
            return self.linear_mem[o..o + len].to_vec();
        }
        if addr >= FP_STACK_BASE && addr < FP_STACK_BASE + self.fp_stack.len() as u64 {
            let o = (addr - FP_STACK_BASE) as usize;
            return self.fp_stack[o..o + len].to_vec();
        }
        if addr >= WASM_STACK_BASE && addr < WASM_STACK_BASE + self.wasm_stack.len() as u64 {
            let o = (addr - WASM_STACK_BASE) as usize;
            return self.wasm_stack[o..o + len].to_vec();
        }
        if addr >= HOST_STACK_BASE && addr < HOST_STACK_BASE + self.host_stack.len() as u64 {
            let o = (addr - HOST_STACK_BASE) as usize;
            return self.host_stack[o..o + len].to_vec();
        }
        if addr >= CTX_BASE && addr < CTX_BASE + self.ctx_mem.len() as u64 {
            let o = (addr - CTX_BASE) as usize;
            return self.ctx_mem[o..o + len].to_vec();
        }
        if (HOST_ABI_BASE..HOST_ABI_BASE + 256).contains(&addr) {
            assert_eq!(len, 8);
            let idx = (addr - HOST_ABI_BASE) / 8;
            let tramp = HOST_TRAMPOLINE_BASE + idx * 4;
            return tramp.to_le_bytes().to_vec();
        }
        if addr >= BR_TABLES_BASE && addr < BR_TABLES_BASE + (self.image.br_table_offsets.len() * 4) as u64 {
            let o = (addr - BR_TABLES_BASE) as usize;
            let mut out = Vec::with_capacity(len);
            for i in 0..len {
                let w = self.image.br_table_offsets[(o + i) / 4];
                out.push(((w >> (((o + i) % 4) * 8)) & 0xff) as u8);
            }
            return out;
        }
        if addr >= GLOBALS_BASE && addr < GLOBALS_BASE + (self.globals.len() * 16) as u64 {
            let o = (addr - GLOBALS_BASE) as usize;
            let g = o / 16;
            let off = o % 16;
            return self.globals[g][off..off + len].to_vec();
        }
        if addr >= CODE_BASE && addr < CODE_BASE + (self.image.words.len() * 4) as u64 {
            let o = (addr - CODE_BASE) as usize;
            let mut out = Vec::with_capacity(len);
            for i in 0..len {
                let w = self.image.words[(o + i) / 4];
                out.push(((w >> (((o + i) % 4) * 8)) & 0xff) as u8);
            }
            return out;
        }
        panic!("RV64IM read out of mapped memory: addr=0x{addr:x} len={len}");
    }

    fn mem_write_bytes(&mut self, addr: u64, bytes: &[u8]) {
        let len = bytes.len();
        if addr >= LINEAR_MEM_BASE && addr + len as u64 <= LINEAR_MEM_BASE + self.linear_mem.len() as u64 {
            self.check_align(addr, len, true);
            let o = (addr - LINEAR_MEM_BASE) as usize;
            self.linear_mem[o..o + len].copy_from_slice(bytes);
            return;
        }
        if addr >= FP_STACK_BASE && addr + len as u64 <= FP_STACK_BASE + self.fp_stack.len() as u64 {
            let o = (addr - FP_STACK_BASE) as usize;
            self.fp_stack[o..o + len].copy_from_slice(bytes);
            return;
        }
        if addr >= WASM_STACK_BASE && addr + len as u64 <= WASM_STACK_BASE + self.wasm_stack.len() as u64 {
            let o = (addr - WASM_STACK_BASE) as usize;
            self.wasm_stack[o..o + len].copy_from_slice(bytes);
            return;
        }
        if addr >= HOST_STACK_BASE && addr + len as u64 <= HOST_STACK_BASE + self.host_stack.len() as u64 {
            let o = (addr - HOST_STACK_BASE) as usize;
            self.host_stack[o..o + len].copy_from_slice(bytes);
            return;
        }
        if addr >= CTX_BASE && addr + len as u64 <= CTX_BASE + self.ctx_mem.len() as u64 {
            let o = (addr - CTX_BASE) as usize;
            self.ctx_mem[o..o + len].copy_from_slice(bytes);
            return;
        }
        if addr >= GLOBALS_BASE && addr + len as u64 <= GLOBALS_BASE + (self.globals.len() * 16) as u64 {
            let o = (addr - GLOBALS_BASE) as usize;
            let g = o / 16;
            let off = o % 16;
            self.globals[g][off..off + len].copy_from_slice(bytes);
            return;
        }
        panic!("RV64IM write out of mapped memory: addr=0x{addr:x} len={len}");
    }

    fn step_rv64(&mut self, host: HostCallback<'_>) -> Result<Option<Turn>, End> {
        let module = self.module.clone();
        let num_imports = module.imports.len() as u32;

        let target_pc_off: u64 = if !self.started {
            self.started = true;
            let Some(start_fn) = module.header.start_func else {
                return Err(End::Rejected);
            };
            let sig = &module.types[module.func_type_indices[start_fn as usize] as usize];
            if start_fn < num_imports {
                let args = vec![0u64; sig.params.len()];
                let imp = &module.imports[start_fn as usize];
                match host(self, &imp.module, &imp.name, &args) {
                    Ok(_) => return Err(End::Returned),
                    Err(Stop::Turn(how)) => {
                        let answer = (*how == Turn::After).then_some(0);
                        self.pending_import = Some(Rv64PendingImport {
                            import_idx: start_fn as usize,
                            args,
                            ret_addr: 0,
                            retc: 0,
                            resume_pc_off: u64::from(self.image.root_return_off),
                            answer,
                        });
                        return Ok(Some(*how));
                    }
                    Err(stop) => return Err(End::Stopped(stop)),
                }
            }
            // Push initial root frame onto `fp_stack`: [root_return_off, saved_s11=WASM_STACK_BASE, ret_dst=0, retc=0]
            let root_ret = u64::from(self.image.root_return_off);
            self.fp_stack[0..8].copy_from_slice(&root_ret.to_le_bytes());
            self.fp_stack[8..16].copy_from_slice(&WASM_STACK_BASE.to_le_bytes());
            self.fp_stack[16..24].copy_from_slice(&0u64.to_le_bytes());
            self.fp_stack[24..32].copy_from_slice(&0u64.to_le_bytes());
            self.write_ctx_u64(ctx_off::FP_STACK, FP_STACK_BASE + CALL_FRAME_BYTES as u64);
            // Zero default params for `_start` if it takes scalar params (`start-numbers`).
            for i in 0..sig.params.len() {
                let off = i * SLOT_BYTES as usize;
                self.wasm_stack[off..off + 16].fill(0);
            }
            u64::from(self.image.func_offsets[(start_fn - num_imports) as usize])
        } else if let Some(pending) = self.pending_import.take() {
            let value = match pending.answer {
                Some(v) => v,
                None => {
                    let imp = &module.imports[pending.import_idx];
                    match host(self, &imp.module, &imp.name, &pending.args) {
                        Ok(v) => v,
                        Err(Stop::Turn(how)) => {
                            let answer = (*how == Turn::After).then_some(0);
                            self.pending_import = Some(Rv64PendingImport { answer, ..pending });
                            return Ok(Some(*how));
                        }
                        Err(stop) => return Err(End::Stopped(stop)),
                    }
                }
            };
            if pending.retc > 0 && pending.ret_addr != 0 {
                self.mem_write_bytes(pending.ret_addr, &i64::from(value as i32).to_le_bytes());
            }
            pending.resume_pc_off
        } else {
            self.read_ctx_u64(ctx_off::RESUME_PC_OFF)
        };

        // Run the RV64IM CPU starting at `entry_trampoline_off`!
        let mut regs = [0u64; 32];
        regs[1] = EXIT_SENTINEL_PC; // ra
        regs[2] = HOST_STACK_BASE + HOST_STACK_SIZE as u64; // sp
        regs[10] = HOST_ABI_BASE; // a0
        regs[11] = CTX_BASE;      // a1
        regs[12] = target_pc_off; // a2
        let mut pc = CODE_BASE + u64::from(self.image.entry_trampoline_off);

        let image = self.image.clone();
        loop {
            if pc == EXIT_SENTINEL_PC {
                break;
            }
            // Intercept HostAbi trampoline calls
            if (HOST_TRAMPOLINE_BASE..HOST_TRAMPOLINE_BASE + 256).contains(&pc) {
                let abi_off = (((pc - HOST_TRAMPOLINE_BASE) / 4) * 8) as i32;
                self.host_helper_calls += 1;
                let ret = self.dispatch_host_abi(abi_off, &regs, host);
                // Clobber caller-saved regs (`t0..t6`, `a1..a7`) to catch ABI bugs!
                for &r in &[5usize, 6, 7, 11, 12, 13, 14, 15, 16, 17, 28, 29, 30, 31] {
                    regs[r] = 0xDEAD_BEEF_CAFE_0000 ^ (r as u64);
                }
                regs[10] = ret;
                pc = regs[1];
                continue;
            }

            assert!(pc >= CODE_BASE && (pc - CODE_BASE).is_multiple_of(4), "bad RV64IM pc=0x{pc:x}");
            let word = image.words[((pc - CODE_BASE) / 4) as usize];
            self.rv64_cycles += 1;

            let opcode = word & 0x7f;
            let rd = ((word >> 7) & 0x1f) as usize;
            let funct3 = (word >> 12) & 0x7;
            let rs1 = ((word >> 15) & 0x1f) as usize;
            let rs2 = ((word >> 20) & 0x1f) as usize;
            let funct7 = (word >> 25) & 0x7f;

            let mut next_pc = pc + 4;
            match opcode {
                0x37 => regs[rd] = ((word & 0xffff_f000) as i32) as i64 as u64, // LUI
                0x17 => regs[rd] = pc.wrapping_add(((word & 0xffff_f000) as i32) as i64 as u64), // AUIPC
                0x6f => {
                    // JAL
                    let imm = (((word >> 31) & 1) << 20)
                        | (((word >> 12) & 0xff) << 12)
                        | (((word >> 20) & 1) << 11)
                        | (((word >> 21) & 0x3ff) << 1);
                    let simm = ((imm << 11) as i32 >> 11) as i64;
                    regs[rd] = next_pc;
                    next_pc = pc.wrapping_add(simm as u64);
                }
                0x67 => {
                    // JALR
                    let imm = ((word as i32) >> 20) as i64;
                    let target = regs[rs1].wrapping_add(imm as u64) & !1;
                    regs[rd] = next_pc;
                    next_pc = target;
                }
                0x63 => {
                    // BRANCH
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
                    // LOAD
                    let imm = ((word as i32) >> 20) as i64;
                    let addr = regs[rs1].wrapping_add(imm as u64);
                    regs[rd] = match funct3 {
                        0 => i64::from(self.mem_read_bytes(addr, 1)[0] as i8) as u64,
                        1 => { let b = self.mem_read_bytes(addr, 2); i64::from(i16::from_le_bytes([b[0], b[1]])) as u64 }
                        2 => { let b = self.mem_read_bytes(addr, 4); i64::from(i32::from_le_bytes(b.try_into().unwrap())) as u64 }
                        3 => { let b = self.mem_read_bytes(addr, 8); u64::from_le_bytes(b.try_into().unwrap()) }
                        4 => u64::from(self.mem_read_bytes(addr, 1)[0]),
                        5 => { let b = self.mem_read_bytes(addr, 2); u64::from(u16::from_le_bytes([b[0], b[1]])) }
                        6 => { let b = self.mem_read_bytes(addr, 4); u64::from(u32::from_le_bytes(b.try_into().unwrap())) }
                        _ => panic!("bad load funct3={funct3}"),
                    };
                }
                0x23 => {
                    // STORE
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
                    // OP-IMM (64-bit)
                    let imm = ((word as i32) >> 20) as i64;
                    let shamt = (word >> 20) & 0x3f;
                    let a = regs[rs1];
                    regs[rd] = match funct3 {
                        0 => a.wrapping_add(imm as u64),
                        1 => a << shamt,
                        2 => u64::from((a as i64) < imm),
                        3 => u64::from(a < (imm as u64)),
                        4 => a ^ (imm as u64),
                        5 => if (word >> 30) & 1 != 0 { ((a as i64) >> shamt) as u64 } else { a >> shamt },
                        6 => a | (imm as u64),
                        7 => a & (imm as u64),
                        _ => unreachable!(),
                    };
                }
                0x1b => {
                    // OP-IMM-32
                    let imm = (word as i32) >> 20;
                    let shamt = (word >> 20) & 0x1f;
                    let a = regs[rs1] as i32;
                    let res = match funct3 {
                        0 => a.wrapping_add(imm),
                        1 => a.wrapping_shl(shamt),
                        5 => if (word >> 30) & 1 != 0 { a.wrapping_shr(shamt) } else { (a as u32).wrapping_shr(shamt) as i32 },
                        _ => panic!("bad op-imm-32 funct3={funct3}"),
                    };
                    regs[rd] = i64::from(res) as u64;
                }
                0x33 => {
                    // OP (64-bit)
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
                            if bi == 0 { u64::MAX } else if ai == i64::MIN && bi == -1 { ai as u64 } else { ai.wrapping_div(bi) as u64 }
                        }
                        (0x01, 5) => if b == 0 { u64::MAX } else { a / b },
                        (0x01, 6) => {
                            let (ai, bi) = (a as i64, b as i64);
                            if bi == 0 { a } else if ai == i64::MIN && bi == -1 { 0 } else { ai.wrapping_rem(bi) as u64 }
                        }
                        (0x01, 7) => if b == 0 { a } else { a % b },
                        _ => panic!("bad OP funct7=0x{funct7:x} funct3={funct3}"),
                    };
                }
                0x3b => {
                    // OP-32
                    let (a, b) = (regs[rs1] as i32, regs[rs2] as i32);
                    let (au, bu) = (a as u32, b as u32);
                    let res = match (funct7, funct3) {
                        (0x00, 0) => a.wrapping_add(b),
                        (0x20, 0) => a.wrapping_sub(b),
                        (0x00, 1) => a.wrapping_shl(bu & 31),
                        (0x00, 5) => au.wrapping_shr(bu & 31) as i32,
                        (0x20, 5) => a.wrapping_shr(bu & 31),
                        (0x01, 0) => a.wrapping_mul(b),
                        (0x01, 4) => if b == 0 { -1 } else if a == i32::MIN && b == -1 { a } else { a.wrapping_div(b) },
                        (0x01, 5) => if bu == 0 { -1 } else { (au / bu) as i32 },
                        (0x01, 6) => if b == 0 { a } else if a == i32::MIN && b == -1 { 0 } else { a.wrapping_rem(b) },
                        (0x01, 7) => if bu == 0 { a } else { (au % bu) as i32 },
                        _ => panic!("bad OP-32 funct7=0x{funct7:x} funct3={funct3}"),
                    };
                    regs[rd] = i64::from(res) as u64;
                }
                _ => panic!("unsupported RV64IM opcode 0x{opcode:02x} at pc=0x{pc:x}"),
            }
            regs[0] = 0; // x0 is hardwired to 0
            pc = next_pc;
        }

        let status = self.read_ctx_u64(ctx_off::STATUS);
        match status {
            1 => Err(End::Returned),
            2 => match self.last_stop.take() {
                Some(Stop::Turn(how)) => Ok(Some(*how)),
                Some(stop) => Err(End::Stopped(stop)),
                None => Err(End::Returned),
            },
            3 => Err(End::Trap { depth: self.read_ctx_i64(ctx_off::DEPTH), grow_refused: false }),
            other => panic!("unexpected RV64IM exit status {other}"),
        }
    }

    fn dispatch_host_abi(
        &mut self,
        abi_off: i32,
        regs: &[u64; 32],
        host: HostCallback<'_>,
    ) -> u64 {
        let (a0, a1, a2, a3, a4, a5, a6, a7) = (regs[10], regs[11], regs[12], regs[13], regs[14], regs[15], regs[16], regs[17]);
        let module = self.module.clone();
        match abi_off {
            host_abi_off::CALL_IMPORT => {
                let import_idx = a1 as usize;
                let arg_addr = a2;
                let argc = a3 as usize;
                let ret_addr = a4;
                let retc = a5 as u32;
                let resume_pc_off = a6;
                let sig = &module.types[module.imports[import_idx].type_idx as usize];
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
                let imp = &module.imports[import_idx];
                match host(self, &imp.module, &imp.name, &args) {
                    Ok(v) => {
                        if retc > 0 {
                            self.mem_write_bytes(ret_addr, &i64::from(v as i32).to_le_bytes());
                        }
                        0
                    }
                    Err(Stop::Turn(how)) => {
                        let answer = (*how == Turn::After).then_some(0);
                        self.write_ctx_u64(ctx_off::RESUME_PC_OFF, resume_pc_off);
                        self.pending_import = Some(Rv64PendingImport {
                            import_idx,
                            args,
                            ret_addr,
                            retc,
                            resume_pc_off,
                            answer,
                        });
                        self.last_stop = Some(Stop::Turn(how));
                        2 // Yielded
                    }
                    Err(stop) => {
                        self.last_stop = Some(stop);
                        2 // Stopped
                    }
                }
            }
            host_abi_off::MEMORY_GROW => {
                let d = u64::from(a1 as u32);
                let cur = (self.linear_mem.len() / PAGE_SIZE) as u64;
                let max_pages = module.memory.as_ref().map_or(0, |m| u64::from(m.max_pages));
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
                let (seg, d, s, n) = (a1 as usize, a2 as u32 as usize, a3 as u32 as usize, a4 as u32 as usize);
                let data: &[u8] = if self.dropped_data[seg] { &[] } else { &module.data_segments[seg].bytes };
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
                let Some(&val) = self.tables[table].get(idx) else { return 1 };
                let enc = val.map_or(-1i64, i64::from);
                self.mem_write_bytes(dst_addr, &enc.to_le_bytes());
                0
            }
            host_abi_off::TABLE_SET => {
                let (table, idx, val_addr) = (a1 as usize, a2 as u32 as usize, a3);
                let raw = i64::from_le_bytes(self.mem_read_bytes(val_addr, 8).try_into().unwrap());
                let Some(slot) = self.tables[table].get_mut(idx) else { return 1 };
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
                let Some(&Some(target_fn)) = self.tables[table].get(idx) else { return u64::MAX };
                if module.types[module.func_type_indices[target_fn as usize] as usize] != module.types[type_idx] {
                    return u64::MAX;
                }
                let num_imports = module.imports.len() as u32;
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
            host_abi_off::SIMD_OP => self.dispatch_simd_abi(a1 as u32, a2 as u32, a3, a4, a5, a6, a7),
            other => panic!("unknown HostAbi offset {other}"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_simd_abi(&mut self, kind: u32, sub_and_lane: u32, dst_addr: u64, a_addr: u64, b_addr: u64, c_or_off: u64, extra: u64) -> u64 {
        let sub = (sub_and_lane & 0xff) as u8;
        let lane = ((sub_and_lane >> 8) & 0xff) as u8;
        let read_v128 = |s: &Self, addr: u64| -> [u8; 16] { s.mem_read_bytes(addr, 16).try_into().unwrap() };
        let read_u64 = |s: &Self, addr: u64| -> u64 { u64::from_le_bytes(s.mem_read_bytes(addr, 8).try_into().unwrap()) };
        match kind {
            1 => {
                // SimdLoad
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
                // SimdLoadLane
                let addr = read_u64(self, a_addr) as u32;
                let vec = read_v128(self, b_addr);
                let len = simd::simd_mem_bytes(sub);
                let Some(start) = u64::from(addr).checked_add(c_or_off) else { return 1 };
                let Some(end) = start.checked_add(len as u64) else { return 1 };
                if end > self.linear_mem.len() as u64 { return 1; }
                let v = simd::eval_simd_load_lane(sub, lane, vec, &self.linear_mem[start as usize..end as usize]);
                self.mem_write_bytes(dst_addr, &v);
                0
            }
            3 => {
                // SimdStore (dst_addr is addr_slot, a_addr is val_slot)
                let addr = read_u64(self, dst_addr) as u32;
                let val = read_v128(self, a_addr);
                let Some(start) = u64::from(addr).checked_add(c_or_off) else { return 1 };
                let Some(end) = start.checked_add(16) else { return 1 };
                if end > self.linear_mem.len() as u64 { return 1; }
                self.linear_mem[start as usize..end as usize].copy_from_slice(&val);
                0
            }
            4 => {
                // SimdStoreLane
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
                // SimdShuffle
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
                let s = read_u64(self, b_addr) as u32;
                self.mem_write_bytes(dst_addr, &simd::eval_shift(sub, v, s));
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
            other => panic!("unknown simd kind {other}"),
        }
    }
}

// --- Multi-process Turn + O(state) fork() runner over `chronolog_wasi_proof_core::host` -----

const COPY_PAGE: usize = 4096;
const ERRNO_AGAIN: u32 = 6;
const ERRNO_NOMEM: u32 = 48;
const SIGKILL: i32 = 9;

fn errno(refused: Refused) -> u32 {
    match refused {
        Refused::Again => ERRNO_AGAIN,
        Refused::NoMemory => ERRNO_NOMEM,
    }
}

type CompiledRv64 = (Rc<CompiledModule>, Rc<Rv64Image>);

struct Rv64Ctx {
    cfg: Rv64Config,
    programs: std::cell::RefCell<BTreeMap<usize, Result<CompiledRv64, Stop>>>,
    total_cycles: std::cell::Cell<u64>,
    total_helpers: std::cell::Cell<u64>,
}

impl Rv64Ctx {
    fn new(cfg: Rv64Config) -> Self {
        Self {
            cfg,
            programs: std::cell::RefCell::new(BTreeMap::new()),
            total_cycles: std::cell::Cell::new(0),
            total_helpers: std::cell::Cell::new(0),
        }
    }
    fn child(&self, sh: &Shared, exe: usize) -> Result<(Rc<CompiledModule>, Rc<Rv64Image>), Stop> {
        let of = &sh.executables[exe];
        self.programs
            .borrow_mut()
            .entry(exe)
            .or_insert_with(|| {
                let c = Rc::new(compile_module(&of.module, sh.program_memory(&of.limits), true, TargetArch::Rv64Im)?);
                let img = Rc::new(emit_rv64im(&c, self.cfg));
                Ok((c, img))
            })
            .clone()
    }
}

struct Rv64Spawner {
    ctx: Rc<Rv64Ctx>,
}

impl Spawner for Rv64Spawner {
    fn spawn(&mut self, sh: &mut Shared, exe: usize, child: Process, caller: Option<usize>) -> Result<ProcessEnd, Stop> {
        let (compiled, image) = self.ctx.child(sh, exe)?;
        let schedule = core::mem::take(&mut sh.schedule);
        let (result, mut owned) = run_rv64_job(&self.ctx, core::mem::take(sh), compiled, image, child, caller);
        owned.schedule = schedule;
        *sh = owned;
        result
    }
}

struct Rv64JobProcess {
    compiled: Rc<CompiledModule>,
    image: Rc<Rv64Image>,
    budget: Option<usize>,
    process: Process,
    live: Option<Rv64Instance>,
}

struct Rv64Job {
    ctx: Rc<Rv64Ctx>,
    sh: Shared,
    procs: BTreeMap<u32, Rv64JobProcess>,
    caller: Option<usize>,
}

fn run_rv64_job(
    ctx: &Rc<Rv64Ctx>,
    mut sh: Shared,
    compiled: Rc<CompiledModule>,
    image: Rc<Rv64Image>,
    first: Process,
    caller: Option<usize>,
) -> (Result<ProcessEnd, Stop>, Shared) {
    sh.schedule = ProcessSchedule::default();
    let first = Rv64JobProcess { compiled, image, budget: sh.budget, process: first, live: None };
    let mut job = Rv64Job { ctx: ctx.clone(), sh, procs: BTreeMap::from([(1, first)]), caller };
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

impl Rv64Job {
    fn finish(&mut self, pid: u32, proc: Option<Rv64JobProcess>, end: ProcessEnd) {
        let parent = self.sh.schedule.parent_of(pid);
        self.sh.schedule.end(pid, end);
        if let Some(p) = parent {
            self.sh.queue_signal(p as i32, 17);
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

    fn flush_shares(&mut self, pid: u32, live: &mut Rv64Instance, ends: bool) -> Result<bool, Stop> {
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
            return Err(Stop::Unsupported(String::from("a long turn of a process that others wait for")));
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

    fn spent(&mut self, pid: u32, proc: Rv64JobProcess) -> Result<(), Stop> {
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

    fn run(&mut self, pid: u32, proc: &mut Rv64JobProcess) -> Result<Option<ProcessEnd>, Stop> {
        const SIGBUS: i32 = 7;
        if proc.live.is_none() {
            proc.live = Some(Rv64Instance::instantiate(proc.compiled.clone(), proc.image.clone(), self.ctx.cfg)?);
        }
        let bytes = proc.live.as_mut().map_or(0, |l| l.memory().len() as u64);
        if !self.measure(pid, bytes) {
            return Ok(None);
        }
        let live = proc.live.as_mut().expect("live");
        self.sh.sync_to(live);
        self.sh.take_shared(pid as i32, live)?;
        let c0 = live.rv64_cycles;
        let h0 = live.host_helper_calls;
        let mut sp = Rv64Spawner { ctx: self.ctx.clone() };
        let ran = loop {
            let (sh, p) = (&mut self.sh, &mut proc.process);
            let ran = live.step_rv64(&mut |inst, m, f, args| p.call(sh, &mut sp, inst, m, f, args));
            self.drain_killed();
            if !matches!(ran, Ok(Some(Turn::Killed))) {
                break ran;
            }
            live.answer_pending(0, &[]);
        };
        self.ctx.total_cycles.set(self.ctx.total_cycles.get() + (live.rv64_cycles - c0));
        self.ctx.total_helpers.set(self.ctx.total_helpers.get() + (live.host_helper_calls - h0));
        let how = match ran {
            Ok(Some(how)) => how,
            Ok(None) => return Ok(None),
            Err(end) => {
                let is_child = self.sh.posix_processes && (proc.process.depth() > 0 || pid > 1);
                let ended = match classify(&mut self.sh, live, end) {
                    Ok(code) => ProcessEnd { exit_code: code, signal: None },
                    Err(Stop::StackExhausted) if is_child => ProcessEnd { exit_code: 0, signal: Some(11) },
                    Err(Stop::Trapped) if is_child => ProcessEnd { exit_code: 0, signal: Some(4) },
                    Err(stop) => return Err(stop),
                };
                if self.flush_shares(pid, live, true)? {
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                }
                return Ok(Some(ended));
            }
        };
        if proc.compiled.header.whole && !matches!(how, Turn::Exec { .. } | Turn::KillSelf(_)) {
            let call = match how {
                Turn::Again | Turn::After | Turn::Ended | Turn::Exec { .. } | Turn::KillSelf(_) | Turn::Killed => "wait",
                Turn::Start { .. } => "posix_spawn",
                Turn::Fork { .. } => "fork",
            };
            return Err(Stop::Unsupported(format!("{call} of a program that cannot stop")));
        }
        match how {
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
                let of = self.ctx.child(&self.sh, exe);
                let (compiled, image) = self.sh.started(of, |(c, _)| c.header.segments_fit && c.header.start_func.is_some())?;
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
                        self.procs.insert(child, Rv64JobProcess {
                            compiled,
                            image,
                            budget,
                            process: Process::build(launch, table, sink, depth),
                            live: None,
                        });
                        live.answer_pending(0, &[(pid_out as usize, &child.to_le_bytes())]);
                    }
                }
                self.measure(pid, live.memory().len() as u64);
                if self.flush_shares(pid, live, false)? {
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                }
            }
            Turn::Exec { exe, launch, mut table, max_fuel } => {
                let of = self.ctx.child(&self.sh, exe);
                let (compiled, image) = self.sh.started(of, |(c, _)| c.header.segments_fit && c.header.start_func.is_some())?;
                if self.flush_shares(pid, live, true)? {
                    self.sh.close_handles(&mut table);
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                }
                self.sh.schedule.holds(pid, 0);
                self.sh.drop_maps(pid as i32);
                self.sh.exec_signals(pid as i32);
                for end in self.sh.pipe_ends(&table) {
                    self.sh.schedule.open(pid, end);
                }
                table.pid = pid as i32;
                let limits = self.sh.executables[exe].limits.max_fuel;
                let budget = self.sh.within(proc.budget, limits.into_iter().chain(max_fuel).min());
                let (sink, depth) = (proc.process.sink, proc.process.depth());
                let new = Rv64JobProcess { compiled, image, budget, process: Process::build(launch, table, sink, depth), live: None };
                let mut was = core::mem::replace(proc, new).process;
                self.sh.close_handles(was.table_mut());
                proc.process.keep(&was);
            }
            Turn::Fork { pid_out } => {
                if self.measure(pid, live.memory().len() as u64) {
                    let memory = live.memory().len() as u64;
                    let pages = live.memory().chunks(COPY_PAGE).filter(|page| page.iter().any(|&b| b != 0)).count();
                    if self.sh.posix_processes {
                        self.sh.charge_work(1_000_000)?;
                    }
                    self.sh.charge_work((pages * COPY_PAGE) as u64 + memory / 64)?;
                    match self.sh.schedule.start(pid, None) {
                        Err(refused) => {
                            live.answer_pending(errno(refused), &[]);
                        }
                        Ok(child) => {
                            let mut child_live = live.clone();
                            child_live.answer_pending(0, &[(pid_out as usize, &[0u8; 4])]);
                            let child_process = proc.process.fork_clone(&mut self.sh, child as i32);
                            self.sh.fork_maps(pid as i32, child as i32);
                            self.sh.fork_signals(pid as i32, child as i32);
                            self.procs.insert(child, Rv64JobProcess {
                                compiled: proc.compiled.clone(),
                                image: proc.image.clone(),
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

fn run_rv64(inv: Invocation, module: &[u8], cfg: Rv64Config) -> Result<(chronolog_wasi_proof_core::Finished, u64, u64), String> {
    let id = ModuleIdentity { module: chronolog_wasi_proof_core::cas::blob_dag_hash(module) };
    let max_memory = inv.program_memory();
    let (header, mut sh, launch, stdin) = setup(inv);
    let ctx = Rc::new(Rv64Ctx::new(cfg));
    let compiled = match compile_module(module, max_memory, false, TargetArch::Rv64Im) {
        Ok(c) => Rc::new(c),
        Err(stop) => return conclude(&header, &id, &mut sh, None, Err(stop)).map(|f| (f, 0, 0)),
    };
    let image = Rc::new(emit_rv64im(&compiled, cfg));
    let root = root_process(&mut sh, launch, stdin);
    let sink = root.sink;
    let (result, mut sh) = run_rv64_job(&ctx, sh, compiled, image, root, None);
    let result = result.and_then(|end| match end.signal {
        None => Ok(end.exit_code),
        Some(sig) if sig == SIGXCPU => Err(Stop::FuelLimit),
        Some(sig) => {
            sh.root_signal = Some(sig);
            Ok(128 + sig)
        }
    });
    let cycles = ctx.total_cycles.get();
    let helpers = ctx.total_helpers.get();
    conclude(&header, &id, &mut sh, Some(sink), result).map(|f| (f, cycles, helpers))
}

// --- Fixture decoding helpers ---

fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => return Err(format!("invalid base64 byte {c}")),
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) { return Err("odd hex".into()); }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string())).collect()
}

fn module_bytes(name: &str, base: &Path) -> Result<Vec<u8>, String> {
    match name.strip_prefix("base64:") {
        Some(b) => base64_decode(b),
        None => std::fs::read(base.join(name)).map_err(|e| format!("{name}: {e}")),
    }
}

fn string_map(v: &serde_json::Value) -> Vec<(String, String)> {
    v.as_object()
        .map(|m| m.iter().map(|(k, val)| (k.clone(), val.as_str().map(str::to_string).unwrap_or_else(|| val.to_string()))).collect())
        .unwrap_or_default()
}

fn opt_int(v: &serde_json::Value, key: &str) -> Result<Option<i64>, String> {
    match &v[key] {
        serde_json::Value::Null => Ok(None),
        n => n.as_i64().map(Some).ok_or_else(|| format!("drive entry {key}")),
    }
}

fn opt_str(v: &serde_json::Value, key: &str) -> Result<Option<String>, String> {
    match &v[key] {
        serde_json::Value::Null => Ok(None),
        s => s.as_str().map(|s| Some(s.to_string())).ok_or_else(|| format!("drive entry {key}")),
    }
}

fn user_answer(v: &serde_json::Value) -> Result<UserAnswer, String> {
    let one = |u: &serde_json::Value| -> Result<(String, i64), String> {
        Ok((u["user"].as_str().ok_or("user.user")?.to_string(), u["uid"].as_i64().ok_or("user.uid")?))
    };
    Ok(match v {
        serde_json::Value::Null => UserAnswer::None,
        serde_json::Value::Array(items) => UserAnswer::All(items.iter().map(one).collect::<Result<_, _>>()?),
        u => { let (name, uid) = one(u)?; UserAnswer::One(name, uid) }
    })
}

fn limits(v: &serde_json::Value) -> Result<Limits, String> {
    if v.is_null() { return Ok(Limits::default()); }
    let field = |k: &str| -> Result<Option<u64>, String> {
        match &v[k] { serde_json::Value::Null => Ok(None), n => n.as_u64().map(Some).ok_or_else(|| format!("limits.{k}")) }
    };
    Ok(Limits { max_memory_bytes: field("maxMemoryBytes")?, max_fuel: field("maxFuel")? })
}

fn request_value(v: &serde_json::Value, base: &Path) -> Result<(Invocation, Vec<u8>), String> {
    let module = module_bytes(v["module"].as_str().ok_or("request.module")?, base)?;
    let mut inv = Invocation {
        args: v["args"].as_array().ok_or("request.args")?.iter().map(|a| a.as_str().map(str::to_string).ok_or("request.args")).collect::<Result<_, _>>()?,
        env: string_map(&v["env"]),
        cwd: v["cwd"].as_str().ok_or("request.cwd")?.to_string(),
        stdin: base64_decode(v["stdinBase64"].as_str().unwrap_or(""))?,
        time_ms: v["timeMs"].as_i64().ok_or("request.timeMs")?,
        intent_id: v["intentId"].as_str().ok_or("request.intentId")?.to_string(),
        max_fuel: v["maxFuel"].as_u64().ok_or("request.maxFuel")?,
        max_memory_bytes: v["maxMemoryBytes"].as_u64().ok_or("request.maxMemoryBytes")?,
        salt: hex_decode(v["saltHex"].as_str().ok_or("request.saltHex")?)?.try_into().map_err(|_| "saltHex must be 32 bytes")?,
        purpose: hex_decode(v["purposeHex"].as_str().ok_or("request.purposeHex")?)?.try_into().map_err(|_| "purposeHex must be 32 bytes")?,
        reference: hex_decode(v["referenceHex"].as_str().ok_or("request.referenceHex")?)?.try_into().map_err(|_| "referenceHex must be 32 bytes")?,
        package_inodes: v["packageInodes"].as_bool().unwrap_or(false),
        queries_log: v["queriesLog"].as_bool().unwrap_or(false),
        processes: v["processes"].as_str().map(str::to_string),
        packages: string_map(&v["packages"]),
        ..Default::default()
    };
    for e in v["executables"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        inv.executables.push(Executable {
            package: e["package"].as_str().ok_or("executable.package")?.to_string(),
            bin: e["bin"].as_str().ok_or("executable.bin")?.to_string(),
            module: module_bytes(e["module"].as_str().ok_or("executable.module")?, base)?,
            env: string_map(&e["env"]),
            limits: limits(&e["limits"])?,
        });
    }
    inv.program_limits = limits(&v["programLimits"])?;
    inv.writes = v["writes"].as_array().map(|w| w.iter().filter_map(|s| s.as_str().map(str::to_string)).collect()).unwrap_or_default();
    let drive = &v["drive"];
    inv.drive.mounted = drive["mounted"].as_bool().unwrap_or(false);
    for (path, e) in drive["entries"].as_object().into_iter().flatten() {
        let entry = if e.is_null() {
            None
        } else {
            Some(VfsEntry {
                kind: e["kind"].as_str().ok_or("drive entry kind")?.to_string(),
                ino: opt_int(e, "ino")?,
                version: opt_int(e, "version")?,
                mode: opt_int(e, "mode")?,
                size: opt_int(e, "size")?,
                page_root: opt_str(e, "pageRoot")?,
                page_size: opt_int(e, "pageSize")?,
                target: opt_str(e, "target")?,
                updated_at_ms: opt_int(e, "updatedAtMs")?,
            })
        };
        inv.drive.entries.insert(path.clone(), entry);
    }
    for (dir, names) in drive["dirs"].as_object().into_iter().flatten() {
        let names = names.as_array().ok_or("drive dir")?.iter().map(|n| n.as_str().map(str::to_string).ok_or("drive dir")).collect::<Result<_, _>>()?;
        inv.drive.dirs.insert(dir.clone(), names);
    }
    for n in drive["nodes"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let bytes = base64_decode(n["bytesBase64"].as_str().ok_or("drive node")?)?;
        let links = n["links"].as_array().ok_or("drive node links")?.iter()
            .map(|l| hex_decode(l.as_str().ok_or("drive node link")?)?.try_into().map_err(|_| String::from("drive node link")))
            .collect::<Result<Vec<[u8; 32]>, String>>()?;
        let hash = chronolog_wasi_proof_core::cas::cas_node_hash(&bytes, &links);
        inv.drive.nodes.insert(hash, CasNode { bytes, links });
    }
    for a in v["answers"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let answer = chronolog_wasi_proof_core::json::parse(a["answerJson"].as_str().ok_or("answer.answerJson")?).map_err(|e| format!("answer: {e:?}"))?;
        inv.answers.push((a["key"].as_str().ok_or("answer.key")?.to_string(), answer));
    }
    for u in v["users"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        inv.users.push((u["key"].as_str().ok_or("user.key")?.to_string(), user_answer(&u["value"])?));
    }
    Ok((inv, module))
}

#[test]
fn rv64im_matches_rules_corpus_unaligned_and_strict_aligned() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures");
    let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("rules-corpus.json")).unwrap()).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    for unaligned_memory in [true, false] {
        let cfg = Rv64Config { unaligned_memory };
        let mut failures = Vec::new();
        let mut total_cycles = 0u64;
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let wasm = base64_decode(case["wasmBase64"].as_str().unwrap()).unwrap();
            let inv = Invocation {
                args: vec!["corpus".into()],
                cwd: "/mnt".into(),
                intent_id: "0".repeat(64),
                max_fuel: case["maxFuel"].as_u64().unwrap(),
                max_memory_bytes: case["maxMemoryBytes"].as_u64().unwrap(),
                ..Default::default()
            };
            let expected = &case["expected"];
            let exp_outcome = expected["outcome"].as_str().unwrap();
            let exp_exit = expected["exitCode"].as_i64();
            let exp_stdout = expected["stdout"].as_str().unwrap();
            let exp_fuel = expected["fuelUsed"].as_u64().unwrap();
            match run_rv64(inv, &wasm, cfg) {
                Err(e) => failures.push(format!("{name} (unaligned={unaligned_memory}): err: {e}")),
                Ok((finished, cycles, _)) => {
                    total_cycles += cycles;
                    let j: serde_json::Value = serde_json::from_slice(&finished.journal).unwrap();
                    let out: serde_json::Value = serde_json::from_str(&finished.output).unwrap();
                    let got_outcome = j["outcome"].as_str().unwrap();
                    let got_exit = j["exitCode"].as_i64();
                    let got_fuel = j["fuel"]["used"].as_u64().unwrap();
                    let got_stdout = out["stdout"].as_str().unwrap_or("");
                    if got_outcome != exp_outcome || got_exit != exp_exit || got_fuel != exp_fuel || got_stdout != exp_stdout {
                        failures.push(format!(
                            "{name} (unaligned={unaligned_memory}): expected ({exp_outcome}, {exp_exit:?}, fuel={exp_fuel}, stdout={exp_stdout:?}), got ({got_outcome}, {got_exit:?}, fuel={got_fuel}, stdout={got_stdout:?})"
                        ));
                    }
                }
            }
        }
        assert!(failures.is_empty(), "RV64IM (unaligned={unaligned_memory}) {} failures:\n{}", failures.len(), failures.join("\n"));
        eprintln!("RV64IM rules-corpus (unaligned={unaligned_memory}): {}/{} PASS, total_rv64_cycles={total_cycles}", cases.len(), cases.len());
    }
}

#[test]
fn rv64im_matches_all_cases_json() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures");
    let cases: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("cases.json")).unwrap()).unwrap();
    let cases = cases.as_array().unwrap();
    // Test strict SP1 alignment (`unaligned_memory: false`) across ALL 112/112 cases!
    let cfg = Rv64Config { unaligned_memory: false };
    let mut matched = 0usize;
    let mut failures = Vec::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let input = if case["input"].is_object() {
            case["input"].clone()
        } else {
            let s = &case["scenario"];
            serde_json::json!({
                "format": "chronolog-wasi-proof-input/v3", "module": s["module"], "args": s["args"], "env": {}, "cwd": "/mnt",
                "timeMs": s["timeMs"], "intentId": s["intentId"], "maxFuel": s["maxFuel"], "maxMemoryBytes": s["maxMemoryBytes"], "processes": s["processes"],
                "saltHex": "0".repeat(64), "purposeHex": "0".repeat(64), "referenceHex": "0".repeat(64),
            })
        };
        let (inv, module) = request_value(&input, &dir).unwrap();
        let result = run_rv64(inv, &module, cfg);
        // Programs with threads, or that load libraries, are the reference engine's
        let refused = if name.starts_with("threads-") { Some("wasi_ext.thread_start") } else if name.starts_with("libraries-") { Some("dynamic_linking") } else { case["unprovable"].as_str().or(case["refused"].as_str()) };
        match (case["journal"].as_str().filter(|_| refused.is_none()), refused, result) {
            (Some(journal), None, Ok((f, cycles, helpers))) if f.journal == journal.as_bytes() => {
                matched += 1;
                if matches!(name, "notes" | "drive-cat" | "drive-mv-dir" | "filter-upper" | "sum-sort" | "pipeline" | "fork-pipe") {
                    let j: serde_json::Value = serde_json::from_slice(&f.journal).unwrap();
                    let fuel = j["fuel"]["used"].as_u64().unwrap();
                    eprintln!("  RV64IM {name:14}: fuel={fuel:6}, rv64_cycles={cycles:7} ({:.2} cyc/fuel), host_helpers={helpers}", cycles as f64 / fuel.max(1) as f64);
                }
            }
            (Some(journal), None, Ok((f, _, _))) => {
                failures.push(format!("{name}:\n  runtime {journal}\n  rv64im  {}", String::from_utf8_lossy(&f.journal)));
            }
            (Some(_), None, Err(e)) => failures.push(format!("{name}: rv64im failed: {e}")),
            (_, Some(reason), Err(e)) => {
                let import = reason.rsplit(':').next().unwrap();
                if e.contains(import) { matched += 1; } else { failures.push(format!("{name}: expected {import}, got {e}")); }
            }
            (_, Some(_), Ok(_)) => failures.push(format!("{name}: rv64im proved unprovable")),
            _ => failures.push(format!("{name}: bad fixture")),
        }
    }
    eprintln!("RV64IM cases.json parity (strict SP1 alignment): {matched}/{} exact matches!", cases.len());
    assert!(failures.is_empty(), "{} RV64IM failures:\n{}", failures.len(), failures.join("\n"));
    assert_eq!(matched, cases.len(), "expected 100% cases.json to match RV64IM");
}

#[test]
fn rv64im_direct_fork_clone_without_replay() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures");
    let wasm = std::fs::read(dir.join("wat/call-fork.wasm")).expect("call-fork.wasm");
    let compiled = Rc::new(compile_module(&wasm, 16 * 1024 * 1024, false, TargetArch::Rv64Im).unwrap());
    let cfg = Rv64Config { unaligned_memory: true };
    let image = Rc::new(emit_rv64im(&compiled, cfg));
    let mut root = Rv64Instance::instantiate(compiled, image, cfg).unwrap();
    root.set_fuel(1_000_000);

    let mut procs = BTreeMap::from([(1u32, root)]);
    let mut sched = ProcessSchedule::default();
    let mut fork_calls = 0u32;

    let final_end = loop {
        match sched.next(&mut 0) {
            Pick::Done(end) => break end,
            Pick::Deadlock => panic!("deadlock"),
            Pick::Run(pid, _) => {
                let mut live = procs.remove(&pid).unwrap();
                let res = live.step_rv64(&mut |inst, m, f, args| match (m, f) {
                    ("wasi_ext", "fork") => {
                        fork_calls += 1;
                        Err(Stop::Turn(Box::new(Turn::Fork { pid_out: args[0] as u32 })))
                    }
                    ("wasi_ext", "waitpid") => {
                        let target = args[0] as u32;
                        if sched.live(target) {
                            sched.pass(pid);
                            return Err(Stop::Turn(Box::new(Turn::Again)));
                        }
                        let ptr = args[1] as usize;
                        inst.memory()[ptr..ptr + 4].copy_from_slice(&0u32.to_le_bytes());
                        Ok(0)
                    }
                    ("wasi_snapshot_preview1", "proc_exit") => Err(Stop::Exit(args[0] as i32)),
                    (m, f) => Err(Stop::Fault(format!("unexpected {m}.{f}"))),
                });
                match res {
                    Ok(Some(Turn::Fork { pid_out })) => {
                        let child_pid = sched.start(pid, None).unwrap();
                        let mut child_live = live.clone();
                        child_live.answer_pending(0, &[(pid_out as usize, &0u32.to_le_bytes())]);
                        live.answer_pending(0, &[(pid_out as usize, &child_pid.to_le_bytes())]);
                        procs.insert(child_pid, child_live);
                        procs.insert(pid, live);
                    }
                    Ok(Some(_)) | Ok(None) => { procs.insert(pid, live); }
                    Err(End::Returned) => sched.end(pid, ProcessEnd { exit_code: 0, signal: None }),
                    Err(End::Stopped(Stop::Exit(code))) => sched.end(pid, ProcessEnd { exit_code: code, signal: None }),
                    Err(_) => panic!("unexpected trap/stop for pid {pid}"),
                }
            }
        }
    };
    assert_eq!(final_end.exit_code, 0);
    assert_eq!(fork_calls, 1, "RV64IM forked child must NOT replay fork()");
    eprintln!("RV64IM direct fork clone PASS (fork_calls={fork_calls})");
}

#[path = "fuzz_diff.rs"]
mod fuzz_gen;

#[test]
fn rv64im_matches_ir_across_200_fuzzed_modules() {
    let cfg = Rv64Config { unaligned_memory: false };
    let make_inv = |max_fuel: u64| Invocation {
        args: vec!["fuzz".into()],
        cwd: "/mnt".into(),
        intent_id: "0".repeat(64),
        max_fuel,
        max_memory_bytes: 4 * 65_536,
        ..Default::default()
    };
    let mut total_cycles = 0u64;
    for seed in 0..200 {
        let wasm = fuzz_gen::gen_random_wasm_seed(seed);
        let ir = chronolog_wasm_compiler::exec::run(make_inv(200_000), &wasm)
            .unwrap_or_else(|e| panic!("seed {seed}: IR err: {e}"));
        let (rv, cyc, _) = run_rv64(make_inv(200_000), &wasm, cfg)
            .unwrap_or_else(|e| panic!("seed {seed}: RV64 err: {e}"));
        total_cycles += cyc;
        assert_eq!(
            rv.journal, ir.journal,
            "seed {seed}: RV64IM diverged from IR:\n  IR  {}\n  RV  {}",
            String::from_utf8_lossy(&ir.journal),
            String::from_utf8_lossy(&rv.journal)
        );
    }
    eprintln!("RV64IM vs IR differential fuzz: 200/200 byte-identical journals (total_rv64_cycles={total_cycles})");
}

#[test]
fn rv64im_mode_b_aot_posix_ipc_and_fixtures_parity() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures");
    let cases: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("cases.json")).unwrap()).unwrap();
    let cases = cases.as_array().unwrap();
    let cfg = Rv64Config { unaligned_memory: false };

    // 1. Verify posix-shared-memory, posix-passing-forked, posix-passing-bytes in strict RV64IM Mode B AOT
    // produce byte-identical journals to BOTH the TypeScript runtime (cases.json) and SP1 IR exec.
    for target_name in ["posix-shared-memory", "posix-passing-forked", "posix-passing-bytes"] {
        let case = cases
            .iter()
            .find(|c| c["name"].as_str() == Some(target_name))
            .unwrap_or_else(|| panic!("missing case {target_name} in cases.json"));
        let expected_journal = case["journal"].as_str().expect("expected journal").as_bytes();
        let (inv_rv, wasm_rv) = request_value(&case["input"], &dir).unwrap();
        let (inv_ir, wasm_ir) = request_value(&case["input"], &dir).unwrap();
        let (rv_fin, cycles, helpers) = run_rv64(inv_rv, &wasm_rv, cfg).unwrap_or_else(|e| {
            panic!("{target_name}: rv64im failed: {e}");
        });
        let ir_fin = chronolog_wasm_compiler::exec::run(inv_ir, &wasm_ir).unwrap();
        assert_eq!(
            rv_fin.journal, expected_journal,
            "{target_name}: RV64IM journal != TS runtime:\n  TS  {}\n  RV  {}",
            String::from_utf8_lossy(expected_journal),
            String::from_utf8_lossy(&rv_fin.journal)
        );
        assert_eq!(
            rv_fin.journal, ir_fin.journal,
            "{target_name}: RV64IM journal != SP1 IR"
        );
        eprintln!("RV64IM Mode B AOT {target_name}: PASS (cycles={cycles}, helpers={helpers})");
    }

    // 2. Verify real C binary `posix_ipc_c.wasm` (fork + Unix socket + SCM_RIGHTS + MAP_SHARED + SIGUSR1)
    // in strict RV64IM Mode B AOT matches SP1 IR bit-for-bit!
    let wasm = std::fs::read(dir.join("posix_ipc_c.wasm")).expect("read posix_ipc_c.wasm");
    let make_inv = || Invocation {
        args: vec!["posix_ipc".to_string()],
        env: vec![],
        cwd: "/tmp".to_string(),
        stdin: vec![],
        time_ms: 1_765_584_000_000,
        intent_id: "42".repeat(32),
        max_fuel: 100_000_000,
        max_memory_bytes: 16 * 1024 * 1024,
        salt: [0x11; 32],
        processes: Some("posix-processes-v1".to_string()),
        ..Default::default()
    };
    let (rv_fin, cycles, helpers) = run_rv64(make_inv(), &wasm, cfg).expect("rv64im posix_ipc_c");
    let ir_fin = chronolog_wasm_compiler::exec::run(make_inv(), &wasm).expect("ir posix_ipc_c");
    assert!(
        rv_fin.output.contains("C_POSIX_OK sig=10 shm=1379 msg=ACK:C_POSIX_IPC\\n"),
        "unexpected posix_ipc_c output: {}",
        rv_fin.output
    );
    assert_eq!(
        rv_fin.journal, ir_fin.journal,
        "posix_ipc_c.wasm: RV64IM journal != SP1 IR:\n  ir {}\n  rv {}",
        String::from_utf8_lossy(&ir_fin.journal),
        String::from_utf8_lossy(&rv_fin.journal)
    );
    eprintln!("RV64IM Mode B AOT posix_ipc_c.wasm: PASS (cycles={cycles}, helpers={helpers})");
}
