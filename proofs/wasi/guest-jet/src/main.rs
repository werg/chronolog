//! Jet guest: the metered module, translated ahead of time to RV32IM, runs natively in the zkVM.
//!
//! The image commits to the translation: the module's blob DAG root, the metered digest, the
//! memory limit and the translator pin are constants of this binary and the translated code is
//! its text. It shares the host, the outcome mapping and the journal with the reference guest
//! (`chronolog-wasi-proof-core`), so an equivalent execution commits a byte-identical journal.
//!
//! Multi-process `fork()`, `posix_spawn()` (of the same module), `proc_exec()` (of the same
//! module), cooperative pipes, sockets, `SCM_RIGHTS`, `MAP_SHARED`, and signals all execute
//! natively as RV32IM machine code via a fixed-address swap-stack fiber scheduler (`jet-rt.c`).
#![no_main]
risc0_zkvm::guest::entry!(main);

use chronolog_wasi_proof_core::cas::blob_dag_hash;
use chronolog_wasi_proof_core::host::{Instance, Process, Shared, Spawner, Stop, Turn, SIGXCPU};
use chronolog_wasi_proof_core::schedule::{Pick, ProcessEnd, ProcessSchedule, Refused, PROCESS_TURN_FUEL};
use chronolog_wasi_proof_core::statement::{Invocation, ModuleIdentity};
use chronolog_wasi_proof_core::{classify, conclude as finish, root_process, setup, End};
use risc0_zkvm::guest::env;
use std::collections::BTreeMap;

include!(concat!(env!("OUT_DIR"), "/jet_meta.rs"));

/// The translator pin, kept in the image so the binding is auditable from the ELF alone.
#[used]
#[link_section = ".rodata.chronolog_jet_translator"]
static TRANSLATOR_PIN: &str = TRANSLATOR;

const COPY_PAGE: usize = 4096;
/// The processes' stack ends 512 KiB below the scheduler's top (`JET_STACK_TOP` in `jet-rt.c`); half of that has to be free.
const SCHEDULER_STACK_FLOOR: u32 = 0x0018_0400 + 0x4_0000;
const ERRNO_AGAIN: u32 = 6;
const ERRNO_NOMEM: u32 = 48;
const SIGBUS: i32 = 7;
const SIGKILL: i32 = 9;

// Yield reasons returned from a fiber back to the scheduler.
const YIELD_RETURNED: u32 = 1;
const YIELD_TURN: u32 = 2;
const YIELD_STOP: u32 = 3;
const YIELD_TRAP: u32 = 4;

// Resume commands passed from the scheduler into a fiber.
const RESUME_INIT: u32 = 0;
const RESUME_WITH_VAL: u32 = 1;
const RESUME_AGAIN: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct JetFiberRegs {
    ra: u32,
    sp: u32,
    s0: u32,
    s1: u32,
    s2: u32,
    s3: u32,
    s4: u32,
    s5: u32,
    s6: u32,
    s7: u32,
    s8: u32,
    s9: u32,
    s10: u32,
    s11: u32,
}

extern "C" {
    static chronolog_jet_has_start: u32;
    fn chronolog_jet_instance_size() -> u32;
    fn chronolog_jet_instantiate();
    fn chronolog_jet_swap_in(src: *const u8);
    fn chronolog_jet_swap_out(dst: *mut u8);
    fn chronolog_jet_clone_instance(dst: *mut u8, src: *const u8);
    fn chronolog_jet_free_instance(inst: *mut u8);
    fn chronolog_jet_instance_memory(inst: *mut u8, len: *mut u64) -> *mut u8;
    fn chronolog_jet_start();
    fn chronolog_jet_memory(len: *mut u64) -> *mut u8;
    fn chronolog_jet_fuel() -> *mut u64;
    fn chronolog_jet_depth() -> *mut u32;
    fn chronolog_jet_grow_refused() -> *mut u32;

    fn jet_fiber_init_regs(regs: *mut JetFiberRegs);
    fn jet_fiber_stack_used(regs: *const JetFiberRegs) -> u32;
    fn jet_fiber_save_stack(regs: *const JetFiberRegs, dst: *mut u8, len: u32);
    fn jet_fiber_restore_stack(regs: *const JetFiberRegs, src: *const u8, len: u32);
    fn jet_fiber_switch(save_out: *mut JetFiberRegs, load_in: *const JetFiberRegs, ret_val: u32) -> u32;
}

/// Active fiber context bridged between the scheduler (main stack) and the running fiber
/// (below `JET_STACK_TOP`). Only one fiber runs at a time.
struct ActiveContext {
    sched_regs: JetFiberRegs,
    fiber_regs: JetFiberRegs,
    shared: *mut Shared,
    process: *mut Process,
    instantiating: bool,
    yield_turn: Option<Turn>,
    yield_stop: Option<Stop>,
    trap_depth: i64,
    trap_grow_refused: bool,
    resume_val: u32,
}

static mut ACTIVE: ActiveContext = ActiveContext {
    sched_regs: JetFiberRegs {
        ra: 0, sp: 0, s0: 0, s1: 0, s2: 0, s3: 0, s4: 0, s5: 0, s6: 0, s7: 0, s8: 0, s9: 0, s10: 0, s11: 0,
    },
    fiber_regs: JetFiberRegs {
        ra: 0, sp: 0, s0: 0, s1: 0, s2: 0, s3: 0, s4: 0, s5: 0, s6: 0, s7: 0, s8: 0, s9: 0, s10: 0, s11: 0,
    },
    shared: core::ptr::null_mut(),
    process: core::ptr::null_mut(),
    instantiating: false,
    yield_turn: None,
    yield_stop: None,
    trap_depth: 0,
    trap_grow_refused: false,
    resume_val: 0,
};

#[allow(static_mut_refs)]
fn active() -> &'static mut ActiveContext {
    unsafe { &mut ACTIVE }
}

/// Yield from the currently running fiber back to the scheduler on the main stack.
fn fiber_yield(reason: u32) -> u32 {
    let ctx = active();
    unsafe { jet_fiber_switch(&mut ctx.fiber_regs, &ctx.sched_regs, reason) }
}

/// Synchronous `chronolog_proc.spawn` inside a jet: only other modules use it, which this image
/// does not contain. (`posix_spawn`, `fork`, and `proc_exec` go through `Turn::*` in the scheduler.)
struct NoSyncChildren;

impl Spawner for NoSyncChildren {
    fn spawn(&mut self, _: &mut Shared, _: usize, _: Process, _: Option<usize>) -> Result<ProcessEnd, Stop> {
        Err(Stop::Unsupported(
            "a child process in a jet (the reference image proves runs with children)".into(),
        ))
    }
}

struct JetInstance;

impl Instance for JetInstance {
    fn memory(&mut self) -> &mut [u8] {
        let mut len = 0u64;
        unsafe {
            let ptr = chronolog_jet_memory(&mut len);
            if ptr.is_null() {
                return &mut [];
            }
            core::slice::from_raw_parts_mut(ptr, len as usize)
        }
    }
    fn fuel(&mut self) -> i64 {
        unsafe { *chronolog_jet_fuel() as i64 }
    }
    fn set_fuel(&mut self, value: i64) {
        unsafe { *chronolog_jet_fuel() = value as u64 }
    }
}

#[no_mangle]
pub extern "C" fn chronolog_jet_fiber_entry() -> ! {
    unsafe {
        chronolog_jet_start();
    }
    let _ = fiber_yield(YIELD_RETURNED);
    unreachable!("returned fiber resumed")
}

#[no_mangle]
pub extern "C" fn chronolog_jet_host_call(
    module: *const u8,
    module_len: u32,
    field: *const u8,
    field_len: u32,
    args: *const u64,
    nargs: u32,
) -> u64 {
    let (module, field, args) = unsafe {
        (
            core::str::from_utf8_unchecked(core::slice::from_raw_parts(module, module_len as usize)),
            core::str::from_utf8_unchecked(core::slice::from_raw_parts(field, field_len as usize)),
            core::slice::from_raw_parts(args, nargs as usize),
        )
    };
    loop {
        let ctx = active();
        let sh = unsafe { &mut *ctx.shared };
        let proc = unsafe { &mut *ctx.process };
        match proc.call(sh, &mut NoSyncChildren, &mut JetInstance, module, field, args) {
            Ok(v) => return u64::from(v),
            Err(Stop::Turn(how)) => {
                ctx.yield_turn = Some(*how);
                let cmd = fiber_yield(YIELD_TURN);
                if cmd == RESUME_AGAIN {
                    continue;
                }
                return u64::from(active().resume_val);
            }
            Err(stop) => {
                ctx.yield_stop = Some(stop);
                let _ = fiber_yield(YIELD_STOP);
                unreachable!("stopped fiber resumed")
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn chronolog_jet_trap(code: u32) -> ! {
    let ctx = active();
    if ctx.instantiating || code >= 0xffff_fff0 {
        panic!("HOST_FAULT: trap {code} outside guest execution (the runtime raises)");
    }
    ctx.trap_depth = unsafe { i64::from(*chronolog_jet_depth() as i32) };
    ctx.trap_grow_refused = unsafe { *chronolog_jet_grow_refused() != 0 };
    let _ = fiber_yield(YIELD_TRAP);
    unreachable!("trapped fiber resumed")
}

#[no_mangle]
pub extern "C" fn chronolog_jet_alloc_zeroed(size: u32, align: u32) -> *mut u8 {
    if size == 0 {
        return align as usize as *mut u8;
    }
    let layout = std::alloc::Layout::from_size_align(size as usize, align as usize).expect("layout");
    unsafe { std::alloc::alloc_zeroed(layout) }
}

#[no_mangle]
pub extern "C" fn chronolog_jet_dealloc(ptr: *mut u8, size: u32, align: u32) {
    if size == 0 || ptr.is_null() {
        return;
    }
    let layout = std::alloc::Layout::from_size_align(size as usize, align as usize).expect("layout");
    unsafe { std::alloc::dealloc(ptr, layout) }
}

// The libm subset wasm2c calls that the platform does not export; wasm-exact (round half even).
#[no_mangle]
pub extern "C" fn nearbyint(x: f64) -> f64 {
    libm::rint(x)
}
#[no_mangle]
pub extern "C" fn nearbyintf(x: f32) -> f32 {
    libm::rintf(x)
}

fn alloc_instance_buf() -> Vec<u64> {
    let bytes = unsafe { chronolog_jet_instance_size() } as usize;
    vec![0u64; bytes.div_ceil(8).max(1)]
}

struct JetLive {
    /// 8-byte-aligned backing copy of `w2c_jet` (owns its heap-allocated linear memory & tables).
    instance: Vec<u64>,
    regs: JetFiberRegs,
    saved_stack: Vec<u8>,
    resume_cmd: u32,
    resume_val: u32,
}

impl Drop for JetLive {
    fn drop(&mut self) {
        if !self.instance.is_empty() {
            unsafe {
                chronolog_jet_free_instance(self.instance.as_mut_ptr() as *mut u8);
            }
        }
    }
}

impl JetLive {
    fn instantiate_active() -> Self {
        let ctx = active();
        ctx.instantiating = true;
        unsafe {
            chronolog_jet_instantiate();
            *chronolog_jet_depth() = 0;
        }
        ctx.instantiating = false;
        let mut instance = alloc_instance_buf();
        unsafe {
            chronolog_jet_swap_out(instance.as_mut_ptr() as *mut u8);
        }
        let mut regs = JetFiberRegs::default();
        unsafe {
            jet_fiber_init_regs(&mut regs);
        }
        Self {
            instance,
            regs,
            saved_stack: Vec::new(),
            resume_cmd: RESUME_INIT,
            resume_val: 0,
        }
    }

    fn swap_in(&self) {
        unsafe {
            chronolog_jet_swap_in(self.instance.as_ptr() as *const u8);
        }
    }

    fn swap_out(&mut self) {
        unsafe {
            chronolog_jet_swap_out(self.instance.as_mut_ptr() as *mut u8);
        }
    }

    fn fork_clone(&self) -> Self {
        let mut child_inst = alloc_instance_buf();
        unsafe {
            chronolog_jet_clone_instance(
                child_inst.as_mut_ptr() as *mut u8,
                self.instance.as_ptr() as *const u8,
            );
        }
        Self {
            instance: child_inst,
            regs: self.regs,
            saved_stack: self.saved_stack.clone(),
            resume_cmd: RESUME_WITH_VAL,
            resume_val: 0,
        }
    }

    fn instance_memory_mut(&mut self) -> &mut [u8] {
        let mut len = 0u64;
        unsafe {
            let ptr = chronolog_jet_instance_memory(self.instance.as_mut_ptr() as *mut u8, &mut len);
            if ptr.is_null() {
                return &mut [];
            }
            core::slice::from_raw_parts_mut(ptr, len as usize)
        }
    }
}

struct JetJobProcess {
    process: Process,
    budget: Option<usize>,
    live: Option<JetLive>,
    is_child: bool,
}

struct JetJob {
    sh: Shared,
    procs: BTreeMap<u32, JetJobProcess>,
    caller: Option<usize>,
}

fn errno(refused: Refused) -> u32 {
    match refused {
        Refused::Again => ERRNO_AGAIN,
        Refused::NoMemory => ERRNO_NOMEM,
    }
}

fn run_jet_job(mut sh: Shared, first: Process) -> (Result<ProcessEnd, Stop>, Shared) {
    sh.schedule = ProcessSchedule::default();
    let first_proc = JetJobProcess {
        process: first,
        budget: sh.budget,
        live: None,
        is_child: false,
    };
    let mut job = JetJob {
        sh,
        procs: BTreeMap::from([(1, first_proc)]),
        caller: None,
    };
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

impl JetJob {
    fn finish(&mut self, pid: u32, proc: Option<JetJobProcess>, end: ProcessEnd) {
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

    /// Flush `MAP_SHARED` writes for `pid` (expects `pid`'s `w2c_jet` currently swapped into `instance`).
    fn flush_shares(&mut self, pid: u32, ends: bool) -> Result<bool, Stop> {
        if !self.sh.schedule.live(pid) || (!ends && self.sh.schedule.living_count() == 1) {
            return Ok(false);
        }
        let rc = self.sh.give_shared(pid as i32, &mut JetInstance, None)?;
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
            return Err(Stop::Unsupported(
                "a long turn of a process that others wait for".to_string(),
            ));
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

    fn spent(&mut self, pid: u32, proc: JetJobProcess) -> Result<(), Stop> {
        self.sh.run_for(proc.budget);
        let out = self
            .sh
            .used_up(proc.budget)
            .filter(|&out| !self.sh.budgets(self.caller).any(|b| b == out))
            .ok_or(Stop::FuelLimit)?;
        self.procs.insert(pid, proc);
        let users: Vec<u32> = self
            .procs
            .iter()
            .filter(|(_, p)| self.sh.budgets(p.budget).any(|b| b == out))
            .map(|(&pid, _)| pid)
            .collect();
        for pid in users.into_iter().rev() {
            let proc = self.procs.remove(&pid);
            self.finish(pid, proc, ProcessEnd { exit_code: 0, signal: Some(SIGXCPU) });
        }
        Ok(())
    }

    fn same_module(&self, exe: usize) -> Result<(), Stop> {
        let of = &self.sh.executables[exe];
        if blob_dag_hash(&of.module) != MODULE || self.sh.program_memory(&of.limits) != MAX_MEMORY_BYTES {
            return Err(Stop::Unsupported(
                "a child process in a jet (the reference image proves runs with children)".into(),
            ));
        }
        Ok(())
    }

    fn run(&mut self, pid: u32, proc: &mut JetJobProcess) -> Result<Option<ProcessEnd>, Stop> {
        if proc.live.is_none() {
            let live = JetLive::instantiate_active();
            proc.live = Some(live);
            if unsafe { chronolog_jet_has_start } == 0 {
                return Err(Stop::ModuleRejected);
            }
        }
        let live = proc.live.as_mut().expect("jet live");
        live.swap_in();
        let bytes = JetInstance.memory().len() as u64;
        if !self.measure(pid, bytes) {
            live.swap_out();
            return Ok(None);
        }
        self.sh.sync_to(&mut JetInstance);
        self.sh.take_shared(pid as i32, &mut JetInstance)?;

        // Restore this fiber's saved stack to the fixed address.
        if !live.saved_stack.is_empty() {
            unsafe {
                jet_fiber_restore_stack(&live.regs, live.saved_stack.as_ptr(), live.saved_stack.len() as u32);
            }
        }

        let mut cmd = live.resume_cmd;
        let mut rval = live.resume_val;
        let mut regs = live.regs;

        let yielded = loop {
            let ctx = active();
            ctx.fiber_regs = regs;
            ctx.resume_val = rval;
            ctx.shared = &mut self.sh as *mut Shared;
            ctx.process = &mut proc.process as *mut Process;
            ctx.yield_turn = None;
            ctx.yield_stop = None;

            let y = unsafe { jet_fiber_switch(&mut ctx.sched_regs, &ctx.fiber_regs, cmd) };
            assert!(active().sched_regs.sp > SCHEDULER_STACK_FLOOR, "HOST_FAULT: the scheduler's stack");
            regs = active().fiber_regs;
            self.drain_killed();
            if y == YIELD_TURN && matches!(active().yield_turn, Some(Turn::Killed)) {
                active().yield_turn = None;
                rval = 0;
                cmd = RESUME_WITH_VAL;
                continue;
            }
            break y;
        };

        let ctx = active();
        ctx.shared = core::ptr::null_mut();
        ctx.process = core::ptr::null_mut();

        if yielded != YIELD_TURN {
            let end = match yielded {
                YIELD_RETURNED => End::Returned,
                YIELD_STOP => End::Stopped(ctx.yield_stop.take().expect("yield_stop")),
                YIELD_TRAP => End::Trap {
                    depth: ctx.trap_depth,
                    grow_refused: ctx.trap_grow_refused,
                },
                other => panic!("HOST_FAULT: unexpected fiber yield {other}"),
            };
            let is_child = self.sh.posix_processes && (proc.process.depth() > 0 || pid > 1);
            let ended = match classify(&mut self.sh, &mut JetInstance, end) {
                Ok(code) => ProcessEnd { exit_code: code, signal: None },
                Err(Stop::StackExhausted) if is_child => ProcessEnd { exit_code: 0, signal: Some(11) }, // SIGSEGV
                Err(Stop::Trapped) if is_child => ProcessEnd { exit_code: 0, signal: Some(4) }, // SIGILL
                Err(stop) => {
                    live.swap_out();
                    return Err(stop);
                }
            };
            if self.flush_shares(pid, true)? {
                live.swap_out();
                return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
            }
            live.swap_out();
            return Ok(Some(ended));
        }

        let how = ctx.yield_turn.take().expect("yield_turn");
        let whole = if proc.is_child { WHOLE_CHILD } else { WHOLE_ROOT };
        if whole && !matches!(how, Turn::Exec { .. } | Turn::KillSelf(_)) {
            let call = match how {
                Turn::Again | Turn::After | Turn::Ended | Turn::Exec { .. } | Turn::KillSelf(_) | Turn::Killed => "wait",
                Turn::Start { .. } => "posix_spawn",
                Turn::Fork { .. } => "fork",
            };
            live.swap_out();
            return Err(Stop::Unsupported(format!("{call} of a program that cannot stop")));
        }

        // Save fiber registers & active stack bytes (only when fiber may resume).
        if !matches!(how, Turn::KillSelf(_) | Turn::Exec { .. }) {
            let used = unsafe { jet_fiber_stack_used(&regs) } as usize;
            live.saved_stack.resize(used, 0);
            unsafe {
                jet_fiber_save_stack(&regs, live.saved_stack.as_mut_ptr(), used as u32);
            }
            live.regs = regs;
        }

        match how {
            Turn::Again => {
                live.resume_cmd = RESUME_AGAIN;
                let mem_len = JetInstance.memory().len() as u64;
                self.measure(pid, mem_len);
                if self.flush_shares(pid, false)? {
                    live.swap_out();
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                }
                live.swap_out();
            }
            Turn::After | Turn::Ended | Turn::Killed => {
                live.resume_cmd = RESUME_WITH_VAL;
                live.resume_val = 0;
                let mem_len = JetInstance.memory().len() as u64;
                self.measure(pid, mem_len);
                if self.flush_shares(pid, false)? {
                    live.swap_out();
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                }
                live.swap_out();
            }
            Turn::KillSelf(sig) => {
                if self.flush_shares(pid, true)? {
                    live.swap_out();
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                }
                live.swap_out();
                return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(sig) }));
            }
            Turn::Start { exe, launch, mut table, max_fuel, group, pid_out } => {
                let checked = self.same_module(exe);
                self.sh.started(checked, |_| unsafe { chronolog_jet_has_start != 0 })?;
                let ends = self.sh.pipe_ends(&table);
                match self.sh.schedule.start(pid, Some(&ends)) {
                    Err(refused) => {
                        self.sh.close_handles(&mut table);
                        live.resume_cmd = RESUME_WITH_VAL;
                        live.resume_val = errno(refused);
                    }
                    Ok(child) => {
                        if let Some(group) = group {
                            self.sh.schedule.starts_in(child, group);
                        }
                        self.sh.belongs_to(&mut table, child as i32);
                        let limits = self.sh.executables[exe].limits.max_fuel;
                        let budget = self.sh.within(proc.budget, limits.into_iter().chain(max_fuel).min());
                        let (sink, depth) = (proc.process.sink, proc.process.depth());
                        self.procs.insert(
                            child,
                            JetJobProcess {
                                process: Process::build(launch, table, sink, depth),
                                budget,
                                live: None,
                                is_child: true,
                            },
                        );
                        let out = pid_out as usize;
                        JetInstance.memory()[out..out + 4].copy_from_slice(&child.to_le_bytes());
                        live.resume_cmd = RESUME_WITH_VAL;
                        live.resume_val = 0;
                    }
                }
                let mem_len = JetInstance.memory().len() as u64;
                self.measure(pid, mem_len);
                if self.flush_shares(pid, false)? {
                    live.swap_out();
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                }
                live.swap_out();
            }
            Turn::Exec { exe, launch, mut table, max_fuel } => {
                let checked = self.same_module(exe);
                if let Err(stop) = self.sh.started(checked, |_| unsafe { chronolog_jet_has_start != 0 }) {
                    live.swap_out();
                    return Err(stop);
                }
                if self.flush_shares(pid, true)? {
                    self.sh.close_handles(&mut table);
                    live.swap_out();
                    return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                }
                live.swap_out();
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
                let new = JetJobProcess {
                    process: Process::build(launch, table, sink, depth),
                    budget,
                    live: None,
                    is_child: true,
                };
                let mut was = core::mem::replace(proc, new).process;
                self.sh.close_handles(was.table_mut());
                proc.process.keep(&was);
                return Ok(None);
            }
            Turn::Fork { pid_out } => {
                let memory = JetInstance.memory().len() as u64;
                if self.measure(pid, memory) {
                    let pages = JetInstance
                        .memory()
                        .chunks(COPY_PAGE)
                        .filter(|page| page.iter().any(|&b| b != 0))
                        .count();
                    if self.sh.posix_processes {
                        if let Err(stop) = self.sh.charge_work(1_000_000) {
                            live.swap_out();
                            return Err(stop);
                        }
                    }
                    if let Err(stop) = self.sh.charge_work((pages * COPY_PAGE) as u64 + memory / 64) {
                        live.swap_out();
                        return Err(stop);
                    }
                    match self.sh.schedule.start(pid, None) {
                        Err(refused) => {
                            live.resume_cmd = RESUME_WITH_VAL;
                            live.resume_val = errno(refused);
                        }
                        Ok(child) => {
                            // Sync parent's w2c_jet out before cloning it for the child.
                            live.swap_out();
                            let mut child_live = live.fork_clone();
                            let out = pid_out as usize;
                            child_live.instance_memory_mut()[out..out + 4].copy_from_slice(&0u32.to_le_bytes());
                            JetInstance.memory()[out..out + 4].copy_from_slice(&child.to_le_bytes());
                            let child_process = proc.process.fork_clone(&mut self.sh, child as i32);
                            self.sh.fork_maps(pid as i32, child as i32);
                            self.sh.fork_signals(pid as i32, child as i32);
                            self.procs.insert(
                                child,
                                JetJobProcess {
                                    process: child_process,
                                    budget: proc.budget,
                                    live: Some(child_live),
                                    is_child: true,
                                },
                            );
                            live.resume_cmd = RESUME_WITH_VAL;
                            live.resume_val = 0;
                        }
                    }
                    if self.flush_shares(pid, false)? {
                        live.swap_out();
                        return Ok(Some(ProcessEnd { exit_code: 0, signal: Some(SIGBUS) }));
                    }
                }
                live.swap_out();
            }
        }
        Ok(None)
    }
}

fn main() {
    let input = read_input();
    let (mut inv, module) = Invocation::decode(&input).expect("WASI_PROCESS_INPUT_INVALID");
    inv.proven = Some(proven);
    assert!(module.is_empty(), "the jet carries its module");
    assert_eq!(
        inv.max_memory_bytes, MAX_MEMORY_BYTES,
        "JET_MEMORY_LIMIT: this jet was built for another maxMemoryBytes"
    );
    assert_eq!(
        inv.program_memory(), MAX_MEMORY_BYTES,
        "JET_MEMORY_LIMIT: the program's package limits its memory below the jet build"
    );
    let (header, mut shared, launch, stdin) = setup(inv).unwrap_or_else(|e| panic!("{e}"));
    let root = root_process(&mut shared, launch, stdin);
    let sink = root.sink;
    let (result, mut shared) = run_jet_job(shared, root);
    let result = result.and_then(|end| match end.signal {
        None => Ok(end.exit_code),
        Some(sig) if sig == SIGXCPU => Err(Stop::FuelLimit),
        Some(sig) => {
            shared.root_signal = Some(sig);
            Ok(128 + sig)
        }
    });
    let _ = TRANSLATOR_PIN.len();
    let finished = finish(
        &header,
        &ModuleIdentity { module: MODULE },
        &mut shared,
        Some(sink),
        result,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    env::commit_slice(&finished.journal);
    env::exit(0)
}

/// Another proof, inside of this one: an assumption of this guest's receipt, which the prover resolves with the other receipt.
fn proven(_receipt: &[u8], journal: &[u8], image: &[u8; 32]) -> bool {
    env::verify(risc0_zkvm::sha::Digest::from(*image), journal).is_ok()
}

/// The host writes the input length (one word), then the bytes.
fn read_input() -> Vec<u8> {
    let mut len = [0u32; 1];
    env::read_slice(&mut len);
    let mut input = vec![0u8; len[0] as usize];
    env::read_slice(&mut input);
    input
}
