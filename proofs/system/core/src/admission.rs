//! What a run asks of a program before it starts it, in the runtime's order (`compileV3Module`): the
//! metering, the compile budget and the engines' limits (`wasm-compile-budget.ts`,
//! `wasm-engine-limits.ts`), the type of `_start` and the calls (`wasm-call-types.ts`), and whether the
//! segments fit (`wasm-segments.ts`). The program's bytes decide all of it.

use crate::calls::call_params;
use crate::host::Stop;
use crate::meter::{self, Metered, Reader, Rejected};
use crate::stops::Asks;
use alloc::format;
use alloc::vec::Vec;

/// The most locals × control constructs one function may have (`WASM_COMPILE_BUDGET`).
const COMPILE_BUDGET: u64 = 1 << 24;
/// The most entries all tables may start with (`WASM_TABLE_ENTRIES`).
const TABLE_ENTRIES: u64 = 1 << 19;
/// `WASM_ENGINE_LIMITS`, for the sections that begin with a count: section, limit.
const COUNTS: &[(u8, u32)] = &[(1, 1_000_000), (2, 1_000_000), (3, 1_000_000), (4, 100_000), (6, 1_000_000), (7, 1_000_000), (11, 100_000)];
const MAX_PARAMETERS: usize = 1_000;
const MAX_FUNCTION_SIZE: u32 = 7_654_321;
const MAX_LOCALS: u64 = 50_000;

const I32: u8 = 0x7f;
const I64: u8 = 0x7e;
const F32: u8 = 0x7d;
const F64: u8 = 0x7c;

/// A program that runs, metered.
pub struct Program {
    pub metered: Metered,
    /// Whether its segments lie within its memory and tables. One that has another crashes when it starts.
    pub segments_fit: bool,
    /// Whether this program is a dynamically-linked main (`env.{dlopen,dlsym,dlclose,dlerror,dl_param_counts}`).
    pub dynamic: bool,
}

/// Whether `bytes` is a dynamic main (imports any of `DL_FUNCTIONS` from `env`).
pub fn is_dynamic_main(bytes: &[u8]) -> bool {
    if bytes.len() < 8 || &bytes[0..8] != b"\0asm\x01\0\0\0" {
        return false;
    }
    let Ok(secs) = sections(bytes) else { return false };
    for (id, mut r) in secs {
        if id != 2 {
            continue;
        }
        let Ok(n) = r.u32() else { return false };
        for _ in 0..n {
            let (Ok(module), Ok(field), Ok(kind)) = (r.name(), r.name(), r.byte()) else { return false };
            match kind {
                0 => {
                    if module == "env" && meter::dl_function_arity(field).is_some() {
                        return true;
                    }
                    if r.u32().is_err() {
                        return false;
                    }
                }
                1 => {
                    if r.byte().is_err() || minimum(&mut r).is_err() {
                        return false;
                    }
                }
                2 => {
                    if minimum(&mut r).is_err() {
                        return false;
                    }
                }
                3 => {
                    if r.skip(2).is_err() {
                        return false;
                    }
                }
                4 => {
                    if r.byte().is_err() || r.u32().is_err() {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }
    false
}

/// The program `bytes` run as, or how the run ends that would start it: `ModuleRejected`, or
/// `Unsupported` for one the runtime may run and the guest does not.
pub fn admit(bytes: &[u8], memory_max_bytes: u64) -> Result<Program, Stop> {
    let dynamic = is_dynamic_main(bytes);
    let mode = if dynamic { meter::LinkingMode::Main } else { meter::LinkingMode::None };
    let metered = meter::instrument_with(bytes, memory_max_bytes, mode, meter::validate).map_err(|_| refused(bytes))?;
    let module = Module::read(&metered.bytes).map_err(|Rejected(why)| Stop::Fault(format!("ADMISSION: {why}")))?;
    if module.too_complex {
        return Err(Stop::Unsupported("module_too_complex".into()));
    }
    if dynamic && !(module.has_memory_export && module.has_table_export) {
        return Err(Stop::ModuleRejected);
    }
    if module.over_limit || module.start_takes(&[I64]) || !module.calls_offered(dynamic) {
        return Err(Stop::ModuleRejected);
    }
    if module.start_takes(&[F32, F64]) {
        return Err(Stop::Unsupported("start_float".into()));
    }
    let segments_fit = module.segments_fit;
    Ok(Program { metered, segments_fit, dynamic })
}

/// How a program ends that the metering refused. Engines know more of Wasm than the guest does:
/// such a program is not proved to be refused.
fn refused(bytes: &[u8]) -> Stop {
    if !meter::validate(bytes) && meter::validate_any(bytes) {
        return Stop::Unsupported("wasm_features".into());
    }
    Stop::ModuleRejected
}

/// The calls a program makes to run others, or to let them run (`callsProcesses`).
fn process_call(module: &str, name: &str) -> bool {
    match module {
        "wasi_ext" => matches!(name, "fork" | "posix_spawn" | "pipe" | "waitpid" | "setsid" | "thread_start"),
        _ => module == "wasi_snapshot_preview1" && name == "sched_yield",
    }
}

/// Of a function that the pass surely gives a form that stops: its size, its locals, and locals × control constructs.
/// The largest there are in programs people use stay far below.
const STOPPING_SIZE: usize = 1 << 20;
const STOPPING_LOCALS: u64 = 20_000;
const STOPPING_PAIRS: u64 = COMPILE_BUDGET >> 4;

/// Where the program `bytes`, whose runs others may wait for, asks whether its turn is over; empty for one that never has others beside it.
/// `None`: the runtime may have to run it whole (`may_run_whole`).
pub fn asks(bytes: &[u8], dynamic: bool, child: bool) -> Option<Vec<Asks>> {
    if may_run_whole(bytes, child).unwrap_or(true) {
        return None;
    }
    let calls = || sections(bytes).is_ok_and(|all| all.into_iter().any(|(id, r)| id == 2 && imports_process_call(r).unwrap_or(true)));
    if !child && !calls() {
        return Some(Vec::new());
    }
    crate::stops::asks(bytes, if dynamic { meter::LinkingMode::Main } else { meter::LinkingMode::None }).ok()
}

fn imports_process_call(mut r: Reader) -> Result<bool, Rejected> {
    for _ in 0..r.u32()? {
        if process_call(r.name()?, r.name()?) {
            return Ok(true);
        }
        // `may_run_whole` has seen that all are functions
        r.byte()?;
        r.u32()?;
    }
    Ok(false)
}

/// Whether the runtime may have no form of a program that stops where it waits (`wasm-pausing.ts` refuses reference
/// values, several tables, segments used where it could stop, and functions that grow too large): such a program lets others run
/// from inside its calls, in another order, or cannot `fork`. Says so of some that have one. `child`: another started it.
pub fn may_run_whole(bytes: &[u8], child: bool) -> Result<bool, Rejected> {
    let sections = sections(bytes)?;
    let (mut types, mut functions) = (Vec::new(), Vec::new());
    let mut asks = child;
    for (id, mut r) in sections {
        if matches!(id, 0 | 8 | 12) {
            continue;
        }
        let n = r.u32()?;
        if id == 10 && !asks {
            return Ok(false);
        }
        if matches!(id, 4 | 5) && n > 1 {
            return Ok(true);
        }
        for i in 0..n as usize {
            match id {
                1 => {
                    r.byte()?;
                    let (params, results) = (r.vector()?, r.vector()?);
                    if params.iter().chain(results).any(|&t| meter::is_ref(t)) {
                        return Ok(true);
                    }
                    types.push(params.len() as u64);
                }
                2 => {
                    asks |= process_call(r.name()?, r.name()?);
                    if r.byte()? != 0 {
                        return Ok(true);
                    }
                    r.u32()?;
                }
                3 => functions.push(r.u32()?),
                4 => {
                    if r.byte()? != 0x70 {
                        return Ok(true);
                    }
                    minimum(&mut r)?;
                }
                5 => {
                    minimum(&mut r)?;
                }
                6 => {
                    if meter::is_ref(r.byte()?) {
                        return Ok(true);
                    }
                    r.byte()?;
                    constant(&mut r, &[])?;
                }
                7 => {
                    if r.name()?.starts_with("__chronolog_pause") {
                        return Ok(true);
                    }
                    r.byte()?;
                    r.u32()?;
                }
                9 => {
                    let flags = r.u32()?;
                    if flags & 3 == 1 || flags & 3 == 2 && r.u32()? != 0 {
                        return Ok(true);
                    }
                    if flags & 1 == 0 {
                        constant(&mut r, &[])?;
                    }
                    if flags & 3 != 0 {
                        r.byte()?;
                    }
                    for _ in 0..r.u32()? {
                        if flags & 4 == 0 {
                            r.u32()?;
                        } else {
                            if !matches!(r.peek(), Some(0xd0 | 0xd2)) {
                                return Ok(true);
                            }
                            constant(&mut r, &[])?;
                        }
                    }
                }
                10 => {
                    let size = r.u32()? as usize;
                    let end = r.pos + size;
                    let mut locals = functions.get(i).and_then(|&t| types.get(t as usize)).copied().unwrap_or(0);
                    for _ in 0..r.u32()? {
                        locals += u64::from(r.u32()?);
                        if meter::is_ref(r.byte()?) {
                            return Ok(true);
                        }
                    }
                    // What the lowering of threads makes of `memory.init` (`wasm-threads-lowering.ts`)
                    if puts_segment(&mut r, end) {
                        continue;
                    }
                    match plain_constructs(&mut r, end)? {
                        Some(n) if size <= STOPPING_SIZE && locals <= STOPPING_LOCALS && locals * n <= STOPPING_PAIRS => {}
                        _ => return Ok(true),
                    }
                }
                _ => {
                    // One that `memory.init` puts there needs no place
                    if r.u32()? != 1 {
                        constant(&mut r, &[])?;
                    }
                    let length = r.u32()?;
                    r.skip(length as usize)?;
                }
            }
        }
    }
    Ok(false)
}

/// Each section of a module, by id.
pub(crate) fn sections(bytes: &[u8]) -> Result<Vec<(u8, Reader<'_>)>, Rejected> {
    let mut top = Reader::new(bytes);
    top.skip(8)?;
    let mut out = Vec::new();
    while !top.done() {
        let id = top.byte()?;
        let size = top.u32()? as usize;
        let start = top.pos;
        top.skip(size)?;
        out.push((id, Reader::new(&bytes[start..start + size])));
    }
    Ok(out)
}

/// Check compile budget & engine limits for a metered side module (`dylink.0`).
pub fn check_side_limits(metered_bytes: &[u8]) -> Result<(), Stop> {
    let mut r = Reader::new(metered_bytes);
    r.skip(8).map_err(|_| Stop::ModuleRejected)?;
    let mut types: Vec<(&[u8], &[u8])> = Vec::new();
    let mut func_types: Vec<u32> = Vec::new();
    let mut imported_funcs: usize = 0;
    let mut too_complex = false;
    let mut over_limit = false;
    while !r.done() {
        let id = r.byte().map_err(|_| Stop::ModuleRejected)?;
        let size = r.u32().map_err(|_| Stop::ModuleRejected)? as usize;
        let start = r.pos;
        r.skip(size).map_err(|_| Stop::ModuleRejected)?;
        if !matches!(id, 1..=7 | 9..=11) {
            continue;
        }
        let mut s = Reader::new(&metered_bytes[start..start + size]);
        let n = s.u32().map_err(|_| Stop::ModuleRejected)?;
        over_limit |= COUNTS.iter().any(|&(section, limit)| section == id && n > limit);
        match id {
            1 => {
                for _ in 0..n {
                    s.byte().map_err(|_| Stop::ModuleRejected)?;
                    let ty = (
                        s.vector().map_err(|_| Stop::ModuleRejected)?,
                        s.vector().map_err(|_| Stop::ModuleRejected)?,
                    );
                    over_limit |= ty.0.len() > MAX_PARAMETERS || ty.1.len() > MAX_PARAMETERS;
                    types.push(ty);
                }
            }
            2 => {
                for _ in 0..n {
                    s.name().map_err(|_| Stop::ModuleRejected)?;
                    s.name().map_err(|_| Stop::ModuleRejected)?;
                    match s.byte().map_err(|_| Stop::ModuleRejected)? {
                        0 => {
                            func_types.push(s.u32().map_err(|_| Stop::ModuleRejected)?);
                            imported_funcs += 1;
                        }
                        1 => {
                            s.byte().map_err(|_| Stop::ModuleRejected)?;
                            minimum(&mut s).map_err(|_| Stop::ModuleRejected)?;
                        }
                        2 => {
                            minimum(&mut s).map_err(|_| Stop::ModuleRejected)?;
                        }
                        3 => {
                            s.skip(2).map_err(|_| Stop::ModuleRejected)?;
                        }
                        _ => return Err(Stop::ModuleRejected),
                    }
                }
            }
            3 => {
                for _ in 0..n {
                    func_types.push(s.u32().map_err(|_| Stop::ModuleRejected)?);
                }
            }
            10 => {
                for i in 0..n as usize {
                    let fsize = s.u32().map_err(|_| Stop::ModuleRejected)?;
                    let end = s.pos + fsize as usize;
                    let ty = func_types.get(imported_funcs + i).and_then(|&t| types.get(t as usize));
                    let mut locals = ty.map_or(0, |t| t.0.len() as u64);
                    for _ in 0..s.u32().map_err(|_| Stop::ModuleRejected)? {
                        locals += u64::from(s.u32().map_err(|_| Stop::ModuleRejected)?);
                        s.byte().map_err(|_| Stop::ModuleRejected)?;
                    }
                    too_complex |= locals * ((end.saturating_sub(s.pos) / 2) as u64) > COMPILE_BUDGET
                        && locals * constructs(&mut s, end).map_err(|_| Stop::ModuleRejected)? > COMPILE_BUDGET;
                    over_limit |= fsize > MAX_FUNCTION_SIZE || locals > MAX_LOCALS;
                    s.pos = end;
                }
            }
            _ => {}
        }
    }
    if too_complex {
        return Err(Stop::Unsupported("module_too_complex".into()));
    }
    if over_limit {
        return Err(Stop::ModuleRejected);
    }
    Ok(())
}

/// The minimum of a memory's or a table's limits.
fn minimum(r: &mut Reader) -> Result<u64, Rejected> {
    let bounded = r.byte()? & 1 != 0;
    let min = r.u32()?;
    if bounded {
        r.u32()?;
    }
    Ok(u64::from(min))
}

#[derive(Default)]
struct Module<'a> {
    types: Vec<(&'a [u8], &'a [u8])>,
    /// Each function's type, the imported ones first.
    functions: Vec<u32>,
    imports: Vec<(&'a str, &'a str)>,
    start: Option<u32>,
    has_memory_export: bool,
    has_table_export: bool,
    too_complex: bool,
    over_limit: bool,
    segments_fit: bool,
}

impl<'a> Module<'a> {
    /// Reads a metered module: it imports functions only, and its types are numbers and references of a byte each.
    fn read(bytes: &'a [u8]) -> Result<Self, Rejected> {
        let mut m = Module { segments_fit: true, ..Default::default() };
        let (mut globals, mut tables, mut memories) = (Vec::new(), Vec::new(), Vec::new());
        for (id, mut r) in sections(bytes)? {
            if !matches!(id, 1..=7 | 9..=11) {
                continue;
            }
            let n = r.u32()?;
            m.over_limit |= COUNTS.iter().any(|&(section, limit)| section == id && n > limit);
            match id {
                1 => {
                    for _ in 0..n {
                        r.byte()?;
                        let ty = (r.vector()?, r.vector()?);
                        m.over_limit |= ty.0.len() > MAX_PARAMETERS || ty.1.len() > MAX_PARAMETERS;
                        m.types.push(ty);
                    }
                }
                2 => {
                    for _ in 0..n {
                        m.imports.push((r.name()?, r.name()?));
                        r.byte()?;
                        m.functions.push(r.u32()?);
                    }
                }
                3 => {
                    for _ in 0..n {
                        m.functions.push(r.u32()?);
                    }
                }
                4 => {
                    for _ in 0..n {
                        r.byte()?;
                        tables.push(minimum(&mut r)?);
                    }
                    m.over_limit |= tables.iter().sum::<u64>() > TABLE_ENTRIES;
                }
                5 => {
                    for _ in 0..n {
                        memories.push(minimum(&mut r)? * 65_536);
                    }
                }
                6 => {
                    for _ in 0..n {
                        r.skip(2)?;
                        globals.push(constant(&mut r, &globals)?);
                    }
                }
                7 => {
                    for _ in 0..n {
                        let (name, kind, index) = (r.name()?, r.byte()?, r.u32()?);
                        if kind == 0 && name == "_start" {
                            m.start = Some(index);
                        } else if kind == 1 && name == "__indirect_function_table" {
                            m.has_table_export = true;
                        } else if kind == 2 && name == "memory" {
                            m.has_memory_export = true;
                        }
                    }
                }
                9 => {
                    for _ in 0..n {
                        let flags = r.u32()?;
                        let active = flags & 1 == 0;
                        let table = if active && flags & 2 != 0 { r.u32()? } else { 0 };
                        let at = if active { offset(&mut r, &globals)? } else { 0 };
                        if flags & 3 != 0 {
                            r.byte()?;
                        }
                        let length = r.u32()?;
                        for _ in 0..length {
                            if flags & 4 != 0 {
                                constant(&mut r, &globals)?;
                            } else {
                                r.u32()?;
                            }
                        }
                        m.segments_fit &= !active || within(at, length, &tables, table)?;
                    }
                }
                10 => {
                    let imported = m.imports.len();
                    for i in 0..n as usize {
                        let size = r.u32()?;
                        let end = r.pos + size as usize;
                        let ty = m.functions.get(imported + i).and_then(|&t| m.types.get(t as usize));
                        let mut locals = ty.map_or(0, |t| t.0.len() as u64);
                        for _ in 0..r.u32()? {
                            locals += u64::from(r.u32()?);
                            r.byte()?;
                        }
                        // A construct takes two bytes or more: only a function whose size allows it is read
                        m.too_complex |= locals * ((end.saturating_sub(r.pos) / 2) as u64) > COMPILE_BUDGET
                            && locals * constructs(&mut r, end)? > COMPILE_BUDGET;
                        m.over_limit |= size > MAX_FUNCTION_SIZE || locals > MAX_LOCALS;
                        r.pos = end;
                    }
                }
                _ => {
                    for _ in 0..n {
                        let flags = r.u32()?;
                        let active = flags & 1 == 0;
                        let memory = if flags == 2 { r.u32()? } else { 0 };
                        let at = if active { offset(&mut r, &globals)? } else { 0 };
                        let length = r.u32()?;
                        r.skip(length as usize)?;
                        m.segments_fit &= !active || within(at, length, &memories, memory)?;
                    }
                }
            }
        }
        Ok(m)
    }

    /// Whether `_start` takes a value of one of `kinds`. A host passes nothing, which is 0 for an i32. It has
    /// nothing for an i64 (`startFits`), and for a floating-point number a NaN whose bits the engine chooses.
    fn start_takes(&self, kinds: &[u8]) -> bool {
        let ty = self.start.and_then(|f| self.functions.get(f as usize)).and_then(|&t| self.types.get(t as usize));
        ty.is_some_and(|(params, _)| params.iter().any(|t| kinds.contains(t)))
    }

    /// Whether a one-shot run has every call the program imports, with its type (`assertCallsOffered`).
    fn calls_offered(&self, dynamic: bool) -> bool {
        self.imports.iter().zip(&self.functions).all(|(&(module, name), &ty)| {
            if dynamic && module == "env" {
                return meter::dl_function_arity(name).is_some();
            }
            let Some(expected) = call_params(module, name) else {
                return dynamic && module == "wasi_snapshot_preview1";
            };
            let Some((params, results)) = self.types.get(ty as usize) else { return false };
            let returned: &[u8] = if name == "proc_exit" { &[] } else { &[I32] };
            params.len() == expected.len()
                && params.iter().zip(expected.bytes()).all(|(&t, e)| t == if e == b'I' { I64 } else { I32 })
                && *results == returned
        })
    }
}

/// Whether a function's code is `memory.init` of its three parameters and nothing else, and reads past it then.
fn puts_segment(r: &mut Reader, end: usize) -> bool {
    let code = &r.bytes[r.pos.min(end)..end];
    let puts = code.strip_prefix(&[0x20, 0, 0x20, 1, 0x20, 2, 0xfc, 8]).is_some_and(|rest| {
        let mut segment = Reader::new(rest);
        segment.u32().is_ok() && rest[segment.pos..] == [0, 0x0b]
    });
    if puts {
        r.pos = end;
    }
    puts
}

/// `constructs` of a function that handles no reference and changes no segment while it runs, else `None`.
fn plain_constructs(r: &mut Reader, end: usize) -> Result<Option<u64>, Rejected> {
    let mut n = 0;
    while r.pos < end {
        let op = r.byte()?;
        let reference = match op {
            0x02..=0x04 => r.peek().is_some_and(meter::is_ref),
            // A `select` with a type names one
            0x1c => {
                let types = r.vector()?;
                if types.iter().any(|&t| meter::is_ref(t)) {
                    return Ok(None);
                }
                continue;
            }
            _ => matches!(op, 0x25 | 0x26 | 0xd0..=0xd2),
        };
        n += u64::from(matches!(op, 0x02..=0x04));
        let sub = meter::skip_immediates(r, op)?;
        if reference || op == 0xfc && matches!(sub, 8 | 9 | 12..=17) {
            return Ok(None);
        }
    }
    Ok(Some(n))
}

/// The control constructs of a function's code, which ends at `end`.
fn constructs(r: &mut Reader, end: usize) -> Result<u64, Rejected> {
    let mut n = 0;
    while r.pos < end {
        let op = r.byte()?;
        n += u64::from(matches!(op, 0x02..=0x04));
        meter::skip_immediates(r, op)?;
    }
    Ok(n)
}

fn within(at: u32, length: u32, sizes: &[u64], index: u32) -> Result<bool, Rejected> {
    let size = sizes.get(index as usize).ok_or_else(|| Rejected("segment_target".into()))?;
    Ok(u64::from(at) + u64::from(length) <= *size)
}

fn offset(r: &mut Reader, globals: &[Option<i32>]) -> Result<u32, Rejected> {
    constant(r, globals)?.map(|at| at as u32).ok_or_else(|| Rejected("segment_offset".into()))
}

/// The i32 a constant expression gives, or `None` for a value of another type.
pub(crate) fn constant(r: &mut Reader, globals: &[Option<i32>]) -> Result<Option<i32>, Rejected> {
    let mut stack: Vec<Option<i32>> = Vec::new();
    loop {
        match r.byte()? {
            0x0b => return Ok(stack.pop().flatten()),
            0x41 => stack.push(Some(r.sleb32()?)),
            0x42 => {
                r.skip_sleb(10)?;
                stack.push(None);
            }
            0x43 => {
                r.skip(4)?;
                stack.push(None);
            }
            0x44 => {
                r.skip(8)?;
                stack.push(None);
            }
            0x23 => stack.push(globals.get(r.u32()? as usize).copied().flatten()),
            0xd2 => {
                r.u32()?;
                stack.push(None);
            }
            0xd0 => {
                r.byte()?;
                stack.push(None);
            }
            0xfd => {
                if r.u32()? != 12 {
                    return Err(Rejected("const_expr_0xfd".into()));
                }
                r.skip(16)?;
                stack.push(None);
            }
            op @ (0x6a..=0x6c | 0x7c..=0x7e) => {
                let (b, a) = (stack.pop().flatten(), stack.pop().flatten());
                stack.push(a.zip(b).map(|(a, b)| match op {
                    0x6a => a.wrapping_add(b),
                    0x6b => a.wrapping_sub(b),
                    _ => a.wrapping_mul(b),
                }));
            }
            op => return Err(Rejected(format!("const_expr_0x{op:x}"))),
        }
    }
}
