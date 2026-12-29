//! Single authoritative pausing compiler (`docs/OWN_PAUSING.md`), porting
//! `packages/materializer/src/wasm-pausing.ts` and `wasm-counted-loops.ts` into Rust
//! so the runtime and proof system share one implementation with byte-identical output.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::body_walk::{
    access_bytes, can_trap, numeric_signature, simd_mem_bytes, simd_sig,
    summarize_body, walk_body, BodySummary, BodyWalk, FuncSig, PageCheckConfig, PageKnowledge,
    StopSite, WalkModule, WalkRegion, F32, F64, I32, I64, NAN_F32, NAN_F32X4, NAN_F64, NAN_F64X2,
    PAGE_AT_LOCAL, PAGE_IN_SLOT, PAGE_KNOWN, PAGE_PROVED, PAGE_RANGE, V128,
};
use crate::meter::{
    dl_function_arity, encode_s64, encode_u32, meter_options, skip_immediates, LinkingMode,
    MeterOptions, Reader, Rejected, WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT,
    WASM_GROW_REFUSED_GLOBAL_EXPORT, WASM_LOCALS_PER_DEPTH_UNIT,
};
use crate::stops::Asks;

pub const PAUSE_MODULE: &str = "__chronolog_pause";
pub const PAUSE_FUNCTIONS: &str = "__chronolog_pause_function";
pub const PAUSE_TAG: &str = "__chronolog_pause_tag";
pub const PAUSE_FRAMES: &str = "__chronolog_pause_frames";
pub const PAUSE_FRAMES_END: &str = "__chronolog_pause_frames_end";
pub const PAUSE_SLICE: &str = "__chronolog_pause_slice";
pub const PAUSE_MEMORY: &str = "__chronolog_pause_memory";
pub const PAUSE_TABLE: &str = "__chronolog_pause_table";
const PAUSE_CALLEES: &str = "__chronolog_pause_callees";
const PAUSE_PART: &str = "__chronolog_pause_callees_part";
const CALLEES_AT_ONCE: usize = 256;
pub const PAUSE_STOP: &str = "__chronolog_pause_stop";
pub const PAUSE_LIMIT: &str = "__chronolog_pause_limit";
pub const PAUSE_ABSENT: &str = "__chronolog_pause_absent";
pub const PAUSE_MISS: &str = "__chronolog_pause_miss";
pub const PAUSE_STALE: &str = "__chronolog_pause_stale";
const PAUSE_RANGE: &str = "__chronolog_pause_range";
pub const PAUSE_SIGNAL: &str = "__chronolog_pause_signal";
pub const PAUSE_RESUMED: &str = "__chronolog_pause_resumed";
pub const PAUSE_BASE: &str = "__chronolog_pause_base";
pub const PAUSE_DEEPEST: &str = "__chronolog_pause_deepest";
pub const PAUSE_EXPORTED: &str = "__chronolog_pause_exported";

pub const PAUSE_FRAMES_BASE: u32 = 16;
const FRAME_PAGES: u32 = 64;
const MOST_FRAME_PAGES: u32 = 1024;
const LEAF_DEPTH: u32 = 16;
const WASM_MAX_CALL_DEPTH_U32: u32 = 1024;
pub const PAUSE_STACK_DEPTH: u32 = WASM_MAX_CALL_DEPTH_U32 - LEAF_DEPTH;
pub const PAUSE_ROOM: u32 = PAUSE_STACK_DEPTH / 2;
const MAP_PAGES: u32 = 16;
const SHORT: usize = 2048;
const SITES_TOGETHER: usize = 32;
pub const CALL_STOPS: i32 = -1;
const EINTR: i32 = 27;
const RAISE: &str = "raise";
const SECTION_NAME: &str = "chronolog.pausing/v1";

// Engine limits matching wasm-engine-limits.ts and wasm-compile-budget.ts
const ENGINE_LIMIT_LOCALS: usize = 50_000;
const ENGINE_LIMIT_FUNCTION_SIZE: usize = 7_654_321;
const ENGINE_LIMIT_FUNCTIONS: usize = 1_000_000;
const ENGINE_LIMIT_TYPES: usize = 1_000_000;
const ENGINE_LIMIT_GLOBALS: usize = 1_000_000;
const ENGINE_LIMIT_IMPORTS: usize = 1_000_000;
const ENGINE_LIMIT_EXPORTS: usize = 100_000;
const ENGINE_LIMIT_DATA_SEGMENTS: usize = 100_000;
const ENGINE_LIMIT_MODULE_SIZE: usize = 1 << 30;
const WASM_COMPILE_BUDGET: u64 = 1_000_000_000;

const CANONICAL_F32X4_NAN: [u8; 16] = [
    0x00, 0x00, 0xc0, 0x7f, 0x00, 0x00, 0xc0, 0x7f, 0x00, 0x00, 0xc0, 0x7f, 0x00, 0x00, 0xc0, 0x7f,
];
const CANONICAL_F64X2_NAN: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x7f,
];

fn rej<T>(reason: &str) -> Result<T, Rejected> {
    Err(Rejected(reason.to_string()))
}

fn pause_global(index: usize) -> String {
    format!("{PAUSE_MODULE}_global_{index}")
}
fn pause_deep(name: &str) -> String {
    format!("{PAUSE_MODULE}_deep_{name}")
}
fn type_str(t: u8) -> &'static str {
    match t {
        I32 => "i32",
        I64 => "i64",
        F32 => "f32",
        F64 => "f64",
        V128 => "v128",
        _ => "i32",
    }
}
fn pause_resume(results: &[u8]) -> String {
    let parts: Vec<&str> = results.iter().map(|&t| type_str(t)).collect();
    format!("{PAUSE_MODULE}_resume_{}", parts.join("_"))
}
fn pause_return(results: &[u8]) -> String {
    let parts: Vec<&str> = results.iter().map(|&t| type_str(t)).collect();
    format!("{PAUSE_MODULE}_return_{}", parts.join("_"))
}
fn called_by_host(name: &str) -> bool {
    matches!(name, "_start" | "_initialize" | "wasi_thread_start" | "raise" | "aligned_alloc")
}

// --- Counted loops (port of wasm-counted-loops.ts) ---

#[derive(Clone, Copy, Debug)]
struct Term {
    local: i32,
    add: i32,
}
impl Term {
    fn plus(self, n: i32) -> Self {
        Self { local: self.local, add: self.add.wrapping_add(n) }
    }
}

#[derive(Clone, Copy, Debug)]
struct CountedLoop {
    end: usize,
    from: Term,
    to: Term,
    step: u32,
    down: bool,
    until_past: bool,
    inclusive: bool,
    signed: bool,
}

#[derive(Clone, Copy)]
enum LoopVal {
    None,
    Term(Term),
    Cmp { op: u8, a: Term, b: Term },
}

fn counted_loop(walk: &BodyWalk, body: &[u8], at: usize) -> Option<CountedLoop> {
    const MOST_INSTRUCTIONS: usize = 1024;
    let mut stack: Vec<LoopVal> = Vec::new();
    let mut locals: BTreeMap<i32, Option<Term>> = BTreeMap::new();
    let read = |local: i32, locals: &BTreeMap<i32, Option<Term>>| -> Option<Term> {
        match locals.get(&local) {
            None => Some(Term { local, add: 0 }),
            Some(v) => *v,
        }
    };
    let as_term = |v: Option<&LoopVal>| -> Option<Term> {
        match v {
            Some(LoopVal::Term(t)) => Some(*t),
            _ => None,
        }
    };
    let take = |stack: &mut Vec<LoopVal>, n: usize| {
        let new_len = stack.len().saturating_sub(n);
        stack.truncate(new_len);
    };
    let mut i = at + 1;
    loop {
        if i >= walk.count || i - at > MOST_INSTRUCTIONS {
            return None;
        }
        let op = walk.ops[i];
        if op == 0x0d {
            break;
        }
        if (op < 0x1a && op != 0x01) || op == 0x40 {
            return None;
        }
        if op == 0x01 {
            i += 1;
            continue;
        }
        if op == 0x1a {
            take(&mut stack, 1);
        } else if op == 0x1b || op == 0x1c {
            take(&mut stack, 3);
            stack.push(LoopVal::None);
        } else if op == 0x20 {
            let v = read(walk.immediate[i], &locals).map_or(LoopVal::None, LoopVal::Term);
            stack.push(v);
        } else if op == 0x21 {
            let t = as_term(stack.last());
            locals.insert(walk.immediate[i], t);
            take(&mut stack, 1);
        } else if op == 0x22 {
            let t = as_term(stack.last());
            locals.insert(walk.immediate[i], t);
        } else if op == 0x23 || op == 0x3f || (0x42..=0x44).contains(&op) {
            stack.push(LoopVal::None);
        } else if op == 0x24 {
            take(&mut stack, 1);
        } else if op == 0x41 {
            let mut r = Reader::new(body);
            r.pos = walk.start[i] as usize + 1;
            let val = r.sleb32().ok()?;
            stack.push(LoopVal::Term(Term { local: -1, add: val }));
        } else if (0x28..=0x35).contains(&op) {
            take(&mut stack, 1);
            stack.push(LoopVal::None);
        } else if (0x36..=0x3e).contains(&op) {
            take(&mut stack, 2);
        } else if (0x45..=0xc4).contains(&op) {
            let (n, _, _) = numeric_signature(op);
            let b = as_term(stack.last());
            let a = if stack.len() >= 2 { as_term(stack.get(stack.len() - 2)) } else { None };
            take(&mut stack, n);
            if (0x47..=0x4f).contains(&op) {
                match (a, b) {
                    (Some(a), Some(b)) => stack.push(LoopVal::Cmp { op, a, b }),
                    _ => stack.push(LoopVal::None),
                }
            } else if op == 0x6a {
                match (a, b) {
                    (Some(a), Some(b)) if a.local < 0 => stack.push(LoopVal::Term(b.plus(a.add))),
                    (Some(a), Some(b)) if b.local < 0 => stack.push(LoopVal::Term(a.plus(b.add))),
                    _ => stack.push(LoopVal::None),
                }
            } else if op == 0x6b {
                match (a, b) {
                    (Some(a), Some(b)) if b.local < 0 => stack.push(LoopVal::Term(a.plus(b.add.wrapping_neg()))),
                    _ => stack.push(LoopVal::None),
                }
            } else {
                stack.push(LoopVal::None);
            }
        } else if op == 0xfd {
            let (params, results) = simd_sig(walk.subs[i]);
            take(&mut stack, params.len());
            for _ in 0..results.len() {
                stack.push(LoopVal::None);
            }
        } else if op == 0xfc && walk.subs[i] <= 7 {
            take(&mut stack, 1);
            stack.push(LoopVal::None);
        } else {
            return None;
        }
        i += 1;
    }
    if walk.immediate[i] != 0 || walk.ops.get(i + 1).copied() != Some(0x0b) {
        return None;
    }
    let (op, a, b) = match stack.last().copied()? {
        LoopVal::None => return None,
        LoopVal::Term(t) => (0x47u8, t, Term { local: -1, add: 0 }),
        LoopVal::Cmp { op, a, b } => (op, a, b),
    };
    let change = |t: Term| -> Option<i32> {
        if t.local < 0 || !locals.contains_key(&t.local) {
            return Some(0);
        }
        match locals[&t.local] {
            Some(after) if after.local == t.local => Some(after.add),
            _ => None,
        }
    };
    let of_a = change(a)?;
    let of_b = change(b)?;
    if (of_a == 0) == (of_b == 0) {
        return None;
    }
    let swapped = of_a == 0;
    let by = if swapped { of_b } else { of_a };
    let step = by.unsigned_abs();
    let down = by < 0;
    if step >= (1u32 << 30) || (step & (step - 1)) != 0 {
        return None;
    }
    let (from, to) = if swapped { (b, a) } else { (a, b) };
    if op == 0x47 {
        return Some(CountedLoop { end: i + 1, from, to, step, down, until_past: false, inclusive: false, signed: false });
    }
    let greater = matches!(op, 0x4a | 0x4b | 0x4e | 0x4f) != swapped;
    if greater != down {
        return None;
    }
    Some(CountedLoop {
        end: i + 1,
        from,
        to,
        step,
        down,
        until_past: true,
        inclusive: op >= 0x4c,
        signed: (op & 1) == 0,
    })
}

// --- ByteWriter ---

pub struct ByteWriter {
    pub bytes: Vec<u8>,
    pub marks: Vec<u64>,
    pub added: u32,
}

impl ByteWriter {
    pub fn new(cap: usize) -> Self {
        Self { bytes: Vec::with_capacity(cap), marks: Vec::new(), added: u32::MAX }
    }
    pub fn clear(&mut self, cap: usize) {
        self.bytes.clear();
        self.marks.clear();
        if self.bytes.capacity() < cap {
            self.bytes.reserve(cap - self.bytes.len());
        }
    }
    pub fn op(&mut self, b: u8) -> &mut Self { self.bytes.push(b); self }
    pub fn ops(&mut self, s: &[u8]) -> &mut Self { self.bytes.extend_from_slice(s); self }
    pub fn u32(&mut self, n: u32) -> &mut Self { encode_u32(&mut self.bytes, n); self }
    pub fn s32(&mut self, n: i32) -> &mut Self { encode_s64(&mut self.bytes, i64::from(n)); self }
    pub fn s64(&mut self, n: i64) -> &mut Self { encode_s64(&mut self.bytes, n); self }
    pub fn ty(&mut self, n: u32, signed: bool) -> &mut Self {
        if n >= self.added {
            self.marks.push((self.bytes.len() as u64) * 2 + u64::from(signed));
            self.marks.push(u64::from(n));
        }
        if signed { self.s32(n as i32) } else { self.u32(n) }
    }
    pub fn name(&mut self, text: &str) -> &mut Self {
        self.u32(text.len() as u32).ops(text.as_bytes())
    }
    pub fn get(&mut self, l: u32) -> &mut Self { self.op(0x20).u32(l) }
    pub fn set(&mut self, l: u32) -> &mut Self { self.op(0x21).u32(l) }
    pub fn tee(&mut self, l: u32) -> &mut Self { self.op(0x22).u32(l) }
    pub fn global(&mut self, g: u32) -> &mut Self { self.op(0x23).u32(g) }
    pub fn set_global(&mut self, g: u32) -> &mut Self { self.op(0x24).u32(g) }
    pub fn i32(&mut self, n: i32) -> &mut Self { self.op(0x41).s32(n) }
    pub fn i64(&mut self, n: i64) -> &mut Self { self.op(0x42).s64(n) }
    pub fn call(&mut self, f: u32) -> &mut Self { self.op(0x10).u32(f) }
    pub fn end(&mut self) -> &mut Self { self.op(0x0b) }
}

fn emit_section(out: &mut ByteWriter, id: u8, content: &[u8]) {
    if !content.is_empty() {
        out.op(id).u32(content.len() as u32).ops(content);
    }
}

// --- Options & Public Types ---

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PagesMode {
    None,
    Checked,
    Proved,
}

#[derive(Clone, Debug)]
pub struct PausingOptions {
    pub allow_wasi_imports: bool,
    pub allow_proc_imports: bool,
    pub allow_http_wait: bool,
    pub memory_max_bytes: u64,
    pub pages: PagesMode,
    pub max_depth: Option<u32>,
    pub stack_bytes: Option<u64>,
    pub linking: LinkingMode,
    pub forks: bool,
    pub exact_trap: bool,
}

#[derive(Clone, Debug)]
pub struct FrameValue {
    pub local: i32,
    pub height: i32,
    pub ty: u8,
    pub at: u32,
}

#[derive(Clone, Debug)]
pub struct FrameLayout {
    pub values: Vec<FrameValue>,
    pub size: u32,
}

#[derive(Clone, Debug)]
pub struct SiteFrame {
    pub values: Vec<FrameValue>,
    pub size: u32,
    /// `None` at a stop; `Some((number_or_neg1, type_name))` at a call.
    pub callee: Option<(i32, String)>,
    pub between: bool,
}

#[derive(Clone, Debug)]
pub struct FunctionFrames {
    pub layout: FrameLayout,
    pub weight: u32,
    pub results: Vec<u8>,
    pub ty: String,
    pub sites: BTreeMap<u32, SiteFrame>,
    pub returning: bool,
}

#[derive(Clone, Debug)]
pub struct PausingPart {
    pub widest: f64,
    pub widest_own: f64,
    pub heaviest: u32,
    pub types: Vec<FuncSig>,
    pub function_types: Vec<u32>,
    pub lengths: Vec<u32>,
    pub code: Vec<u8>,
    pub marks: Vec<u64>,
}

#[derive(Clone, Debug)]
pub struct PausingResume {
    pub bytes: Vec<u8>,
    pub callees: Vec<u32>,
    pub exported: Vec<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WaitKind {
    Waits,
    Stops,
    Zero,
    Always,
}

fn wait_kind(module: &str, name: &str, forks: bool) -> Option<WaitKind> {
    if forks {
        match (module, name) {
            ("wasi_ext", "posix_spawn") => return Some(WaitKind::Always),
            ("wasi_ext", "thread_start") => return Some(WaitKind::Stops),
            ("env", n) if dl_function_arity(n).is_some() => return Some(WaitKind::Stops),
            _ => {}
        }
    }
    match (module, name) {
        ("wasi_snapshot_preview1", "fd_read" | "fd_write" | "poll_oneoff")
        | ("wasi_ext", "waitpid" | "sock_accept" | "sock_send" | "sock_recv" | "sock_send_fds" | "sock_recv_fds" | "fifo_opened" | "epoll_wait") => {
            Some(WaitKind::Waits)
        }
        ("wasi_snapshot_preview1", "sched_yield") => Some(WaitKind::Always),
        ("chronolog_proc", "await_input") => Some(WaitKind::Zero),
        ("wasi_ext", "fork" | "posix_spawn" | "proc_exec" | "futex_wait") => Some(WaitKind::Stops),
        _ => None,
    }
}

#[derive(Clone)]
struct Import {
    module: String,
    name: String,
    ty: u32,
    guest: bool,
}

#[derive(Clone)]
struct GlobalDef {
    ty: u8,
    mutable: bool,
    init: Vec<u8>,
}

#[derive(Clone)]
struct ExportDef {
    name: String,
    kind: u8,
    index: u32,
}

#[derive(Clone)]
struct ElementDef {
    offset: Vec<u8>,
    functions: Vec<Option<u32>>,
}

#[derive(Clone)]
pub struct Source {
    linking: LinkingMode,
    forks: bool,
    types: Vec<FuncSig>,
    imports: Vec<Import>,
    functions: Vec<u32>,
    pub memory: (u32, u32),
    pub table: Option<(u32, Option<u32>)>,
    globals: Vec<GlobalDef>,
    imported_globals: Vec<(String, String)>,
    exports: Vec<ExportDef>,
    elements: Vec<ElementDef>,
    bodies: Vec<Vec<u8>>,
    data: Option<Vec<u8>>,
    passive: bool,
    // Extended fields
    pub defined: usize,
    waits: BTreeMap<u32, u32>,
    stop: u32,
    signal: u32,
    pub interrupt: i32,
    returns: BTreeMap<Vec<u8>, u32>,
}

fn numeric_u8(t: u8) -> Result<u8, Rejected> {
    if matches!(t, I32 | I64 | F32 | F64 | V128) {
        Ok(t)
    } else {
        rej("reference_or_vector_value")
    }
}

fn read_source(bytes: &[u8], max_pages: u32, linking: LinkingMode, forks: bool) -> Result<Source, Rejected> {
    let mut top = Reader::new(bytes);
    top.pos = 8;
    let mut types = Vec::new();
    let mut imports = Vec::new();
    let mut functions = Vec::new();
    let mut globals = Vec::new();
    let mut imported_globals = Vec::new();
    let mut exports = Vec::new();
    let mut elements = Vec::new();
    let mut bodies = Vec::new();
    let mut memory: Option<(u32, u32)> = None;
    let mut table: Option<(u32, Option<u32>)> = None;
    let mut data: Option<Vec<u8>> = None;
    let mut passive = false;

    let read_lim = |s: &mut Reader| -> Result<(u32, Option<u32>), Rejected> {
        let flags = s.byte()?;
        let min = s.u32()?;
        let max = if flags & 1 != 0 { Some(s.u32()?) } else { None };
        Ok((min, max))
    };
    let read_const = |s: &mut Reader, body: &[u8]| -> Result<Vec<u8>, Rejected> {
        let from = s.pos;
        loop {
            let op = s.byte()?;
            if op == 0x0b {
                return Ok(body[from..s.pos].to_vec());
            }
            skip_immediates(s, op)?;
        }
    };

    while !top.done() {
        let id = top.byte()?;
        let size = top.u32()? as usize;
        let body = &bytes[top.pos..top.pos + size];
        top.skip(size)?;
        let mut s = Reader::new(body);
        if id == 0 || id == 12 {
            continue;
        }
        if id == 11 {
            let count = s.u32()?;
            for _ in 0..count {
                let flags = s.u32()?;
                if flags == 1 { passive = true; }
                if flags == 2 { s.u32()?; }
                if flags != 1 { let _ = read_const(&mut s, body)?; }
                let len = s.u32()? as usize;
                s.skip(len)?;
            }
            data = Some(body.to_vec());
            continue;
        }
        let n = s.u32()?;
        for _ in 0..n {
            match id {
                1 => {
                    s.byte()?;
                    let np = s.u32()? as usize;
                    let mut params = Vec::with_capacity(np);
                    for _ in 0..np { params.push(numeric_u8(s.byte()?)?); }
                    let nr = s.u32()? as usize;
                    let mut results = Vec::with_capacity(nr);
                    for _ in 0..nr { results.push(numeric_u8(s.byte()?)?); }
                    types.push(FuncSig { params, results });
                }
                2 => {
                    let module = s.name()?.to_string();
                    let name = s.name()?.to_string();
                    let kind = s.byte()?;
                    if kind == 0 {
                        let ty = s.u32()?;
                        let guest = linking == LinkingMode::Side && dl_function_arity(&name).is_none();
                        imports.push(Import { module, name, ty, guest });
                        functions.push(ty);
                    } else if linking != LinkingMode::Side || kind > 3 {
                        return rej("imported_state");
                    } else if kind == 1 {
                        if s.byte()? != 0x70 { return rej("reference_table"); }
                        let (min, _) = read_lim(&mut s)?;
                        table = Some((min, None));
                    } else if kind == 2 {
                        let (min, _) = read_lim(&mut s)?;
                        memory = Some((min, max_pages));
                    } else {
                        let ty = numeric_u8(s.byte()?)?;
                        let mutable = s.byte()? == 1;
                        imported_globals.push((module, name));
                        globals.push(GlobalDef { ty, mutable, init: Vec::new() });
                    }
                }
                3 => functions.push(s.u32()?),
                4 => {
                    if s.byte()? != 0x70 { return rej("reference_table"); }
                    if table.is_some() { return rej("several_tables"); }
                    table = Some(read_lim(&mut s)?);
                }
                5 => {
                    if memory.is_some() { return rej("several_memories"); }
                    let (min, max) = read_lim(&mut s)?;
                    memory = Some((min, max.map_or(max_pages, |m| m.min(max_pages))));
                }
                6 => {
                    let ty = numeric_u8(s.byte()?)?;
                    let mutable = s.byte()? == 1;
                    let init = read_const(&mut s, body)?;
                    globals.push(GlobalDef { ty, mutable, init });
                }
                7 => {
                    let name = s.name()?.to_string();
                    let kind = s.byte()?;
                    if name.starts_with(PAUSE_MODULE) { return rej("reserved_export"); }
                    let index = s.u32()?;
                    exports.push(ExportDef { name, kind, index });
                }
                9 => {
                    let flags = s.u32()?;
                    if flags > 7 { return rej("segment_flags"); }
                    if (flags & 1) != 0 && (flags & 2) == 0 { return rej("passive_element_segment"); }
                    if (flags & 3) == 2 && s.u32()? != 0 { return rej("several_tables"); }
                    let offset = if (flags & 1) == 0 { read_const(&mut s, body)? } else { Vec::new() };
                    if (flags & 3) != 0 { s.byte()?; }
                    let cnt = s.u32()? as usize;
                    let mut list = Vec::with_capacity(cnt);
                    for _ in 0..cnt {
                        if (flags & 4) == 0 {
                            list.push(Some(s.u32()?));
                        } else {
                            let expr = read_const(&mut s, body)?;
                            let mut er = Reader::new(&expr);
                            match er.byte()? {
                                0xd2 => list.push(Some(er.u32()?)),
                                0xd0 => list.push(None),
                                _ => return rej("element_expression"),
                            }
                        }
                    }
                    if (flags & 3) != 3 {
                        elements.push(ElementDef { offset, functions: list });
                    }
                }
                10 => {
                    let len = s.u32()? as usize;
                    bodies.push(body[s.pos..s.pos + len].to_vec());
                    s.skip(len)?;
                }
                _ => return Err(Rejected(format!("section_{id}"))),
            }
        }
    }

    let defined = bodies.len();
    let mut src = Source {
        linking,
        forks,
        types,
        imports,
        functions,
        memory: memory.unwrap_or((1, 1)),
        table,
        globals,
        imported_globals,
        exports,
        elements,
        bodies,
        data,
        passive,
        defined,
        waits: BTreeMap::new(),
        stop: 0,
        signal: 0,
        interrupt: -1,
        returns: BTreeMap::new(),
    };
    extend(&mut src);
    Ok(src)
}

fn extend(source: &mut Source) {
    let imported = source.imports.len() as u32;
    let defined = source.defined as u32;
    let of_type = |types: &mut Vec<FuncSig>, params: Vec<u8>, results: Vec<u8>| -> u32 {
        let idx = types.len() as u32;
        types.push(FuncSig { params, results });
        idx
    };
    let exported_raise_pos = source.exports.iter().position(|e| e.kind == 0 && e.name == RAISE);
    let raise_idx: i32 = match exported_raise_pos {
        Some(pos) if source.linking != LinkingMode::Side && !source.forks => {
            let e = &source.exports[pos];
            let ty = &source.types[source.functions[e.index as usize] as usize];
            if e.index >= imported && ty.params == [I32] && ty.results == [I32] {
                e.index as i32
            } else {
                -1
            }
        }
        _ => -1,
    };
    let waiting: Vec<(u32, u32, WaitKind)> = source
        .imports
        .iter()
        .enumerate()
        .filter_map(|(idx, imp)| {
            let kind = wait_kind(&imp.module, &imp.name, source.forks)?;
            if source.types[imp.ty as usize].results == [I32] {
                Some((idx as u32, imp.ty, kind))
            } else {
                None
            }
        })
        .collect();

    // Preserve insertion order for resultTypes (matching JS Map insertion order!)
    let mut result_types: Vec<Vec<u8>> = vec![vec![I32]];
    for &t_idx in &source.functions[imported as usize..] {
        let res = &source.types[t_idx as usize].results;
        if !result_types.contains(res) {
            result_types.push(res.clone());
        }
    }

    let total = imported + defined + if raise_idx < 0 { 0 } else { 2 } + waiting.len() as u32 + result_types.len() as u32;
    let stop = total;
    let signal = total + 1;
    let add = |functions: &mut Vec<u32>, bodies: &mut Vec<Vec<u8>>, ty: u32, mut w: ByteWriter| -> u32 {
        functions.push(ty);
        w.end();
        let idx = bodies.len() as u32;
        bodies.push(w.bytes);
        idx
    };
    let mut interrupt = -1i32;
    let mut raise_all = -1i32;
    if raise_idx >= 0 {
        let t = of_type(&mut source.types, vec![], vec![I32]);
        let mut w = ByteWriter::new(32);
        w.u32(1).u32(2).op(I32).ops(&[0x03, 0x40]).call(signal).tee(0).ops(&[0x04, 0x40]).get(0).call(raise_idx as u32).op(0x1a).i32(1).set(1).op(0x0c).u32(1).end().end().get(1);
        raise_all = (imported + add(&mut source.functions, &mut source.bodies, t, w)) as i32;
        let t2 = of_type(&mut source.types, vec![], vec![I32]);
        let mut w2 = ByteWriter::new(16);
        w2.u32(0).call(stop).call(raise_all as u32);
        interrupt = add(&mut source.functions, &mut source.bodies, t2, w2) as i32;
    }
    let interrupted = raise_all >= 0 && !source.imports.iter().any(|i| i.module == "wasi_ext" && i.name == "sig_next");
    for (index, ty, kind) in waiting {
        let n = source.types[ty as usize].params.len() as u32;
        let mut w = ByteWriter::new(64);
        w.u32(1).u32(1).op(I32);
        let emit_call = |w: &mut ByteWriter| {
            for i in 0..n { w.get(i); }
            w.call(index).set(n);
        };
        if kind == WaitKind::Waits || kind == WaitKind::Stops {
            let signals = kind == WaitKind::Waits && interrupted;
            w.ops(&[0x03, 0x40]);
            emit_call(&mut w);
            w.get(n).i32(CALL_STOPS).ops(&[0x46, 0x04, 0x40]);
            if signals {
                w.call(raise_all as u32).ops(&[0x04, 0x40]).i32(EINTR).set(n).op(0x05);
            }
            w.call(stop).op(0x0c).u32(if signals { 2 } else { 1 });
            if signals { w.end(); }
            w.end().end();
        } else {
            emit_call(&mut w);
            if kind == WaitKind::Zero {
                w.get(n).ops(&[0x45, 0x04, 0x40]).call(stop);
                emit_call(&mut w);
                w.end();
            } else {
                w.call(stop);
            }
        }
        w.get(n);
        let added = imported + add(&mut source.functions, &mut source.bodies, ty, w);
        source.waits.insert(index, added);
    }
    for results in result_types {
        let mut w = ByteWriter::new(16);
        w.u32(0).call(stop);
        for i in 0..results.len() as u32 { w.get(i); }
        let t = of_type(&mut source.types, results.clone(), results.clone());
        let added = add(&mut source.functions, &mut source.bodies, t, w);
        source.returns.insert(results, added);
    }
    let t_stop = of_type(&mut source.types, vec![], vec![]);
    let t_sig = of_type(&mut source.types, vec![], vec![I32]);
    source.functions.push(t_stop);
    source.functions.push(t_sig);
    if raise_idx >= 0 && source.linking != LinkingMode::Main {
        if let Some(pos) = exported_raise_pos {
            source.exports.remove(pos);
        }
    }
    source.stop = stop;
    source.signal = signal;
    source.interrupt = interrupt;
}

// --- Types table ---

pub struct Types {
    list: Vec<FuncSig>,
    index: BTreeMap<(Vec<u8>, Vec<u8>), u32>,
}

impl Types {
    fn new(source: &[FuncSig]) -> Self {
        let mut index = BTreeMap::new();
        for (i, t) in source.iter().enumerate() {
            index.entry((t.params.clone(), t.results.clone())).or_insert(i as u32);
        }
        Self { list: source.to_vec(), index }
    }
    fn of(&mut self, params: &[u8], results: &[u8]) -> u32 {
        let key = (params.to_vec(), results.to_vec());
        if let Some(&idx) = self.index.get(&key) {
            return idx;
        }
        let idx = self.list.len() as u32;
        self.list.push(FuncSig { params: key.0.clone(), results: key.1.clone() });
        self.index.insert(key, idx);
        idx
    }
    fn deep(&mut self, ty: &FuncSig) -> u32 {
        let mut params = ty.params.clone();
        params.push(I32);
        params.push(I64);
        let mut results = ty.results.clone();
        results.push(I64);
        self.of(&params, &results)
    }
    fn block(&mut self, results: &[u8]) -> Vec<u8> {
        if results.is_empty() {
            vec![0x40]
        } else if results.len() == 1 {
            vec![results[0]]
        } else {
            let idx = self.of(&[], results);
            let mut out = Vec::new();
            encode_s64(&mut out, i64::from(idx));
            out
        }
    }
    fn section(&self) -> Vec<u8> {
        let mut w = ByteWriter::new(self.list.len() * 8 + 8);
        w.u32(self.list.len() as u32);
        for t in &self.list {
            w.op(0x60).u32(t.params.len() as u32).ops(&t.params).u32(t.results.len() as u32).ops(&t.results);
        }
        w.bytes
    }
}

fn with_types(types: &Types, sections: &[u8]) -> Vec<u8> {
    let section = types.section();
    // A program's types may take more than any margin, and a buffer that grows has the whole module twice
    let mut out = ByteWriter::new(8 + 6 + section.len() + sections.len());
    out.ops(&[0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0]);
    emit_section(&mut out, 1, &section);
    out.ops(sections);
    out.bytes
}

fn assert_wasm_compilable(bytes: &[u8]) -> Result<(), Rejected> {
    if bytes.len() > ENGINE_LIMIT_MODULE_SIZE {
        return rej("wasm_limit_module_size");
    }
    let mut top = Reader::new(bytes);
    top.pos = 8;
    let mut imports_f = 0usize;
    let mut imports_g = 0usize;
    while !top.done() {
        let id = top.byte()?;
        let size = top.u32()? as usize;
        let body = &bytes[top.pos..top.pos + size];
        top.skip(size)?;
        let mut s = Reader::new(body);
        match id {
            1 => if s.u32()? as usize > ENGINE_LIMIT_TYPES { return rej("wasm_limit_types"); },
            2 => {
                let n = s.u32()? as usize;
                if n > ENGINE_LIMIT_IMPORTS { return rej("wasm_limit_imports"); }
                for _ in 0..n {
                    s.vector()?;
                    s.vector()?;
                    match s.byte()? {
                        0 => { s.u32()?; imports_f += 1; }
                        1 => { s.byte()?; let f = s.byte()?; s.u32()?; if f & 1 != 0 { s.u32()?; } }
                        2 => { let f = s.byte()?; s.u32()?; if f & 1 != 0 { s.u32()?; } }
                        3 => { s.byte()?; s.byte()?; imports_g += 1; }
                        4 => { s.byte()?; s.u32()?; }
                        _ => {}
                    }
                }
            }
            3 => if imports_f + s.u32()? as usize > ENGINE_LIMIT_FUNCTIONS { return rej("wasm_limit_functions"); },
            6 => if imports_g + s.u32()? as usize > ENGINE_LIMIT_GLOBALS { return rej("wasm_limit_globals"); },
            7 => if s.u32()? as usize > ENGINE_LIMIT_EXPORTS { return rej("wasm_limit_exports"); },
            11 => if s.u32()? as usize > ENGINE_LIMIT_DATA_SEGMENTS { return rej("wasm_limit_data_segments"); },
            _ => {}
        }
    }
    Ok(())
}

fn size_of_type(t: u8) -> u32 {
    match t {
        V128 => 16,
        I64 | F64 => 8,
        _ => 4,
    }
}

fn layout_of(walk: &BodyWalk) -> FrameLayout {
    let mut live = BTreeSet::new();
    let mut operands = BTreeSet::new();
    for s in &walk.sites {
        for &l in &s.live { live.insert(l); }
        for (h, &t) in s.operands.iter().enumerate() {
            operands.insert(((h as u32) << 8) | u32::from(t));
        }
    }
    let mut values = Vec::new();
    let mut at = 0u32;
    for l in live {
        let ty = walk.locals[l as usize];
        values.push(FrameValue { local: l as i32, height: -1, ty, at });
        at += size_of_type(ty);
    }
    for key in operands {
        let h = (key >> 8) as i32;
        let ty = (key & 0xff) as u8;
        values.push(FrameValue { local: -1, height: h, ty, at });
        at += size_of_type(ty);
    }
    FrameLayout { values, size: at + 8 }
}

fn type_name(sig: &FuncSig) -> String {
    let p: Vec<String> = sig.params.iter().map(|t| t.to_string()).collect();
    let r: Vec<String> = sig.results.iter().map(|t| t.to_string()).collect();
    format!("{}>{}", p.join(","), r.join(","))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SiteKind {
    Call,
    Between,
    Wait,
}

fn kind_of(source: &Source, walk: &BodyWalk, site: &StopSite) -> SiteKind {
    if site.at < 0 {
        return SiteKind::Between;
    }
    let op = walk.ops[site.at as usize];
    if op == 0x11 || (op == 0x10 && walk.immediate[site.at as usize] as u32 != source.stop) {
        SiteKind::Call
    } else if op == 0x10 {
        SiteKind::Wait
    } else {
        SiteKind::Between
    }
}

fn emit_load(w: &mut ByteWriter, t: u8, memarg: impl FnOnce(&mut ByteWriter)) {
    match t {
        V128 => { w.ops(&[0xfd, 0x00]); }
        I32 => { w.op(0x28); }
        I64 => { w.op(0x29); }
        F32 => { w.op(0x2a); }
        F64 => { w.op(0x2b); }
        _ => { w.op(0x28); }
    }
    memarg(w);
}

fn emit_store(w: &mut ByteWriter, t: u8, memarg: impl FnOnce(&mut ByteWriter)) {
    match t {
        V128 => { w.ops(&[0xfd, 0x0b]); }
        I32 => { w.op(0x36); }
        I64 => { w.op(0x37); }
        F32 => { w.op(0x38); }
        F64 => { w.op(0x39); }
        _ => { w.op(0x36); }
    }
    memarg(w);
}

fn constant_of(source: &Source, index: usize) -> Option<&[u8]> {
    let g = &source.globals[index];
    if g.mutable || g.init.len() <= 2 {
        return None;
    }
    let middle = &g.init[1..g.init.len() - 1];
    let alone = middle.iter().position(|&b| b < 0x80) == Some(middle.len() - 1);
    if alone && ((g.ty == I32 && g.init[0] == 0x41) || (g.ty == I64 && g.init[0] == 0x42)) {
        Some(&g.init[..g.init.len() - 1])
    } else {
        None
    }
}

fn eval_i32_const_expr(expr: &[u8], source: &Source) -> Result<i32, Rejected> {
    let mut r = Reader::new(expr);
    match r.byte()? {
        0x41 => r.sleb32(),
        0x23 => {
            let idx = r.u32()? as usize;
            eval_i32_const_expr(&source.globals[idx].init, source)
        }
        _ => rej("data_offset"),
    }
}

fn weight_of(source: &Source, fn_idx: u32, summary: &BodySummary) -> u32 {
    let mut param_weight = 0usize;
    for &p in &source.types[source.functions[fn_idx as usize] as usize].params {
        param_weight += if p == V128 { 4 } else { 1 };
    }
    1 + ((param_weight + summary.locals + 3) / crate::fit(WASM_LOCALS_PER_DEPTH_UNIT)) as u32
}

fn find_heights(source: &Source) -> Result<Vec<u32>, Rejected> {
    let imported = source.imports.len() as u32;
    let mut summaries = Vec::with_capacity(source.defined);
    for body in &source.bodies[..source.defined] {
        summaries.push(summarize_body(body)?);
    }
    let mut heights = vec![0u32; source.defined];
    // -1 = unvisited, u64::MAX = infinity
    let mut lengths = vec![-1i64; source.defined];
    fn length_of(
        source: &Source,
        summaries: &[BodySummary],
        heights: &mut [u32],
        lengths: &mut [i64],
        fn_idx: u32,
    ) -> i64 {
        let imported = source.imports.len() as u32;
        if fn_idx < imported {
            return if source.waits.contains_key(&fn_idx) || source.imports[fn_idx as usize].guest {
                i64::MAX
            } else {
                0
            };
        }
        let own = (fn_idx - imported) as usize;
        if lengths[own] >= 0 {
            return lengths[own];
        }
        lengths[own] = i64::MAX;
        let s = &summaries[own];
        if s.loops || s.indirect {
            return i64::MAX;
        }
        let mut length = s.instructions as i64;
        let mut height = 0u32;
        for &callee in &s.calls {
            let cl = length_of(source, summaries, heights, lengths, callee);
            length = length.saturating_add(cl);
            let ch = if callee < imported { 0 } else { heights[(callee - imported) as usize] };
            height = height.max(ch);
        }
        height = height.saturating_add(weight_of(source, fn_idx, s));
        if length > SHORT as i64 || height > LEAF_DEPTH {
            return i64::MAX;
        }
        heights[own] = height;
        lengths[own] = length;
        length
    }
    for i in 0..source.defined {
        length_of(source, &summaries, &mut heights, &mut lengths, imported + i as u32);
    }
    Ok(heights)
}

// --- Function emitter (port of emitFunction, rangeCheck, resumesWithin, pausingCode) ---

/// Where a function of the source is in the module being emitted. Not a table of all functions: one is asked for each function,
/// and a program may have hundreds of thousands.
#[derive(Clone, Copy)]
enum Functions<'a> {
    /// Each one, those after the imports moved by the imports that were added.
    Shifted { imported: u32, added: u32 },
    /// Those that a resume module calls; it names no other.
    Called(&'a BTreeMap<u32, u32>),
}

struct Names<'a> {
    types: &'a mut Types,
    functions: Functions<'a>,
    global_shift_from: Option<usize>,
    global_map: Option<BTreeMap<usize, u32>>,
    stop: u32,
    tag: u32,
    fuel: u32,
    depth: u32,
    grow: u32,
    slice: u32,
    frames_end: u32,
    max_pages: u32,
    frames: u32,
    resume_table: u32,
    miss: u32,
    stale: u32,
    range: u32,
    absent: u32,
    signal: u32,
    limit: u32,
    deepest: u32,
    base: i32,
}

impl Names<'_> {
    fn fn_idx(&self, index: u32) -> u32 {
        match self.functions {
            Functions::Shifted { imported, added } => {
                if index < imported {
                    index
                } else {
                    index + added
                }
            }
            Functions::Called(map) => map.get(&index).copied().unwrap_or(0),
        }
    }
    fn global_idx(&self, index: usize) -> u32 {
        if let Some(ref map) = self.global_map {
            map[&index]
        } else if let Some(from) = self.global_shift_from {
            if index >= from { (index + 8) as u32 } else { index as u32 }
        } else {
            index as u32
        }
    }
}

struct FunctionPlan<'a> {
    ty: FuncSig,
    body: &'a [u8],
    walk: BodyWalk,
    weight: u32,
    number: u32,
    waits: &'a BTreeMap<u32, u32>,
    is_own_helper: bool,
    slices: Asks,
    layout: FrameLayout,
}

impl FunctionPlan<'_> {
    fn called(&self, index: u32) -> u32 {
        if self.is_own_helper {
            index
        } else {
            self.waits.get(&index).copied().unwrap_or(index)
        }
    }
}

fn site_frame(source: &Source, plan: &FunctionPlan<'_>, site: &StopSite) -> SiteFrame {
    let live: BTreeSet<u32> = site.live.iter().copied().collect();
    let values: Vec<FrameValue> = plan
        .layout
        .values
        .iter()
        .filter(|v| {
            if v.local >= 0 {
                live.contains(&(v.local as u32))
            } else {
                site.operands.get(v.height as usize).copied() == Some(v.ty)
            }
        })
        .cloned()
        .collect();
    let size: u32 = values.iter().map(|v| size_of_type(v.ty)).sum::<u32>() + 8;
    let kind = kind_of(source, &plan.walk, site);
    let callee = if kind == SiteKind::Call {
        let at = site.at as usize;
        let direct = plan.walk.ops[at] == 0x10;
        let idx = plan.walk.immediate[at] as u32;
        let callee_fn = if direct { plan.called(idx) as i32 } else { -1 };
        let ty_idx = if direct {
            source.functions[callee_fn as usize] as usize
        } else {
            idx as usize
        };
        let num = if callee_fn >= source.imports.len() as i32 {
            callee_fn - source.imports.len() as i32
        } else {
            -1
        };
        Some((num, type_name(&source.types[ty_idx])))
    } else {
        None
    };
    SiteFrame { values, size, callee, between: kind == SiteKind::Between }
}

fn writers_of(walk: &BodyWalk) -> (BTreeMap<usize, Vec<usize>>, Vec<usize>) {
    let mut writers = BTreeMap::new();
    if walk.sites.len() <= SITES_TOGETHER {
        return (writers, (0..walk.sites.len()).collect());
    }
    let mut site_at: BTreeMap<i32, usize> = BTreeMap::new();
    for (idx, s) in walk.sites.iter().enumerate() {
        site_at.insert(s.at, idx);
    }
    let mut open: Vec<(i32, Vec<usize>)> = vec![(-1, Vec::new())];
    if let Some(&entry) = site_at.get(&-1) {
        open[0].1.push(entry);
    }
    for i in 0..walk.count.saturating_sub(1) {
        if walk.dead[i] != 0 { continue; }
        let op = walk.ops[i];
        if op == 0x02 || op == 0x03 || op == 0x04 {
            open.push((i as i32, Vec::new()));
        }
        if let Some(&si) = site_at.get(&(i as i32)) {
            open.last_mut().unwrap().1.push(si);
        }
        if op != 0x0b { continue; }
        let (at, own) = open.pop().unwrap();
        if own.len() >= SITES_TOGETHER && walk.ops[at as usize] != 0x04 && walk.regions[&at].params.is_empty() {
            writers.insert(at as usize, own);
            continue;
        }
        let around = &mut open.last_mut().unwrap().1;
        if around.len() < own.len() {
            let old = core::mem::replace(around, own);
            around.extend(old);
        } else {
            around.extend(own);
        }
    }
    (writers, open.pop().unwrap().1)
}

struct Emitted {
    ty: u32,
    locals: usize,
    code: ByteWriter,
    most: usize,
}

#[allow(unused_assignments)]
fn emit_function(
    source: &Source,
    plan: &FunctionPlan<'_>,
    names: &mut Names<'_>,
    resumed: bool,
    exact_trap: bool,
    added_type_threshold: u32,
) -> Result<Emitted, Rejected> {
    let walk = &plan.walk;
    let body = plan.body;
    let imported = source.imports.len() as u32;
    let mut w = ByteWriter::new(body.len() * 2 + 64);
    w.added = added_type_threshold;

    let depth: u32 = if resumed { 0 } else { walk.params as u32 };
    let local_idx = |index: u32| -> u32 {
        if resumed {
            index + 1
        } else if (index as usize) < walk.params {
            index
        } else {
            index + 2
        }
    };
    let mut added: Vec<u8> = Vec::new();
    let base_extra = walk.locals.len() as u32 + if resumed { 1 } else { 2 };
    let mut add_local = |t: u8| -> u32 {
        let idx = base_extra + added.len() as u32;
        added.push(t);
        idx
    };
    let fuel = if resumed { add_local(I64) } else { walk.params as u32 + 1 };
    let mut site_l: Option<u32> = None;
    let mut entering_l: Option<u32> = None;
    let mut condition_l: Option<u32> = None;
    let mut frame_l: Option<u32> = None;
    let mut scratch_i32_l: Option<u32> = None;
    let mut scratch_grow_l: Option<u32> = None;
    let mut scratch_addr_l: Option<u32> = None;
    let mut scratch_f32_l: Option<u32> = None;
    let mut scratch_f64_l: Option<u32> = None;
    let mut scratch_v128_l: Option<u32> = None;
    let mut rounds_l: Option<u32> = None;
    let mut limit_l: Option<u32> = None;
    let mut after_l: Option<u32> = None;
    let mut slots: BTreeMap<u32, u32> = BTreeMap::new();

    macro_rules! lazy_l {
        ($opt:expr, $t:expr) => {{
            if let Some(v) = $opt { v } else { let v = add_local($t); $opt = Some(v); v }
        }};
    }
    macro_rules! slot_l {
        ($h:expr, $t:expr) => {{
            let key = (($h as u32) << 8) | u32::from($t);
            if let Some(&v) = slots.get(&key) { v } else { let v = add_local($t); slots.insert(key, v); v }
        }};
    }
    macro_rules! emit_canon {
        ($kind:expr) => {{
            match $kind {
                NAN_F32 => {
                    let s = lazy_l!(scratch_f32_l, F32);
                    w.tee(s).ops(&[0x43, 0x00, 0x00, 0xc0, 0x7f]).get(s).get(s).ops(&[0x5b, 0x1b]);
                }
                NAN_F64 => {
                    let s = lazy_l!(scratch_f64_l, F64);
                    w.tee(s).ops(&[0x44, 0, 0, 0, 0, 0, 0, 0xf8, 0x7f]).get(s).get(s).ops(&[0x61, 0x1b]);
                }
                NAN_F32X4 => {
                    let s = lazy_l!(scratch_v128_l, V128);
                    w.tee(s).ops(&[0xfd, 0x0c]).ops(&CANONICAL_F32X4_NAN).get(s).get(s).ops(&[0xfd, 0x41, 0xfd, 0x52]);
                }
                NAN_F64X2 => {
                    let s = lazy_l!(scratch_v128_l, V128);
                    w.tee(s).ops(&[0xfd, 0x0c]).ops(&CANONICAL_F64X2_NAN).get(s).get(s).ops(&[0xfd, 0x47, 0xfd, 0x52]);
                }
                _ => {}
            }
        }};
    }

    let mut site_at: BTreeMap<i32, usize> = BTreeMap::new();
    for (idx, s) in walk.sites.iter().enumerate() {
        site_at.insert(s.at, idx);
    }
    let pausable = !walk.sites.is_empty();

    let mut ahead = !resumed;
    let mark: i32 = if walk.sites.iter().any(|s| s.at >= 0 && walk.ops[s.at as usize] == 0x03) {
        add_local(I64) as i32
    } else {
        -1
    };

    const SAVE: i32 = 2;
    let mut save: i32 = SAVE;
    let mut covered: Vec<i32> = Vec::new();
    let (writers, rest) = writers_of(walk);
    let mut open: i32 = 0;
    let mut labels: Vec<i32> = Vec::new();
    let mut loops_stack: Vec<bool> = Vec::new();
    let mut constructs: Vec<usize> = Vec::new();
    let mut outside: Vec<Option<(usize, u32)>> = Vec::new();
    let mut entered: Vec<(i32, usize)> = Vec::new();

    macro_rules! settle {
        () => {{ if ahead { w.get(fuel).set_global(names.fuel); ahead = false; } }};
    }
    macro_rules! read_mark {
        () => {{ if mark >= 0 { w.global(names.slice).set(mark as u32); } }};
    }
    macro_rules! reload {
        () => {{ w.global(names.fuel).set(fuel); ahead = false; read_mark!(); }};
    }
    macro_rules! spend {
        ($c:expr) => {{
            let cost = $c;
            if cost > 0 { w.get(fuel).i64(i64::from(cost)).op(0x7d).set(fuel); ahead = true; }
        }};
    }
    macro_rules! out_of_fuel {
        () => {{ w.get(fuel).i64(0).ops(&[0x53, 0x04, 0x40, 0x00, 0x0b]); }};
    }
    macro_rules! clean_site {
        ($si:expr) => {{
            for &(l, k) in &walk.sites[$si].unclean {
                let ll = local_idx(l);
                w.get(ll);
                emit_canon!(k);
                w.set(ll);
            }
        }};
    }
    macro_rules! ask_to_stop {
        ($si:expr, $blocks:expr) => {{
            w.get(fuel).call(names.stop).tee(fuel).i64(0).ops(&[0x53, 0x04, 0x40]);
            clean_site!($si);
            w.i32(walk.sites[$si].number as i32).op(0x0c).u32((open - save + 1 + $blocks) as u32).end();
        }};
    }
    macro_rules! stop_here {
        ($si:expr) => {{
            w.get(fuel).global(names.slice).ops(&[0x57, 0x04, 0x40]);
            ask_to_stop!($si, 1);
            w.end();
        }};
    }
    macro_rules! memarg {
        ($off:expr) => {{ w.u32(0x40).u32(names.frames).u32($off); }};
    }
    macro_rules! save_frame {
        ($site_indices:expr) => {{
            let mut live_set = BTreeSet::new();
            let mut op_set = BTreeSet::new();
            for &si in $site_indices {
                for &l in &walk.sites[si].live { live_set.insert(l); }
                for (h, &t) in walk.sites[si].operands.iter().enumerate() {
                    op_set.insert(((h as u32) << 8) | u32::from(t));
                }
            }
            let sl = lazy_l!(site_l, I32);
            let fl = lazy_l!(frame_l, I32);
            w.set(sl).global(names.frames_end).set(fl);
            for v in &plan.layout.values {
                let needed = if v.local >= 0 {
                    live_set.contains(&(v.local as u32))
                } else {
                    op_set.contains(&(((v.height as u32) << 8) | u32::from(v.ty)))
                };
                if !needed { continue; }
                let place = if v.local >= 0 { local_idx(v.local as u32) } else { slot_l!(v.height, v.ty) };
                w.get(fl).get(place);
                emit_store(&mut w, v.ty, |w| { w.u32(0x40).u32(names.frames).u32(v.at); });
            }
            w.get(fl).get(sl).op(0x36); memarg!(plan.layout.size - 8);
            w.get(fl).i32(plan.number as i32);
            if names.base >= 0 { w.global(names.base as u32).op(0x6a); }
            w.op(0x36); memarg!(plan.layout.size - 4);
            w.get(fl).i32(plan.layout.size as i32).op(0x6a).set_global(names.frames_end).op(0x08).u32(names.tag);
        }};
    }
    macro_rules! keep_results {
        ($i:expr) => {{
            if let Some(flags) = walk.kept.get(&$i) {
                let rtypes = &walk.results[&$i];
                let b = walk.base[$i];
                if flags.len() == 1 {
                    let s = slot_l!(b, rtypes[0]);
                    w.tee(s);
                } else {
                    let lowest = flags.iter().position(|&f| f).unwrap();
                    for j in (lowest + 1..flags.len()).rev() {
                        let s = slot_l!(b + j as u32, rtypes[j]);
                        w.set(s);
                    }
                    let sl = slot_l!(b + lowest as u32, rtypes[lowest]);
                    w.tee(sl);
                    for j in lowest + 1..flags.len() {
                        let s = slot_l!(b + j as u32, rtypes[j]);
                        w.get(s);
                    }
                }
            }
        }};
    }

    fn go_to_place(w: &mut ByteWriter, entering: u32, region: &WalkRegion, from: usize, to: usize, nested: u32) {
        if to - from == 1 {
            w.op(0x0c).u32(nested + from as u32 + 1);
            return;
        }
        let middle = (from + to) >> 1;
        w.get(entering).i32(region.places[middle].first as i32).ops(&[0x4d, 0x04, 0x40]);
        go_to_place(w, entering, region, from, middle, nested + 1);
        w.op(0x05);
        go_to_place(w, entering, region, middle, to, nested + 1);
        w.end();
    }

    macro_rules! enter_region {
        ($rkey:expr) => {{
            let rkey: i32 = $rkey;
            entered.push((rkey, 0));
            let reg = &walk.regions[&rkey];
            if resumed && !reg.places.is_empty() {
                for j in (0..reg.params.len()).rev() {
                    let s = slot_l!(reg.base + j, reg.params[j]);
                    w.set(s);
                }
                for _ in 0..=reg.places.len() { w.ops(&[0x02, 0x40]); }
                open += reg.places.len() as i32 + 1;
                let ent = lazy_l!(entering_l, I32);
                w.get(ent).ops(&[0x45, 0x0d]).u32(0);
                go_to_place(&mut w, ent, reg, 0, reg.places.len(), 0);
                w.end();
                open -= 1;
                for (j, &t) in reg.params.iter().enumerate() {
                    let s = slot_l!(reg.base + j, t);
                    w.get(s);
                }
            }
        }};
    }
    macro_rules! arrive {
        ($under:expr) => {{
            for _ in 0..$under { w.op(0x1a); }
            w.end();
            open -= 1;
            entered.last_mut().unwrap().1 += 1;
        }};
    }
    macro_rules! arrive_at {
        ($si:expr) => {{
            let rkey = entered.last().unwrap().0;
            let rbase = walk.regions[&rkey].base;
            let s = &walk.sites[$si];
            arrive!(s.operands.len() - rbase);
            let ent = lazy_l!(entering_l, I32);
            w.i32(0).set(ent);
            for h in rbase..s.operands.len() {
                let sl = slot_l!(h, s.operands[h]);
                w.get(sl);
            }
        }};
    }
    macro_rules! leave_region {
        () => {{
            let (rkey, next) = entered.pop().unwrap();
            if resumed && next != walk.regions[&rkey].places.len() {
                return rej("PAUSING_PLACE_NOT_REACHED");
            }
        }};
    }

    macro_rules! too_deep {
        () => {{
            if !resumed { w.get(fuel).set_global(names.fuel); }
            w.get(depth);
            if plan.weight > WASM_MAX_CALL_DEPTH_U32 {
                w.i32(WASM_MAX_CALL_DEPTH_U32 as i32);
            } else {
                w.global(names.deepest);
            }
            w.ops(&[0x4b, 0x04, 0x40]).global(names.deepest).i32(1).op(0x6a).set_global(names.depth).ops(&[0x00, 0x0b]);
        }};
    }

    // --- Function prologue ---
    w.get(depth).i32(plan.weight as i32).op(0x6a).set(depth);
    if !resumed && (!plan.slices.entry || plan.weight > WASM_MAX_CALL_DEPTH_U32) {
        too_deep!();
    }
    if plan.ty.results.len() > 1 {
        let bt = names.types.of(&[], &plan.ty.results);
        w.op(0x02).ty(bt, true);
    } else {
        let blk = names.types.block(&plan.ty.results);
        w.op(0x02).ops(&blk);
    }
    open = 1;
    labels.push(open);
    if pausable {
        w.ops(&[0x02, I32]);
        open = SAVE;
    }
    if resumed {
        // loadFrame
        let fl = lazy_l!(frame_l, I32);
        w.global(names.frames_end).i32(plan.layout.size as i32).op(0x6b).tee(fl).i32(PAUSE_FRAMES_BASE as i32).ops(&[0x48, 0x04, 0x40, 0x00, 0x0b]);
        for v in &plan.layout.values {
            let place = if v.local >= 0 { local_idx(v.local as u32) } else { slot_l!(v.height, v.ty) };
            w.get(fl);
            emit_load(&mut w, v.ty, |w| { w.u32(0x40).u32(names.frames).u32(v.at); });
            w.set(place);
        }
        let sl = lazy_l!(site_l, I32);
        w.get(fl).op(0x28); memarg!(plan.layout.size - 8); w.set(sl);

        // Preserve insertion order of wait groups (matching JS Map)
        let mut wait_keys: Vec<(String, Vec<usize>)> = Vec::new();
        for (si, s) in walk.sites.iter().enumerate() {
            let kind = kind_of(source, walk, s);
            let key = match kind {
                SiteKind::Between => "between".to_string(),
                SiteKind::Wait => "wait".to_string(),
                SiteKind::Call => {
                    let rs: Vec<String> = s.results.iter().map(|t| t.to_string()).collect();
                    format!("{}|{}", s.operands.len(), rs.join(","))
                }
            };
            if let Some((_, list)) = wait_keys.iter_mut().find(|(k, _)| *k == key) {
                list.push(si);
            } else {
                wait_keys.push((key, vec![si]));
            }
        }
        w.ops(&[0x02, 0x40]);
        let most = walk.sites.last().unwrap().number;
        let mut target: BTreeMap<u32, usize> = BTreeMap::new();
        for (gi, (_, sis)) in wait_keys.iter().enumerate() {
            for &si in sis { target.insert(walk.sites[si].number, gi); }
        }
        for _ in 0..=wait_keys.len() { w.ops(&[0x02, 0x40]); }
        w.get(sl).op(0x0e).u32(most + 1);
        for n in 0..=most { w.u32(target.get(&n).copied().unwrap_or(wait_keys.len()) as u32); }
        w.u32(wait_keys.len() as u32).end();

        for (gi, (key, sis)) in wait_keys.iter().enumerate() {
            let blocks = (wait_keys.len() - gi) as i32;
            let s = &walk.sites[sis[0]];
            let mut go_on_inside = |w: &mut ByteWriter, results: &[u8], more: i32| {
                let ty = names.types.of(&[I32], results);
                w.get(depth).op(0x06).s64(i64::from(ty)).get(fl).i32(4).ops(&[0x6b, 0x28]).u32(0x40).u32(names.frames).u32(0);
                w.op(0x11).u32(ty).u32(names.resume_table).op(0x07).u32(names.tag).get(sl).op(0x0c).u32((blocks + 2 + more + open - SAVE) as u32).end();
            };
            if key == "between" && (source.interrupt >= 0 || source.linking == LinkingMode::Side) {
                w.get(fl).set_global(names.frames_end);
                w.get(fl).i32(PAUSE_FRAMES_BASE as i32).ops(&[0x46, 0x45, 0x04, 0x40]);
                go_on_inside(&mut w, &[I32], 1);
                w.ops(&[0x1a, 0x0b]);
            } else {
                w.get(fl).i32(PAUSE_FRAMES_BASE as i32).op(0x46);
                if key == "between" || key == "wait" { w.op(0x45); }
                w.ops(&[0x04, 0x40, 0x00, 0x0b]).get(fl).set_global(names.frames_end);
                if key != "between" && key != "wait" {
                    go_on_inside(&mut w, &s.results, 0);
                    for j in (0..s.results.len()).rev() {
                        let slot = slot_l!(s.operands.len() + j, s.results[j]);
                        w.set(slot);
                    }
                }
            }
            w.op(0x0c).u32(blocks as u32);
            if gi + 1 < wait_keys.len() { w.end(); }
        }
        w.end();
        w.ops(&[0x00, 0x0b]);
        let ent = lazy_l!(entering_l, I32);
        w.get(sl).i32(1).op(0x6a).set(ent);
        reload!();
    }

    enter_region!(-1);
    if !resumed {
        if plan.slices.entry {
            w.get(depth).global(names.limit).ops(&[0x4b, 0x04, 0x40]);
            open += 1;
            too_deep!();
            spend!(walk.entry_charge);
            stop_here!(site_at[&-1]);
            read_mark!();
            settle!();
            w.i32(0).op(0x0c).u32((open - SAVE) as u32).end();
            open -= 1;
        }
        spend!(walk.entry_charge);
        if plan.slices.entry { stop_here!(site_at[&-1]); }
        read_mark!();
    } else if plan.slices.entry {
        arrive_at!(site_at[&-1]);
    }

    // --- Main instruction loop ---
    let mut paid: Option<(usize, usize, bool)> = None;
    let mut i = 0usize;
    while i + 1 < walk.count {
        if walk.dead[i] != 0 { i += 1; continue; }
        let op = walk.ops[i];
        let from = walk.start[i] as usize;
        let to = walk.start[i + 1] as usize;

        if op == 0x03 && paid.is_none() {
            let cl = if !resumed && !exact_trap && walk.regions[&(i as i32)].params.is_empty() && body[from + 1] == 0x40 && walk.charge[i] != 0 {
                counted_loop(walk, body, i).filter(|found| {
                    if walk.charge[found.end - 1] != 0 { return false; }
                    if let Some(ref p) = walk.pages {
                        for k in i + 1..found.end {
                            if ((0x28..=0x3e).contains(&walk.ops[k]) || (walk.ops[k] == 0xfd && simd_mem_bytes(walk.subs[k]) > 0))
                                && p.how[k] != PAGE_KNOWN
                            {
                                return false;
                            }
                        }
                    }
                    if found.until_past && found.to.local < 0 {
                        let base_to: i64 = if found.signed { i64::from(found.to.add) } else { i64::from(found.to.add as u32) };
                        let lim = base_to + if found.inclusive { if found.down { -1 } else { 1 } } else { 0 };
                        let step = i64::from(found.step);
                        if found.down {
                            let min_v = if found.signed { -(1i64 << 31) } else { 0 };
                            if lim < min_v + step - 1 { return false; }
                        } else {
                            let max_v = if found.signed { 1i64 << 31 } else { 1i64 << 32 };
                            if lim > max_v - step { return false; }
                        }
                    }
                    true
                })
            } else {
                None
            };
            if let Some(found) = cl {
                paid = Some((i, found.end, false));
                let cost = walk.charge[i];
                let emit_val = |w: &mut ByteWriter, t: Term| {
                    if t.local < 0 { w.i32(t.add); }
                    else {
                        w.get(local_idx(t.local as u32));
                        if t.add != 0 { w.i32(t.add).op(0x6a); }
                    }
                };
                let ext_op = if found.signed { 0xac } else { 0xad };
                let r_loc = if !found.until_past {
                    let r_loc = lazy_l!(rounds_l, I64);
                    if found.down { emit_val(&mut w, found.from); emit_val(&mut w, found.to); }
                    else { emit_val(&mut w, found.to); emit_val(&mut w, found.from); }
                    w.ops(&[0x6b, 0xad]).set(r_loc);
                    w.get(r_loc).i64(i64::from(found.step - 1)).ops(&[0x83, 0x50]);
                    r_loc
                } else {
                    let lim_loc = lazy_l!(limit_l, I64);
                    emit_val(&mut w, found.to);
                    w.op(ext_op);
                    if found.inclusive { w.i64(if found.down { -1 } else { 1 }).op(0x7c); }
                    w.set(lim_loc);
                    if found.down { emit_val(&mut w, found.from); w.op(ext_op).get(lim_loc); }
                    else { w.get(lim_loc); emit_val(&mut w, found.from); w.op(ext_op); }
                    let r_loc = lazy_l!(rounds_l, I64);
                    w.op(0x7d).i64(i64::from(found.step - 1)).op(0x7c).tee(r_loc).i64(0).op(0x59);
                    if found.to.local >= 0 {
                        w.get(lim_loc);
                        let step = i64::from(found.step);
                        if found.down {
                            let bound = (if found.signed { -(1i64 << 31) } else { 0 }) + step - 1;
                            w.i64(bound).op(0x59);
                        } else {
                            let bound = (if found.signed { 1i64 << 31 } else { 1i64 << 32 }) - step;
                            w.i64(bound).op(0x57);
                        }
                        w.op(0x71);
                    }
                    r_loc
                };
                let aft_loc = lazy_l!(after_l, I64);
                w.get(fuel).get(r_loc);
                if found.step > 1 { w.i64(i64::from(found.step.trailing_zeros())).op(0x88); }
                w.i64(1).op(0x7c).i64(i64::from(cost)).ops(&[0x7e, 0x7d]).tee(aft_loc);
                if mark >= 0 { w.get(mark as u32); } else { w.i64(-1); }
                w.ops(&[0x55, 0x71, 0x04, 0x40]).get(aft_loc).set(fuel).ops(&[0x03, 0x40]);
                open += 2;
                labels.push(open);
                i += 1;
                continue;
            }
        }
        if let Some((pat, pend, ref mut pdone)) = paid {
            if pend == i && !*pdone {
                w.end().op(0x05);
                open -= 1;
                labels.pop();
                *pdone = true;
                i = pat;
                continue;
            }
        }

        if op == 0x02 || op == 0x03 || op == 0x04 {
            let rkey = i as i32;
            let reg = &walk.regions[&rkey];
            if resumed {
                let (outer_key, outer_next) = *entered.last().unwrap();
                let outer_reg = &walk.regions[&outer_key];
                if let Some(pl) = outer_reg.places.get(outer_next) {
                    if pl.at == rkey && pl.site_index.is_none() {
                        let first_site = walk.sites.iter().find(|s| s.number == pl.first).unwrap();
                        if op == 0x04 {
                            let cl = lazy_l!(condition_l, I32);
                            w.set(cl);
                        }
                        for j in (0..reg.params.len()).rev() {
                            let s = slot_l!(reg.base + j, reg.params[j]);
                            w.set(s);
                        }
                        arrive!(reg.base - outer_reg.base);
                        if op == 0x04 {
                            let first_else = walk.else_of.get(&rkey).and_then(|ek| walk.regions[ek].places.first()).map(|p| p.first);
                            let ent = lazy_l!(entering_l, I32);
                            let cl = lazy_l!(condition_l, I32);
                            w.get(ent).ops(&[0x04, 0x40]);
                            match first_else {
                                None => { w.i32(1); }
                                Some(fe) => { w.get(ent).i32(fe as i32).op(0x4d); }
                            }
                            w.set(cl).end();
                        }
                        for h in outer_reg.base..reg.base {
                            let s = slot_l!(h, first_site.operands[h]);
                            w.get(s);
                        }
                        for (j, &t) in reg.params.iter().enumerate() {
                            let s = slot_l!(reg.base + j, t);
                            w.get(s);
                        }
                        if op == 0x04 {
                            let cl = lazy_l!(condition_l, I32);
                            w.get(cl);
                        }
                    }
                }
            }
            if writers.contains_key(&i) {
                w.op(0x02).ops(&body[from + 1..to]).ops(&[0x02, I32]);
                open += 2;
                covered.push(save);
                save = open;
            }
            let asks_si = if op == 0x03 { site_at.get(&rkey).copied() } else { None };
            if op == 0x03 {
                outside.push(asks_si.filter(|_| reg.params.is_empty()).map(|si| (si, walk.charge[i])));
            }
            loops_stack.push(op == 0x03);
            constructs.push(i);
            if op == 0x03 && outside.last().is_some_and(Option::is_some) {
                w.op(0x02).ops(&body[from + 1..to]).ops(&[0x03, 0x40, 0x02, 0x40]);
                open += 3;
            }
            w.ops(&body[from..to]);
            open += 1;
            labels.push(open);
            enter_region!(rkey);
            if op == 0x03 {
                keep_results!(i);
                spend!(walk.charge[i]);
                if let Some(si) = asks_si {
                    if outside.last().is_some_and(Option::is_none) {
                        stop_here!(si);
                        read_mark!();
                    } else {
                        w.get(fuel).get(mark as u32).ops(&[0x57, 0x0d]).u32((open - *labels.last().unwrap() + 1) as u32);
                    }
                    if resumed { arrive_at!(si); }
                } else if walk.charge[i] > 0 {
                    out_of_fuel!();
                }
            } else if op == 0x04 {
                spend!(walk.charge[i]);
            }
            i += 1;
            continue;
        }
        if op == 0x05 || op == 0x0b {
            leave_region!();
            w.op(op);
            if op == 0x05 {
                enter_region!(i as i32);
            } else {
                let begun = constructs.pop().unwrap();
                open -= 1;
                labels.pop();
                if loops_stack.pop() == Some(true) {
                    if let Some((si, cost)) = outside.pop().unwrap() {
                        w.op(0x0c).u32(2).end();
                        open -= 1;
                        ask_to_stop!(si, 0);
                        let m = mark as u32;
                        w.get(fuel).i64(1).op(0x7d).tee(m).global(names.slice).get(m).global(names.slice).ops(&[0x53, 0x1b]).set(m);
                        w.get(fuel).i64(i64::from(cost)).op(0x7c).set(fuel).op(0x0c).u32(0).end().op(0x00).end();
                        open -= 2;
                    }
                }
                if let Some(written) = writers.get(&begun) {
                    w.op(0x0c).u32(1).end();
                    save_frame!(written);
                    w.end();
                    open -= 2;
                    save = covered.pop().unwrap();
                }
                if paid.is_some_and(|(_, pend, _)| pend == i) {
                    w.end();
                    open -= 1;
                    paid = None;
                    ahead = true;
                }
            }
            keep_results!(i);
            spend!(walk.charge[i]);
            i += 1;
            continue;
        }
        if op == 0x0c || op == 0x0d {
            let lbl = walk.immediate[i] as usize;
            let br = (open - labels[labels.len() - 1 - lbl]) as u32;
            w.op(op).u32(br);
            if op == 0x0d { spend!(walk.charge[i]); }
            i += 1;
            continue;
        }
        if op == 0x0e {
            let mut r = Reader::new(body);
            r.pos = from + 1;
            let n = r.u32()?;
            w.op(op).u32(n);
            for _ in 0..=n {
                let lbl = r.u32()? as usize;
                let br = (open - labels[labels.len() - 1 - lbl]) as u32;
                w.u32(br);
            }
            i += 1;
            continue;
        }
        if op == 0x0f {
            if resumed { settle!(); } else { w.get(fuel); }
            w.op(op);
            i += 1;
            continue;
        }
        if (0x20..=0x22).contains(&op) {
            w.op(op).u32(local_idx(walk.immediate[i] as u32));
            if walk.clean_local_get[i] != 0 {
                emit_canon!(walk.clean_local_get[i]);
            }
        } else if op == 0x23 || op == 0x24 {
            let gidx = walk.immediate[i] as usize;
            if op == 0x24 && source.imported_globals.get(gidx).is_some_and(|(m, _)| m.starts_with("GOT.")) {
                return rej("address_written");
            }
            if op == 0x23 {
                if let Some(c) = constant_of(source, gidx) {
                    w.ops(c);
                } else {
                    w.op(op).u32(names.global_idx(gidx));
                }
            } else {
                w.op(op).u32(names.global_idx(gidx));
            }
        } else if op == 0x10 || op == 0x11 {
            let index = if op == 0x10 { plan.called(walk.immediate[i] as u32) } else { walk.immediate[i] as u32 };
            let s_opt = site_at.get(&(i as i32)).copied();
            if op == 0x10 && index == source.stop {
                let si = s_opt.unwrap();
                settle!();
                ask_to_stop!(si, 0);
                read_mark!();
                if resumed { arrive_at!(si); }
                i += 1;
                continue;
            }
            if op == 0x10 && ((index < imported && !source.imports[index as usize].guest) || index == source.signal) {
                settle!();
                out_of_fuel!();
                let target = if index == source.signal { names.signal } else { names.fn_idx(index) };
                w.get(depth).set_global(names.depth).call(target);
                reload!();
                keep_results!(i);
                i += 1;
                continue;
            }
            if op == 0x10 {
                w.get(depth).get(fuel);
                let callee_ty = source.types[source.functions[index as usize] as usize].clone();
                if let Some(si) = s_opt {
                    let deep_ty = names.types.deep(&callee_ty);
                    w.op(0x06).ty(deep_ty, true);
                    w.call(names.fn_idx(index));
                    w.op(0x07).u32(names.tag);
                    clean_site!(si);
                    w.i32(walk.sites[si].number as i32).op(0x0c).u32((open - save + 1) as u32).end();
                } else {
                    w.call(names.fn_idx(index));
                }
            } else {
                let callee_ty = source.types[index as usize].clone();
                if exact_trap { settle!(); }
                let si32 = lazy_l!(scratch_i32_l, I32);
                w.set(si32).get(depth).get(fuel);
                let deep_ty = names.types.deep(&callee_ty);
                if let Some(si) = s_opt {
                    w.op(0x06).ty(deep_ty, true);
                    w.get(si32).op(0x11).ty(deep_ty, false).u32(0);
                    w.op(0x07).u32(names.tag);
                    clean_site!(si);
                    w.i32(walk.sites[si].number as i32).op(0x0c).u32((open - save + 1) as u32).end();
                } else {
                    w.get(si32).op(0x11).ty(deep_ty, false).u32(0);
                }
            }
            w.set(fuel);
            ahead = true;
            read_mark!();
            if resumed {
                if let Some(si) = s_opt {
                    let s = &walk.sites[si];
                    let b = s.operands.len();
                    for j in (0..s.results.len()).rev() {
                        let sl = slot_l!(b + j, s.results[j]);
                        w.set(sl);
                    }
                    arrive_at!(si);
                    for (j, &t) in s.results.iter().enumerate() {
                        let sl = slot_l!(b + j, t);
                        w.get(sl);
                    }
                    i += 1;
                    continue;
                }
            }
        } else if op == 0x40 {
            settle!();
            out_of_fuel!();
            let delta = lazy_l!(scratch_i32_l, I32);
            let res = lazy_l!(scratch_grow_l, I32);
            w.tee(delta).ops(&[0x40, 0x00]).tee(res).i32(-1).ops(&[0x46, 0x04, 0x40]);
            w.ops(&[0x3f, 0x00, 0xad]).get(delta).ops(&[0xad, 0x7c]).i64(i64::from(names.max_pages)).ops(&[0x58, 0x04, 0x40]).i32(1).set_global(names.grow).ops(&[0x00, 0x0b, 0x0b]).get(res);
        } else if op == 0xfc && matches!(walk.subs[i], 8 | 10 | 11) {
            if walk.subs[i] == 8 && pausable {
                return rej("passive_segment_state");
            }
            let size_l = lazy_l!(scratch_i32_l, I32);
            w.set(size_l).get(fuel).get(size_l).op(0xad).i64(6).ops(&[0x88, 0x7d]).set(fuel);
            ahead = true;
            settle!();
            out_of_fuel!();
            if let Some(ref p) = walk.pages {
                if p.how[i] != PAGE_KNOWN {
                    let check = if p.how[i] == PAGE_RANGE { names.range } else { names.stale };
                    let second = lazy_l!(scratch_grow_l, I32);
                    let addr = lazy_l!(scratch_addr_l, I32);
                    w.set(second).tee(addr).get(size_l).call(check);
                    if walk.subs[i] == 10 { w.get(second).get(size_l).call(check); }
                    if check == names.range && loops_stack.contains(&true) { read_mark!(); }
                    w.get(addr).get(second);
                }
            }
            w.get(size_l).ops(&body[from..to]);
        } else {
            if if exact_trap { can_trap(op, walk.subs[i]) } else { op == 0x00 } {
                settle!();
            }
            if let Some(ref p) = walk.pages {
                if (0x28..=0x3e).contains(&op) || (op == 0xfd && simd_mem_bytes(walk.subs[i]) > 0) {
                    let how = p.how[i];
                    let kind = how & !PAGE_PROVED;
                    if kind != PAGE_KNOWN {
                        let plus = p.offset[i];
                        let from_l = if kind == PAGE_AT_LOCAL {
                            local_idx(p.local[i] as u32)
                        } else if kind == PAGE_IN_SLOT {
                            slot_l!(p.local[i], I32)
                        } else {
                            let al = lazy_l!(scratch_addr_l, I32);
                            w.tee(al);
                            al
                        };
                        let emit_addr = |w: &mut ByteWriter| {
                            w.get(from_l);
                            if plus != 0 { w.i32(plus).op(0x6a); }
                        };
                        emit_addr(&mut w);
                        if kind != how {
                            let width = if op == 0xfd { simd_mem_bytes(walk.subs[i]) } else { access_bytes(op) };
                            w.i32(i32::from(width)).call(names.stale);
                        } else {
                            w.i32(12).ops(&[0x76, 0x2d, 0x40]).u32(names.absent).ops(&[0, 0x04, 0x40]);
                            emit_addr(&mut w);
                            w.call(names.miss);
                            if loops_stack.contains(&true) { read_mark!(); }
                            w.end();
                        }
                    }
                }
            }
            w.ops(&body[from..to]);
            if walk.canonical[i] != 0 {
                emit_canon!(walk.canonical[i]);
            }
        }
        keep_results!(i);
        i += 1;
    }

    leave_region!();
    if pausable {
        w.op(0x0c).u32(1).end();
        if resumed {
            let all_si: Vec<usize> = (0..walk.sites.len()).collect();
            save_frame!(&all_si);
        } else {
            save_frame!(&rest);
        }
    }
    w.end();
    if resumed { w.get(fuel).set_global(names.fuel); } else { w.get(fuel); }
    w.end();

    let mut locals_out: Vec<u8> = walk.locals[if resumed { 0 } else { walk.params }..].to_vec();
    locals_out.extend_from_slice(&added);
    let param_overhead = if resumed { 1 } else { plan.ty.params.len() + 2 };
    if locals_out.len() > ENGINE_LIMIT_LOCALS - param_overhead {
        return rej("wasm_limit_locals");
    }
    let mut runs: Vec<(u32, u8)> = Vec::new();
    for &t in &locals_out {
        if let Some(last) = runs.last_mut().filter(|(_, lt)| *lt == t) {
            last.0 += 1;
        } else {
            runs.push((1, t));
        }
    }
    let mut code = ByteWriter::new(w.bytes.len() + 64);
    code.u32(runs.len() as u32);
    for (n, t) in runs {
        code.u32(n).op(t);
    }
    let before = code.bytes.len();
    let most = before + w.bytes.len() + 2 * w.marks.len();
    if most > ENGINE_LIMIT_FUNCTION_SIZE {
        return rej("wasm_limit_function_size");
    }
    for k in (0..w.marks.len()).step_by(2) {
        code.marks.push(w.marks[k] + (2 * before) as u64);
        code.marks.push(w.marks[k + 1]);
    }
    code.ops(&w.bytes);
    let ty = if resumed {
        names.types.of(&[I32], &plan.ty.results)
    } else {
        names.types.deep(&plan.ty)
    };
    Ok(Emitted { ty, locals: locals_out.len(), code, most })
}

fn range_check(absent: u32, miss: u32) -> Vec<u8> {
    let mut w = ByteWriter::new(64);
    w.u32(1).u32(2).op(I32);
    w.get(1).ops(&[0x45, 0x04, 0x40, 0x0f, 0x0b]);
    w.get(0).get(1).i32(1).ops(&[0x6b, 0x6a]).tee(2).get(0).ops(&[0x49, 0x04, 0x40]).i32(-1).set(2).end();
    w.get(2).i32(12).op(0x76).set(2).get(0).i32(12).op(0x76).set(3);
    w.ops(&[0x03, 0x40]).get(3).ops(&[0x2d, 0x40]).u32(absent).ops(&[0, 0x04, 0x40]);
    w.get(3).i32(12).op(0x74).call(miss).end();
    w.get(3).get(2).ops(&[0x49, 0x04, 0x40]).get(3).i32(1).op(0x6a).set(3).op(0x0c).u32(1).end().end().end();
    w.bytes
}

fn resumes_within(plan: &FunctionPlan<'_>, ordinary: &Emitted) -> bool {
    let mut bytes = 2 * ordinary.most + 16 * plan.layout.values.len() + 512;
    let mut locals = ordinary.locals + plan.walk.params + 16;
    let mut under = BTreeMap::new();
    for s in &plan.walk.sites {
        bytes += 96 + 16 * s.results.len();
        locals += s.results.len();
        under.insert(s.number, s.operands.len());
    }
    for reg in plan.walk.regions.values() {
        if reg.places.is_empty() { continue; }
        locals += reg.params.len();
        bytes += 16 * reg.params.len();
        for pl in &reg.places {
            bytes += 64 + 8 * under[&pl.first];
        }
    }
    bytes <= ENGINE_LIMIT_FUNCTION_SIZE
        && locals <= ENGINE_LIMIT_LOCALS
        && (locals as u64) * (bytes as u64) / 3 <= WASM_COMPILE_BUDGET
}

fn pause_global_bits(index: usize) -> (String, String) {
    (
        format!("{PAUSE_MODULE}_global_{index}_bits"),
        format!("{PAUSE_MODULE}_global_{index}_set_bits"),
    )
}

fn emit_vec(out: &mut ByteWriter, id: u8, items: &[Vec<u8>]) {
    if items.is_empty() {
        return;
    }
    let total: usize = items.iter().map(Vec::len).sum();
    let mut count = ByteWriter::new(5);
    count.u32(items.len() as u32);
    out.op(id).u32((count.bytes.len() + total) as u32).ops(&count.bytes);
    for it in items {
        out.ops(it);
    }
}

#[derive(Clone, Debug)]
pub struct Whole {
    pub linking: LinkingMode,
    pub forks: bool,
    pub heights: Vec<u32>,
    pub pages: u32,
    pub max_depth: u32,
    pub frame_pages: u32,
}

fn linking_to_code(l: LinkingMode) -> u32 {
    match l {
        LinkingMode::None => 0,
        LinkingMode::Main => 1,
        LinkingMode::Side => 2,
    }
}
fn linking_from_code(c: u32) -> Result<LinkingMode, Rejected> {
    match c {
        0 => Ok(LinkingMode::None),
        1 => Ok(LinkingMode::Main),
        2 => Ok(LinkingMode::Side),
        _ => rej("not_prepared"),
    }
}

pub fn write_whole(bytes: &[u8], w: &Whole) -> Vec<u8> {
    let mut content = ByteWriter::new(64 + w.heights.len() * 2);
    content
        .name(SECTION_NAME)
        .u32(linking_to_code(w.linking))
        .u32(u32::from(w.forks))
        .u32(w.pages)
        .u32(w.max_depth)
        .u32(w.frame_pages)
        .u32(w.heights.len() as u32);
    for &h in &w.heights {
        content.u32(h);
    }
    let mut out = ByteWriter::new(bytes.len() + content.bytes.len() + 16);
    out.ops(bytes);
    emit_section(&mut out, 0, &content.bytes);
    out.bytes
}

pub fn read_whole(bytes: &[u8]) -> Result<Whole, Rejected> {
    if bytes.len() < 8 {
        return rej("not_prepared");
    }
    let mut top = Reader::new(bytes);
    top.pos = 8;
    let mut last: Option<(usize, usize)> = None;
    while !top.done() {
        let id = top.byte()?;
        let size = top.u32()? as usize;
        let start = top.pos;
        let end = start.checked_add(size).ok_or_else(|| Rejected("not_prepared".into()))?;
        if end > bytes.len() {
            return rej("not_prepared");
        }
        if id == 0 {
            let mut s = Reader::new(&bytes[start..end]);
            if let Ok(name) = s.name() {
                if name == SECTION_NAME {
                    last = Some((start + s.pos, end));
                }
            }
        }
        top.pos = end;
    }
    let Some((from, to)) = last else {
        return rej("not_prepared");
    };
    let mut s = Reader::new(&bytes[from..to]);
    let linking = linking_from_code(s.u32()?)?;
    let forks_u = s.u32()?;
    if forks_u > 1 {
        return rej("not_prepared");
    }
    let pages = s.u32()?;
    let max_depth = s.u32()?;
    let frame_pages = s.u32()?;
    let n = s.u32()? as usize;
    let mut heights = Vec::with_capacity(n);
    for _ in 0..n {
        heights.push(s.u32()?);
    }
    Ok(Whole {
        linking,
        forks: forks_u == 1,
        heights,
        pages,
        max_depth,
        frame_pages,
    })
}

fn passive_data(source: &Source) -> Result<Option<Vec<u8>>, Rejected> {
    let Some(data) = source.data.as_deref() else {
        return Ok(None);
    };
    if !source.passive {
        return Ok(None);
    }
    let mut s = Reader::new(data);
    let count = s.u32()?;
    let mut out = ByteWriter::new(data.len());
    out.u32(count);
    for _ in 0..count {
        let flags = s.u32()?;
        if flags == 2 {
            s.u32()?;
        }
        if flags != 1 {
            loop {
                let op = s.byte()?;
                if op == 0x0b {
                    break;
                }
                skip_immediates(&mut s, op)?;
            }
        }
        let len = s.u32()? as usize;
        let from = s.pos;
        s.skip(len)?;
        if flags == 1 {
            out.u32(1).u32(len as u32).ops(&data[from..s.pos]);
        } else {
            out.u32(1).u32(0);
        }
    }
    Ok(Some(out.bytes))
}

pub fn apply_source_data(source: &Source, memory: &mut [u8]) -> Result<(), Rejected> {
    let Some(data) = source.data.as_deref() else {
        return Ok(());
    };
    let mut s = Reader::new(data);
    let count = s.u32()?;
    for _ in 0..count {
        let flags = s.u32()?;
        if flags == 1 {
            let len = s.u32()? as usize;
            s.skip(len)?;
            continue;
        }
        if flags == 2 {
            s.u32()?;
        }
        let from = s.pos;
        loop {
            let op = s.byte()?;
            if op == 0x0b {
                break;
            }
            skip_immediates(&mut s, op)?;
        }
        let offset = eval_i32_const_expr(&data[from..s.pos], source)? as u32 as usize;
        let len = s.u32()? as usize;
        let payload = &data[s.pos..s.pos + len];
        s.skip(len)?;
        let end = offset.checked_add(len).ok_or_else(|| Rejected("data_offset".into()))?;
        if end > memory.len() {
            return rej("data_offset");
        }
        memory[offset..end].copy_from_slice(payload);
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub enum ExportedItem {
    Slot(u32),
    Constant(i32),
}

#[derive(Clone, Debug)]
pub struct EmittedBodies {
    pub widest: f64,
    pub widest_own: f64,
    pub heaviest: u32,
}

#[derive(Clone, Debug)]
pub struct PausingWork {
    pub outline: Vec<u8>,
    pub linking: LinkingMode,
    pub forks: bool,
    pub pages: u32,
    pub checks: PagesMode,
    pub exact_trap: bool,
    pub heights: Vec<u32>,
    pub from: usize,
    pub lengths: Vec<u32>,
    pub bodies: Vec<u8>,
}

pub struct PausingCode {
    pub source: Source,
    pub whole: Whole,
    pub pages: PagesMode,
    pub size: usize,
    pub exact_trap: bool,
    pub import_memory: bool,
    pub entries: BTreeMap<String, FuncSig>,
    pub exported: BTreeMap<String, ExportedItem>,
    in_exported: Vec<u32>,
    global_types: Vec<u8>,
    summaries: core::cell::RefCell<BTreeMap<usize, BodySummary>>,
}

impl PausingCode {
    pub fn new(
        source: Source,
        whole: Whole,
        pages: PagesMode,
        size: usize,
        exact_trap: bool,
        import_memory: bool,
    ) -> Result<Self, Rejected> {
        let mut exported = BTreeMap::new();
        let mut in_exported = Vec::new();
        if source.linking == LinkingMode::Main {
            let mut slots = BTreeMap::new();
            for e in &source.exports {
                if e.kind == 0 {
                    let slot = match slots.get(&e.index) {
                        Some(&s) => s,
                        None => {
                            let s = in_exported.len() as u32;
                            in_exported.push(e.index);
                            slots.insert(e.index, s);
                            s
                        }
                    };
                    exported.insert(e.name.clone(), ExportedItem::Slot(slot));
                } else if e.kind == 3
                    && source.globals[e.index as usize].ty == I32
                    && constant_of(&source, e.index as usize).is_some()
                {
                    let c = eval_i32_const_expr(&source.globals[e.index as usize].init, &source)?;
                    exported.insert(e.name.clone(), ExportedItem::Constant(c));
                }
            }
        }
        let stays = |e: &ExportDef| -> bool {
            source.linking != LinkingMode::Main
                || if e.kind == 0 {
                    called_by_host(&e.name)
                } else {
                    !exported.contains_key(&e.name)
                }
        };
        let mut entries = BTreeMap::new();
        for e in &source.exports {
            if e.kind == 0
                && stays(e)
                && !(source.linking == LinkingMode::Main && source.interrupt >= 0 && e.name == RAISE)
            {
                let sig = source.types[source.functions[e.index as usize] as usize].clone();
                entries.insert(e.name.clone(), sig);
            }
        }
        let global_types = source.globals.iter().map(|g| g.ty).collect();
        Ok(Self {
            source,
            whole,
            pages,
            size,
            exact_trap,
            import_memory,
            entries,
            exported,
            in_exported,
            global_types,
            summaries: core::cell::RefCell::new(BTreeMap::new()),
        })
    }

    /// The names of the module's exports, in the order in which it declares them.
    pub fn export_names(&self) -> impl Iterator<Item = &str> {
        self.source.exports.iter().map(|e| e.name.as_str())
    }

    fn stays(&self, e: &ExportDef) -> bool {
        self.source.linking != LinkingMode::Main
            || if e.kind == 0 {
                called_by_host(&e.name)
            } else {
                !self.exported.contains_key(&e.name)
            }
    }

    fn is_guest(&self, f: u32) -> bool {
        (f as usize) < self.source.imports.len() && self.source.imports[f as usize].guest
    }

    fn stops(&self, f: u32) -> bool {
        let imported = self.source.imports.len() as u32;
        if f < imported {
            self.source.waits.contains_key(&f) || self.is_guest(f)
        } else if (f - imported) as usize >= self.source.defined {
            true
        } else {
            self.whole.heights[(f - imported) as usize] == 0
        }
    }

    fn height_of(&self, f: u32) -> u32 {
        let imported = self.source.imports.len() as u32;
        if f < imported {
            0
        } else {
            self.whole.heights[(f - imported) as usize]
        }
    }

    fn summary_of(&self, number: usize) -> Result<BodySummary, Rejected> {
        if let Some(s) = self.summaries.borrow().get(&number) {
            return Ok(s.clone());
        }
        let s = summarize_body(&self.source.bodies[number])?;
        self.summaries.borrow_mut().insert(number, s.clone());
        Ok(s)
    }

    fn walk_module(&self) -> WalkModule<'_> {
        WalkModule {
            types: &self.source.types,
            functions: &self.source.functions,
            globals: &self.global_types,
        }
    }

    fn plan_of(&self, number: usize, form: PageKnowledge) -> Result<FunctionPlan<'_>, Rejected> {
        let imported = self.source.imports.len() as u32;
        let ty = self.source.types[self.source.functions[imported as usize + number] as usize].clone();
        let checks = match self.pages {
            PagesMode::None => None,
            PagesMode::Checked => Some(PageCheckConfig { form, prove: false }),
            PagesMode::Proved => Some(PageCheckConfig { form, prove: true }),
        };
        if number >= self.source.defined {
            let slices = Asks { loops: false, entry: false };
            let stop_fn = self.source.stop;
            let signal_fn = self.source.signal;
            let wm = self.walk_module();
            let mut walk = walk_body(
                &wm,
                &ty,
                &self.source.bodies[number],
                |callee| {
                    callee == Some(stop_fn)
                        || callee.is_some_and(|c| c >= imported && c != signal_fn && self.stops(c))
                },
                slices,
                checks,
            )?;
            walk.entry_charge = 0;
            walk.charge.fill(0);
            let layout = layout_of(&walk);
            let body = &self.source.bodies[number];
            return Ok(FunctionPlan {
                ty,
                body,
                walk,
                number: number as u32,
                waits: &self.source.waits,
                is_own_helper: true,
                slices,
                layout,
                weight: 0,
            });
        }
        let summary = self.summary_of(number)?;
        let pauses = self.stops(imported + number as u32);
        let weight = weight_of(&self.source, imported + number as u32, &summary);
        let max_h = summary
            .calls
            .iter()
            .fold(0u32, |n, &c| if self.stops(c) { n } else { n.max(self.height_of(c)) });
        let height = weight + max_h;
        let slices = Asks {
            loops: summary.loops && pauses,
            entry: pauses
                && (summary.indirect
                    || height > LEAF_DEPTH
                    || summary.calls.iter().any(|&c| (c >= imported || self.is_guest(c)) && self.stops(c))
                    || (!summary.loops && !summary.calls.iter().any(|c| self.source.waits.contains_key(c)))),
        };
        let wm = self.walk_module();
        let walk = walk_body(
            &wm,
            &ty,
            &self.source.bodies[number],
            |callee| callee.is_none_or(|c| self.stops(c)),
            slices,
            checks,
        )?;
        let layout = layout_of(&walk);
        let body = &self.source.bodies[number];
        Ok(FunctionPlan {
            ty,
            body,
            walk,
            number: number as u32,
            waits: &self.source.waits,
            is_own_helper: false,
            slices,
            layout,
            weight,
        })
    }

    fn calls_of(&self, number: usize, is_synthetic: bool) -> Result<Vec<u32>, Rejected> {
        let summary = self.summary_of(number)?;
        let stop = self.source.stop;
        Ok(summary
            .calls
            .into_iter()
            .map(|c| {
                if is_synthetic {
                    c
                } else {
                    self.source.waits.get(&c).copied().unwrap_or(c)
                }
            })
            .filter(|&c| c < stop)
            .collect())
    }

    fn asked(&self) -> Vec<&'static str> {
        let mut a = vec!["poll"];
        if self.pages != PagesMode::None {
            a.push("miss");
            a.push("stale");
        }
        if self.source.interrupt >= 0 {
            a.push("signal");
        }
        a
    }

    fn global_at(&self, index: u32) -> u32 {
        let side = self.source.linking == LinkingMode::Side;
        let imported_globals = self.source.imported_globals.len() as u32;
        if side && index >= imported_globals {
            index + 8
        } else {
            index
        }
    }

    fn own_global_indices(&self) -> [u32; 8] {
        let base_g = if self.source.linking == LinkingMode::Side {
            self.source.imported_globals.len() as u32
        } else {
            self.source.globals.len() as u32
        };
        [0, 1, 2, 3, 4, 5, 6, 7].map(|i| base_g + i)
    }

    fn names_of<'a>(&self, types: &'a mut Types) -> Names<'a> {
        let imported = self.source.imports.len() as u32;
        let asked = self.asked();
        let asked_len = asked.len() as u32;
        let shift = imported + asked_len;
        let bodies_end = shift + self.source.bodies.len() as u32;
        let side = self.source.linking == LinkingMode::Side;
        let [fuel, depth, grow, slice, frames_end, limit, deepest, base] = self.own_global_indices();
        let signal_pos = asked.iter().position(|&x| x == "signal").map_or(0, |p| imported + p as u32);
        Names {
            types,
            functions: Functions::Shifted { imported, added: asked_len },
            global_shift_from: if side { Some(self.source.imported_globals.len()) } else { None },
            global_map: None,
            stop: bodies_end,
            tag: 0,
            fuel,
            depth,
            grow,
            slice,
            frames_end,
            max_pages: self.source.memory.1,
            frames: 1,
            resume_table: 0,
            miss: imported + 1,
            stale: imported + 2,
            range: bodies_end + 1,
            absent: 2,
            signal: signal_pos,
            limit,
            deepest,
            base: if side { base as i32 } else { -1 },
        }
    }

    pub fn functions(&self) -> usize {
        self.source.bodies.len()
    }
    pub fn memory_limits(&self) -> (u32, u32) {
        self.source.memory
    }
    pub fn table_limits(&self) -> Option<(u32, Option<u32>)> {
        self.source.table
    }
    pub fn interrupt(&self) -> i32 {
        self.source.interrupt
    }
    pub fn export_function_numbers(&self) -> Vec<(String, i32)> {
        let imported = self.source.imports.len() as i32;
        self.source
            .exports
            .iter()
            .filter(|e| e.kind == 0)
            .map(|e| (e.name.clone(), e.index as i32 - imported))
            .collect()
    }
    pub fn active_data_segments(&self) -> Result<Vec<(u32, Vec<u8>)>, Rejected> {
        let Some(data) = self.source.data.as_deref() else {
            return Ok(Vec::new());
        };
        let mut s = Reader::new(data);
        let count = s.u32()?;
        let mut out = Vec::new();
        for _ in 0..count {
            let flags = s.u32()?;
            if flags == 1 {
                let len = s.u32()? as usize;
                s.skip(len)?;
                continue;
            }
            if flags == 2 {
                s.u32()?;
            }
            let from = s.pos;
            loop {
                let op = s.byte()?;
                if op == 0x0b {
                    break;
                }
                skip_immediates(&mut s, op)?;
            }
            let offset = eval_i32_const_expr(&data[from..s.pos], &self.source)? as u32;
            let len = s.u32()? as usize;
            let payload = data[s.pos..s.pos + len].to_vec();
            s.skip(len)?;
            out.push((offset, payload));
        }
        Ok(out)
    }
    pub fn globals(&self) -> Vec<(usize, u8)> {
        let side = self.source.linking == LinkingMode::Side;
        let imported_globals = self.source.imported_globals.len();
        let own_globals = self.source.globals.len();
        let mut all: Vec<(u8, bool)> = self.source.globals.iter().map(|g| (g.ty, g.mutable)).collect();
        all.push((I64, true));
        all.push((I32, true));
        all.push((I32, true));
        all.into_iter()
            .enumerate()
            .filter_map(|(index, (ty, mutable))| {
                if mutable && index >= imported_globals && (!side || index < own_globals) {
                    Some((index, ty))
                } else {
                    None
                }
            })
            .collect()
    }

    pub fn number_of(&self, name: &str) -> i32 {
        let imported = self.source.imports.len() as i32;
        self.source
            .exports
            .iter()
            .find(|e| e.kind == 0 && e.name == name)
            .map_or(-1, |e| e.index as i32 - imported)
    }

    pub fn frames_of(&self, number: usize) -> Result<FunctionFrames, Rejected> {
        let returning = self.source.returns.values().any(|&v| v as usize == number);
        let plan = self.plan_of(number, PageKnowledge::Ordinary)?;
        let mut sites = BTreeMap::new();
        for s in &plan.walk.sites {
            sites.insert(s.number, site_frame(&self.source, &plan, s));
        }
        Ok(FunctionFrames {
            layout: plan.layout.clone(),
            weight: plan.weight,
            results: plan.ty.results.clone(),
            ty: type_name(&plan.ty),
            sites,
            returning,
        })
    }

    pub fn emit_bodies(
        &self,
        types: &mut Types,
        from: usize,
        to: usize,
        added: u32,
        mut add: impl FnMut(u32, ByteWriter),
    ) -> Result<EmittedBodies, Rejected> {
        let mut widest = 0.0f64;
        let mut widest_own = 0.0f64;
        let mut heaviest = 0u32;
        for i in from..to {
            let plan = self.plan_of(i, PageKnowledge::Ordinary)?;
            let mut names = self.names_of(types);
            let emitted = emit_function(&self.source, &plan, &mut names, false, self.exact_trap, added)?;
            let need_check = !plan.walk.sites.is_empty() && !resumes_within(&plan, &emitted);
            let weight = plan.weight;
            let layout_size = plan.layout.size as f64;
            drop(plan);
            if need_check {
                self.resume_module(&[i])?;
            }
            add(emitted.ty, emitted.code);
            if weight == 0 {
                widest_own = widest_own.max(layout_size);
            } else {
                widest = widest.max(layout_size / (weight as f64));
            }
            if weight <= WASM_MAX_CALL_DEPTH_U32 {
                heaviest = heaviest.max(weight);
            }
        }
        Ok(EmittedBodies { widest, widest_own, heaviest })
    }

    pub fn emit(
        &mut self,
        parts: Vec<PausingPart>,
        measure: Option<&dyn Fn(u32, f64) -> Whole>,
    ) -> Result<Vec<u8>, Rejected> {
        let mut types = Types::new(&self.source.types);
        let nothing = types.of(&[], &[]);
        let imported = self.source.imports.len() as u32;
        let asked = self.asked();
        let shift = imported + asked.len() as u32;
        let side = self.source.linking == LinkingMode::Side;
        let linking = self.source.linking;
        let own_globals = self.source.globals.len();
        let imported_globals = self.source.imported_globals.len();
        let [fuel, depth, grow, slice, frames_end, limit, deepest, base] = self.own_global_indices();
        let frames = 1u32;
        let absent = 2u32;
        let has_map = self.pages != PagesMode::None || linking == LinkingMode::Main;
        let share_mem = !side && self.import_memory;
        let signalled: Vec<&str> = if self.source.interrupt < 0 { vec![] } else { vec![PAUSE_SIGNAL] };

        let mut function_types: Vec<u32> = Vec::new();
        let mut code: Vec<Vec<u8>> = Vec::new();
        let mut widest = 0.0f64;
        let mut widest_own = 0.0f64;
        let mut heaviest = 0u32;

        for part in parts {
            join_part(&part, self.source.types.len() as u32, &mut types, &mut function_types, &mut code);
            widest = widest.max(part.widest);
            widest_own = widest_own.max(part.widest_own);
            heaviest = heaviest.max(part.heaviest);
        }
        let start_from = code.len();
        let total_bodies = self.source.bodies.len();
        let rest = self.emit_bodies(&mut types, start_from, total_bodies, u32::MAX, |ty, body| {
            function_types.push(ty);
            code.push(body.bytes);
        })?;
        widest = widest.max(rest.widest);
        widest_own = widest_own.max(rest.widest_own);
        heaviest = heaviest.max(rest.heaviest);

        let units = (WASM_MAX_CALL_DEPTH_U32.max(heaviest + PAUSE_ROOM + LEAF_DEPTH) + 2) as f64;
        let needed_f = ((widest + 2.0 * widest_own) * units / 65_536.0).ceil() + 1.0;
        let needed = (needed_f as u32).max(FRAME_PAGES);
        if needed > MOST_FRAME_PAGES {
            return rej("frame_size");
        }
        if let Some(m) = measure {
            self.whole = m(needed, widest);
        } else if needed != self.whole.frame_pages {
            return rej("not_prepared");
        }
        let max_depth = self.whole.max_depth;
        let frame_pages = self.whole.frame_pages;

        let mut add = |ty: u32, body: Vec<u8>| -> u32 {
            function_types.push(ty);
            code.push(body);
            shift + function_types.len() as u32 - 1
        };
        let fn_idx = |index: u32| -> u32 {
            if index < imported { index } else { index + asked.len() as u32 }
        };
        let outer = |params: u32, call: &dyn Fn(&mut ByteWriter)| -> Vec<u8> {
            let mut w = ByteWriter::new(64);
            w.u32(1).u32(1).op(I32).global(depth).set(params);
            call(&mut w);
            w.get(params).set_global(depth).global(fuel).i64(0).ops(&[0x53, 0x04, 0x40, 0x00, 0x0b, 0x0b]);
            w.bytes
        };

        // Stop function
        let stop_ty = types.of(&[I64], &[I64]);
        let mut stop_w = ByteWriter::new(48);
        stop_w
            .u32(0)
            .get(0)
            .set_global(fuel)
            .get(0)
            .i64(0)
            .ops(&[0x53, 0x04, 0x40, 0x00, 0x0b])
            .call(imported)
            .ops(&[0x04, I64])
            .i64(-1)
            .op(0x05)
            .global(fuel)
            .end()
            .end();
        let stop_fn = add(stop_ty, stop_w.bytes);

        let range_fn = if self.pages != PagesMode::None {
            let rty = types.of(&[I32, I32], &[]);
            add(rty, range_check(absent, imported + 1))
        } else {
            0
        };

        let mut wrappers: BTreeMap<u32, u32> = BTreeMap::new();
        let mut wrapped = |index: u32, types: &mut Types, add: &mut dyn FnMut(u32, Vec<u8>) -> u32| -> u32 {
            if let Some(&w) = wrappers.get(&index) {
                return w;
            }
            let ty_idx = self.source.functions[index as usize];
            let params = self.source.types[ty_idx as usize].params.len() as u32;
            let w = if index < imported && !self.is_guest(index) {
                index
            } else {
                let target = fn_idx(index);
                let body = outer(params, &|bw| {
                    for i in 0..=params {
                        bw.get(i);
                    }
                    bw.global(fuel).call(target).set_global(fuel);
                });
                let _ = types;
                add(ty_idx, body)
            };
            wrappers.insert(index, w);
            w
        };

        let mut in_table: BTreeMap<u32, u32> = BTreeMap::new();
        let mut tabled = |index: u32, types: &mut Types, add: &mut dyn FnMut(u32, Vec<u8>) -> u32| -> u32 {
            if index >= imported || self.is_guest(index) {
                return fn_idx(index);
            }
            if let Some(&w) = self.source.waits.get(&index) {
                return fn_idx(w);
            }
            if let Some(&w) = in_table.get(&index) {
                return w;
            }
            let sig = self.source.types[self.source.functions[index as usize] as usize].clone();
            let p_len = sig.params.len() as u32;
            let mut w = ByteWriter::new(48);
            w.u32(0)
                .get(p_len + 1)
                .set_global(fuel)
                .get(p_len + 1)
                .i64(0)
                .ops(&[0x53, 0x04, 0x40, 0x00, 0x0b])
                .get(p_len)
                .set_global(depth);
            for i in 0..p_len {
                w.get(i);
            }
            w.call(index).global(fuel).end();
            let dty = types.deep(&sig);
            let idx = add(dty, w.bytes);
            in_table.insert(index, idx);
            idx
        };

        let mut export_bytes: Vec<Vec<u8>> = Vec::new();
        for e in &self.source.exports {
            if !self.stays(e) {
                continue;
            }
            let mut w = ByteWriter::new(32);
            let idx = match e.kind {
                0 => wrapped(e.index, &mut types, &mut add),
                3 => self.global_at(e.index),
                _ => e.index,
            };
            w.name(&e.name).op(e.kind).u32(idx);
            export_bytes.push(w.bytes);
        }
        if side {
            for e in &self.source.exports {
                if e.kind == 0 {
                    let mut w = ByteWriter::new(32);
                    let idx = tabled(e.index, &mut types, &mut add);
                    w.name(&pause_deep(&e.name)).op(0).u32(idx);
                    export_bytes.push(w.bytes);
                }
            }
        }
        let exported_functions: Vec<u32> = self
            .in_exported
            .iter()
            .map(|&idx| tabled(idx, &mut types, &mut add))
            .collect();
        let element_lists: Vec<(Vec<u8>, Vec<Option<u32>>)> = self
            .source
            .elements
            .iter()
            .map(|e| {
                (
                    e.offset.clone(),
                    e.functions.iter().map(|f| f.map(|idx| tabled(idx, &mut types, &mut add))).collect(),
                )
            })
            .collect();

        let mut bits: Vec<(String, u32)> = Vec::new();
        for (i, g) in self.source.globals.iter().enumerate() {
            if !g.mutable || !matches!(g.ty, F32 | F64 | V128) {
                continue;
            }
            let (get_name, set_name) = pause_global_bits(i);
            let gi = self.global_at(i as u32);
            if g.ty == V128 {
                let ty = types.of(&[I32], &[]);
                let mut wg = ByteWriter::new(24);
                wg.u32(0).get(0).global(gi).ops(&[0xfd, 0x0b]).u32(0x40).u32(frames).u32(0).end();
                bits.push((get_name, add(ty, wg.bytes)));
                let mut ws = ByteWriter::new(24);
                ws.u32(0).get(0).ops(&[0xfd, 0x00]).u32(0x40).u32(frames).u32(0).set_global(gi).end();
                bits.push((set_name, add(ty, ws.bytes)));
            } else {
                let int_t = if g.ty == F32 { I32 } else { I64 };
                let gty = types.of(&[], &[int_t]);
                let mut wg = ByteWriter::new(16);
                wg.u32(0).global(gi).op(if g.ty == F32 { 0xbc } else { 0xbd }).end();
                bits.push((get_name, add(gty, wg.bytes)));
                let sty = types.of(&[int_t], &[]);
                let mut ws = ByteWriter::new(16);
                ws.u32(0).get(0).op(if g.ty == F32 { 0xbe } else { 0xbf }).set_global(gi).end();
                bits.push((set_name, add(sty, ws.bytes)));
            }
        }

        let first_part = (imported as usize) / CALLEES_AT_ONCE;
        let all_fns = imported as usize + self.source.bodies.len();
        let part_count = all_fns.div_ceil(CALLEES_AT_ONCE).saturating_sub(first_part);
        let parts_of_all: Vec<(usize, usize)> = (0..part_count)
            .map(|i| {
                let from = (imported as usize).max((first_part + i) * CALLEES_AT_ONCE);
                let count = all_fns.min((first_part + i + 1) * CALLEES_AT_ONCE) - from;
                (from, count)
            })
            .collect();

        let guest_tables = u32::from(self.source.table.is_some());
        let resume_table = guest_tables + u32::from(!side);
        let callee_table = guest_tables + u32::from(side);
        let exported_table = guest_tables + 2;

        let mut load = ByteWriter::new(64 + parts_of_all.len() * 16);
        load.u32(0);
        for _ in &parts_of_all {
            load.ops(&[0x02, 0x40]);
        }
        load.get(0).i32(first_part as i32).ops(&[0x6b, 0x0e]).u32(parts_of_all.len() as u32);
        for i in 0..=parts_of_all.len() {
            load.u32(i as u32);
        }
        for (i, &(from, n)) in parts_of_all.iter().enumerate() {
            load.end()
                .i32((from % CALLEES_AT_ONCE) as i32)
                .i32(0)
                .i32(n as i32)
                .op(0xfc)
                .u32(12)
                .u32((self.source.elements.len() + i) as u32)
                .u32(callee_table)
                .op(0x0f);
        }
        load.end();
        let load_part_ty = types.of(&[I32], &[]);
        let load_part = add(load_part_ty, load.bytes);

        let mut ways: Vec<(String, u32)> = Vec::new();
        let mut seen_ways: BTreeSet<String> = BTreeSet::new();
        if !side {
            // Preserve export order as in JS Map iteration over `entries`
            for e in &self.source.exports {
                if e.kind == 0
                    && self.stays(e)
                    && !(linking == LinkingMode::Main && self.source.interrupt >= 0 && e.name == RAISE)
                {
                    let results = self.source.types[self.source.functions[e.index as usize] as usize].results.clone();
                    let name = pause_resume(&results);
                    if seen_ways.insert(name.clone()) {
                        let wty = types.of(&[], &results);
                        let rty = types.of(&[I32], &results);
                        let body = outer(0, &|bw| {
                            bw.get(0)
                                .global(frames_end)
                                .i32(4)
                                .ops(&[0x6b, 0x28])
                                .u32(0x40)
                                .u32(frames)
                                .u32(0)
                                .op(0x11)
                                .u32(rty)
                                .u32(resume_table);
                        });
                        ways.push((name, add(wty, body)));
                    }
                }
            }
        }
        let mut return_nums: Vec<u32> = self.source.returns.values().copied().collect();
        return_nums.sort_unstable();
        for number in return_nums {
            let plan = self.plan_of(number as usize, PageKnowledge::Ordinary)?;
            let results = plan.ty.results.clone();
            let layout = plan.layout.clone();
            let first_site = plan.walk.sites[0].number;
            drop(plan);
            let n = results.len() as u32;
            let rty = types.of(&[I32], &results);
            let mut w = ByteWriter::new(128);
            w.u32(n + 1);
            for &t in &results {
                w.u32(1).op(t);
            }
            w.u32(1)
                .op(I32)
                .global(depth)
                .tee(n)
                .global(frames_end)
                .i32(4)
                .ops(&[0x6b, 0x28])
                .u32(0x40)
                .u32(frames)
                .u32(0)
                .op(0x11)
                .u32(rty)
                .u32(resume_table);
            for i in (0..n).rev() {
                w.set(i);
            }
            w.get(n).set_global(depth).global(fuel).i64(0).ops(&[0x53, 0x04, 0x40, 0x00, 0x0b]);
            for v in &layout.values {
                w.i32(PAUSE_FRAMES_BASE as i32).get(v.local as u32);
                let at = v.at;
                emit_store(&mut w, v.ty, |bw| {
                    bw.u32(0x40).u32(frames).u32(at);
                });
            }
            w.i32(PAUSE_FRAMES_BASE as i32)
                .i32(first_site as i32)
                .op(0x36)
                .u32(0x40)
                .u32(frames)
                .u32(layout.size - 8);
            w.i32(PAUSE_FRAMES_BASE as i32).i32(number as i32);
            if side {
                w.global(base).op(0x6a);
            }
            w.op(0x36)
                .u32(0x40)
                .u32(frames)
                .u32(layout.size - 4)
                .i32((PAUSE_FRAMES_BASE + layout.size) as i32)
                .set_global(frames_end)
                .end();
            ways.push((pause_return(&results), add(nothing, w.bytes)));
        }

        let mut out = ByteWriter::new(self.size * 2 + 256);

        // Section 2: Imports
        let mut import_items: Vec<Vec<u8>> = Vec::new();
        for imp in &self.source.imports {
            let mut w = ByteWriter::new(32);
            let tidx = if imp.guest {
                types.deep(&self.source.types[imp.ty as usize])
            } else {
                imp.ty
            };
            w.name(&imp.module).name(&imp.name).op(0).u32(tidx);
            import_items.push(w.bytes);
        }
        for &name in &asked {
            let mut w = ByteWriter::new(32);
            let tidx = if name == "poll" || name == "signal" {
                types.of(&[], &[I32])
            } else if name == "miss" {
                types.of(&[I32], &[])
            } else {
                types.of(&[I32, I32], &[])
            };
            w.name(PAUSE_MODULE).name(name).op(0).u32(tidx);
            import_items.push(w.bytes);
        }
        if share_mem {
            let mut w = ByteWriter::new(32);
            w.name(PAUSE_MODULE)
                .name(PAUSE_MEMORY)
                .op(2)
                .op(1)
                .u32(self.source.memory.0)
                .u32(self.source.memory.1);
            import_items.push(w.bytes);
        }
        if side {
            if let Some((min, _)) = self.source.table {
                let mut w = ByteWriter::new(32);
                w.name("env").name("__indirect_function_table").ops(&[1, 0x70, 0]).u32(min);
                import_items.push(w.bytes);
            }
            {
                let mut w = ByteWriter::new(32);
                w.name(PAUSE_MODULE).name(PAUSE_RESUMED).ops(&[1, 0x70, 0]).u32(0);
                import_items.push(w.bytes);
            }
            {
                let mut w = ByteWriter::new(32);
                w.name("env").name("memory").ops(&[2, 0]).u32(self.source.memory.0);
                import_items.push(w.bytes);
            }
            {
                let mut w = ByteWriter::new(32);
                w.name(PAUSE_MODULE).name(PAUSE_FRAMES).ops(&[2, 0]).u32(0);
                import_items.push(w.bytes);
            }
            if self.pages != PagesMode::None {
                let mut w = ByteWriter::new(32);
                w.name(PAUSE_MODULE).name(PAUSE_ABSENT).ops(&[2, 1]).u32(MAP_PAGES).u32(MAP_PAGES);
                import_items.push(w.bytes);
            }
            for (i, (m, n)) in self.source.imported_globals.iter().enumerate() {
                let g = &self.source.globals[i];
                let mut w = ByteWriter::new(32);
                w.name(m).name(n).ops(&[3, g.ty, u8::from(g.mutable)]);
                import_items.push(w.bytes);
            }
            for (name, ty, muta) in [
                (WASM_FUEL_GLOBAL_EXPORT, I64, 1u8),
                (WASM_DEPTH_GLOBAL_EXPORT, I32, 1),
                (WASM_GROW_REFUSED_GLOBAL_EXPORT, I32, 1),
                (PAUSE_SLICE, I64, 1),
                (PAUSE_FRAMES_END, I32, 1),
                (PAUSE_LIMIT, I32, 1),
                (PAUSE_DEEPEST, I32, 0),
                (PAUSE_BASE, I32, 0),
            ] {
                let mut w = ByteWriter::new(32);
                w.name(PAUSE_MODULE).name(name).ops(&[3, ty, muta]);
                import_items.push(w.bytes);
            }
            {
                let mut w = ByteWriter::new(32);
                w.name(PAUSE_MODULE).name(PAUSE_TAG).ops(&[4, 0]).u32(nothing);
                import_items.push(w.bytes);
            }
        }
        emit_vec(&mut out, 2, &import_items);

        // Section 3: Functions
        let fn_items: Vec<Vec<u8>> = function_types
            .iter()
            .map(|&t| {
                let mut w = ByteWriter::new(5);
                w.u32(t);
                w.bytes
            })
            .collect();
        emit_vec(&mut out, 3, &fn_items);

        // Section 4: Tables
        let mut tbl_items: Vec<Vec<u8>> = Vec::new();
        if !side {
            if let Some((min, max)) = self.source.table {
                let mut w = ByteWriter::new(12);
                w.ops(&[0x70, u8::from(max.is_some())]).u32(min);
                if let Some(mx) = max {
                    w.u32(mx);
                }
                tbl_items.push(w.bytes);
            }
        }
        {
            let mut w = ByteWriter::new(12);
            w.ops(&[0x70, 1]).u32(CALLEES_AT_ONCE as u32).u32(CALLEES_AT_ONCE as u32);
            tbl_items.push(w.bytes);
        }
        if !side {
            let mut w = ByteWriter::new(12);
            w.ops(&[0x70, u8::from(linking == LinkingMode::None)]).u32(0);
            if linking == LinkingMode::None {
                w.u32(self.source.bodies.len() as u32);
            }
            tbl_items.push(w.bytes);
        }
        if linking == LinkingMode::Main {
            let mut w = ByteWriter::new(12);
            w.ops(&[0x70, 1])
                .u32(exported_functions.len() as u32)
                .u32(exported_functions.len() as u32);
            tbl_items.push(w.bytes);
        }
        emit_vec(&mut out, 4, &tbl_items);

        // Section 5: Memories
        if !side {
            let mut mem_items: Vec<Vec<u8>> = Vec::new();
            if !share_mem {
                let mut w = ByteWriter::new(12);
                w.op(1).u32(self.source.memory.0).u32(self.source.memory.1);
                mem_items.push(w.bytes);
            }
            {
                let mut w = ByteWriter::new(12);
                let mx = if linking == LinkingMode::None { frame_pages } else { MOST_FRAME_PAGES };
                w.op(1).u32(frame_pages).u32(mx);
                mem_items.push(w.bytes);
            }
            if has_map {
                let mut w = ByteWriter::new(12);
                w.op(1).u32(MAP_PAGES).u32(MAP_PAGES);
                mem_items.push(w.bytes);
            }
            emit_vec(&mut out, 5, &mem_items);
        }

        // Section 13: Tag
        if !side {
            let mut w = ByteWriter::new(8);
            w.op(0).u32(nothing);
            emit_vec(&mut out, 13, &[w.bytes]);
        }

        // Section 6: Globals
        let mut glob_items: Vec<Vec<u8>> = Vec::new();
        for g in &self.source.globals[imported_globals..] {
            let mut w = ByteWriter::new(16);
            w.ops(&[g.ty, u8::from(g.mutable)]).ops(&g.init);
            glob_items.push(w.bytes);
        }
        if !side {
            let mk_i64 = |v: i64| {
                let mut w = ByteWriter::new(12);
                w.ops(&[I64, 1]).i64(v).end();
                w.bytes
            };
            let mk_i32 = |v: i32, m: u8| {
                let mut w = ByteWriter::new(12);
                w.ops(&[I32, m]).i32(v).end();
                w.bytes
            };
            glob_items.push(mk_i64(0));
            glob_items.push(mk_i32(0, 1));
            glob_items.push(mk_i32(0, 1));
            glob_items.push(mk_i64(-1));
            glob_items.push(mk_i32(PAUSE_FRAMES_BASE as i32, 1));
            glob_items.push(mk_i32(PAUSE_STACK_DEPTH as i32, 1));
            glob_items.push(mk_i32(max_depth as i32, 0));
        }
        emit_vec(&mut out, 6, &glob_items);

        // Section 7: Exports
        let share = |name: &str, kind: u8, index: u32| -> Vec<u8> {
            let mut w = ByteWriter::new(name.len() + 12);
            w.name(name).op(kind).u32(index);
            w.bytes
        };
        let mut exp_items = export_bytes;
        exp_items.push(share(WASM_FUEL_GLOBAL_EXPORT, 3, fuel));
        exp_items.push(share(WASM_DEPTH_GLOBAL_EXPORT, 3, depth));
        exp_items.push(share(WASM_GROW_REFUSED_GLOBAL_EXPORT, 3, grow));
        for i in 0..(own_globals + 3) {
            if i < own_globals && constant_of(&self.source, i).is_some() {
                continue;
            }
            let shared_g = if i < own_globals {
                self.global_at(i as u32)
            } else {
                fuel + (i - own_globals) as u32
            };
            exp_items.push(share(&pause_global(i), 3, shared_g));
        }
        for (name, idx) in &bits {
            exp_items.push(share(name, 0, *idx));
        }
        exp_items.push(share(PAUSE_SLICE, 3, slice));
        exp_items.push(share(PAUSE_FRAMES_END, 3, frames_end));
        exp_items.push(share(PAUSE_LIMIT, 3, limit));
        if linking != LinkingMode::None {
            exp_items.push(share(PAUSE_DEEPEST, 3, deepest));
        }
        if side {
            exp_items.push(share(PAUSE_BASE, 3, base));
        }
        exp_items.push(share(PAUSE_MEMORY, 2, 0));
        exp_items.push(share(PAUSE_FRAMES, 2, frames));
        if has_map {
            exp_items.push(share(PAUSE_ABSENT, 2, absent));
        }
        if self.pages != PagesMode::None {
            exp_items.push(share(PAUSE_MISS, 0, imported + 1));
            exp_items.push(share(PAUSE_STALE, 0, imported + 2));
            exp_items.push(share(PAUSE_RANGE, 0, range_fn));
        }
        if self.source.table.is_some() {
            exp_items.push(share(PAUSE_TABLE, 1, 0));
        }
        exp_items.push(share(PAUSE_CALLEES, 1, callee_table));
        exp_items.push(share(PAUSE_PART, 0, load_part));
        exp_items.push(share(PAUSE_RESUMED, 1, resume_table));
        if linking == LinkingMode::Main {
            exp_items.push(share(PAUSE_EXPORTED, 1, exported_table));
        }
        for (name, idx) in &ways {
            exp_items.push(share(name, 0, *idx));
        }
        exp_items.push(share(PAUSE_STOP, 0, stop_fn));
        exp_items.push(share(PAUSE_TAG, 4, 0));
        for name in &signalled {
            let sig_idx = imported + asked.iter().position(|&x| x == "signal").unwrap() as u32;
            exp_items.push(share(name, 0, sig_idx));
        }
        emit_vec(&mut out, 7, &exp_items);

        // Section 9: Elements
        let mut elem_items: Vec<Vec<u8>> = Vec::new();
        for (offset, fns) in &element_lists {
            let mut w = ByteWriter::new(offset.len() + fns.len() * 6 + 8);
            if fns.iter().any(Option::is_none) {
                w.u32(4).ops(offset).u32(fns.len() as u32);
                for f in fns {
                    match f {
                        None => w.ops(&[0xd0, 0x70]).end(),
                        Some(idx) => w.op(0xd2).u32(*idx).end(),
                    };
                }
            } else {
                w.u32(0).ops(offset).u32(fns.len() as u32);
                for f in fns {
                    w.u32(f.unwrap());
                }
            }
            elem_items.push(w.bytes);
        }
        for &(from, n) in &parts_of_all {
            let mut w = ByteWriter::new(n * 5 + 8);
            w.u32(1).op(0).u32(n as u32);
            for i in 0..n {
                w.u32(fn_idx((from + i) as u32));
            }
            elem_items.push(w.bytes);
        }
        if !exported_functions.is_empty() {
            let mut w = ByteWriter::new(exported_functions.len() * 5 + 16);
            w.u32(2)
                .u32(exported_table)
                .i32(0)
                .end()
                .op(0)
                .u32(exported_functions.len() as u32);
            for &f in &exported_functions {
                w.u32(f);
            }
            elem_items.push(w.bytes);
        }
        emit_vec(&mut out, 9, &elem_items);

        // Section 12: DataCount
        let data_owned = if share_mem {
            passive_data(&self.source)?
        } else {
            self.source.data.clone()
        };
        if let Some(ref d) = data_owned {
            if self.source.passive {
                let mut r = Reader::new(d);
                let cnt = r.u32()?;
                let mut dc = ByteWriter::new(5);
                dc.u32(cnt);
                emit_section(&mut out, 12, &dc.bytes);
            }
        }

        // Section 10: Code
        // Written where it goes, one function after another: each is let go of once it is there
        if !code.is_empty() {
            let leb = |n: usize| (usize::BITS - (n | 1).leading_zeros()).div_ceil(7) as usize;
            let size = leb(code.len()) + code.iter().map(|c| leb(c.len()) + c.len()).sum::<usize>();
            out.bytes.reserve_exact(1 + leb(size) + size + data_owned.as_ref().map_or(0, |d| d.len() + 6));
            out.op(10).u32(size as u32).u32(code.len() as u32);
            for c in code {
                out.u32(c.len() as u32).ops(&c);
            }
        }

        // Section 11: Data
        if let Some(d) = data_owned {
            emit_section(&mut out, 11, &d);
        }

        let program = with_types(&types, &out.bytes);
        assert_wasm_compilable(&program)?;
        Ok(program)
    }

    pub fn resume_module(&self, wanted: &[usize]) -> Result<PausingResume, Rejected> {
        let mut uniq: Vec<usize> = wanted.iter().copied().collect::<BTreeSet<_>>().into_iter().collect();
        uniq.sort_unstable();
        let imported = self.source.imports.len() as u32;
        let side = self.source.linking == LinkingMode::Side;
        let linking = self.source.linking;
        let own_globals = self.source.globals.len();
        let frames = 1u32;
        let absent = 2u32;
        let frame_pages = self.whole.frame_pages;

        let mut kept_nums: Vec<usize> = Vec::new();
        let mut called_set: BTreeSet<u32> = BTreeSet::new();
        let mut used_globals: BTreeSet<u32> = BTreeSet::new();
        for &n in &uniq {
            let plan = self.plan_of(n, PageKnowledge::Resumed)?;
            if plan.walk.sites.is_empty() {
                continue;
            }
            let is_syn = plan.is_own_helper;
            for i in 0..plan.walk.count {
                if matches!(plan.walk.ops[i], 0x23 | 0x24) {
                    let g = plan.walk.immediate[i] as u32;
                    if constant_of(&self.source, g as usize).is_none() {
                        used_globals.insert(g);
                    }
                }
            }
            drop(plan);
            for c in self.calls_of(n, is_syn)? {
                called_set.insert(c);
            }
            kept_nums.push(n);
        }

        let called: Vec<u32> = called_set.into_iter().collect();
        let hosts: Vec<u32> = called.iter().copied().filter(|&c| c < imported).collect();
        let callees: Vec<u32> = called.iter().copied().filter(|&c| c >= imported).collect();
        let mut ours: Vec<&str> = vec![PAUSE_STOP];
        if self.pages != PagesMode::None {
            ours.push(PAUSE_MISS);
            ours.push(PAUSE_STALE);
            ours.push(PAUSE_RANGE);
        }
        if self.source.interrupt >= 0 {
            ours.push(PAUSE_SIGNAL);
        }
        let first = (called.len() + ours.len()) as u32;
        let stop = hosts.len() as u32;
        let places: BTreeMap<u32, u32> = called
            .iter()
            .enumerate()
            .map(|(i, &c)| (c, if (i as u32) < stop { i as u32 } else { (i + ours.len()) as u32 }))
            .collect();
        let kept_globals: Vec<u32> = used_globals.into_iter().collect();
        let mut g_map: BTreeMap<usize, u32> = BTreeMap::new();
        for (i, &g) in kept_globals.iter().enumerate() {
            g_map.insert(g as usize, i as u32);
        }
        let n_g = kept_globals.len() as u32;
        let mut types = Types::new(&self.source.types);
        let nothing = types.of(&[], &[]);
        let resume_table = u32::from(self.source.table.is_some());
        let signal_pos = ours.iter().position(|&x| x == PAUSE_SIGNAL).map_or(0, |p| stop + p as u32);

        let mut function_types = Vec::with_capacity(kept_nums.len());
        let mut code_items = Vec::with_capacity(kept_nums.len());
        for &num in &kept_nums {
            let plan = self.plan_of(num, PageKnowledge::Resumed)?;
            let mut names = Names {
                types: &mut types,
                functions: Functions::Called(&places),
                global_shift_from: None,
                global_map: Some(g_map.clone()),
                stop,
                tag: 0,
                fuel: n_g,
                depth: n_g + 1,
                grow: n_g + 2,
                slice: n_g + 3,
                frames_end: n_g + 4,
                max_pages: self.source.memory.1,
                frames,
                resume_table,
                miss: stop + 1,
                stale: stop + 2,
                range: stop + 3,
                absent,
                signal: signal_pos,
                limit: 0,
                deepest: 0,
                base: if side { (n_g + 5) as i32 } else { -1 },
            };
            let emitted = emit_function(&self.source, &plan, &mut names, true, self.exact_trap, u32::MAX)?;
            function_types.push(emitted.ty);
            let mut w = ByteWriter::new(emitted.code.bytes.len() + 5);
            w.u32(emitted.code.bytes.len() as u32).ops(&emitted.code.bytes);
            code_items.push(w.bytes);
        }

        let mut all_globals: Vec<(u8, bool)> = self.source.globals.iter().map(|g| (g.ty, g.mutable)).collect();
        all_globals.push((I64, true));
        all_globals.push((I32, true));
        all_globals.push((I32, true));

        let mut out = ByteWriter::new(256);
        let mut imp_items: Vec<Vec<u8>> = Vec::new();
        for &h in &hosts {
            let imp = &self.source.imports[h as usize];
            let tidx = if imp.guest {
                types.deep(&self.source.types[imp.ty as usize])
            } else {
                imp.ty
            };
            let mut w = ByteWriter::new(32);
            w.name(&imp.module).name(&imp.name).op(0).u32(tidx);
            imp_items.push(w.bytes);
        }
        for &name in &ours {
            let tidx = if name == PAUSE_STOP {
                types.of(&[I64], &[I64])
            } else if name == PAUSE_SIGNAL {
                types.of(&[], &[I32])
            } else if name == PAUSE_MISS {
                types.of(&[I32], &[])
            } else {
                types.of(&[I32, I32], &[])
            };
            let mut w = ByteWriter::new(32);
            w.name(PAUSE_MODULE).name(name).op(0).u32(tidx);
            imp_items.push(w.bytes);
        }
        for &c in &callees {
            let tidx = types.deep(&self.source.types[self.source.functions[c as usize] as usize]);
            let mut w = ByteWriter::new(32);
            w.name(PAUSE_FUNCTIONS).name(&c.to_string()).op(0).u32(tidx);
            imp_items.push(w.bytes);
        }
        if let Some((min, max)) = self.source.table {
            let mut w = ByteWriter::new(32);
            w.name(PAUSE_MODULE)
                .name(PAUSE_TABLE)
                .ops(&[1, 0x70, u8::from(max.is_some())])
                .u32(min);
            if let Some(mx) = max {
                w.u32(mx);
            }
            imp_items.push(w.bytes);
        }
        {
            let mut w = ByteWriter::new(32);
            w.name(PAUSE_MODULE)
                .name(PAUSE_RESUMED)
                .ops(&[1, 0x70, u8::from(linking == LinkingMode::None)])
                .u32(0);
            if linking == LinkingMode::None {
                w.u32(self.source.bodies.len() as u32);
            }
            imp_items.push(w.bytes);
        }
        {
            let mut w = ByteWriter::new(32);
            w.name(PAUSE_MODULE)
                .name(PAUSE_MEMORY)
                .ops(&[2, u8::from(!side)])
                .u32(self.source.memory.0);
            if !side {
                w.u32(self.source.memory.1);
            }
            imp_items.push(w.bytes);
        }
        {
            let mut w = ByteWriter::new(32);
            let min = if side { 0 } else { frame_pages };
            let max = if linking == LinkingMode::None { frame_pages } else { MOST_FRAME_PAGES };
            w.name(PAUSE_MODULE).name(PAUSE_FRAMES).ops(&[2, 1]).u32(min).u32(max);
            imp_items.push(w.bytes);
        }
        if self.pages != PagesMode::None {
            let mut w = ByteWriter::new(32);
            w.name(PAUSE_MODULE).name(PAUSE_ABSENT).ops(&[2, 1]).u32(MAP_PAGES).u32(MAP_PAGES);
            imp_items.push(w.bytes);
        }
        for &gi in kept_globals.iter().chain(&[own_globals as u32, own_globals as u32 + 1, own_globals as u32 + 2]) {
            let (ty, muta) = all_globals[gi as usize];
            let mut w = ByteWriter::new(32);
            w.name(PAUSE_MODULE).name(&pause_global(gi as usize)).ops(&[3, ty, u8::from(muta)]);
            imp_items.push(w.bytes);
        }
        {
            let mut w = ByteWriter::new(32);
            w.name(PAUSE_MODULE).name(PAUSE_SLICE).ops(&[3, I64, 1]);
            imp_items.push(w.bytes);
        }
        {
            let mut w = ByteWriter::new(32);
            w.name(PAUSE_MODULE).name(PAUSE_FRAMES_END).ops(&[3, I32, 1]);
            imp_items.push(w.bytes);
        }
        if side {
            let mut w = ByteWriter::new(32);
            w.name(PAUSE_MODULE).name(PAUSE_BASE).ops(&[3, I32, 0]);
            imp_items.push(w.bytes);
        }
        {
            let mut w = ByteWriter::new(32);
            w.name(PAUSE_MODULE).name(PAUSE_TAG).ops(&[4, 0]).u32(nothing);
            imp_items.push(w.bytes);
        }
        emit_vec(&mut out, 2, &imp_items);

        let fn_items: Vec<Vec<u8>> = function_types
            .iter()
            .map(|&t| {
                let mut w = ByteWriter::new(5);
                w.u32(t);
                w.bytes
            })
            .collect();
        emit_vec(&mut out, 3, &fn_items);

        if side {
            let exp_items: Vec<Vec<u8>> = kept_nums
                .iter()
                .enumerate()
                .map(|(i, &num)| {
                    let mut w = ByteWriter::new(16);
                    w.name(&num.to_string()).op(0).u32(first + i as u32);
                    w.bytes
                })
                .collect();
            emit_vec(&mut out, 7, &exp_items);
        } else {
            let elem_items: Vec<Vec<u8>> = kept_nums
                .iter()
                .enumerate()
                .map(|(i, &num)| {
                    let mut w = ByteWriter::new(16);
                    w.u32(2)
                        .u32(resume_table)
                        .i32(num as i32)
                        .end()
                        .op(0)
                        .u32(1)
                        .u32(first + i as u32);
                    w.bytes
                })
                .collect();
            emit_vec(&mut out, 9, &elem_items);
        }
        emit_vec(&mut out, 10, &code_items);
        let bytes = with_types(&types, &out.bytes);
        assert_wasm_compilable(&bytes)?;
        Ok(PausingResume {
            bytes,
            callees,
            exported: if side { kept_nums.iter().map(|&x| x as u32).collect() } else { Vec::new() },
        })
    }
}

pub fn join_part(
    part: &PausingPart,
    first: u32,
    types: &mut Types,
    function_types: &mut Vec<u32>,
    code: &mut Vec<Vec<u8>>,
) {
    let numbers: Vec<u32> = part.types.iter().map(|t| types.of(&t.params, &t.results)).collect();
    let number_of = |n: u32| -> u32 {
        if n < first { n } else { numbers[(n - first) as usize] }
    };
    for &t in &part.function_types {
        function_types.push(number_of(t));
    }
    let same = numbers.iter().enumerate().all(|(i, &n)| n == first + i as u32);
    let mut at = 0usize;
    let mut next = 0usize;
    for &length in &part.lengths {
        let len = length as usize;
        let end = at + len;
        if same || next >= part.marks.len() || part.marks[next] >= (2 * end) as u64 {
            code.push(part.code[at..end].to_vec());
            at = end;
            continue;
        }
        let mut w = ByteWriter::new(len + 64);
        while next < part.marks.len() && part.marks[next] < (2 * end) as u64 {
            let place = (part.marks[next] / 2) as usize;
            let signed = (part.marks[next] & 1) == 1;
            let target_ty = number_of(part.marks[next + 1] as u32);
            w.ops(&part.code[at..place]).ty(target_ty, signed);
            at = place;
            while part.code[at] > 0x7f {
                at += 1;
            }
            at += 1;
            next += 2;
        }
        w.ops(&part.code[at..end]);
        code.push(w.bytes);
        at = end;
    }
}

pub struct CompiledPausing {
    pub bytes: Vec<u8>,
    pub source: Vec<u8>,
    pub code: PausingCode,
}

pub fn compile_pausing_with_parts(
    bytes: &[u8],
    options: &PausingOptions,
    parts: Vec<PausingPart>,
    prepared: Option<Vec<u32>>,
) -> Result<CompiledPausing, Rejected> {
    let meter_opts = MeterOptions {
        allow_wasi_imports: options.allow_wasi_imports,
        allow_proc_imports: options.allow_proc_imports,
        allow_http_wait: options.allow_http_wait,
        memory_max_bytes: Some(options.memory_max_bytes),
        linking: options.linking,
        validate_only: true,
        ..Default::default()
    };
    // Who has the heights has them from `prepare_pausing_works` of these bytes and options, which checked the module
    if prepared.is_none() {
        meter_options(bytes, &meter_opts)?;
    }
    let pages = (options.memory_max_bytes / 65_536) as u32;
    let src = read_source(bytes, pages, options.linking, options.forks)?;
    let heights = match prepared {
        Some(heights) if heights.len() == src.defined => heights,
        Some(_) => return rej("prepared_of_another_module"),
        None => find_heights(&src)?,
    };
    let deepest = options.max_depth.unwrap_or(WASM_MAX_CALL_DEPTH_U32);
    if deepest < WASM_MAX_CALL_DEPTH_U32 || deepest >= (1 << 30) {
        return rej("max_depth");
    }
    let init_whole = Whole {
        linking: options.linking,
        forks: options.forks,
        heights: heights.clone(),
        pages,
        max_depth: deepest,
        frame_pages: 0,
    };
    let mut code = PausingCode::new(src, init_whole, options.pages, bytes.len(), options.exact_trap, false)?;
    let stack_bytes = options.stack_bytes;
    let linking = options.linking;
    let forks = options.forks;
    let made = code.emit(parts, Some(&|frame_pages, widest| {
        let max_depth = match stack_bytes {
            None => deepest,
            Some(sb) => {
                let d = ((sb as f64) / widest.max(8.0)).floor() as u32;
                d.max(WASM_MAX_CALL_DEPTH_U32).min(1 << 20)
            }
        };
        Whole { linking, forks, heights: heights.clone(), pages, max_depth, frame_pages }
    }))?;
    let source_out = write_whole(bytes, &code.whole);
    Ok(CompiledPausing { bytes: made, source: source_out, code })
}

pub fn compile_pausing(bytes: &[u8], options: &PausingOptions) -> Result<CompiledPausing, Rejected> {
    compile_pausing_with_parts(bytes, options, Vec::new(), None)
}

pub fn emit_pausing_part(
    outline: &[u8],
    linking: LinkingMode,
    forks: bool,
    pages: u32,
    checks: PagesMode,
    exact_trap: bool,
    heights: &[u32],
    from: usize,
    lengths: &[u32],
    bodies_concat: &[u8],
) -> Result<PausingPart, Rejected> {
    let mut src = read_source(outline, pages, linking, forks)?;
    let mut at = 0usize;
    for (i, &len) in lengths.iter().enumerate() {
        let l = len as usize;
        src.bodies[from + i] = bodies_concat[at..at + l].to_vec();
        at += l;
    }
    let whole = Whole {
        linking,
        forks,
        heights: heights.to_vec(),
        pages,
        max_depth: WASM_MAX_CALL_DEPTH_U32,
        frame_pages: FRAME_PAGES,
    };
    let code = PausingCode::new(src, whole, checks, 0, exact_trap, false)?;
    let mut types = Types::new(&code.source.types);
    let first = code.source.types.len() as u32;
    types.of(&[], &[]);
    let mut function_types = Vec::with_capacity(lengths.len());
    let mut sizes = Vec::with_capacity(lengths.len());
    let mut out = ByteWriter::new(bodies_concat.len() * 3 + 64);
    let mut marks = Vec::new();
    let emitted = code.emit_bodies(&mut types, from, from + lengths.len(), first, |ty, body| {
        for k in (0..body.marks.len()).step_by(2) {
            marks.push(body.marks[k] + (2 * out.bytes.len()) as u64);
            marks.push(body.marks[k + 1]);
        }
        function_types.push(ty);
        sizes.push(body.bytes.len() as u32);
        out.ops(&body.bytes);
    })?;
    Ok(PausingPart {
        widest: emitted.widest,
        widest_own: emitted.widest_own,
        heaviest: emitted.heaviest,
        types: types.list[first as usize..].to_vec(),
        function_types,
        lengths: sizes,
        code: out.bytes,
        marks,
    })
}

pub const ELSEWHERE_BYTES: usize = 1 << 20;
const PART_BYTES: usize = 1 << 20;

pub struct PreparedWorks {
    pub heights: Vec<u32>,
    pub outline: Vec<u8>,
    pub works: Vec<(usize, Vec<u32>, Vec<u8>)>,
}

/// Validates `bytes` and, if its defined code bodies total at least `ELSEWHERE_BYTES`,
/// splits them into `PART_BYTES` work items for parallel worker emission (`emit_pausing_part`).
pub fn prepare_pausing_works(bytes: &[u8], options: &PausingOptions) -> Result<Option<PreparedWorks>, Rejected> {
    let meter_opts = MeterOptions {
        allow_wasi_imports: options.allow_wasi_imports,
        allow_proc_imports: options.allow_proc_imports,
        allow_http_wait: options.allow_http_wait,
        memory_max_bytes: Some(options.memory_max_bytes),
        linking: options.linking,
        validate_only: true,
        ..Default::default()
    };
    meter_options(bytes, &meter_opts)?;
    let pages = (options.memory_max_bytes / 65_536) as u32;
    let src = read_source(bytes, pages, options.linking, options.forks)?;
    let heights = find_heights(&src)?;
    let deepest = options.max_depth.unwrap_or(WASM_MAX_CALL_DEPTH_U32);
    if deepest < WASM_MAX_CALL_DEPTH_U32 || deepest >= (1 << 30) {
        return rej("max_depth");
    }
    let defined = &src.bodies[..src.defined];
    let total_code: usize = defined.iter().map(Vec::len).sum();
    if total_code < ELSEWHERE_BYTES {
        return Ok(None);
    }
    let mut outline = ByteWriter::new(bytes.len().min(65_536));
    outline.ops(&bytes[..8]);
    let mut top = Reader::new(bytes);
    top.pos = 8;
    while !top.done() {
        let id = top.byte()?;
        let size = top.u32()? as usize;
        if id == 10 {
            let mut empty = ByteWriter::new(defined.len() * 3 + 8);
            empty.u32(defined.len() as u32);
            for _ in 0..defined.len() {
                empty.ops(&[2, 0, 0x0b]);
            }
            emit_section(&mut outline, 10, &empty.bytes);
        } else if id != 0 && id != 11 && id != 12 {
            emit_section(&mut outline, id, &bytes[top.pos..top.pos + size]);
        }
        top.skip(size)?;
    }
    let mut works = Vec::new();
    let mut from = 0usize;
    while from < defined.len() {
        let mut to = from;
        let mut size = 0usize;
        while to < defined.len() && size < PART_BYTES {
            size += defined[to].len();
            to += 1;
        }
        let mut lengths = Vec::with_capacity(to - from);
        let mut bodies = Vec::with_capacity(size);
        for b in &defined[from..to] {
            lengths.push(b.len() as u32);
            bodies.extend_from_slice(b);
        }
        works.push((from, lengths, bodies));
        from = to;
    }
    Ok(Some(PreparedWorks { heights, outline: outline.bytes, works }))
}

pub fn open_pausing(
    source_bytes: &[u8],
    pages: PagesMode,
    exact_trap: bool,
    import_memory: bool,
) -> Result<PausingCode, Rejected> {
    let whole = read_whole(source_bytes)?;
    let src = read_source(source_bytes, whole.pages, whole.linking, whole.forks)?;
    if whole.heights.len() != src.defined {
        return rej("not_prepared");
    }
    PausingCode::new(src, whole, pages, source_bytes.len(), exact_trap, import_memory)
}
