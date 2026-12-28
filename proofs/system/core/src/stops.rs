//! Where the runtime can stop a program, and what the frames of a stopped one hold (docs/OWN_PAUSING.md).
//!
//! The numbers of functions and sites and the values that live at each are part of a saved state, so a proof of a slice has to have the same ones as `wasm-pausing.ts` and `wasm-body-walk.ts` in
//! `packages/materializer`. Both are compared on random programs and on real ones (`tests/stops.rs`, `bench/pausing/frames.ts`).

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use alloc::vec;

use crate::meter::{dl_function_arity, LinkingMode};
use wasmparser::{
    CompositeInnerType, ExternalKind, FuncType, FuncValidatorAllocations, FunctionBody, Operator,
    Parser, Payload, TypeRef, ValType, Validator, WasmFeatures,
};

/// What an import does at which the program may have to wait: it is asked again until it needn't, and a signal ends that or doesn't, or its zero says that there is nothing, or it always lets others go
/// first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wait {
    Waits,
    Stops,
    Zero,
    Always,
}
const WAITS: [(&str, &str, Wait); 17] = [
    ("wasi_snapshot_preview1", "fd_read", Wait::Waits),
    ("wasi_snapshot_preview1", "fd_write", Wait::Waits),
    ("wasi_snapshot_preview1", "poll_oneoff", Wait::Waits),
    ("wasi_snapshot_preview1", "sched_yield", Wait::Always),
    ("wasi_ext", "waitpid", Wait::Waits),
    ("wasi_ext", "sock_accept", Wait::Waits),
    ("wasi_ext", "sock_send", Wait::Waits),
    ("wasi_ext", "sock_recv", Wait::Waits),
    ("wasi_ext", "sock_send_fds", Wait::Waits),
    ("wasi_ext", "sock_recv_fds", Wait::Waits),
    ("wasi_ext", "fifo_opened", Wait::Waits),
    ("wasi_ext", "epoll_wait", Wait::Waits),
    ("chronolog_proc", "await_input", Wait::Zero),
    ("wasi_ext", "fork", Wait::Stops),
    ("wasi_ext", "posix_spawn", Wait::Stops),
    ("wasi_ext", "proc_exec", Wait::Stops),
    ("wasi_ext", "futex_wait", Wait::Stops),
];

/// Where a program of a one-shot run may wait as well (`FORKS`): the child that it starts is there when the call returns, and it loads libraries and starts threads outside of a worker.
fn wait_of(module: &str, name: &str, of: Of) -> Option<Wait> {
    if of != Of::Job {
        match (module, name) {
            ("wasi_ext", "posix_spawn") => return Some(Wait::Always),
            ("wasi_ext", "thread_start") => return Some(Wait::Stops),
            ("env", name) if dl_function_arity(name).is_some() => return Some(Wait::Stops),
            _ => {}
        }
    }
    WAITS.iter().find(|w| (w.0, w.1) == (module, name)).map(|w| w.2)
}

/// Whose program it is: one of a job that is saved and goes on, or one of a one-shot run, whose libraries are modules of their own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Of {
    Job,
    OneShot(LinkingMode),
}

/// A function without a loop that calls only such functions runs on to its end when all of it is no more than this many instructions.
const SHORT: usize = 2048;
/// And no heavier than this many units of depth.
const LEAF_DEPTH: u64 = 16;
/// The runtime's limit for a program that it can stop.
const MOST_LOCALS: u64 = 50_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Between two instructions: at a function's entry or a loop's head. Only here a slice ends because its fuel is used.
    Between,
    Call,
    /// In one of the runtime's own functions, where the program waits.
    Wait,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Callee {
    /// By its number among the functions that aren't imported.
    Function(u32),
    /// Through the table, or a call of the host.
    Unknown,
}

/// A place where a function may be when the program stops.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Site {
    /// The entry is 0, then every loop and every call of the body has one, in the order of the code.
    pub number: u32,
    /// Where its instruction begins in the module. None for the entry, and in the runtime's own functions.
    pub at: Option<usize>,
    pub kind: Kind,
    /// Of a call.
    pub callee: Option<Callee>,
    /// The locals that are read again after it, ascending, and the operands under the call and its arguments from the bottom of the stack. A frame has them in this order.
    pub locals: Vec<(u32, ValType)>,
    pub operands: Vec<ValType>,
}
impl Site {
    pub fn values(&self) -> impl Iterator<Item = ValType> + '_ {
        let locals = self.locals.iter().map(|(_, t)| *t);
        locals.chain(self.operands.iter().copied())
    }
    /// Bytes of its frame, with the two numbers at the end.
    pub fn size(&self) -> usize {
        8 + self.values().map(size_of).sum::<usize>()
    }
}
pub fn size_of(t: ValType) -> usize {
    match t {
        ValType::V128 => 16,
        ValType::I64 | ValType::F64 => 8,
        _ => 4,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    pub params: Vec<ValType>,
    pub results: Vec<ValType>,
    /// In units of depth. The runtime's own functions have none.
    pub weight: u64,
    /// It gives its results to the frame below it. No saved state has one.
    pub returning: bool,
    pub sites: Vec<Site>,
}

#[derive(Clone, Debug, Default)]
pub struct Stops {
    pub imported: u32,
    /// Those of the program, then the runtime's own.
    pub functions: Vec<Function>,
    /// The number of the function that lies on top of a stopped one to raise the signals, if the program takes them so.
    pub interrupt: Option<u32>,
    /// Imports where the program may wait, and the number of the function that is called in their place.
    pub waits: BTreeMap<u32, u32>,
}

type Fail<T> = Result<T, String>;

/// What a body has that says where it may stop, read without the types of its operands.
#[derive(Default)]
struct Summary {
    locals: u64,
    loops: bool,
    indirect: bool,
    calls: Vec<u32>,
    instructions: usize,
}

struct Source<'a> {
    types: Vec<FuncType>,
    /// Of every function, imports first.
    functions: Vec<u32>,
    imports: Vec<Option<Wait>>,
    /// Of every import, whether it is a function of another module of the process.
    guests: Vec<bool>,
    asks_signals: bool,
    raise: Option<u32>,
    bodies: Vec<FunctionBody<'a>>,
}
impl Source<'_> {
    fn type_of(&self, function: u32) -> &FuncType {
        &self.types[self.functions[function as usize] as usize]
    }
    fn imported(&self) -> u32 {
        self.imports.len() as u32
    }
    /// Whether a call of the function may stop.
    fn may_stop(&self, function: u32, heights: &[u64]) -> bool {
        match function.checked_sub(self.imported()) {
            None => self.waits(function),
            Some(own) => heights[own as usize] == 0,
        }
    }
    /// Whether an import may stop there, or in the module that it's from.
    fn waits(&self, import: u32) -> bool {
        self.imports[import as usize].is_some() || self.guests[import as usize]
    }
    /// Whether a function that may stop does so before its first instruction. One that only waits doesn't run long.
    fn asks_at_entry(&self, own: usize, of: &Summary, heights: &[u64]) -> bool {
        let imported = self.imported();
        let mut height = 0;
        let (mut may_run_long, mut only_waits) = (of.indirect, false);
        for &c in &of.calls {
            if self.may_stop(c, heights) {
                may_run_long |= c >= imported || self.guests[c as usize];
                only_waits |= c < imported && self.imports[c as usize].is_some();
            } else if let Some(c) = c.checked_sub(imported) {
                height = height.max(heights[c as usize]);
            }
        }
        may_run_long || self.weight(imported + own as u32, of) + height > LEAF_DEPTH || !of.loops && !only_waits
    }
    fn weight(&self, function: u32, of: &Summary) -> u64 {
        let params = self.type_of(function).params();
        1 + (params.iter().map(|t| units(*t)).sum::<u64>() + of.locals + 3) / 16
    }
}
fn units(t: ValType) -> u64 {
    if t == ValType::V128 { 4 } else { 1 }
}

/// Where a function of a one-shot run asks whether its process's turn is over, once what the code there costs is paid.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Asks {
    /// Before its first instruction.
    pub entry: bool,
    /// At the head of each of its loops, every time round.
    pub loops: bool,
}

/// For each function of the module that isn't imported, where it asks (`slices` in `wasm-pausing.ts`).
pub fn asks(module: &[u8], linking: LinkingMode) -> Fail<Vec<Asks>> {
    asks_of(module, Of::OneShot(linking))
}

/// Same as [`asks`], using `Of::Job` (matching `stops()` and `wasm-pausing.ts` for sliced job execution).
pub fn asks_job(module: &[u8]) -> Fail<Vec<Asks>> {
    asks_of(module, Of::Job)
}

fn asks_of(module: &[u8], of: Of) -> Fail<Vec<Asks>> {
    let source = read(module, of)?;
    let summaries = source.bodies.iter().map(summary);
    let summaries = summaries.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
    let heights = heights(&source, &summaries);
    let each = summaries.iter().enumerate();
    Ok(each
        .map(|(i, of)| Asks {
            entry: heights[i] == 0 && source.asks_at_entry(i, of, &heights),
            loops: heights[i] == 0 && of.loops,
        })
        .collect())
}

fn read(module: &[u8], of: Of) -> Fail<Source<'_>> {
    let fail = |e: wasmparser::BinaryReaderError| e.to_string();
    let side = of == Of::OneShot(LinkingMode::Side);
    let mut source = Source {
        types: vec![],
        functions: vec![],
        imports: vec![],
        guests: vec![],
        asks_signals: false,
        raise: None,
        bodies: vec![],
    };
    for payload in Parser::new(0).parse_all(module) {
        match payload.map_err(fail)? {
            Payload::TypeSection(all) => {
                for group in all {
                    for t in group.map_err(fail)?.into_types() {
                        let CompositeInnerType::Func(t) = t.composite_type.inner else {
                            return Err("a type that isn't a function's".into());
                        };
                        source.types.push(t);
                    }
                }
            }
            Payload::ImportSection(all) => {
                for import in all {
                    let import = import.map_err(fail)?;
                    let TypeRef::Func(t) = import.ty else {
                        if side {
                            continue;
                        }
                        return Err("imported state".into());
                    };
                    let (module, name) = (import.module, import.name);
                    source.asks_signals |= (module, name) == ("wasi_ext", "sig_next");
                    let answers = source.types.get(t as usize).ok_or("a type")?.results() == [ValType::I32];
                    source.imports.push(wait_of(module, name, of).filter(|_| answers));
                    source.guests.push(side && dl_function_arity(name).is_none());
                    source.functions.push(t);
                }
            }
            Payload::FunctionSection(all) => {
                for t in all {
                    source.functions.push(t.map_err(fail)?);
                }
            }
            Payload::ExportSection(all) => {
                for export in all {
                    let export = export.map_err(fail)?;
                    if export.kind == ExternalKind::Func && export.name == "raise" {
                        source.raise = Some(export.index);
                    }
                }
            }
            Payload::CodeSectionEntry(body) => source.bodies.push(body),
            _ => {}
        }
    }
    let one = [ValType::I32];
    source.raise = source.raise.filter(|f| {
        let t = source.type_of(*f);
        *f >= source.imported() && t.params() == one && t.results() == one
    });
    Ok(source)
}

/// Where a module, which has to be one by the rules, can be stopped by the runtime.
pub fn stops(module: &[u8]) -> Fail<Stops> {
    let fail = |e: wasmparser::BinaryReaderError| e.to_string();
    let mut validator = Validator::new_with_features(WasmFeatures::all());
    let mut validators = vec![];
    for payload in Parser::new(0).parse_all(module) {
        let payload = payload.map_err(fail)?;
        if let wasmparser::ValidPayload::Func(to_validate, _) = validator.payload(&payload).map_err(fail)? {
            validators.push(to_validate);
        }
    }
    let source = read(module, Of::Job)?;

    let summaries = source.bodies.iter().map(summary);
    let summaries = summaries.collect::<Result<Vec<_>, _>>().map_err(fail)?;
    let heights = heights(&source, &summaries);
    let (imported, defined) = (source.imported(), source.bodies.len() as u32);
    // Whether a call of the function may stop
    let may_stop = |f: u32| source.may_stop(f, &heights);
    let own = own_functions(&source, defined, &may_stop);

    let mut functions = Vec::with_capacity(source.bodies.len() + own.functions.len());
    let mut allocations = FuncValidatorAllocations::default();
    for (i, to_validate) in validators.into_iter().enumerate() {
        let (of, index) = (&summaries[i], imported + i as u32);
        let weight = source.weight(index, of);
        let mut validator = to_validate.into_validator(allocations);
        let walk = walk(&source, &source.bodies[i], &mut validator).map_err(fail)?;
        allocations = validator.into_allocations();
        let t = source.type_of(index);
        let mut sites = vec![];
        if may_stop(index) {
            let entry = source.asks_at_entry(i, of, &heights);
            sites = walk.sites(entry, |callee| callee.is_none_or(may_stop));
            for (site, callee) in &mut sites {
                site.callee = (site.kind == Kind::Call).then(|| match callee {
                    None => Callee::Unknown,
                    Some(c) => match (own.waits.get(c), c.checked_sub(imported)) {
                        (Some(number), _) => Callee::Function(*number),
                        (_, Some(number)) => Callee::Function(number),
                        _ => Callee::Unknown,
                    },
                });
            }
        }
        functions.push(Function {
            params: t.params().to_vec(),
            results: t.results().to_vec(),
            weight,
            returning: false,
            sites: sites.into_iter().map(|(site, _)| site).collect(),
        });
    }
    functions.extend(own.functions);
    Ok(Stops {
        imported,
        functions,
        interrupt: own.interrupt,
        waits: own.waits,
    })
}

fn summary(body: &FunctionBody) -> wasmparser::Result<Summary> {
    let mut out = Summary::default();
    for local in body.get_locals_reader()? {
        let (n, t) = local?;
        out.locals += n as u64 * units(t);
    }
    for op in body.get_operators_reader()? {
        out.instructions += 1;
        match op? {
            Operator::Call { function_index } => out.calls.push(function_index),
            Operator::Loop { .. } => out.loops = true,
            Operator::CallIndirect { .. } => out.indirect = true,
            _ => {}
        }
    }
    Ok(out)
}

/// The units of depth that each function takes with all it calls, or 0 where it may stop: where it loops, calls through the table, calls itself again, is long, or calls one that may.
fn heights(source: &Source, summaries: &[Summary]) -> Vec<u64> {
    #[derive(Clone, Copy)]
    enum Length {
        Unknown,
        Stops,
        Of(usize),
    }
    let imported = source.imports.len();
    let mut lengths = vec![Length::Unknown; summaries.len()];
    let mut heights = vec![0; summaries.len()];
    // Calls lie as deep in each other as a module likes, so this has a stack of its own: functions, and how many of its calls are looked at
    let mut open: Vec<(usize, usize)> = vec![];
    for first in 0..summaries.len() {
        if matches!(lengths[first], Length::Unknown) {
            open.push((first, 0));
        }
        while let Some((f, looked)) = open.last_mut() {
            let (f, of) = (*f, &summaries[*f]);
            if *looked == 0 {
                // One that comes to itself again finds this
                lengths[f] = Length::Stops;
            }
            let more = !of.loops && !of.indirect;
            if let Some(callee) = of.calls.get(*looked).filter(|_| more) {
                *looked += 1;
                if let Some(callee) = (*callee as usize).checked_sub(imported) {
                    if matches!(lengths[callee], Length::Unknown) {
                        open.push((callee, 0));
                    }
                }
                continue;
            }
            open.pop();
            if !more {
                continue;
            }
            let (mut length, mut height) = (Some(of.instructions), 0);
            for callee in &of.calls {
                let callee = *callee as usize;
                let (n, h) = match callee.checked_sub(imported) {
                    None => ((!source.waits(callee as u32)).then_some(0), 0),
                    Some(c) => match lengths[c] {
                        Length::Of(n) => (Some(n), heights[c]),
                        _ => (None, 0),
                    },
                };
                length = length.zip(n).map(|(a, b)| a.saturating_add(b));
                height = height.max(h);
            }
            height += source.weight((imported + f) as u32, of);
            if let Some(length) = length.filter(|n| *n <= SHORT && height <= LEAF_DEPTH) {
                lengths[f] = Length::Of(length);
                heights[f] = height;
            }
        }
    }
    heights
}

/// An instruction that says which locals are read again, or where a stop can be.
enum Step {
    Block,
    /// Its number as a site.
    Loop(u32),
    If,
    Else,
    End,
    Branch(u32),
    BranchIf(u32),
    Table(Vec<u32>),
    Leave,
    Read(u32),
    Write(u32),
    /// Its number as a site, and the function, unless it is one of the table.
    Call(u32, Option<u32>),
}
struct Walk {
    locals: Vec<ValType>,
    /// Those that a way leads to, with the places in the module and the operands that lie under them.
    steps: Vec<(Step, usize, Vec<ValType>)>,
}

fn walk(
    source: &Source,
    body: &FunctionBody,
    validator: &mut wasmparser::FuncValidator<wasmparser::ValidatorResources>,
) -> wasmparser::Result<Walk> {
    let mut reader = body.get_binary_reader();
    validator.read_locals(&mut reader)?;
    let locals = 0..validator.len_locals().min(MOST_LOCALS as u32 + 1);
    let locals = locals.filter_map(|i| validator.get_local_type(i)).collect();
    let mut out = Walk {
        locals,
        steps: vec![],
    };
    // Blocks that were opened inside of code that no way leads to, and whether this is such code
    let (mut deeper, mut dead) = (0, false);
    let mut next = 1;
    let mut ops = body.get_operators_reader()?;
    while !ops.eof() {
        let (op, at) = ops.read_with_offset()?;
        let under = |taken: usize| {
            let n = validator.operand_stack_height() as usize - taken;
            let types = (0..n).map(|i| validator.get_operand_type(taken + n - 1 - i));
            types.map(|t| t.flatten().expect("a value")).collect()
        };
        let mut number = || {
            next += 1;
            next - 1
        };
        let mut operands = vec![];
        let step = match &op {
            Operator::Block { .. } => Some(Step::Block),
            Operator::Loop { .. } => {
                let number = number();
                if !dead {
                    operands = under(0);
                }
                Some(Step::Loop(number))
            }
            Operator::If { .. } => Some(Step::If),
            Operator::Else => Some(Step::Else),
            Operator::End => Some(Step::End),
            Operator::Br { relative_depth } => Some(Step::Branch(*relative_depth)),
            Operator::BrIf { relative_depth } => Some(Step::BranchIf(*relative_depth)),
            Operator::BrTable { targets } => {
                let mut all = targets.targets().collect::<Result<Vec<_>, _>>()?;
                all.push(targets.default());
                Some(Step::Table(all))
            }
            Operator::Return | Operator::Unreachable => Some(Step::Leave),
            Operator::LocalGet { local_index } => Some(Step::Read(*local_index)),
            Operator::LocalSet { local_index } | Operator::LocalTee { local_index } => {
                Some(Step::Write(*local_index))
            }
            Operator::Call { function_index: f } => {
                let number = number();
                if !dead {
                    operands = under(source.type_of(*f).params().len());
                }
                Some(Step::Call(number, Some(*f)))
            }
            Operator::CallIndirect { type_index, .. } => {
                let number = number();
                if !dead {
                    operands = under(source.types[*type_index as usize].params().len() + 1);
                }
                Some(Step::Call(number, None))
            }
            _ => None,
        };
        validator.op(at, &op)?;
        let Some(step) = step else { continue };
        let was_dead = dead;
        match step {
            Step::Block | Step::Loop(_) | Step::If if dead => deeper += 1,
            Step::End if deeper > 0 => deeper -= 1,
            Step::Else if deeper > 0 => {}
            Step::End | Step::Else => {
                dead = false;
                out.steps.push((step, at, operands));
                continue;
            }
            Step::Branch(_) | Step::Table(_) | Step::Leave => dead = true,
            _ => {}
        }
        if !was_dead {
            out.steps.push((step, at, operands));
        }
    }
    Ok(out)
}

/// A set of locals.
type Set = Vec<u64>;
fn add(to: &mut Set, more: &Set) {
    to.iter_mut().zip(more).for_each(|(a, b)| *a |= b);
}

impl Walk {
    /// The function's sites with the functions called there. `entry`: whether it has one there. `stops`: whether a call may stop.
    fn sites(&self, entry: bool, stops: impl Fn(Option<u32>) -> bool) -> Vec<(Site, Option<u32>)> {
        // A block around the code, seen from its end: what lives after it, at its `else`, and the loop that it is
        struct Around {
            after: Set,
            other: Option<Set>,
            head: Option<usize>,
        }
        let none = vec![0u64; self.locals.len().div_ceil(64)];
        let mut opener = vec![0; self.steps.len()];
        let mut open = vec![];
        for (i, (step, ..)) in self.steps.iter().enumerate() {
            match step {
                Step::Block | Step::Loop(_) | Step::If => open.push(i),
                // The last one is the function's own
                Step::End => opener[i] = open.pop().unwrap_or(usize::MAX),
                _ => {}
            }
        }
        // What lives at each loop's head: over the code again until it stays the same
        let mut heads: BTreeMap<usize, Set> = BTreeMap::new();
        let last = self.steps.len().saturating_sub(1);
        loop {
            let mut again = false;
            let mut out = vec![];
            let mut live = none.clone();
            let mut around = vec![Around {
                after: none.clone(),
                other: None,
                head: None,
            }];
            let mut site = |number, i: usize, kind, live: &Set, callee| {
                let locals = self.locals.iter().enumerate();
                let locals = locals.filter(|(l, _)| live[l / 64] >> (l % 64) & 1 == 1);
                let step = self.steps.get(i);
                let site = Site {
                    number,
                    at: step.map(|s| s.1),
                    kind,
                    callee: None,
                    locals: locals.map(|(l, t)| (l as u32, *t)).collect(),
                    operands: step.map_or(vec![], |s| s.2.clone()),
                };
                out.push((site, callee));
            };
            for (i, (step, ..)) in self.steps[..last].iter().enumerate().rev() {
                let to = |label: u32| {
                    let a = &around[around.len() - 1 - label as usize];
                    match a.head {
                        None => &a.after,
                        Some(head) => heads.get(&head).unwrap_or(&none),
                    }
                };
                match step {
                    Step::End => {
                        let begins = opener[i];
                        let head = matches!(self.steps[begins].0, Step::Loop(_)).then_some(begins);
                        around.push(Around {
                            after: live.clone(),
                            other: None,
                            head,
                        });
                    }
                    Step::Else => {
                        let a = around.last_mut().expect("an if around it");
                        a.other = Some(core::mem::replace(&mut live, a.after.clone()));
                    }
                    Step::Block => {
                        around.pop();
                    }
                    Step::If => {
                        let a = around.pop().expect("its end");
                        add(&mut live, a.other.as_ref().unwrap_or(&a.after));
                    }
                    Step::Loop(number) => {
                        around.pop();
                        if heads.get(&i).unwrap_or(&none) != &live {
                            again = true;
                            heads.insert(i, live.clone());
                        }
                        site(*number, i, Kind::Between, &live, None);
                    }
                    Step::Branch(label) => live = to(*label).clone(),
                    Step::BranchIf(label) => add(&mut live, to(*label)),
                    Step::Table(labels) => {
                        live = none.clone();
                        labels.iter().for_each(|label| add(&mut live, to(*label)));
                    }
                    Step::Leave => live = none.clone(),
                    Step::Write(l) => live[*l as usize / 64] &= !(1 << (l % 64)),
                    Step::Read(l) => live[*l as usize / 64] |= 1 << (l % 64),
                    Step::Call(number, callee) => {
                        if stops(*callee) {
                            site(*number, i, Kind::Call, &live, *callee);
                        }
                    }
                }
            }
            if entry {
                site(0, usize::MAX, Kind::Between, &live, None);
            }
            if !again {
                out.reverse();
                return out;
            }
        }
    }
}

/// Functions that the runtime puts after those of the program. Nothing is charged for them, and they take no depth.
#[derive(Default)]
struct Own {
    functions: Vec<Function>,
    interrupt: Option<u32>,
    waits: BTreeMap<u32, u32>,
}

fn own_functions(source: &Source, first: u32, may_stop: &impl Fn(u32) -> bool) -> Own {
    let mut out = Own::default();
    let one = vec![ValType::I32];
    let site = |number, kind, callee, locals| Site {
        number,
        at: None,
        kind,
        callee,
        locals,
        operands: vec![],
    };
    let function = |params: &[ValType], results: &[ValType], returning, sites| Function {
        params: params.to_vec(),
        results: results.to_vec(),
        weight: 0,
        returning,
        sites,
    };
    let numbered = |types: &[ValType]| -> Vec<(u32, ValType)> {
        types
            .iter()
            .enumerate()
            .map(|(i, t)| (i as u32, *t))
            .collect()
    };
    let mut raise_all = None;
    if let Some(raise) = source.raise {
        // Asks for each signal that is queued and raises it
        let callee = Some(Callee::Function(raise - source.imported()));
        let raises = may_stop(raise).then(|| site(3, Kind::Call, callee, vec![]));
        let raises = raises.into_iter().collect();
        out.functions.push(function(&[], &one, false, raises));
        raise_all = Some(Callee::Function(first));
        // Stops, then does that
        let sites = vec![
            site(1, Kind::Wait, None, vec![]),
            site(2, Kind::Call, raise_all, vec![]),
        ];
        out.functions.push(function(&[], &one, false, sites));
        out.interrupt = Some(first + 1);
    }
    for (import, wait) in source.imports.iter().enumerate() {
        let Some(wait) = *wait else { continue };
        let t = source.type_of(import as u32);
        // Whatever the call needs once more, or what it has answered
        let (again, answer) = (
            numbered(t.params()),
            vec![(t.params().len() as u32, ValType::I32)],
        );
        // A program that asks for its signals itself isn't interrupted where it waits
        let raises = raise_all.filter(|_| wait == Wait::Waits && !source.asks_signals);
        let sites = match (wait, raises) {
            (Wait::Waits | Wait::Stops, Some(_)) => vec![
                site(3, Kind::Call, raises, again.clone()),
                site(4, Kind::Wait, None, again),
            ],
            (Wait::Waits | Wait::Stops, None) => vec![site(3, Kind::Wait, None, again)],
            (Wait::Zero, _) => vec![site(2, Kind::Wait, None, again)],
            (Wait::Always, _) => vec![site(2, Kind::Wait, None, answer)],
        };
        let number = first + out.functions.len() as u32;
        out.waits.insert(import as u32, number);
        out.functions
            .push(function(t.params(), t.results(), false, sites));
    }
    let mut kinds = vec![&one[..]];
    for f in source.imported()..source.functions.len() as u32 {
        let results = source.type_of(f).results();
        if !kinds.contains(&results) {
            kinds.push(results);
        }
    }
    for results in kinds {
        let sites = vec![site(1, Kind::Wait, None, numbered(results))];
        out.functions.push(function(results, results, true, sites));
    }
    out
}

impl core::fmt::Display for Stops {
    /// As `bench/pausing/frames.ts` writes what the runtime has: a line for each function, and one for each of its sites.
    fn fmt(&self, to: &mut core::fmt::Formatter) -> core::fmt::Result {
        let list = |types: &[ValType]| types.iter().map(name).collect::<Vec<_>>().join(",");
        for (i, f) in self.functions.iter().enumerate() {
            let what = match self.interrupt {
                Some(n) if n == i as u32 => " interrupt",
                _ if f.returning => " returns",
                _ => "",
            };
            writeln!(to, "{i} {} >{}{what}", f.weight, list(&f.results))?;
            for s in &f.sites {
                let callee = match s.callee {
                    None => "-".into(),
                    Some(Callee::Unknown) => "?".into(),
                    Some(Callee::Function(n)) => n.to_string(),
                };
                let kind = match s.kind {
                    Kind::Between => "between",
                    _ => "in",
                };
                write!(to, "  {} {kind} {callee} {}", s.number, s.size())?;
                for (l, t) in &s.locals {
                    write!(to, " l{l}:{}", name(t))?;
                }
                for (h, t) in s.operands.iter().enumerate() {
                    write!(to, " h{h}:{}", name(t))?;
                }
                writeln!(to)?;
            }
        }
        Ok(())
    }
}
fn name(t: &ValType) -> &'static str {
    match t {
        ValType::I32 => "i32",
        ValType::I64 => "i64",
        ValType::F32 => "f32",
        ValType::F64 => "f64",
        ValType::V128 => "v128",
        ValType::Ref(_) => "ref",
    }
}
