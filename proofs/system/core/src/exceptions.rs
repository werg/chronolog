//! Exception handling made ordinary Wasm (docs/WASI_PROCESSES.md, "Exceptions"): both forms of the proposal, the standard one
//! (`try_table`, `throw`, `throw_ref`, `exnref`) and the older one (`try`, `catch`, `catch_all`, `rethrow`, `delegate`), and both in one module.
//!
//! - The exception in flight is a mutable global, `tag << 32 | payload`, 0 when there is none. An `exnref` is an `i64` of the same form. A tag has
//!   no payload or one `i32`. Its number is its index plus one, or [`shared_tag`] of its name where several modules know it.
//! - `throw` sets the global and goes to the innermost handler of its function, or returns. After each call that may throw, a check goes on with
//!   that. A handler tries its clauses in order, clears the global and goes to the clause's label. If none fits, the unwinding goes on.
//! - A function that others can call from outside traps when an exception leaves it, as an uncaught one does. Between the modules of a process it
//!   doesn't: there the caller has the check.
//!
//! For a module that engines take, the bytes are those of `lowerWasmExceptions` in `packages/materializer/src/wasm-exception-lowering.ts`. Whoever takes the result has to validate it, as metering does. What can't be
//! lowered is refused with the runtime's word for it.

use crate::dylink::{read_sections, WASM_EXCEPTION_GLOBAL};
use crate::meter::{encode_s64, encode_u32, LinkingMode, Reader, Rejected};
use crate::side_atomics::skip_any;
use alloc::borrow::Cow;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

const I32: u8 = 0x7f;
const I64: u8 = 0x7e;
const F32: u8 = 0x7d;
const F64: u8 = 0x7c;
const V128: u8 = 0x7b;
const FUNCREF: u8 = 0x70;
const EXTERNREF: u8 = 0x6f;
const EXNREF: u8 = 0x69;
const NOEXN: u8 = 0x74;
/// The type of a block that takes and gives nothing.
const EMPTY: u8 = 0x40;

/// What of a program that loads libraries nobody calls but the host.
const ENTRIES: [&str; 3] = ["_start", "_initialize", "wasi_thread_start"];
/// The order in which a module has its sections. That of the tags is gone.
const ORDER: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 12, 10, 11];

type R<T> = Result<T, Rejected>;
fn no<T>(why: &str) -> R<T> {
    Err(Rejected(why.into()))
}

/// The number of a tag that the modules of a process share: from its name, with the top bit set, so that it is none of a module's own.
pub fn shared_tag(name: &str) -> u32 {
    let hash = Sha256::new().chain_update(b"chronolog-wasm-tag:").chain_update(name).finalize();
    1 << 31 | u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]])
}

struct FuncType<'a> {
    params: &'a [u8],
    results: &'a [u8],
}
#[derive(Clone, Copy)]
struct Tag {
    /// Whether it has a payload.
    payload: bool,
    code: u32,
}

fn is_valtype(t: u8) -> bool {
    matches!(t, I32 | I64 | F32 | F64 | V128 | FUNCREF | EXTERNREF | EXNREF)
}
fn valtype(t: u8) -> R<u8> {
    if is_valtype(t) { Ok(t) } else { Err(Rejected(format!("valtype_0x{t:x}"))) }
}
fn valtypes<'a>(r: &mut Reader<'a>) -> R<&'a [u8]> {
    let all = r.vector()?;
    all.iter().try_for_each(|t| valtype(*t).map(|_| ()))?;
    Ok(all)
}
/// What a value of this type is afterwards.
fn lowered(t: u8) -> u8 {
    if t == EXNREF { I64 } else { t }
}

struct Import<'a> {
    module: &'a str,
    name: &'a str,
    kind: u8,
    /// Of a function or a tag.
    ty: u32,
    /// Of a tag.
    attribute: u8,
    bytes: &'a [u8],
}
fn import<'a>(r: &mut Reader<'a>) -> R<Import<'a>> {
    let start = r.pos;
    let (module, name, kind) = (r.name()?, r.name()?, r.byte()?);
    let (mut ty, mut attribute) = (0, 0);
    match kind {
        0 => ty = r.u32()?,
        1 | 2 => {
            if kind == 1 {
                r.byte()?;
            }
            let flags = r.byte()?;
            r.u32()?;
            if flags & 1 != 0 {
                r.u32()?;
            }
        }
        3 => r.skip(2)?,
        4 => (attribute, ty) = (r.byte()?, r.u32()?),
        _ => return no("import_kind"),
    }
    Ok(Import { module, name, kind, ty, attribute, bytes: &r.bytes[start..r.pos] })
}
fn imports(body: &[u8]) -> R<Vec<Import<'_>>> {
    let mut r = Reader::new(body);
    (0..r.u32()?).map(|_| import(&mut r)).collect()
}

/// Whether a module throws or catches: that takes a tag, or somebody else who threw.
pub fn has_exceptions(bytes: &[u8]) -> R<bool> {
    for s in read_sections(bytes).map_err(Rejected)? {
        if s.id == 13 || s.id == 2 && imports(s.body)?.iter().any(|i| i.kind == 4) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `bytes` without exception handling. A module by itself that has none stays as it is. One of a process with libraries never does, since
/// what another module throws can come through it.
pub fn lower_exceptions(bytes: &[u8], linking: LinkingMode) -> R<Cow<'_, [u8]>> {
    if linking == LinkingMode::None && !has_exceptions(bytes)? {
        return Ok(Cow::Borrowed(bytes));
    }
    let side = linking == LinkingMode::Side;
    let sections = read_sections(bytes).map_err(Rejected)?;
    let mut types: Vec<FuncType> = Vec::new();
    // Of every function, the imported ones first
    let mut functions: Vec<u32> = Vec::new();
    // Those of other modules
    let mut foreign: Vec<bool> = Vec::new();
    let (mut imported_globals, mut own_globals) = (0u32, 0u32);
    let mut tags: Vec<Tag> = Vec::new();
    let mut tag_names: BTreeMap<u32, &str> = BTreeMap::new();
    let mut bodies: Vec<&[u8]> = Vec::new();
    for s in sections.iter().filter(|s| s.id == 7) {
        let mut r = Reader::new(s.body);
        for _ in 0..r.u32()? {
            let (name, kind, index) = (r.name()?, r.byte()?, r.u32()?);
            if kind == 4 {
                tag_names.entry(index).or_insert(name);
            }
        }
    }
    let payload = |types: &[FuncType], ty: u32| match types.get(ty as usize) {
        None => no("type_index"),
        // The global and an `exnref` have room for one `i32`
        Some(FuncType { params: [] | [I32], results: [] }) => Ok(!types[ty as usize].params.is_empty()),
        Some(_) => no("exception_tag_type"),
    };
    for s in &sections {
        let mut r = Reader::new(s.body);
        match s.id {
            1 => {
                for _ in 0..r.u32()? {
                    if r.byte()? != 0x60 {
                        return no("exception_type_form");
                    }
                    types.push(FuncType { params: valtypes(&mut r)?, results: valtypes(&mut r)? });
                }
            }
            2 => {
                for i in imports(s.body)? {
                    match i.kind {
                        0 => {
                            functions.push(i.ty);
                            foreign.push(side && i.module == "env");
                        }
                        3 => {
                            imported_globals += 1;
                            if linking != LinkingMode::None && i.module == "env" && i.name == WASM_EXCEPTION_GLOBAL {
                                return no("exception_global_import");
                            }
                        }
                        4 => {
                            // A library has the program's, by their names
                            if !side || i.module != "env" {
                                return no("exception_tag_import");
                            }
                            if i.attribute != 0 {
                                return no("exception_tag_attribute");
                            }
                            tags.push(Tag { payload: payload(&types, i.ty)?, code: shared_tag(i.name) });
                        }
                        _ => {}
                    }
                }
            }
            3 => {
                for _ in 0..r.u32()? {
                    functions.push(r.u32()?);
                }
            }
            6 => own_globals = r.u32()?,
            10 => {
                for _ in 0..r.u32()? {
                    bodies.push(r.vector()?);
                }
            }
            13 => {
                // Nobody else could catch what it throws
                if side {
                    return no("exception_tag_defined");
                }
                for _ in 0..r.u32()? {
                    if r.byte()? != 0 {
                        return no("exception_tag_attribute");
                    }
                    let index = tags.len() as u32;
                    let name = tag_names.get(&index).filter(|_| linking == LinkingMode::Main);
                    tags.push(Tag { payload: payload(&types, r.u32()?)?, code: name.map_or(index + 1, |name| shared_tag(name)) });
                }
            }
            _ => {}
        }
    }
    if linking == LinkingMode::Main && tags.iter().map(|t| t.code).collect::<BTreeSet<_>>().len() != tags.len() {
        return no("exception_tag_collision");
    }
    let imported = foreign.len();
    if bodies.len() != functions.len() - imported {
        return no("function_count");
    }
    // A library imports the global behind its others, and its own move up by one
    let exception = if side { imported_globals } else { imported_globals + own_globals };
    let moved_from = if side { imported_globals } else { u32::MAX };

    let scans = bodies.iter().map(|body| scan(body)).collect::<R<Vec<_>>>()?;
    let throws = throwing(&scans, &foreign, functions.len());
    let type_of = |f: usize| types.get(functions[f] as usize).ok_or_else(|| Rejected("type_index".into()));
    let mut code: Vec<Vec<u8>> = Vec::with_capacity(bodies.len());
    for (i, body) in bodies.iter().enumerate() {
        let ctx = Module { types: &types, tags: &tags, exception, throws: &throws, moved_from };
        code.push(function(body, type_of(imported + i)?, scans[i].tries, &ctx)?);
    }

    // The functions that trap when an exception leaves the one that they stand for, and the order in which they come
    let mut wrapped: Vec<u32> = Vec::new();
    let mut from_outside = |f: u32, name: Option<&str>| {
        let is_entry = match linking {
            LinkingMode::None => true,
            LinkingMode::Main => name.is_some_and(|name| ENTRIES.contains(&name)),
            LinkingMode::Side => false,
        };
        if !is_entry || (f as usize) < imported || !throws.get(f as usize).is_some_and(|throws| *throws) {
            return f;
        }
        let at = wrapped.iter().position(|w| *w == f).unwrap_or_else(|| {
            wrapped.push(f);
            wrapped.len() - 1
        });
        (functions.len() + at) as u32
    };
    let mut made: BTreeMap<u8, Vec<u8>> = BTreeMap::new();
    let mut global_name = Vec::new();
    encode_u32(&mut global_name, WASM_EXCEPTION_GLOBAL.len() as u32);
    global_name.extend_from_slice(WASM_EXCEPTION_GLOBAL.as_bytes());
    let global_import = [b"\x03env", &global_name[..], &[3, I64, 1]].concat();
    let mut global_export = global_name;
    global_export.push(3);
    encode_u32(&mut global_export, exception);
    const GLOBAL: [u8; 5] = [I64, 1, 0x42, 0, 0x0b];
    for s in &sections {
        let mut r = Reader::new(s.body);
        let mut out = Vec::new();
        match s.id {
            1 => {
                encode_u32(&mut out, types.len() as u32);
                for t in &types {
                    out.push(0x60);
                    for all in [t.params, t.results] {
                        encode_u32(&mut out, all.len() as u32);
                        out.extend(all.iter().map(|t| lowered(*t)));
                    }
                }
            }
            2 => {
                let all = imports(s.body)?;
                let kept = all.iter().filter(|i| i.kind != 4).count() as u32;
                encode_u32(&mut out, kept + u32::from(side));
                let last_global = all.iter().rposition(|i| i.kind == 3);
                for (at, i) in all.iter().enumerate().filter(|(_, i)| i.kind != 4) {
                    out.extend_from_slice(i.bytes);
                    if side && Some(at) == last_global {
                        out.extend_from_slice(&global_import);
                    }
                }
                if side && last_global.is_none() {
                    out.extend_from_slice(&global_import);
                }
            }
            6 if !side => {
                encode_u32(&mut out, r.u32()? + 1);
                out.extend_from_slice(&s.body[r.pos..]);
                out.extend(GLOBAL);
            }
            7 => {
                let (mut entries, mut count) = (Vec::new(), 0);
                for _ in 0..r.u32()? {
                    let start = r.pos;
                    let name = r.name()?;
                    let end = r.pos;
                    let (kind, index) = (r.byte()?, r.u32()?);
                    let index = match kind {
                        4 => continue,
                        0 => from_outside(index, Some(name)),
                        3 if index >= moved_from => index + 1,
                        _ => index,
                    };
                    count += 1;
                    entries.extend_from_slice(&s.body[start..end]);
                    entries.push(kind);
                    encode_u32(&mut entries, index);
                }
                if linking == LinkingMode::Main {
                    count += 1;
                    entries.extend_from_slice(&global_export);
                }
                encode_u32(&mut out, count);
                out.extend(entries);
            }
            8 => encode_u32(&mut out, from_outside(r.u32()?, None)),
            _ => continue,
        }
        made.insert(s.id, out);
    }
    let one = |of: &[u8]| [&[1], of].concat();
    match linking {
        LinkingMode::Side => drop(made.entry(2).or_insert_with(|| one(&global_import))),
        _ => drop(made.entry(6).or_insert_with(|| one(&GLOBAL))),
    }
    if linking == LinkingMode::Main {
        made.entry(7).or_insert_with(|| one(&global_export));
    }
    for f in &wrapped {
        let mut out = vec![0];
        for i in 0..type_of(*f as usize)?.params.len() as u32 {
            out.push(0x20);
            encode_u32(&mut out, i);
        }
        out.push(0x10);
        encode_u32(&mut out, *f);
        out.push(0x23);
        encode_u32(&mut out, exception);
        out.extend([0x42, 0, 0x52, 0x04, EMPTY, 0, 0x0b, 0x0b]);
        code.push(out);
    }

    for s in &sections {
        let mut out = Vec::new();
        match s.id {
            3 => {
                encode_u32(&mut out, (functions.len() - imported + wrapped.len()) as u32);
                let all = functions[imported..].iter().copied().chain(wrapped.iter().map(|f| functions[*f as usize]));
                all.for_each(|ty| encode_u32(&mut out, ty));
            }
            10 => {
                out.reserve(code.iter().map(|c| c.len() + 5).sum());
                encode_u32(&mut out, code.len() as u32);
                for function in core::mem::take(&mut code) {
                    encode_u32(&mut out, function.len() as u32);
                    out.extend(function);
                }
            }
            _ => continue,
        }
        made.insert(s.id, out);
    }

    let new: Vec<u8> = ORDER.into_iter().filter(|id| made.contains_key(id)).collect();
    let mut parts: Vec<(u8, &[u8])> = Vec::new();
    let mut there = BTreeSet::new();
    let mut emit = |id: u8, body| {
        if id == 0 || there.insert(id) {
            parts.push((id, made.get(&id).map_or(body, |made| &made[..])));
        }
    };
    for s in sections.iter().filter(|s| s.id != 13) {
        if s.id != 0 {
            // One that wasn't there comes before those that stand behind it
            new.iter().take_while(|id| place(**id) < place(s.id)).for_each(|id| emit(*id, &[]));
        }
        emit(s.id, s.body);
    }
    new.iter().for_each(|id| emit(*id, &[]));
    let mut out = Vec::with_capacity(8 + parts.iter().map(|(_, body)| body.len() + 6).sum::<usize>());
    out.extend_from_slice(b"\0asm\x01\0\0\0");
    for (id, body) in parts {
        out.push(id);
        encode_u32(&mut out, body.len() as u32);
        out.extend_from_slice(body);
    }
    Ok(Cow::Owned(out))
}
fn place(id: u8) -> usize {
    ORDER.iter().position(|o| *o == id).unwrap_or(ORDER.len())
}

/// What is known of a function's body before it is lowered.
struct Scan {
    /// Whether it throws, or calls what may be anything.
    throws: bool,
    calls: Vec<u32>,
    /// The most tries that are open at once. Each needs a local only while it is, so those that follow each other share one.
    tries: u32,
}

/// How many locals of which types a body begins with.
fn locals(r: &mut Reader) -> R<Vec<(u32, u8)>> {
    (0..r.u32()?).map(|_| Ok((r.u32()?, valtype(r.byte()?)?))).collect()
}

/// The type of a block: its bytes afterwards, and its number if it has one.
fn block_type<'a>(r: &mut Reader<'a>) -> R<(&'a [u8], Option<u32>)> {
    let start = r.pos;
    match r.peek() {
        Some(EXNREF) => {
            r.pos += 1;
            Ok((&[I64], None))
        }
        Some(t) if t == EMPTY || is_valtype(t) => {
            r.pos += 1;
            Ok((&r.bytes[start..r.pos], None))
        }
        _ => {
            let index = r.s33()?;
            Ok((&r.bytes[start..r.pos], Some(index)))
        }
    }
}

fn scan(body: &[u8]) -> R<Scan> {
    let mut r = Reader::new(body);
    locals(&mut r)?;
    let mut of = Scan { throws: false, calls: Vec::new(), tries: 0 };
    // Whether each construct that is open is a try, and how many are
    let (mut open, mut tries) = (Vec::new(), 0);
    while !r.done() {
        let op = r.byte()?;
        match op {
            0x02..=0x04 => {
                block_type(&mut r)?;
                open.push(false);
            }
            0x06 | 0x1f => {
                block_type(&mut r)?;
                open.push(true);
                tries += 1;
                of.tries = of.tries.max(tries);
                for _ in 0..if op == 0x1f { r.u32()? } else { 0 } {
                    if r.byte()? < 2 {
                        r.u32()?;
                    }
                    r.u32()?;
                }
            }
            0x0b | 0x18 => {
                if op == 0x18 {
                    r.u32()?;
                    of.throws = true;
                }
                if open.pop() == Some(true) {
                    tries -= 1;
                }
            }
            0x07 => drop(r.u32()?),
            0x08 | 0x09 => {
                r.u32()?;
                of.throws = true;
            }
            0x0a => of.throws = true,
            0x10 => of.calls.push(r.u32()?),
            0x11 => {
                r.u32()?;
                r.u32()?;
                of.throws = true;
            }
            0x12 | 0x13 => return no("tail_call"),
            0x1c => drop(valtypes(&mut r)?),
            0xd0 => drop(r.byte()?),
            0x05 | 0x19 => {}
            _ => drop(skip_any(&mut r, op)?),
        }
    }
    Ok(of)
}

/// Which functions an exception may leave: those that throw or call another module's, and whoever calls one of them. The host raises none.
fn throwing(scans: &[Scan], foreign: &[bool], functions: usize) -> Vec<bool> {
    let mut throws = foreign.to_vec();
    throws.resize(functions, false);
    let mut callers: Vec<Vec<u32>> = vec![Vec::new(); functions];
    for (f, scan) in (foreign.len()..).zip(scans) {
        throws[f] = scan.throws;
        for callee in &scan.calls {
            // One that isn't there is found by whoever validates the module
            if let Some(callers) = callers.get_mut(*callee as usize).filter(|callers| callers.last() != Some(&(f as u32))) {
                callers.push(f as u32);
            }
        }
    }
    let mut pending: Vec<usize> = (0..functions).filter(|f| throws[*f]).collect();
    while let Some(f) = pending.pop() {
        for caller in &callers[f] {
            let caller = *caller as usize;
            if !throws[caller] {
                throws[caller] = true;
                pending.push(caller);
            }
        }
    }
    throws
}

/// What a function's body needs to know of its module.
struct Module<'a> {
    types: &'a [FuncType<'a>],
    tags: &'a [Tag],
    /// The global for the exception in flight.
    exception: u32,
    throws: &'a [bool],
    /// From this global on, each is one further.
    moved_from: u32,
}

/// Where an exception goes: to a label of the code that is written, by its depth from the outside, or out of the function.
type Unwind = Option<u32>;

enum Kind {
    Function,
    Block,
    /// An older `try` in its body.
    Try,
    /// The same behind its first clause. `open`: in a clause for a tag. `all`: in the one for all others.
    Catch { open: bool, all: bool },
    /// The clauses of a `try_table`: their kinds, their tags if they have one, and where they go.
    Table(Vec<(u8, Option<Tag>, u32)>),
}
struct Frame {
    kind: Kind,
    /// The label that a branch to this one goes to.
    target: u32,
    /// Where an exception goes that is raised right in this.
    unwind: Unwind,
    /// Of a try: where one goes that it doesn't catch, and the local with the exception that it has.
    outer: Unwind,
    handle: u32,
}

struct Writer<'a> {
    out: Vec<u8>,
    /// Open labels. That of the function is the first.
    depth: u32,
    exception: u32,
    results: &'a [u8],
}
impl Writer<'_> {
    fn op(&mut self, op: u8, n: u32) {
        self.out.push(op);
        encode_u32(&mut self.out, n);
    }
    fn branch(&mut self, op: u8, target: u32) {
        self.op(op, self.depth - 1 - target);
    }
    fn open(&mut self, op: u8, ty: &[u8]) -> u32 {
        self.out.push(op);
        self.out.extend_from_slice(ty);
        self.depth += 1;
        self.depth - 1
    }
    fn end(&mut self) {
        self.out.push(0x0b);
        self.depth -= 1;
    }
    /// The function's results as zeros: what it gives back when an exception leaves it.
    fn zeros(&mut self) {
        for t in self.results {
            match lowered(*t) {
                I32 => self.out.extend([0x41, 0]),
                I64 => self.out.extend([0x42, 0]),
                F32 => self.out.extend([0x43, 0, 0, 0, 0]),
                F64 => self.out.extend([0x44, 0, 0, 0, 0, 0, 0, 0, 0]),
                V128 => {
                    self.out.extend([0xfd, 0x0c]);
                    self.out.extend([0; 16]);
                }
                t => self.out.extend([0xd0, t]),
            }
        }
    }
    fn unwind(&mut self, to: Unwind) {
        match to {
            Some(target) => self.branch(0x0c, target),
            None => {
                self.zeros();
                self.out.push(0x0f);
            }
        }
    }
    fn clear(&mut self) {
        self.out.extend([0x42, 0]);
        self.op(0x24, self.exception);
    }
    /// Takes the exception in flight into the local of a try.
    fn take(&mut self, handle: u32) {
        self.op(0x23, self.exception);
        self.op(0x21, handle);
    }
    /// The clause for this tag: if the exception has it, it is over, and its payload lies there.
    fn catch(&mut self, handle: u32, tag: Tag) {
        self.op(0x20, handle);
        self.out.extend([0x42, 0x20, 0x88, 0x42]);
        encode_s64(&mut self.out, tag.code.into());
        self.out.push(0x51);
        self.open(0x04, &[EMPTY]);
        self.clear();
        if tag.payload {
            self.op(0x20, handle);
            self.out.push(0xa7);
        }
    }
}

fn function(body: &[u8], ty: &FuncType, tries: u32, of: &Module) -> R<Vec<u8>> {
    let mut r = Reader::new(body);
    let groups = locals(&mut r)?;
    // Where each group of locals ends. Their types only matter for whether a reference that is asked about is an `exnref`
    let mut ends = Vec::with_capacity(groups.len());
    let mut count = ty.params.len() as u64;
    for (n, _) in &groups {
        count += u64::from(*n);
        ends.push(count);
    }
    let Ok(first_handle) = u32::try_from(count + u64::from(tries)).map(|_| count as u32) else { return no("too_many_locals") };
    let scratch = first_handle + tries;
    let is_exnref = |local: u32| match ty.params.get(local as usize) {
        Some(t) => *t == EXNREF,
        None => groups.get(ends.partition_point(|end| *end <= u64::from(local))).is_some_and(|(_, t)| *t == EXNREF),
    };
    let tag = |n: u32| of.tags.get(n as usize).copied().ok_or_else(|| Rejected("tag_index".into()));
    // A try's parameters would have to be kept until it is through. No compiler makes one with any
    let no_params = |ty: Option<u32>| match ty.map(|ty| of.types.get(ty as usize)) {
        Some(None) => no("type_index"),
        Some(Some(ty)) if !ty.params.is_empty() => no("exception_block_params"),
        _ => Ok(()),
    };

    let mut w = Writer { out: Vec::with_capacity(body.len() + body.len() / 4 + 16), depth: 1, exception: of.exception, results: ty.results };
    let mut frames = vec![Frame { kind: Kind::Function, target: 0, unwind: None, outer: None, handle: 0 }];
    // Tries that are open, each with the local of its depth among them
    let mut handles = 0;
    // A call that threw goes to one block around the whole body, which gives back zeros: so a check is a branch and no block of its own, of which an engine's compiler can't take many. A block with several
    // results has no short type, so there a check is an `if`
    let short = ty.results.len() <= 1;
    let mut escaped = false;
    let mut last_get = None;
    while !r.done() {
        let start = r.pos;
        let op = r.byte()?;
        let get = last_get.take();
        let Some(top) = frames.last_mut() else { return no("unbalanced_end") };
        let unwind = top.unwind;
        // A label from the inside, as an index of a frame
        let label = |n: u32, of: usize| of.checked_sub(1 + n as usize).ok_or_else(|| Rejected("label_index".into()));
        match op {
            0x02..=0x04 => {
                let target = w.open(op, block_type(&mut r)?.0);
                frames.push(Frame { kind: Kind::Block, target, unwind, outer: None, handle: 0 });
            }
            0x06 | 0x1f => {
                let (bytes, index) = block_type(&mut r)?;
                no_params(index)?;
                let kind = if op == 0x06 {
                    Kind::Try
                } else {
                    let mut clauses = Vec::new();
                    for _ in 0..r.u32()? {
                        let kind = r.byte()?;
                        if kind > 3 {
                            return no("try_table_catch");
                        }
                        let tag = if kind < 2 { Some(tag(r.u32()?)?) } else { None };
                        clauses.push((kind, tag, frames[label(r.u32()?, frames.len())?].target));
                    }
                    Kind::Table(clauses)
                };
                let target = w.open(0x02, bytes);
                let land = w.open(0x02, &[EMPTY]);
                frames.push(Frame { kind, target, unwind: Some(land), outer: unwind, handle: first_handle + handles });
                handles += 1;
            }
            0x0b => {
                let Some(Frame { kind, target, outer, handle, .. }) = frames.pop() else { return no("unbalanced_end") };
                if !matches!(kind, Kind::Function | Kind::Block) {
                    handles -= 1;
                }
                match kind {
                    Kind::Function => {
                        // The body's block ends and gives back its results, and the block around it zeros
                        if escaped {
                            w.out.extend([0x0b, 0x0f, 0x0b]);
                            w.zeros();
                        }
                        w.out.push(0x0b);
                        continue;
                    }
                    Kind::Block => {}
                    Kind::Try => {
                        w.branch(0x0c, target);
                        w.end();
                        w.take(handle);
                        w.unwind(outer);
                    }
                    Kind::Catch { open: true, .. } => {
                        w.branch(0x0c, target);
                        w.end();
                        w.unwind(outer);
                    }
                    Kind::Catch { all: true, .. } => {}
                    Kind::Catch { .. } => w.unwind(outer),
                    Kind::Table(clauses) => {
                        // The body is through, or an exception came here
                        w.branch(0x0c, target);
                        w.end();
                        w.take(handle);
                        let mut all = false;
                        for (kind, tag, to) in clauses {
                            match tag {
                                Some(tag) => w.catch(handle, tag),
                                None => w.clear(),
                            }
                            if kind & 1 != 0 {
                                w.op(0x20, handle);
                            }
                            w.branch(0x0c, to);
                            all = tag.is_none();
                            if all {
                                break;
                            }
                            w.end();
                        }
                        if !all {
                            w.unwind(outer);
                        }
                    }
                }
                w.end();
            }
            0x07 | 0x19 => {
                match top.kind {
                    Kind::Try => {
                        w.branch(0x0c, top.target);
                        w.end();
                        w.take(top.handle);
                        top.unwind = top.outer;
                    }
                    Kind::Catch { all: true, .. } => return no("catch_after_catch_all"),
                    Kind::Catch { open: true, .. } => {
                        w.branch(0x0c, top.target);
                        w.end();
                    }
                    Kind::Catch { .. } => {}
                    _ => return no("catch_outside_try"),
                }
                top.kind = Kind::Catch { open: op == 0x07, all: op == 0x19 };
                if op == 0x07 {
                    w.catch(top.handle, tag(r.u32()?)?);
                } else {
                    w.clear();
                }
            }
            0x09 => {
                let Frame { kind: Kind::Catch { .. }, handle, .. } = frames[label(r.u32()?, frames.len())?] else { return no("rethrow_target") };
                w.op(0x20, handle);
                w.op(0x24, of.exception);
                w.unwind(unwind);
            }
            0x18 => {
                let Some(Frame { kind: Kind::Try, target, .. }) = frames.pop() else { return no("delegate_target") };
                handles -= 1;
                let to = frames[label(r.u32()?, frames.len())?].unwind;
                w.branch(0x0c, target);
                w.end();
                w.unwind(to);
                w.end();
            }
            0x08 => {
                let tag = tag(r.u32()?)?;
                w.out.extend(if tag.payload { &[0xad][..] } else { &[0x42, 0] });
                w.out.push(0x42);
                encode_s64(&mut w.out, (u64::from(tag.code) << 32) as i64);
                w.out.push(0x84);
                w.op(0x24, of.exception);
                w.unwind(unwind);
            }
            0x0a => {
                // One that is null traps
                w.op(0x22, scratch);
                w.out.extend([0x50, 0x04, EMPTY, 0, 0x0b]);
                w.op(0x20, scratch);
                w.op(0x24, of.exception);
                w.unwind(unwind);
            }
            0x0c | 0x0d => w.branch(op, frames[label(r.u32()?, frames.len())?].target),
            0x0e => {
                let n = r.u32()?;
                w.op(op, n);
                for _ in 0..=n {
                    let target = frames[label(r.u32()?, frames.len())?].target;
                    encode_u32(&mut w.out, w.depth - 1 - target);
                }
            }
            0x10 | 0x11 => {
                let callee = r.u32()?;
                let checks = if op == 0x10 {
                    w.op(op, callee);
                    of.throws.get(callee as usize) == Some(&true)
                } else {
                    r.u32()?;
                    w.out.extend_from_slice(&body[start..r.pos]);
                    true
                };
                if checks {
                    w.op(0x23, of.exception);
                    w.out.extend([0x42, 0, 0x52]);
                    match unwind {
                        Some(target) => w.branch(0x0d, target),
                        // One past the function's own label is the block around it
                        None if short => {
                            escaped = true;
                            w.op(0x0d, w.depth);
                        }
                        None => {
                            w.open(0x04, &[EMPTY]);
                            w.unwind(None);
                            w.end();
                        }
                    }
                }
            }
            0xd0 => match r.byte()? {
                EXNREF | NOEXN => w.out.extend([0x42, 0]),
                t => w.out.extend([op, t]),
            },
            0xd1 => w.out.push(if get.is_some_and(is_exnref) { 0x50 } else { op }),
            0x1c => {
                let all = valtypes(&mut r)?;
                w.op(op, all.len() as u32);
                w.out.extend(all.iter().map(|t| lowered(*t)));
            }
            0x20 => {
                let local = r.u32()?;
                last_get = Some(local);
                w.op(op, local);
            }
            0x23 | 0x24 => {
                let global = r.u32()?;
                w.op(op, if global >= of.moved_from { global.saturating_add(1) } else { global });
            }
            0x12 | 0x13 => return no("tail_call"),
            _ => {
                skip_any(&mut r, op)?;
                w.out.extend_from_slice(&body[start..r.pos]);
            }
        }
    }
    if !frames.is_empty() {
        return no("unbalanced_end");
    }
    let mut out = Vec::with_capacity(w.out.len() + 2 * groups.len() + 16);
    encode_u32(&mut out, groups.len() as u32 + 1 + u32::from(tries > 0));
    let added = [(tries, I64), (1, I64)];
    for (n, t) in groups.iter().chain(&added[usize::from(tries == 0)..]) {
        encode_u32(&mut out, *n);
        out.push(lowered(*t));
    }
    if escaped {
        out.extend([0x02, EMPTY, 0x02, ty.results.first().map_or(EMPTY, |t| lowered(*t))]);
    }
    out.extend(w.out);
    Ok(out)
}
