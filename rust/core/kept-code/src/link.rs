//! The contract or command that a proved program and its law's shell make together: byte for byte what `link` of `@chronolog/proof-checker` makes (`wasm/answers/link.ts` of
//! Chronolog Rattle), whose head says why the program can't reach the shell. `link.test.ts` beside `packages/peer-session/src/kept-code.ts` holds the two together.
use alloc::{vec, vec::Vec};

type Bytes = Vec<u8>;
type Made<T> = Result<T, &'static str>;
type FuncType<'a> = (&'a [u8], &'a [u8]);

const PAGE: u32 = 65536;
const MOST_PAGES: u32 = 1024;
const BARE_PAGES: u32 = 16;
const INPUT: u32 = PAGE;
const ANSWER: u32 = 14 * PAGE;
const INPUT_ROOM: u32 = 13 * PAGE;
const ANSWER_ROOM: u32 = 2 * PAGE;
const SHELL_ROOM: u32 = 48;
const DEVICE_PAGES: u32 = 256;
const WASI: &[u8] = b"wasi_snapshot_preview1";
const I32: u8 = 0x7f;
const I64: u8 = 0x7e;

const SHORT: &str = "it ends in the middle";
fn need(ok: bool, why: &'static str) -> Made<()> {
    if ok { Ok(()) } else { Err(why) }
}

// ---- Bytes

fn leb(mut n: u32) -> Bytes {
    let mut out = Vec::new();
    while n >= 128 {
        out.push(n as u8 | 128);
        n >>= 7;
    }
    out.push(n as u8);
    out
}
fn signed(mut v: i64) -> Bytes {
    let mut out = Vec::new();
    loop {
        let b = v as u8 & 127;
        v >>= 7;
        if (v == 0 && b < 64) || (v == -1 && b >= 64) {
            out.push(b);
            return out;
        }
        out.push(b | 128);
    }
}
fn vector(items: &[Bytes]) -> Bytes {
    let mut out = leb(items.len() as u32);
    items.iter().for_each(|it| out.extend_from_slice(it));
    out
}
fn text(s: &[u8]) -> Bytes {
    [leb(s.len() as u32), s.to_vec()].concat()
}

#[derive(Clone, Copy)]
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn done(&self) -> bool {
        self.at == self.bytes.len()
    }
    fn byte(&mut self) -> Made<u8> {
        self.take(1).map(|b| b[0])
    }
    fn number(&mut self) -> Made<u32> {
        let mut n = 0u64;
        for k in 0..5 {
            let b = self.byte()?;
            n |= u64::from(b & 127) << (7 * k);
            if b < 128 {
                return u32::try_from(n).map_err(|_| "a number is too large");
            }
        }
        Err("a number is too long")
    }
    fn signed(&mut self, most: u32) -> Made<i64> {
        let mut v = 0i128;
        for k in 0..most {
            let b = self.byte()?;
            v |= i128::from(b & 127) << (7 * k);
            if b < 128 {
                let unused = 128 - (7 * k + 7);
                return Ok(((v << unused) >> unused) as i64);
            }
        }
        Err("a number is too long")
    }
    fn take(&mut self, n: usize) -> Made<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(SHORT)?;
        let out = self.bytes.get(self.at..end).ok_or(SHORT)?;
        self.at = end;
        Ok(out)
    }
    fn many(&mut self) -> Made<&'a [u8]> {
        let n = self.number()?;
        self.take(n as usize)
    }
    fn part(&mut self) -> Made<Reader<'a>> {
        self.many().map(|bytes| Reader { bytes, at: 0 })
    }
}

// ---- The host's functions, in WebAssembly

fn get(x: u32) -> Bytes {
    [vec![0x20], leb(x)].concat()
}
fn set(x: u32) -> Bytes {
    [vec![0x21], leb(x)].concat()
}
fn i32c(n: u32) -> Bytes {
    [vec![0x41], signed(i64::from(n as i32))].concat()
}
fn i64c(n: i64) -> Bytes {
    [vec![0x42], signed(n)].concat()
}
fn call(x: u32) -> Bytes {
    [vec![0x10], leb(x)].concat()
}
fn has(x: u32) -> Bytes {
    [vec![0x23], leb(x)].concat()
}
fn put(x: u32) -> Bytes {
    [vec![0x24], leb(x)].concat()
}
/// `if`, without a result
fn when(then: Bytes) -> Bytes {
    [vec![0x04, 0x40], then, vec![0x0b]].concat()
}
/// Bytes, one behind the other: whole pieces, and numbers for single instructions
macro_rules! code {
    ($($part:expr),* $(,)?) => {{ let mut out: Bytes = Vec::new(); $(out.extend_from_slice(&$part[..]);)* out }};
}
const TRAP: [u8; 1] = [0x00];
const RETURN: [u8; 1] = [0x0f];
const AND: [u8; 1] = [0x71];
const WRAP: [u8; 1] = [0xa7];
const WIDE: [u8; 1] = [0xad];
const SIZE: [u8; 2] = [0x3f, 0];
const GROW: [u8; 2] = [0x40, 0];
const COPY: [u8; 4] = [0xfc, 10, 0, 0];
const FILL: [u8; 3] = [0xfc, 11, 0];
const EQZ: [u8; 1] = [0x45];
const EQ32: [u8; 1] = [0x46];
const NE32: [u8; 1] = [0x47];
const GT32: [u8; 1] = [0x4b];
const GE32: [u8; 1] = [0x4f];
const OR: [u8; 1] = [0x72];
const ADD32: [u8; 1] = [0x6a];
const SUB32: [u8; 1] = [0x6b];
const EQZ64: [u8; 1] = [0x50];
const EQ64: [u8; 1] = [0x51];
const GT64: [u8; 1] = [0x56];
const ADD64: [u8; 1] = [0x7c];
const SUB64: [u8; 1] = [0x7d];
const MUL64: [u8; 1] = [0x7e];
const AND64: [u8; 1] = [0x83];
const OR64: [u8; 1] = [0x84];
const SHL64: [u8; 1] = [0x86];
const SHR64: [u8; 1] = [0x88];
const SELECT: [u8; 1] = [0x1b];

fn body(locals: &[u8], code: Bytes) -> Bytes {
    let all = code!(vector(&locals.iter().map(|t| vec![1, *t]).collect::<Vec<_>>()), code, [0x0b]);
    code!(leb(all.len() as u32), all)
}
fn func_type((parameters, results): FuncType) -> Bytes {
    code!([0x60], text(parameters), text(results))
}

struct Own {
    parameters: &'static [u8],
    results: &'static [u8],
    name: Option<&'static str>,
    body: Bytes,
}
struct Host {
    globals: Vec<Bytes>,
    imports: Vec<Bytes>,
    own: Vec<Own>,
    copy: u32,
    fill: u32,
    entry: u32,
    answers: u32,
    grow: u32,
    pages: u32,
}

/// `own`: the first of the functions below that aren't the host's. `mine`: the first of the globals below. `hidden`: the pages below the program's memory. `before`: the entries
/// of the table before the program's `entries`. `shell`: the pages it begins with.
fn host(own: u32, mine: u32, hidden: u32, before: u32, entries: u32, shell: Option<u32>) -> Host {
    let entry = own - 1;
    let (input, length, taken, answer, room, given, ended, begun, pages) = (mine, mine + 1, mine + 2, mine + 3, mine + 4, mine + 5, mine + 6, mine + 7, mine + 8);
    let answers = own + 4;
    let place = call(own);
    let held = code!(SIZE, i32c(hidden), SUB32);
    let moved = code!(i32c(hidden * PAGE), ADD32);
    let taking = |x: u32| code!(get(x), i64c(i64::from(PAGE) - 1), ADD64, i64c(16), SHR64, WRAP);
    let none = code!(i64c(0), RETURN);
    let grow = |x: u32, old: u32| {
        code!(
            held, set(old),
            get(x), i64c(i64::from(MOST_PAGES) * i64::from(PAGE)), GT64, when(none.clone()),
            get(old), taking(x), ADD32, i32c(MOST_PAGES), GT32, when(none.clone()),
            taking(x), GROW, i32c(u32::MAX), EQ32, when(TRAP.to_vec()),
        )
    };
    let start = |old: u32| code!(get(old), WIDE, i64c(i64::from(PAGE)), MUL64);
    let trap = || when(TRAP.to_vec());
    let outside = |at: u32, size: u32, all: Bytes| code!(get(size), all, GT64, trap(), get(at), all, get(size), SUB64, GT64, trap());
    let system = code!(
        has(ended), trap(),
        // exit_group. A status other than 0 is a refusal
        get(0), i64c(231), EQ64, when(code!(
            get(1), i64c(255), AND64, EQZ64, EQZ, trap(),
            has(given), i32c(u32::MAX), EQ32, trap(),
            i32c(1), put(ended), i64c(0), RETURN)),
        get(3), i64c(1 << 30), GT64, when(code!(i64c(-38), RETURN)),
        // read from file 0
        get(0), EQZ64, get(1), EQZ64, AND, when(code!(
            has(length), has(taken), SUB32, WIDE, set(7),
            get(7), get(3), get(7), get(3), GT64, EQZ, SELECT, set(7),
            get(2), get(7), place, has(input), has(taken), ADD32, get(7), WRAP, COPY,
            has(taken), get(7), WRAP, ADD32, put(taken), get(7), RETURN)),
        // write to file 1: the answer, once
        get(0), i64c(1), EQ64, get(1), i64c(1), EQ64, AND, when(code!(
            has(given), i32c(u32::MAX), NE32, trap(),
            get(3), has(room), WIDE, GT64, trap(),
            has(answer), get(2), get(3), place, get(3), WRAP, COPY,
            get(3), WRAP, put(given), get(3), RETURN)),
        i64c(-38),
    );
    let fn_of = |parameters, results, body| Own { parameters, results, name: None, body };
    let mut functions = vec![
        // place(address, size)
        fn_of(&[I64, I64], &[I32], body(&[I64], code!(held, WIDE, i64c(i64::from(PAGE)), MUL64, set(2), outside(0, 1, get(2)), get(0), WRAP, moved))),
        fn_of(&[I32, I32, I32], &[], body(&[], code!(get(0), WIDE, get(2), WIDE, place, get(1), WIDE, get(2), WIDE, place, get(2), COPY))),
        fn_of(&[I32, I32, I32], &[], body(&[], code!(get(0), WIDE, get(2), WIDE, place, get(1), get(2), FILL))),
        // entry(number)
        fn_of(&[I32], &[I32], body(&[], code!(get(0), i32c(entries), GE32, trap(), get(0), i32c(before), ADD32))),
        // answer(at, length, to, room)
        fn_of(&[I32, I32, I32, I32], &[I32], body(&[], code!(
            has(begun), trap(), i32c(1), put(begun),
            get(0), put(input), get(1), put(length), get(2), put(answer), get(3), put(room), call(entry),
            has(ended), EQZ, trap(), has(given)))),
    ];
    if shell.is_some() {
        functions.push(fn_of(&[I32], &[I32], body(&[], code!(
            get(0), i32c(hidden), has(pages), SUB32, GT32, when(code!(i32c(u32::MAX), RETURN)),
            has(pages), get(0), has(pages), ADD32, put(pages)))));
    } else {
        functions.push(Own { name: Some("alloc"), ..fn_of(&[I32], &[I32], body(&[], code!(get(0), i32c(INPUT_ROOM), GT32, trap(), i32c(INPUT)))) });
        functions.push(Own { name: Some("call"), ..fn_of(&[I32, I32], &[I64], body(&[], code!(
            get(0), i32c(INPUT), NE32, get(1), i32c(INPUT_ROOM), GT32, OR, trap(),
            i64c(i64::from(ANSWER)), i64c(32), SHL64, get(0), get(1), i32c(ANSWER), i32c(ANSWER_ROOM), call(answers), WIDE, OR64))) });
    }
    Host {
        globals: [0, 0, 0, 0, 0, u32::MAX, 0, 0, shell.unwrap_or(0)].iter().map(|n| code!([I32, 1], i32c(*n), [0x0b])).collect(),
        imports: vec![
            body(&[], TRAP.to_vec()),
            body(&[], TRAP.to_vec()),
            body(&[I64], system),
            // maps(size)
            body(&[I32], code!(grow(0, 1), start(1))),
            body(&[], i64c(0)),
            // moves(address, size, new_size)
            body(&[I32], code!(
                grow(2, 3),
                get(1), get(2), get(1), get(2), GT64, EQZ, SELECT, set(1),
                outside(0, 1, start(3)),
                start(3), WRAP, moved, get(0), WRAP, moved, get(1), WRAP, COPY,
                start(3))),
        ],
        own: functions,
        copy: own + 1,
        fill: own + 2,
        entry: own + 3,
        answers,
        grow: own + 5,
        pages,
    }
}

// ---- Code

struct Targets<'t> {
    base: u32,
    copy: Bytes,
    fill: Bytes,
    entry: Bytes,
    size: Bytes,
    grow: Option<Bytes>,
    call: &'t dyn Fn(u32) -> Made<u32>,
    global: &'t dyn Fn(u32) -> Made<u32>,
    type_: &'t dyn Fn(u32) -> Made<u32>,
}

fn rewritten(r: &mut Reader, to: &Targets, out: &mut Bytes) -> Made<()> {
    let memory = "it has another memory";
    while !r.done() {
        let at = r.at;
        let op = r.byte()?;
        match op {
            0x28..=0x3e => {
                let align = r.number()?;
                need(align < 4, "an alignment is no such thing")?;
                let offset = r.number()?.checked_add(to.base).ok_or("an offset is too large")?;
                out.extend_from_slice(&[op, align as u8]);
                out.extend_from_slice(&leb(offset));
            }
            0x3f | 0x40 => {
                need(r.byte()? == 0, memory)?;
                out.extend_from_slice(if op == 0x3f { &to.size } else { to.grow.as_ref().ok_or("it takes memory by itself")? });
            }
            0xfc => match r.number()? {
                10 => {
                    need(r.byte()? == 0 && r.byte()? == 0, memory)?;
                    out.extend_from_slice(&to.copy);
                }
                11 => {
                    need(r.byte()? == 0, memory)?;
                    out.extend_from_slice(&to.fill);
                }
                kind => {
                    need(kind < 8, "it has an instruction that isn't known")?;
                    out.extend_from_slice(&[op, kind as u8]);
                }
            },
            0x02..=0x04 => {
                let t = r.signed(5)?;
                out.push(op);
                out.extend_from_slice(&signed(if t < 0 { t } else { i64::from((to.type_)(u32::try_from(t).map_err(|_| "it names a type that it doesn't have")?)?) }));
            }
            0x10 => {
                out.push(op);
                out.extend_from_slice(&leb((to.call)(r.number()?)?));
            }
            0x11 => {
                let t = (to.type_)(r.number()?)?;
                need(r.number()? == 0, "it has another table")?;
                out.extend_from_slice(&to.entry);
                out.push(op);
                out.extend_from_slice(&leb(t));
                out.push(0);
            }
            0x23 | 0x24 => {
                out.push(op);
                out.extend_from_slice(&leb((to.global)(r.number()?)?));
            }
            _ => {
                match op {
                    0x0c | 0x0d | 0x20..=0x22 => {
                        r.number()?;
                    }
                    0x0e => {
                        for _ in 0..=r.number()? {
                            r.number()?;
                        }
                    }
                    0x41 => {
                        r.signed(5)?;
                    }
                    0x42 => {
                        r.signed(10)?;
                    }
                    0x43 => {
                        r.take(4)?;
                    }
                    0x44 => {
                        r.take(8)?;
                    }
                    0x00 | 0x01 | 0x05 | 0x0b | 0x0f | 0x1a | 0x1b | 0x45..=0xc4 => {}
                    _ => return Err("it has an instruction that isn't known"),
                }
                out.extend_from_slice(&r.bytes[at..r.at]);
            }
        }
    }
    Ok(())
}

// ---- Modules

struct Parsed<'a> {
    sections: [Option<Reader<'a>>; 12],
    types: Vec<FuncType<'a>>,
}
fn constant(s: &mut Reader) -> Made<u32> {
    let why = "a place is no constant";
    need(s.byte()? == 0x41, why)?;
    let n = s.signed(5)? as u32;
    need(s.byte()? == 0x0b, why)?;
    Ok(n)
}
impl<'a> Parsed<'a> {
    fn each<T>(&self, id: usize, mut one: impl FnMut(&mut Reader<'a>) -> Made<T>) -> Made<Vec<T>> {
        let Some(mut s) = self.sections[id] else { return Ok(Vec::new()) };
        let mut items = Vec::new();
        for _ in 0..s.number()? {
            items.push(one(&mut s)?);
        }
        need(s.done(), "a section goes on")?;
        Ok(items)
    }
    fn own(&self) -> Made<Vec<u32>> {
        self.each(3, |s| s.number().and_then(|n| need((n as usize) < self.types.len(), "a function has no type").map(|()| n)))
    }
    fn globals(&self) -> Made<Vec<Bytes>> {
        self.each(6, |s| {
            let (at, why) = (s.at, "a global begins with no constant");
            s.take(2)?;
            match s.byte()? {
                0x41 => s.signed(5).map(drop)?,
                0x42 => s.signed(10).map(drop)?,
                0x43 => s.take(4).map(drop)?,
                0x44 => s.take(8).map(drop)?,
                _ => return Err(why),
            }
            need(s.byte()? == 0x0b, why)?;
            Ok(s.bytes[at..s.at].to_vec())
        })
    }
    fn elements(&self, entries: u32, before: u32, number: &dyn Fn(u32) -> Made<u32>) -> Made<Vec<Bytes>> {
        self.each(9, |s| {
            need(s.byte()? == 0, "it has another table")?;
            let at = constant(s)?;
            let mut items = Vec::new();
            for _ in 0..s.number()? {
                items.push(leb(number(s.number()?)?));
            }
            need(u64::from(at) + items.len() as u64 <= u64::from(entries), "its table is too small")?;
            Ok(code!([0], i32c(at + before), [0x0b], vector(&items)))
        })
    }
    fn code(&self, count: usize, to: &Targets) -> Made<Vec<Bytes>> {
        let items = self.each(10, |s| {
            let mut f = s.part()?;
            for _ in 0..f.number()? {
                f.number()?;
                f.byte()?;
            }
            let mut code = f.bytes[..f.at].to_vec();
            rewritten(&mut f, to, &mut code)?;
            Ok(code!(leb(code.len() as u32), code))
        })?;
        need(items.len() == count, "a function has no code")?;
        Ok(items)
    }
    fn data(&self, pages: u32, base: u32) -> Made<Vec<Bytes>> {
        self.each(11, |s| {
            need(s.byte()? == 0, "it has another memory")?;
            let (at, contents) = (constant(s)?, s.many()?);
            need(u64::from(at) + contents.len() as u64 <= u64::from(pages) * u64::from(PAGE), "its data lie outside its memory")?;
            Ok(code!([0], i32c(at + base), [0x0b], text(contents)))
        })
    }
}
fn read<'a>(file: &'a [u8], known: &[u8], all: bool) -> Made<Parsed<'a>> {
    let mut r = Reader { bytes: file, at: 0 };
    need(r.take(8) == Ok(&[0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]), "it is no WebAssembly module")?;
    let mut it = Parsed { sections: [None; 12], types: Vec::new() };
    let mut last = 0;
    while !r.done() {
        let (id, part) = (r.byte()?, r.part()?);
        if id == 0 && !all {
            continue;
        }
        need(known.contains(&id) && id > last, "it has a section where that can't be")?;
        last = id;
        it.sections[id as usize] = Some(part);
    }
    need(!all || known.iter().all(|id| it.sections[*id as usize].is_some()), "it lacks a section")?;
    it.types = it.each(1, |s| {
        need(s.byte()? == 0x60, "it has a type of another kind")?;
        Ok((s.many()?, s.many()?))
    })?;
    Ok(it)
}
fn below(x: u32, n: usize, why: &'static str) -> Made<u32> {
    need((x as usize) < n, why).map(|()| x)
}
const NO_FUNCTION: &str = "it names a function that it doesn't have";
const NO_GLOBAL: &str = "it names a global that it doesn't have";
const NO_TYPE: &str = "it names a type that it doesn't have";

struct Shell<'a> {
    it: Parsed<'a>,
    own: Vec<u32>,
    pages: u32,
    entries: u32,
    /// What it shows, by its own numbers.
    shown: Vec<(&'static str, u32)>,
    /// Its imports: None for the program, and those of WASI, each with the number of its type.
    asks: Vec<Option<(&'a [u8], u32)>>,
}
fn shell_of(file: &[u8]) -> Made<Shell<'_>> {
    let it = read(file, &[1, 2, 3, 4, 5, 6, 7, 9, 10, 11], false)?;
    let why = "the shell has to ask for `proved` `answer(i32, i32, i32, i32) -> i32`, and for nothing else but WASI";
    let asks = it.each(2, |s| {
        let (from, name) = (s.many()?, s.many()?);
        need(s.byte()? == 0, why)?;
        let t = s.number()?;
        let asked = *it.types.get(t as usize).ok_or(why)?;
        if from == WASI {
            need(!name.is_empty() && name.iter().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_')), "WASI has no function of such a name")?;
            return Ok(Some((name, t)));
        }
        need(from == b"proved" && name == b"answer" && asked == (&[I32; 4], &[I32]), why)?;
        Ok(None)
    })?;
    need(asks.iter().filter(|a| a.is_none()).count() == 1, why)?;
    let limits = |id: usize, kind: Option<u8>| {
        it.each(id, |s| {
            if let Some(kind) = kind {
                need(s.byte()? == kind, "the shell has another table")?;
            }
            let flag = s.byte()?;
            need(flag < 2, "the shell has another memory")?;
            let least = s.number()?;
            if flag == 1 {
                s.number()?;
            }
            Ok(least)
        })
    };
    let (tables, memories) = (limits(4, Some(0x70))?, limits(5, None)?);
    need(tables.len() < 2 && memories.len() == 1, "the shell has to have one memory, and one table at most")?;
    let exports = it.each(7, |s| Ok((s.many()?, s.byte()?, s.number()?)))?;
    let own = it.own()?;
    let named = |name: &'static str, t: FuncType| {
        let why = "the shell doesn't show what it has to";
        let (_, kind, x) = *exports.iter().rev().find(|e| e.0 == name.as_bytes()).ok_or(why)?;
        let type_ = (x as usize).checked_sub(asks.len()).and_then(|k| own.get(k)).ok_or(why)?;
        need(kind == 0 && it.types[*type_ as usize] == t, why)?;
        Ok((name, x))
    };
    need(exports.iter().any(|e| e.0 == b"memory"), "the shell shows no memory")?;
    let shown = if asks.len() > 1 { vec![named("_start", (&[], &[]))?] } else { vec![named("alloc", (&[I32], &[I32]))?, named("call", (&[I32, I32], &[I64]))?] };
    Ok(Shell { own, pages: memories[0], entries: tables.first().copied().unwrap_or(0), shown, asks, it })
}

const HOST_TYPES: [(&[u8], &[u8]); 6] =
    [(&[], &[]), (&[], &[]), (&[I64; 7], &[I64]), (&[I64], &[I64]), (&[I64; 2], &[I64]), (&[I64; 3], &[I64])];

/// The contract, or the WASI command, that a program and what stands around it make together.
pub fn link(program: &[u8], around: Option<&[u8]>) -> Made<Bytes> {
    let it = read(program, &[1, 2, 3, 4, 6, 7, 9, 10, 11], true)?;
    let shell = around.map(shell_of).transpose()?;
    let another = "its host is another one";
    need(it.types.get(..6) == Some(&HOST_TYPES[..]), another)?;
    let mut imports = it.sections[2].ok_or(another)?;
    need(imports.number()? == 7, another)?;
    for name in *b"012345m" {
        need(imports.many()? == b"host" && imports.many()? == [name], another)?;
        if name != b'm' {
            need(imports.byte()? == 0 && imports.number()? == u32::from(name - b'0'), another)?;
        }
    }
    need(imports.byte()? == 2 && imports.byte()? == 1, "it has another memory")?;
    let pages = imports.number()?;
    imports.number()?;
    need(imports.done(), another)?;
    let hidden = match &shell {
        Some(shell) => shell.pages.checked_add(SHELL_ROOM).ok_or("the shell takes too much memory")?,
        None => BARE_PAGES,
    };
    need(u64::from(hidden) + u64::from(pages) <= u64::from(DEVICE_PAGES), "it begins with more memory than it may have")?;
    let base = hidden * PAGE;

    let own = it.own()?;
    let functions = 6 + own.len();
    need(own.last().is_some_and(|t| it.types[*t as usize] == (&[][..], &[][..])), "it has nothing to begin with")?;
    let mut table = it.sections[4].ok_or(another)?;
    need(table.byte()? == 1 && table.byte()? == 0x70 && table.byte()? == 0, "it has another table")?;
    let entries = table.number()?;
    need(table.done(), "it has another table")?;
    let before = shell.as_ref().map_or(0, |s| s.entries);
    let all_entries = before.checked_add(entries).ok_or("its table is too large")?;
    let globals = it.globals()?;
    // What stays an import has the first numbers of the whole
    let outside: Vec<(&[u8], u32)> = shell.iter().flat_map(|s| s.asks.iter().flatten().copied()).collect();
    let inside = (outside.len() + functions) as u32;
    let moved = |x: u32| below(x, functions, NO_FUNCTION).map(|x| outside.len() as u32 + x);
    let mine = host(inside, globals.len() as u32, hidden, before, entries, shell.as_ref().map(|s| s.pages));
    let code = it.code(own.len(), &Targets {
        base,
        copy: call(mine.copy),
        fill: call(mine.fill),
        entry: call(mine.entry),
        size: code!(SIZE, i32c(hidden), SUB32),
        grow: None,
        call: &moved,
        global: &|x| below(x, globals.len(), NO_GLOBAL),
        type_: &|x| below(x, it.types.len(), NO_TYPE),
    })?;

    let first = inside + mine.own.len() as u32;
    let own_types = (it.types.len() + mine.own.len()) as u32;
    let own_globals = (globals.len() + mine.globals.len()) as u32;
    let mut types: Vec<Bytes> = it.types.iter().copied().chain(mine.own.iter().map(|f| (f.parameters, f.results))).map(func_type).collect();
    let mut all_own: Vec<Bytes> = (0..6).chain(own.iter().copied()).chain((0..mine.own.len()).map(|k| (it.types.len() + k) as u32)).map(leb).collect();
    let mut all_globals = [globals.clone(), mine.globals].concat();
    let mut all_code = [mine.imports, code, mine.own.iter().map(|f| f.body.clone()).collect()].concat();
    let (mut elements, mut data) = (Vec::new(), Vec::new());
    let mut shown: Vec<(&str, u32)> = mine.own.iter().enumerate().filter_map(|(k, f)| f.name.map(|name| (name, inside + k as u32))).collect();
    if let Some(shell) = &shell {
        let theirs = &shell.it;
        let number = |x: u32| {
            below(x, shell.asks.len() + shell.own.len(), NO_FUNCTION)?;
            Ok(match shell.asks.get(x as usize) {
                None => first + x - shell.asks.len() as u32,
                Some(None) => mine.answers,
                Some(Some(_)) => shell.asks[..x as usize].iter().flatten().count() as u32,
            })
        };
        let kept = theirs.globals()?;
        types.extend(theirs.types.iter().copied().map(func_type));
        all_own.extend(shell.own.iter().map(|x| leb(own_types + x)));
        elements = theirs.elements(before, 0, &number)?;
        data = theirs.data(shell.pages, 0)?;
        all_code.extend(theirs.code(shell.own.len(), &Targets {
            base: 0,
            copy: COPY.to_vec(),
            fill: FILL.to_vec(),
            entry: Vec::new(),
            size: has(mine.pages),
            grow: Some(call(mine.grow)),
            call: &number,
            global: &|x| below(x, kept.len(), NO_GLOBAL).map(|x| own_globals + x),
            type_: &|x| below(x, theirs.types.len(), NO_TYPE).map(|x| own_types + x),
        })?);
        all_globals.extend(kept);
        shown = shell.shown.iter().map(|(name, x)| number(*x).map(|x| (*name, x))).collect::<Made<_>>()?;
    }
    elements.extend(it.elements(entries, before, &moved)?);
    data.extend(it.data(pages, base)?);

    let mut out = vec![0, 0x61, 0x73, 0x6d, 1, 0, 0, 0];
    let mut section = |id: u8, items: &[Bytes]| {
        let all = vector(items);
        out.extend_from_slice(&code!([id], text(&all)));
    };
    section(1, &types);
    if !outside.is_empty() {
        section(2, &outside.iter().map(|(name, t)| code!(text(WASI), text(name), [0], leb(own_types + t))).collect::<Vec<_>>());
    }
    section(3, &all_own);
    section(4, &[code!([0x70, 0], leb(all_entries))]);
    section(5, &[code!([1], leb(hidden + pages), leb(DEVICE_PAGES))]);
    section(6, &all_globals);
    section(7, &core::iter::once(code!(text(b"memory"), [2, 0])).chain(shown.iter().map(|(name, x)| code!(text(name.as_bytes()), [0], leb(*x)))).collect::<Vec<_>>());
    section(9, &elements);
    section(10, &all_code);
    section(11, &data);
    Ok(out)
}
