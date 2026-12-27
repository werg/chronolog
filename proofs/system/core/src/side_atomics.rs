//! The atomic instructions of a library that a program loads, made plain ones: byte for byte what
//! `lowerWasmThreads(bytes, 'side')` of `packages/materializer/src/wasm-threads-lowering.ts` makes. Threads take turns, and no
//! other runs between two instructions of one, so a load and a store do what an instruction that reads and writes does.
//!
//! Refused, as there: a library that waits or wakes by itself, and one with a shared memory.
//! Those are [`Unloadable::Refused`], with the runtime's word for it.

use crate::dylink::{read_sections, Unloadable};
use crate::meter::{encode_s64, encode_u32, skip_immediates, Reader, Rejected};
use alloc::string::String;
use alloc::vec::Vec;

const I32: u8 = 0x7f;
const I64: u8 = 0x7e;

/// Each width of an atomic instruction, in the order of the opcodes: its type, its plain load and store, and their alignment.
const WIDTHS: [(u8, u8, u8, u8); 7] =
    [(I32, 0x28, 0x36, 2), (I64, 0x29, 0x37, 3), (I32, 0x2d, 0x3a, 0), (I32, 0x2f, 0x3b, 1), (I64, 0x31, 0x3c, 0), (I64, 0x33, 0x3d, 1), (I64, 0x35, 0x3e, 2)];
/// `add`, `sub`, `and`, `or`, `xor` of either type; then come `xchg` and `cmpxchg`.
const OPERATIONS: [(u8, u8); 5] = [(0x6a, 0x7c), (0x6b, 0x7d), (0x71, 0x83), (0x72, 0x84), (0x73, 0x85)];
const FENCE: u32 = 3;
const LOAD: u32 = 0x10;
const STORE: u32 = 0x17;
const RMW: u32 = 0x1e;
const LAST: u32 = 0x4e;

type R<T> = Result<T, Rejected>;
fn no<T>(why: &str) -> R<T> {
    Err(Rejected(why.into()))
}

/// Reads past the immediates of `op`, an atomic one too: the pass for exceptions leaves those as they are.
pub(crate) fn skip_any(r: &mut Reader, op: u8) -> R<i64> {
    if op != 0xfe {
        return skip_immediates(r, op);
    }
    if r.u32()? == FENCE {
        r.byte()?;
    } else {
        r.u32()?;
        r.u32()?;
    }
    Ok(-1)
}

/// The locals that a function gets for this: its `n`th of a type.
struct Added {
    before: u32,
    keys: Vec<(u8, u8)>,
}
impl Added {
    fn local(&mut self, ty: u8, n: u8) -> u32 {
        let at = self.keys.iter().position(|key| *key == (ty, n)).unwrap_or_else(|| {
            self.keys.push((ty, n));
            self.keys.len() - 1
        });
        self.before + at as u32
    }
}

/// What an instruction that reads and writes becomes.
fn exchange(out: &mut Vec<u8>, sub: u32, offset: u32, added: &mut Added) {
    let (ty, load, store, align) = WIDTHS[((sub - RMW) % 7) as usize];
    let (operation, wide) = (((sub - RMW) / 7) as usize, ty == I64);
    let (address, old, operand) = (added.local(I32, 0), added.local(ty, 1), added.local(ty, 2));
    let local = |out: &mut Vec<u8>, op: u8, l: u32| {
        out.push(op);
        encode_u32(out, l);
    };
    let access = |out: &mut Vec<u8>, op: u8| {
        out.extend([op, align]);
        encode_u32(out, offset);
    };
    const GET: u8 = 0x20;
    const SET: u8 = 0x21;
    const TEE: u8 = 0x22;
    local(out, SET, operand);
    if operation == 6 {
        let expected = added.local(ty, 3);
        local(out, SET, expected);
        local(out, TEE, address);
        access(out, load);
        local(out, TEE, old);
        local(out, GET, expected);
        // Of what is expected, only as many bits count as are read
        let bits = 8u32 << align;
        if bits != if wide { 64 } else { 32 } {
            out.push(if wide { 0x42 } else { 0x41 });
            encode_s64(out, (1i64 << bits) - 1);
            out.push(if wide { 0x83 } else { 0x71 });
        }
        out.extend([if wide { 0x51 } else { 0x46 }, 0x04, 0x40]);
        local(out, GET, address);
        local(out, GET, operand);
        access(out, store);
        out.push(0x0b);
    } else {
        local(out, TEE, address);
        local(out, GET, address);
        access(out, load);
        if operation == 5 {
            local(out, SET, old);
            local(out, GET, operand);
        } else {
            local(out, TEE, old);
            local(out, GET, operand);
            out.push(if wide { OPERATIONS[operation].1 } else { OPERATIONS[operation].0 });
        }
        access(out, store);
    }
    local(out, GET, old);
}

fn skip_locals(r: &mut Reader) -> R<(u32, u64)> {
    let (groups, mut locals) = (r.u32()?, 0u64);
    for _ in 0..groups {
        locals += u64::from(r.u32()?);
        r.byte()?;
    }
    Ok((groups, locals))
}

fn has_atomics(code: &[u8]) -> R<bool> {
    if !code.contains(&0xfe) {
        return Ok(false);
    }
    let mut r = Reader::new(code);
    for _ in 0..r.u32()? {
        let end = r.u32()? as usize + r.pos;
        skip_locals(&mut r)?;
        while r.pos < end {
            let op = r.byte()?;
            if op == 0xfe {
                return Ok(true);
            }
            skip_immediates(&mut r, op)?;
        }
    }
    Ok(false)
}

/// Copies a constant expression, the numbers of its functions in their shortest form.
fn constant(r: &mut Reader, out: &mut Vec<u8>) -> R<()> {
    loop {
        let (start, op) = (r.pos, r.byte()?);
        if op == 0xd2 {
            out.push(op);
            encode_u32(out, r.u32()?);
        } else {
            if op == 0xfd {
                if r.u32()? != 12 {
                    return no("constant_opcode");
                }
                r.skip(16)?;
            } else {
                skip_immediates(r, op)?;
            }
            out.extend_from_slice(&r.bytes[start..r.pos]);
        }
        if op == 0x0b {
            return Ok(());
        }
    }
}

/// The function's body without its atomic instructions. `params`: how many it has.
fn body(r: &mut Reader, end: usize, params: u32, imported: u32) -> R<Vec<u8>> {
    let head = r.pos;
    let (groups, locals) = skip_locals(r)?;
    let mut at = Reader::new(r.bytes);
    at.pos = head;
    at.u32()?;
    let declared = &r.bytes[at.pos..r.pos];
    let Ok(before) = u32::try_from(locals + u64::from(params)) else { return no("function_body") };
    let (mut added, mut code, mut copied) = (Added { before, keys: Vec::new() }, Vec::new(), r.pos);
    while r.pos < end {
        let (start, op) = (r.pos, r.byte()?);
        let mut by = Vec::new();
        match op {
            0x10 | 0xd2 => {
                let f = r.u32()?;
                if f < imported {
                    continue;
                }
                by.push(op);
                encode_u32(&mut by, f);
            }
            0xfe => {
                let sub = r.u32()?;
                if sub == FENCE {
                    r.byte()?;
                } else {
                    if sub > LAST || (sub > FENCE && sub < LOAD) {
                        return no("atomic_opcode");
                    }
                    let (align, offset) = (r.u32()?, r.u32()?);
                    if sub < LOAD {
                        return no("side_atomic_wait");
                    } else if sub < RMW {
                        by.push(if sub < STORE { WIDTHS[(sub - LOAD) as usize].1 } else { WIDTHS[(sub - STORE) as usize].2 });
                        encode_u32(&mut by, align);
                        encode_u32(&mut by, offset);
                    } else {
                        exchange(&mut by, sub, offset, &mut added);
                    }
                }
            }
            0xfc if r.peek() == Some(8) => return no("side_passive_segment"),
            _ => {
                // A segment that is dropped is still there
                if skip_immediates(r, op)? != 9 || op != 0xfc {
                    continue;
                }
            }
        }
        code.extend_from_slice(&r.bytes[copied..start]);
        code.extend(by);
        copied = r.pos;
    }
    if r.pos != end {
        return no("function_body");
    }
    code.extend_from_slice(&r.bytes[copied..end]);
    let mut out = Vec::new();
    encode_u32(&mut out, groups + added.keys.len() as u32);
    out.extend_from_slice(declared);
    out.extend(added.keys.iter().flat_map(|(ty, _)| [1, *ty]));
    out.extend(code);
    Ok(out)
}

/// What `lowerWasmThreads` says of a library that it refuses. Anything else that is wrong with one, the runtime may find elsewhere.
const REFUSALS: [&str; 2] = ["side_shared_memory", "side_atomic_wait"];

/// `prepared` itself if it has no atomic instructions.
pub fn lower_side_atomics(prepared: Vec<u8>) -> Result<Vec<u8>, Unloadable> {
    let sections = read_sections(&prepared).map_err(Unloadable::Unlike)?;
    let of = |id: u8| sections.iter().find(|s| s.id == id).map(|s| s.body);
    let made = || -> R<Option<Vec<u8>>> {
        if !of(10).map_or(Ok(false), has_atomics)? {
            return Ok(None);
        }
        // A start function and a memory of its own are none that the linker takes
        if of(5).is_some_and(|b| b != [0]) || of(8).is_some() {
            return no("side_memory_or_start");
        }
        let (mut imports, mut imported) = (Vec::new(), 0u32);
        let mut r = Reader::new(of(2).unwrap_or(&[0]));
        let count = r.u32()?;
        for _ in 0..count {
            let start = r.pos;
            r.name()?;
            r.name()?;
            match r.byte()? {
                0 => {
                    r.u32()?;
                    imported += 1;
                }
                kind @ (1 | 2) => {
                    if kind == 1 {
                        r.byte()?;
                    }
                    let flags = r.byte()?;
                    r.u32()?;
                    if flags & 1 != 0 {
                        r.u32()?;
                    }
                    if kind == 2 && flags & 2 != 0 {
                        return no("side_shared_memory");
                    }
                }
                3 => r.skip(2)?,
                _ => return no("import_kind"),
            }
            imports.extend_from_slice(&r.bytes[start..r.pos]);
        }
        let mut params = Vec::new();
        let mut r = Reader::new(of(1).unwrap_or(&[0]));
        let types = r.u32()?;
        let types_at = r.pos;
        for _ in 0..types {
            if r.byte()? != 0x60 {
                return no("type_form");
            }
            params.push(r.vector()?.len() as u32);
            r.vector()?;
        }
        let mut out = b"\0asm\x01\0\0\0".to_vec();
        let mut section = |id: u8, body: &[u8]| {
            out.push(id);
            encode_u32(&mut out, body.len() as u32);
            out.extend_from_slice(body);
        };
        let numbered = |n: u32, rest: &[u8]| {
            let mut b = Vec::new();
            encode_u32(&mut b, n);
            b.extend_from_slice(rest);
            b
        };
        // The pass has three types for the functions that it adds to a program. A library gets the types, though none of the functions
        let mut b = numbered(types + 3, &of(1).unwrap_or(&[0])[types_at..]);
        b.extend([0x60, 2, I32, I64, 1, I32, 0x60, 2, I32, I32, 1, I32, 0x60, 0, 0]);
        section(1, &b);
        section(2, &numbered(count, &imports));
        let functions = of(3).unwrap_or(&[0]);
        let mut type_of = Reader::new(functions);
        let own = type_of.u32()?;
        section(3, &numbered(own, &functions[type_of.pos..]));
        for id in [4, 5] {
            if let Some(b) = of(id) {
                section(id, b);
            }
        }
        if let Some(b) = of(6) {
            let (mut r, mut b) = (Reader::new(b), Vec::new());
            let n = r.u32()?;
            encode_u32(&mut b, n);
            for _ in 0..n {
                b.extend([r.byte()?, r.byte()?]);
                constant(&mut r, &mut b)?;
            }
            section(6, &b);
        }
        let (mut r, mut b) = (Reader::new(of(7).unwrap_or(&[0])), Vec::new());
        let n = r.u32()?;
        encode_u32(&mut b, n);
        for _ in 0..n {
            let name = r.vector()?;
            encode_u32(&mut b, name.len() as u32);
            b.extend_from_slice(name);
            b.push(r.byte()?);
            encode_u32(&mut b, r.u32()?);
        }
        section(7, &b);
        if let Some(b) = of(9) {
            let (mut r, mut b) = (Reader::new(b), Vec::new());
            let n = r.u32()?;
            encode_u32(&mut b, n);
            for _ in 0..n {
                let flags = r.u32()?;
                if flags > 7 {
                    return no("element_flags");
                }
                encode_u32(&mut b, flags);
                if flags & 1 == 0 {
                    if flags & 2 != 0 {
                        encode_u32(&mut b, r.u32()?);
                    }
                    constant(&mut r, &mut b)?;
                }
                if flags & 3 != 0 {
                    b.push(r.byte()?);
                }
                let items = r.u32()?;
                encode_u32(&mut b, items);
                for _ in 0..items {
                    if flags & 4 != 0 {
                        constant(&mut r, &mut b)?;
                    } else {
                        encode_u32(&mut b, r.u32()?);
                    }
                }
            }
            section(9, &b);
        }
        if let Some(b) = of(12) {
            section(12, b);
        }
        let (mut r, mut b) = (Reader::new(of(10).unwrap_or(&[0])), Vec::new());
        if r.u32()? != own {
            return no("function_count");
        }
        encode_u32(&mut b, own);
        for _ in 0..own {
            let end = r.u32()? as usize + r.pos;
            let Some(&params) = params.get(type_of.u32()? as usize) else { return no("type_index") };
            let function = body(&mut r, end, params, imported)?;
            encode_u32(&mut b, function.len() as u32);
            b.extend(function);
        }
        section(10, &b);
        if let Some(b) = of(11) {
            section(11, b);
        }
        Ok(Some(out))
    };
    let made = made().map_err(|Rejected(why)| {
        let why = String::from(why);
        if REFUSALS.contains(&why.as_str()) { Unloadable::Refused(alloc::format!("WASM_MODULE_REJECTED:{why}")) } else { Unloadable::Unlike(why) }
    })?;
    match made {
        Some(out) => Ok(out),
        None => Ok(prepared),
    }
}
