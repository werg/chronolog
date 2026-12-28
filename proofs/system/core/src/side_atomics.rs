//! The atomic instructions of a library that a program loads, made plain ones: byte for byte what
//! `lowerWasmThreads(bytes, 'side')` of `packages/materializer/src/wasm-threads-lowering.ts` makes. Threads take turns, and no
//! other runs between two instructions of one, so a load and a store do what an instruction that reads and writes does.
//!
//! Refused, as there: a library that waits or wakes by itself, and one with a shared memory.
//! Those are [`Unloadable::Refused`], with the runtime's word for it.

use crate::dylink::{read_sections, Unloadable};
use crate::meter::{encode_s64, encode_u32, skip_immediates, validate_any, Reader, Rejected};
use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

const I32: u8 = 0x7f;
const I64: u8 = 0x7e;
const SHARED: u8 = 2;
const NOTIFY: u32 = 0;
const WAIT32: u32 = 1;
const WAIT64: u32 = 2;
const INIT: u32 = 0x100;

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

/// Copies a constant expression, shifting function indices `>= imported` by `shift`.
fn constant_shifted(r: &mut Reader, out: &mut Vec<u8>, imported: u32, shift: u32) -> R<()> {
    loop {
        let (start, op) = (r.pos, r.byte()?);
        if op == 0xd2 {
            out.push(op);
            let f = r.u32()?;
            encode_u32(out, if f < imported { f } else { f + shift });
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

fn imported_shared(r: &mut Reader) -> R<bool> {
    let kind = r.byte()?;
    match kind {
        0 => {
            r.u32()?;
            Ok(false)
        }
        1 | 2 => {
            if kind == 1 {
                r.byte()?;
            }
            let flags = r.byte()?;
            r.u32()?;
            if flags & 1 != 0 {
                r.u32()?;
            }
            Ok(kind == 2 && flags & SHARED != 0)
        }
        3 => {
            r.skip(2)?;
            Ok(false)
        }
        _ => no("import_kind"),
    }
}

/// Whether a module has a shared memory, as every program built for `wasm32-wasip1-threads`.
pub fn has_wasm_threads(bytes: &[u8]) -> R<bool> {
    for s in read_sections(bytes).map_err(Rejected)? {
        let mut r = Reader::new(s.body);
        if s.id == 5 {
            if r.u32()? > 0 && r.byte()? & SHARED != 0 {
                return Ok(true);
            }
        } else if s.id == 2 {
            for _ in 0..r.u32()? {
                r.name()?;
                r.name()?;
                if r.peek() == Some(4) {
                    return Ok(false);
                }
                if imported_shared(&mut r)? {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

struct Helper {
    params: Vec<u8>,
    result: Option<u8>,
    code: Vec<u8>,
}

fn helper_of(sub: u32, host_wait: u32, host_wake: u32) -> R<Helper> {
    if sub >= INIT {
        let mut code = vec![0x20, 0, 0x20, 1, 0x20, 2, 0xfc, 8];
        encode_u32(&mut code, sub - INIT);
        code.push(0);
        return Ok(Helper { params: vec![I32, I32, I32], result: None, code });
    }
    let at = |offset: u8| [0x20, 0, 0x20, offset, 0x6a, 0x22, 0];
    if sub == NOTIFY {
        let mut code = at(2).to_vec();
        code.extend([0x20, 1, 0x10]);
        encode_u32(&mut code, host_wake);
        return Ok(Helper { params: vec![I32, I32, I32], result: Some(I32), code });
    }
    if sub == WAIT32 || sub == WAIT64 {
        let wide = sub == WAIT64;
        let mut code = at(3).to_vec();
        code.extend([
            if wide { 0x29 } else { 0x28 },
            if wide { 3 } else { 2 },
            0,
            0x20,
            1,
            if wide { 0x52 } else { 0x47 },
            0x04,
            0x40,
            0x41,
            1,
            0x0f,
            0x0b,
            0x20,
            0,
            0x20,
            2,
            0x10,
        ]);
        encode_u32(&mut code, host_wait);
        return Ok(Helper { params: vec![I32, if wide { I64 } else { I32 }, I64, I32], result: Some(I32), code });
    }
    no("atomic_opcode")
}

/// Lowers `wasm32-wasip1-threads` to plain Wasm (for programs) or lowers atomic instructions of a library (`side = true`).
/// Byte-for-byte identical to `lowerWasmThreads` in TypeScript.
pub fn lower_threads(bytes: &[u8], side: bool) -> R<Cow<'_, [u8]>> {
    if !side && !has_wasm_threads(bytes)? {
        return Ok(Cow::Borrowed(bytes));
    }
    let sections = read_sections(bytes).map_err(Rejected)?;
    let of = |id: u8| sections.iter().find(|s| s.id == id).map(|s| s.body);
    if side && !of(10).map_or(Ok(false), has_atomics)? {
        return Ok(Cow::Borrowed(bytes));
    }
    if side && has_wasm_threads(bytes)? {
        return no("side_shared_memory");
    }
    let count = |id: u8| -> R<u32> {
        match of(id) {
            None => Ok(0),
            Some(b) => Reader::new(b).u32(),
        }
    };
    let name_of = |out: &mut Vec<u8>, s: &str| {
        encode_u32(out, s.len() as u32);
        out.extend_from_slice(s.as_bytes());
    };
    let memory_of = |r: &mut Reader| -> R<Vec<u8>> {
        let flags = r.byte()?;
        let min = r.u32()?;
        if flags & 1 == 0 {
            return no("shared_memory_unbounded");
        }
        let max = r.u32()?;
        let mut m = vec![1, 1];
        encode_u32(&mut m, min);
        encode_u32(&mut m, max);
        Ok(m)
    };

    let mut imports = Vec::new();
    let (mut imported_functions, mut kept) = (0u32, 0u32);
    let mut memory: Option<Vec<u8>> = None;
    if let Some(b) = of(2) {
        let mut r = Reader::new(b);
        for _ in 0..r.u32()? {
            let start = r.pos;
            let module = r.name()?;
            let name = r.name()?;
            let described = r.pos;
            let kind = r.peek().ok_or_else(|| Rejected("unexpected_end".into()))?;
            if kind == 2 && !side {
                if memory.is_some() {
                    return no("multi_memory");
                }
                r.byte()?;
                memory = Some(memory_of(&mut r)?);
                continue;
            }
            imported_shared(&mut r)?;
            kept += 1;
            if kind == 0 {
                imported_functions += 1;
            }
            if kind == 0 && module == "wasi" && name == "thread-spawn" {
                name_of(&mut imports, "wasi_ext");
                name_of(&mut imports, "thread_start");
                imports.extend_from_slice(&r.bytes[described..r.pos]);
            } else {
                imports.extend_from_slice(&r.bytes[start..r.pos]);
            }
        }
    }
    if let Some(b) = of(5) {
        let mut r = Reader::new(b);
        let n = r.u32()?;
        if n > 0 {
            if n > 1 || memory.is_some() {
                return no("multi_memory");
            }
            memory = Some(memory_of(&mut r)?);
        }
    }

    let functions = count(3)?;
    let types = count(1)?;
    let (host_wait, host_wake) = (imported_functions, imported_functions + 1);
    let shift: u32 = if side { 0 } else { 2 };
    let moved = |f: u32| if f < imported_functions { f } else { f + shift };
    let mut helper_keys: Vec<u32> = Vec::new();
    let first_own = imported_functions + shift + functions;
    let mut helper = |sub: u32| -> R<u32> {
        if side {
            return no(if sub >= INIT { "side_passive_segment" } else { "side_atomic_wait" });
        }
        if let Some(pos) = helper_keys.iter().position(|&k| k == sub) {
            return Ok(first_own + pos as u32);
        }
        let idx = first_own + helper_keys.len() as u32;
        helper_keys.push(sub);
        Ok(idx)
    };

    // Parameter counts of each function type
    let mut params = Vec::new();
    let types_body = of(1).ok_or_else(|| Rejected("type_index".into()))?;
    let types_rest = {
        let mut r = Reader::new(types_body);
        let n = r.u32()?;
        let rest_at = r.pos;
        for _ in 0..n {
            if r.byte()? != 0x60 {
                return no("type_form");
            }
            params.push(r.vector()?.len() as u32);
            r.vector()?;
        }
        &types_body[rest_at..]
    };

    // Function bodies
    let mut code = Vec::new();
    {
        let mut r = Reader::new(of(10).unwrap_or(&[0]));
        if r.u32()? != functions {
            return no("function_count");
        }
        let mut type_of = Reader::new(of(3).unwrap_or(&[0]));
        type_of.u32()?;
        for _ in 0..functions {
            let size = r.u32()? as usize;
            let end = r.pos + size;
            let head = r.pos;
            let (groups, locals) = skip_locals(&mut r)?;
            let mut at = Reader::new(r.bytes);
            at.pos = head;
            at.u32()?;
            let declared = &r.bytes[at.pos..r.pos];
            let Some(&p) = params.get(type_of.u32()? as usize) else { return no("type_index") };
            let Ok(before) = u32::try_from(locals + u64::from(p)) else { return no("function_body") };
            let (mut added, mut body_out, mut copied) = (Added { before, keys: Vec::new() }, Vec::new(), r.pos);
            while r.pos < end {
                let (start, op) = (r.pos, r.byte()?);
                let mut by = Vec::new();
                match op {
                    0x10 | 0xd2 => {
                        let f = r.u32()?;
                        if f < imported_functions {
                            continue;
                        }
                        by.push(op);
                        encode_u32(&mut by, moved(f));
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
                            if sub >= LOAD && sub < RMW {
                                by.push(if sub < STORE { WIDTHS[(sub - LOAD) as usize].1 } else { WIDTHS[(sub - STORE) as usize].2 });
                                encode_u32(&mut by, align);
                                encode_u32(&mut by, offset);
                            } else if sub >= RMW {
                                exchange(&mut by, sub, offset, &mut added);
                            } else {
                                let h = helper(sub)?;
                                by.push(0x41);
                                encode_s64(&mut by, i64::from(offset as i32));
                                by.push(0x10);
                                encode_u32(&mut by, h);
                            }
                        }
                    }
                    0xfc if r.peek() == Some(8) => {
                        r.byte()?;
                        let segment = r.u32()?;
                        r.byte()?;
                        let h = helper(INIT + segment)?;
                        by.push(0x10);
                        encode_u32(&mut by, h);
                    }
                    _ => {
                        if skip_immediates(&mut r, op)? != 9 || op != 0xfc {
                            continue;
                        }
                    }
                }
                body_out.extend_from_slice(&r.bytes[copied..start]);
                body_out.extend(by);
                copied = r.pos;
            }
            if r.pos != end {
                return no("function_body");
            }
            body_out.extend_from_slice(&r.bytes[copied..end]);
            let mut fn_out = Vec::new();
            encode_u32(&mut fn_out, groups + added.keys.len() as u32);
            fn_out.extend_from_slice(declared);
            fn_out.extend(added.keys.iter().flat_map(|(ty, _)| [1, *ty]));
            fn_out.extend(body_out);
            encode_u32(&mut code, fn_out.len() as u32);
            code.extend(fn_out);
        }
    }

    let start = match of(8) {
        None => None,
        Some(b) => Some(moved(Reader::new(b).u32()?)),
    };
    let own: Vec<Helper> = helper_keys.iter().map(|&sub| helper_of(sub, host_wait, host_wake)).collect::<R<_>>()?;
    let mut entries: Vec<u32> = Vec::new();
    let mut exported = Vec::new();
    let (mut exports, mut exports_memory) = (0u32, false);
    if let Some(b) = of(7) {
        let mut r = Reader::new(b);
        for _ in 0..r.u32()? {
            let name = r.name()?;
            let kind = r.byte()?;
            let mut index = r.u32()?;
            if kind == 0 {
                index = moved(index);
            }
            if kind == 0 && start.is_some() && (name == "_start" || name == "_initialize") {
                let wrapper_idx = first_own + own.len() as u32 + entries.len() as u32;
                entries.push(index);
                index = wrapper_idx;
            }
            if kind == 2 && name == "memory" {
                exports_memory = true;
            }
            name_of(&mut exported, name);
            exported.push(kind);
            encode_u32(&mut exported, index);
            exports += 1;
        }
    }
    if !side && start.is_some() && entries.is_empty() {
        return no("start_without_entry");
    }
    if !side && !exports_memory {
        name_of(&mut exported, "memory");
        exported.extend([2, 0]);
        exports += 1;
    }

    let (wait_type, wake_type, entry_type, own_type) = (types, types + 1, types + 2, types + 3);
    let mut type_sec = Vec::new();
    encode_u32(&mut type_sec, own_type + own.len() as u32);
    type_sec.extend_from_slice(types_rest);
    type_sec.extend([0x60, 2, I32, I64, 1, I32, 0x60, 2, I32, I32, 1, I32, 0x60, 0, 0]);
    for h in &own {
        type_sec.push(0x60);
        encode_u32(&mut type_sec, h.params.len() as u32);
        type_sec.extend_from_slice(&h.params);
        if let Some(res) = h.result {
            type_sec.extend([1, res]);
        } else {
            type_sec.push(0);
        }
    }
    if !side {
        name_of(&mut imports, "wasi_ext");
        name_of(&mut imports, "futex_wait");
        imports.push(0);
        encode_u32(&mut imports, wait_type);
        name_of(&mut imports, "wasi_ext");
        name_of(&mut imports, "futex_wake");
        imports.push(0);
        encode_u32(&mut imports, wake_type);
    }
    for h in &own {
        let mut body_bytes = vec![0];
        body_bytes.extend_from_slice(&h.code);
        body_bytes.push(0x0b);
        encode_u32(&mut code, body_bytes.len() as u32);
        code.extend(body_bytes);
    }
    if let Some(s_fn) = start {
        for &calls in &entries {
            let mut body_bytes = vec![0, 0x10];
            encode_u32(&mut body_bytes, s_fn);
            body_bytes.push(0x10);
            encode_u32(&mut body_bytes, calls);
            body_bytes.push(0x0b);
            encode_u32(&mut code, body_bytes.len() as u32);
            code.extend(body_bytes);
        }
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

    for id in [1u8, 2, 3, 4, 5, 6, 7, 9, 12, 10, 11] {
        match id {
            1 => section(1, &type_sec),
            2 => section(2, &numbered(kept + shift, &imports)),
            3 => {
                let mut f_sec = Vec::new();
                encode_u32(&mut f_sec, functions + own.len() as u32 + entries.len() as u32);
                if let Some(b) = of(3) {
                    let mut r = Reader::new(b);
                    r.u32()?;
                    f_sec.extend_from_slice(&b[r.pos..]);
                }
                for i in 0..own.len() as u32 {
                    encode_u32(&mut f_sec, own_type + i);
                }
                for _ in 0..entries.len() {
                    encode_u32(&mut f_sec, entry_type);
                }
                section(3, &f_sec);
            }
            5 => {
                if !side {
                    if let Some(m) = &memory {
                        section(5, m);
                    }
                } else if let Some(b) = of(5) {
                    section(5, b);
                }
            }
            6 => {
                if let Some(b) = of(6) {
                    let (mut r, mut g_sec) = (Reader::new(b), Vec::new());
                    let n = r.u32()?;
                    encode_u32(&mut g_sec, n);
                    for _ in 0..n {
                        g_sec.extend([r.byte()?, r.byte()?]);
                        constant_shifted(&mut r, &mut g_sec, imported_functions, shift)?;
                    }
                    section(6, &g_sec);
                }
            }
            7 => section(7, &numbered(exports, &exported)),
            9 => {
                if let Some(b) = of(9) {
                    let (mut r, mut e_sec) = (Reader::new(b), Vec::new());
                    let n = r.u32()?;
                    encode_u32(&mut e_sec, n);
                    for _ in 0..n {
                        let flags = r.u32()?;
                        if flags > 7 {
                            return no("element_flags");
                        }
                        encode_u32(&mut e_sec, flags);
                        if flags & 1 == 0 {
                            if flags & 2 != 0 {
                                encode_u32(&mut e_sec, r.u32()?);
                            }
                            constant_shifted(&mut r, &mut e_sec, imported_functions, shift)?;
                        }
                        if flags & 3 != 0 {
                            e_sec.push(r.byte()?);
                        }
                        let items = r.u32()?;
                        encode_u32(&mut e_sec, items);
                        for _ in 0..items {
                            if flags & 4 != 0 {
                                constant_shifted(&mut r, &mut e_sec, imported_functions, shift)?;
                            } else {
                                encode_u32(&mut e_sec, moved(r.u32()?));
                            }
                        }
                    }
                    section(9, &e_sec);
                }
            }
            10 => section(10, &numbered(functions + own.len() as u32 + entries.len() as u32, &code)),
            _ => {
                if let Some(b) = of(id) {
                    section(id, b);
                }
            }
        }
    }
    if !validate_any(&out) {
        return no("threads_lowering_invalid");
    }
    Ok(Cow::Owned(out))
}

/// Copies a constant expression, the numbers of its functions in their shortest form.
fn constant(r: &mut Reader, out: &mut Vec<u8>) -> R<()> {
    constant_shifted(r, out, 0, 0)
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
