//! Port of `instrumentWasmModule` (`packages/materializer/src/wasm-instrumentation.ts`) for the
//! `wasi-proc-v3` admission: production policy, WASI, `chronolog_proc` and `wasi_ext` imports,
//! no exception handling, memory clamped to `maxMemoryBytes`.
//!
//! The output must be byte-identical to the TypeScript rewriter: the metered module, not the
//! source, is what every engine runs, so fuel, call depth, `memory.grow` refusal and NaN
//! canonicalization come from these bytes. `core/tests/cases.rs` checks the two rewriters agree on
//! every fixture and on a generated corpus.

use crate::stops::Asks;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use alloc::format;

pub const WASM_RULES_VERSION: &str = "chronolog-wasm-rules/v3";
/// What a stretch may charge at most for code behind the first `br_if` or `if` in it (docs/WASM_RULES.md, section 2).
pub const WASM_STRETCH_OVERRUN: i64 = 16;
/// What an instruction outside SIMD costs: one, and nothing where it only marks a place (`nop`, `block`, `else`, `end`).
pub fn op_fuel(op: u8) -> i64 {
    if matches!(op, 0x01 | 0x02 | 0x05 | 0x0b) { 0 } else { 1 }
}
/// `PROCESS_MAX_CALL_DEPTH` of the runtime: how deep the calls of a process may nest.
pub const WASM_MAX_CALL_DEPTH: i64 = 65_536;
/// `WASM_MAX_CALL_DEPTH` of the runtime: no engine's stack has room for a frame heavier than this.
pub const WASM_HEAVIEST_FRAME: i64 = 1024;
/// `HOST_CALLED_DEPTH` of the runtime: how deep the calls of code may nest that the host calls while the program is in a call of the host's, a library's constructor, say. Of half the engine's stack, but for what its smallest
/// functions need above that.
pub const HOST_CALLED_DEPTH: i64 = (WASM_HEAVIEST_FRAME - 16) / 2;
pub const WASM_LOCALS_PER_DEPTH_UNIT: u64 = 16;
/// What a frame whose parameters and locals weigh `locals` adds to the depth: past every limit when it is too heavy.
pub fn frame_weight(locals: u64) -> i64 {
    let units = 1 + ((locals + 3) / WASM_LOCALS_PER_DEPTH_UNIT) as i64;
    if units > WASM_HEAVIEST_FRAME { WASM_MAX_CALL_DEPTH + 1 } else { units }
}
const WASM_BULK_BYTES_SHIFT: u8 = 6;
const VAL_V128: u8 = 0x7b;
const CANONICAL_F32X4_NAN: [u8; 16] = [
    0x00, 0x00, 0xc0, 0x7f, 0x00, 0x00, 0xc0, 0x7f, 0x00, 0x00, 0xc0, 0x7f, 0x00, 0x00, 0xc0, 0x7f,
];
const CANONICAL_F64X2_NAN: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x7f,
];

/// Packed `chronolog-wasm-rules/v3` metadata for fixed-width 128-bit SIMD sub-opcodes `0x00..=0xff`:
/// bit 0 = valid, bits 1..=3 = imm (0=none, 1=memarg, 2=memarg_lane, 3=v128, 4=shuffle, 5=lane),
/// bits 4..=5 = fuel - 1, bits 6..=7 = nan (0=none, 1=f32x4, 2=f64x2).
const SIMD_TABLE: [u8; 256] = [
    0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x07, 0x09, 0x11, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
    0x0b, 0x0b, 0x0b, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x03, 0x03, 0x41, 0x81,
    0x01, 0x01, 0x21, 0x01, 0x01, 0x01, 0x01, 0x41, 0x41, 0x41, 0x41, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x81, 0x81, 0x01, 0x01, 0x01, 0x01, 0x81, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x81, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x01, 0x11, 0x11, 0x11, 0x11,
    0x01, 0x01, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00,
    0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x11, 0x00, 0x11, 0x11, 0x11, 0x11,
    0x01, 0x01, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00,
    0x00, 0x01, 0x00, 0x00, 0x00, 0x21, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x11, 0x11, 0x11, 0x11,
    0x01, 0x01, 0x00, 0x51, 0x41, 0x41, 0x41, 0x51, 0x51, 0x51, 0x01, 0x01, 0x01, 0x01, 0x00, 0x91,
    0x81, 0x81, 0x81, 0x91, 0x91, 0x91, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
];
pub const WASM_FUEL_GLOBAL_EXPORT: &str = "__chronolog_fuel";
pub const WASM_DEPTH_GLOBAL_EXPORT: &str = "__chronolog_depth";
pub const WASM_GROW_REFUSED_GLOBAL_EXPORT: &str = "__chronolog_grow_refused";
/// Of the form that asks whether its turn is over (`instrument_asking`): the fuel at which it does, and a table with the function that it asks.
pub const WASM_TURN_END_GLOBAL_EXPORT: &str = "__chronolog_turn_end";
pub const WASM_TURN_TABLE_EXPORT: &str = "__chronolog_turn";

/// `WasmModuleRejectedError(reason)`; the runtime maps every reason to `wasi:module_rejected`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejected(pub String);

type R<T> = Result<T, Rejected>;

fn rej<T>(reason: &str) -> R<T> {
    Err(Rejected(reason.to_string()))
}

const ALLOWED_CHRONOLOG_IMPORTS: &[&str] = &["sha256", "cas_put", "cas_get"];
const ALLOWED_PROC_IMPORTS: &[&str] = &[
    "log_query", "sql_query", "sql_exec", "source_query", "source_push", "user_lookup", "topic_write",
    "cas_get", "cas_put", "sha256", "sha1", "deflate_raw", "inflate_raw",
    "spawn", "last_out_len", "read_last_out", "poll_event", "await_input",
    "tty_size", "present_frame", "zk_verify", "zk_verify_module",
];
/// Dynamic-linking host functions imported from `env` (`DL_FUNCTIONS` in `wasm-instrumentation.ts`):
/// `(name, i32_param_count)`, each returning one `i32`.
pub const DL_FUNCTIONS: &[(&str, usize)] = &[
    ("dlopen", 2),
    ("dlsym", 2),
    ("dlclose", 1),
    ("dlerror", 0),
    ("dl_param_counts", 3),
];

pub fn dl_function_arity(name: &str) -> Option<usize> {
    DL_FUNCTIONS.iter().find(|&&(n, _)| n == name).map(|&(_, arity)| arity)
}

/// How a module participates in LLVM `dylink.0` dynamic linking.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LinkingMode {
    None,
    Main,
    Side,
}

const FLOAT32_NAN_OPS: &[u8] = &[0x8d, 0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0xb6];
const FLOAT64_NAN_OPS: &[u8] = &[0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xbb];

fn is_num(t: u8) -> bool {
    matches!(t, 0x7f | 0x7e | 0x7d | 0x7c)
}
pub(crate) fn is_ref(t: u8) -> bool {
    matches!(t, 0x70 | 0x6f)
}

pub(crate) struct Reader<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Reader { bytes, pos: 0 }
    }
    pub(crate) fn done(&self) -> bool {
        self.pos >= self.bytes.len()
    }
    pub(crate) fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }
    pub(crate) fn byte(&mut self) -> R<u8> {
        let Some(b) = self.bytes.get(self.pos).copied() else { return rej("unexpected_end") };
        self.pos += 1;
        Ok(b)
    }
    pub(crate) fn u32(&mut self) -> R<u32> {
        let mut result: u64 = 0;
        for i in 0..5 {
            let b = self.byte()?;
            result += u64::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                if result > 0xffff_ffff {
                    return rej("leb_overflow");
                }
                return Ok(result as u32);
            }
        }
        rej("leb_too_long")
    }
    pub(crate) fn skip_sleb(&mut self, max: usize) -> R<()> {
        for _ in 0..max {
            if self.byte()? & 0x80 == 0 {
                return Ok(());
            }
        }
        rej("leb_too_long")
    }
    pub(crate) fn s33(&mut self) -> R<u32> {
        let mut result: u64 = 0;
        for i in 0..5 {
            let b = self.byte()?;
            result += u64::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                if b & 0x40 != 0 {
                    return rej("blocktype_negative");
                }
                return Ok(result as u32);
            }
        }
        rej("leb_too_long")
    }
    pub(crate) fn sleb32(&mut self) -> R<i32> {
        let mut result: u32 = 0;
        for i in 0..5 {
            let b = self.byte()?;
            result |= u32::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                return Ok(if i < 4 && b & 0x40 != 0 { (result | u32::MAX << (7 * i + 7)) as i32 } else { result as i32 });
            }
        }
        rej("leb_too_long")
    }
    /// A length and as many bytes.
    pub(crate) fn vector(&mut self) -> R<&'a [u8]> {
        let len = self.u32()? as usize;
        let start = self.pos;
        self.skip(len)?;
        Ok(&self.bytes[start..start + len])
    }
    pub(crate) fn skip(&mut self, n: usize) -> R<()> {
        if self.pos + n > self.bytes.len() {
            return rej("unexpected_end");
        }
        self.pos += n;
        Ok(())
    }
    pub(crate) fn name(&mut self) -> R<&'a str> {
        // decodeUtf8 is fatal; a validated module always has UTF-8 names.
        core::str::from_utf8(self.vector()?).map_err(|_| Rejected("invalid_utf8".into()))
    }
}

pub fn encode_u32(out: &mut Vec<u8>, n: u32) {
    let mut v = n;
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

pub fn encode_s64(out: &mut Vec<u8>, n: i64) {
    let mut v = n;
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if (v == 0 && b & 0x40 == 0) || (v == -1 && b & 0x40 != 0) {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn read_val_type(r: &mut Reader) -> R<u8> {
    let t = r.byte()?;
    if !is_num(t) && !is_ref(t) && t != VAL_V128 {
        return Err(Rejected(format!("valtype_0x{t:x}")));
    }
    Ok(t)
}

struct Limits {
    min: u32,
    max: Option<u32>,
    shared: bool,
}

fn read_limits(r: &mut Reader, table: bool) -> R<Limits> {
    let flags = r.byte()?;
    if flags > 1 {
        return rej(if table { "table_limits" } else if flags & 2 != 0 { "shared_memory" } else { "memory64" });
    }
    let min = r.u32()?;
    let max = if flags & 1 != 0 { Some(r.u32()?) } else { None };
    Ok(Limits { min, max, shared: flags & 2 != 0 })
}

fn skip_const_expr_opts(r: &mut Reader, forbid_floats: bool) -> R<()> {
    loop {
        let op = r.byte()?;
        if forbid_floats && is_float_op(op) {
            return rej("float_forbidden");
        }
        match op {
            0x0b => return Ok(()),
            0x41 => r.skip_sleb(5)?,
            0x42 => r.skip_sleb(10)?,
            0x43 => r.skip(4)?,
            0x44 => r.skip(8)?,
            0x23 => {
                r.u32()?;
            }
            0xd2 => {
                r.u32()?;
            }
            0xd0 => {
                r.byte()?;
            }
            0xfd => {
                if r.u32()? != 12 {
                    return rej("const_expr_0xfd");
                }
                r.skip(16)?;
            }
            // A sum or product of constants
            0x6a..=0x6c | 0x7c..=0x7e => {}
            _ => return Err(Rejected(format!("const_expr_0x{op:x}"))),
        }
    }
}

/// Skip the immediates of `op`; returns the 0xFC or 0xFD sub-opcode, else -1.
pub(crate) fn skip_immediates(r: &mut Reader, op: u8) -> R<i64> {
    skip_immediates_opts(r, op, false, false, false)
}

fn memory_index(r: &mut Reader, fixed_memories: bool) -> R<u32> {
    if fixed_memories {
        r.u32()
    } else if r.byte()? != 0 {
        rej("multi_memory")
    } else {
        Ok(0)
    }
}

fn skip_immediates_opts(r: &mut Reader, op: u8, forbid_floats: bool, fixed_memories: bool, restarts: bool) -> R<i64> {
    match op {
        0x02 | 0x03 | 0x04 => {
            match r.peek() {
                Some(b) if forbid_floats && (b == 0x7d || b == 0x7c) => return rej("float_forbidden"),
                Some(b) if b == 0x40 || is_num(b) || is_ref(b) || b == VAL_V128 => r.pos += 1,
                _ => {
                    r.s33()?;
                }
            }
            Ok(-1)
        }
        0x0c | 0x0d | 0x10 => {
            r.u32()?;
            Ok(-1)
        }
        0x0e => {
            let n = r.u32()?;
            for _ in 0..=n {
                r.u32()?;
            }
            Ok(-1)
        }
        0x11 => {
            r.u32()?;
            r.u32()?;
            Ok(-1)
        }
        0x1c => {
            let n = r.u32()?;
            for _ in 0..n {
                let t = read_val_type(r)?;
                if forbid_floats && (t == 0x7d || t == 0x7c) {
                    return rej("float_forbidden");
                }
            }
            Ok(-1)
        }
        0x20..=0x26 => {
            if restarts && op == 0x26 {
                return rej("table_state");
            }
            r.u32()?;
            Ok(-1)
        }
        0x28..=0x3e => {
            let align = r.u32()?;
            if align & 0x40 != 0 {
                if !fixed_memories {
                    return rej("multi_memory");
                }
                r.u32()?;
            }
            r.u32()?;
            Ok(-1)
        }
        0x3f | 0x40 => {
            if memory_index(r, fixed_memories)? != 0 && op == 0x40 {
                return rej("multi_memory_grow");
            }
            Ok(-1)
        }
        0x41 => r.skip_sleb(5).map(|_| -1),
        0x42 => r.skip_sleb(10).map(|_| -1),
        0x43 => r.skip(4).map(|_| -1),
        0x44 => r.skip(8).map(|_| -1),
        0x45..=0xc4 => Ok(-1),
        0xd0 => {
            if !is_ref(r.byte()?) {
                return rej("ref_null_type");
            }
            Ok(-1)
        }
        0xd1 => Ok(-1),
        0xd2 => {
            r.u32()?;
            Ok(-1)
        }
        0xfc => {
            let sub = r.u32()?;
            match sub {
                0..=7 => {}
                8 => {
                    r.u32()?;
                    memory_index(r, fixed_memories)?;
                }
                9 => {
                    if restarts {
                        return rej("segment_state");
                    }
                    r.u32()?;
                }
                10 => {
                    memory_index(r, fixed_memories)?;
                    memory_index(r, fixed_memories)?;
                }
                11 => {
                    memory_index(r, fixed_memories)?;
                }
                _ => return Err(Rejected(format!("table_bulk_0xfc_{sub}"))),
            }
            Ok(i64::from(sub))
        }
        0xfd => {
            let sub = r.u32()?;
            if sub >= 0x100 {
                return rej("relaxed_simd");
            }
            let entry = SIMD_TABLE[sub as usize];
            if entry & 1 == 0 {
                return Err(Rejected(format!("simd_0xfd_{sub}")));
            }
            match (entry >> 1) & 7 {
                1 => {
                    let align = r.u32()?;
                    if align & 0x40 != 0 {
                        if !fixed_memories {
                            return rej("multi_memory");
                        }
                        r.u32()?;
                    }
                    r.u32()?;
                }
                2 => {
                    let align = r.u32()?;
                    if align & 0x40 != 0 {
                        if !fixed_memories {
                            return rej("multi_memory");
                        }
                        r.u32()?;
                    }
                    r.u32()?;
                    r.byte()?;
                }
                3 | 4 => r.skip(16)?,
                5 => {
                    r.byte()?;
                }
                _ => {}
            }
            Ok(i64::from(sub))
        }
        0x00 | 0x01 | 0x05 | 0x0b | 0x0f | 0x1a | 0x1b => Ok(-1),
        _ => {
            let feature = match op {
                0xfd => "simd".to_string(),
                0xfe => "threads".to_string(),
                0xfb => "gc".to_string(),
                0x12 | 0x13 => "tail_call".to_string(),
                0x06..=0x0a | 0x18 | 0x19 | 0x1f => "exceptions".to_string(),
                _ => format!("opcode_0x{op:x}"),
            };
            Err(Rejected(feature))
        }
    }
}

fn charge_sequence(out: &mut Vec<u8>, fuel_global: u32, cost: i64) {
    if cost <= 0 {
        return;
    }
    out.push(0x23);
    encode_u32(out, fuel_global);
    out.push(0x42);
    encode_s64(out, cost);
    out.extend_from_slice(&[0x7d, 0x24]);
    encode_u32(out, fuel_global);
    out.push(0x23);
    encode_u32(out, fuel_global);
    out.extend_from_slice(&[0x42, 0x00, 0x53, 0x04, 0x40, 0x00, 0x0b]);
}

fn local_charge_sequence(out: &mut Vec<u8>, fuel_global: u32, local: u32, cost: i64) {
    if cost <= 0 {
        return;
    }
    out.push(0x20);
    encode_u32(out, local);
    out.push(0x42);
    encode_s64(out, cost);
    out.extend_from_slice(&[0x7d, 0x22]);
    encode_u32(out, local);
    out.push(0x24);
    encode_u32(out, fuel_global);
    out.push(0x20);
    encode_u32(out, local);
    out.extend_from_slice(&[0x42, 0x00, 0x53, 0x04, 0x40, 0x00, 0x0b]);
}

fn bulk_charge_sequence(out: &mut Vec<u8>, fuel_global: u32, scratch: u32) {
    out.push(0x22);
    encode_u32(out, scratch);
    out.push(0x23);
    encode_u32(out, fuel_global);
    out.push(0x20);
    encode_u32(out, scratch);
    out.extend_from_slice(&[0xad, 0x42, WASM_BULK_BYTES_SHIFT, 0x88, 0x7d, 0x24]);
    encode_u32(out, fuel_global);
    out.push(0x23);
    encode_u32(out, fuel_global);
    out.extend_from_slice(&[0x42, 0x00, 0x53, 0x04, 0x40, 0x00, 0x0b]);
}

fn canonicalize_f32(out: &mut Vec<u8>, s: u32) {
    out.push(0x22);
    encode_u32(out, s);
    out.extend_from_slice(&[0x43, 0x00, 0x00, 0xc0, 0x7f, 0x20]);
    encode_u32(out, s);
    out.push(0x20);
    encode_u32(out, s);
    out.extend_from_slice(&[0x5b, 0x1b]);
}

fn canonicalize_f64(out: &mut Vec<u8>, s: u32) {
    out.push(0x22);
    encode_u32(out, s);
    out.extend_from_slice(&[0x44, 0, 0, 0, 0, 0, 0, 0xf8, 0x7f, 0x20]);
    encode_u32(out, s);
    out.push(0x20);
    encode_u32(out, s);
    out.extend_from_slice(&[0x61, 0x1b]);
}

fn canonicalize_f32x4(out: &mut Vec<u8>, s: u32) {
    out.push(0x22);
    encode_u32(out, s);
    out.extend_from_slice(&[0xfd, 0x0c]);
    out.extend_from_slice(&CANONICAL_F32X4_NAN);
    out.push(0x20);
    encode_u32(out, s);
    out.push(0x20);
    encode_u32(out, s);
    out.extend_from_slice(&[0xfd, 0x41, 0xfd, 0x52]);
}

fn canonicalize_f64x2(out: &mut Vec<u8>, s: u32) {
    out.push(0x22);
    encode_u32(out, s);
    out.extend_from_slice(&[0xfd, 0x0c]);
    out.extend_from_slice(&CANONICAL_F64X2_NAN);
    out.push(0x20);
    encode_u32(out, s);
    out.push(0x20);
    encode_u32(out, s);
    out.extend_from_slice(&[0xfd, 0x47, 0xfd, 0x52]);
}

fn depth_enter_sequence(out: &mut Vec<u8>, g: u32, weight: i64, max_call_depth: i64) {
    out.push(0x23);
    encode_u32(out, g);
    out.push(0x41);
    encode_s64(out, weight);
    out.extend_from_slice(&[0x6a, 0x24]);
    encode_u32(out, g);
    out.push(0x23);
    encode_u32(out, g);
    out.push(0x41);
    encode_s64(out, max_call_depth);
    out.extend_from_slice(&[0x4b, 0x04, 0x40, 0x00, 0x0b]);
}

fn depth_exit_sequence(g: u32, weight: i64) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0x23);
    encode_u32(&mut out, g);
    out.push(0x41);
    encode_s64(&mut out, weight);
    out.push(0x6b);
    out.push(0x24);
    encode_u32(&mut out, g);
    out
}

fn grow_check_sequence(out: &mut Vec<u8>, grow_global: u32, delta: u32, result: u32, max_pages: i64) {
    out.push(0x22);
    encode_u32(out, result);
    out.extend_from_slice(&[0x41, 0x7f, 0x46, 0x04, 0x40, 0x3f, 0x00, 0xad, 0x20]);
    encode_u32(out, delta);
    out.extend_from_slice(&[0xad, 0x7c, 0x42]);
    encode_s64(out, max_pages);
    out.extend_from_slice(&[0x58, 0x04, 0x40, 0x41, 0x01, 0x24]);
    encode_u32(out, grow_global);
    out.extend_from_slice(&[0x00, 0x0b, 0x0b, 0x20]);
    encode_u32(out, result);
}

struct FunctionMetering<'a> {
    fuel_global: u32,
    depth_global: u32,
    grow_global: u32,
    memory_max_pages: i64,
    max_call_depth: i64,
    forbid_floats: bool,
    fixed_memories: bool,
    restarts: bool,
    result_block_type: &'a [u8],
    parameter_weight: u64,
    /// For `LinkingMode::Side`, defined globals (`idx >= imported_globals`) shift up by 3.
    global_shift_from: Option<u32>,
    /// Where it asks whether its turn is over, and with what code.
    asks: Asks,
    ask: &'a [u8],
    /// Optional body analysis for tight metering (`tightenWasmModule`).
    analysis: Option<&'a crate::body_walk::BodyWalk>,
}

#[allow(unused_assignments)]
/// One run of a body's locals. `count`: all of them so far, the parameters among them.
fn read_locals_group(r: &mut Reader, count: &mut u64, forbid_floats: bool) -> R<(u32, u8)> {
    let n = r.u32()?;
    let t = read_val_type(r)?;
    if forbid_floats && (t == 0x7d || t == 0x7c) {
        return rej("float_forbidden");
    }
    *count += u64::from(n);
    if *count > 50_000 {
        return rej("too_many_locals");
    }
    Ok((n, t))
}

/// The next instruction of a body: its opcode, and the second one of a prefixed instruction (`-1` without).
fn read_instruction(r: &mut Reader, forbid_floats: bool, fixed_memories: bool, restarts: bool) -> R<(u8, i64)> {
    let op = r.byte()?;
    if forbid_floats && is_float_op(op) {
        return rej("float_forbidden");
    }
    let sub = skip_immediates_opts(r, op, forbid_floats, fixed_memories, restarts)?;
    if forbid_floats && (op == 0xfc && sub <= 7 || op == 0xfd && is_simd_float(sub as u32)) {
        return rej("float_forbidden");
    }
    Ok((op, sub))
}

/// What `instrument_function_body` would refuse `body` for, without writing the metered one.
fn check_function_body(body: &[u8], type_param_count: u32, forbid_floats: bool, fixed_memories: bool, restarts: bool) -> R<()> {
    let mut r = Reader::new(body);
    let mut locals: u64 = u64::from(type_param_count);
    for _ in 0..r.u32()? {
        read_locals_group(&mut r, &mut locals, forbid_floats)?;
    }
    let mut depth: u64 = 1;
    while !r.done() {
        if depth == 0 {
            return rej("code_after_function_end");
        }
        match read_instruction(&mut r, forbid_floats, fixed_memories, restarts)?.0 {
            0x02 | 0x03 | 0x04 => depth += 1,
            0x0b => depth -= 1,
            _ => {}
        }
    }
    if depth != 0 {
        return rej("function_body_unterminated");
    }
    Ok(())
}

fn instrument_function_body(body: &[u8], type_param_count: u32, m: &FunctionMetering) -> R<Vec<u8>> {
    let mut r = Reader::new(body);
    let local_groups = r.u32()?;
    let mut locals = Vec::new();
    let mut local_count: u64 = u64::from(type_param_count);
    let mut local_weight: u64 = m.parameter_weight;
    for _ in 0..local_groups {
        let (n, t) = read_locals_group(&mut r, &mut local_count, m.forbid_floats)?;
        local_weight += u64::from(n) * if t == 0x7b { 4 } else { 1 };
        encode_u32(&mut locals, n);
        locals.push(t);
    }
    let scratch_i32 = local_count as u32;
    let scratch_f32 = scratch_i32 + 1;
    let scratch_f64 = scratch_i32 + 2;
    let scratch_grow = if m.forbid_floats { scratch_i32 + 1 } else { scratch_i32 + 3 };
    let scratch_v128 = if m.forbid_floats { scratch_i32 + 2 } else { scratch_i32 + 4 };
    let mut uses_v128_scratch = m.analysis.is_some_and(|a| {
        a.canonical.iter().any(|&k| k > 2) || a.clean_local_get.iter().any(|&k| k > 2)
    });
    let loops = m.analysis.is_some_and(|a| a.ops.contains(&0x03));
    let fuel_local = scratch_grow + 1 + u32::from(uses_v128_scratch);
    let mut reload = Vec::new();
    if loops {
        reload.push(0x23);
        encode_u32(&mut reload, m.fuel_global);
        reload.push(0x21);
        encode_u32(&mut reload, fuel_local);
    }
    let mut body_out = Vec::with_capacity(body.len() * 2 + 64);
    let weight = frame_weight(local_weight);
    let exit = depth_exit_sequence(m.depth_global, weight);
    depth_enter_sequence(&mut body_out, m.depth_global, weight, m.max_call_depth);
    body_out.extend_from_slice(&reload);
    body_out.push(0x02);
    body_out.extend_from_slice(m.result_block_type);

    // A stretch is one piece, or several with a `br_if` or an `if` between them: `segment` and `cost` are of the piece being read,
    // `stretch` and `charged` of those before it, `overrun` of those but the first.
    let mut segment: Vec<u8> = Vec::new();
    let mut cost: i64 = 0;
    let mut stretch: Vec<u8> = Vec::new();
    let mut charged: i64 = 0;
    let mut overrun: i64 = -1;
    let mut depth: i64 = 1;
    let mut finished = false;
    // The question goes behind the charge of the stretch that begins there
    let mut asks = m.asks.entry;
    macro_rules! emit_stretch {
        () => {{
            if loops {
                local_charge_sequence(&mut body_out, m.fuel_global, fuel_local, charged);
            } else {
                charge_sequence(&mut body_out, m.fuel_global, charged);
            }
            if core::mem::take(&mut asks) {
                body_out.extend_from_slice(m.ask);
            }
            body_out.extend_from_slice(&stretch);
            stretch.clear();
        }};
    }
    macro_rules! close_piece {
        () => {{
            if overrun >= 0 && overrun + cost <= WASM_STRETCH_OVERRUN {
                charged += cost;
                overrun += cost;
            } else {
                if overrun >= 0 {
                    emit_stretch!();
                }
                charged = cost;
                overrun = 0;
            }
            stretch.extend_from_slice(&segment);
            segment.clear();
            cost = 0;
        }};
    }
    macro_rules! close_segment {
        () => {{
            close_piece!();
            emit_stretch!();
            overrun = -1;
        }};
    }
    let mut at = 0usize;
    while !r.done() {
        if finished {
            return rej("code_after_function_end");
        }
        let start = r.pos;
        let (op, sub) = read_instruction(&mut r, m.forbid_floats, m.fixed_memories, m.restarts)?;
        let simd_entry = if op == 0xfd { SIMD_TABLE[crate::fit(sub as u64)] } else { 0 };
        cost += if simd_entry != 0 { 1 + i64::from((simd_entry >> 4) & 3) } else { op_fuel(op) };
        if op == 0xfc && (sub == 8 || sub == 10 || sub == 11) {
            bulk_charge_sequence(&mut segment, m.fuel_global, scratch_i32);
            segment.extend_from_slice(&reload);
        }
        if op == 0x0f {
            segment.extend_from_slice(&exit);
        }
        if op == 0x40 {
            segment.push(0x22);
            encode_u32(&mut segment, scratch_i32);
        }
        if let (Some(from), 0x23 | 0x24) = (m.global_shift_from, op) {
            let mut gr = Reader::new(&body[start + 1..r.pos]);
            let idx = gr.u32()?;
            segment.push(op);
            encode_u32(&mut segment, if idx >= from { idx + 3 } else { idx });
        } else {
            segment.extend_from_slice(&body[start..r.pos]);
        }
        if op == 0x40 {
            grow_check_sequence(&mut segment, m.grow_global, scratch_i32, scratch_grow, m.memory_max_pages);
        }
        if op == 0x10 || op == 0x11 {
            segment.extend_from_slice(&reload);
        }
        if let Some(a) = m.analysis {
            let kind = if a.canonical[at] != 0 { a.canonical[at] } else { a.clean_local_get[at] };
            match kind {
                1 => canonicalize_f32(&mut segment, scratch_f32),
                2 => canonicalize_f64(&mut segment, scratch_f64),
                3 => canonicalize_f32x4(&mut segment, scratch_v128),
                4 => canonicalize_f64x2(&mut segment, scratch_v128),
                _ => {}
            }
        } else if FLOAT32_NAN_OPS.contains(&op) {
            canonicalize_f32(&mut segment, scratch_f32);
        } else if FLOAT64_NAN_OPS.contains(&op) {
            canonicalize_f64(&mut segment, scratch_f64);
        } else if simd_entry != 0 {
            let nan = simd_entry >> 6;
            if nan == 1 {
                uses_v128_scratch = true;
                canonicalize_f32x4(&mut segment, scratch_v128);
            } else if nan == 2 {
                uses_v128_scratch = true;
                canonicalize_f64x2(&mut segment, scratch_v128);
            }
        }
        at += 1;
        match op {
            0x0d => close_piece!(),
            0x02 => depth += 1,
            0x04 => {
                depth += 1;
                close_piece!();
            }
            0x03 => {
                depth += 1;
                close_segment!();
                asks = m.asks.loops;
            }
            0x05 => close_segment!(),
            0x0b => {
                depth -= 1;
                if depth == 0 {
                    finished = true;
                } else {
                    close_segment!();
                }
            }
            _ => {}
        }
    }
    if !finished {
        return rej("function_body_unterminated");
    }
    close_segment!();
    body_out.extend_from_slice(&exit);
    body_out.push(0x0b);
    let mut out = Vec::with_capacity(locals.len() + body_out.len() + 16);
    let extra_locals = u32::from(uses_v128_scratch) + u32::from(loops);
    if m.forbid_floats {
        encode_u32(&mut out, local_groups + 2 + extra_locals);
        out.extend_from_slice(&locals);
        out.extend_from_slice(&[0x01, 0x7f, 0x01, 0x7f]);
    } else {
        encode_u32(&mut out, local_groups + 4 + extra_locals);
        out.extend_from_slice(&locals);
        out.extend_from_slice(&[0x01, 0x7f, 0x01, 0x7d, 0x01, 0x7c, 0x01, 0x7f]);
    }
    if uses_v128_scratch {
        out.extend_from_slice(&[0x01, VAL_V128]);
    }
    if loops {
        out.extend_from_slice(&[0x01, 0x7e]);
    }
    out.extend_from_slice(&body_out);
    Ok(out)
}

fn is_float_op(op: u8) -> bool {
    matches!(op, 0x2a | 0x2b | 0x38 | 0x39 | 0x43 | 0x44 | 0x5b..=0x66 | 0x8b..=0xa6 | 0xa8..=0xab | 0xae..=0xbf)
}

fn is_simd_float(sub: u32) -> bool {
    matches!(sub, 0x13..=0x14 | 0x1f..=0x22 | 0x41..=0x4c | 0x5e..=0x5f | 0x67..=0x6a | 0x74..=0x75 | 0x7a | 0x94 | 0xe0..=0xff)
}

/// Custom host-word imports for `WasmInstrumentationOptions.words`.
#[derive(Clone, Debug)]
pub struct WordsImports {
    pub module: String,
    pub functions: Vec<(String, Vec<u8>, Vec<u8>)>,
}

/// Full options matching TypeScript `WasmInstrumentationOptions`.
#[derive(Clone, Debug)]
pub struct MeterOptions {
    pub validate_only: bool,
    pub forbid_floats: bool,
    pub allow_wasi_imports: bool,
    pub allow_proc_imports: bool,
    pub allow_http_wait: bool,
    pub memory_max_bytes: Option<u64>,
    pub linking: LinkingMode,
    pub max_call_depth: i64,
    pub fixed_memories: bool,
    pub interpreter_instructions: Option<i64>,
    pub words: Option<WordsImports>,
    pub tight: bool,
}

impl Default for MeterOptions {
    fn default() -> Self {
        Self {
            validate_only: false,
            forbid_floats: false,
            allow_wasi_imports: false,
            allow_proc_imports: false,
            allow_http_wait: false,
            memory_max_bytes: None,
            linking: LinkingMode::None,
            max_call_depth: 1024,
            fixed_memories: false,
            interpreter_instructions: None,
            words: None,
            tight: false,
        }
    }
}

const STATE_GLOBAL: &str = "__chronolog_global_";

fn declares_several_memories(bytes: &[u8]) -> bool {
    let mut r = Reader::new(bytes);
    r.pos = 8;
    while !r.done() {
        let Ok(id) = r.byte() else { return false };
        let Ok(size) = r.u32() else { return false };
        if id == 5 {
            return r.u32().is_ok_and(|n| n > 1);
        }
        if r.skip(size as usize).is_err() {
            return false;
        }
    }
    false
}

/// Runs metering or validation with full runtime `MeterOptions`.
pub fn meter_options(bytes: &[u8], opts: &MeterOptions) -> R<Metered> {
    let mut metered = rewrite_opts(bytes, opts, validate_any, None)?;
    if opts.validate_only {
        metered.bytes.clear();
    }
    Ok(metered)
}

/// The result of metering one module.
pub struct Metered {
    pub bytes: Vec<u8>,
    /// Declared memory maximum after clamping, in bytes (0 without a memory).
    pub max_memory_bytes: u64,
}

/// `instrumentWasmModule(bytes, { allowWasiImports, allowProcImports, memoryMaxBytes })`.
/// `validate` stands in for `WebAssembly.validate`.
pub fn instrument(bytes: &[u8], memory_max_bytes: u64, validate: impl Fn(&[u8]) -> bool) -> R<Metered> {
    instrument_with(bytes, memory_max_bytes, LinkingMode::None, validate)
}

/// Shift exported global indices `>= from` up by 3 for a `LinkingMode::Side` module.
fn shift_export_globals(body: &[u8], from: u32) -> R<Vec<u8>> {
    let mut r = Reader::new(body);
    let n = r.u32()?;
    let mut out = Vec::with_capacity(body.len() + 8);
    encode_u32(&mut out, n);
    for _ in 0..n {
        let name = r.vector()?;
        let kind = r.byte()?;
        let index = r.u32()?;
        encode_u32(&mut out, name.len() as u32);
        out.extend_from_slice(name);
        out.push(kind);
        encode_u32(&mut out, if kind == 3 && index >= from { index + 3 } else { index });
    }
    Ok(out)
}

/// `instrumentWasmModule(bytes, { allowWasiImports, allowProcImports, memoryMaxBytes, linking })`.
pub fn instrument_with(
    bytes: &[u8],
    memory_max_bytes: u64,
    linking: LinkingMode,
    validate: impl Fn(&[u8]) -> bool,
) -> R<Metered> {
    rewrite(bytes, memory_max_bytes, linking, validate, None)
}

/// The metered module that also asks, where the runtime may stop it (`stops::asks`), whether its turn is over: it calls the function in
/// `WASM_TURN_TABLE_EXPORT` once its fuel is not above `WASM_TURN_END_GLOBAL_EXPORT`. For an engine that can stop only in a call.
pub fn instrument_asking(bytes: &[u8], memory_max_bytes: u64, linking: LinkingMode, asks: &[Asks]) -> R<Metered> {
    rewrite(bytes, memory_max_bytes, linking, validate, Some(asks).filter(|asks| asks.iter().any(|a| a.entry || a.loops)))
}

fn rewrite(
    bytes: &[u8],
    memory_max_bytes: u64,
    linking: LinkingMode,
    validate: impl Fn(&[u8]) -> bool,
    asks: Option<&[Asks]>,
) -> R<Metered> {
    let opts = MeterOptions {
        validate_only: false,
        forbid_floats: false,
        allow_wasi_imports: true,
        allow_proc_imports: true,
        allow_http_wait: false,
        memory_max_bytes: Some(memory_max_bytes),
        linking,
        max_call_depth: WASM_MAX_CALL_DEPTH,
        fixed_memories: false,
        interpreter_instructions: None,
        words: None,
        tight: false,
    };
    rewrite_opts(bytes, &opts, validate, asks)
}

fn rewrite_opts(
    bytes: &[u8],
    opts: &MeterOptions,
    validate: impl Fn(&[u8]) -> bool,
    asks: Option<&[Asks]>,
) -> R<Metered> {
    let linking = opts.linking;
    let side = linking == LinkingMode::Side;
    let restarts = opts.words.is_some() || opts.interpreter_instructions.is_some();
    let clamp_pages: Option<u64> = opts.memory_max_bytes.map(|b| b / 65_536);
    if bytes.len() < 8 || bytes[0..4] != [0x00, 0x61, 0x73, 0x6d] {
        return rej("bad_magic");
    }
    if bytes[4..8] != [1, 0, 0, 0] {
        return rej("bad_version");
    }
    if !validate(bytes) {
        return rej("invalid_module");
    }
    let fixed_memories = opts.fixed_memories && declares_several_memories(bytes);
    let mut sections: Vec<(u8, &[u8])> = Vec::new();
    let mut top = Reader::new(bytes);
    top.pos = 8;
    while !top.done() {
        let id = top.byte()?;
        let size = top.u32()? as usize;
        let start = top.pos;
        top.skip(size)?;
        sections.push((id, &bytes[start..start + size]));
    }

    let mut type_param_counts: Vec<u32> = Vec::new();
    let mut type_param_bytes: Vec<&[u8]> = Vec::new();
    let mut type_param_weights: Vec<u64> = Vec::new();
    let mut type_results: Vec<Vec<u8>> = Vec::new();
    let mut type_has_v128: Vec<bool> = Vec::new();
    let mut imported_funcs: u32 = 0;
    let mut imported_globals: u32 = 0;
    let mut func_types: Vec<u32> = Vec::new();
    let mut defined_globals: u32 = 0;
    let mut global_types: Vec<(u8, u8)> = Vec::new();
    let mut has_tag_section = false;
    let mut memory_max_bytes_out: u64 = 0;
    let mut fixed_pages: u64 = 0;
    let mut memories = 0u32;
    let mut tables = 0u32;
    let mut export_names: Vec<&str> = Vec::new();
    let mut code_bodies: Option<Vec<&[u8]>> = None;
    let mut memory_section: Option<Vec<u8>> = None;
    let mut import_section: Option<Vec<u8>> = None;

    let memory_limits = |reader: &mut Reader, memories: &mut u32, max_out: &mut u64, fixed_p: u64| -> R<Vec<u8>> {
        *memories += 1;
        if *memories > 1 {
            return rej("multi_memory");
        }
        let lim = read_limits(reader, false)?;
        let max_pages = match clamp_pages {
            None => u64::from(lim.max.ok_or_else(|| Rejected("memory_max_required".into()))?),
            Some(cp) => {
                let room = cp.checked_sub(fixed_p).ok_or_else(|| Rejected("memory_limit".into()))?;
                if u64::from(lim.min) > room {
                    return rej("memory_limit");
                }
                match lim.max {
                    None => room,
                    Some(m) => u64::from(m).min(room),
                }
            }
        };
        *max_out = max_pages * 65_536;
        let mut out = Vec::new();
        out.push(if lim.shared { 3 } else { 1 });
        encode_u32(&mut out, lim.min);
        encode_u32(&mut out, max_pages as u32);
        Ok(out)
    };

    let append_side_counter_imports = |buf: &mut Vec<u8>| {
        for &(name, ty) in &[
            (WASM_FUEL_GLOBAL_EXPORT, 0x7eu8),
            (WASM_DEPTH_GLOBAL_EXPORT, 0x7fu8),
            (WASM_GROW_REFUSED_GLOBAL_EXPORT, 0x7fu8),
        ] {
            buf.push(3);
            buf.extend_from_slice(b"env");
            encode_u32(buf, name.len() as u32);
            buf.extend_from_slice(name.as_bytes());
            buf.push(0x03);
            buf.push(ty);
            buf.push(0x01);
        }
    };

    for &(id, body) in &sections {
        let mut s = Reader::new(body);
        match id {
            0 => continue,
            1 => {
                let n = s.u32()?;
                for _ in 0..n {
                    if s.byte()? != 0x60 {
                        return rej("non_func_type");
                    }
                    let params = s.u32()?;
                    let start = s.pos;
                    let mut weight = 0u64;
                    let mut has_v128 = false;
                    for _ in 0..params {
                        let t = read_val_type(&mut s)?;
                        if opts.forbid_floats && (t == 0x7d || t == 0x7c) {
                            return rej("float_forbidden");
                        }
                        if t == VAL_V128 {
                            has_v128 = true;
                        }
                        weight += if t == VAL_V128 { 4 } else { 1 };
                    }
                    type_param_bytes.push(&body[start..s.pos]);
                    let results = s.u32()?;
                    let mut rt = Vec::new();
                    for _ in 0..results {
                        let t = read_val_type(&mut s)?;
                        if opts.forbid_floats && (t == 0x7d || t == 0x7c) {
                            return rej("float_forbidden");
                        }
                        if t == VAL_V128 {
                            has_v128 = true;
                        }
                        rt.push(t);
                    }
                    type_param_counts.push(params);
                    type_param_weights.push(weight);
                    type_results.push(rt);
                    type_has_v128.push(has_v128);
                }
            }
            2 => {
                let n = s.u32()?;
                let mut rewritten = if side {
                    let mut v = Vec::with_capacity(body.len() + 96);
                    encode_u32(&mut v, n + 3);
                    Some(v)
                } else {
                    None
                };
                for _ in 0..n {
                    let import_start = s.pos;
                    let module = s.name()?;
                    let field = s.name()?;
                    let kind = s.byte()?;
                    if kind == 3 && opts.forbid_floats {
                        let gt = read_val_type(&mut s)?;
                        if gt == 0x7d || gt == 0x7c {
                            return rej("float_forbidden");
                        }
                    }
                    if kind == 4 {
                        return rej("tag_import_forbidden");
                    }
                    if side && module == "env" && kind == 0x02 && field == "memory" {
                        memory_limits(&mut s, &mut memories, &mut memory_max_bytes_out, fixed_pages)?;
                        if let Some(ref mut v) = rewritten {
                            v.extend_from_slice(&body[import_start..s.pos]);
                        }
                        continue;
                    }
                    if side && module == "env" && kind == 0x01 && field == "__indirect_function_table" {
                        if !is_ref(s.byte()?) {
                            return rej("table_type");
                        }
                        read_limits(&mut s, true)?;
                        tables += 1;
                        if let Some(ref mut v) = rewritten {
                            v.extend_from_slice(&body[import_start..s.pos]);
                        }
                        continue;
                    }
                    if side && (module == "env" || module == "GOT.mem" || module == "GOT.func") && kind == 0x03 {
                        let gt = read_val_type(&mut s)?;
                        let gm = s.byte()?;
                        global_types.push((gt, gm));
                        imported_globals += 1;
                        if let Some(ref mut v) = rewritten {
                            v.extend_from_slice(&body[import_start..s.pos]);
                        }
                        continue;
                    }
                    let allowed_chronolog = opts.words.is_none() && module == "chronolog" && kind == 0 && ALLOWED_CHRONOLOG_IMPORTS.contains(&field);
                    let allowed_wasi = opts.allow_wasi_imports && module == "wasi_snapshot_preview1" && kind == 0;
                    let allowed_ext = opts.allow_proc_imports && module == "wasi_ext" && kind == 0;
                    let allowed_dl = linking != LinkingMode::None && module == "env" && kind == 0 && dl_function_arity(field).is_some();
                    let allowed_side = side && module == "env" && kind == 0;
                    let word_sig = opts.words.as_ref().filter(|w| w.module == module && kind == 0)
                        .and_then(|w| w.functions.iter().find(|(n, _, _)| n == field));
                    let allowed_proc = opts.allow_proc_imports && module == "chronolog_proc" && kind == 0
                        && (ALLOWED_PROC_IMPORTS.contains(&field) || (opts.allow_http_wait && field == "await_http"));
                    if opts.interpreter_instructions.is_some() && kind == 0x02 {
                        memory_limits(&mut s, &mut memories, &mut memory_max_bytes_out, fixed_pages)?;
                        continue;
                    }
                    if !allowed_chronolog && !allowed_wasi && !allowed_proc && !allowed_ext && !allowed_dl && !allowed_side
                        && word_sig.is_none() && !(opts.interpreter_instructions.is_some() && kind == 0)
                    {
                        return Err(Rejected(format!("import_forbidden:{module}.{field}")));
                    }
                    let ty = s.u32()? as usize;
                    if !allowed_side && type_has_v128.get(ty).copied() == Some(true) {
                        return rej("v128_boundary");
                    }
                    if allowed_ext {
                        let expected = crate::calls::call_params(module, field);
                        let ok = match (type_param_bytes.get(ty), type_results.get(ty), expected) {
                            (Some(params), Some(results), Some(expected)) => {
                                params.len() == expected.len()
                                    && params.iter().zip(expected.bytes()).all(|(&t, e)| t == if e == b'I' { 0x7e } else { 0x7f })
                                    && results.len() == 1
                                    && results[0] == 0x7f
                            }
                            _ => false,
                        };
                        if !ok {
                            return Err(Rejected(format!("import_signature:{module}.{field}")));
                        }
                    }
                    if let Some((_, expected_params, expected_results)) = word_sig {
                        let ok = type_param_bytes.get(ty).is_some_and(|p| *p == expected_params.as_slice())
                            && type_results.get(ty).is_some_and(|r| r == expected_results);
                        if !ok {
                            return Err(Rejected(format!("import_signature:{module}.{field}")));
                        }
                    }
                    if allowed_dl {
                        let arity = dl_function_arity(field).unwrap();
                        let ok = match (type_param_bytes.get(ty), type_results.get(ty)) {
                            (Some(params), Some(results)) => {
                                params.len() == arity
                                    && params.iter().all(|&t| t == 0x7f)
                                    && results.len() == 1
                                    && results[0] == 0x7f
                            }
                            _ => false,
                        };
                        if !ok {
                            return Err(Rejected(format!("import_signature:{module}.{field}")));
                        }
                    }
                    func_types.push(ty as u32);
                    imported_funcs += 1;
                    if let Some(ref mut v) = rewritten {
                        v.extend_from_slice(&body[import_start..s.pos]);
                    }
                }
                if let Some(mut v) = rewritten {
                    append_side_counter_imports(&mut v);
                    import_section = Some(v);
                }
            }
            3 => {
                let n = s.u32()?;
                for _ in 0..n {
                    func_types.push(s.u32()?);
                }
            }
            4 => {
                let n = s.u32()?;
                tables += n;
                for _ in 0..n {
                    if !is_ref(s.byte()?) {
                        return rej("table_type");
                    }
                    read_limits(&mut s, true)?;
                }
            }
            5 => {
                let n = s.u32()?;
                if memories + n > 1 && !fixed_memories {
                    return rej("multi_memory");
                }
                if n > 1 {
                    let mut ahead = Reader::new(body);
                    ahead.u32()?;
                    read_limits(&mut ahead, false)?;
                    for _ in 1..n {
                        let lim = read_limits(&mut ahead, false)?;
                        if lim.max != Some(lim.min) {
                            return rej("multi_memory_size");
                        }
                        fixed_pages += u64::from(lim.min);
                    }
                }
                if n > 0 {
                    let limits = memory_limits(&mut s, &mut memories, &mut memory_max_bytes_out, fixed_pages)?;
                    if clamp_pages.is_some() {
                        let mut sec = Vec::new();
                        encode_u32(&mut sec, n);
                        sec.extend_from_slice(&limits);
                        sec.extend_from_slice(&body[s.pos..]);
                        memory_section = Some(sec);
                    }
                }
            }
            6 => {
                let n = s.u32()?;
                for _ in 0..n {
                    let gt = read_val_type(&mut s)?;
                    if opts.forbid_floats && (gt == 0x7d || gt == 0x7c) {
                        return rej("float_forbidden");
                    }
                    let gm = s.byte()?;
                    global_types.push((gt, gm));
                    skip_const_expr_opts(&mut s, opts.forbid_floats)?;
                }
                defined_globals = n;
            }
            7 => {
                let n = s.u32()?;
                for _ in 0..n {
                    let name = s.name()?;
                    if restarts && name.starts_with(STATE_GLOBAL) {
                        return rej("reserved_export");
                    }
                    export_names.push(name);
                    let kind = s.byte()?;
                    if kind == 4 {
                        return rej("tag_export_forbidden");
                    }
                    let index = s.u32()? as usize;
                    if kind == 0 && !side {
                        if let Some(&ty) = func_types.get(index) {
                            if type_has_v128.get(ty as usize).copied() == Some(true) {
                                return rej("v128_boundary");
                            }
                        }
                    }
                }
            }
            8 => {
                if opts.interpreter_instructions.is_none() {
                    return rej("start_function");
                }
                let _ = s.u32()?;
            }
            10 => {
                let n = s.u32()?;
                let mut bodies = Vec::new();
                for _ in 0..n {
                    let size = s.u32()? as usize;
                    let start = s.pos;
                    s.skip(size)?;
                    bodies.push(&body[start..start + size]);
                }
                code_bodies = Some(bodies);
            }
            13 => {
                has_tag_section = true;
                continue;
            }
            9 | 11 | 12 => {}
            _ => return Err(Rejected(format!("section_{id}"))),
        }
    }
    if has_tag_section {
        return rej("exceptions");
    }
    if opts.interpreter_instructions.is_some() {
        let kept: Vec<u8> = global_types.iter().filter(|&&(_, m)| m == 1).map(|&(t, _)| t).collect();
        if kept.len() != 1 || kept[0] != 0x7f {
            return rej("interpreter_state");
        }
    }
    if export_names
        .iter()
        .any(|n| *n == WASM_FUEL_GLOBAL_EXPORT || *n == WASM_DEPTH_GLOBAL_EXPORT || *n == WASM_GROW_REFUSED_GLOBAL_EXPORT)
    {
        return rej("reserved_export");
    }
    let body_count = code_bodies.as_ref().map_or(0, |b| b.len());
    if body_count as u64 != func_types.len() as u64 - u64::from(imported_funcs) {
        return rej("function_code_mismatch");
    }

    let fuel_global = if side { imported_globals } else { defined_globals };
    let depth_global = fuel_global + 1;
    let grow_global = fuel_global + 2;
    // A library has the turn's end for itself, behind its own globals
    let turn_end = if side { imported_globals + 3 + defined_globals } else { grow_global + 1 };
    let mut new_globals: Vec<Vec<u8>> = Vec::new();
    if !side {
        let mut fuel_init = alloc::vec![0x7e, 0x01, 0x42];
        encode_s64(&mut fuel_init, opts.interpreter_instructions.unwrap_or(0));
        fuel_init.push(0x0b);
        new_globals.push(fuel_init);
        new_globals.push(alloc::vec![0x7f, 0x01, 0x41, 0x00, 0x0b]);
        new_globals.push(alloc::vec![0x7f, 0x01, 0x41, 0x00, 0x0b]);
    }
    if asks.is_some() {
        new_globals.push(alloc::vec![0x7e, 0x01, 0x42, 0x7f, 0x0b]);
    }
    let export_entry = |name: &str, kind: u8, index: u32| -> Vec<u8> {
        let mut e = Vec::new();
        encode_u32(&mut e, name.len() as u32);
        e.extend_from_slice(name.as_bytes());
        e.push(kind);
        encode_u32(&mut e, index);
        e
    };
    let mut new_exports: Vec<Vec<u8>> = Vec::new();
    if !side {
        new_exports.extend([
            export_entry(WASM_FUEL_GLOBAL_EXPORT, 3, fuel_global),
            export_entry(WASM_DEPTH_GLOBAL_EXPORT, 3, depth_global),
            export_entry(WASM_GROW_REFUSED_GLOBAL_EXPORT, 3, grow_global),
        ]);
        if restarts {
            for (i, &(t, m)) in global_types.iter().enumerate() {
                if m == 0 {
                    continue;
                }
                if t == VAL_V128 || is_ref(t) {
                    return rej("global_state");
                }
                new_exports.push(export_entry(&format!("{STATE_GLOBAL}{i}"), 3, i as u32));
            }
        }
    }

    let mut extra_types: Vec<Vec<u8>> = Vec::new();
    let mut ask = Vec::new();
    if asks.is_some() {
        new_exports.extend([export_entry(WASM_TURN_END_GLOBAL_EXPORT, 3, turn_end), export_entry(WASM_TURN_TABLE_EXPORT, 1, tables)]);
        // if (fuel <= end) call_indirect () -> ()
        ask.push(0x23);
        encode_u32(&mut ask, fuel_global);
        ask.push(0x23);
        encode_u32(&mut ask, turn_end);
        ask.extend_from_slice(&[0x57, 0x04, 0x40, 0x41, 0x00, 0x11]);
        encode_u32(&mut ask, type_results.len() as u32);
        encode_u32(&mut ask, tables);
        ask.push(0x0b);
        extra_types.push(alloc::vec![0x60, 0x00, 0x00]);
    }
    let mut extra_type_index: BTreeMap<Vec<u8>, u32> = BTreeMap::new();
    let mut block_types: Vec<Vec<u8>> = Vec::with_capacity(body_count);
    for i in 0..body_count {
        let type_index = func_types[imported_funcs as usize + i] as usize;
        let Some(results) = type_results.get(type_index) else { return rej("type_index") };
        let mut bt = Vec::new();
        if results.is_empty() {
            bt.push(0x40);
        } else if results.len() == 1 {
            bt.push(results[0]);
        } else if type_param_counts[type_index] == 0 {
            encode_s64(&mut bt, type_index as i64);
        } else {
            let index = match extra_type_index.get(results) {
                Some(&i) => i,
                None => {
                    let index = (type_results.len() + extra_types.len()) as u32;
                    let mut t = alloc::vec![0x60, 0x00];
                    encode_u32(&mut t, results.len() as u32);
                    t.extend_from_slice(results);
                    extra_types.push(t);
                    extra_type_index.insert(results.clone(), index);
                    index
                }
            };
            encode_s64(&mut bt, i64::from(index));
        }
        block_types.push(bt);
    }

    let mut out: Vec<u8> = Vec::with_capacity(bytes.len() * 2);
    out.extend_from_slice(&bytes[0..8]);
    fn emit(out: &mut Vec<u8>, id: u8, parts: &[&[u8]]) {
        let len: usize = parts.iter().map(|p| p.len()).sum();
        out.push(id);
        encode_u32(out, len as u32);
        for p in parts {
            out.extend_from_slice(p);
        }
    }
    fn append_entries(body: &[u8], entries: &[&[u8]]) -> R<Vec<u8>> {
        let mut s = Reader::new(body);
        let n = s.u32()?;
        let mut v = Vec::new();
        encode_u32(&mut v, n + entries.len() as u32);
        v.extend_from_slice(&body[s.pos..]);
        for e in entries {
            v.extend_from_slice(e);
        }
        Ok(v)
    }
    let rank = |id: u8| -> u32 {
        match id {
            13 => 55,
            12 => 95,
            _ => u32::from(id) * 10,
        }
    };
    let mut import_done = !side;
    let mut table_done = asks.is_none();
    let mut global_done = new_globals.is_empty();
    let mut export_done = new_exports.is_empty();
    // One function
    const TURN_TABLE: &[u8] = &[0x70, 0x01, 0x01, 0x01];
    let side_imports_only: Vec<u8> = if side && import_section.is_none() {
        let mut v = alloc::vec![3u8];
        append_side_counter_imports(&mut v);
        v
    } else {
        Vec::new()
    };
    let globals_only: Vec<u8> = {
        let mut v = alloc::vec![new_globals.len() as u8];
        for g in &new_globals {
            v.extend_from_slice(g);
        }
        v
    };
    let exports_only: Vec<u8> = {
        let mut v = alloc::vec![new_exports.len() as u8];
        for e in &new_exports {
            v.extend_from_slice(e);
        }
        v
    };
    let emit_missing_before = |out: &mut Vec<u8>, id: u8, import_done: &mut bool, table_done: &mut bool, global_done: &mut bool, export_done: &mut bool| {
        if !*import_done && rank(id) > 20 {
            emit(out, 2, &[&side_imports_only]);
            *import_done = true;
        }
        if !*table_done && rank(id) > 40 {
            emit(out, 4, &[&[1], TURN_TABLE]);
            *table_done = true;
        }
        if !*global_done && rank(id) > 60 {
            emit(out, 6, &[&globals_only]);
            *global_done = true;
        }
        if !*export_done && rank(id) > 70 {
            emit(out, 7, &[&exports_only]);
            *export_done = true;
        }
    };
    let global_entries: Vec<&[u8]> = new_globals.iter().map(|g| g.as_slice()).collect();
    let export_entries: Vec<&[u8]> = new_exports.iter().map(|e| e.as_slice()).collect();
    for &(id, body) in &sections {
        if id == 0 {
            continue;
        }
        emit_missing_before(&mut out, id, &mut import_done, &mut table_done, &mut global_done, &mut export_done);
        if id == 1 && !extra_types.is_empty() {
            let entries: Vec<&[u8]> = extra_types.iter().map(|t| t.as_slice()).collect();
            let v = append_entries(body, &entries)?;
            emit(&mut out, 1, &[&v]);
            continue;
        }
        if id == 2 {
            if let Some(sec) = &import_section {
                emit(&mut out, 2, &[sec]);
                import_done = true;
                continue;
            }
        }
        if id == 4 && !table_done {
            let v = append_entries(body, &[TURN_TABLE])?;
            emit(&mut out, 4, &[&v]);
            table_done = true;
            continue;
        }
        if id == 6 && !global_done {
            let v = append_entries(body, &global_entries)?;
            emit(&mut out, 6, &[&v]);
            global_done = true;
            continue;
        }
        if id == 7 {
            let shifted = if side { shift_export_globals(body, imported_globals)? } else { body.to_vec() };
            let v = append_entries(&shifted, &export_entries)?;
            emit(&mut out, 7, &[&v]);
            export_done = true;
            continue;
        }
        if id == 5 {
            if let Some(sec) = &memory_section {
                emit(&mut out, 5, &[sec]);
                continue;
            }
        }
        if id == 10 {
            if let Some(bodies) = &code_bodies {
                // Whoever asks only whether the module passes has no use for the metered one
                if opts.validate_only {
                    for (i, fn_body) in bodies.iter().enumerate() {
                        let ty = func_types[imported_funcs as usize + i] as usize;
                        let Some(&params) = type_param_counts.get(ty) else { return rej("type_index") };
                        check_function_body(fn_body, params, opts.forbid_floats, fixed_memories, restarts)?;
                    }
                    continue;
                }
                let walk_types: Vec<crate::body_walk::FuncSig> = if opts.tight {
                    type_param_bytes.iter().zip(&type_results).map(|(p, r)| crate::body_walk::FuncSig {
                        params: p.to_vec(),
                        results: r.clone(),
                    }).collect()
                } else {
                    Vec::new()
                };
                let walk_globals: Vec<u8> = if opts.tight {
                    global_types.iter().map(|&(t, _)| t).collect()
                } else {
                    Vec::new()
                };
                let walk_mod = crate::body_walk::WalkModule {
                    types: &walk_types,
                    functions: &func_types,
                    globals: &walk_globals,
                };
                let mut content = Vec::with_capacity(body.len() * 2);
                encode_u32(&mut content, bodies.len() as u32);
                for (i, fn_body) in bodies.iter().enumerate() {
                    let ty = func_types[imported_funcs as usize + i] as usize;
                    let Some(&params) = type_param_counts.get(ty) else { return rej("type_index") };
                    let analysis = if opts.tight {
                        crate::body_walk::walk_body(&walk_mod, &walk_types[ty], fn_body, |_| false, Asks::default(), None).ok()
                    } else {
                        None
                    };
                    let instrumented = instrument_function_body(
                        fn_body,
                        params,
                        &FunctionMetering {
                            fuel_global,
                            depth_global,
                            grow_global,
                            memory_max_pages: (memory_max_bytes_out / 65_536) as i64,
                            max_call_depth: opts.max_call_depth,
                            forbid_floats: opts.forbid_floats,
                            fixed_memories,
                            restarts,
                            result_block_type: &block_types[i],
                            parameter_weight: type_param_weights[ty],
                            global_shift_from: side.then_some(imported_globals),
                            asks: asks.and_then(|asks| asks.get(i)).copied().unwrap_or_default(),
                            ask: &ask,
                            analysis: analysis.as_ref(),
                        },
                    )?;
                    encode_u32(&mut content, instrumented.len() as u32);
                    content.extend_from_slice(&instrumented);
                }
                emit(&mut out, 10, &[&content]);
                continue;
            }
        }
        emit(&mut out, id, &[body]);
    }
    emit_missing_before(&mut out, 11, &mut import_done, &mut table_done, &mut global_done, &mut export_done);
    Ok(Metered { bytes: out, max_memory_bytes: memory_max_bytes_out + fixed_pages * 65_536 })
}

/// `WebAssembly.validate` restricted to the features the rewriter admits. Modules that use any
/// other feature are rejected by the rewriter on every engine, so the verdict is the same.
pub fn validate(bytes: &[u8]) -> bool {
    use wasmparser::{Validator, WasmFeatures};
    let features = WasmFeatures::MUTABLE_GLOBAL
        | WasmFeatures::SATURATING_FLOAT_TO_INT
        | WasmFeatures::SIGN_EXTENSION
        | WasmFeatures::MULTI_VALUE
        | WasmFeatures::BULK_MEMORY
        | WasmFeatures::REFERENCE_TYPES
        | WasmFeatures::FLOATS
        | WasmFeatures::SIMD
        | WasmFeatures::RELAXED_SIMD
        | WasmFeatures::THREADS
        | WasmFeatures::EXTENDED_CONST
        | WasmFeatures::GC_TYPES;
    Validator::new_with_features(features).validate_all(bytes).is_ok()
}

/// Whether `bytes` are a module with any of the features engines may have, which `validate` does not all know.
pub fn validate_any(bytes: &[u8]) -> bool {
    use wasmparser::{Validator, WasmFeatures};
    Validator::new_with_features(WasmFeatures::all()).validate_all(bytes).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bodies made at random from bytes that are mostly instructions: the check alone and the rewrite must say the same.
    #[test]
    fn a_body_is_refused_alike_when_only_checked() {
        const BYTES: &[u8] = &[
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x0b, 0x0b, 0x0b, 0x0c, 0x0d, 0x0f, 0x10, 0x1a, 0x1c, 0x20, 0x23, 0x24, 0x26,
            0x28, 0x2a, 0x36, 0x3f, 0x40, 0x41, 0x42, 0x43, 0x44, 0x6a, 0x92, 0xd0, 0xd1, 0x70, 0x7f, 0x7d, 0x7b, 0xfc, 0xfd,
            0xfe, 0x12, 0x06, 0xff, 0x80, 0x08, 0x09,
        ];
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let (mut passed, mut refused) = (0u32, 0u32);
        for case in 0..200_000u32 {
            let (forbid_floats, fixed_memories, restarts) = (case & 1 != 0, case & 2 != 0, case & 4 != 0);
            let mut body = Vec::new();
            match next() % 3 {
                0 => body.push(0),
                1 => body.extend_from_slice(&[1, (next() % 4) as u8, BYTES[(next() as usize) % BYTES.len()]]),
                // More locals than a function may have
                _ => body.extend_from_slice(&[1, 0xd0, 0x86, 0x03, 0x7f]),
            }
            for _ in 0..next() % 10 {
                body.push(BYTES[(next() as usize) % BYTES.len()]);
            }
            if next() % 2 == 0 {
                body.push(0x0b);
            }
            let metering = FunctionMetering {
                fuel_global: 0,
                depth_global: 1,
                grow_global: 2,
                memory_max_pages: 16,
                max_call_depth: WASM_MAX_CALL_DEPTH,
                forbid_floats,
                fixed_memories,
                restarts,
                result_block_type: &[0x40],
                parameter_weight: 1,
                global_shift_from: None,
                asks: Asks::default(),
                ask: &[],
                analysis: None,
            };
            let rewritten = instrument_function_body(&body, 1, &metering).map(|_| ()).map_err(|e| e.0);
            let checked = check_function_body(&body, 1, forbid_floats, fixed_memories, restarts).map_err(|e| e.0);
            assert_eq!(checked, rewritten, "body {body:?}, floats {forbid_floats}, memories {fixed_memories}, restarts {restarts}");
            if checked.is_ok() {
                passed += 1;
            } else {
                refused += 1;
            }
        }
        assert!(passed > 1000 && refused > 1000, "{passed} passed, {refused} refused");
    }
}
