//! Deterministic LLVM `dylink.0` dynamic linking (`env.dlopen`, `env.dlsym`, `env.dlclose`,
//! `env.dlerror`, `env.dl_param_counts`) for `wasi-proc-v3` process proofs.
//!
//! Matches `packages/materializer/src/wasm-dynamic-linking.ts` and `wasi-proc-v3.ts` (`link`):
//! - Parses & validates `dylink.0` side modules (`mem_size`, `mem_align`, `table_size`,
//!   `table_alignment`, `needed`, active data segments at `__memory_base`, start function
//!   inspection, prepared module stripped of custom/start/data sections).
//! - Under `#[cfg(feature = "reference")]`, implements the `wasmi` `DynamicLinker` sharing the
//!   main instance's linear memory, `__indirect_function_table`, and `__chronolog_{fuel,depth,grow_refused}`
//!   globals, with exact VFS read recording and fuel parity.

use crate::meter::{dl_function_arity, encode_u32, Reader, Rejected};
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

pub const RTLD_LAZY: u32 = 1;
pub const RTLD_NOW: u32 = 2;
pub const RTLD_NOLOAD: u32 = 4;
pub const RTLD_LOCAL: u32 = 8;
pub const RTLD_GLOBAL: u32 = 256;
pub const RTLD_NODELETE: u32 = 4096;
#[cfg(feature = "reference")]
const RTLD_KNOWN: u32 = RTLD_LAZY | RTLD_NOW | RTLD_NOLOAD | RTLD_LOCAL | RTLD_GLOBAL | RTLD_NODELETE;

pub const MAIN_HANDLE: u32 = 1;
pub const HOST_PROVIDER: i32 = -2;
pub const MAX_NEEDED: usize = 64;
pub const MAX_NAME_BYTES: usize = 4096;
pub const MAX_ALIGN_LOG2: u32 = 16;
pub const MAX_DYNAMIC_TABLE_SLOTS: u32 = 1 << 20;
pub const MAX_LOADED_MODULES: usize = 1024;
pub const MAX_MODULE_SIZE: u64 = 1_073_741_824;
#[cfg(feature = "reference")]
const ERROR_BUFFER_BYTES: u32 = 256;
#[cfg(feature = "reference")]
const NO_COUNT: u8 = 255;

pub const APPLY_GLOBAL_RELOCS: &str = "__wasm_apply_global_relocs";
pub const WASM_EXCEPTION_GLOBAL: &str = "__chronolog_exn";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dylink {
    pub mem_size: u32,
    pub mem_align: u32,
    pub table_size: u32,
    pub table_align: u32,
    pub needed: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SideImportModule {
    Env,
    GotMem,
    GotFunc,
}

impl SideImportModule {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::GotMem => "GOT.mem",
            Self::GotFunc => "GOT.func",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SideImportKind {
    Function,
    Global,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SideImport {
    pub module: SideImportModule,
    pub name: String,
    pub kind: SideImportKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SideExportKind {
    Function,
    Global,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SideExport {
    pub name: String,
    pub kind: SideExportKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SideData {
    pub offset: u32,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct SideModule {
    pub dylink: Dylink,
    pub data: Vec<SideData>,
    pub imports: Vec<SideImport>,
    pub exports: Vec<SideExport>,
    pub prepared: Vec<u8>,
}

pub fn normal_path(path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            parts.pop()?;
            continue;
        }
        parts.push(part);
    }
    let mut out = String::from("/");
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(p);
    }
    Some(out)
}

pub(crate) struct Section<'a> {
    pub(crate) id: u8,
    pub(crate) body: &'a [u8],
    start: usize,
    end: usize,
}

pub(crate) fn read_sections(bytes: &[u8]) -> Result<Vec<Section<'_>>, String> {
    if bytes.len() < 8 || &bytes[0..8] != b"\0asm\x01\0\0\0" {
        return Err("not a WebAssembly module".into());
    }
    let mut r = Reader::new(bytes);
    r.pos = 8;
    let mut out = Vec::new();
    while !r.done() {
        let start = r.pos;
        let id = r.byte().map_err(|_| String::from("malformed module"))?;
        let size = r.u32().map_err(|_| String::from("malformed module"))? as usize;
        let body_start = r.pos;
        r.skip(size).map_err(|_| String::from("malformed module"))?;
        out.push(Section { id, body: &bytes[body_start..r.pos], start, end: r.pos });
    }
    Ok(out)
}

fn parse_dylink_section(body: &[u8]) -> Result<Dylink, String> {
    let mut r = Reader::new(body);
    let name = r.name().map_err(|_| String::from("missing dylink.0 section"))?;
    if name != "dylink.0" {
        return Err("missing dylink.0 section".into());
    }
    let (mut mem_size, mut mem_align, mut table_size, mut table_align) = (0u32, 0u32, 0u32, 0u32);
    let mut needed = Vec::new();
    while !r.done() {
        let ty = r.byte().map_err(|_| String::from("malformed dylink.0 section"))?;
        let size = r.u32().map_err(|_| String::from("malformed dylink.0 section"))? as usize;
        let end = r.pos.checked_add(size).ok_or_else(|| String::from("malformed dylink.0 section"))?;
        if end > body.len() {
            return Err("malformed dylink.0 section".into());
        }
        if ty == 1 {
            mem_size = r.u32().map_err(|_| String::from("malformed dylink.0 section"))?;
            mem_align = r.u32().map_err(|_| String::from("malformed dylink.0 section"))?;
            table_size = r.u32().map_err(|_| String::from("malformed dylink.0 section"))?;
            table_align = r.u32().map_err(|_| String::from("malformed dylink.0 section"))?;
        } else if ty == 2 {
            let n = r.u32().map_err(|_| String::from("malformed dylink.0 section"))? as usize;
            if n > MAX_NEEDED {
                return Err("too many needed libraries".into());
            }
            for _ in 0..n {
                let dep = r.name().map_err(|_| String::from("malformed dylink.0 section"))?;
                needed.push(dep.to_string());
            }
        }
        r.pos = end;
    }
    if r.pos != body.len() {
        return Err("malformed dylink.0 section".into());
    }
    if mem_align > MAX_ALIGN_LOG2 || table_align > MAX_ALIGN_LOG2 {
        return Err("alignment over the limit".into());
    }
    if table_size > MAX_DYNAMIC_TABLE_SLOTS {
        return Err("table over the limit".into());
    }
    Ok(Dylink { mem_size, mem_align, table_size, table_align, needed })
}

fn const_expr(r: &mut Reader<'_>, global_imports: u32) -> Result<(), String> {
    loop {
        let op = r.byte().map_err(|_| String::from("malformed module"))?;
        match op {
            0x0b => return Ok(()),
            0x41 | 0x42 => r.skip_sleb(10).map_err(|_| String::from("malformed module"))?,
            0x43 => r.skip(4).map_err(|_| String::from("malformed module"))?,
            0x44 => r.skip(8).map_err(|_| String::from("malformed module"))?,
            0x23 => {
                let g = r.u32().map_err(|_| String::from("malformed module"))?;
                if g >= global_imports {
                    return Err("initializer reads a defined global".into());
                }
            }
            0xd2 => {
                r.u32().map_err(|_| String::from("malformed module"))?;
            }
            0xd0 => {
                r.byte().map_err(|_| String::from("malformed module"))?;
            }
            0xfd => {
                let sub = r.u32().map_err(|_| String::from("malformed module"))?;
                if sub != 12 {
                    return Err("unsupported initializer".into());
                }
                r.skip(16).map_err(|_| String::from("malformed module"))?;
            }
            0x6a..=0x6c | 0x7c..=0x7e => {}
            _ => return Err("unsupported initializer".into()),
        }
    }
}

fn data_offset(r: &mut Reader<'_>, memory_base: i32) -> Result<u32, String> {
    let bad = || String::from("data segment not at the memory base");
    if r.byte().map_err(|_| bad())? != 0x23 || r.u32().map_err(|_| bad())? as i32 != memory_base {
        return Err(bad());
    }
    let mut offset: i32 = 0;
    let mut op = r.byte().map_err(|_| bad())?;
    if op == 0x41 {
        offset = r.sleb32().map_err(|_| bad())?;
        if r.byte().map_err(|_| bad())? != 0x6a {
            return Err(bad());
        }
        op = r.byte().map_err(|_| bad())?;
    }
    if op != 0x0b || offset < 0 {
        return Err(bad());
    }
    Ok(offset as u32)
}

fn start_function(
    start: u32,
    function_imports: u32,
    bodies: &[&[u8]],
    bases: &BTreeSet<u32>,
    memory_base: i32,
    global_imports: u32,
) -> Result<Option<u32>, String> {
    let body = |index: u32| -> Result<Reader<'_>, String> {
        let code = index
            .checked_sub(function_imports)
            .and_then(|i| bodies.get(i as usize))
            .ok_or_else(|| String::from("unsupported start function"))?;
        let mut r = Reader::new(code);
        if r.u32().map_err(|_| String::from("unsupported start function"))? != 0 {
            return Err("unsupported start function".into());
        }
        Ok(r)
    };
    let relocates = |index: u32| -> Result<bool, String> {
        let mut r = body(index)?;
        loop {
            let Ok(op) = r.byte() else { return Ok(false) };
            if op == 0x0b {
                return Ok(r.done());
            }
            if op != 0x23 {
                return Ok(false);
            }
            let Ok(g) = r.u32() else { return Ok(false) };
            if !bases.contains(&g) {
                return Ok(false);
            }
            if r.byte().ok() != Some(0x41) || r.skip_sleb(5).is_err() {
                return Ok(false);
            }
            if r.byte().ok() != Some(0x6a) || r.byte().ok() != Some(0x24) {
                return Ok(false);
            }
            let Ok(dst) = r.u32() else { return Ok(false) };
            if dst < global_imports {
                return Ok(false);
            }
        }
    };
    let zeroes = |index: u32| -> Result<bool, String> {
        let mut r = body(index)?;
        loop {
            let Ok(op) = r.byte() else { return Ok(false) };
            if op == 0x0b {
                return Ok(r.done());
            }
            if op == 0x41 {
                if r.skip_sleb(5).is_err() {
                    return Ok(false);
                }
            } else if op == 0x23 {
                if r.u32().ok().map(|g| g as i32) != Some(memory_base) {
                    return Ok(false);
                }
            } else if op == 0x6a {
                continue;
            } else if op == 0xfc {
                let Ok(sub) = r.u32() else { return Ok(false) };
                if sub == 0x0b {
                    if r.byte().ok() != Some(0) {
                        return Ok(false);
                    }
                } else if sub == 0x09 {
                    if r.u32().is_err() {
                        return Ok(false);
                    }
                } else {
                    return Ok(false);
                }
            } else {
                return Ok(false);
            }
        }
    };
    if relocates(start)? {
        return Ok(Some(start));
    }
    if zeroes(start)? {
        return Ok(None);
    }
    let mut r = body(start)?;
    let mut calls = Vec::new();
    loop {
        let op = r.byte().map_err(|_| String::from("unsupported start function"))?;
        if op == 0x0b {
            break;
        }
        if op != 0x10 {
            return Err("unsupported start function".into());
        }
        calls.push(r.u32().map_err(|_| String::from("unsupported start function"))?);
    }
    if !r.done() || calls.len() != 2 || !relocates(calls[0])? || !zeroes(calls[1])? {
        return Err("unsupported start function".into());
    }
    Ok(Some(calls[0]))
}

fn with_export(body: Option<&[u8]>, name: &str, index: u32) -> Result<Vec<u8>, String> {
    let raw = body.unwrap_or(&[0]);
    let mut r = Reader::new(raw);
    let count = r.u32().map_err(|_| String::from("malformed module"))?;
    let mut out = Vec::with_capacity(raw.len() + name.len() + 8);
    encode_u32(&mut out, count + 1);
    out.extend_from_slice(&raw[r.pos..]);
    encode_u32(&mut out, name.len() as u32);
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    encode_u32(&mut out, index);
    Ok(out)
}

/// Parse and validate an LLVM `dylink.0` side module, matching `parseSideModule` in
/// `packages/materializer/src/wasm-dynamic-linking.ts`.
pub fn parse_side_module(bytes: &[u8]) -> Result<SideModule, String> {
    let all = read_sections(bytes)?;
    let first = all.first().ok_or_else(|| String::from("missing dylink.0 section"))?;
    if first.id != 0 {
        return Err("missing dylink.0 section".into());
    }
    let dylink = parse_dylink_section(first.body)?;
    let mut imports = Vec::new();
    let mut exports = Vec::new();
    let mut data = Vec::new();
    let mut global_imports: u32 = 0;
    let mut function_imports: u32 = 0;
    let mut memory_base: i32 = -1;
    let mut bases: BTreeSet<u32> = BTreeSet::new();
    let mut start: Option<u32> = None;
    let mut bodies: Vec<&[u8]> = Vec::new();

    for s in &all {
        let mut r = Reader::new(s.body);
        match s.id {
            2 => {
                let n = r.u32().map_err(|_| String::from("malformed module"))?;
                for _ in 0..n {
                    let module = r.name().map_err(|_| String::from("malformed module"))?;
                    let name = r.name().map_err(|_| String::from("malformed module"))?;
                    let kind = r.byte().map_err(|_| String::from("malformed module"))?;
                    if name.starts_with("__chronolog_") {
                        return Err(format!("reserved import {module}.{name}"));
                    }
                    match kind {
                        0 => {
                            r.u32().map_err(|_| String::from("malformed module"))?;
                            function_imports += 1;
                            if module != "env" {
                                return Err(format!("forbidden import {module}.{name}"));
                            }
                            imports.push(SideImport {
                                module: SideImportModule::Env,
                                name: name.to_string(),
                                kind: SideImportKind::Function,
                            });
                        }
                        1 => {
                            let elem = r.byte().map_err(|_| String::from("malformed module"))?;
                            if module != "env" || name != "__indirect_function_table" || elem != 0x70 {
                                return Err(format!("forbidden import {module}.{name}"));
                            }
                            let flags = r.byte().map_err(|_| String::from("malformed module"))?;
                            r.u32().map_err(|_| String::from("malformed module"))?;
                            if flags & 1 != 0 {
                                r.u32().map_err(|_| String::from("malformed module"))?;
                            }
                            if flags > 1 {
                                return Err(format!("forbidden import {module}.{name}"));
                            }
                        }
                        2 => {
                            let flags = r.byte().map_err(|_| String::from("malformed module"))?;
                            r.u32().map_err(|_| String::from("malformed module"))?;
                            if flags & 1 != 0 {
                                r.u32().map_err(|_| String::from("malformed module"))?;
                            }
                            if module != "env" || name != "memory" || flags > 1 {
                                return Err(format!("forbidden import {module}.{name}"));
                            }
                        }
                        3 => {
                            let ty = r.byte().map_err(|_| String::from("malformed module"))?;
                            let mutable = r.byte().map_err(|_| String::from("malformed module"))?;
                            let index = global_imports;
                            global_imports += 1;
                            if module == "env" && (name == "__memory_base" || name == "__table_base") {
                                if ty != 0x7f || mutable != 0 {
                                    return Err(format!("forbidden import {module}.{name}"));
                                }
                                if name == "__memory_base" {
                                    memory_base = index as i32;
                                }
                                bases.insert(index);
                            } else if module == "GOT.mem" || module == "GOT.func" {
                                if ty != 0x7f || mutable != 1 {
                                    return Err(format!("forbidden import {module}.{name}"));
                                }
                                imports.push(SideImport {
                                    module: if module == "GOT.mem" { SideImportModule::GotMem } else { SideImportModule::GotFunc },
                                    name: name.to_string(),
                                    kind: SideImportKind::Global,
                                });
                            } else if module == "env" {
                                imports.push(SideImport {
                                    module: SideImportModule::Env,
                                    name: name.to_string(),
                                    kind: SideImportKind::Global,
                                });
                            } else {
                                return Err(format!("forbidden import {module}.{name}"));
                            }
                        }
                        4 => {
                            r.byte().map_err(|_| String::from("malformed module"))?;
                            r.u32().map_err(|_| String::from("malformed module"))?;
                            if module != "env" {
                                return Err(format!("forbidden import {module}.{name}"));
                            }
                        }
                        _ => return Err(format!("forbidden import {module}.{name}")),
                    }
                }
            }
            4 => return Err("side module defines a table".into()),
            5 => return Err("side module defines a memory".into()),
            13 => return Err("side module defines an exception tag".into()),
            7 => {
                let n = r.u32().map_err(|_| String::from("malformed module"))?;
                for _ in 0..n {
                    let name = r.name().map_err(|_| String::from("malformed module"))?;
                    let kind = r.byte().map_err(|_| String::from("malformed module"))?;
                    r.u32().map_err(|_| String::from("malformed module"))?;
                    exports.push(SideExport {
                        name: name.to_string(),
                        kind: match kind {
                            0 => SideExportKind::Function,
                            3 => SideExportKind::Global,
                            _ => SideExportKind::Other,
                        },
                    });
                }
            }
            6 => {
                let n = r.u32().map_err(|_| String::from("malformed module"))?;
                for _ in 0..n {
                    r.byte().map_err(|_| String::from("malformed module"))?;
                    r.byte().map_err(|_| String::from("malformed module"))?;
                    const_expr(&mut r, global_imports)?;
                }
            }
            9 => {
                let n = r.u32().map_err(|_| String::from("malformed module"))?;
                for _ in 0..n {
                    if r.u32().map_err(|_| String::from("malformed module"))? != 0 {
                        return Err("unsupported element segment".into());
                    }
                    const_expr(&mut r, global_imports)?;
                    let k = r.u32().map_err(|_| String::from("malformed module"))?;
                    for _ in 0..k {
                        r.u32().map_err(|_| String::from("malformed module"))?;
                    }
                }
            }
            8 => {
                start = Some(r.u32().map_err(|_| String::from("malformed module"))?);
            }
            10 => {
                let n = r.u32().map_err(|_| String::from("malformed module"))?;
                for _ in 0..n {
                    let size = r.u32().map_err(|_| String::from("malformed module"))? as usize;
                    let body_start = r.pos;
                    r.skip(size).map_err(|_| String::from("malformed module"))?;
                    bodies.push(&s.body[body_start..r.pos]);
                }
            }
            11 => {
                let n = r.u32().map_err(|_| String::from("malformed module"))?;
                for _ in 0..n {
                    let flags = r.u32().map_err(|_| String::from("malformed module"))?;
                    if flags == 1 {
                        return Err("passive data segment".into());
                    }
                    if flags == 2 && r.u32().map_err(|_| String::from("malformed module"))? != 0 {
                        return Err("data segment for another memory".into());
                    }
                    if flags > 2 {
                        return Err("malformed data segment".into());
                    }
                    let offset = data_offset(&mut r, memory_base)?;
                    let size = r.u32().map_err(|_| String::from("malformed module"))?;
                    let seg_start = r.pos;
                    r.skip(size as usize).map_err(|_| String::from("malformed module"))?;
                    if u64::from(offset) + u64::from(size) > u64::from(dylink.mem_size) {
                        return Err("data segment beyond mem_size".into());
                    }
                    data.push(SideData { offset, bytes: s.body[seg_start..r.pos].to_vec() });
                }
            }
            _ => {}
        }
    }

    let relocs = match start {
        None => None,
        Some(idx) => start_function(idx, function_imports, &bodies, &bases, memory_base, global_imports)?,
    };
    let has_export_section = all.iter().any(|x| x.id == 7);
    let mut emitted_synth_export = false;
    let mut prepared = Vec::with_capacity(bytes.len());
    prepared.extend_from_slice(&bytes[0..8]);
    for s in &all {
        if matches!(s.id, 0 | 8 | 11 | 12) {
            continue;
        }
        if let Some(reloc_fn) = relocs {
            if s.id > 7 && !has_export_section && !emitted_synth_export {
                let body = with_export(None, APPLY_GLOBAL_RELOCS, reloc_fn)?;
                prepared.push(7);
                encode_u32(&mut prepared, body.len() as u32);
                prepared.extend_from_slice(&body);
                emitted_synth_export = true;
            }
            if s.id == 7 {
                if exports.iter().any(|e| e.name == APPLY_GLOBAL_RELOCS) {
                    return Err(format!("exports {APPLY_GLOBAL_RELOCS}"));
                }
                let body = with_export(Some(s.body), APPLY_GLOBAL_RELOCS, reloc_fn)?;
                prepared.push(7);
                encode_u32(&mut prepared, body.len() as u32);
                prepared.extend_from_slice(&body);
                continue;
            }
        }
        prepared.extend_from_slice(&bytes[s.start..s.end]);
    }
    if let Some(reloc_fn) = relocs {
        if !has_export_section && !emitted_synth_export {
            let body = with_export(None, APPLY_GLOBAL_RELOCS, reloc_fn)?;
            prepared.push(7);
            encode_u32(&mut prepared, body.len() as u32);
            prepared.extend_from_slice(&body);
        }
    }
    if !crate::meter::validate_any(&prepared) {
        return Err("invalid module".into());
    }
    Ok(SideModule { dylink, data, imports, exports, prepared })
}

/// Check whether active element segments in a side module's `prepared` bytes fit in `table_len`.
pub fn side_segments_fit(prepared: &[u8], table_len: u64, global_vals: &[Option<i32>]) -> bool {
    let Ok(secs) = crate::admission::sections(prepared) else { return false };
    let mut globals: Vec<Option<i32>> = global_vals.to_vec();
    for (id, mut r) in secs {
        match id {
            6 => {
                let Ok(n) = r.u32() else { return false };
                for _ in 0..n {
                    if r.skip(2).is_err() {
                        return false;
                    }
                    let Ok(v) = crate::admission::constant(&mut r, &globals) else { return false };
                    globals.push(v);
                }
            }
            9 => {
                let Ok(n) = r.u32() else { return false };
                for _ in 0..n {
                    let Ok(flags) = r.u32() else { return false };
                    if flags != 0 {
                        return false;
                    }
                    let Ok(Some(at)) = crate::admission::constant(&mut r, &globals) else { return false };
                    let Ok(len) = r.u32() else { return false };
                    for _ in 0..len {
                        if r.u32().is_err() {
                            return false;
                        }
                    }
                    if u64::from(at as u32) + u64::from(len) > table_len {
                        return false;
                    }
                }
            }
            _ => {}
        }
    }
    true
}

/// Why a library is not loaded.
#[derive(Debug)]
pub enum Unloadable {
    /// The runtime refuses it for this: `dlopen` answers 0, and `dlerror` says `<path>: refused (<this>)`.
    Refused(String),
    /// The runtime may load it, or refuse it in other words: the run has no proof.
    Unlike(String),
}

/// What the runtime meters of a library (`sideBuild` in `wasi-proc-v3.ts`): `prepared` without its atomic instructions. `exceptions`:
/// whether the program has the global by which functions say that they threw.
pub fn lower_side(prepared: &[u8], exceptions: bool) -> Result<Vec<u8>, Unloadable> {
    let plain = if exceptions { lower_side_exceptions(prepared).map_err(Unloadable::Unlike)? } else { prepared.to_vec() };
    crate::side_atomics::lower_side_atomics(plain).map_err(|why| {
        // The runtime lowers exceptions first for every program, and may have refused it there
        match (why, lower_side_exceptions(prepared)) {
            (Unloadable::Refused(why), Err(_)) => Unloadable::Unlike(why),
            (why, _) => why,
        }
    })
}

/// Lower a plain (exception-free) `dylink.0` side module identically to
/// `lowerWasmExceptions(prepared, 'side')` in `packages/materializer/src/wasm-exception-lowering.ts`:
/// imports `(import "env" "__chronolog_exn" (global (mut i64)))` after the last global import,
/// shifts defined globals up by 1, appends 1 `i64` scratch local per function, and inserts
/// `global.get $__chronolog_exn; i64.const 0; i64.ne; br_if $escape` after calls that may throw
/// (`env.*` imports, `call_indirect`, and transitive callers).
pub fn lower_side_exceptions(prepared: &[u8]) -> Result<Vec<u8>, String> {
    let all = read_sections(prepared)?;
    let mut types: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut func_types: Vec<u32> = Vec::new();
    let mut imported_funcs: u32 = 0;
    let mut imported_globals: u32 = 0;
    let mut last_global_import: i32 = -1;
    let mut env_functions: BTreeSet<u32> = BTreeSet::new();
    let mut bodies: Vec<&[u8]> = Vec::new();

    for s in &all {
        let mut r = Reader::new(s.body);
        match s.id {
            1 => {
                let n = r.u32().map_err(|_| String::from("malformed module"))?;
                for _ in 0..n {
                    if r.byte().map_err(|_| String::from("malformed module"))? != 0x60 {
                        return Err("exception_type_form".into());
                    }
                    let params = r.vector().map_err(|_| String::from("malformed module"))?.to_vec();
                    let results = r.vector().map_err(|_| String::from("malformed module"))?.to_vec();
                    types.push((params, results));
                }
            }
            2 => {
                let n = r.u32().map_err(|_| String::from("malformed module"))?;
                for i in 0..n {
                    let module = r.name().map_err(|_| String::from("malformed module"))?;
                    let name = r.name().map_err(|_| String::from("malformed module"))?;
                    let kind = r.byte().map_err(|_| String::from("malformed module"))?;
                    match kind {
                        0 => {
                            if module == "env" {
                                env_functions.insert(imported_funcs);
                            }
                            func_types.push(r.u32().map_err(|_| String::from("malformed module"))?);
                            imported_funcs += 1;
                        }
                        1 => {
                            r.byte().map_err(|_| String::from("malformed module"))?;
                            let flags = r.byte().map_err(|_| String::from("malformed module"))?;
                            r.u32().map_err(|_| String::from("malformed module"))?;
                            if flags & 1 != 0 {
                                r.u32().map_err(|_| String::from("malformed module"))?;
                            }
                        }
                        2 => {
                            let flags = r.byte().map_err(|_| String::from("malformed module"))?;
                            r.u32().map_err(|_| String::from("malformed module"))?;
                            if flags & 1 != 0 {
                                r.u32().map_err(|_| String::from("malformed module"))?;
                            }
                        }
                        3 => {
                            r.byte().map_err(|_| String::from("malformed module"))?;
                            r.byte().map_err(|_| String::from("malformed module"))?;
                            if module == "env" && name == WASM_EXCEPTION_GLOBAL {
                                return Err("exception_global_import".into());
                            }
                            imported_globals += 1;
                            last_global_import = i as i32;
                        }
                        _ => return Err("exception_tag_import".into()),
                    }
                }
            }
            3 => {
                let n = r.u32().map_err(|_| String::from("malformed module"))?;
                for _ in 0..n {
                    func_types.push(r.u32().map_err(|_| String::from("malformed module"))?);
                }
            }
            10 => {
                let n = r.u32().map_err(|_| String::from("malformed module"))?;
                for _ in 0..n {
                    let size = r.u32().map_err(|_| String::from("malformed module"))? as usize;
                    let start = r.pos;
                    r.skip(size).map_err(|_| String::from("malformed module"))?;
                    bodies.push(&s.body[start..r.pos]);
                }
            }
            13 => return Err("exception_tag_defined".into()),
            _ => {}
        }
    }

    // Scan bodies to build `may_throw` fixpoint (`env` function imports, `call_indirect`, and callers).
    let total_funcs = func_types.len();
    let mut callers: Vec<Vec<u32>> = alloc::vec![Vec::new(); total_funcs];
    let mut may_throw: BTreeSet<u32> = BTreeSet::new();
    let mut pending: Vec<u32> = Vec::new();
    for (i, body) in bodies.iter().enumerate() {
        let f = imported_funcs + i as u32;
        let mut r = Reader::new(body);
        let groups = r.u32().map_err(|_| String::from("malformed module"))?;
        for _ in 0..groups {
            r.u32().map_err(|_| String::from("malformed module"))?;
            r.byte().map_err(|_| String::from("malformed module"))?;
        }
        let mut throws = false;
        while !r.done() {
            let op = r.byte().map_err(|_| String::from("malformed module"))?;
            match op {
                0x10 => {
                    let callee = r.u32().map_err(|_| String::from("malformed module"))?;
                    if (callee as usize) < callers.len() && callers[callee as usize].last() != Some(&f) {
                        callers[callee as usize].push(f);
                    }
                    if env_functions.contains(&callee) {
                        throws = true;
                    }
                }
                0x11 => {
                    r.u32().map_err(|_| String::from("malformed module"))?;
                    r.u32().map_err(|_| String::from("malformed module"))?;
                    throws = true;
                }
                _ => {
                    crate::side_atomics::skip_any(&mut r, op).map_err(|Rejected(why)| why)?;
                }
            }
        }
        if throws {
            may_throw.insert(f);
            pending.push(f);
        }
    }
    while let Some(f) = pending.pop() {
        for &caller in &callers[f as usize] {
            if may_throw.insert(caller) {
                pending.push(caller);
            }
        }
    }

    let exn_global = imported_globals;
    let mut exn_import = Vec::new();
    exn_import.push(3);
    exn_import.extend_from_slice(b"env");
    encode_u32(&mut exn_import, WASM_EXCEPTION_GLOBAL.len() as u32);
    exn_import.extend_from_slice(WASM_EXCEPTION_GLOBAL.as_bytes());
    exn_import.extend_from_slice(&[3, 0x7e, 0x01]);

    let mut exn_global_leb = Vec::new();
    encode_u32(&mut exn_global_leb, exn_global);

    let emit_zeros = |out: &mut Vec<u8>, results: &[u8]| {
        for &t in results {
            match t {
                0x7f => out.extend_from_slice(&[0x41, 0x00]),
                0x7e => out.extend_from_slice(&[0x42, 0x00]),
                0x7d => out.extend_from_slice(&[0x43, 0, 0, 0, 0]),
                0x7c => out.extend_from_slice(&[0x44, 0, 0, 0, 0, 0, 0, 0, 0]),
                0x7b => {
                    out.extend_from_slice(&[0xfd, 0x0c]);
                    out.extend_from_slice(&[0u8; 16]);
                }
                _ => out.extend_from_slice(&[0xd0, t]),
            }
        }
    };

    let mut out = Vec::with_capacity(prepared.len() + 256);
    out.extend_from_slice(&prepared[0..8]);
    let mut emitted_imports = false;

    for s in &all {
        if !emitted_imports && s.id > 2 {
            let mut body = alloc::vec![1u8];
            body.extend_from_slice(&exn_import);
            out.push(2);
            encode_u32(&mut out, body.len() as u32);
            out.extend_from_slice(&body);
            emitted_imports = true;
        }
        match s.id {
            2 => {
                let mut r = Reader::new(s.body);
                let n = r.u32().map_err(|_| String::from("malformed module"))?;
                let mut body = Vec::with_capacity(s.body.len() + exn_import.len() + 4);
                encode_u32(&mut body, n + 1);
                for i in 0..n {
                    let start = r.pos;
                    r.name().map_err(|_| String::from("malformed module"))?;
                    r.name().map_err(|_| String::from("malformed module"))?;
                    let kind = r.byte().map_err(|_| String::from("malformed module"))?;
                    match kind {
                        0 => {
                            r.u32().map_err(|_| String::from("malformed module"))?;
                        }
                        1 => {
                            r.byte().map_err(|_| String::from("malformed module"))?;
                            let flags = r.byte().map_err(|_| String::from("malformed module"))?;
                            r.u32().map_err(|_| String::from("malformed module"))?;
                            if flags & 1 != 0 {
                                r.u32().map_err(|_| String::from("malformed module"))?;
                            }
                        }
                        2 => {
                            let flags = r.byte().map_err(|_| String::from("malformed module"))?;
                            r.u32().map_err(|_| String::from("malformed module"))?;
                            if flags & 1 != 0 {
                                r.u32().map_err(|_| String::from("malformed module"))?;
                            }
                        }
                        3 => {
                            r.byte().map_err(|_| String::from("malformed module"))?;
                            r.byte().map_err(|_| String::from("malformed module"))?;
                        }
                        _ => return Err("exception_tag_import".into()),
                    }
                    body.extend_from_slice(&s.body[start..r.pos]);
                    if kind == 3 && i as i32 == last_global_import {
                        body.extend_from_slice(&exn_import);
                    }
                }
                if imported_globals == 0 {
                    body.extend_from_slice(&exn_import);
                }
                out.push(2);
                encode_u32(&mut out, body.len() as u32);
                out.extend_from_slice(&body);
                emitted_imports = true;
            }
            7 => {
                let mut r = Reader::new(s.body);
                let n = r.u32().map_err(|_| String::from("malformed module"))?;
                let mut body = Vec::with_capacity(s.body.len() + 8);
                encode_u32(&mut body, n);
                for _ in 0..n {
                    let name_start = r.pos;
                    r.name().map_err(|_| String::from("malformed module"))?;
                    let name_end = r.pos;
                    let kind = r.byte().map_err(|_| String::from("malformed module"))?;
                    let index = r.u32().map_err(|_| String::from("malformed module"))?;
                    let target = if kind == 3 && index >= imported_globals { index + 1 } else { index };
                    body.extend_from_slice(&s.body[name_start..name_end]);
                    body.push(kind);
                    encode_u32(&mut body, target);
                }
                out.push(7);
                encode_u32(&mut out, body.len() as u32);
                out.extend_from_slice(&body);
            }
            10 => {
                let mut content = Vec::with_capacity(s.body.len() * 2);
                encode_u32(&mut content, bodies.len() as u32);
                for (i, body) in bodies.iter().enumerate() {
                    let ty = &types[func_types[imported_funcs as usize + i] as usize];
                    let escapes = ty.1.len() <= 1;
                    let mut r = Reader::new(body);
                    let groups = r.u32().map_err(|_| String::from("malformed module"))?;
                    let mut locals = Vec::new();
                    encode_u32(&mut locals, groups + 1);
                    for _ in 0..groups {
                        let cnt = r.u32().map_err(|_| String::from("malformed module"))?;
                        let val_ty = r.byte().map_err(|_| String::from("malformed module"))?;
                        encode_u32(&mut locals, cnt);
                        locals.push(val_ty);
                    }
                    locals.extend_from_slice(&[1, 0x7e]); // 1 i64 scratch local (matching lowerBody)

                    let mut code_out = Vec::with_capacity(body.len() + 32);
                    let mut depth: u32 = 1;
                    let mut escaped = false;
                    while !r.done() {
                        let start = r.pos;
                        let op = r.byte().map_err(|_| String::from("malformed module"))?;
                        match op {
                            0x02..=0x04 => {
                                crate::side_atomics::skip_any(&mut r, op).map_err(|Rejected(why)| why)?;
                                code_out.extend_from_slice(&body[start..r.pos]);
                                depth += 1;
                            }
                            0x0b => {
                                depth -= 1;
                                if depth == 0 {
                                    if escaped {
                                        code_out.extend_from_slice(&[0x0b, 0x0f, 0x0b]);
                                        emit_zeros(&mut code_out, &ty.1);
                                    }
                                    code_out.push(0x0b);
                                } else {
                                    code_out.push(0x0b);
                                }
                            }
                            0x10 => {
                                let callee = r.u32().map_err(|_| String::from("malformed module"))?;
                                // The linker leaves long numbers, and the runtime's pass writes short ones
                                code_out.push(op);
                                encode_u32(&mut code_out, callee);
                                if may_throw.contains(&callee) || env_functions.contains(&callee) {
                                    code_out.push(0x23);
                                    code_out.extend_from_slice(&exn_global_leb);
                                    code_out.extend_from_slice(&[0x42, 0x00, 0x52]);
                                    if escapes {
                                        escaped = true;
                                        code_out.push(0x0d);
                                        encode_u32(&mut code_out, depth);
                                    } else {
                                        code_out.extend_from_slice(&[0x04, 0x40]);
                                        emit_zeros(&mut code_out, &ty.1);
                                        code_out.extend_from_slice(&[0x0f, 0x0b]);
                                    }
                                }
                            }
                            0x11 => {
                                crate::side_atomics::skip_any(&mut r, op).map_err(|Rejected(why)| why)?;
                                code_out.extend_from_slice(&body[start..r.pos]);
                                code_out.push(0x23);
                                code_out.extend_from_slice(&exn_global_leb);
                                code_out.extend_from_slice(&[0x42, 0x00, 0x52]);
                                if escapes {
                                    escaped = true;
                                    code_out.push(0x0d);
                                    encode_u32(&mut code_out, depth);
                                } else {
                                    code_out.extend_from_slice(&[0x04, 0x40]);
                                    emit_zeros(&mut code_out, &ty.1);
                                    code_out.extend_from_slice(&[0x0f, 0x0b]);
                                }
                            }
                            0x23 | 0x24 => {
                                let idx = r.u32().map_err(|_| String::from("malformed module"))?;
                                code_out.push(op);
                                encode_u32(&mut code_out, if idx >= imported_globals { idx + 1 } else { idx });
                            }
                            _ => {
                                crate::side_atomics::skip_any(&mut r, op).map_err(|Rejected(why)| why)?;
                                code_out.extend_from_slice(&body[start..r.pos]);
                            }
                        }
                    }
                    let mut fn_bytes = Vec::with_capacity(locals.len() + code_out.len() + 4);
                    fn_bytes.extend_from_slice(&locals);
                    if escaped {
                        let res_bt = ty.1.first().copied().unwrap_or(0x40);
                        fn_bytes.extend_from_slice(&[0x02, 0x40, 0x02, res_bt]);
                    }
                    fn_bytes.extend_from_slice(&code_out);
                    encode_u32(&mut content, fn_bytes.len() as u32);
                    content.extend_from_slice(&fn_bytes);
                }
                out.push(10);
                encode_u32(&mut out, content.len() as u32);
                out.extend_from_slice(&content);
            }
            _ => {
                out.extend_from_slice(&prepared[s.start..s.end]);
            }
        }
    }
    Ok(out)
}

/// Validate a side module through the full `dylink.0` + metering + engine limits pipeline.
pub fn admit_side_module(bytes: &[u8], max_memory_bytes: u64) -> Result<(SideModule, Vec<u8>), String> {
    let side = parse_side_module(bytes)?;
    let metered = crate::meter::instrument_with(
        &lower_side(&side.prepared, false).map_err(|why| format!("{why:?}"))?,
        max_memory_bytes,
        crate::meter::LinkingMode::Side,
        crate::meter::validate,
    )
    .map_err(|Rejected(why)| format!("refused ({why})"))?;
    crate::admission::check_side_limits(&metered.bytes).map_err(|stop| format!("refused ({stop:?})"))?;
    Ok((side, metered.bytes))
}

/// Check if an `env.*` function name is one of the 5 host `dl*` calls.
pub fn is_dl_import(name: &str) -> bool {
    dl_function_arity(name).is_some()
}

// --- `wasmi` runtime dynamic linker (`#[cfg(feature = "reference")]`) -----------------------

#[cfg(feature = "reference")]
pub(crate) mod runtime {
    use super::*;
    use crate::host::{Instance as HostInstance, Process, Shared, Stop};
    use crate::meter::{WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_GROW_REFUSED_GLOBAL_EXPORT};
    use alloc::collections::BTreeMap;
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;
    use wasmi::{
        AsContextMut, Caller, Engine, Error, Extern, ExternType, Func, Global, Instance, Linker, Memory, Module,
        Mutability, Nullable, Ref, Table, Val,
    };

    pub struct LinkedRecord {
        pub path: String,
        pub global: bool,
        pub refs: u32,
        pub memory_base: u32,
        pub needed: Vec<usize>,
        pub instance: Instance,
    }

    pub struct DynamicLinkRuntime {
        pub main: Instance,
        pub memory: Memory,
        pub table: Table,
        pub fuel_global: Global,
        pub depth_global: Global,
        pub grow_global: Global,
        /// Main's exported `__chronolog_exn` global (present when main was lowered by `lowerWasmExceptions`).
        pub exn_global: Option<Global>,
        pub main_table_end: u32,
        pub table_size: u32,
        pub max_memory_bytes: u64,
        pub modules: Vec<LinkedRecord>,
        /// `(provider, name) -> table slot index` (`provider == -1` for main).
        pub slot_of: BTreeMap<(i32, String), u32>,
        /// Lazily populated map of main's own function slots `[0..main_table_end)`.
        pub main_slots: Option<BTreeMap<String, u32>>,
        pub error_buffer: u32,
        pub error: Option<String>,
        used: bool,
    }

    /// Accessor bridging `wasmi::Store<T>` to `Shared`, `Process`, `DynamicLinkRuntime`, and `Engine`.
    pub trait DlStoreData: Sized + 'static {
        fn dl_take_state(&mut self) -> (Shared, Process, DynamicLinkRuntime);
        fn dl_put_state(&mut self, sh: Shared, proc: Process, dl: DynamicLinkRuntime);
        fn dl_engine(&self) -> Engine;
        fn dl_make_host_error(stop: Stop) -> Error;
        /// The error of a guest function that `dlopen` called. One that waits or starts a process there cannot be gone on with.
        fn dl_left(e: Error) -> Error;
        /// A library is there, and may ask whether the process's turn is over.
        fn dl_loaded(caller: &mut Caller<'_, Self>, instance: &Instance);
        /// Nobody else runs before a function that `dlopen` calls is through: its turn has no end, or that which it had. The end before.
        fn dl_alone(caller: &mut Caller<'_, Self>, end: Option<i64>) -> i64;
        fn dl_dl_import_handler(name: &'static str) -> fn(Caller<'_, Self>, &[Val], &mut [Val]) -> Result<(), Error>;
    }

    struct MemFuel<'a, C> {
        ctx: &'a mut C,
        memory: Memory,
        fuel: Global,
    }

    impl<C: AsContextMut> HostInstance for MemFuel<'_, C> {
        fn memory(&mut self) -> &mut [u8] {
            self.memory.data_mut(&mut *self.ctx)
        }
        fn fuel(&mut self) -> i64 {
            match self.fuel.get(&*self.ctx) {
                Val::I64(v) => v,
                _ => 0,
            }
        }
        fn set_fuel(&mut self, value: i64) {
            let _ = self.fuel.set(&mut *self.ctx, Val::I64(value));
        }
    }

    enum CallError {
        Link(String),
        Host(Stop),
    }

    impl From<Stop> for CallError {
        fn from(s: Stop) -> Self {
            Self::Host(s)
        }
    }

    impl DynamicLinkRuntime {
        pub fn new(
            main: Instance,
            memory: Memory,
            table: Table,
            fuel_global: Global,
            depth_global: Global,
            grow_global: Global,
            exn_global: Option<Global>,
            table_len: u32,
            max_memory_bytes: u64,
        ) -> Self {
            Self {
                main,
                memory,
                table,
                fuel_global,
                depth_global,
                grow_global,
                exn_global,
                main_table_end: table_len,
                table_size: table_len,
                max_memory_bytes,
                modules: Vec::new(),
                slot_of: BTreeMap::new(),
                main_slots: None,
                error_buffer: 0,
                error: None,
                used: false,
            }
        }

        /// Whether the program has asked the linker for anything.
        pub fn used(&self) -> bool {
            self.used
        }

        fn fail(&mut self, msg: String) -> u32 {
            self.error = Some(msg);
            0
        }

        fn read_c_string<C: AsContextMut>(&self, ctx: &C, ptr: u32) -> Option<String> {
            let mem = self.memory.data(ctx);
            let start = ptr as usize;
            if start >= mem.len() {
                return None;
            }
            let tail = &mem[start..];
            let end = tail.iter().position(|&b| b == 0)?;
            if end > MAX_NAME_BYTES {
                return None;
            }
            Some(String::from_utf8_lossy(&tail[..end]).into_owned())
        }

        fn find_library<C: AsContextMut>(
            &self,
            ctx: &mut C,
            sh: &mut Shared,
            proc: &Process,
            path: &str,
            from_dir: Option<&str>,
        ) -> Result<Option<(String, Option<Vec<u8>>)>, CallError> {
            let mut candidates: Vec<String> = Vec::new();
            if path.contains('/') {
                if path.starts_with('/') {
                    candidates.push(path.to_string());
                } else {
                    // Nothing is found from a directory that was removed
                    let Some(cwd) = proc.cwd(sh) else { return Ok(None) };
                    candidates.push(format!("{}/{path}", if cwd == "/" { "" } else { cwd }));
                }
            } else {
                if let Some(dir) = from_dir {
                    if dir.starts_with('/') {
                        candidates.push(format!("{dir}/{path}"));
                    }
                }
                if let Some(lp) = proc.env_var("LD_LIBRARY_PATH") {
                    for dir in lp.split(':').filter(|d| !d.is_empty()) {
                        if dir.starts_with('/') {
                            candidates.push(format!("{dir}/{path}"));
                        }
                    }
                }
            }
            for cand in candidates {
                let Some(normal) = normal_path(&cand) else { continue };
                if self.modules.iter().any(|m| m.path == normal) {
                    return Ok(Some((normal, None)));
                }
                let mut inst = MemFuel { ctx, memory: self.memory, fuel: self.fuel_global };
                match sh.read_dl_file(&mut inst, &normal, MAX_MODULE_SIZE)? {
                    Ok(Some(bytes)) => return Ok(Some((normal, Some(bytes)))),
                    Ok(None) => {}
                    Err(msg) => return Err(CallError::Link(msg)),
                }
            }
            Ok(None)
        }

        fn main_export<C: AsContextMut>(&self, ctx: &C, name: &str, want_func: bool) -> bool {
            if name.starts_with("__chronolog_") {
                return false;
            }
            match self.main.get_export(ctx, name) {
                Some(Extern::Func(_)) => want_func,
                Some(Extern::Global(_)) => !want_func,
                _ => false,
            }
        }

        fn provider_export<C: AsContextMut>(&self, ctx: &C, provider: i32, name: &str) -> Option<Extern> {
            if provider == -1 {
                if name.starts_with("__chronolog_") {
                    return None;
                }
                self.main.get_export(ctx, name)
            } else {
                self.modules.get(provider as usize)?.instance.get_export(ctx, name)
            }
        }

        fn provider_func<C: AsContextMut>(&self, ctx: &C, provider: i32, name: &str) -> Result<Func, CallError> {
            match self.provider_export(ctx, provider, name) {
                Some(Extern::Func(f)) => Ok(f),
                _ => Err(CallError::Link(format!("symbol not found: {name}"))),
            }
        }

        fn provider_address<C: AsContextMut>(&self, ctx: &C, provider: i32, name: &str) -> Result<u32, CallError> {
            let Some(Extern::Global(g)) = self.provider_export(ctx, provider, name) else {
                return Err(CallError::Link(format!("symbol not found: {name}")));
            };
            let Val::I32(v) = g.get(ctx) else {
                return Err(CallError::Link(format!("symbol not found: {name}")));
            };
            let base = if provider == -1 { 0 } else { self.modules[provider as usize].memory_base };
            Ok(base.wrapping_add(v as u32))
        }

        fn grow_table<C: AsContextMut>(&mut self, ctx: &mut C, size: u32) -> Result<(), CallError> {
            let cur = self.table.size(&*ctx) as u32;
            if size > cur {
                self.table
                    .grow(&mut *ctx, u64::from(size - cur), Ref::Func(Nullable::Null))
                    .map_err(|_| CallError::Link("table over the limit".into()))?;
            }
            if size > self.table_size {
                self.table_size = size;
            }
            Ok(())
        }

        fn slot<C: AsContextMut>(&mut self, ctx: &mut C, provider: i32, name: &str) -> Result<u32, CallError> {
            let key = (provider, name.to_string());
            if let Some(&idx) = self.slot_of.get(&key) {
                return Ok(idx);
            }
            let func = self.provider_func(ctx, provider, name)?;
            if provider == -1 {
                if self.main_slots.is_none() {
                    let mut slots = BTreeMap::new();
                    for i in 0..self.main_table_end {
                        if let Some(Ref::Func(Nullable::Val(f))) = self.table.get(&*ctx, u64::from(i)) {
                            slots.entry(format!("{f:?}")).or_insert(i);
                        }
                    }
                    self.main_slots = Some(slots);
                }
                let fkey = format!("{func:?}");
                if let Some(&own) = self.main_slots.as_ref().unwrap().get(&fkey) {
                    self.slot_of.insert(key, own);
                    return Ok(own);
                }
            }
            let index = self.table_size;
            if index + 1 - self.main_table_end > MAX_DYNAMIC_TABLE_SLOTS {
                return Err(CallError::Link("table over the limit".into()));
            }
            self.grow_table(ctx, index + 1)?;
            self.table
                .set(&mut *ctx, u64::from(index), Ref::Func(Nullable::Val(func)))
                .map_err(|_| CallError::Link("table over the limit".into()))?;
            self.slot_of.insert(key, index);
            Ok(index)
        }

        fn call_guest_0<T: DlStoreData>(
            self,
            sh: Shared,
            proc: Process,
            caller: &mut Caller<'_, T>,
            func: Func,
        ) -> Result<(Self, Shared, Process), Error> {
            caller.data_mut().dl_put_state(sh, proc, self);
            let end = T::dl_alone(caller, None);
            let res = func.call(&mut *caller, &[], &mut []);
            T::dl_alone(caller, Some(end));
            let (sh2, proc2, dl2) = caller.data_mut().dl_take_state();
            match res {
                Ok(()) => {
                    if let Some(exn) = dl2.exn_global {
                        if matches!(exn.get(&*caller), Val::I64(v) if v != 0) {
                            caller.data_mut().dl_put_state(sh2, proc2, dl2);
                            return Err(T::dl_make_host_error(Stop::Trapped));
                        }
                    }
                    Ok((dl2, sh2, proc2))
                }
                Err(e) => {
                    caller.data_mut().dl_put_state(sh2, proc2, dl2);
                    Err(T::dl_left(e))
                }
            }
        }

        fn call_aligned_alloc<T: DlStoreData>(
            self,
            sh: Shared,
            proc: Process,
            caller: &mut Caller<'_, T>,
            align: u32,
            size: u32,
        ) -> Result<(Self, Shared, Process, Result<u32, String>), Error> {
            let aligned = match self.main.get_export(&*caller, "aligned_alloc") {
                Some(Extern::Func(f)) => f,
                _ => return Ok((self, sh, proc, Err("the main does not export aligned_alloc".into()))),
            };
            caller.data_mut().dl_put_state(sh, proc, self);
            let mut results = [Val::I32(0)];
            let end = T::dl_alone(caller, None);
            let res = aligned.call(&mut *caller, &[Val::I32(align as i32), Val::I32(size as i32)], &mut results);
            T::dl_alone(caller, Some(end));
            let (sh2, proc2, dl2) = caller.data_mut().dl_take_state();
            match res {
                Ok(()) => {
                    if let Some(exn) = dl2.exn_global {
                        if matches!(exn.get(&*caller), Val::I64(v) if v != 0) {
                            caller.data_mut().dl_put_state(sh2, proc2, dl2);
                            return Err(T::dl_make_host_error(Stop::Trapped));
                        }
                    }
                    let ptr = match results[0] {
                        Val::I32(v) => v as u32,
                        _ => 0,
                    };
                    Ok((dl2, sh2, proc2, Ok(ptr)))
                }
                Err(e) => {
                    caller.data_mut().dl_put_state(sh2, proc2, dl2);
                    Err(T::dl_left(e))
                }
            }
        }
    }

    pub fn call_dl<T: DlStoreData>(
        mut caller: Caller<'_, T>,
        field: &str,
        params: &[Val],
        results: &mut [Val],
    ) -> Result<(), Error> {
        let u = |i: usize| -> u32 {
            match params.get(i) {
                Some(Val::I32(v)) => *v as u32,
                _ => 0,
            }
        };
        let (mut sh, proc, mut dl) = caller.data_mut().dl_take_state();
        dl.used = true;
        let ret = match field {
            "dlopen" => {
                let path_ptr = u(0);
                let flags = u(1);
                match handle_dlopen(&mut caller, sh, proc, dl, path_ptr, flags) {
                    Ok((v, new_sh, new_proc, new_dl)) => {
                        caller.data_mut().dl_put_state(new_sh, new_proc, new_dl);
                        if let Some(slot) = results.first_mut() {
                            *slot = Val::I32(v as i32);
                        }
                        return Ok(());
                    }
                    Err(e) => {
                        return Err(e);
                    }
                }
            }
            "dlsym" => {
                let handle = u(0);
                let name_ptr = u(1);
                let name = dl.read_c_string(&caller, name_ptr);
                let len = name.as_ref().map_or(0, |s| s.len() as u64);
                let charge_res = {
                    let mut inst = MemFuel { ctx: &mut caller, memory: dl.memory, fuel: dl.fuel_global };
                    sh.charge_host(&mut inst, len)
                };
                if let Err(stop) = charge_res {
                    caller.data_mut().dl_put_state(sh, proc, dl);
                    return Err(T::dl_make_host_error(stop));
                }
                match name {
                    None => dl.fail("symbol name too long".into()),
                    Some(name) if name.starts_with("__chronolog_") => dl.fail(format!("symbol not found: {name}")),
                    Some(name) => {
                        let scope_res: Result<Vec<i32>, String> = if handle == 0 || handle == MAIN_HANDLE {
                            let mut s = vec![-1i32];
                            for (i, m) in dl.modules.iter().enumerate() {
                                if m.global {
                                    s.push(i as i32);
                                }
                            }
                            Ok(s)
                        } else {
                            let idx = handle.wrapping_sub(2) as usize;
                            if idx >= dl.modules.len() {
                                Err(format!("invalid handle {handle}"))
                            } else {
                                let mut s = vec![idx as i32];
                                let mut at = 0;
                                while at < s.len() {
                                    let cur = s[at] as usize;
                                    for &n in &dl.modules[cur].needed {
                                        if !s.contains(&(n as i32)) {
                                            s.push(n as i32);
                                        }
                                    }
                                    at += 1;
                                }
                                Ok(s)
                            }
                        };
                        match scope_res {
                            Err(msg) => dl.fail(msg),
                            Ok(scope) => {
                                let mut found: Option<Result<u32, CallError>> = None;
                                for provider in scope {
                                    let is_fn = if provider == -1 {
                                        dl.main_export(&caller, &name, true)
                                    } else {
                                        matches!(dl.modules[provider as usize].instance.get_export(&caller, &name), Some(Extern::Func(_)))
                                    };
                                    if is_fn {
                                        found = Some(dl.slot(&mut caller, provider, &name));
                                        break;
                                    }
                                    let is_gl = if provider == -1 {
                                        dl.main_export(&caller, &name, false)
                                    } else {
                                        matches!(dl.modules[provider as usize].instance.get_export(&caller, &name), Some(Extern::Global(_)))
                                    };
                                    if is_gl {
                                        found = Some(dl.provider_address(&caller, provider, &name));
                                        break;
                                    }
                                }
                                match found {
                                    Some(Ok(addr)) => addr,
                                    Some(Err(CallError::Link(msg))) => dl.fail(msg),
                                    Some(Err(CallError::Host(stop))) => {
                                        caller.data_mut().dl_put_state(sh, proc, dl);
                                        return Err(T::dl_make_host_error(stop));
                                    }
                                    None => dl.fail(format!("symbol not found: {name}")),
                                }
                            }
                        }
                    }
                }
            }
            "dlclose" => {
                let handle = u(0);
                let charge_res = {
                    let mut inst = MemFuel { ctx: &mut caller, memory: dl.memory, fuel: dl.fuel_global };
                    sh.charge_host(&mut inst, 0)
                };
                if let Err(stop) = charge_res {
                    caller.data_mut().dl_put_state(sh, proc, dl);
                    return Err(T::dl_make_host_error(stop));
                }
                if handle == MAIN_HANDLE {
                    0
                } else {
                    let idx = handle.wrapping_sub(2) as usize;
                    match dl.modules.get_mut(idx) {
                        Some(rec) if rec.refs > 0 => {
                            rec.refs -= 1;
                            0
                        }
                        _ => {
                            dl.error = Some(format!("invalid handle {handle}"));
                            1
                        }
                    }
                }
            }
            "dlerror" => {
                let charge_res = {
                    let mut inst = MemFuel { ctx: &mut caller, memory: dl.memory, fuel: dl.fuel_global };
                    sh.charge_host(&mut inst, 0)
                };
                if let Err(stop) = charge_res {
                    caller.data_mut().dl_put_state(sh, proc, dl);
                    return Err(T::dl_make_host_error(stop));
                }
                let Some(message) = dl.error.take() else {
                    caller.data_mut().dl_put_state(sh, proc, dl);
                    if let Some(slot) = results.first_mut() {
                        *slot = Val::I32(0);
                    }
                    return Ok(());
                };
                let mut err_buf = dl.error_buffer;
                if err_buf == 0 {
                    let (new_dl, new_sh, new_proc, alloc_res) =
                        dl.call_aligned_alloc(sh, proc, &mut caller, 1, ERROR_BUFFER_BYTES)?;
                    dl = new_dl;
                    sh = new_sh;
                    let proc = new_proc;
                    match alloc_res {
                        Ok(ptr) if ptr != 0 => {
                            dl.error_buffer = ptr;
                            err_buf = ptr;
                        }
                        _ => {
                            caller.data_mut().dl_put_state(sh, proc, dl);
                            if let Some(slot) = results.first_mut() {
                                *slot = Val::I32(0);
                            }
                            return Ok(());
                        }
                    }
                    let enc = message.as_bytes();
                    let n = enc.len().min((ERROR_BUFFER_BYTES - 1) as usize);
                    let mem = dl.memory.data_mut(&mut caller);
                    let start = err_buf as usize;
                    if start + n + 1 <= mem.len() {
                        mem[start..start + n].copy_from_slice(&enc[..n]);
                        mem[start + n] = 0;
                    }
                    caller.data_mut().dl_put_state(sh, proc, dl);
                    if let Some(slot) = results.first_mut() {
                        *slot = Val::I32(err_buf as i32);
                    }
                    return Ok(());
                }
                let enc = message.as_bytes();
                let n = enc.len().min((ERROR_BUFFER_BYTES - 1) as usize);
                let mem = dl.memory.data_mut(&mut caller);
                let start = err_buf as usize;
                if start + n + 1 <= mem.len() {
                    mem[start..start + n].copy_from_slice(&enc[..n]);
                    mem[start + n] = 0;
                }
                err_buf
            }
            "dl_param_counts" => {
                let from = u(0);
                let count = u(1);
                let out = u(2);
                let table_len = dl.table.size(&caller) as u32;
                let there = table_len.saturating_sub(from);
                let length = count.min(there);
                let charge_res = {
                    let mut inst = MemFuel { ctx: &mut caller, memory: dl.memory, fuel: dl.fuel_global };
                    sh.charge_host(&mut inst, u64::from(length))
                };
                if let Err(stop) = charge_res {
                    caller.data_mut().dl_put_state(sh, proc, dl);
                    return Err(T::dl_make_host_error(stop));
                }
                let mem_len = dl.memory.data(&caller).len();
                if (out as usize).checked_add(length as usize).is_none_or(|e| e > mem_len) {
                    0
                } else {
                    let mut counts = vec![NO_COUNT; length as usize];
                    for i in 0..length {
                        let at = from + i;
                        if at >= dl.main_table_end {
                            if let Some(Ref::Func(Nullable::Val(f))) = dl.table.get(&caller, u64::from(at)) {
                                counts[i as usize] = f.ty(&caller).params().len().min(NO_COUNT as usize) as u8;
                            }
                        }
                    }
                    let mem = dl.memory.data_mut(&mut caller);
                    mem[out as usize..out as usize + length as usize].copy_from_slice(&counts);
                    there
                }
            }
            _ => 0,
        };
        caller.data_mut().dl_put_state(sh, proc, dl);
        if let Some(slot) = results.first_mut() {
            *slot = Val::I32(ret as i32);
        }
        Ok(())
    }

    struct Planned {
        path: String,
        side: SideModule,
        needed: Vec<usize>,
        module: Option<Module>,
    }

    fn static_dl_name(name: &str) -> &'static str {
        match name {
            "dlopen" => "dlopen",
            "dlsym" => "dlsym",
            "dlclose" => "dlclose",
            "dlerror" => "dlerror",
            "dl_param_counts" => "dl_param_counts",
            _ => unreachable!("unknown dl function"),
        }
    }

    /// How a run ends whose library the runtime may load, or refuse in other words, though the guest cannot load it. The
    /// program would be told something else than it was.
    fn unlike<T: DlStoreData>(path: &str, why: &dyn core::fmt::Display) -> Error {
        T::dl_make_host_error(Stop::Unsupported(format!("dlopen of {path} ({why})")))
    }

    fn handle_dlopen<T: DlStoreData>(
        caller: &mut Caller<'_, T>,
        mut sh: Shared,
        mut proc: Process,
        mut dl: DynamicLinkRuntime,
        path_ptr: u32,
        flags: u32,
    ) -> Result<(u32, Shared, Process, DynamicLinkRuntime), Error> {
        if path_ptr == 0 {
            let res = {
                let mut inst = MemFuel { ctx: caller, memory: dl.memory, fuel: dl.fuel_global };
                sh.charge_host(&mut inst, 0)
            };
            if let Err(stop) = res {
                caller.data_mut().dl_put_state(sh, proc, dl);
                return Err(T::dl_make_host_error(stop));
            }
            return Ok((MAIN_HANDLE, sh, proc, dl));
        }

        let path = dl.read_c_string(caller, path_ptr);
        let len = path.as_ref().map_or(0, |s| s.len() as u64);
        let charge_res = {
            let mut inst = MemFuel { ctx: caller, memory: dl.memory, fuel: dl.fuel_global };
            sh.charge_host(&mut inst, len)
        };
        if let Err(stop) = charge_res {
            caller.data_mut().dl_put_state(sh, proc, dl);
            return Err(T::dl_make_host_error(stop));
        }
        let Some(path) = path else {
            let v = dl.fail("file name too long".into());
            return Ok((v, sh, proc, dl));
        };
        if (flags & !RTLD_KNOWN) != 0 || ((flags & RTLD_GLOBAL) != 0 && (flags & RTLD_LOCAL) != 0) {
            let v = dl.fail(format!("{path}: invalid mode {}", flags as i32));
            return Ok((v, sh, proc, dl));
        }
        let global = (flags & RTLD_GLOBAL) != 0;

        let found = match dl.find_library(caller, &mut sh, &proc, &path, None) {
            Ok(f) => f,
            Err(CallError::Link(msg)) => {
                let v = dl.fail(msg);
                return Ok((v, sh, proc, dl));
            }
            Err(CallError::Host(stop)) => {
                caller.data_mut().dl_put_state(sh, proc, dl);
                return Err(T::dl_make_host_error(stop));
            }
        };

        if let Some((normal, None)) = &found {
            let idx = dl.modules.iter().position(|m| m.path == *normal).expect("loaded module");
            dl.modules[idx].refs += 1;
            if global {
                dl.modules[idx].global = true;
            }
            return Ok(((idx + 2) as u32, sh, proc, dl));
        }
        if (flags & RTLD_NOLOAD) != 0 {
            return Ok((0, sh, proc, dl));
        }
        let Some((root_path, Some(root_bytes))) = found else {
            let v = dl.fail(format!("{path}: cannot open shared object file"));
            return Ok((v, sh, proc, dl));
        };

        // Plan DFS load of root + needed_dynlibs before mutating state.
        let mut plan: Vec<Planned> = Vec::new();
        let mut visiting: BTreeSet<String> = BTreeSet::new();

        fn visit<T: DlStoreData>(
            caller: &mut Caller<'_, T>,
            sh: &mut Shared,
            proc: &Process,
            dl: &DynamicLinkRuntime,
            plan: &mut Vec<Planned>,
            visiting: &mut BTreeSet<String>,
            file_path: String,
            file_bytes: Option<Vec<u8>>,
        ) -> Result<usize, CallError> {
            if let Some(i) = dl.modules.iter().position(|m| m.path == file_path) {
                return Ok(i);
            }
            if let Some(i) = plan.iter().position(|p| p.path == file_path) {
                return Ok(dl.modules.len() + i);
            }
            if visiting.contains(&file_path) {
                return Err(CallError::Link(format!("{file_path}: circular dependency")));
            }
            visiting.insert(file_path.clone());
            let bytes = file_bytes.ok_or_else(|| CallError::Link(format!("{file_path}: cannot open shared object file")))?;
            let side = parse_side_module(&bytes).map_err(|msg| CallError::Link(format!("{file_path}: {msg}")))?;
            let dir: String = match file_path.rfind('/') {
                Some(0) | None => String::from("/"),
                Some(i) => file_path[..i].to_string(),
            };
            let mut needed = Vec::with_capacity(side.dylink.needed.len());
            for dep_name in &side.dylink.needed {
                let dep = dl.find_library(caller, sh, proc, dep_name, Some(&dir))?;
                let Some((dep_path, dep_bytes)) = dep else {
                    return Err(CallError::Link(format!(
                        "{dep_name}: cannot open shared object file (needed by {file_path})"
                    )));
                };
                let dep_idx = visit(caller, sh, proc, dl, plan, visiting, dep_path, dep_bytes)?;
                needed.push(dep_idx);
            }
            plan.push(Planned { path: file_path.clone(), side, needed, module: None });
            visiting.remove(&file_path);
            Ok(dl.modules.len() + plan.len() - 1)
        }

        let root_index = match visit(
            caller,
            &mut sh,
            &proc,
            &dl,
            &mut plan,
            &mut visiting,
            root_path.clone(),
            Some(root_bytes),
        ) {
            Ok(i) => i,
            Err(CallError::Link(msg)) => {
                let v = dl.fail(msg);
                return Ok((v, sh, proc, dl));
            }
            Err(CallError::Host(stop)) => {
                caller.data_mut().dl_put_state(sh, proc, dl);
                return Err(T::dl_make_host_error(stop));
            }
        };

        let first = dl.modules.len();
        if first + plan.len() > MAX_LOADED_MODULES {
            let v = dl.fail(format!("{root_path}: too many loaded libraries"));
            return Ok((v, sh, proc, dl));
        }

        // Resolve every import of every planned module before anything changes.
        let planned_exports: Vec<BTreeSet<(bool, String)>> = plan
            .iter()
            .map(|p| {
                p.side
                    .exports
                    .iter()
                    .filter(|e| matches!(e.kind, SideExportKind::Function | SideExportKind::Global))
                    .map(|e| (e.kind == SideExportKind::Function, e.name.clone()))
                    .collect()
            })
            .collect();

        let offers = |dl: &DynamicLinkRuntime, caller: &Caller<'_, T>, index: usize, name: &str, want_func: bool| -> bool {
            if index >= first {
                planned_exports[index - first].contains(&(want_func, name.to_string()))
            } else {
                match dl.modules[index].instance.get_export(caller, name) {
                    Some(Extern::Func(_)) => want_func,
                    Some(Extern::Global(_)) => !want_func,
                    _ => false,
                }
            }
        };

        let mut resolved: Vec<Vec<i32>> = Vec::with_capacity(plan.len());
        for (k, p) in plan.iter().enumerate() {
            let index = first + k;
            let mut scope: Vec<i32> = vec![-1];
            for (i, m) in dl.modules.iter().enumerate() {
                if m.global {
                    scope.push(i as i32);
                }
            }
            if global {
                for i in first..first + plan.len() {
                    scope.push(i as i32);
                }
            }
            let mut queue = vec![index];
            let mut at = 0;
            while at < queue.len() {
                let i = queue[at];
                at += 1;
                if !scope.contains(&(i as i32)) {
                    scope.push(i as i32);
                }
                let needed: &[usize] = if i < first { &dl.modules[i].needed } else { &plan[i - first].needed };
                for &n in needed {
                    if !queue.contains(&n) {
                        queue.push(n);
                    }
                }
            }
            let mut mod_res = Vec::with_capacity(p.side.imports.len());
            for imp in &p.side.imports {
                if imp.module == SideImportModule::Env
                    && imp.kind == SideImportKind::Function
                    && is_dl_import(&imp.name)
                {
                    mod_res.push(HOST_PROVIDER);
                    continue;
                }
                let want_func = imp.module == SideImportModule::GotFunc || imp.kind == SideImportKind::Function;
                let provider = scope.iter().copied().find(|&i| {
                    if i == -1 {
                        dl.main_export(caller, &imp.name, want_func)
                    } else {
                        offers(&dl, caller, i as usize, &imp.name, want_func)
                    }
                });
                match provider {
                    Some(prov) if !(imp.module == SideImportModule::Env && prov >= index as i32) => {
                        mod_res.push(prov);
                    }
                    _ => {
                        let v = dl.fail(format!("{}: symbol not found: {}", p.path, imp.name));
                        return Ok((v, sh, proc, dl));
                    }
                }
            }
            resolved.push(mod_res);
        }

        // Lower (when main exports `__chronolog_exn`), meter, validate limits, and compile all planned modules.
        let engine = caller.data().dl_engine();
        let use_exn_lowering = dl.exn_global.is_some();
        for p in &mut plan {
            let to_meter: &[u8] = &match lower_side(&p.side.prepared, use_exn_lowering) {
                Ok(lowered) => lowered,
                Err(Unloadable::Refused(why)) => {
                    let v = dl.fail(format!("{}: refused ({why})", p.path));
                    return Ok((v, sh, proc, dl));
                }
                Err(Unloadable::Unlike(why)) => {
                    caller.data_mut().dl_put_state(sh, proc, dl);
                    return Err(unlike::<T>(&p.path, &why));
                }
            };
            let metered = match crate::meter::instrument_with(
                to_meter,
                dl.max_memory_bytes,
                crate::meter::LinkingMode::Side,
                crate::meter::validate,
            ) {
                Ok(m) => m,
                Err(Rejected(why)) => {
                    caller.data_mut().dl_put_state(sh, proc, dl);
                    return Err(unlike::<T>(&p.path, &why));
                }
            };
            if let Err(stop) = crate::admission::check_side_limits(&metered.bytes) {
                caller.data_mut().dl_put_state(sh, proc, dl);
                return Err(unlike::<T>(&p.path, &format!("{stop:?}")));
            }
            let asks = crate::stops::asks(to_meter, crate::meter::LinkingMode::Side)
                .and_then(|asks| crate::meter::instrument_asking(to_meter, dl.max_memory_bytes, crate::meter::LinkingMode::Side, &asks).map_err(|Rejected(why)| why));
            let metered = match asks {
                Ok(m) => m,
                Err(why) => {
                    caller.data_mut().dl_put_state(sh, proc, dl);
                    return Err(unlike::<T>(&p.path, &why));
                }
            };
            let compiled = match Module::new(&engine, &metered.bytes) {
                Ok(m) => m,
                Err(e) => {
                    caller.data_mut().dl_put_state(sh, proc, dl);
                    return Err(T::dl_make_host_error(Stop::Fault(format!("ENGINE_COMPILE_SIDE: {e}"))));
                }
            };
            p.module = Some(compiled);
        }

        // Ensure main exports aligned_alloc (matching wasm-dynamic-linking.ts).
        if !matches!(dl.main.get_export(&*caller, "aligned_alloc"), Some(Extern::Func(_))) {
            let v = dl.fail("the main does not export aligned_alloc".into());
            return Ok((v, sh, proc, dl));
        }

        // Allocate memory via main's aligned_alloc and table slots at end of table.
        let mut bases: Vec<(u32, u32)> = Vec::with_capacity(plan.len());
        for p in &plan {
            let d = &p.side.dylink;
            let memory_base = if d.mem_size == 0 {
                0u32
            } else {
                let align = 1u32 << d.mem_align;
                let (new_dl, new_sh, new_proc, alloc_res) =
                    dl.call_aligned_alloc(sh, proc, caller, align, d.mem_size)?;
                dl = new_dl;
                sh = new_sh;
                proc = new_proc;
                match alloc_res {
                    Ok(ptr) if ptr != 0 => ptr,
                    Ok(_) => {
                        let v = dl.fail(format!("{}: out of memory", p.path));
                        return Ok((v, sh, proc, dl));
                    }
                    Err(msg) => {
                        let v = dl.fail(msg);
                        return Ok((v, sh, proc, dl));
                    }
                }
            };
            let table_align = 1u32 << d.table_align;
            let pad = (dl.table_size.wrapping_neg()) % table_align;
            let table_base = dl.table_size.wrapping_add(pad);
            if table_base + d.table_size - dl.main_table_end > MAX_DYNAMIC_TABLE_SLOTS {
                let v = dl.fail(format!("{}: table over the limit", p.path));
                return Ok((v, sh, proc, dl));
            }
            if let Err(CallError::Link(msg)) = dl.grow_table(caller, table_base + d.table_size) {
                let v = dl.fail(format!("{}: {msg}", p.path));
                return Ok((v, sh, proc, dl));
            }
            let mem = dl.memory.data_mut(&mut *caller);
            let start = memory_base as usize;
            let end = start.saturating_add(d.mem_size as usize);
            if end > mem.len() {
                let v = dl.fail(format!("{}: out of memory", p.path));
                return Ok((v, sh, proc, dl));
            }
            mem[start..end].fill(0);
            for seg in &p.side.data {
                let s_off = start + seg.offset as usize;
                mem[s_off..s_off + seg.bytes.len()].copy_from_slice(&seg.bytes);
            }
            bases.push((memory_base, table_base));
        }

        // Instantiate in dependency order, then populate GOT, then relocate and construct.
        let mut gots: Vec<(usize, usize, Global)> = Vec::new();
        for (k, p) in plan.iter().enumerate() {
            let index = first + k;
            let (memory_base, table_base) = bases[k];
            let compiled = p.module.as_ref().expect("compiled side module");
            let mut linker = <Linker<T>>::new(&engine);
            let mem_base_global = Global::new(&mut *caller, Val::I32(memory_base as i32), Mutability::Const);
            let tbl_base_global = Global::new(&mut *caller, Val::I32(table_base as i32), Mutability::Const);
            let mut global_init_vals: Vec<Option<i32>> = Vec::new();

            for imp in compiled.imports() {
                let (m, name) = (imp.module(), imp.name());
                match m {
                    "env" => {
                        if name == "memory" {
                            let _ = linker.define("env", "memory", Extern::Memory(dl.memory));
                            continue;
                        }
                        if name == "__indirect_function_table" {
                            let _ = linker.define("env", "__indirect_function_table", Extern::Table(dl.table));
                            continue;
                        }
                        if name == "__memory_base" {
                            let _ = linker.define("env", "__memory_base", Extern::Global(mem_base_global));
                            global_init_vals.push(Some(memory_base as i32));
                            continue;
                        }
                        if name == "__table_base" {
                            let _ = linker.define("env", "__table_base", Extern::Global(tbl_base_global));
                            global_init_vals.push(Some(table_base as i32));
                            continue;
                        }
                        if name == WASM_FUEL_GLOBAL_EXPORT {
                            let _ = linker.define("env", WASM_FUEL_GLOBAL_EXPORT, Extern::Global(dl.fuel_global));
                            continue;
                        }
                        if name == WASM_DEPTH_GLOBAL_EXPORT {
                            let _ = linker.define("env", WASM_DEPTH_GLOBAL_EXPORT, Extern::Global(dl.depth_global));
                            continue;
                        }
                        if name == WASM_GROW_REFUSED_GLOBAL_EXPORT {
                            let _ = linker.define("env", WASM_GROW_REFUSED_GLOBAL_EXPORT, Extern::Global(dl.grow_global));
                            continue;
                        }
                        if name == WASM_EXCEPTION_GLOBAL {
                            if let Some(exn) = dl.exn_global {
                                let _ = linker.define("env", WASM_EXCEPTION_GLOBAL, Extern::Global(exn));
                                continue;
                            }
                        }
                        let Some(j) = p.side.imports.iter().position(|si| si.module == SideImportModule::Env && si.name == name) else {
                            let v = dl.fail(format!("{}: symbol not found: {name}", p.path));
                            return Ok((v, sh, proc, dl));
                        };
                        let provider = resolved[k][j];
                        if provider == HOST_PROVIDER {
                            let ExternType::Func(ty) = imp.ty() else {
                                caller.data_mut().dl_put_state(sh, proc, dl);
                                return Err(unlike::<T>(&p.path, &"an import of another type"));
                            };
                            let handler = T::dl_dl_import_handler(static_dl_name(name));
                            if linker.func_new("env", name, ty.clone(), handler).is_err() {
                                caller.data_mut().dl_put_state(sh, proc, dl);
                                return Err(unlike::<T>(&p.path, &"an import of another type"));
                            }
                        } else {
                            let Some(ext) = dl.provider_export(&*caller, provider, name) else {
                                let v = dl.fail(format!("{}: symbol not found: {name}", p.path));
                                return Ok((v, sh, proc, dl));
                            };
                            if let Extern::Global(g) = ext {
                                let val = match g.get(&*caller) {
                                    Val::I32(v) => Some(v),
                                    _ => None,
                                };
                                global_init_vals.push(val);
                            }
                            if linker.define("env", name, ext).is_err() {
                                caller.data_mut().dl_put_state(sh, proc, dl);
                                return Err(unlike::<T>(&p.path, &"an import of another type"));
                            }
                        }
                    }
                    "GOT.mem" | "GOT.func" => {
                        let target_mod = if m == "GOT.mem" { SideImportModule::GotMem } else { SideImportModule::GotFunc };
                        let Some(j) = p.side.imports.iter().position(|si| si.module == target_mod && si.name == name) else {
                            let v = dl.fail(format!("{}: symbol not found: {name}", p.path));
                            return Ok((v, sh, proc, dl));
                        };
                        let g = Global::new(&mut *caller, Val::I32(0), Mutability::Var);
                        let _ = linker.define(m, name, Extern::Global(g));
                        global_init_vals.push(Some(0));
                        gots.push((index, j, g));
                    }
                    _ => {
                        let v = dl.fail(format!("{}: forbidden import {m}.{name}", p.path));
                        return Ok((v, sh, proc, dl));
                    }
                }
            }

            if !side_segments_fit(&p.side.prepared, dl.table.size(&*caller), &global_init_vals) {
                let v = dl.fail(format!("{}: a segment is out of bounds", p.path));
                return Ok((v, sh, proc, dl));
            }

            let instance = match linker.instantiate_and_start(&mut *caller, compiled) {
                Ok(inst) => inst,
                Err(_) => {
                    caller.data_mut().dl_put_state(sh, proc, dl);
                    return Err(unlike::<T>(&p.path, &"an import of another type"));
                }
            };
            T::dl_loaded(caller, &instance);
            dl.modules.push(LinkedRecord {
                path: p.path.clone(),
                global,
                refs: if index == root_index { 1 } else { 0 },
                memory_base,
                needed: p.needed.clone(),
                instance,
            });
        }

        for (index, j, g) in gots {
            let imp = &plan[index - first].side.imports[j];
            let provider = resolved[index - first][j];
            let val = match imp.module {
                SideImportModule::GotMem => dl.provider_address(&*caller, provider, &imp.name),
                SideImportModule::GotFunc => dl.slot(caller, provider, &imp.name),
                SideImportModule::Env => unreachable!(),
            };
            match val {
                Ok(v) => {
                    let _ = g.set(&mut *caller, Val::I32(v as i32));
                }
                Err(CallError::Link(msg)) => {
                    let v = dl.fail(msg);
                    return Ok((v, sh, proc, dl));
                }
                Err(CallError::Host(stop)) => {
                    caller.data_mut().dl_put_state(sh, proc, dl);
                    return Err(T::dl_make_host_error(stop));
                }
            }
        }

        for k in 0..plan.len() {
            for name in [APPLY_GLOBAL_RELOCS, "__wasm_apply_data_relocs", "__wasm_call_ctors"] {
                let func = match dl.modules[first + k].instance.get_export(&*caller, name) {
                    Some(Extern::Func(f)) => Some(f),
                    _ => None,
                };
                if let Some(f) = func {
                    let (new_dl, new_sh, new_proc) = dl.call_guest_0(sh, proc, caller, f)?;
                    dl = new_dl;
                    sh = new_sh;
                    proc = new_proc;
                }
            }
        }

        Ok(((root_index + 2) as u32, sh, proc, dl))
    }
}
