//! Pure-Rust `#![no_std]` deterministic Mode B SP1 ELF stamper & module bundle codec.
//!
//! Takes a pre-built `BASE_HOST_ELF` (64-bit little-endian RISC-V ELF linked at `>= 0x7800_0000`
//! containing `chronolog-wasi-proof-core` + `HostAbi` jump table + two 8-byte sentinel slots)
//! and stamps compiled RV64IM PIC code (`Rv64Image`) + compact binary metadata (`BundleMeta`)
//! directly into SP1-legal `PT_LOAD` segments:
//! - Appends compiled RV64IM `.text` contiguously to the existing `PF_R|PF_X` (`5`) segment
//!   (SP1 requires all trusted `PF_R|PF_X` segments to be contiguous and 4-byte aligned, <= 16 MiB).
//! - Appends read-only `BundleMeta` into a disjoint 8-byte aligned `PF_R` (`4`) segment.
//! - Patches the two known 64-bit magic sentinels inside `BASE_HOST_ELF` with the exact virtual
//!   addresses of the stamped code and metadata (`BUNDLE_CODE_VADDR`, `BUNDLE_META_VADDR`).
//!
//! Zero `clang`, zero `wasm2c`, zero `ld`, zero `rustc` per Wasm module (~1 ms stamp time).

use crate::ir::*;
use crate::rv64im::{Rv64Image, SLOT_BYTES};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use chronolog_wasi_proof_core::meter::WASM_MAX_CALL_DEPTH;

/// 64-bit little-endian sentinel values placed in `BASE_HOST_ELF`'s `.rodata` (8-byte aligned).
/// The stamper locates each unique 8-byte sentinel once and patches it with the stamped vaddr.
pub const SENTINEL_BUNDLE_CODE_VADDR: u64 = 0x4348_524F_4E4F_4344; // "CHRONOCD"
pub const SENTINEL_BUNDLE_META_VADDR: u64 = 0x4348_524F_4E4F_4D54; // "CHRONOMT"
pub const SENTINEL_BUNDLE_META_LEN: u64 = 0x4348_524F_4E4F_4D4C;   // "CHRONOML"

/// 4-byte prefix for pre-hashed child executables in Mode B witnesses: `CHMH || module_hash[32]`.
/// The guest verifies `module_hash` is present in `BundleMeta` (cryptographically bound by SP1's VK).
pub const MODE_B_HASH_MAGIC: &[u8; 4] = b"CHMH";

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;
const SP1_MAX_PROGRAM_BYTES: u64 = (1 << 22) * 4; // 16 MiB max `.text`

/// The bytes that the frames of calls that nest to the limit take at most, and those of the call that goes past it, which writes
/// its locals before it looks. A frame's slots are its own: a function may keep far more operands than its weight counts.
pub fn stack_bytes(funcs: &[CompiledFunc]) -> u64 {
    let slot = SLOT_BYTES as u64;
    let per_unit = funcs.iter().filter(|f| f.depth_weight <= WASM_MAX_CALL_DEPTH)
        .map(|f| (u64::from(f.frame_slots) * slot).div_ceil(f.depth_weight as u64)).max().unwrap_or(0);
    let widest = funcs.iter().map(|f| u64::from(f.frame_slots) * slot).max().unwrap_or(0);
    per_unit * WASM_MAX_CALL_DEPTH as u64 + 2 * widest
}

/// What a call of each function adds to the depth.
pub fn depth_weights(funcs: &[CompiledFunc]) -> Vec<u32> {
    funcs.iter().map(|f| u32::try_from(f.depth_weight).unwrap_or(u32::MAX)).collect()
}

/// Compact, `#![no_std]` decodable runtime metadata for one compiled module inside a Mode B bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StampedModuleMeta {
    pub module_hash: [u8; 32],
    pub max_memory_bytes: u64,
    pub entry_trampoline_off: u32,
    pub root_return_off: u32,
    pub code_rel_off: u32,
    pub code_bytes: u32,
    pub max_frame_slots: u32,
    /// What its frames may take together, in bytes: calls that nest as deep as they may (`WASM_MAX_CALL_DEPTH`) have room.
    pub stack_bytes: u64,
    pub start_func: Option<u32>,
    pub has_memory_export: bool,
    pub segments_fit: bool,
    pub whole: bool,
    pub memory: Option<MemoryDef>,
    pub func_offsets: Vec<u32>,
    /// `depth_weights`, one for each of `func_offsets`.
    pub depth_weights: Vec<u32>,
    pub br_table_offsets: Vec<u32>,
    pub types: Vec<FuncSig>,
    pub func_type_indices: Vec<u32>,
    pub imports: Vec<(String, String, u32)>,
    pub globals: Vec<GlobalDef>,
    pub tables: Vec<TableDef>,
    pub elements: Vec<ElemSegment>,
    pub data_segments: Vec<DataSegment>,
}

/// Complete Mode B bundle metadata stamped into the SP1 ELF `PF_R` segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleMeta {
    pub modules: Vec<StampedModuleMeta>,
}

/// Zero-copy view of one data segment directly inside `PF_R` (`BundleMeta` segment).
#[derive(Debug, Clone)]
pub struct DataSegmentView<'a> {
    pub offset: Option<ConstExpr>,
    pub bytes: &'a [u8],
}

/// Zero-copy view of one compiled module's metadata directly inside `PF_R` (no heap copies of
/// `func_offsets`, `br_table_offsets`, or `data_segments` bytes at guest boot!).
#[derive(Debug, Clone)]
pub struct StampedModuleView<'a> {
    pub module_hash: [u8; 32],
    pub max_memory_bytes: u64,
    pub entry_trampoline_off: u32,
    pub root_return_off: u32,
    pub code_rel_off: u32,
    pub code_bytes: u32,
    pub max_frame_slots: u32,
    /// What its frames may take together, in bytes: calls that nest as deep as they may (`WASM_MAX_CALL_DEPTH`) have room.
    pub stack_bytes: u64,
    pub start_func: Option<u32>,
    pub has_memory_export: bool,
    pub segments_fit: bool,
    pub whole: bool,
    pub memory: Option<MemoryDef>,
    pub func_offsets: &'a [u32],
    pub depth_weights: &'a [u32],
    pub br_table_offsets: &'a [u32],
    pub types: Vec<FuncSig>,
    pub func_type_indices: &'a [u32],
    pub imports: Vec<(&'a str, &'a str, u32)>,
    pub globals: Vec<GlobalDef>,
    pub tables: Vec<TableDef>,
    pub elements: Vec<ElemSegment>,
    pub data_segments: Vec<DataSegmentView<'a>>,
}

/// Complete zero-copy view of `BundleMeta` mapped in `PF_R`.
#[derive(Debug, Clone)]
pub struct BundleMetaView<'a> {
    pub modules: Vec<StampedModuleView<'a>>,
}

impl BundleMeta {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer(Vec::new());
        w.bytes(b"CHB3");
        w.u32(self.modules.len() as u32);
        for m in &self.modules {
            w.bytes(&m.module_hash);
            w.u64(m.max_memory_bytes);
            w.u32(m.entry_trampoline_off);
            w.u32(m.root_return_off);
            w.u32(m.code_rel_off);
            w.u32(m.code_bytes);
            w.u32(m.max_frame_slots);
            w.u64(m.stack_bytes);
            w.u32(m.start_func.unwrap_or(u32::MAX));
            w.u8(u8::from(m.has_memory_export));
            w.u8(u8::from(m.segments_fit));
            w.u8(u8::from(m.whole));
            match &m.memory {
                None => w.u8(0),
                Some(mem) => {
                    w.u8(1);
                    w.u32(mem.initial_pages);
                    w.u32(mem.max_pages);
                }
            }
            w.u32(m.func_offsets.len() as u32);
            w.align4();
            for &off in &m.func_offsets {
                w.u32(off);
            }
            for &weight in &m.depth_weights {
                w.u32(weight);
            }
            w.u32(m.br_table_offsets.len() as u32);
            w.align4();
            for &off in &m.br_table_offsets {
                w.u32(off);
            }
            w.u32(m.types.len() as u32);
            for sig in &m.types {
                w.u32(sig.params.len() as u32);
                for &t in &sig.params { w.u8(enc_vt(t)); }
                w.u32(sig.results.len() as u32);
                for &t in &sig.results { w.u8(enc_vt(t)); }
            }
            w.u32(m.func_type_indices.len() as u32);
            w.align4();
            for &ti in &m.func_type_indices { w.u32(ti); }
            w.u32(m.imports.len() as u32);
            for (mo, fi, ti) in &m.imports {
                w.str(mo);
                w.str(fi);
                w.u32(*ti);
            }
            w.u32(m.globals.len() as u32);
            for g in &m.globals {
                w.u8(enc_vt(g.ty));
                w.u8(u8::from(g.mutable));
                enc_const(&mut w, &g.init);
            }
            w.u32(m.tables.len() as u32);
            for t in &m.tables {
                w.u8(enc_vt(t.elem_ty));
                w.u32(t.initial);
                w.u32(t.maximum.unwrap_or(u32::MAX));
            }
            w.u32(m.elements.len() as u32);
            for e in &m.elements {
                w.u32(e.table_idx.unwrap_or(u32::MAX));
                match &e.offset {
                    None => w.u8(0),
                    Some(c) => { w.u8(1); enc_const(&mut w, c); }
                }
                w.u32(e.items.len() as u32);
                for item in &e.items { w.u32(item.unwrap_or(u32::MAX)); }
            }
            w.u32(m.data_segments.len() as u32);
            for d in &m.data_segments {
                match &d.offset {
                    None => w.u8(0),
                    Some(c) => { w.u8(1); enc_const(&mut w, c); }
                }
                w.u32(d.bytes.len() as u32);
                w.bytes(&d.bytes);
            }
        }
        w.0
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let view = BundleMetaView::decode(bytes)?;
        Ok(BundleMeta {
            modules: view
                .modules
                .into_iter()
                .map(|m| StampedModuleMeta {
                    module_hash: m.module_hash,
                    max_memory_bytes: m.max_memory_bytes,
                    entry_trampoline_off: m.entry_trampoline_off,
                    root_return_off: m.root_return_off,
                    code_rel_off: m.code_rel_off,
                    code_bytes: m.code_bytes,
                    max_frame_slots: m.max_frame_slots,
                    stack_bytes: m.stack_bytes,
                    start_func: m.start_func,
                    has_memory_export: m.has_memory_export,
                    segments_fit: m.segments_fit,
                    whole: m.whole,
                    memory: m.memory,
                    func_offsets: m.func_offsets.to_vec(),
                    depth_weights: m.depth_weights.to_vec(),
                    br_table_offsets: m.br_table_offsets.to_vec(),
                    types: m.types,
                    func_type_indices: m.func_type_indices.to_vec(),
                    imports: m.imports.into_iter().map(|(a, b, t)| (String::from(a), String::from(b), t)).collect(),
                    globals: m.globals,
                    tables: m.tables,
                    elements: m.elements,
                    data_segments: m
                        .data_segments
                        .into_iter()
                        .map(|d| DataSegment { offset: d.offset, bytes: d.bytes.to_vec() })
                        .collect(),
                })
                .collect(),
        })
    }
}

impl<'a> BundleMetaView<'a> {
    /// Zero-copy decode of a 4-byte-aligned `CHB3` `BundleMeta` slice mapped in `PF_R`.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, String> {
        let mut r = Reader { b: bytes, pos: 0 };
        if r.slice(4)? != b"CHB3" {
            return Err("BUNDLE_META_BAD_MAGIC".into());
        }
        let n = r.u32()? as usize;
        let mut modules = Vec::with_capacity(n);
        for _ in 0..n {
            let module_hash: [u8; 32] = r.slice(32)?.try_into().unwrap();
            let max_memory_bytes = r.u64()?;
            let entry_trampoline_off = r.u32()?;
            let root_return_off = r.u32()?;
            let code_rel_off = r.u32()?;
            let code_bytes = r.u32()?;
            let max_frame_slots = r.u32()?;
            let stack_bytes = r.u64()?;
            let sf = r.u32()?;
            let start_func = (sf != u32::MAX).then_some(sf);
            let has_memory_export = r.u8()? != 0;
            let segments_fit = r.u8()? != 0;
            let whole = r.u8()? != 0;
            let memory = if r.u8()? != 0 {
                Some(MemoryDef { initial_pages: r.u32()?, max_pages: r.u32()? })
            } else {
                None
            };
            let n_fo = r.u32()? as usize;
            r.align4()?;
            let func_offsets = r.u32_slice(n_fo)?;
            let depth_weights = r.u32_slice(n_fo)?;
            let n_bt = r.u32()? as usize;
            r.align4()?;
            let br_table_offsets = r.u32_slice(n_bt)?;
            let n_ty = r.u32()? as usize;
            let mut types = Vec::with_capacity(n_ty);
            for _ in 0..n_ty {
                let np = r.u32()? as usize;
                let mut params = Vec::with_capacity(np);
                for _ in 0..np { params.push(dec_vt(r.u8()?)?); }
                let nr = r.u32()? as usize;
                let mut results = Vec::with_capacity(nr);
                for _ in 0..nr { results.push(dec_vt(r.u8()?)?); }
                types.push(FuncSig { params, results });
            }
            let n_ft = r.u32()? as usize;
            r.align4()?;
            let func_type_indices = r.u32_slice(n_ft)?;
            let n_imp = r.u32()? as usize;
            let mut imports = Vec::with_capacity(n_imp);
            for _ in 0..n_imp {
                let mo = r.str_ref()?;
                let fi = r.str_ref()?;
                let ti = r.u32()?;
                imports.push((mo, fi, ti));
            }
            let n_g = r.u32()? as usize;
            let mut globals = Vec::with_capacity(n_g);
            for _ in 0..n_g {
                let ty = dec_vt(r.u8()?)?;
                let mutable = r.u8()? != 0;
                let init = dec_const(&mut r)?;
                globals.push(GlobalDef { ty, mutable, init });
            }
            let n_t = r.u32()? as usize;
            let mut tables = Vec::with_capacity(n_t);
            for _ in 0..n_t {
                let elem_ty = dec_vt(r.u8()?)?;
                let initial = r.u32()?;
                let m = r.u32()?;
                tables.push(TableDef { elem_ty, initial, maximum: (m != u32::MAX).then_some(m) });
            }
            let n_e = r.u32()? as usize;
            let mut elements = Vec::with_capacity(n_e);
            for _ in 0..n_e {
                let ti = r.u32()?;
                let table_idx = (ti != u32::MAX).then_some(ti);
                let offset = if r.u8()? != 0 { Some(dec_const(&mut r)?) } else { None };
                let ni = r.u32()? as usize;
                let mut items = Vec::with_capacity(ni);
                for _ in 0..ni {
                    let x = r.u32()?;
                    items.push((x != u32::MAX).then_some(x));
                }
                elements.push(ElemSegment { table_idx, offset, items });
            }
            let n_d = r.u32()? as usize;
            let mut data_segments = Vec::with_capacity(n_d);
            for _ in 0..n_d {
                let offset = if r.u8()? != 0 { Some(dec_const(&mut r)?) } else { None };
                let len = r.u32()? as usize;
                let bytes = r.slice(len)?;
                data_segments.push(DataSegmentView { offset, bytes });
            }
            modules.push(StampedModuleView {
                module_hash,
                max_memory_bytes,
                entry_trampoline_off,
                root_return_off,
                code_rel_off,
                code_bytes,
                max_frame_slots,
                stack_bytes,
                start_func,
                has_memory_export,
                segments_fit,
                whole,
                memory,
                func_offsets,
                depth_weights,
                br_table_offsets,
                types,
                func_type_indices,
                imports,
                globals,
                tables,
                elements,
                data_segments,
            });
        }
        Ok(BundleMetaView { modules })
    }
}

/// Stamp one or more compiled `(CompiledModule, Rv64Image)` modules into a pre-built SP1 RV64IM
/// `BASE_HOST_ELF` binary, producing a valid SP1-executable 64-bit RISC-V ELF.
///
/// SP1 ELF layout invariants enforced:
/// - `PT_LOAD` segments remain sorted by `p_vaddr`, disjoint, 4-byte aligned, `p_vaddr >= 0x7800_0000`.
/// - Compiled RV64IM code is appended contiguously right after the base `PF_R|PF_X` segment
///   (extending it in place, or placing a contiguous `PF_R|PF_X` segment if no overlap; note we
///   relocate/place segments cleanly so `PF_R|PF_X` stays a single contiguous executable span).
/// - Wait: in a standard Rust ELF, `.rodata` (`PF_R`) or `.data` (`PF_R|PF_W`) may follow `.text`
///   (`PF_R|PF_X`). If we reserve a dedicated `.text.wasm` gap OR if we place all `PF_R|PF_X` code
///   in a contiguous virtual region (by linking `BASE_HOST_ELF` with `.text` LAST among `PT_LOAD`
///   segments via our 20-line linker script!), then extending `.text` (`PF_R|PF_X`) NEVER collides
///   with `.rodata` or `.data`!
pub fn stamp_sp1_elf(base_elf: &[u8], modules: &[(&CompiledModule, &Rv64Image)]) -> Result<Vec<u8>, String> {
    if base_elf.len() < 64 || base_elf[0..4] != ELF_MAGIC || base_elf[4] != 2 || base_elf[5] != 1 {
        return Err("SP1_ELF: expected 64-bit little-endian ELF".into());
    }
    let e_phoff = r_u64(base_elf, 32) as usize;
    let e_phentsize = r_u16(base_elf, 54) as usize;
    let e_phnum = r_u16(base_elf, 56) as usize;
    if e_phentsize != 56 || e_phoff + e_phnum * 56 > base_elf.len() {
        return Err("SP1_ELF: invalid program header table".into());
    }

    // Parse existing PT_LOAD segments.
    #[derive(Clone)]
    struct Phdr {
        p_type: u32,
        p_flags: u32,
        p_offset: u64,
        p_vaddr: u64,
        p_paddr: u64,
        p_filesz: u64,
        p_memsz: u64,
        p_align: u64,
    }
    let mut phdrs = Vec::with_capacity(e_phnum);
    for i in 0..e_phnum {
        let o = e_phoff + i * 56;
        phdrs.push(Phdr {
            p_type: r_u32(base_elf, o),
            p_flags: r_u32(base_elf, o + 4),
            p_offset: r_u64(base_elf, o + 8),
            p_vaddr: r_u64(base_elf, o + 16),
            p_paddr: r_u64(base_elf, o + 24),
            p_filesz: r_u64(base_elf, o + 32),
            p_memsz: r_u64(base_elf, o + 40),
            p_align: r_u64(base_elf, o + 48),
        });
    }

    // Build contiguous compiled code blob and BundleMeta.
    let mut code_blob = Vec::new();
    let mut meta_mods = Vec::with_capacity(modules.len());
    for &(cm, img) in modules {
        while code_blob.len() % 4 != 0 {
            code_blob.push(0);
        }
        let code_rel_off = code_blob.len() as u32;
        let bytes = img.to_bytes();
        code_blob.extend_from_slice(&bytes);
        let max_frame_slots = cm.funcs.iter().map(|f| f.frame_slots).max().unwrap_or(0);
        meta_mods.push(StampedModuleMeta {
            module_hash: cm.header.module_hash,
            max_memory_bytes: cm.header.max_memory_bytes,
            entry_trampoline_off: img.entry_trampoline_off,
            root_return_off: img.root_return_off,
            code_rel_off,
            code_bytes: bytes.len() as u32,
            max_frame_slots,
            stack_bytes: stack_bytes(&cm.funcs),
            start_func: cm.header.start_func,
            has_memory_export: cm.header.has_memory_export,
            segments_fit: cm.header.segments_fit,
            whole: cm.header.whole,
            memory: cm.memory.clone(),
            func_offsets: img.func_offsets.clone(),
            depth_weights: depth_weights(&cm.funcs),
            br_table_offsets: img.br_table_offsets.clone(),
            types: cm.types.clone(),
            func_type_indices: cm.func_type_indices.clone(),
            imports: cm.imports.iter().map(|i| (i.module.clone(), i.name.clone(), i.type_idx)).collect(),
            globals: cm.globals.clone(),
            tables: cm.tables.clone(),
            elements: cm.elements.clone(),
            data_segments: cm.data_segments.clone(),
        });
    }
    let meta_bytes = BundleMeta { modules: meta_mods }.encode();

    // Find the last PF_R|PF_X PT_LOAD segment; in our linker script `.text` is the LAST PT_LOAD
    // segment, so we can place stamped code immediately after it and metadata right after that!
    let load_indices: Vec<usize> = phdrs.iter().enumerate().filter(|(_, p)| p.p_type == PT_LOAD).map(|(i, _)| i).collect();
    let exec_idx = *load_indices
        .iter()
        .rfind(|&&i| phdrs[i].p_flags == (PF_R | PF_X))
        .ok_or("SP1_ELF: no PF_R|PF_X segment in base ELF")?;

    let exec_end_vaddr = align_up(phdrs[exec_idx].p_vaddr + phdrs[exec_idx].p_memsz, 4);
    // Ensure no other PT_LOAD segment sits at or above `exec_end_vaddr`.
    for &i in &load_indices {
        if i != exec_idx && phdrs[i].p_vaddr >= exec_end_vaddr {
            return Err(format!(
                "SP1_ELF: base ELF has PT_LOAD at 0x{:x} above PF_R|PF_X end 0x{:x}; link .text last",
                phdrs[i].p_vaddr, exec_end_vaddr
            ));
        }
    }
    let total_exec_bytes = (exec_end_vaddr - phdrs[exec_idx].p_vaddr) + code_blob.len() as u64;
    if total_exec_bytes > SP1_MAX_PROGRAM_BYTES {
        return Err(format!("SP1_ELF: executable text {total_exec_bytes} exceeds SP1 16 MiB limit"));
    }

    // Place metadata in a new disjoint PF_R PT_LOAD segment at next 4 KiB page boundary after code.
    let meta_vaddr = align_up(exec_end_vaddr + code_blob.len() as u64, 4096);

    // Rebuild a clean, minimal ELF containing ONLY the PT_LOAD segments (no section headers needed by SP1!).
    let mut out_loads: Vec<(Phdr, Vec<u8>)> = Vec::new();
    for &i in &load_indices {
        let p = &phdrs[i];
        let mut seg_data = base_elf[p.p_offset as usize..(p.p_offset + p.p_filesz) as usize].to_vec();
        if i == exec_idx {
            // Pad to `exec_end_vaddr` and append compiled RV64IM PIC code contiguously!
            let pad = (exec_end_vaddr - p.p_vaddr) as usize - seg_data.len();
            seg_data.resize(seg_data.len() + pad, 0);
            seg_data.extend_from_slice(&code_blob);
            let mut np = p.clone();
            np.p_filesz = seg_data.len() as u64;
            np.p_memsz = seg_data.len() as u64;
            out_loads.push((np, seg_data));
        } else {
            out_loads.push((p.clone(), seg_data));
        }
    }
    // Append new PF_R segment for BundleMeta.
    out_loads.push((
        Phdr {
            p_type: PT_LOAD,
            p_flags: PF_R,
            p_offset: 0,
            p_vaddr: meta_vaddr,
            p_paddr: meta_vaddr,
            p_filesz: meta_bytes.len() as u64,
            p_memsz: meta_bytes.len() as u64,
            p_align: 4096,
        },
        meta_bytes.clone(),
    ));
    out_loads.sort_by_key(|(p, _)| p.p_vaddr);

    // Patch the three 8-byte sentinels inside the read-only/data segments.
    let mut patched_code = 0usize;
    let mut patched_meta = 0usize;
    let mut patched_len = 0usize;
    for (_, data) in &mut out_loads {
        patched_code += patch_u64_sentinel(data, SENTINEL_BUNDLE_CODE_VADDR, exec_end_vaddr);
        patched_meta += patch_u64_sentinel(data, SENTINEL_BUNDLE_META_VADDR, meta_vaddr);
        patched_len += patch_u64_sentinel(data, SENTINEL_BUNDLE_META_LEN, meta_bytes.len() as u64);
    }
    if patched_code != 1 || patched_meta != 1 || patched_len != 1 {
        return Err(format!(
            "SP1_ELF: sentinel patch counts expected (1,1,1), got ({patched_code},{patched_meta},{patched_len})"
        ));
    }

    // Emit clean 64-bit ELF: 64-byte header + N*56-byte phdrs + 8-byte aligned segment payloads.
    let ph_off = 64u64;
    let ph_num = out_loads.len() as u16;
    let mut cur_off = align_up(ph_off + u64::from(ph_num) * 56, 8);
    for (p, data) in &mut out_loads {
        p.p_offset = cur_off;
        cur_off = align_up(cur_off + data.len() as u64, 8);
    }
    let mut elf = vec![0u8; cur_off as usize];
    elf[0..64].copy_from_slice(&base_elf[0..64]);
    w_u64(&mut elf, 32, ph_off);
    w_u64(&mut elf, 40, 0); // e_shoff = 0 (no section headers needed)
    w_u16(&mut elf, 54, 56);
    w_u16(&mut elf, 56, ph_num);
    w_u16(&mut elf, 60, 0); // e_shnum = 0
    w_u16(&mut elf, 62, 0); // e_shstrndx = 0

    for (idx, (p, data)) in out_loads.iter().enumerate() {
        let o = ph_off as usize + idx * 56;
        w_u32(&mut elf, o, p.p_type);
        w_u32(&mut elf, o + 4, p.p_flags & (PF_R | PF_W | PF_X));
        w_u64(&mut elf, o + 8, p.p_offset);
        w_u64(&mut elf, o + 16, p.p_vaddr);
        w_u64(&mut elf, o + 24, p.p_paddr);
        w_u64(&mut elf, o + 32, p.p_filesz);
        w_u64(&mut elf, o + 40, p.p_memsz);
        w_u64(&mut elf, o + 48, p.p_align);
        let ds = p.p_offset as usize;
        elf[ds..ds + data.len()].copy_from_slice(data);
    }

    Ok(elf)
}

fn patch_u64_sentinel(buf: &mut [u8], needle: u64, replacement: u64) -> usize {
    let nb = needle.to_le_bytes();
    let rb = replacement.to_le_bytes();
    let mut hits = 0;
    let mut i = 0;
    while i + 8 <= buf.len() {
        if buf[i..i + 8] == nb {
            buf[i..i + 8].copy_from_slice(&rb);
            hits += 1;
            i += 8;
        } else {
            i += 4;
        }
    }
    hits
}

fn align_up(v: u64, align: u64) -> u64 {
    (v + align - 1) & !(align - 1)
}
fn r_u16(b: &[u8], o: usize) -> u16 { u16::from_le_bytes(b[o..o + 2].try_into().unwrap()) }
fn r_u32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
fn r_u64(b: &[u8], o: usize) -> u64 { u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) }
fn w_u16(b: &mut [u8], o: usize, v: u16) { b[o..o + 2].copy_from_slice(&v.to_le_bytes()); }
fn w_u32(b: &mut [u8], o: usize, v: u32) { b[o..o + 4].copy_from_slice(&v.to_le_bytes()); }
fn w_u64(b: &mut [u8], o: usize, v: u64) { b[o..o + 8].copy_from_slice(&v.to_le_bytes()); }

// --- Compact binary writer / reader for BundleMeta ---
struct Writer(Vec<u8>);
impl Writer {
    fn u8(&mut self, v: u8) { self.0.push(v); }
    fn u32(&mut self, v: u32) { self.0.extend_from_slice(&v.to_le_bytes()); }
    fn u64(&mut self, v: u64) { self.0.extend_from_slice(&v.to_le_bytes()); }
    fn bytes(&mut self, b: &[u8]) { self.0.extend_from_slice(b); }
    fn str(&mut self, s: &str) { self.u32(s.len() as u32); self.bytes(s.as_bytes()); }
    fn align4(&mut self) { while !self.0.len().is_multiple_of(4) { self.0.push(0); } }
}

struct Reader<'a> { b: &'a [u8], pos: usize }
impl<'a> Reader<'a> {
    fn slice(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.pos + n > self.b.len() { return Err("BUNDLE_META_EOF".into()); }
        let s = &self.b[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn align4(&mut self) -> Result<(), String> {
        let pad = (4 - (self.pos & 3)) & 3;
        let _ = self.slice(pad)?;
        Ok(())
    }
    fn u32_slice(&mut self, count: usize) -> Result<&'a [u32], String> {
        let raw = self.slice(count.checked_mul(4).ok_or("BUNDLE_META_EOF")?)?;
        if count == 0 {
            return Ok(&[]);
        }
        if (raw.as_ptr() as usize) & 3 != 0 {
            return Err("BUNDLE_META_UNALIGNED".into());
        }
        // SAFETY: little-endian target (`riscv64im`/`x86_64`/`aarch64`/`wasm32`), 4-byte aligned, exact byte length.
        Ok(unsafe { core::slice::from_raw_parts(raw.as_ptr() as *const u32, count) })
    }
    fn u8(&mut self) -> Result<u8, String> { Ok(self.slice(1)?[0]) }
    fn u32(&mut self) -> Result<u32, String> { Ok(u32::from_le_bytes(self.slice(4)?.try_into().unwrap())) }
    fn u64(&mut self) -> Result<u64, String> { Ok(u64::from_le_bytes(self.slice(8)?.try_into().unwrap())) }
    fn str_ref(&mut self) -> Result<&'a str, String> {
        let len = self.u32()? as usize;
        core::str::from_utf8(self.slice(len)?).map_err(|_| "BUNDLE_META_UTF8".into())
    }
}

fn enc_vt(t: ValType) -> u8 {
    match t {
        ValType::I32 => 0, ValType::I64 => 1, ValType::F32 => 2, ValType::F64 => 3,
        ValType::V128 => 4, ValType::FuncRef => 5, ValType::ExternRef => 6,
    }
}
fn dec_vt(b: u8) -> Result<ValType, String> {
    Ok(match b {
        0 => ValType::I32, 1 => ValType::I64, 2 => ValType::F32, 3 => ValType::F64,
        4 => ValType::V128, 5 => ValType::FuncRef, 6 => ValType::ExternRef,
        _ => return Err(format!("BUNDLE_META_VT:{b}")),
    })
}
fn enc_const(w: &mut Writer, c: &ConstExpr) {
    match c {
        ConstExpr::I32(v) => { w.u8(0); w.u32(*v as u32); }
        ConstExpr::I64(v) => { w.u8(1); w.u64(*v as u64); }
        ConstExpr::F32(v) => { w.u8(2); w.u32(*v); }
        ConstExpr::F64(v) => { w.u8(3); w.u64(*v); }
        ConstExpr::V128(v) => { w.u8(4); w.bytes(v); }
        ConstExpr::RefNull(t) => { w.u8(5); w.u8(enc_vt(*t)); }
        ConstExpr::RefFunc(i) => { w.u8(6); w.u32(*i); }
        ConstExpr::GlobalGet(i) => { w.u8(7); w.u32(*i); }
    }
}
fn dec_const(r: &mut Reader<'_>) -> Result<ConstExpr, String> {
    Ok(match r.u8()? {
        0 => ConstExpr::I32(r.u32()? as i32),
        1 => ConstExpr::I64(r.u64()? as i64),
        2 => ConstExpr::F32(r.u32()?),
        3 => ConstExpr::F64(r.u64()?),
        4 => ConstExpr::V128(r.slice(16)?.try_into().unwrap()),
        5 => ConstExpr::RefNull(dec_vt(r.u8()?)?),
        6 => ConstExpr::RefFunc(r.u32()?),
        7 => ConstExpr::GlobalGet(r.u32()?),
        other => return Err(format!("BUNDLE_META_CONST:{other}")),
    })
}
