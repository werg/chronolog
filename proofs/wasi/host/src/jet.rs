//! Jet builds: translate one metered module to C with the pinned wasm2c, compile it for RV32IM
//! with the pinned clang, link it into the jet guest and record the resulting image id.
//!
//! The build is a deterministic function of (module bytes, maxMemoryBytes, translator pin):
//! the metered bytes come from the shared rewriter port, the translator pin names the exact
//! wasm2c, clang and llvm-ar binaries, the vendored `wasm-rt.h`, the jet runtime and the flags.
//! Anyone holding the module can rebuild the jet and must obtain the same image id.

use chronolog_wasi_proof_core::cas::{blob_dag_hash, cas_ref, hex};
use chronolog_wasi_proof_core::admission;
use chronolog_wasi_proof_core::meter;
use sha2::{Digest as _, Sha256};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const JET_BUILD_FORMAT: &str = "chronolog-wasi-jet-build/v2";

/// The tools of the translator pin. Override paths with CHRONOLOG_WASI_JET_{WASM2C,CC,AR}.
pub struct Toolchain {
    pub wasm2c: PathBuf,
    pub cc: PathBuf,
    pub ar: PathBuf,
}

impl Toolchain {
    pub fn locate() -> Self {
        let home = std::env::var("HOME").unwrap_or_default();
        let pick = |var: &str, default: String| PathBuf::from(std::env::var(var).unwrap_or(default));
        Toolchain {
            wasm2c: pick("CHRONOLOG_WASI_JET_WASM2C", "/usr/bin/wasm2c".into()),
            cc: pick("CHRONOLOG_WASI_JET_CC", format!("{home}/llvm/bin/clang")),
            ar: pick("CHRONOLOG_WASI_JET_AR", format!("{home}/llvm/bin/llvm-ar")),
        }
    }
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let resolved = std::fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(hex(&Sha256::digest(std::fs::read(&resolved).map_err(|e| format!("{}: {e}", resolved.display()))?)))
}

fn guest_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../guest-jet")
}

/// The translator pin: a digest over every input of the translation besides the module: the
/// tools, their flags, and every file of this workspace the jet guest compiles (its runtime and
/// lockfile, and the core crate's sources: `chronolog_wasi_proof_core::sources`).
pub fn translator_pin(tools: &Toolchain) -> Result<(String, serde_json::Value), String> {
    let files = chronolog_wasi_proof_core::sources::jet_sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join(".."))?;
    let sources = chronolog_wasi_proof_core::sources::jet_sources_digest(&files)?;
    let version = |bin: &Path, arg: &str| -> Result<String, String> {
        let out = Command::new(bin).arg(arg).output().map_err(|e| format!("{}: {e}", bin.display()))?;
        Ok(String::from_utf8_lossy(&out.stdout).lines().next().unwrap_or("").trim().to_string())
    };
    let doc = serde_json::json!({
        "format": "chronolog-wasi-jet-translator/v2",
        "wasm2c": { "version": version(&tools.wasm2c, "--version")?, "sha256": sha256_file(&tools.wasm2c)? },
        "clang": { "version": version(&tools.cc, "--version")?, "sha256": sha256_file(&tools.cc)? },
        "llvmAr": { "sha256": sha256_file(&tools.ar)? },
        "wasm2cFlags": WASM2C_FLAGS,
        "sources": sources,
        "files": files.iter().map(|(k, v)| serde_json::json!([k, v])).collect::<Vec<_>>(),
    });
    let text = serde_json::to_string(&doc).map_err(|e| e.to_string())?;
    Ok((format!("sha256:{}", hex(&Sha256::digest(text.as_bytes()))), doc))
}

const WASM2C_FLAGS: &[&str] = &["--disable-simd", "--enable-extended-const", "--module-name=jet"];

fn c_type(t: wasmparser::ValType) -> Result<&'static str, String> {
    Ok(match t {
        wasmparser::ValType::I32 => "u32",
        wasmparser::ValType::I64 => "u64",
        wasmparser::ValType::F32 => "f32",
        wasmparser::ValType::F64 => "f64",
        other => return Err(format!("JET_UNSUPPORTED_IMPORT_TYPE: {other:?}")),
    })
}

/// The C names wasm2c gave each import and export, read from the generated header's
/// `/* import: 'm' 'f' */` and `/* export: 'n' */` comments (no mangling rules duplicated here).
fn header_names(header: &str) -> Result<(Vec<((String, String), String)>, Vec<(String, String)>), String> {
    let mut imports = Vec::new();
    let mut exports = Vec::new();
    let mut lines = header.lines();
    let fn_name = |decl: &str| -> Result<String, String> {
        let open = decl.find('(').ok_or_else(|| format!("JET_HEADER: {decl}"))?;
        Ok(decl[..open].rsplit(|c: char| c == ' ' || c == '*').next().unwrap_or("").to_string())
    };
    while let Some(line) = lines.next() {
        if let Some(rest) = line.strip_prefix("/* import: '") {
            let parts: Vec<&str> = rest.trim_end_matches(" */").split("' '").collect();
            if parts.len() != 2 {
                return Err(format!("JET_HEADER: {line}"));
            }
            let decl = lines.next().ok_or("JET_HEADER: truncated")?;
            imports.push(((parts[0].to_string(), parts[1].trim_end_matches('\'').to_string()), fn_name(decl)?));
        } else if let Some(rest) = line.strip_prefix("/* export: '") {
            let name = rest.trim_end_matches(" */").trim_end_matches('\'').to_string();
            let decl = lines.next().ok_or("JET_HEADER: truncated")?;
            exports.push((name, fn_name(decl)?));
        }
    }
    Ok((imports, exports))
}

/// Glue between the translated module and the Rust host: one trampoline per import, getters.
/// The module passed `admission::admit`, so each import is a call the host has, with its type.
fn glue(metered: &[u8], header: &str) -> Result<String, String> {
    let mut types: Vec<wasmparser::FuncType> = Vec::new();
    let mut imports: Vec<(String, String, wasmparser::FuncType)> = Vec::new();
    // The type of each function, and each export with its kind: a name alone does not say what it names
    let mut functions: Vec<u32> = Vec::new();
    let mut kinds: Vec<(String, wasmparser::ExternalKind, u32)> = Vec::new();
    for payload in wasmparser::Parser::new(0).parse_all(metered) {
        match payload.map_err(|e| e.to_string())? {
            wasmparser::Payload::TypeSection(r) => {
                for rec in r {
                    for sub in rec.map_err(|e| e.to_string())?.into_types() {
                        match sub.composite_type.inner {
                            wasmparser::CompositeInnerType::Func(f) => types.push(f),
                            _ => return Err("JET_UNSUPPORTED_TYPE".into()),
                        }
                    }
                }
            }
            wasmparser::Payload::ImportSection(r) => {
                for imp in r {
                    let imp = imp.map_err(|e| e.to_string())?;
                    match imp.ty {
                        wasmparser::TypeRef::Func(i) => {
                            functions.push(i);
                            imports.push((imp.module.to_string(), imp.name.to_string(), types[i as usize].clone()));
                        }
                        _ => return Err(format!("LinkError: non-function import {}.{}", imp.module, imp.name)),
                    }
                }
            }
            wasmparser::Payload::FunctionSection(r) => {
                for ty in r {
                    functions.push(ty.map_err(|e| e.to_string())?);
                }
            }
            wasmparser::Payload::ExportSection(r) => {
                for e in r {
                    let e = e.map_err(|e| e.to_string())?;
                    kinds.push((e.name.to_string(), e.kind, e.index));
                }
            }
            _ => {}
        }
    }
    let exported = |n: &str, kind: wasmparser::ExternalKind| kinds.iter().find(|(e, k, _)| e == n && *k == kind).map(|&(_, _, i)| i);
    let (import_names, export_names) = header_names(header)?;
    let export = |n: &str| export_names.iter().find(|(e, _)| e == n).map(|(_, c)| c.clone()).ok_or_else(|| format!("JET_EXPORT_MISSING: {n}"));
    let mut c = String::from("/* Generated by chronolog-wasi-prover jet-build. */\n#include \"module.h\"\n\n");
    c += "extern u64 chronolog_jet_host_call(const char*, u32, const char*, u32, const u64*, u32);\n";
    c += "extern void chronolog_jet_clone_memory(wasm_rt_memory_t*, const wasm_rt_memory_t*);\n";
    c += "extern void chronolog_jet_clone_funcref_table(wasm_rt_funcref_table_t*, const wasm_rt_funcref_table_t*);\n";
    c += "extern void chronolog_jet_clone_externref_table(wasm_rt_externref_table_t*, const wasm_rt_externref_table_t*);\n\n";
    for (m, f, ty) in &imports {
        let cname = import_names.iter().find(|((im, ifld), _)| im == m && ifld == f).map(|(_, n)| n.clone()).ok_or_else(|| format!("JET_IMPORT_MISSING: {m}.{f}"))?;
        let (ret, returned) = if ty.results().is_empty() { ("void", "") } else { ("u32", "return (u32)") };
        let module_struct = format!("{}*", import_struct(header, &cname)?);
        let mut sig = format!("{module_struct} self");
        for (i, t) in ty.params().iter().enumerate() {
            let _ = write!(sig, ", {} a{i}", c_type(*t)?);
        }
        let _ = writeln!(c, "{ret} {cname}({sig}) {{\n  (void)self;");
        let mut packs: Vec<String> = ty
            .params()
            .iter()
            .enumerate()
            .map(|(i, _)| format!("(u64)a{i}"))
            .collect();
        if packs.is_empty() {
            packs.push("0".into());
        }
        let _ = writeln!(c, "  const u64 args[] = {{ {} }};", packs.join(", "));
        let call = format!("chronolog_jet_host_call(\"{m}\", {}, \"{f}\", {}, args, {})", m.len(), f.len(), ty.params().len());
        let _ = writeln!(c, "  {returned}{call};");
        c += "}\n";
    }
    // Instance arguments in the order wasm2c declares them.
    let inst_decl = header.lines().find(|l| l.starts_with("void wasm2c_jet_instantiate(")).ok_or("JET_HEADER: instantiate")?;
    let open = inst_decl.find('(').unwrap();
    let mut inst_args = String::new();
    for param in inst_decl[open + 1..].trim_end_matches(");").split(',').skip(1) {
        let st = param.trim().strip_suffix('*').map(str::trim).filter(|s| s.starts_with("struct w2c_")).ok_or_else(|| format!("JET_HEADER: {inst_decl}"))?;
        let var = format!("import_{}", st.trim_start_matches("struct "));
        let _ = writeln!(c, "{st} {{ int unused; }};\nstatic {st} {var};");
        let _ = write!(inst_args, ", &{var}");
    }
    c += "\nstatic w2c_jet instance;\n";
    let _ = writeln!(c, "u32 chronolog_jet_instance_size(void) {{ return (u32)sizeof(w2c_jet); }}");
    let _ = writeln!(c, "void chronolog_jet_instantiate(void) {{ wasm2c_jet_instantiate(&instance{inst_args}); }}");
    let _ = writeln!(c, "void chronolog_jet_swap_in(const void* src) {{ wasm_rt_memcpy(&instance, src, sizeof(w2c_jet)); }}");
    let _ = writeln!(c, "void chronolog_jet_swap_out(void* dst) {{ wasm_rt_memcpy(dst, &instance, sizeof(w2c_jet)); }}");
    let _ = writeln!(c, "void chronolog_jet_free_instance(void* p) {{ wasm2c_jet_free((w2c_jet*)p); }}");
    let (mem_fields, funcref_fields, externref_fields) = struct_heap_fields(header);
    c += "void chronolog_jet_clone_instance(void* dst_p, const void* src_p) {\n";
    c += "  w2c_jet* dst = (w2c_jet*)dst_p;\n";
    c += "  const w2c_jet* src = (const w2c_jet*)src_p;\n";
    c += "  wasm_rt_memcpy(dst, src, sizeof(w2c_jet));\n";
    for f in &mem_fields {
        let _ = writeln!(c, "  chronolog_jet_clone_memory(&dst->{f}, &src->{f});");
    }
    for f in &funcref_fields {
        let _ = writeln!(c, "  chronolog_jet_clone_funcref_table(&dst->{f}, &src->{f});");
    }
    for f in &externref_fields {
        let _ = writeln!(c, "  chronolog_jet_clone_externref_table(&dst->{f}, &src->{f});");
    }
    c += "}\n";
    // A module without `_start` concludes as module_rejected after instantiation, as in the
    // reference; one without an exported memory sees an empty memory.
    match exported("_start", wasmparser::ExternalKind::Func) {
        Some(function) => {
            // A host passes nothing, which is 0 for each number (`admission::admit`)
            let (start, ty) = (export("_start")?, &types[functions[function as usize] as usize]);
            let zeros = ", 0".repeat(ty.params().len());
            let _ = writeln!(c, "const u32 chronolog_jet_has_start = 1;\nvoid chronolog_jet_start(void) {{ {start}(&instance{zeros}); }}");
        }
        None => c += "const u32 chronolog_jet_has_start = 0;\nvoid chronolog_jet_start(void) {}\n",
    }
    match exported("memory", wasmparser::ExternalKind::Memory) {
        Some(_) => {
            let memory = export("memory")?;
            let _ = writeln!(c, "u8* chronolog_jet_memory(u64* len) {{ wasm_rt_memory_t* m = {memory}(&instance); *len = m->size; return m->data; }}");
            let _ = writeln!(c, "u8* chronolog_jet_instance_memory(void* p, u64* len) {{ wasm_rt_memory_t* m = {memory}((w2c_jet*)p); *len = m->size; return m->data; }}");
        }
        None => {
            c += "u8* chronolog_jet_memory(u64* len) { *len = 0; return 0; }\n";
            c += "u8* chronolog_jet_instance_memory(void* p, u64* len) { (void)p; *len = 0; return 0; }\n";
        }
    }
    let _ = writeln!(c, "u64* chronolog_jet_fuel(void) {{ return {}(&instance); }}", export(meter::WASM_FUEL_GLOBAL_EXPORT)?);
    let _ = writeln!(c, "u32* chronolog_jet_depth(void) {{ return {}(&instance); }}", export(meter::WASM_DEPTH_GLOBAL_EXPORT)?);
    let _ = writeln!(c, "u32* chronolog_jet_grow_refused(void) {{ return {}(&instance); }}", export(meter::WASM_GROW_REFUSED_GLOBAL_EXPORT)?);
    Ok(c)
}

/// Heap-backed memory and table fields declared inside `typedef struct w2c_jet { ... } w2c_jet;`.
fn struct_heap_fields(header: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
    let (mut mems, mut funcrefs, mut externrefs) = (Vec::new(), Vec::new(), Vec::new());
    let mut in_struct = false;
    for line in header.lines() {
        let t = line.trim();
        if t.starts_with("typedef struct w2c_jet {") {
            in_struct = true;
            continue;
        }
        if in_struct {
            if t.starts_with("} w2c_jet;") {
                break;
            }
            if let Some(rest) = t.strip_prefix("wasm_rt_memory_t ") {
                mems.push(rest.trim_end_matches(';').trim().to_string());
            } else if let Some(rest) = t.strip_prefix("wasm_rt_funcref_table_t ") {
                funcrefs.push(rest.trim_end_matches(';').trim().to_string());
            } else if let Some(rest) = t.strip_prefix("wasm_rt_externref_table_t ") {
                externrefs.push(rest.trim_end_matches(';').trim().to_string());
            }
        }
    }
    (mems, funcrefs, externrefs)
}

/// The opaque instance struct wasm2c declared for an import (`struct w2c_<module>`).
fn import_struct(header: &str, cname: &str) -> Result<String, String> {
    let decl = header.lines().find(|l| l.contains(&format!(" {cname}("))).ok_or_else(|| format!("JET_HEADER: {cname}"))?;
    let open = decl.find('(').unwrap();
    let first = decl[open + 1..].split([',', ')']).next().unwrap_or("").trim();
    first.strip_suffix('*').map(|s| s.trim().to_string()).filter(|s| s.starts_with("struct w2c_")).ok_or_else(|| format!("JET_HEADER: {decl}"))
}

pub struct JetBuild {
    pub dir: PathBuf,
    pub elf: Vec<u8>,
    pub image_id: risc0_zkvm::sha::Digest,
    pub manifest: serde_json::Value,
}

/// Build (or rebuild) the jet for `module` into `dir`. Returns the guest binary and image id.
pub fn build(module: &[u8], max_memory_bytes: u64, dir: &Path) -> Result<JetBuild, String> {
    let tools = Toolchain::locate();
    let module_hash = blob_dag_hash(module);
    let program = admission::admit(module, max_memory_bytes).map_err(|stop| format!("JET_MODULE_REJECTED: {stop:?}"))?;
    if !program.segments_fit {
        return Err("JET_MODULE_REJECTED: a segment outside the memory or table (the reference image proves it)".into());
    }
    let metered = program.metered;
    let metered_hash: [u8; 32] = Sha256::digest(&metered.bytes).into();
    let (pin, pin_doc) = translator_pin(&tools)?;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let dir = std::fs::canonicalize(dir).map_err(|e| e.to_string())?;
    let src = dir.join("src");
    std::fs::create_dir_all(&src).map_err(|e| e.to_string())?;
    std::fs::write(src.join("metered.wasm"), &metered.bytes).map_err(|e| e.to_string())?;
    let status = Command::new(&tools.wasm2c)
        .args(WASM2C_FLAGS)
        .arg(src.join("metered.wasm"))
        .arg("-o")
        .arg(src.join("module.c"))
        .status()
        .map_err(|e| format!("wasm2c: {e}"))?;
    if !status.success() {
        return Err("JET_TRANSLATION_FAILED: wasm2c".into());
    }
    let header = std::fs::read_to_string(src.join("module.h")).map_err(|e| e.to_string())?;
    std::fs::write(src.join("glue.c"), glue(&metered.bytes, &header)?).map_err(|e| e.to_string())?;
    let arr = |h: &[u8; 32]| h.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(", ");
    let whole_root = admission::may_run_whole(module, false).unwrap_or(true);
    let whole_child = admission::may_run_whole(module, true).unwrap_or(true);
    std::fs::write(
        src.join("jet_meta.rs"),
        format!(
            "pub const MODULE: [u8; 32] = [{}];\npub const MAX_MEMORY_BYTES: u64 = {max_memory_bytes};\npub const TRANSLATOR: &str = \"{pin}\";\npub const WHOLE_ROOT: bool = {whole_root};\npub const WHOLE_CHILD: bool = {whole_child};\n",
            arr(&module_hash)
        ),
    )
    .map_err(|e| e.to_string())?;

    let guest = std::fs::canonicalize(guest_dir()).map_err(|e| e.to_string())?;
    // Jets share one guest target directory: only the translated module and the final link
    // change between them. Paths are remapped, so the directory does not reach the image.
    let target = match std::env::var("CHRONOLOG_WASI_JET_TARGET") {
        Ok(t) => PathBuf::from(t),
        Err(_) => Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/jet-guest"),
    };
    let mut cmd = risc0_build::cargo_command("build", &[]);
    cmd.current_dir(&guest)
        .args(["--locked", "--release", "--manifest-path"])
        .arg(guest.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target)
        .args(["-j", "4"])
        .env("CHRONOLOG_WASI_JET_DIR", &src)
        .env("CHRONOLOG_WASI_JET_CC", &tools.cc)
        .env("CHRONOLOG_WASI_JET_AR", &tools.ar);
    // The reproducible compiler wrapper normalizes paths and crate metadata, as for every
    // pinned Chronolog guest.
    let wrapper = Path::new(env!("CARGO_MANIFEST_DIR")).join("../scripts/rustc-reproducible.sh");
    cmd.env("RUSTC_WRAPPER", std::fs::canonicalize(&wrapper).map_err(|e| format!("{}: {e}", wrapper.display()))?);
    let status = cmd.status().map_err(|e| format!("cargo: {e}"))?;
    if !status.success() {
        return Err("JET_BUILD_FAILED: guest cargo build".into());
    }
    let user_elf = std::fs::read(target.join("riscv32im-risc0-zkvm-elf/release/wasi-jet")).map_err(|e| e.to_string())?;
    let elf = risc0_binfmt::ProgramBinary::new(&user_elf, risc0_zkos_v1compat::V1COMPAT_ELF).encode();
    let image_id = risc0_binfmt::compute_image_id(&elf).map_err(|e| e.to_string())?;
    let manifest = serde_json::json!({
        "format": JET_BUILD_FORMAT,
        "profile": "wasi-proc-v3",
        "io": "posix/v1",
        "module": cas_ref(&module_hash),
        // A jet runs one module: runs that spawn children are proved by the reference image.
        "modules": [cas_ref(&module_hash)],
        "metered": hex(&metered_hash),
        "maxMemoryBytes": max_memory_bytes,
        "translator": pin,
        "translatorInputs": pin_doc,
        "imageId": image_id.to_string(),
        "elfSha256": hex(&Sha256::digest(&elf)),
    });
    std::fs::write(dir.join("jet.bin"), &elf).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("jet.json"), serde_json::to_string_pretty(&manifest).unwrap() + "\n").map_err(|e| e.to_string())?;
    Ok(JetBuild { dir, elf, image_id, manifest })
}

/// Load a built jet; refuses a directory whose binary does not hash to its recorded image id.
pub fn load(dir: &Path) -> Result<JetBuild, String> {
    let manifest: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("jet.json")).map_err(|e| format!("jet.json: {e}"))?).map_err(|e| e.to_string())?;
    if manifest["format"] != JET_BUILD_FORMAT {
        return Err("JET_MANIFEST_INVALID".into());
    }
    let elf = std::fs::read(dir.join("jet.bin")).map_err(|e| format!("jet.bin: {e}"))?;
    let image_id = risc0_binfmt::compute_image_id(&elf).map_err(|e| e.to_string())?;
    if manifest["imageId"].as_str() != Some(image_id.to_string().as_str()) {
        return Err("JET_IMAGE_MISMATCH".into());
    }
    Ok(JetBuild { dir: dir.to_path_buf(), elf, image_id, manifest })
}
