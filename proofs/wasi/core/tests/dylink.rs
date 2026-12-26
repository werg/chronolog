//! Tests for deterministic LLVM `dylink.0` dynamic linking (`dlopen`, `dlsym`, `dlclose`,
//! `dlerror`, `dl_param_counts`) in `chronolog-wasi-proof-core`.

use chronolog_wasi_proof_core::dylink::{admit_side_module, parse_side_module};

fn leb_u32(mut n: u32) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut b = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            b |= 0x80;
        }
        out.push(b);
        if n == 0 {
            break;
        }
    }
    out
}

fn section(id: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![id];
    out.extend(leb_u32(body.len() as u32));
    out.extend_from_slice(body);
    out
}

fn dylink_section(mem_size: u32, mem_align: u32, table_size: u32, table_align: u32, needed: &[&str]) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(8);
    body.extend_from_slice(b"dylink.0");
    let mut mem_info = Vec::new();
    mem_info.extend(leb_u32(mem_size));
    mem_info.extend(leb_u32(mem_align));
    mem_info.extend(leb_u32(table_size));
    mem_info.extend(leb_u32(table_align));
    body.push(1);
    body.extend(leb_u32(mem_info.len() as u32));
    body.extend(mem_info);
    if !needed.is_empty() {
        let mut need_buf = leb_u32(needed.len() as u32);
        for dep in needed {
            need_buf.extend(leb_u32(dep.len() as u32));
            need_buf.extend_from_slice(dep.as_bytes());
        }
        body.push(2);
        body.extend(leb_u32(need_buf.len() as u32));
        body.extend(need_buf);
    }
    section(0, &body)
}

fn name_bytes(s: &str) -> Vec<u8> {
    let mut out = leb_u32(s.len() as u32);
    out.extend_from_slice(s.as_bytes());
    out
}

/// Build a valid `dylink.0` side module (`libcalc.so`):
/// - imports `env.memory`, `env.__indirect_function_table`, `env.__memory_base`, `env.__table_base`,
///   `env.main_base: () -> i32`
/// - active data segment at `__memory_base + 0` with little-endian i32 `7`
/// - exports `__wasm_call_ctors: () -> ()` (bumps `[__memory_base]` from 7 to 8)
/// - exports `add_and_bump: (i32, i32) -> i32` (returns `a + b + main_base() + load32(__memory_base)`)
fn build_valid_side_module() -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    wasm.extend(dylink_section(16, 2, 0, 0, &[]));

    // Type section:
    // 0: () -> i32 (main_base)
    // 1: () -> () (__wasm_call_ctors)
    // 2: (i32, i32) -> i32 (add_and_bump)
    wasm.extend(section(
        1,
        &[
            3,
            0x60, 0, 1, 0x7f,
            0x60, 0, 0,
            0x60, 2, 0x7f, 0x7f, 1, 0x7f,
        ],
    ));

    // Import section (5 imports):
    // 0: env.memory (mem min=0)
    // 1: env.__indirect_function_table (funcref min=0)
    // 2: env.__memory_base (global i32 const) -> global 0
    // 3: env.__table_base (global i32 const) -> global 1
    // 4: env.main_base (func type 0) -> func 0
    let mut imp = leb_u32(5);
    imp.extend(name_bytes("env")); imp.extend(name_bytes("memory")); imp.extend([0x02, 0x00, 0x00]);
    imp.extend(name_bytes("env")); imp.extend(name_bytes("__indirect_function_table")); imp.extend([0x01, 0x70, 0x00, 0x00]);
    imp.extend(name_bytes("env")); imp.extend(name_bytes("__memory_base")); imp.extend([0x03, 0x7f, 0x00]);
    imp.extend(name_bytes("env")); imp.extend(name_bytes("__table_base")); imp.extend([0x03, 0x7f, 0x00]);
    imp.extend(name_bytes("env")); imp.extend(name_bytes("main_base")); imp.extend([0x00, 0x00]);
    wasm.extend(section(2, &imp));

    // Function section: func 1 = type 1 (__wasm_call_ctors), func 2 = type 2 (add_and_bump)
    wasm.extend(section(3, &[2, 1, 2]));

    // Export section
    let mut exp = leb_u32(2);
    exp.extend(name_bytes("__wasm_call_ctors")); exp.extend([0x00, 1]);
    exp.extend(name_bytes("add_and_bump")); exp.extend([0x00, 2]);
    wasm.extend(section(7, &exp));

    // Code section:
    // func 1 (__wasm_call_ctors): mem[__memory_base] = mem[__memory_base] + 1
    let body_ctors: Vec<u8> = vec![
        0, // 0 local groups
        0x23, 0, // global.get 0 (__memory_base)
        0x23, 0, // global.get 0 (__memory_base)
        0x28, 2, 0, // i32.load align=2 offset=0
        0x41, 1, // i32.const 1
        0x6a, // i32.add
        0x36, 2, 0, // i32.store align=2 offset=0
        0x0b, // end
    ];
    // func 2 (add_and_bump(a, b)): a + b + main_base() + mem[__memory_base]
    let body_add: Vec<u8> = vec![
        0, // 0 local groups
        0x20, 0, // local.get 0
        0x20, 1, // local.get 1
        0x6a, // i32.add
        0x10, 0, // call 0 (main_base)
        0x6a, // i32.add
        0x23, 0, // global.get 0 (__memory_base)
        0x28, 2, 0, // i32.load align=2 offset=0
        0x6a, // i32.add
        0x0b, // end
    ];
    let mut code = leb_u32(2);
    code.extend(leb_u32(body_ctors.len() as u32));
    code.extend(&body_ctors);
    code.extend(leb_u32(body_add.len() as u32));
    code.extend(&body_add);
    wasm.extend(section(10, &code));

    // Data section: active segment at global.get 0 (__memory_base) with i32(7)
    let mut data = leb_u32(1);
    data.extend([0x00, 0x23, 0x00, 0x0b, 4]);
    data.extend(7u32.to_le_bytes());
    wasm.extend(section(11, &data));

    wasm
}

#[test]
fn dylink_side_module_validation_accepts_valid_and_rejects_malformed() {
    let valid = build_valid_side_module();
    let (side, metered) = admit_side_module(&valid, 1 << 20).expect("valid side module must admit");
    assert_eq!(side.dylink.mem_size, 16);
    assert_eq!(side.dylink.mem_align, 2);
    assert_eq!(side.data.len(), 1);
    assert_eq!(side.data[0].bytes, 7u32.to_le_bytes());
    assert!(chronolog_wasi_proof_core::meter::validate(&metered));

    // Reject missing dylink.0 section
    assert!(parse_side_module(b"\0asm\x01\0\0\0").is_err());

    // Reject side module that defines its own memory
    let mut with_mem = b"\0asm\x01\0\0\0".to_vec();
    with_mem.extend(dylink_section(16, 2, 0, 0, &[]));
    with_mem.extend(section(5, &[1, 0, 1]));
    assert!(parse_side_module(&with_mem).unwrap_err().contains("defines a memory"));

    // Reject side module with reserved `__chronolog_*` import
    let mut with_reserved = b"\0asm\x01\0\0\0".to_vec();
    with_reserved.extend(dylink_section(0, 0, 0, 0, &[]));
    with_reserved.extend(section(1, &[1, 0x60, 0, 0]));
    let mut imp = leb_u32(1);
    imp.extend(name_bytes("env"));
    imp.extend(name_bytes("__chronolog_fuel"));
    imp.extend([0x00, 0x00]);
    with_reserved.extend(section(2, &imp));
    assert!(parse_side_module(&with_reserved).unwrap_err().contains("reserved import"));

    // Reject data segment beyond mem_size
    let mut oob_data = b"\0asm\x01\0\0\0".to_vec();
    oob_data.extend(dylink_section(2, 0, 0, 0, &[]));
    let mut imp2 = leb_u32(1);
    imp2.extend(name_bytes("env"));
    imp2.extend(name_bytes("__memory_base"));
    imp2.extend([0x03, 0x7f, 0x00]);
    oob_data.extend(section(2, &imp2));
    oob_data.extend(section(11, &[1, 0x00, 0x23, 0x00, 0x0b, 4, 1, 2, 3, 4]));
    assert!(parse_side_module(&oob_data).unwrap_err().contains("beyond mem_size"));
}

#[cfg(feature = "reference")]
#[test]
fn reference_executes_dylink_dlopen_dlsym_call_param_counts_dlclose_dlerror() {
    use chronolog_wasi_proof_core::cas::{cas_node_hash, cas_ref, hex};
    use chronolog_wasi_proof_core::reference::run;
    use chronolog_wasi_proof_core::statement::Invocation;
    use chronolog_wasi_proof_core::vfs::{CasNode, VfsEntry};

    let side_bytes = build_valid_side_module();
    let mut page_buf = vec![0u8; 4096];
    page_buf[..side_bytes.len()].copy_from_slice(&side_bytes);
    let page_hash = cas_node_hash(&page_buf, &[]);

    // Build a dynamic main module in raw Wasm:
    // Imports:
    //   0: env.dlopen (i32, i32) -> i32
    //   1: env.dlsym (i32, i32) -> i32
    //   2: env.dlclose (i32) -> i32
    //   3: env.dlerror () -> i32
    //   4: env.dl_param_counts (i32, i32, i32) -> i32
    //   5: wasi_snapshot_preview1.proc_exit (i32) -> ()
    // Exports:
    //   memory, __indirect_function_table, aligned_alloc, main_base, _start
    // `_start`:
    //   - h1 = dlopen("/mnt/libcalc.so", 2 | 256)  -> expects 2
    //   - h2 = dlopen("/mnt/libcalc.so", 2)        -> expects 2 (deduped!)
    //   - slot = dlsym(h1, "add_and_bump")         -> expects 1 (table started with 1)
    //   - sum = call_indirect(slot, 19, 23)        -> 19 + 23 + 100 + 8 = 150
    //   - dl_param_counts(0, 4, 512)               -> mem[512]=255, mem[513]=2
    //   - c1 = dlclose(h1)                         -> 0
    //   - c2 = dlclose(h2)                         -> 0
    //   - c3 = dlclose(h1)                         -> 1 (error set!)
    //   - err1 = dlerror()                         -> non-zero ptr
    //   - miss = dlopen("/mnt/missing.so", 2)      -> 0 (error set!)
    //   - err2 = dlerror()                         -> non-zero ptr
    //   - exits with `sum - 150` if all checks pass, else non-zero error code!
    let mut main_wasm = b"\0asm\x01\0\0\0".to_vec();
    // Types:
    // 0: (i32, i32) -> i32  (dlopen, dlsym, aligned_alloc, add_and_bump)
    // 1: (i32) -> i32       (dlclose)
    // 2: () -> i32          (dlerror, main_base)
    // 3: (i32, i32, i32) -> i32 (dl_param_counts)
    // 4: (i32) -> ()        (proc_exit)
    // 5: () -> ()           (_start)
    main_wasm.extend(section(
        1,
        &[
            6,
            0x60, 2, 0x7f, 0x7f, 1, 0x7f,
            0x60, 1, 0x7f, 1, 0x7f,
            0x60, 0, 1, 0x7f,
            0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f,
            0x60, 1, 0x7f, 0,
            0x60, 0, 0,
        ],
    ));

    let mut imp = leb_u32(6);
    imp.extend(name_bytes("env")); imp.extend(name_bytes("dlopen")); imp.extend([0x00, 0]);
    imp.extend(name_bytes("env")); imp.extend(name_bytes("dlsym")); imp.extend([0x00, 0]);
    imp.extend(name_bytes("env")); imp.extend(name_bytes("dlclose")); imp.extend([0x00, 1]);
    imp.extend(name_bytes("env")); imp.extend(name_bytes("dlerror")); imp.extend([0x00, 2]);
    imp.extend(name_bytes("env")); imp.extend(name_bytes("dl_param_counts")); imp.extend([0x00, 3]);
    imp.extend(name_bytes("wasi_snapshot_preview1")); imp.extend(name_bytes("proc_exit")); imp.extend([0x00, 4]);
    main_wasm.extend(section(2, &imp));

    // Functions: 6 = aligned_alloc (type 0), 7 = main_base (type 2), 8 = _start (type 5)
    main_wasm.extend(section(3, &[3, 0, 2, 5]));
    // Table 0: funcref min=1
    main_wasm.extend(section(4, &[1, 0x70, 0x00, 1]));
    // Memory 0: min=1 max=4
    main_wasm.extend(section(5, &[1, 0x01, 1, 4]));
    // Global 0: mutable i32 heap bump pointer = 4096
    main_wasm.extend(section(6, &[1, 0x7f, 0x01, 0x41, 0x80, 0x20, 0x0b]));

    let mut exp = leb_u32(5);
    exp.extend(name_bytes("memory")); exp.extend([0x02, 0]);
    exp.extend(name_bytes("__indirect_function_table")); exp.extend([0x01, 0]);
    exp.extend(name_bytes("aligned_alloc")); exp.extend([0x00, 6]);
    exp.extend(name_bytes("main_base")); exp.extend([0x00, 7]);
    exp.extend(name_bytes("_start")); exp.extend([0x00, 8]);
    main_wasm.extend(section(7, &exp));

    // aligned_alloc(align, size): bump global 0 aligned up to align, return old aligned ptr
    let body_alloc: Vec<u8> = vec![
        1, 1, 0x7f, // local 2: aligned ptr
        // aligned = (g0 + (align - 1)) & ~(align - 1) -> simplify for power-of-2 align:
        0x23, 0, // global.get 0
        0x20, 0, 0x41, 1, 0x6b, // align - 1
        0x6a, // g0 + align - 1
        0x20, 0, 0x41, 1, 0x6b, 0x41, 0x7f, 0x73, // ~(align - 1) = (align - 1) ^ -1
        0x71, // i32.and
        0x22, 2, // local.tee 2
        0x20, 1, 0x6a, // aligned + size
        0x24, 0, // global.set 0
        0x20, 2, // local.get 2
        0x0b,
    ];
    // main_base(): i32.const 100
    let body_base: Vec<u8> = vec![0, 0x41, 0xe4, 0x00, 0x0b];
    // _start:
    // Memory layout:
    //   16:  "/mnt/libcalc.so\0"
    //   64:  "add_and_bump\0"
    //   128: "/mnt/missing.so\0"
    //   512: param_counts output buffer
    // Locals: 0=h1, 1=h2, 2=slot, 3=sum, 4=err_code
    let mut body_start: Vec<u8> = vec![1, 5, 0x7f];
    // h1 = dlopen(16, 258)
    body_start.extend([0x41, 16, 0x41, 0x82, 0x02, 0x10, 0, 0x21, 0]);
    // if h1 != 2 { proc_exit(10) }
    body_start.extend([0x20, 0, 0x41, 2, 0x47, 0x04, 0x40, 0x41, 10, 0x10, 5, 0x0b]);
    // h2 = dlopen(16, 2)
    body_start.extend([0x41, 16, 0x41, 2, 0x10, 0, 0x21, 1]);
    // if h2 != 2 { proc_exit(11) }
    body_start.extend([0x20, 1, 0x41, 2, 0x47, 0x04, 0x40, 0x41, 11, 0x10, 5, 0x0b]);
    // slot = dlsym(h1, 64)
    body_start.extend([0x20, 0, 0x41, 0xc0, 0x00, 0x10, 1, 0x21, 2]);
    // if slot != 1 { proc_exit(12) }
    body_start.extend([0x20, 2, 0x41, 1, 0x47, 0x04, 0x40, 0x41, 12, 0x10, 5, 0x0b]);
    // sum = call_indirect(type 0, table 0)(19, 23, slot)
    body_start.extend([0x41, 19, 0x41, 23, 0x20, 2, 0x11, 0, 0, 0x21, 3]);
    // if sum != 150 { proc_exit(13) }
    body_start.extend([0x20, 3, 0x41, 0x96, 0x01, 0x47, 0x04, 0x40, 0x41, 13, 0x10, 5, 0x0b]);
    // dl_param_counts(0, 4, 512) -> expects 2
    body_start.extend([0x41, 0, 0x41, 4, 0x41, 0x80, 0x04, 0x10, 4, 0x41, 2, 0x47, 0x04, 0x40, 0x41, 14, 0x10, 5, 0x0b]);
    // check mem[512] == 255 && mem[513] == 2
    body_start.extend([0x41, 0x80, 0x04, 0x2d, 0, 0, 0x41, 0xff, 0x01, 0x47, 0x04, 0x40, 0x41, 15, 0x10, 5, 0x0b]);
    body_start.extend([0x41, 0x81, 0x04, 0x2d, 0, 0, 0x41, 2, 0x47, 0x04, 0x40, 0x41, 16, 0x10, 5, 0x0b]);
    // dlclose(h1) == 0, dlclose(h2) == 0, dlclose(h1) == 1
    body_start.extend([0x20, 0, 0x10, 2, 0x45, 0x45, 0x04, 0x40, 0x41, 17, 0x10, 5, 0x0b]);
    body_start.extend([0x20, 1, 0x10, 2, 0x45, 0x45, 0x04, 0x40, 0x41, 18, 0x10, 5, 0x0b]);
    body_start.extend([0x20, 0, 0x10, 2, 0x41, 1, 0x47, 0x04, 0x40, 0x41, 19, 0x10, 5, 0x0b]);
    // dlerror() != 0, then dlerror() == 0
    body_start.extend([0x10, 3, 0x45, 0x04, 0x40, 0x41, 20, 0x10, 5, 0x0b]);
    body_start.extend([0x10, 3, 0x45, 0x45, 0x04, 0x40, 0x41, 21, 0x10, 5, 0x0b]);
    // dlopen("/mnt/missing.so", 2) == 0 && dlerror() != 0
    body_start.extend([0x41, 0x80, 0x01, 0x41, 2, 0x10, 0, 0x45, 0x45, 0x04, 0x40, 0x41, 22, 0x10, 5, 0x0b]);
    body_start.extend([0x10, 3, 0x45, 0x04, 0x40, 0x41, 23, 0x10, 5, 0x0b]);
    // proc_exit(0)
    body_start.extend([0x41, 0, 0x10, 5, 0x0b]);

    let mut code = leb_u32(3);
    for b in [&body_alloc, &body_base, &body_start] {
        code.extend(leb_u32(b.len() as u32));
        code.extend(b);
    }
    main_wasm.extend(section(10, &code));

    // Data segments: strings at 16, 64, 128
    let mut data = leb_u32(3);
    let s1 = b"/mnt/libcalc.so\0";
    data.extend([0x00, 0x41, 16, 0x0b]); data.extend(leb_u32(s1.len() as u32)); data.extend(s1);
    let s2 = b"add_and_bump\0";
    data.extend([0x00, 0x41, 0xc0, 0x00, 0x0b]); data.extend(leb_u32(s2.len() as u32)); data.extend(s2);
    let s3 = b"/mnt/missing.so\0";
    data.extend([0x00, 0x41, 0x80, 0x01, 0x0b]); data.extend(leb_u32(s3.len() as u32)); data.extend(s3);
    main_wasm.extend(section(11, &data));

    let manifest_bytes = format!(
        "{{\"byteLength\":{},\"depth\":0,\"pageSize\":4096,\"treeRoot\":\"{}\",\"v\":1}}",
        side_bytes.len(),
        hex(&page_hash)
    )
    .into_bytes();
    let manifest_hash = cas_node_hash(&manifest_bytes, &[page_hash]);

    let mut inv = Invocation {
        args: vec!["dyn-test".into()],
        cwd: "/mnt".into(),
        time_ms: 1_765_584_000_000,
        intent_id: "0".repeat(64),
        max_fuel: 20_000_000,
        max_memory_bytes: 16 * 1024 * 1024,
        ..Default::default()
    };
    inv.drive.mounted = true;
    inv.drive.entries.insert(
        "/libcalc.so".into(),
        Some(VfsEntry {
            kind: "file".into(),
            ino: Some(10),
            version: Some(1),
            mode: Some(0o644),
            size: Some(side_bytes.len() as i64),
            page_root: Some(cas_ref(&manifest_hash)),
            page_size: Some(4096),
            target: None,
            updated_at_ms: Some(1_765_584_000_000),
        }),
    );
    inv.drive.entries.insert("/missing.so".into(), None);
    inv.drive.nodes.insert(page_hash, CasNode { bytes: page_buf, links: vec![] });
    inv.drive.nodes.insert(manifest_hash, CasNode { bytes: manifest_bytes, links: vec![page_hash] });

    let finished = run(inv, &main_wasm).expect("dynamic linking run must succeed");
    let j = String::from_utf8(finished.journal).unwrap();
    assert!(j.contains("\"outcome\":\"exit\""), "expected exit outcome: {j}");
    assert!(j.contains("\"exitCode\":0"), "expected exitCode 0: {j}");
    assert!(finished.reads.contains("/libcalc.so"), "VFS read of libcalc.so must be recorded: {}", finished.reads);
    assert!(finished.reads.contains("/missing.so"), "VFS read of missing.so must be recorded: {}", finished.reads);
    let _ = hex(&page_hash);
}

/// `posix-v1/libraries.wasm` with `library` as its `/mnt/lib.so`. The runtime has no witness of such runs, so they are no shared cases.
#[cfg(feature = "reference")]
fn loads(library: &str) -> Result<String, String> {
    use chronolog_wasi_proof_core::cas::{cas_node_hash, cas_ref, hex};
    use chronolog_wasi_proof_core::statement::Invocation;
    use chronolog_wasi_proof_core::vfs::{CasNode, VfsEntry};

    let fixture = |name: &str| std::fs::read(format!("{}/../fixtures/posix-v1/{name}.wasm", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let bytes = fixture(library);
    let mut page = bytes.clone();
    page.resize(4096, 0);
    let page_hash = cas_node_hash(&page, &[]);
    let manifest = format!("{{\"byteLength\":{},\"depth\":0,\"pageSize\":4096,\"treeRoot\":\"{}\",\"v\":1}}", bytes.len(), hex(&page_hash)).into_bytes();
    let manifest_hash = cas_node_hash(&manifest, &[page_hash]);
    let mut inv = Invocation {
        args: vec!["prog".into()],
        cwd: "/tmp".into(),
        intent_id: "0".repeat(64),
        max_fuel: 20_000_000,
        max_memory_bytes: 16 * 1024 * 1024,
        processes: Some("posix-processes-v1".into()),
        ..Default::default()
    };
    inv.drive.mounted = true;
    let entry = VfsEntry { kind: "file".into(), size: Some(bytes.len() as i64), page_root: Some(cas_ref(&manifest_hash)), page_size: Some(4096), ..Default::default() };
    inv.drive.entries.insert("/lib.so".into(), Some(entry));
    inv.drive.nodes.insert(page_hash, CasNode { bytes: page, links: vec![] });
    inv.drive.nodes.insert(manifest_hash, CasNode { bytes: manifest, links: vec![page_hash] });
    chronolog_wasi_proof_core::reference::run(inv, &fixture("libraries")).map(|run| String::from_utf8(run.journal).unwrap())
}

#[cfg(feature = "reference")]
#[test]
fn a_library_that_starts_a_process_while_it_is_loaded_is_not_proved() {
    let refused = loads("library-forks").unwrap_err();
    assert!(refused.contains("fork of a program that cannot stop"), "{refused}");
    assert!(loads("library-adds").unwrap().contains("\"exitCode\":0"));
    assert!(loads("library-traps").unwrap().contains("\"outcome\":\"trapped\""));
}
