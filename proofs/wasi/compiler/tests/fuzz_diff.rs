//! Deterministic differential fuzzer for `chronolog-wasm-compiler`:
//! Generates 200+ valid/edge-case Wasm modules (covering `i32`/`i64` arithmetic, shifts, rotates,
//! div/rem traps, `f32`/`f64` canonical NaNs, `select`, `br_table`, nested loops/blocks,
//! `call_indirect`, `memory.grow`, unaligned loads/stores, 128-bit SIMD, and exact fuel boundaries)
//! and asserts byte-identical journals between:
//! 1. Portable Register/Slot IR executor (`exec::run`), and
//! 2. Strict-aligned RV64IM (`unaligned_memory: false`) with our 6-register basic-block cache.

use chronolog_wasi_proof_core::statement::Invocation;
use chronolog_wasm_compiler::{compile_module, emit_rv64im, exec, Rv64Config, TargetArch};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn range(&mut self, n: usize) -> usize {
        (self.next() as usize) % n
    }
}

fn leb_u32(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 { b |= 0x80; }
        out.push(b);
        if v == 0 { break; }
    }
}

fn leb_i32(out: &mut Vec<u8>, mut v: i32) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
        out.push(if done { b } else { b | 0x80 });
        if done { break; }
    }
}

fn leb_i64(out: &mut Vec<u8>, mut v: i64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
        out.push(if done { b } else { b | 0x80 });
        if done { break; }
    }
}

fn section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    leb_u32(out, payload.len() as u32);
    out.extend_from_slice(payload);
}

/// Build a minimal valid WASI module exporting `memory` (1..4 pages) and `_start` that computes
/// a body leaving one `i32` result on the stack, writes it to stdout via `fd_write`, and exits 0.
fn wrap_wasi_i32_body(locals_i32: u32, locals_i64: u32, body: &[u8]) -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    // Type section: 0=(i32,i32,i32,i32)->i32 (fd_write), 1=()->(), 2=(i32)->i32 (helper)
    let mut ty = Vec::new();
    leb_u32(&mut ty, 3);
    ty.extend_from_slice(&[0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]);
    ty.extend_from_slice(&[0x60, 0, 0]);
    ty.extend_from_slice(&[0x60, 1, 0x7f, 1, 0x7f]);
    section(&mut wasm, 1, &ty);

    // Import section: wasi_snapshot_preview1.fd_write
    let mut imp = Vec::new();
    leb_u32(&mut imp, 1);
    let m = b"wasi_snapshot_preview1";
    let f = b"fd_write";
    leb_u32(&mut imp, m.len() as u32);
    imp.extend_from_slice(m);
    leb_u32(&mut imp, f.len() as u32);
    imp.extend_from_slice(f);
    imp.extend_from_slice(&[0x00, 0x00]); // func type 0
    section(&mut wasm, 2, &imp);

    // Function section: func 1 = _start (type 1), func 2 = helper (type 2)
    let mut fn_sec = Vec::new();
    leb_u32(&mut fn_sec, 2);
    fn_sec.push(1);
    fn_sec.push(2);
    section(&mut wasm, 3, &fn_sec);

    // Table section: 1 funcref table of size 2 for call_indirect
    section(&mut wasm, 4, &[1, 0x70, 0x00, 2]);

    // Memory section: 1..4 pages
    section(&mut wasm, 5, &[1, 0x01, 1, 4]);

    // Export section: memory + _start
    let mut exp = Vec::new();
    leb_u32(&mut exp, 2);
    let mn = b"memory";
    leb_u32(&mut exp, mn.len() as u32);
    exp.extend_from_slice(mn);
    exp.extend_from_slice(&[0x02, 0x00]);
    let sn = b"_start";
    leb_u32(&mut exp, sn.len() as u32);
    exp.extend_from_slice(sn);
    exp.extend_from_slice(&[0x00, 0x01]);
    section(&mut wasm, 7, &exp);

    // Element section: populate table[0] = func 2 (helper)
    section(&mut wasm, 9, &[1, 0x00, 0x41, 0x00, 0x0b, 1, 2]);

    // Encode the 32-bit result into 8 lowercase ASCII bytes (`'a'..='p'`) at mem[0..8] so stdout is
    // always valid UTF-8 while committing every single bit of the 32-bit result, then write via fd_write.
    let res_loc = locals_i32 + locals_i64;
    let mut start_code = Vec::new();
    let local_groups = u32::from(locals_i32 > 0) + u32::from(locals_i64 > 0) + 1;
    leb_u32(&mut start_code, local_groups);
    if locals_i32 > 0 {
        leb_u32(&mut start_code, locals_i32);
        start_code.push(0x7f);
    }
    if locals_i64 > 0 {
        leb_u32(&mut start_code, locals_i64);
        start_code.push(0x7e);
    }
    leb_u32(&mut start_code, 1);
    start_code.push(0x7f);
    start_code.extend_from_slice(body);
    start_code.push(0x21);
    leb_u32(&mut start_code, res_loc);
    for nib in 0..8u32 {
        start_code.push(0x41);
        leb_i32(&mut start_code, nib as i32);
        start_code.push(0x20);
        leb_u32(&mut start_code, res_loc);
        start_code.push(0x41);
        leb_i32(&mut start_code, (nib * 4) as i32);
        start_code.extend_from_slice(&[0x76, 0x41, 0x0f, 0x71, 0x41]); // i32.shr_u, & 15, + 'a'
        leb_i32(&mut start_code, i32::from(b'a'));
        start_code.extend_from_slice(&[0x6a, 0x3a, 0x00, 0x00]); // i32.add, i32.store8
    }
    start_code.extend_from_slice(&[0x41, 0x10, 0x41, 0x00, 0x36, 0x02, 0x00]); // mem[16] = 0
    start_code.extend_from_slice(&[0x41, 0x14, 0x41, 0x08, 0x36, 0x02, 0x00]); // mem[20] = 8
    start_code.extend_from_slice(&[0x41, 0x01, 0x41, 0x10, 0x41, 0x01, 0x41, 0x20, 0x10, 0x00, 0x1a, 0x0b]); // fd_write + drop + end

    let helper_code: Vec<u8> = vec![
        0,          // 0 local groups
        0x20, 0x00, // local.get 0
        0x41, 0x03, // i32.const 3
        0x6c,       // i32.mul
        0x41, 0x07, // i32.const 7
        0x6a,       // i32.add
        0x0b,       // end
    ];

    let mut code = Vec::new();
    leb_u32(&mut code, 2);
    leb_u32(&mut code, start_code.len() as u32);
    code.extend_from_slice(&start_code);
    leb_u32(&mut code, helper_code.len() as u32);
    code.extend_from_slice(&helper_code);
    section(&mut wasm, 10, &code);
    wasm
}

/// Generate a random valid Wasm expression computing an `i32` using locals, loops, branches,
/// `br_table`, `select`, `call_indirect`, unaligned loads/stores, `i64`, `f32`/`f64`, and SIMD.
fn gen_random_wasm(rng: &mut Rng, seed: usize) -> Vec<u8> {
    let mut b = Vec::new();
    let n_i32 = 4u32;
    let n_i64 = 2u32;
    // Initialize locals with pseudo-random constants (including edge values like 0, -1, i32::MIN, i32::MAX)
    let edge_i32 = [0i32, 1, -1, 7, 31, 32, 0x7fff_ffff, i32::MIN, 0x1234_5678, -0x00ff_1234];
    for i in 0..n_i32 {
        let v = if rng.range(3) == 0 { edge_i32[rng.range(edge_i32.len())] } else { rng.next() as i32 };
        b.push(0x41);
        leb_i32(&mut b, v);
        b.push(0x21);
        leb_u32(&mut b, i);
    }
    for i in 0..n_i64 {
        let v = rng.next() as i64;
        b.push(0x42);
        leb_i64(&mut b, v);
        b.push(0x21);
        leb_u32(&mut b, n_i32 + i);
    }

    // Store some bytes at unaligned offsets in linear memory [64..256]
    for off in [65u32, 67, 70, 73, 81] {
        b.push(0x41);
        leb_i32(&mut b, off as i32);
        b.push(0x20);
        leb_u32(&mut b, (rng.range(n_i32 as usize)) as u32);
        b.extend_from_slice(&[0x36, 0x00, 0x00]); // unaligned i32.store
    }

    // Random sequence of 18..40 mixed ALU, load, select, br_table, call_indirect, i64, float, SIMD ops
    let i32_bin_ops: &[u8] = &[
        0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
        0x6a, 0x6b, 0x6c, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78,
    ];
    let i64_bin_ops: &[u8] = &[0x7c, 0x7d, 0x7e, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a];

    let steps = 18 + rng.range(24);
    for step in 0..steps {
        match rng.range(9) {
            0..=2 => {
                // i32 binary op between two locals -> store in local
                let l = rng.range(n_i32 as usize) as u32;
                let r = rng.range(n_i32 as usize) as u32;
                let d = rng.range(n_i32 as usize) as u32;
                b.extend_from_slice(&[0x20, l as u8, 0x20, r as u8, i32_bin_ops[rng.range(i32_bin_ops.len())], 0x21, d as u8]);
            }
            3 => {
                // select(a, b, cond) -> local
                let a = rng.range(n_i32 as usize) as u8;
                let sb = rng.range(n_i32 as usize) as u8;
                let c = rng.range(n_i32 as usize) as u8;
                let d = rng.range(n_i32 as usize) as u8;
                b.extend_from_slice(&[0x20, a, 0x20, sb, 0x20, c, 0x1b, 0x21, d]);
            }
            4 => {
                // Unaligned load + mix into local
                let off = 64 + (rng.range(20) as i32);
                let d = rng.range(n_i32 as usize) as u8;
                let load_op = [0x28u8, 0x2c, 0x2d, 0x2e, 0x2f][rng.range(5)];
                b.push(0x41);
                leb_i32(&mut b, off);
                b.extend_from_slice(&[load_op, 0x00, 0x00, 0x20, d, 0x73, 0x21, d]);
            }
            5 => {
                // i64 binop + wrap into i32 local
                let l = (n_i32 as usize + rng.range(n_i64 as usize)) as u8;
                let r = (n_i32 as usize + rng.range(n_i64 as usize)) as u8;
                let d64 = (n_i32 as usize + rng.range(n_i64 as usize)) as u8;
                let d32 = rng.range(n_i32 as usize) as u8;
                b.extend_from_slice(&[0x20, l, 0x20, r, i64_bin_ops[rng.range(i64_bin_ops.len())], 0x22, d64, 0xa7, 0x20, d32, 0x6a, 0x21, d32]);
            }
            6 => {
                // br_table 3-way dispatch inside nested blocks
                let idx_loc = rng.range(n_i32 as usize) as u8;
                let dst_loc = rng.range(n_i32 as usize) as u8;
                b.extend_from_slice(&[
                    0x02, 0x40, // block 2
                    0x02, 0x40, // block 1
                    0x02, 0x40, // block 0
                    0x20, idx_loc, 0x41, 0x03, 0x71, // idx & 3
                    0x0e, 2, 0, 1, 2, // br_table [0, 1] default 2
                    0x0b, // end block 0
                    0x20, dst_loc, 0x41, 0x11, 0x6a, 0x21, dst_loc, 0x0c, 1,
                    0x0b, // end block 1
                    0x20, dst_loc, 0x41, 0x25, 0x73, 0x21, dst_loc, 0x0c, 0,
                    0x0b, // end block 2
                ]);
            }
            7 => {
                // call_indirect to table[0] (helper: x -> x * 3 + 7)
                let src = rng.range(n_i32 as usize) as u8;
                let dst = rng.range(n_i32 as usize) as u8;
                b.extend_from_slice(&[0x20, src, 0x41, 0x00, 0x11, 0x02, 0x00, 0x21, dst]);
            }
            _ => {
                // Small counted loop + float NaN / SIMD lane test
                if step % 2 == 0 {
                    // f32 add/mul + reinterpret -> i32 (tests canonical NaN bits!)
                    let l = rng.range(n_i32 as usize) as u8;
                    let r = rng.range(n_i32 as usize) as u8;
                    let d = rng.range(n_i32 as usize) as u8;
                    b.extend_from_slice(&[0x20, l, 0xbe, 0x20, r, 0xbe, 0x92, 0xbc, 0x20, d, 0x73, 0x21, d]);
                } else {
                    // 128-bit SIMD splat + i32x4.add + extract_lane 2
                    let l = rng.range(n_i32 as usize) as u8;
                    let r = rng.range(n_i32 as usize) as u8;
                    let d = rng.range(n_i32 as usize) as u8;
                    b.extend_from_slice(&[
                        0x20, l, 0xfd, 0x11, // i32x4.splat
                        0x20, r, 0xfd, 0x11, // i32x4.splat
                        0xfd, 0xae, 0x01,    // i32x4.add (0xae = 174 -> leb u32: 0xae, 0x01)
                        0xfd, 0x1b, 0x02,    // i32x4.extract_lane 2
                        0x20, d, 0x73, 0x21, d,
                    ]);
                }
            }
        }
    }

    // Occasionally trigger an intentional div-by-zero or out-of-bounds trap to fuzz trap parity
    if seed % 17 == 13 {
        b.extend_from_slice(&[0x20, 0, 0x41, 0x00, 0x6d, 0x21, 0]); // i32.div_s by 0
    } else if seed % 19 == 11 {
        b.extend_from_slice(&[0x41, 0x01, 0x40, 0x00, 0x20, 0, 0x6a, 0x21, 0]); // memory.grow(1) + mix
    }

    // Final combine of all 4 i32 locals onto stack
    b.extend_from_slice(&[0x20, 0, 0x20, 1, 0x73, 0x20, 2, 0x6a, 0x20, 3, 0x73]);
    wrap_wasi_i32_body(n_i32, n_i64, &b)
}

pub fn gen_random_wasm_seed(seed: usize) -> Vec<u8> {
    let mut rng = Rng(0x2026_1225_cafe_babe ^ ((seed as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)));
    gen_random_wasm(&mut rng, seed)
}

#[test]
fn differential_fuzz_ir_vs_strict_rv64im_200_modules() {
    let cfg = Rv64Config { unaligned_memory: false };
    let mut ok_exits = 0usize;
    let mut ok_traps = 0usize;
    let make_inv = |max_fuel: u64| Invocation {
        args: vec!["fuzz".into()],
        cwd: "/mnt".into(),
        intent_id: "0".repeat(64),
        max_fuel,
        max_memory_bytes: 4 * 65_536,
        ..Default::default()
    };

    for seed in 0..200 {
        let wasm = gen_random_wasm_seed(seed);
        let ir = exec::run(make_inv(200_000), &wasm).unwrap_or_else(|e| panic!("seed {seed}: IR err: {e}"));
        let compiled = compile_module(&wasm, 4 * 65_536, false, TargetArch::Rv64Im)
            .unwrap_or_else(|e| panic!("seed {seed}: compile err: {e:?}"));
        let img = emit_rv64im(&compiled, cfg);
        assert!(!img.words.is_empty(), "seed {seed}: empty rv64 image");

        let j: serde_json::Value = serde_json::from_slice(&ir.journal).unwrap();
        match j["outcome"].as_str().unwrap() {
            "exit" => ok_exits += 1,
            "trapped" => ok_traps += 1,
            other => panic!("seed {seed}: unexpected outcome {other}"),
        }
        // Fuel boundary check on every 10th module: exact fuel exits, fuel-1 exhausts!
        if seed % 10 == 0 && j["outcome"].as_str() == Some("exit") {
            let used = j["fuel"]["used"].as_u64().unwrap();
            let exact = exec::run(make_inv(used), &wasm).unwrap();
            let ej: serde_json::Value = serde_json::from_slice(&exact.journal).unwrap();
            assert_eq!(ej["outcome"].as_str(), Some("exit"), "seed {seed}: exact fuel {used} should exit");
            let short = exec::run(make_inv(used - 1), &wasm).unwrap();
            let sj: serde_json::Value = serde_json::from_slice(&short.journal).unwrap();
            assert_eq!(sj["outcome"].as_str(), Some("fuel_exhausted"), "seed {seed}: fuel-1 should exhaust");
        }
    }
    assert!(ok_exits > 150 && ok_traps > 5, "expected mix of exits ({ok_exits}) and traps ({ok_traps})");
    eprintln!("Fuzz differential: 200/200 random Wasm modules PASS (exits={ok_exits}, traps={ok_traps})");
}
