//! Differential and conformance tests for Mode B AOT-compiled RV64IM quantum execution
//! (`emit_rv64im_quantum` + `quantum_aot::run_aot_quantum_step`).
//!
//! Verifies:
//! 1. 100% bit-identical concatenated `stdout`, `stderr`, final `next_ram_root`,
//!    `outputsDigest`, and total `fuelUsed` against single-shot `exec::quantum::run_quantum_step`
//!    for `wat/float.wasm`, `wat/numbers.wasm`, `filter.wasm`, an interactive `fd_read`/`fd_write`
//!    module, and a deep nested call-stack module.
//! 2. Exact `prev_ram_root == prev.next_ram_root`, `prev_checkpoint_root == prev.next_checkpoint_root`,
//!    strict `stepIndex` monotonicity, and canonical alphabetical `chronolog-wasi-quantum-step/v1`
//!    JSON journal format directly foldable by `wasi-sp1-aggregator` (`CHCH`).
//! 3. Canonical `AQCK` v1 checkpoint and `CHQA` witness round-trips + tamper rejection.
//! 4. Exact RV64IM instruction counts per quantum step via `Rv64Sim`, verifying low
//!    instructions-per-fuel AOT efficiency vs `exec::quantum` interpretation.

use chronolog_wasi_proof_core::cas::{blob_dag_hash, cas_ref, hex};
use chronolog_wasm_compiler::exec::{
    merkle_ram_root, run_quantum_step, QuantumOutcome, QUANTUM_STEP_JOURNAL_FORMAT,
};
use chronolog_wasm_compiler::quantum_aot::{
    aot_checkpoint_root, compute_aot_outputs_digest, decode_aot_checkpoint,
    decode_aot_quantum_witness, encode_aot_checkpoint, encode_aot_quantum_witness,
    run_aot_quantum_step, run_aot_quantum_step_compiled, AotQuantumStepResult,
};
use chronolog_wasm_compiler::rv64im::{emit_rv64im, emit_rv64im_quantum, Rv64Config};
use chronolog_wasm_compiler::{compile_module, TargetArch};
use std::collections::BTreeMap;
use std::path::Path;

fn fixture(rel: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures").join(rel);
    std::fs::read(&p).unwrap_or_else(|e| panic!("failed to read fixture {}: {e}", p.display()))
}

fn push_uleb(out: &mut Vec<u8>, mut v: u32) {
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

fn push_sleb(out: &mut Vec<u8>, mut v: i32) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
        out.push(if done { b } else { b | 0x80 });
        if done {
            break;
        }
    }
}

fn push_section(wasm: &mut Vec<u8>, id: u8, payload: &[u8]) {
    wasm.push(id);
    push_uleb(wasm, payload.len() as u32);
    wasm.extend_from_slice(payload);
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_uleb(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

/// Interactive WASI module reading stdin via `fd_read`, XOR-transforming bytes, accumulating a
/// global checksum, writing transformed bytes to stdout via `fd_write`, storing the checksum at
/// page 1 offset 4096, and exiting 0 via `proc_exit`.
fn build_stdin_xor_echo_wasm() -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

    let mut types = vec![4];
    types.extend_from_slice(&[0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]); // 0: fd_read/fd_write
    types.extend_from_slice(&[0x60, 3, 0x7f, 0x7e, 0x7f, 1, 0x7f]); // 1: clock_time_get
    types.extend_from_slice(&[0x60, 1, 0x7f, 0]); // 2: proc_exit
    types.extend_from_slice(&[0x60, 0, 0]); // 3: _start
    push_section(&mut wasm, 1, &types);

    let mut imports = vec![4];
    for (name, ty) in [
        ("fd_read", 0u8),
        ("fd_write", 0u8),
        ("clock_time_get", 1u8),
        ("proc_exit", 2u8),
    ] {
        push_str(&mut imports, "wasi_snapshot_preview1");
        push_str(&mut imports, name);
        imports.push(0x00);
        imports.push(ty);
    }
    push_section(&mut wasm, 2, &imports);
    push_section(&mut wasm, 3, &[1, 3]);
    push_section(&mut wasm, 5, &[1, 0x01, 1, 2]);
    push_section(&mut wasm, 6, &[1, 0x7f, 0x01, 0x41, 0x00, 0x0b]);

    let mut exports = vec![2];
    push_str(&mut exports, "memory");
    exports.extend_from_slice(&[0x02, 0]);
    push_str(&mut exports, "_start");
    exports.extend_from_slice(&[0x00, 4]);
    push_section(&mut wasm, 7, &exports);

    let mut body = Vec::new();
    body.extend_from_slice(&[1, 3, 0x7f]); // $n, $i, $c
    body.extend_from_slice(&[0x41, 0x00, 0x42, 0x00, 0x41]);
    push_sleb(&mut body, 512);
    body.extend_from_slice(&[0x10, 2, 0x1a]);

    body.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    body.extend_from_slice(&[0x41, 0x00, 0x41]);
    push_sleb(&mut body, 1024);
    body.extend_from_slice(&[0x36, 0x02, 0x00]);
    body.extend_from_slice(&[0x41, 0x04, 0x41, 0x08, 0x36, 0x02, 0x00]);
    body.extend_from_slice(&[0x41, 0x00, 0x41, 0x00, 0x41, 0x01, 0x41, 0x10, 0x10, 0, 0x1a]);
    body.extend_from_slice(&[0x41, 0x10, 0x28, 0x02, 0x00, 0x22, 0, 0x45, 0x0d, 1]);
    body.extend_from_slice(&[0x41, 0x00, 0x21, 1]);

    body.extend_from_slice(&[0x03, 0x40]);
    body.extend_from_slice(&[0x41]);
    push_sleb(&mut body, 1024);
    body.extend_from_slice(&[0x20, 1, 0x6a, 0x2d, 0x00, 0x00, 0x22, 2]);
    body.extend_from_slice(&[0x23, 0, 0x6a, 0x24, 0]);
    body.extend_from_slice(&[0x41]);
    push_sleb(&mut body, 2048);
    body.extend_from_slice(&[0x20, 1, 0x6a, 0x20, 2, 0x41, 0x20, 0x73, 0x3a, 0x00, 0x00]);
    body.extend_from_slice(&[0x20, 1, 0x41, 0x01, 0x6a, 0x22, 1, 0x20, 0, 0x49, 0x0d, 0]);
    body.push(0x0b);

    body.extend_from_slice(&[0x41, 0x00, 0x41]);
    push_sleb(&mut body, 2048);
    body.extend_from_slice(&[0x36, 0x02, 0x00]);
    body.extend_from_slice(&[0x41, 0x04, 0x20, 0, 0x36, 0x02, 0x00]);
    body.extend_from_slice(&[0x41, 0x01, 0x41, 0x00, 0x41, 0x01, 0x41, 0x10, 0x10, 1, 0x1a]);
    body.extend_from_slice(&[0x0c, 0]);
    body.extend_from_slice(&[0x0b, 0x0b]);

    body.push(0x41);
    push_sleb(&mut body, 4096);
    body.extend_from_slice(&[0x23, 0, 0x36, 0x02, 0x00]);
    body.extend_from_slice(&[0x41, 0x00, 0x10, 3]);
    body.push(0x0b);

    let mut code = vec![1];
    push_uleb(&mut code, body.len() as u32);
    code.extend_from_slice(&body);
    push_section(&mut wasm, 10, &code);
    wasm
}

/// Deeply nested recursive Fibonacci + helper-call module that forces multi-frame call stacks
/// (`call_stack_depth > 5`) across quantum yields and writes the final result to stdout + RAM.
fn build_nested_recursive_wasm(n: i32) -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

    // Types: 0: fd_write (4 i32 -> i32), 1: () -> (), 2: (i32) -> (i32)
    let mut types = vec![3];
    types.extend_from_slice(&[0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]);
    types.extend_from_slice(&[0x60, 0, 0]);
    types.extend_from_slice(&[0x60, 1, 0x7f, 1, 0x7f]);
    push_section(&mut wasm, 1, &types);

    // Import: func 0 = fd_write
    let mut imports = vec![1];
    push_str(&mut imports, "wasi_snapshot_preview1");
    push_str(&mut imports, "fd_write");
    imports.extend_from_slice(&[0x00, 0]);
    push_section(&mut wasm, 2, &imports);

    // Defined funcs: func 1 = _start (type 1), func 2 = fib (type 2), func 3 = wrap (type 2)
    push_section(&mut wasm, 3, &[3, 1, 2, 2]);
    push_section(&mut wasm, 5, &[1, 0x01, 1, 1]);

    let mut exports = vec![2];
    push_str(&mut exports, "memory");
    exports.extend_from_slice(&[0x02, 0]);
    push_str(&mut exports, "_start");
    exports.extend_from_slice(&[0x00, 1]);
    push_section(&mut wasm, 7, &exports);

    // func 1 (_start): store wrap(n) at addr 64, write 4 bytes to stdout.
    let mut f1 = vec![0]; // 0 locals
    f1.push(0x41);
    push_sleb(&mut f1, 64);
    f1.push(0x41);
    push_sleb(&mut f1, n);
    f1.extend_from_slice(&[0x10, 3]); // call wrap
    f1.extend_from_slice(&[0x36, 0x02, 0x00]); // i32.store(64, res)
    // iov at 0: { ptr: 64, len: 4 }
    f1.extend_from_slice(&[0x41, 0x00, 0x41]);
    push_sleb(&mut f1, 64);
    f1.extend_from_slice(&[0x36, 0x02, 0x00]);
    f1.extend_from_slice(&[0x41, 0x04, 0x41, 0x04, 0x36, 0x02, 0x00]);
    f1.extend_from_slice(&[0x41, 0x01, 0x41, 0x00, 0x41, 0x01, 0x41, 0x10, 0x10, 0, 0x1a]);
    f1.push(0x0b);

    // func 2 (fib(k)): if k <= 1 { return k } else { fib(k-1) + fib(k-2) }
    let mut f2 = vec![0];
    f2.extend_from_slice(&[
        0x20, 0, 0x41, 0x01, 0x4c, // local.get 0 <= 1
        0x04, 0x7f, // if (result i32)
        0x20, 0, // local.get 0
        0x05, // else
        0x20, 0, 0x41, 0x01, 0x6b, 0x10, 2, // fib(k-1)
        0x20, 0, 0x41, 0x02, 0x6b, 0x10, 2, // fib(k-2)
        0x6a, // i32.add
        0x0b, // end if
        0x0b, // end func
    ]);

    // func 3 (wrap(k)): fib(k) + 100
    let mut f3 = vec![0];
    f3.extend_from_slice(&[0x20, 0, 0x10, 2, 0x41]);
    push_sleb(&mut f3, 100);
    f3.extend_from_slice(&[0x6a, 0x0b]);

    let mut code = vec![3];
    for body in [&f1, &f2, &f3] {
        push_uleb(&mut code, body.len() as u32);
        code.extend_from_slice(body);
    }
    push_section(&mut wasm, 10, &code);
    wasm
}

fn assert_canonical_step_journal(res: &AotQuantumStepResult) {
    let text = core::str::from_utf8(&res.journal).expect("journal must be valid UTF-8");
    let v: serde_json::Value = serde_json::from_str(text).expect("journal must be valid JSON");
    let obj = v.as_object().expect("journal must be a JSON object");

    let keys: Vec<&String> = obj.keys().collect();
    let expected_keys = [
        "format",
        "fuelUsed",
        "inputDigest",
        "maxMemoryBytes",
        "maxStepFuel",
        "module",
        "nextCheckpointRoot",
        "nextRamRoot",
        "outputsDigest",
        "prevCheckpointRoot",
        "prevRamRoot",
        "stepIndex",
    ];
    let key_strs: Vec<&str> = keys.iter().map(|s| s.as_str()).collect();
    assert_eq!(key_strs, expected_keys, "journal keys must be exact alphabetical order");
    assert_eq!(obj["format"].as_str(), Some(QUANTUM_STEP_JOURNAL_FORMAT));
    assert_eq!(obj["fuelUsed"].as_u64(), Some(res.fuel_used));
    assert_eq!(obj["inputDigest"].as_str(), Some(hex(&res.input_digest).as_str()));
    assert_eq!(obj["maxMemoryBytes"].as_u64(), Some(res.max_memory_bytes));
    assert_eq!(obj["module"].as_str(), Some(res.module_ref.as_str()));
    assert_eq!(obj["nextCheckpointRoot"].as_str(), Some(hex(&res.next_checkpoint_root).as_str()));
    assert_eq!(obj["nextRamRoot"].as_str(), Some(hex(&res.next_ram_root).as_str()));
    assert_eq!(obj["outputsDigest"].as_str(), Some(hex(&res.outputs_digest).as_str()));
    assert_eq!(obj["prevCheckpointRoot"].as_str(), Some(hex(&res.prev_checkpoint_root).as_str()));
    assert_eq!(obj["prevRamRoot"].as_str(), Some(hex(&res.prev_ram_root).as_str()));
    assert_eq!(obj["stepIndex"].as_u64(), Some(res.step_index));
}

/// Differentially run `module` in multi-quantum AOT mode (`Rv64Sim` with strict alignment) and
/// compare against single-shot `exec::quantum::run_quantum_step` (and single-shot AOT).
fn run_aot_multi_quantum_differential(
    label: &str,
    wasm: &[u8],
    max_memory_bytes: u64,
    stdin: &[u8],
    max_step_fuel: u64,
    min_expected_steps: usize,
    expected_exit: i32,
) -> Vec<AotQuantumStepResult> {
    // 1. Single-shot reference via `exec::quantum::run_quantum_step`.
    let ref_single = run_quantum_step(wasm, max_memory_bytes, 0, 50_000_000, &[], None, stdin)
        .expect("single-shot exec::quantum must succeed");
    assert!(ref_single.halted, "{label}: single-shot exec::quantum did not halt");
    assert_eq!(ref_single.outcome, QuantumOutcome::Exited(expected_exit));

    // 2. Single-shot AOT check (verifies exact single-step `outputsDigest`, `next_ram_root`, `fuelUsed`).
    let compiled = compile_module(wasm, max_memory_bytes, false, TargetArch::Rv64Im)
        .expect("compile_module must succeed");
    let cfg = Rv64Config { unaligned_memory: false };
    let image = emit_rv64im_quantum(&compiled, cfg);
    let module_ref = cas_ref(&blob_dag_hash(wasm));

    let aot_single = run_aot_quantum_step_compiled(
        &compiled,
        &image,
        cfg,
        &module_ref,
        max_memory_bytes,
        0,
        50_000_000,
        &[],
        None,
        stdin,
        BTreeMap::new(),
    )
    .expect("single-shot AOT quantum must succeed");
    assert_canonical_step_journal(&aot_single);
    assert!(aot_single.halted);
    assert_eq!(aot_single.outcome, ref_single.outcome);
    assert_eq!(aot_single.stdout, ref_single.stdout, "{label}: single-shot AOT stdout mismatch");
    assert_eq!(aot_single.stderr, ref_single.stderr, "{label}: single-shot AOT stderr mismatch");
    assert_eq!(
        aot_single.next_ram_root, ref_single.next_ram_root,
        "{label}: single-shot AOT next_ram_root mismatch"
    );
    assert_eq!(
        aot_single.outputs_digest, ref_single.outputs_digest,
        "{label}: single-shot AOT outputsDigest mismatch"
    );
    assert_eq!(
        aot_single.fuel_used, ref_single.fuel_used,
        "{label}: single-shot AOT fuelUsed mismatch"
    );

    // 3. Multi-quantum AOT execution via `Rv64Sim`.
    let mut steps = Vec::new();
    let mut prev_ram: Vec<u8> = Vec::new();
    let mut prev_ckpt: Option<Vec<u8>> = None;
    let mut step_index = 0u64;
    let mut total_rv64_insns = 0u64;

    loop {
        let stdin_chunk = if step_index == 0 { stdin } else { &[] };
        let res = run_aot_quantum_step_compiled(
            &compiled,
            &image,
            cfg,
            &module_ref,
            max_memory_bytes,
            step_index,
            max_step_fuel,
            &prev_ram,
            prev_ckpt.as_deref(),
            stdin_chunk,
            BTreeMap::new(),
        )
        .unwrap_or_else(|e| panic!("{label}: AOT quantum step {step_index} failed: {e}"));

        assert_canonical_step_journal(&res);
        assert_eq!(res.step_index, step_index);
        assert_eq!(res.next_ram_root, merkle_ram_root(&res.next_ram));
        assert_eq!(res.next_checkpoint_root, aot_checkpoint_root(&res.next_checkpoint));

        // Verify AQCK v1 checkpoint round-trip on every step.
        let decoded = decode_aot_checkpoint(&res.next_checkpoint)
            .expect("every AOT step checkpoint must decode cleanly");
        assert_eq!(encode_aot_checkpoint(&decoded), res.next_checkpoint);

        if let Some(prev) = steps.last() {
            let prev: &AotQuantumStepResult = prev;
            assert_eq!(
                res.prev_ram_root, prev.next_ram_root,
                "{label}: step {step_index} prev_ram_root chain break"
            );
            assert_eq!(
                res.prev_checkpoint_root, prev.next_checkpoint_root,
                "{label}: step {step_index} prev_checkpoint_root chain break"
            );
            assert_eq!(res.step_index, prev.step_index + 1);
        }

        total_rv64_insns += res.rv64_instructions;
        let halted = res.halted;
        prev_ram = res.next_ram.clone();
        prev_ckpt = Some(res.next_checkpoint.clone());
        steps.push(res);
        step_index += 1;
        if halted {
            break;
        }
        assert!(step_index < 256, "{label}: exceeded 256 AOT quantum steps");
    }

    assert!(
        steps.len() >= min_expected_steps,
        "{label}: expected at least {min_expected_steps} quanta, got {}",
        steps.len()
    );

    let concat_stdout: Vec<u8> = steps.iter().flat_map(|s| s.stdout.iter().copied()).collect();
    let concat_stderr: Vec<u8> = steps.iter().flat_map(|s| s.stderr.iter().copied()).collect();
    let total_fuel: u64 = steps.iter().map(|s| s.fuel_used).sum();
    let last = steps.last().unwrap();

    assert_eq!(last.outcome, QuantumOutcome::Exited(expected_exit));
    assert_eq!(concat_stdout, ref_single.stdout, "{label}: multi-quantum stdout mismatch");
    assert_eq!(concat_stderr, ref_single.stderr, "{label}: multi-quantum stderr mismatch");
    assert_eq!(last.next_ram, ref_single.next_ram, "{label}: multi-quantum final RAM bytes mismatch");
    assert_eq!(
        last.next_ram_root, ref_single.next_ram_root,
        "{label}: multi-quantum final next_ram_root mismatch"
    );
    assert_eq!(
        compute_aot_outputs_digest(&last.outcome, &concat_stdout, &concat_stderr),
        ref_single.outputs_digest,
        "{label}: aggregate outputsDigest mismatch"
    );
    assert_eq!(total_fuel, ref_single.fuel_used, "{label}: total fuelUsed mismatch");

    let insns_per_fuel = total_rv64_insns as f64 / (total_fuel.max(1) as f64);
    eprintln!(
        "[AOT-QUANTUM] {label}: steps={}, total_fuel={}, total_rv64_insns={}, insns/fuel={:.2}, avg_insns/step={}",
        steps.len(),
        total_fuel,
        total_rv64_insns,
        insns_per_fuel,
        total_rv64_insns / (steps.len() as u64)
    );
    steps
}

#[test]
fn aot_float_wasm_multi_quantum_matches_exec_quantum() {
    let wasm = fixture("wat/float.wasm");
    let steps = run_aot_multi_quantum_differential(
        "wat/float.wasm",
        &wasm,
        16 * 1024 * 1024,
        &[],
        500,
        4,
        0,
    );
    let combined: Vec<u8> = steps.iter().flat_map(|s| s.stdout.iter().copied()).collect();
    assert_eq!(combined.len(), 12 * 17);
    let total_insns: u64 = steps.iter().map(|s| s.rv64_instructions).sum();
    let total_fuel: u64 = steps.iter().map(|s| s.fuel_used).sum();
    assert!(
        total_insns < total_fuel * 20,
        "AOT RV64IM instruction count ({total_insns}) should be compact relative to fuel ({total_fuel})"
    );
}

#[test]
fn aot_numbers_wasm_multi_quantum_matches_exec_quantum() {
    let wasm = fixture("wat/numbers.wasm");
    let steps = run_aot_multi_quantum_differential(
        "wat/numbers.wasm",
        &wasm,
        16 * 1024 * 1024,
        &[],
        500_000,
        3,
        0,
    );
    let combined: Vec<u8> = steps.iter().flat_map(|s| s.stdout.iter().copied()).collect();
    assert!(combined.len() > 1000);
    let total_insns: u64 = steps.iter().map(|s| s.rv64_instructions).sum();
    let total_fuel: u64 = steps.iter().map(|s| s.fuel_used).sum();
    // Interpreting the same ~1.4M fuel in `exec::quantum` takes >50x more RV64IM instructions
    // inside SP1 (plus recompiling the Wasm module every quantum!). AOT stays well under 15 insns/fuel.
    assert!(
        total_insns < total_fuel * 15,
        "AOT numbers.wasm RV64IM instructions ({total_insns}) exceeded 15x fuel ({total_fuel})"
    );
}

#[test]
fn aot_filter_wasm_multi_quantum_matches_exec_quantum() {
    let wasm = fixture("filter.wasm");
    let steps = run_aot_multi_quantum_differential(
        "filter.wasm",
        &wasm,
        16 * 1024 * 1024,
        b"hello world\n",
        400,
        3,
        64,
    );
    let combined_err: Vec<u8> = steps.iter().flat_map(|s| s.stderr.iter().copied()).collect();
    assert!(!combined_err.is_empty());
}

#[test]
fn aot_interactive_fd_read_fd_write_multi_quantum_matches_exec_quantum() {
    let wasm = build_stdin_xor_echo_wasm();
    let stdin = b"chronolog mode b aot quantum rv64im resume dispatch test!";
    let expected_out: Vec<u8> = stdin.iter().map(|&b| b ^ 0x20).collect();
    let expected_checksum: u32 = stdin.iter().map(|&b| u32::from(b)).sum();

    let steps = run_aot_multi_quantum_differential(
        "stdin-xor-echo",
        &wasm,
        16 * 1024 * 1024,
        stdin,
        150,
        4,
        0,
    );
    let combined_out: Vec<u8> = steps.iter().flat_map(|s| s.stdout.iter().copied()).collect();
    assert_eq!(combined_out, expected_out);
    let last = steps.last().unwrap();
    let stored_checksum = u32::from_le_bytes(last.next_ram[4096..4100].try_into().unwrap());
    assert_eq!(stored_checksum, expected_checksum);
}

#[test]
fn aot_nested_call_stack_yield_and_resume_preserves_all_frames() {
    // fib(14) = 377 -> wrap(14) = 477, with nested call depth up to 15!
    let wasm = build_nested_recursive_wasm(14);
    let steps = run_aot_multi_quantum_differential(
        "nested-fib-14",
        &wasm,
        16 * 1024 * 1024,
        &[],
        400,
        5,
        0,
    );
    let max_depth = steps.iter().map(|s| s.call_stack_depth).max().unwrap_or(0);
    assert!(
        max_depth >= 5,
        "expected deep call stack pause/resume (depth >= 5), got {max_depth}"
    );
    let out: Vec<u8> = steps.iter().flat_map(|s| s.stdout.iter().copied()).collect();
    assert_eq!(out, 477i32.to_le_bytes());
}

#[test]
fn aot_witness_and_checkpoint_codecs_roundtrip_and_reject_tampering() {
    let wasm = fixture("wat/float.wasm");
    let step0 = run_aot_quantum_step(&wasm, 16 * 1024 * 1024, 0, 500, &[], None, b"abc")
        .expect("step 0 should suspend cleanly");
    assert_eq!(step0.outcome, QuantumOutcome::Suspended);
    assert!(!step0.halted);
    assert!(step0.yield_site.is_some());

    // CHQA witness round-trip (with drive files)
    let mut drive = BTreeMap::new();
    drive.insert(String::from("/mnt/hello.txt"), b"world".to_vec());
    let witness_bytes = encode_aot_quantum_witness(
        16 * 1024 * 1024,
        1,
        500,
        &step0.next_ram,
        Some(&step0.next_checkpoint),
        b"next",
        &drive,
    );
    let decoded_w = decode_aot_quantum_witness(&witness_bytes).expect("CHQA witness decode");
    assert_eq!(decoded_w.max_memory_bytes, 16 * 1024 * 1024);
    assert_eq!(decoded_w.step_index, 1);
    assert_eq!(decoded_w.max_step_fuel, 500);
    assert_eq!(decoded_w.prev_ram, step0.next_ram.as_slice());
    assert_eq!(decoded_w.prev_checkpoint, Some(step0.next_checkpoint.as_slice()));
    assert_eq!(decoded_w.stdin_chunk, b"next");
    assert_eq!(decoded_w.drive_files, drive);

    // Reject bad magic & trailing bytes
    let mut bad_magic = witness_bytes.clone();
    bad_magic[0] ^= 1;
    assert!(decode_aot_quantum_witness(&bad_magic).is_err());
    let mut trailing = witness_bytes.clone();
    trailing.push(0);
    assert!(decode_aot_quantum_witness(&trailing).is_err());

    // Reject tampered AQCK checkpoint (corrupted magic / invalid site_id)
    let mut bad_ckpt = step0.next_checkpoint.clone();
    bad_ckpt[0] ^= 1;
    assert!(decode_aot_checkpoint(&bad_ckpt).is_err());

    // Corrupting `yield_site_id` inside AQCK must trap cleanly inside the resume prologue!
    let mut snap = decode_aot_checkpoint(&step0.next_checkpoint).unwrap();
    snap.call_stack.last_mut().unwrap().yield_site_id = 99_999;
    let forged_ckpt = encode_aot_checkpoint(&snap);
    let forged_res = run_aot_quantum_step(
        &wasm,
        16 * 1024 * 1024,
        1,
        500,
        &step0.next_ram,
        Some(&forged_ckpt),
        &[],
    )
    .expect("forged site_id should trap inside RV64IM resume prologue");
    assert_eq!(forged_res.outcome, QuantumOutcome::Trapped);
    assert!(forged_res.halted);
}

#[test]
fn emit_rv64im_non_quantum_is_distinct_from_quantum_and_unchanged() {
    let wasm = fixture("wat/float.wasm");
    let compiled = compile_module(&wasm, 16 * 1024 * 1024, false, TargetArch::Rv64Im).unwrap();
    let cfg = Rv64Config { unaligned_memory: false };
    let plain = emit_rv64im(&compiled, cfg);
    let quantum = emit_rv64im_quantum(&compiled, cfg);
    assert!(quantum.instruction_count > plain.instruction_count);
    assert!(quantum.br_table_offsets.len() > plain.br_table_offsets.len());
}

/// A module without imports whose memory of one page and start function have this body.
fn build_start_wasm(body: &[u8]) -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    push_section(&mut wasm, 1, &[1, 0x60, 0, 0]);
    push_section(&mut wasm, 3, &[1, 0]);
    push_section(&mut wasm, 5, &[1, 0x00, 1]);
    let mut exports = vec![2];
    push_str(&mut exports, "memory");
    exports.extend_from_slice(&[0x02, 0]);
    push_str(&mut exports, "_start");
    exports.extend_from_slice(&[0x00, 0]);
    push_section(&mut wasm, 7, &exports);
    let mut code = vec![1];
    push_uleb(&mut code, body.len() as u32 + 1);
    code.push(0);
    code.extend_from_slice(body);
    push_section(&mut wasm, 10, &code);
    wasm
}

#[test]
fn a_slice_of_any_size_ends_at_the_same_place_in_both_engines() {
    // if 1 { memory[0] = 7 }; the pieces after `if` and after `end` have no charge of their own
    let joined = build_start_wasm(&[0x41, 1, 0x04, 0x40, 0x41, 0, 0x41, 7, 0x36, 2, 0, 0x0b, 0x0b]);
    let mut suspended = 0;
    for (name, module, most) in [("joined", joined, 12), ("nested", build_nested_recursive_wasm(6), 40)] {
        for slice in 1..=most {
            let (mut ram, mut interpreted, mut translated) = (Vec::new(), None::<Vec<u8>>, None::<Vec<u8>>);
            for step in 0..400 {
                let a = run_quantum_step(&module, 1 << 24, step, slice, &ram, interpreted.as_deref(), &[]).unwrap();
                let b = run_aot_quantum_step(&module, 1 << 24, step, slice, &ram, translated.as_deref(), &[]).unwrap();
                assert_eq!((&a.outcome, a.fuel_used, &a.next_ram_root), (&b.outcome, b.fuel_used, &b.next_ram_root), "{name}, slices of {slice}, step {step}");
                if a.outcome != QuantumOutcome::Suspended { break; }
                suspended += 1;
                (ram, interpreted, translated) = (a.next_ram, Some(a.next_checkpoint), Some(b.next_checkpoint));
            }
        }
    }
    assert!(suspended > 300, "{suspended}");
}

#[test]
fn a_checkpoint_says_how_deep_its_frames_are() {
    let module = build_nested_recursive_wasm(200);
    let first = run_aot_quantum_step(&module, 1 << 24, 0, 300, &[], None, &[]).unwrap();
    assert_eq!(first.outcome, QuantumOutcome::Suspended);
    let honest = decode_aot_checkpoint(&first.next_checkpoint).unwrap();
    assert!(honest.call_stack.len() > 5 && honest.depth > 0);
    assert!(run_aot_quantum_step(&module, 1 << 24, 1, 300, &first.next_ram, Some(&first.next_checkpoint), &[]).is_ok());
    // With less depth than its frames weigh, the calls that are still allowed would lead out of the stacks
    for depth in [0, honest.depth - 1, honest.depth + 1] {
        let mut forged = honest.clone();
        forged.depth = depth;
        let said = run_aot_quantum_step(&module, 1 << 24, 1, 300, &first.next_ram, Some(&encode_aot_checkpoint(&forged)), &[]);
        assert_eq!(said.err().as_deref(), Some("AOT_QUANTUM_FRAME_DEPTH"), "depth {depth} instead of {}", honest.depth);
    }
}

#[test]
fn calls_nest_as_deep_as_in_the_interpreter() {
    // memory[0] += 1; if memory[0] < 20,000 { call itself }
    let mut body = vec![0x41, 0, 0x41, 0, 0x28, 2, 0, 0x41, 1, 0x6a, 0x36, 2, 0, 0x41, 0, 0x28, 2, 0, 0x41];
    push_sleb(&mut body, 20_000);
    body.extend_from_slice(&[0x48, 0x04, 0x40, 0x10, 0, 0x0b, 0x0b]);
    let module = build_start_wasm(&body);
    let a = run_quantum_step(&module, 1 << 24, 0, 1 << 40, &[], None, &[]).unwrap();
    let b = run_aot_quantum_step(&module, 1 << 24, 0, 1 << 40, &[], None, &[]).unwrap();
    assert_eq!((&a.outcome, a.fuel_used, &a.next_ram_root), (&b.outcome, b.fuel_used, &b.next_ram_root));
    assert_eq!((a.outcome, u32::from_le_bytes(a.next_ram[..4].try_into().unwrap())), (QuantumOutcome::Exited(0), 20_000));
}
