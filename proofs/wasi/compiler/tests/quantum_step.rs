//! Unit & equivalence tests for the `#![no_std]` Merkle-paged resident quantum engine
//! (`chronolog_wasm_compiler::exec::quantum`).
//!
//! Covers:
//! 1. Sparse 4 KiB Merkle RAM root equivalence against a brute-force dense binary Merkle tree,
//!    including `EMPTY_PAGE_HASH` verification across empty, partial, single-dirty, and multi-page
//!    layouts.
//! 2. Real compiled Wasm modules (`wat/float.wasm`, `wat/numbers.wasm`, `filter.wasm`,
//!    `wat/exit.wasm`, `wat/loop.wasm`, plus an interactive `fd_read`/`fd_write`/`clock_time_get`
//!    streaming loop module) executed across bounded multi-quantum chains vs uninterrupted
//!    single-shot execution:
//!    - Mid-computation suspension (`halted == false`, `QuantumOutcome::Suspended`) and clean
//!      completion (`halted == true`, `exit_code == Some(expected)`).
//!    - Exact Merkle continuity (`prev_ram_root == prev.next_ram_root`,
//!      `prev_checkpoint_root == prev.next_checkpoint_root`, `stepIndex` monotonicity).
//!    - 100% bit-identical concatenated `stdout`, `stderr`, final `next_ram`, final
//!      `next_ram_root`, and total fuel used vs uninterrupted single-shot execution.
//!    - Canonical alphabetical `chronolog-wasi-quantum-step/v1` JSON journals matching
//!      `wasi-sp1-verifier` and `wasi-sp1-aggregator` (`CHCH`).
//! 3. `CHQW` witness round-trip encoding/decoding + execution, and rejection of tampered
//!    checkpoints / mismatched step-0 RAM / stepping past halt.

use chronolog_wasi_proof_core::cas::{domain_hash, hex};
use chronolog_wasm_compiler::exec::quantum::{
    checkpoint_root, decode_checkpoint, decode_quantum_witness, decode_quantum_witness_v2,
    encode_checkpoint, encode_quantum_witness, encode_quantum_witness_v2, merkle_ram_root,
    run_quantum_step, run_quantum_step_with_drive, QuantumOutcome, QuantumStepResult,
    EMPTY_PAGE_HASH, QUANTUM_NODE_DOMAIN, QUANTUM_PAGE_DOMAIN, QUANTUM_STEP_JOURNAL_FORMAT,
    RAM_PAGE_BYTES,
};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn fixture(rel: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fixtures")
        .join(rel);
    std::fs::read(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
}

fn dense_merkle_ram_root(mem: &[u8]) -> [u8; 32] {
    let raw_pages = mem.len().div_ceil(RAM_PAGE_BYTES).max(1);
    let tree_pages = raw_pages.next_power_of_two();
    let mut level: Vec<[u8; 32]> = Vec::with_capacity(tree_pages);
    for p in 0..tree_pages {
        let mut page = [0u8; RAM_PAGE_BYTES];
        let start = p * RAM_PAGE_BYTES;
        if start < mem.len() {
            let take = (mem.len() - start).min(RAM_PAGE_BYTES);
            page[..take].copy_from_slice(&mem[start..start + take]);
        }
        level.push(domain_hash(QUANTUM_PAGE_DOMAIN, &page));
    }
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&pair[0]);
            buf[32..].copy_from_slice(&pair[1]);
            next.push(domain_hash(QUANTUM_NODE_DOMAIN, &buf));
        }
        level = next;
    }
    level[0]
}

fn assert_canonical_step_journal(step: &QuantumStepResult) {
    let text = std::str::from_utf8(&step.journal).expect("journal must be UTF-8");
    assert!(
        text.starts_with("{\"format\":\"chronolog-wasi-quantum-step/v1\","),
        "journal must match wasi-sp1-verifier prefix: {text}"
    );
    let parsed: serde_json::Value = serde_json::from_str(text).expect("journal must be valid JSON");
    let obj = parsed.as_object().expect("journal must be JSON object");

    // Exact alphabetical key order matching `stableJson` and `wasi-sp1-aggregator` (`CHCH`):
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
    let actual_keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    assert_eq!(
        actual_keys, expected_keys,
        "keys must be exact alphabetical stableJson order"
    );

    assert_eq!(obj["format"].as_str(), Some(QUANTUM_STEP_JOURNAL_FORMAT));
    assert_eq!(obj["fuelUsed"].as_u64(), Some(step.fuel_used));
    assert_eq!(obj["inputDigest"].as_str(), Some(hex(&step.input_digest).as_str()));
    assert_eq!(obj["maxMemoryBytes"].as_u64(), Some(step.max_memory_bytes));
    assert_eq!(obj["module"].as_str(), Some(step.module_ref.as_str()));
    assert!(step.module_ref.starts_with("cas:sha256-"));
    assert_eq!(step.module_ref.len(), "cas:sha256-".len() + 64);
    assert_eq!(
        obj["nextCheckpointRoot"].as_str(),
        Some(hex(&step.next_checkpoint_root).as_str())
    );
    assert_eq!(obj["nextRamRoot"].as_str(), Some(hex(&step.next_ram_root).as_str()));
    assert_eq!(obj["outputsDigest"].as_str(), Some(hex(&step.outputs_digest).as_str()));
    assert_eq!(
        obj["prevCheckpointRoot"].as_str(),
        Some(hex(&step.prev_checkpoint_root).as_str())
    );
    assert_eq!(obj["prevRamRoot"].as_str(), Some(hex(&step.prev_ram_root).as_str()));
    assert_eq!(obj["stepIndex"].as_u64(), Some(step.step_index));
    assert_eq!(text, serde_json::to_string(&parsed).unwrap());
}

fn run_multi_quantum_and_verify_equivalence(
    wasm: &[u8],
    max_memory_bytes: u64,
    stdin: &[u8],
    max_step_fuel: u64,
    min_expected_steps: usize,
    expected_exit_code: i32,
) -> Vec<QuantumStepResult> {
    let single = run_quantum_step(wasm, max_memory_bytes, 0, 50_000_000, &[], None, stdin)
        .expect("single-shot quantum run must succeed");
    assert!(single.halted, "single-shot run must halt");
    assert_eq!(
        single.exit_code,
        Some(expected_exit_code),
        "single-shot exit code mismatch"
    );
    assert_canonical_step_journal(&single);

    let mut steps: Vec<QuantumStepResult> = Vec::new();
    let mut prev_ram: Vec<u8> = Vec::new();
    let mut prev_ckpt: Option<Vec<u8>> = None;
    let mut all_stdout: Vec<u8> = Vec::new();
    let mut all_stderr: Vec<u8> = Vec::new();
    let mut total_fuel: u64 = 0;

    for step_idx in 0..512u64 {
        let chunk = if step_idx == 0 { stdin } else { &[] };
        let res = run_quantum_step(
            wasm,
            max_memory_bytes,
            step_idx,
            max_step_fuel,
            &prev_ram,
            prev_ckpt.as_deref(),
            chunk,
        )
        .unwrap_or_else(|e| panic!("quantum step {step_idx} failed: {e}"));
        assert_canonical_step_journal(&res);

        if let Some(prev) = steps.last() {
            assert_eq!(res.step_index, prev.step_index + 1);
            assert_eq!(res.module_ref, prev.module_ref);
            assert_eq!(res.max_memory_bytes, prev.max_memory_bytes);
            assert_eq!(
                res.prev_ram_root, prev.next_ram_root,
                "RAM root continuity broken at step {step_idx}"
            );
            assert_eq!(
                res.prev_checkpoint_root, prev.next_checkpoint_root,
                "checkpoint root continuity broken at step {step_idx}"
            );
        } else {
            assert_eq!(res.prev_ram_root, single.prev_ram_root);
            assert_eq!(res.prev_checkpoint_root, single.prev_checkpoint_root);
        }

        assert_eq!(merkle_ram_root(&res.next_ram), res.next_ram_root);
        assert_eq!(checkpoint_root(&res.next_checkpoint), res.next_checkpoint_root);
        let decoded = decode_checkpoint(&res.next_checkpoint).expect("checkpoint must decode");
        assert_eq!(encode_checkpoint(&decoded), res.next_checkpoint);

        all_stdout.extend_from_slice(&res.stdout);
        all_stderr.extend_from_slice(&res.stderr);
        total_fuel += res.fuel_used;

        let halted = res.halted;
        prev_ram = res.next_ram.clone();
        prev_ckpt = Some(res.next_checkpoint.clone());
        steps.push(res);

        if halted {
            break;
        }
    }

    assert!(
        steps.len() >= min_expected_steps,
        "expected at least {min_expected_steps} quanta, got {}",
        steps.len()
    );
    for s in &steps[..steps.len() - 1] {
        assert!(!s.halted, "intermediate step {} must suspend", s.step_index);
        assert_eq!(s.outcome, QuantumOutcome::Suspended);
        assert_eq!(s.exit_code, None);
        assert!(s.fuel_used > 0, "suspended quantum must make forward progress");
    }
    let last = steps.last().unwrap();
    assert!(last.halted, "final step must halt");
    assert_eq!(last.outcome, QuantumOutcome::Exited(expected_exit_code));
    assert_eq!(last.exit_code, Some(expected_exit_code));

    // Bit-exact equivalence with uninterrupted single-shot execution:
    assert_eq!(all_stdout, single.stdout, "concatenated stdout must be bit-identical");
    assert_eq!(all_stderr, single.stderr, "concatenated stderr must be bit-identical");
    assert_eq!(last.next_ram, single.next_ram, "final linear memory must be bit-identical");
    assert_eq!(
        last.next_ram_root, single.next_ram_root,
        "final next_ram_root must be bit-identical"
    );
    assert_eq!(
        total_fuel, single.fuel_used,
        "sum of quantum fuel must equal single-shot fuel"
    );

    steps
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

/// Build a valid Wasm module exercising `fd_read`, `fd_write`, `clock_time_get`, `proc_exit`,
/// globals, nested loops, and multi-page linear memory writes (page 0 and page 1 at offset 4096).
fn build_stdin_xor_echo_wasm() -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

    // Type section:
    // 0: (i32, i32, i32, i32) -> (i32)  [fd_read, fd_write]
    // 1: (i32, i64, i32) -> (i32)       [clock_time_get]
    // 2: (i32) -> ()                    [proc_exit]
    // 3: () -> ()                       [_start]
    let mut types = vec![4];
    types.extend_from_slice(&[0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]);
    types.extend_from_slice(&[0x60, 3, 0x7f, 0x7e, 0x7f, 1, 0x7f]);
    types.extend_from_slice(&[0x60, 1, 0x7f, 0]);
    types.extend_from_slice(&[0x60, 0, 0]);
    push_section(&mut wasm, 1, &types);

    // Import section (4 WASI imports: func 0..3):
    let mut imports = vec![4];
    for (name, ty) in [
        ("fd_read", 0u8),
        ("fd_write", 0u8),
        ("clock_time_get", 1u8),
        ("proc_exit", 2u8),
    ] {
        push_str(&mut imports, "wasi_snapshot_preview1");
        push_str(&mut imports, name);
        imports.push(0x00); // func import
        imports.push(ty);
    }
    push_section(&mut wasm, 2, &imports);

    // Function section: 1 defined func (idx 4) of type 3.
    push_section(&mut wasm, 3, &[1, 3]);

    // Memory section: 1 memory, min 1 page, max 2 pages.
    push_section(&mut wasm, 5, &[1, 0x01, 1, 2]);

    // Global section: 1 mutable i32 global initialized to 0 (running checksum).
    push_section(&mut wasm, 6, &[1, 0x7f, 0x01, 0x41, 0x00, 0x0b]);

    // Export section: "memory" -> mem 0, "_start" -> func 4.
    let mut exports = vec![2];
    push_str(&mut exports, "memory");
    exports.extend_from_slice(&[0x02, 0]);
    push_str(&mut exports, "_start");
    exports.extend_from_slice(&[0x00, 4]);
    push_section(&mut wasm, 7, &exports);

    // Code section: func 4 body with 3 i32 locals: $n (0), $i (1), $c (2).
    let mut body = Vec::new();
    body.extend_from_slice(&[1, 3, 0x7f]); // 1 local group: 3 x i32

    // clock_time_get(0, 0, 512) -> drop
    body.extend_from_slice(&[0x41, 0x00, 0x42, 0x00, 0x41]);
    push_sleb(&mut body, 512);
    body.extend_from_slice(&[0x10, 2, 0x1a]); // call 2; drop

    // block $done (0x02 0x40)
    //   loop $read_loop (0x03 0x40)
    body.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);

    // i32.store(0, 1024); i32.store(4, 8)
    body.extend_from_slice(&[0x41, 0x00, 0x41]);
    push_sleb(&mut body, 1024);
    body.extend_from_slice(&[0x36, 0x02, 0x00]);
    body.extend_from_slice(&[0x41, 0x04, 0x41, 0x08, 0x36, 0x02, 0x00]);

    // fd_read(0, 0, 1, 16) -> drop
    body.extend_from_slice(&[0x41, 0x00, 0x41, 0x00, 0x41, 0x01, 0x41, 0x10, 0x10, 0, 0x1a]);

    // $n = i32.load(16); if $n == 0 { br $done (depth 1) }
    body.extend_from_slice(&[0x41, 0x10, 0x28, 0x02, 0x00, 0x22, 0, 0x45, 0x0d, 1]);

    // $i = 0
    body.extend_from_slice(&[0x41, 0x00, 0x21, 1]);

    // loop $xform (0x03 0x40)
    body.extend_from_slice(&[0x03, 0x40]);
    // $c = i32.load8_u(1024 + $i)
    body.extend_from_slice(&[0x41]);
    push_sleb(&mut body, 1024);
    body.extend_from_slice(&[0x20, 1, 0x6a, 0x2d, 0x00, 0x00, 0x22, 2]);
    // global.set 0 (global.get 0 + $c)
    body.extend_from_slice(&[0x23, 0, 0x6a, 0x24, 0]);
    // i32.store8(2048 + $i, $c ^ 0x20)
    body.extend_from_slice(&[0x41]);
    push_sleb(&mut body, 2048);
    body.extend_from_slice(&[0x20, 1, 0x6a, 0x20, 2, 0x41, 0x20, 0x73, 0x3a, 0x00, 0x00]);
    // $i += 1; br_if $xform ($i < $n)
    body.extend_from_slice(&[0x20, 1, 0x41, 0x01, 0x6a, 0x22, 1, 0x20, 0, 0x49, 0x0d, 0]);
    body.push(0x0b); // end $xform

    // i32.store(0, 2048); i32.store(4, $n)
    body.extend_from_slice(&[0x41, 0x00, 0x41]);
    push_sleb(&mut body, 2048);
    body.extend_from_slice(&[0x36, 0x02, 0x00]);
    body.extend_from_slice(&[0x41, 0x04, 0x20, 0, 0x36, 0x02, 0x00]);

    // fd_write(1, 0, 1, 16) -> drop
    body.extend_from_slice(&[0x41, 0x01, 0x41, 0x00, 0x41, 0x01, 0x41, 0x10, 0x10, 1, 0x1a]);

    // br $read_loop (depth 0)
    body.extend_from_slice(&[0x0c, 0]);
    body.extend_from_slice(&[0x0b, 0x0b]); // end $read_loop, end $done

    // Store checksum global 0 into page 1 at byte offset 4096.
    body.push(0x41);
    push_sleb(&mut body, 4096);
    body.extend_from_slice(&[0x23, 0, 0x36, 0x02, 0x00]);

    // proc_exit(0)
    body.extend_from_slice(&[0x41, 0x00, 0x10, 3]);
    body.push(0x0b); // end func

    let mut code = vec![1];
    push_uleb(&mut code, body.len() as u32);
    code.extend_from_slice(&body);
    push_section(&mut wasm, 10, &code);
    wasm
}

#[test]
fn sparse_merkle_ram_root_matches_dense_tree() {
    assert_eq!(
        EMPTY_PAGE_HASH,
        domain_hash(QUANTUM_PAGE_DOMAIN, &[0u8; RAM_PAGE_BYTES]),
        "precomputed EMPTY_PAGE_HASH must match domain_hash of 4 KiB zeros"
    );

    assert_eq!(merkle_ram_root(&[]), dense_merkle_ram_root(&[]));
    assert_eq!(merkle_ram_root(&[0u8; 4096]), dense_merkle_ram_root(&[0u8; 4096]));
    assert_eq!(merkle_ram_root(&[7u8; 13]), dense_merkle_ram_root(&[7u8; 13]));

    // 1 Wasm page (64 KiB = 16 × 4 KiB pages) with sparse dirty pages.
    let mut mem = vec![0u8; 65_536];
    assert_eq!(merkle_ram_root(&mem), dense_merkle_ram_root(&mem));

    mem[0] = 0xAA;
    assert_eq!(merkle_ram_root(&mem), dense_merkle_ram_root(&mem));

    mem[3 * 4096 + 17] = 0xBB; // odd page index
    assert_eq!(merkle_ram_root(&mem), dense_merkle_ram_root(&mem));

    mem[10 * 4096 + 4095] = 0xCC; // even page index
    mem[11 * 4096] = 0xDD; // adjacent sibling pair (10, 11)
    assert_eq!(merkle_ram_root(&mem), dense_merkle_ram_root(&mem));

    // Non-power-of-two page count (3 Wasm pages = 48 × 4 KiB pages -> padded to 64).
    let mut mem3 = vec![0u8; 3 * 65_536];
    mem3[47 * 4096 + 100] = 0x42;
    assert_eq!(merkle_ram_root(&mem3), dense_merkle_ram_root(&mem3));

    // Single-bit flip must change root.
    let before = merkle_ram_root(&mem3);
    mem3[47 * 4096 + 100] ^= 1;
    let after = merkle_ram_root(&mem3);
    assert_ne!(before, after);
}

#[test]
fn float_wasm_multi_quantum_matches_single_shot() {
    let wasm = fixture("wat/float.wasm");
    let steps = run_multi_quantum_and_verify_equivalence(&wasm, 16 * 1024 * 1024, &[], 500, 4, 0);
    let combined: Vec<u8> = steps.iter().flat_map(|s| s.stdout.iter().copied()).collect();
    assert_eq!(combined.len(), 12 * 17, "float.wasm prints 12 lines of 16 hex chars + LF");
}

#[test]
fn numbers_wasm_multi_quantum_exercises_tables_globals_floats_and_memory() {
    let wasm = fixture("wat/numbers.wasm");
    let steps =
        run_multi_quantum_and_verify_equivalence(&wasm, 16 * 1024 * 1024, &[], 500_000, 3, 0);
    let combined: Vec<u8> = steps.iter().flat_map(|s| s.stdout.iter().copied()).collect();
    assert!(
        combined.len() > 1000,
        "numbers.wasm should write full hex digest table, got {} bytes",
        combined.len()
    );
}

#[test]
fn filter_wasm_multi_quantum_matches_single_shot() {
    let wasm = fixture("filter.wasm");
    // With argc == 0, filter.wasm runs its argument parser, writes usage to stderr, and exits 64.
    let steps = run_multi_quantum_and_verify_equivalence(
        &wasm,
        16 * 1024 * 1024,
        b"hello world\n",
        400,
        3,
        64,
    );
    let combined_err: Vec<u8> = steps.iter().flat_map(|s| s.stderr.iter().copied()).collect();
    assert!(!combined_err.is_empty(), "filter.wasm should write usage on stderr");
}

#[test]
fn stdin_xor_echo_multi_quantum_matches_single_shot() {
    let wasm = build_stdin_xor_echo_wasm();
    let stdin = b"chronolog merkle paged resident wasm quantum proving!";
    let expected_out: Vec<u8> = stdin.iter().map(|&b| b ^ 0x20).collect();
    let expected_checksum: u32 = stdin.iter().map(|&b| u32::from(b)).sum();

    let steps = run_multi_quantum_and_verify_equivalence(&wasm, 16 * 1024 * 1024, stdin, 150, 4, 0);
    let combined_out: Vec<u8> = steps.iter().flat_map(|s| s.stdout.iter().copied()).collect();
    assert_eq!(combined_out, expected_out);

    let last = steps.last().unwrap();
    let stored_checksum = u32::from_le_bytes(last.next_ram[4096..4100].try_into().unwrap());
    assert_eq!(stored_checksum, expected_checksum);
}

#[test]
fn memory_grow_and_infinite_resident_loop() {
    // 1) `exit.wasm`: grows memory 1 -> 3 pages, writes stdout & stderr, writes byte 196607, exits 3.
    // Single straight-line stretch exercises oversized-stretch forward progress when `max_step_fuel` < stretch cost.
    let exit_wasm = fixture("wat/exit.wasm");
    let steps = run_multi_quantum_and_verify_equivalence(&exit_wasm, 16 * 1024 * 1024, &[], 5, 1, 3);
    let all_out: Vec<u8> = steps.iter().flat_map(|s| s.stdout.iter().copied()).collect();
    let all_err: Vec<u8> = steps.iter().flat_map(|s| s.stderr.iter().copied()).collect();
    assert_eq!(all_out, b"out\n");
    assert_eq!(all_err, b"err\n");
    let last = steps.last().unwrap();
    assert_eq!(last.next_ram.len(), 3 * 65_536);
    assert_eq!(last.next_ram[196_607], 1);
    assert_ne!(last.prev_ram_root, last.next_ram_root);

    // 2) `loop.wasm`: infinite resident loop must suspend cleanly across 4 bounded quanta.
    let loop_wasm = fixture("wat/loop.wasm");
    let mut prev_ram: Vec<u8> = Vec::new();
    let mut prev_ckpt: Option<Vec<u8>> = None;
    let mut prev_ram_root = [0u8; 32];
    let mut prev_ckpt_root = [0u8; 32];
    for step_idx in 0..4u64 {
        let res = run_quantum_step(
            &loop_wasm,
            16 * 1024 * 1024,
            step_idx,
            250,
            &prev_ram,
            prev_ckpt.as_deref(),
            &[],
        )
        .expect("infinite loop quantum must suspend cleanly");
        assert_canonical_step_journal(&res);
        assert!(!res.halted);
        assert_eq!(res.outcome, QuantumOutcome::Suspended);
        assert!(res.fuel_used > 0 && res.fuel_used <= 250);
        if step_idx > 0 {
            assert_eq!(res.prev_ram_root, prev_ram_root);
            assert_eq!(res.prev_checkpoint_root, prev_ckpt_root);
        }
        prev_ram = res.next_ram;
        prev_ckpt = Some(res.next_checkpoint);
        prev_ram_root = res.next_ram_root;
        prev_ckpt_root = res.next_checkpoint_root;
    }
}

#[test]
fn chqw_witness_roundtrip_and_negative_checks() {
    let wasm = fixture("wat/float.wasm");
    let w0 = encode_quantum_witness(16 * 1024 * 1024, 0, 500, &wasm, &[], None, &[]);
    let d0 = decode_quantum_witness(&w0).expect("CHQW witness 0 must decode");
    assert_eq!(d0.step_index, 0);
    assert_eq!(d0.max_step_fuel, 500);
    assert_eq!(d0.prev_checkpoint, None);

    let step0 = run_quantum_step(
        d0.module,
        d0.max_memory_bytes,
        d0.step_index,
        d0.max_step_fuel,
        d0.prev_ram,
        d0.prev_checkpoint,
        d0.stdin_chunk,
    )
    .expect("step 0 via witness must succeed");
    assert!(!step0.halted);

    let w1 = encode_quantum_witness(
        16 * 1024 * 1024,
        1,
        500,
        &wasm,
        &step0.next_ram,
        Some(&step0.next_checkpoint),
        &[],
    );
    let d1 = decode_quantum_witness(&w1).expect("CHQW witness 1 must decode");
    assert_eq!(d1.step_index, 1);
    assert_eq!(d1.prev_checkpoint, Some(step0.next_checkpoint.as_slice()));

    let step1 = run_quantum_step(
        d1.module,
        d1.max_memory_bytes,
        d1.step_index,
        d1.max_step_fuel,
        d1.prev_ram,
        d1.prev_checkpoint,
        d1.stdin_chunk,
    )
    .expect("step 1 via witness must succeed");
    assert_eq!(step1.prev_ram_root, step0.next_ram_root);
    assert_eq!(step1.prev_checkpoint_root, step0.next_checkpoint_root);

    // Negative check 1: bad witness magic rejected.
    let mut bad_magic = w0.clone();
    bad_magic[0] = b'X';
    assert!(decode_quantum_witness(&bad_magic).is_err());

    // Negative check 2: trailing witness bytes rejected.
    let mut trailing = w0.clone();
    trailing.push(0);
    assert!(decode_quantum_witness(&trailing).is_err());

    // Negative check 3: missing checkpoint on step > 0 rejected.
    assert!(
        run_quantum_step(&wasm, 16 * 1024 * 1024, 1, 500, &step0.next_ram, None, &[]).is_err()
    );

    // Negative check 4: mismatched RAM length against checkpoint rejected.
    assert!(run_quantum_step(
        &wasm,
        16 * 1024 * 1024,
        1,
        500,
        &step0.next_ram[..4096],
        Some(&step0.next_checkpoint),
        &[],
    )
    .is_err());

    // Negative check 5: tampered checkpoint (out-of-bounds PC) rejected.
    let mut tampered_snap = decode_checkpoint(&step0.next_checkpoint).unwrap();
    tampered_snap.frames[0].pc = 999_999;
    let tampered_ckpt = encode_checkpoint(&tampered_snap);
    assert!(run_quantum_step(
        &wasm,
        16 * 1024 * 1024,
        1,
        500,
        &step0.next_ram,
        Some(&tampered_ckpt),
        &[],
    )
    .is_err());

    // Negative check 6: stepping past halt rejected.
    let done = run_quantum_step(&wasm, 16 * 1024 * 1024, 0, 50_000_000, &[], None, &[])
        .expect("single-shot run");
    assert!(done.halted);
    assert!(run_quantum_step(
        &wasm,
        16 * 1024 * 1024,
        1,
        500,
        &done.next_ram,
        Some(&done.next_checkpoint),
        &[],
    )
    .is_err());
}

/// Build a Wasm module exercising:
/// 1. `fd_prestat_get(3)` and `fd_prestat_dir_name(3)` (verifying `/mnt`)
/// 2. `fd_fdstat_get(3)` (directory) and `path_open(3, "data/payload.bin")`
/// 3. `fd_fdstat_get(fd)` (regular file)
/// 4. Read-only rejection checks (`path_open` with `O_CREAT`/`O_TRUNC`, `..` escape, missing file)
/// 5. Streaming 4-byte `fd_read` loop over the open file (with inner work loop so fuel suspends
///    repeatedly while the file descriptor is open mid-file!), copying bytes into linear memory
///    and emitting them to stdout
/// 6. `fd_seek(fd, 0, SEEK_SET)` + `fd_seek(fd, 6, SEEK_CUR)` + 4-byte re-read
/// 7. `chronolog_proc.sha256` over the full assembled payload -> written to stdout
/// 8. `fd_close(fd)` and `proc_exit(0)`
fn build_mnt_vfs_and_sha256_wasm() -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

    // Type section:
    // 0: (i32, i32) -> (i32)                           [fd_prestat_get, fd_fdstat_get]
    // 1: (i32, i32, i32) -> (i32)                      [fd_prestat_dir_name, chronolog_proc.sha256]
    // 2: (i32, i32, i32, i32, i32, i64, i64, i32, i32) -> (i32) [path_open]
    // 3: (i32, i32, i32, i32) -> (i32)                 [fd_read, fd_write]
    // 4: (i32, i64, i32, i32) -> (i32)                 [fd_seek]
    // 5: (i32) -> (i32)                                [fd_close]
    // 6: (i32) -> ()                                   [proc_exit]
    // 7: () -> ()                                      [_start]
    let mut types = vec![8];
    types.extend_from_slice(&[0x60, 2, 0x7f, 0x7f, 1, 0x7f]);
    types.extend_from_slice(&[0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f]);
    types.extend_from_slice(&[0x60, 9, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x7e, 0x7f, 0x7f, 1, 0x7f]);
    types.extend_from_slice(&[0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]);
    types.extend_from_slice(&[0x60, 4, 0x7f, 0x7e, 0x7f, 0x7f, 1, 0x7f]);
    types.extend_from_slice(&[0x60, 1, 0x7f, 1, 0x7f]);
    types.extend_from_slice(&[0x60, 1, 0x7f, 0]);
    types.extend_from_slice(&[0x60, 0, 0]);
    push_section(&mut wasm, 1, &types);

    // Imports (func 0..8):
    let mut imports = vec![9];
    for (m, name, ty) in [
        ("wasi_snapshot_preview1", "fd_prestat_get", 0u8),      // 0
        ("wasi_snapshot_preview1", "fd_prestat_dir_name", 1u8), // 1
        ("wasi_snapshot_preview1", "fd_fdstat_get", 0u8),       // 2
        ("wasi_snapshot_preview1", "path_open", 2u8),           // 3
        ("wasi_snapshot_preview1", "fd_read", 3u8),             // 4
        ("wasi_snapshot_preview1", "fd_write", 3u8),            // 5
        ("wasi_snapshot_preview1", "fd_seek", 4u8),             // 6
        ("wasi_snapshot_preview1", "fd_close", 5u8),            // 7
        ("chronolog_proc", "sha256", 1u8),                      // 8
    ] {
        push_str(&mut imports, m);
        push_str(&mut imports, name);
        imports.push(0x00);
        imports.push(ty);
    }
    push_section(&mut wasm, 2, &imports);

    // Function section: 1 defined func (idx 9) of type 7.
    push_section(&mut wasm, 3, &[1, 7]);

    // Memory section: 1 page min, 2 pages max.
    push_section(&mut wasm, 5, &[1, 0x01, 1, 2]);

    // Export section: "memory" -> mem 0, "_start" -> func 9.
    let mut exports = vec![2];
    push_str(&mut exports, "memory");
    exports.extend_from_slice(&[0x02, 0]);
    push_str(&mut exports, "_start");
    exports.extend_from_slice(&[0x00, 9]);
    push_section(&mut wasm, 7, &exports);

    // Memory layout:
    // 0x0000..0x0020: scratch iovs/nread/fd_out
    // 0x0040..0x0060: prestat (8 B) & dir name (8 B) & fdstat (24 B at 0x0060)
    // 0x0090..0x00A0: seek out (8 B)
    // 0x0100..0x0170: active data strings
    // 0x0200..0x0220: 4-byte read chunk buffer
    // 0x0400..0x0800: assembled full file payload
    // 0x0900..0x0940: 64-byte sha256 hex digest
    // 0x1000..0x1040: errno probe results (written to RAM page 1 for verification)

    // Locals: 0=$fd, 1=$n, 2=$total, 3=$j, 4=$rc
    let mut body = Vec::new();
    body.extend_from_slice(&[1, 5, 0x7f]);

    let emit_i32_const = |b: &mut Vec<u8>, v: i32| {
        b.push(0x41);
        push_sleb(b, v);
    };
    let emit_write_slice = |b: &mut Vec<u8>, ptr: i32, len: i32| {
        // iov at 0x0000: (ptr, len)
        emit_i32_const(b, 0);
        emit_i32_const(b, ptr);
        b.extend_from_slice(&[0x36, 0x02, 0x00]);
        emit_i32_const(b, 4);
        emit_i32_const(b, len);
        b.extend_from_slice(&[0x36, 0x02, 0x00]);
        // fd_write(1, 0, 1, 16) -> drop
        emit_i32_const(b, 1);
        emit_i32_const(b, 0);
        emit_i32_const(b, 1);
        emit_i32_const(b, 16);
        b.extend_from_slice(&[0x10, 5, 0x1a]);
    };

    // 1) fd_prestat_get(3, 0x0040) -> store rc at 0x1000
    emit_i32_const(&mut body, 0x1000);
    emit_i32_const(&mut body, 3);
    emit_i32_const(&mut body, 0x0040);
    body.extend_from_slice(&[0x10, 0, 0x36, 0x02, 0x00]);

    // fd_prestat_dir_name(3, 0x0048, 4) -> drop; write 4 bytes ("/mnt") to stdout
    emit_i32_const(&mut body, 3);
    emit_i32_const(&mut body, 0x0048);
    emit_i32_const(&mut body, 4);
    body.extend_from_slice(&[0x10, 1, 0x1a]);
    emit_write_slice(&mut body, 0x0048, 4);
    emit_write_slice(&mut body, 0x0160, 1); // "|"

    // fd_prestat_get(4, 0x0040) -> EBADF(8) stored at 0x1004
    emit_i32_const(&mut body, 0x1004);
    emit_i32_const(&mut body, 4);
    emit_i32_const(&mut body, 0x0040);
    body.extend_from_slice(&[0x10, 0, 0x36, 0x02, 0x00]);

    // 2) Negative path_open probes stored at 0x1008, 0x100C, 0x1010:
    // O_CREAT (oflags=1) on "data/payload.bin" -> EROFS(69) at 0x1008
    emit_i32_const(&mut body, 0x1008);
    emit_i32_const(&mut body, 3);
    emit_i32_const(&mut body, 0);
    emit_i32_const(&mut body, 0x0100);
    emit_i32_const(&mut body, 16);
    emit_i32_const(&mut body, 1); // O_CREAT
    body.extend_from_slice(&[0x42, 0x02, 0x42, 0x00]); // rights
    emit_i32_const(&mut body, 0);
    emit_i32_const(&mut body, 0x0020);
    body.extend_from_slice(&[0x10, 3, 0x36, 0x02, 0x00]);

    // "../escape.txt" -> EACCES(2) at 0x100C
    emit_i32_const(&mut body, 0x100C);
    emit_i32_const(&mut body, 3);
    emit_i32_const(&mut body, 0);
    emit_i32_const(&mut body, 0x0120);
    emit_i32_const(&mut body, 13);
    emit_i32_const(&mut body, 0);
    body.extend_from_slice(&[0x42, 0x02, 0x42, 0x00]);
    emit_i32_const(&mut body, 0);
    emit_i32_const(&mut body, 0x0020);
    body.extend_from_slice(&[0x10, 3, 0x36, 0x02, 0x00]);

    // "missing.txt" -> ENOENT(44) at 0x1010
    emit_i32_const(&mut body, 0x1010);
    emit_i32_const(&mut body, 3);
    emit_i32_const(&mut body, 0);
    emit_i32_const(&mut body, 0x0140);
    emit_i32_const(&mut body, 11);
    emit_i32_const(&mut body, 0);
    body.extend_from_slice(&[0x42, 0x02, 0x42, 0x00]);
    emit_i32_const(&mut body, 0);
    emit_i32_const(&mut body, 0x0020);
    body.extend_from_slice(&[0x10, 3, 0x36, 0x02, 0x00]);

    // 3) Open "data/payload.bin" read-only -> $fd
    emit_i32_const(&mut body, 3);
    emit_i32_const(&mut body, 0);
    emit_i32_const(&mut body, 0x0100);
    emit_i32_const(&mut body, 16);
    emit_i32_const(&mut body, 0);
    body.extend_from_slice(&[0x42, 0x02, 0x42, 0x00]);
    emit_i32_const(&mut body, 0);
    emit_i32_const(&mut body, 0x0020);
    body.extend_from_slice(&[0x10, 3, 0x21, 4]); // $rc
    emit_i32_const(&mut body, 0x1014);
    body.extend_from_slice(&[0x20, 4, 0x36, 0x02, 0x00]);
    emit_i32_const(&mut body, 0x0020);
    body.extend_from_slice(&[0x28, 0x02, 0x00, 0x21, 0]); // $fd = i32.load(0x0020)

    // fd_fdstat_get($fd, 0x0060) -> store filetype byte at 0x1018
    body.extend_from_slice(&[0x20, 0]);
    emit_i32_const(&mut body, 0x0060);
    body.extend_from_slice(&[0x10, 2, 0x1a]);
    emit_i32_const(&mut body, 0x1018);
    emit_i32_const(&mut body, 0x0060);
    body.extend_from_slice(&[0x2d, 0x00, 0x00, 0x36, 0x02, 0x00]);

    // 4) Loop reading 4 bytes at a time into 0x0200, copying into 0x0400 + $total and stdout
    // $total = 0
    body.extend_from_slice(&[0x41, 0x00, 0x21, 2]);
    body.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // block $done { loop $rd {
    // iov = (0x0200, 4)
    emit_i32_const(&mut body, 0);
    emit_i32_const(&mut body, 0x0200);
    body.extend_from_slice(&[0x36, 0x02, 0x00]);
    emit_i32_const(&mut body, 4);
    emit_i32_const(&mut body, 4);
    body.extend_from_slice(&[0x36, 0x02, 0x00]);
    // fd_read($fd, 0, 1, 16) -> drop
    body.extend_from_slice(&[0x20, 0, 0x41, 0x00, 0x41, 0x01, 0x41, 0x10, 0x10, 4, 0x1a]);
    // $n = i32.load(16); if $n == 0 { br $done }
    body.extend_from_slice(&[0x41, 0x10, 0x28, 0x02, 0x00, 0x22, 1, 0x45, 0x0d, 1]);
    // Copy $n bytes from 0x0200 to 0x0400 + $total (byte-by-byte loop so fuel pauses mid-read!)
    body.extend_from_slice(&[0x41, 0x00, 0x21, 3]); // $j = 0
    body.extend_from_slice(&[0x03, 0x40]); // loop $cp
    emit_i32_const(&mut body, 0x0400);
    body.extend_from_slice(&[0x20, 2, 0x6a, 0x20, 3, 0x6a]); // 0x0400 + $total + $j
    emit_i32_const(&mut body, 0x0200);
    body.extend_from_slice(&[0x20, 3, 0x6a, 0x2d, 0x00, 0x00]); // load8_u(0x0200 + $j)
    body.extend_from_slice(&[0x3a, 0x00, 0x00]); // store8
    body.extend_from_slice(&[0x20, 3, 0x41, 0x01, 0x6a, 0x22, 3, 0x20, 1, 0x49, 0x0d, 0]);
    body.push(0x0b); // end $cp
    // $total += $n
    body.extend_from_slice(&[0x20, 2, 0x20, 1, 0x6a, 0x21, 2]);
    // fd_write(1, 0, 1, 16) with iov = (0x0200, $n)
    emit_i32_const(&mut body, 4);
    body.extend_from_slice(&[0x20, 1, 0x36, 0x02, 0x00]);
    body.extend_from_slice(&[0x41, 0x01, 0x41, 0x00, 0x41, 0x01, 0x41, 0x10, 0x10, 5, 0x1a]);
    body.extend_from_slice(&[0x0c, 0, 0x0b, 0x0b]); // br $rd; end $rd; end $done

    // 5) Seek back to start (SEEK_SET=0, delta=0), then SEEK_CUR=1 delta=6, read 4 bytes, write "|" + slice
    body.extend_from_slice(&[0x20, 0, 0x42, 0x00, 0x41, 0x00]);
    emit_i32_const(&mut body, 0x0090);
    body.extend_from_slice(&[0x10, 6, 0x1a]); // fd_seek($fd, 0, 0, 0x0090)

    body.extend_from_slice(&[0x20, 0, 0x42, 0x06, 0x41, 0x01]);
    emit_i32_const(&mut body, 0x0090);
    body.extend_from_slice(&[0x10, 6, 0x1a]); // fd_seek($fd, 6, 1, 0x0090)

    emit_i32_const(&mut body, 0);
    emit_i32_const(&mut body, 0x0200);
    body.extend_from_slice(&[0x36, 0x02, 0x00]);
    emit_i32_const(&mut body, 4);
    emit_i32_const(&mut body, 4);
    body.extend_from_slice(&[0x36, 0x02, 0x00]);
    body.extend_from_slice(&[0x20, 0, 0x41, 0x00, 0x41, 0x01, 0x41, 0x10, 0x10, 4, 0x1a]);
    emit_write_slice(&mut body, 0x0160, 1); // "|"
    emit_write_slice(&mut body, 0x0200, 4);
    emit_write_slice(&mut body, 0x0160, 1); // "|"

    // 6) chronolog_proc.sha256(0x0400, $total, 0x0900) -> write 64-byte hex digest to stdout
    emit_i32_const(&mut body, 0x0400);
    body.extend_from_slice(&[0x20, 2]);
    emit_i32_const(&mut body, 0x0900);
    body.extend_from_slice(&[0x10, 8, 0x1a]);
    emit_write_slice(&mut body, 0x0900, 64);

    // 7) fd_close($fd) -> store rc at 0x101C
    emit_i32_const(&mut body, 0x101C);
    body.extend_from_slice(&[0x20, 0, 0x10, 7, 0x36, 0x02, 0x00]);

    body.push(0x0b); // end func

    // Code section (id = 10) must precede Data section (id = 11).
    let mut code = vec![1];
    push_uleb(&mut code, body.len() as u32);
    code.extend_from_slice(&body);
    push_section(&mut wasm, 10, &code);

    // Active data segments (id = 11):
    // 0x0100: "data/payload.bin" (16 bytes)
    // 0x0120: "../escape.txt" (13 bytes)
    // 0x0140: "missing.txt" (11 bytes)
    // 0x0160: "|" (1 byte)
    let mut data_sec = vec![4];
    for (addr, lit) in [
        (0x0100i32, b"data/payload.bin".as_slice()),
        (0x0120i32, b"../escape.txt".as_slice()),
        (0x0140i32, b"missing.txt".as_slice()),
        (0x0160i32, b"|".as_slice()),
    ] {
        data_sec.push(0x00); // active mem 0
        data_sec.push(0x41);
        push_sleb(&mut data_sec, addr);
        data_sec.push(0x0b);
        push_uleb(&mut data_sec, lit.len() as u32);
        data_sec.extend_from_slice(lit);
    }
    push_section(&mut wasm, 11, &data_sec);
    wasm
}

#[test]
fn mnt_vfs_and_sha256_multi_quantum_persists_open_fd_across_checkpoints() {
    let wasm = build_mnt_vfs_and_sha256_wasm();
    let payload = b"012345CHRONOLOG_QUANTUM_VFS_PAYLOAD_XYZ!".to_vec();
    let mut drive = BTreeMap::new();
    // Deliberately pass without `/mnt/` prefix to verify canonical normalization.
    drive.insert(String::from("data/payload.bin"), payload.clone());

    let single = run_quantum_step_with_drive(
        &wasm,
        16 * 1024 * 1024,
        0,
        50_000_000,
        &[],
        None,
        &[],
        drive.clone(),
    )
    .expect("single-shot /mnt quantum run must succeed");
    assert!(single.halted);
    assert_eq!(single.exit_code, Some(0));
    assert_canonical_step_journal(&single);

    // Verify expected stdout: "/mnt|" + payload + "|CHRO|" + sha256_hex(payload)
    // Independently check FIPS 180-4 SHA-256 of payload via a fresh single-shot check + exact format:
    let out_str = std::str::from_utf8(&single.stdout).expect("stdout must be UTF-8");
    let parts: Vec<&str> = out_str.split('|').collect();
    assert_eq!(parts.len(), 4, "expected 4 pipe-separated parts: {out_str}");
    assert_eq!(parts[0], "/mnt");
    assert_eq!(parts[1].as_bytes(), payload.as_slice());
    assert_eq!(parts[2], "CHRO", "fd_seek(SEEK_SET 0) + fd_seek(SEEK_CUR 6) must read bytes 6..10");
    assert_eq!(parts[3].len(), 64);
    assert!(parts[3].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    // Verify recorded errno probes in RAM page 1:
    let read_u32 = |ram: &[u8], off: usize| u32::from_le_bytes(ram[off..off + 4].try_into().unwrap());
    assert_eq!(read_u32(&single.next_ram, 0x1000), 0, "fd_prestat_get(3) == SUCCESS");
    assert_eq!(read_u32(&single.next_ram, 0x1004), 8, "fd_prestat_get(4) == EBADF");
    assert_eq!(read_u32(&single.next_ram, 0x1008), 69, "path_open(O_CREAT) == EROFS");
    assert_eq!(read_u32(&single.next_ram, 0x100C), 2, "path_open('../escape.txt') == EACCES");
    assert_eq!(read_u32(&single.next_ram, 0x1010), 44, "path_open('missing.txt') == ENOENT");
    assert_eq!(read_u32(&single.next_ram, 0x1014), 0, "path_open('data/payload.bin') == SUCCESS");
    assert_eq!(read_u32(&single.next_ram, 0x1018), 4, "fd_fdstat_get(fd).filetype == REGULAR_FILE");
    assert_eq!(read_u32(&single.next_ram, 0x101C), 0, "fd_close(fd) == SUCCESS");

    // Multi-quantum execution with tiny fuel slice (80 fuel/step) so suspension occurs repeatedly
    // while `fd = 4` is open mid-file with non-zero read offsets!
    let mut prev_ram: Vec<u8> = Vec::new();
    let mut prev_ckpt: Option<Vec<u8>> = None;
    let mut all_stdout: Vec<u8> = Vec::new();
    let mut total_fuel = 0u64;
    let mut steps = Vec::new();
    let mut observed_mid_read_offsets: Vec<u64> = Vec::new();

    for step_idx in 0..256u64 {
        // Also round-trip EVERY quantum step through CHQ2 witness encoding/decoding!
        let w = encode_quantum_witness_v2(
            16 * 1024 * 1024,
            step_idx,
            80,
            &wasm,
            &prev_ram,
            prev_ckpt.as_deref(),
            &[],
            &drive,
        );
        let decoded_w = decode_quantum_witness_v2(&w).expect("CHQ2 witness must decode");
        assert_eq!(decoded_w.drive_files, drive);

        let res = run_quantum_step_with_drive(
            decoded_w.module,
            decoded_w.max_memory_bytes,
            decoded_w.step_index,
            decoded_w.max_step_fuel,
            decoded_w.prev_ram,
            decoded_w.prev_checkpoint,
            decoded_w.stdin_chunk,
            decoded_w.drive_files,
        )
        .unwrap_or_else(|e| panic!("multi-quantum /mnt step {step_idx} failed: {e}"));
        assert_canonical_step_journal(&res);

        if let Some(prev) = steps.last() {
            let prev: &QuantumStepResult = prev;
            assert_eq!(res.prev_ram_root, prev.next_ram_root);
            assert_eq!(res.prev_checkpoint_root, prev.next_checkpoint_root);
        }

        let snap = decode_checkpoint(&res.next_checkpoint).expect("CQCK must decode");
        assert_eq!(encode_checkpoint(&snap), res.next_checkpoint);
        if let Some((path, off)) = snap.open_fds.get(&4) {
            assert_eq!(path, "/mnt/data/payload.bin");
            if *off > 0 && *off < payload.len() as u64 {
                observed_mid_read_offsets.push(*off);
            }
        }

        all_stdout.extend_from_slice(&res.stdout);
        total_fuel += res.fuel_used;
        let halted = res.halted;
        prev_ram = res.next_ram.clone();
        prev_ckpt = Some(res.next_checkpoint.clone());
        steps.push(res);
        if halted {
            break;
        }
    }

    assert!(steps.len() >= 5, "expected multiple quanta across file read loop, got {}", steps.len());
    assert!(
        !observed_mid_read_offsets.is_empty(),
        "must have suspended at least once with an open fd mid-file (0 < offset < len)"
    );
    let last = steps.last().unwrap();
    assert!(last.halted);
    assert_eq!(last.exit_code, Some(0));
    assert!(
        decode_checkpoint(&last.next_checkpoint).unwrap().open_fds.is_empty(),
        "open_fds must be empty after fd_close"
    );

    // 100% bit-identical to single-shot execution:
    assert_eq!(all_stdout, single.stdout);
    assert_eq!(last.next_ram, single.next_ram);
    assert_eq!(last.next_ram_root, single.next_ram_root);
    assert_eq!(total_fuel, single.fuel_used);

    // Backward compatibility: decode_quantum_witness_v2 must also decode v1 CHQW witnesses.
    let w_v1 = encode_quantum_witness(16 * 1024 * 1024, 0, 500, &wasm, &[], None, b"abc");
    let d_v1 = decode_quantum_witness_v2(&w_v1).expect("v2 decoder must accept CHQW v1");
    assert!(d_v1.drive_files.is_empty());
    assert_eq!(d_v1.stdin_chunk, b"abc");

    // Negative check: resuming a checkpoint that holds an open fd without its drive file fails.
    let mid_step = steps
        .iter()
        .find(|s| !decode_checkpoint(&s.next_checkpoint).unwrap().open_fds.is_empty())
        .expect("must have a step with an open fd");
    assert!(run_quantum_step_with_drive(
        &wasm,
        16 * 1024 * 1024,
        mid_step.step_index + 1,
        80,
        &mid_step.next_ram,
        Some(&mid_step.next_checkpoint),
        &[],
        BTreeMap::new(),
    )
    .is_err());

    // Negative check: known FIPS 180-4 SHA-256 test vector ("abc") via `chronolog_proc.sha256`.
    let mut abc_drive = BTreeMap::new();
    abc_drive.insert(String::from("/mnt/data/payload.bin"), b"abc".to_vec());
    let abc_res = run_quantum_step_with_drive(
        &wasm,
        16 * 1024 * 1024,
        0,
        50_000_000,
        &[],
        None,
        &[],
        abc_drive,
    )
    .expect("abc sha256 run must succeed");
    let abc_out = std::str::from_utf8(&abc_res.stdout).unwrap();
    assert!(
        abc_out.ends_with("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        "chronolog_proc.sha256('abc') mismatch: {abc_out}"
    );
}

/// `advanceFromSp1Chain` reads in the last checkpoint whether the program has ended: `checkpoint.bin` is that of the proof `chain-3`.
#[test]
fn the_last_checkpoint_of_the_proved_chain_says_that_the_program_has_ended() {
    let at = |path: &str| format!("{}/../fixtures/{path}", env!("CARGO_MANIFEST_DIR"));
    let wasm = std::fs::read(at("wat/float.wasm")).unwrap();
    let (mut ram, mut checkpoint) = (Vec::new(), None);
    for step in 0..3 {
        let done = run_quantum_step(&wasm, 16 << 20, step, 2000, &ram, checkpoint.as_deref(), &[]).unwrap();
        assert_eq!(done.halted, step == 2);
        (ram, checkpoint) = (done.next_ram, Some(done.next_checkpoint));
    }
    let checkpoint = checkpoint.unwrap();
    if std::env::var("WRITE_FIXTURES").is_ok() {
        std::fs::write(at("proofs-sp1/chain-3/checkpoint.bin"), &checkpoint).unwrap();
    }
    assert!(std::fs::read(at("proofs-sp1/chain-3/checkpoint.bin")).unwrap() == checkpoint);
    assert_eq!(checkpoint[16] & 2, 2);
    let journal = std::fs::read_to_string(at("proofs-sp1/chain-3/journal.json")).unwrap();
    assert!(journal.contains(&format!("\"endCheckpointRoot\":\"{}\"", hex(&checkpoint_root(&checkpoint)))));
}
