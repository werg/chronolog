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
    checkpoint_root, decode_checkpoint, decode_quantum_witness, encode_checkpoint,
    encode_quantum_witness, merkle_ram_root, run_quantum_step, QuantumOutcome, QuantumStepResult,
    EMPTY_PAGE_HASH, QUANTUM_NODE_DOMAIN, QUANTUM_PAGE_DOMAIN, QUANTUM_STEP_JOURNAL_FORMAT,
    RAM_PAGE_BYTES,
};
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
