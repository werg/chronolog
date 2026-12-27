//! A C program on `libchronolog-posix` with processes, sockets, descriptors sent over them, shared memory and
//! signals: what it prints, and that its fork copied the state once. Its journal is compared in `conformance.rs`.

use chronolog_wasi_proof_core::statement::Invocation;
use chronolog_wasm_compiler::exec;

fn base_posix_invocation(arg0: &str) -> Invocation {
    Invocation {
        args: vec![arg0.to_string()],
        env: vec![],
        cwd: "/tmp".to_string(),
        stdin: vec![],
        time_ms: 1_765_584_000_000,
        intent_id: "42".repeat(32),
        max_fuel: 100_000_000,
        max_memory_bytes: 16 * 1024 * 1024,
        salt: [0x11; 32],
        processes: Some("posix-processes-v1".to_string()),
        ..Default::default()
    }
}

#[test]
fn real_c_wasi_posix_ipc_binary_runs_in_sp1_ref_and_matches_reference() {
    let wasm = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../wasi/fixtures/posix_ipc_c.wasm"
    ))
    .expect("read posix_ipc_c.wasm");

    let (sp1_fin, counters) =
        exec::run_with_counters(base_posix_invocation("posix_ipc"), &wasm).expect("exec::run");

    assert!(
        sp1_fin
            .output()
            .contains("C_POSIX_OK sig=10 shm=1379 msg=ACK:C_POSIX_IPC\\n"),
        "unexpected output: {}",
        sp1_fin.output()
    );
    assert!(
        sp1_fin.output().contains("\"exitCode\":0"),
        "expected exitCode 0: {}",
        sp1_fin.output()
    );
    assert_eq!(counters.forks, 1, "expected exactly 1 O(state) fork()");
}
