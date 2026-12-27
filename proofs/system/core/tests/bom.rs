//! Text begins as it was written: a byte order mark is a character like any other, as in the runtime (`decodeUtf8`).
#![cfg(feature = "reference")]
use chronolog_wasi_proof_core::statement::Invocation;

#[test]
fn a_byte_order_mark_stays_in_the_output() {
    let wasm = wat::parse_str(
        r#"(module (import "wasi_snapshot_preview1" "fd_write" (func $w (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1) (data (i32.const 0) "\08\00\00\00\04\00\00\00\ef\bb\bfa")
          (func (export "_start") (drop (call $w (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 32)))))"#,
    )
    .unwrap();
    let inv = Invocation { args: vec!["bom".into()], cwd: "/mnt".into(), intent_id: "0".repeat(64), max_fuel: 1_000_000, max_memory_bytes: 1 << 20, ..Default::default() };
    let run = chronolog_wasi_proof_core::reference::run(inv, &wasm).unwrap();
    assert!(run.output().contains("\"stdout\":\"\u{feff}a\""), "{:?}", run.output());
}
