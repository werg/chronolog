//! Exceptions made ordinary Wasm. What engines with exceptions do with the same functions is in `packages/materializer/src/wasm-exception-lowering.test.ts`, and what
//! libraries do with them in the shared cases `libraries-throw`, `libraries-uncaught` and `libraries-throw-cxx`.

use chronolog_wasi_proof_core::{exceptions::lower_exceptions, meter::LinkingMode};

#[cfg(feature = "reference")]
#[test]
fn both_forms_catch_and_what_nobody_catches_traps() {
    use wasmi::{Engine, Linker, Module, Store};
    let program = wat::parse_str(r#"(module
      (tag $e (param i32)) (tag $v)
      (table 1 funcref) (elem (i32.const 0) $raise)
      (func $raise (param i32) (result i32)
        (if (i32.eq (local.get 0) (i32.const 1)) (then (throw $v)))
        (if (i32.ge_s (local.get 0) (i32.const 2)) (then (throw $e (i32.mul (local.get 0) (i32.const 10)))))
        (local.get 0))
      (func (export "standard") (param i32) (result i32)
        (block $all
          (return (i32.add (i32.const 1000) (block $c (result i32)
            (try_table (catch $e $c) (catch_all $all) (return (call $raise (local.get 0))))
            (unreachable)))))
        (i32.const -1))
      (func $cleanup (param i32) (result i32) (local $caught exnref)
        (local.set $caught (block $h (result exnref)
          (try_table (catch_all_ref $h) (return (call_indirect (param i32) (result i32) (local.get 0) (i32.const 0))))
          (unreachable)))
        (if (ref.is_null (local.get $caught)) (then (return (i32.const -2))))
        (throw_ref (local.get $caught)))
      (func (export "reference") (param i32) (result i32)
        (block $c (result i32 exnref)
          (try_table (catch_ref $e $c) (return (call $cleanup (local.get 0))))
          (unreachable))
        (drop) (i32.add (i32.const 2000)))
      ;; The outer one has what the inner one throws again, and what it leaves to others
      (func (export "older") (param i32) (result i32)
        try (result i32)
          try (result i32)
            try (result i32) local.get 0 call $raise delegate 0
          catch $v i32.const 77
          catch_all rethrow 0
          end
        catch $e i32.const 3000 i32.add
        end)
      (func (export "delegated") (param i32) (result i32)
        try (result i32)
          try (result i32)
            try (result i32) local.get 0 call $raise delegate 1
          catch_all i32.const 66
          end
        catch $e i32.const 5000 i32.add
        end)
      (func (export "several") (param i32) (result i32 i32) (call $raise (local.get 0)) (i32.const 5))
      (func (export "null") (param i32) (result i32) (throw_ref (ref.null exn))))"#).unwrap();
    let lowered = lower_exceptions(&program, LinkingMode::None).unwrap();
    let engine = Engine::default();
    let module = Module::new(&engine, &lowered[..]).unwrap();
    let call = |name: &str, x: i32| {
        // What traps leaves its exception in flight
        let mut store = Store::new(&engine, ());
        let instance = Linker::new(&engine).instantiate_and_start(&mut store, &module).unwrap();
        if name == "several" {
            return instance.get_typed_func::<i32, (i32, i32)>(&store, name).unwrap().call(&mut store, x).ok().map(|(a, b)| a + b);
        }
        instance.get_typed_func::<i32, i32>(&store, name).unwrap().call(&mut store, x).ok()
    };
    for (name, expected) in [
        ("standard", [Some(0), Some(-1), Some(1020)]),
        ("reference", [Some(0), None, Some(2020)]),
        ("older", [Some(0), Some(77), Some(3020)]),
        ("delegated", [Some(0), None, Some(5020)]),
        ("several", [Some(5), None, None]),
        ("null", [None; 3]),
    ] {
        assert_eq!([0, 1, 2].map(|x| call(name, x)), expected, "{name}");
    }
}

#[test]
fn what_it_does_not_lower_it_refuses_by_name() {
    use LinkingMode::{Main, None, Side};
    let import = r#"(module (import "env" "e" (tag (param i32))) (func (throw 0 (i32.const 1))))"#;
    for (linking, why, text) in [
        (None, "exception_tag_import", import),
        (Main, "exception_tag_import", import),
        (Side, "exception_tag_import", r#"(module (import "other" "e" (tag)))"#),
        (Side, "exception_tag_defined", "(module (tag))"),
        (Side, "exception_global_import", r#"(module (import "env" "__chronolog_exn" (global (mut i64))))"#),
        (None, "exception_tag_type", "(module (tag (param f64)))"),
        (None, "exception_tag_type", "(module (tag (param i32 i32)))"),
        (None, "exception_block_params", "(module (tag) (func (result i32) (i32.const 1) (try_table (param i32) (result i32))))"),
        (Side, "tail_call", "(module (func $f (return_call $f)))"),
    ] {
        let refused = lower_exceptions(&wat::parse_str(text).unwrap(), linking).map(|_| ()).unwrap_err();
        assert_eq!(refused.0, why, "{text}");
    }
    assert!(lower_exceptions(&wat::parse_str(import).unwrap(), Side).is_ok());
    // A module by itself that has none stays as it is, though it may call anything
    let plain = wat::parse_str(r#"(module (table 1 funcref) (func (export "f") (call_indirect (i32.const 0))))"#).unwrap();
    assert_eq!(lower_exceptions(&plain, None).unwrap(), &plain[..]);
}
