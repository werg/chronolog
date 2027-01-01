//! What steers a run has to be known. Each way to break that is refused by the run with its reason, and the check for developers sees it too.
mod common;
use chronolog_secret_compiler::check::{check, Label};
use chronolog_secret_compiler::{compile, Limits, Module, Refused};
use chronolog_wires::Why;
use common::{module, shape};

const SECRET: &str = "(func $s (export \"secret_word\") (param i32 i32) (result i64) (i64.load (i32.add (i32.const 2048) (local.get 0))))";
const HIDDEN: &str = "(i32.wrap_i64 (call $s (i32.const 0) (i32.const 8)))";

fn refused(body: &str, why: Why, label: Option<Label>) {
    let wasm = module(&format!("{SECRET} (table 2 funcref) (elem (i32.const 0) $none) (type $n (func)) (func $none (type $n)) (func (export \"run\") (param i32 i32) (result i32) {body})"));
    match compile(&wasm, &shape(&[64], &[32]), Limits::default()) {
        Err(Refused::Stopped { why: found, .. }) => assert_eq!(found, why, "{body}"),
        other => panic!("{body}: {other:?}"),
    }
    let found = check(&Module::read(&wasm, 1 << 24).unwrap(), "run").unwrap();
    let worst = found.iter().filter(|f| f.why == why).map(|f| f.label).max();
    assert_eq!(worst, label, "{body}: {found:?}");
}

#[test]
fn what_steers_is_known() {
    let hidden = Some(Label::Hidden);
    refused(&format!("(if {HIDDEN} (then (i32.store (i32.const 4096) (i32.const 1)))) (i32.const 4)"), Why::Branch, hidden);
    refused(&format!("(block $b (br_if $b {HIDDEN})) (i32.const 4)"), Why::Branch, hidden);
    refused(&format!("(block $b (block $c (br_table $b $c {HIDDEN}))) (i32.const 4)"), Why::Branch, hidden);
    refused(&format!("(i32.store (i32.const 4096) (i32.load8_u {HIDDEN})) (i32.const 4)"), Why::Address, hidden);
    refused(&format!("(i32.store8 {HIDDEN} (i32.const 1)) (i32.const 4)"), Why::Address, hidden);
    refused(&format!("(memory.fill (i32.const 4096) (i32.const 1) {HIDDEN}) (i32.const 4)"), Why::Length, hidden);
    refused(&format!("(memory.copy (i32.const 4096) {HIDDEN} (i32.const 1)) (i32.const 4)"), Why::Address, hidden);
    refused(&format!("(drop (memory.grow {HIDDEN})) (i32.const 4)"), Why::Length, hidden);
    refused(&format!("(call_indirect (type $n) {HIDDEN}) (i32.const 4)"), Why::Callee, hidden);
    refused(&format!("(i32.store (i32.const 4096) (i32.div_u (i32.const 9) {HIDDEN})) (i32.const 4)"), Why::Divisor, hidden);
    refused(HIDDEN, Why::Length, hidden);
    // Whether this traps depends on the secret, though the divisor is known. The check doesn't say so
    refused(&format!("(i32.store (i32.const 4096) (i32.div_s {HIDDEN} (i32.const -1))) (i32.const 4)"), Why::Divisor, None);
}

#[test]
fn what_went_through_memory_is_not_known_before_the_run() {
    refused(&format!("(i32.store (i32.const 3000) {HIDDEN}) (if (i32.load (i32.const 3000)) (then)) (i32.const 4)"), Why::Branch, Some(Label::Unsure));
    // The same with something public passes, though the check can't tell
    let wasm = module("(func (export \"run\") (param i32 i32) (result i32) (i32.store (i32.const 3000) (local.get 1)) (if (i32.load (i32.const 3000)) (then)) (i32.const 0))");
    assert!(compile(&wasm, &shape(&[64], &[]), Limits::default()).is_ok());
    assert_eq!(check(&Module::read(&wasm, 1 << 24).unwrap(), "run").unwrap()[0].label, Label::Unsure);
}

#[test]
fn what_ends_for_every_secret() {
    refused("(unreachable)", Why::Unreachable, None);
    refused("(i32.load (i32.const -1))", Why::OutOfBounds, None);
    refused("(i32.div_u (i32.const 1) (i32.const 0))", Why::DivideByZero, None);
    refused("(call_indirect (type $n) (i32.const 1)) (i32.const 4)", Why::BadCallee, None);
    refused("(drop (f32.add (f32.const 1) (f32.const 2))) (i32.const 4)", Why::Unsupported, Some(Label::Unsure));
    let wasm = module("(func (export \"run\") (param i32 i32) (result i32) (loop $l (br $l)) (i32.const 0))");
    let limits = Limits { steps: 1000, ..Limits::default() };
    assert!(matches!(compile(&wasm, &shape(&[], &[]), limits), Err(Refused::Stopped { why: Why::TooLong, .. })));
}

/// A value of which it is known whether it is 0 may steer, though it is hidden itself.
#[test]
fn what_is_known_of_a_hidden_value_may_steer() {
    let wasm = module(&format!(
        "{SECRET} (func (export \"run\") (param i32 i32) (result i32) (if (i32.and {HIDDEN} (i32.const 0)) (then (unreachable))) (i32.store (i32.const 4096) {HIDDEN}) (i32.const 4))"
    ));
    assert!(compile(&wasm, &shape(&[64], &[32]), Limits::default()).is_ok());
}

#[test]
fn a_shape_has_to_fit() {
    let wasm = module("(func (export \"run\") (param i32 i32) (result i32) (i32.const 4))");
    let with = |secret: &[u8], output: &[u8]| compile(&wasm, &shape(secret, output), Limits::default());
    assert!(with(&[64], &[32]).is_ok());
    assert!(matches!(with(&[64], &[64]), Err(Refused::Shape(_))));
    assert!(matches!(with(&[7], &[32]), Err(Refused::Shape(_))));
    assert!(matches!(with(&[64; 129], &[32]), Err(Refused::Shape(_))));
    let other = chronolog_secret_compiler::Shape { entry: "walk".into(), ..shape(&[], &[]) };
    assert!(matches!(compile(&wasm, &other, Limits::default()), Err(Refused::Export(_))));
}

/// What a start section does would be missing from the circuit.
#[test]
fn a_start_section_is_refused() {
    let wasm = module("(global $g (mut i32) (i32.const 0)) (func $first (global.set $g (i32.const 7))) (start $first) (func (export \"run\") (param i32 i32) (result i32) (i32.store (i32.const 4096) (global.get $g)) (i32.const 4))");
    assert!(matches!(compile(&wasm, &shape(&[], &[32]), Limits::default()), Err(Refused::Module(_))));
}
