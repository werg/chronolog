//! Every instruction that a circuit can have, against wasmi: both sides hidden, and each side known.
mod common;
use common::{module, shape, Forms, Random};

const BOTH: &[&str] = &["add", "sub", "mul", "and", "or", "xor", "shl", "shr_s", "shr_u", "rotl", "rotr", "eq", "ne", "lt_s", "lt_u", "gt_s", "gt_u", "le_s", "le_u", "ge_s", "ge_u"];
const COMPARES: usize = 11;

fn program(result: &str, expression: &str) -> Vec<u8> {
    let size = if result == "i32" { 4 } else { 8 };
    module(&format!("(func (export \"run\") (param i32 i32) (result i32) ({result}.store (i32.const 4096) {expression}) (i32.const {size}))"))
}
fn load(ty: &str, at: u32) -> String {
    format!("({ty}.load (i32.const {at}))")
}
fn constant(ty: &str, n: u64) -> String {
    if ty == "i32" {
        format!("(i32.const {})", n as u32 as i32)
    } else {
        format!("(i64.const {})", n as i64)
    }
}
fn bits(ty: &str) -> u8 {
    if ty == "i32" {
        32
    } else {
        64
    }
}

#[test]
fn two_operands() {
    let mut random = Random(1);
    for ty in ["i32", "i64"] {
        let width = bits(ty);
        for (i, op) in BOTH.iter().enumerate() {
            let result = if i >= COMPARES { "i32" } else { ty };
            let bytes = u32::from(width / 8);
            let (a, b) = (load(ty, 2048), load(ty, 2048 + bytes));
            let mut kinds = vec![(format!("({ty}.{op} {a} {b})"), 2usize)];
            for n in [0, 1, 7, 8, u64::MAX >> (64 - width), 1 << (width - 1), random.next() >> (64 - width)] {
                kinds.push((format!("({ty}.{op} {a} {})", constant(ty, n)), 1));
                kinds.push((format!("({ty}.{op} {} {a})", constant(ty, n)), 1));
            }
            // The same on both sides
            kinds.push((format!("({ty}.{op} {a} {a})"), 1));
            for (expression, secrets) in kinds {
                let mut forms = Forms::new(program(result, &expression), shape(&vec![width; secrets], &[bits(result)]));
                for _ in 0..30 {
                    let given: Vec<u64> = (0..secrets).map(|_| random.number(width)).collect();
                    let wanted = forms.same(&given);
                    assert_eq!(forms.plain(&given), wanted, "{expression} of {given:x?}");
                }
            }
        }
    }
}

#[test]
fn one_operand() {
    let mut random = Random(2);
    let mut all: Vec<(&str, &str, &str)> = Vec::new();
    for op in ["clz", "ctz", "popcnt", "extend8_s", "extend16_s"] {
        all.push(("i32", "i32", op));
        all.push(("i64", "i64", op));
    }
    all.extend([("i64", "i64", "extend32_s"), ("i32", "i32", "eqz"), ("i64", "i32", "eqz"), ("i64", "i32", "wrap_i64"), ("i32", "i64", "extend_i32_s"), ("i32", "i64", "extend_i32_u")]);
    for (from, to, op) in all {
        let name = if op == "eqz" { from } else { to };
        let expression = format!("({name}.{op} {})", load(from, 2048));
        let mut forms = Forms::new(program(to, &expression), shape(&[bits(from)], &[bits(to)]));
        // Each single bit, and what is below it
        for i in 0..bits(from) {
            forms.same(&[1 << i]);
            forms.same(&[(1 << i) - 1]);
        }
        for _ in 0..60 {
            let given = [random.number(bits(from))];
            let wanted = forms.same(&given);
            assert_eq!(forms.plain(&given), wanted, "{expression} of {given:x?}");
        }
    }
}

#[test]
fn division_by_known_numbers() {
    let mut random = Random(3);
    for ty in ["i32", "i64"] {
        let width = bits(ty);
        let all = u64::MAX >> (64 - width);
        for op in ["div_u", "rem_u", "div_s", "rem_s"] {
            // -1 is a case of its own: dividing the smallest number by it traps
            let signed = op.ends_with("_s");
            for d in [1, 2, 3, 10, 64, 1000, all >> 1, (all >> 1) + 1, (all >> 1) + 2, all - 1, all] {
                if signed && d == all && op == "div_s" {
                    continue;
                }
                let expression = format!("({ty}.{op} {} {})", load(ty, 2048), constant(ty, d));
                let mut forms = Forms::new(program(ty, &expression), shape(&[width], &[width]));
                for near in [0, 1, d.wrapping_sub(1) & all, d, d.wrapping_add(1) & all, d.wrapping_mul(2) & all, all, all >> 1, (all >> 1) + 1] {
                    forms.same(&[near]);
                }
                for _ in 0..20 {
                    forms.same(&[random.number(width)]);
                }
            }
        }
    }
}

#[test]
fn memory_of_every_size() {
    let mut random = Random(4);
    for (ty, size) in [("i32", "8"), ("i32", "16"), ("i64", "8"), ("i64", "16"), ("i64", "32")] {
        for sign in ["s", "u"] {
            // Written in one size and read in another, across the edges of what was written
            let expression = format!("({ty}.load{size}_{sign} (i32.const 3003))");
            let wasm = module(&format!(
                "(func (export \"run\") (param i32 i32) (result i32)
                   (i64.store (i32.const 3000) (i64.load (i32.const 2048)))
                   ({ty}.store{size} (i32.const 3002) ({ty}.load (i32.const 2056)))
                   (i64.store (i32.const 4096) (i64.const -1))
                   ({ty}.store (i32.const 4096) {expression})
                   (memory.copy (i32.const 4104) (i32.const 3001) (i32.const 8))
                   (memory.fill (i32.const 4107) (i32.load (i32.const 2060)) (i32.const 2))
                   (i32.const 16))"
            ));
            let mut forms = Forms::new(wasm, shape(&[64, 64], &[64, 64]));
            for _ in 0..40 {
                let given = [random.number(64), random.number(64)];
                let wanted = forms.same(&given);
                assert_eq!(forms.plain(&given), wanted);
            }
        }
    }
}

#[test]
fn select_and_calls() {
    let wasm = module(
        "(type $f (func (param i64 i64) (result i64)))
         (table 2 funcref) (elem (i32.const 0) $less $sum)
         (func $less (type $f) (select (local.get 0) (local.get 1) (i64.lt_u (local.get 0) (local.get 1))))
         (func $sum (type $f) (i64.add (local.get 0) (local.get 1)))
         (func (export \"run\") (param i32 i32) (result i32) (local $i i32) (local $v i64)
           (loop $again
             (local.set $v (call_indirect (type $f) (local.get $v) (i64.load (i32.add (i32.const 2048) (i32.mul (local.get $i) (i32.const 8)))) (i32.and (local.get $i) (i32.const 1))))
             (local.set $i (i32.add (local.get $i) (i32.const 1)))
             (br_if $again (i32.lt_u (local.get $i) (i32.shr_u (local.get 1) (i32.const 3)))))
           (i64.store (i32.const 4096) (select (local.get $v) (i64.const 5) (i32.wrap_i64 (local.get $v))))
           (i32.const 8))",
    );
    let mut forms = Forms::new(wasm, shape(&[64; 6], &[64]));
    let mut random = Random(5);
    for _ in 0..100 {
        let given: Vec<u64> = (0..6).map(|_| random.number(64)).collect();
        let wanted = forms.same(&given);
        assert_eq!(forms.plain(&given), wanted);
    }
}

/// Products that are only added are one gate for a group: one round and one number sent, however many there are.
#[test]
fn a_sum_of_products_is_one() {
    let wasm = module(
        "(func (export \"run\") (param i32 i32) (result i32) (local $i i32) (local $sum i64)
           (loop $again
             (local.set $sum (i64.add (local.get $sum) (i64.mul
               (i64.load (i32.add (i32.const 2048) (local.get $i)))
               (i64.load (i32.add (i32.const 2056) (local.get $i))))))
             (local.set $i (i32.add (local.get $i) (i32.const 16)))
             (br_if $again (i32.lt_u (local.get $i) (local.get 1))))
           (i64.store (i32.const 4096) (local.get $sum))
           (i32.const 8))",
    );
    let mut forms = Forms::new(wasm, shape(&[64; 20], &[64]));
    let mut random = Random(6);
    for _ in 0..50 {
        let given: Vec<u64> = (0..20).map(|_| random.number(64)).collect();
        forms.same(&given);
    }
    let cost = forms.mixed.cost();
    assert_eq!((cost.product_bits, cost.split_bits, cost.join_bits, cost.layers), (64, 0, 0, 1));
}

/// A circuit is a run from the module's first memory and globals. What an earlier run left there isn't part of it.
#[test]
fn every_run_begins_anew() {
    let wasm = module(
        "(global $runs (mut i32) (i32.const 0))
         (func (export \"run\") (param i32 i32) (result i32)
           (i64.store (i32.const 4096) (i64.load (i32.const 3000)))
           (i64.store (i32.const 3000) (i64.load (i32.const 2048)))
           (global.set $runs (i32.add (global.get $runs) (i32.const 1)))
           (i32.store (i32.const 4104) (global.get $runs))
           (i32.const 12))",
    );
    let mut forms = Forms::new(wasm, shape(&[64], &[64, 32]));
    assert_eq!(forms.same(&[7]), [0, 1]);
    assert_eq!(forms.same(&[9]), [0, 1]);
}
