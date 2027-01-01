//! Random programs that hide their inputs, in wasmi, in the interpreter with numbers, as a circuit and as bits.
mod common;
use common::{module, shape, Forms, Random};
use std::fmt::Write;

/// Locals 2 to 5 are `i32`, 6 to 9 `i64`. All may be hidden.
fn local(random: &mut Random, ty: &str) -> usize {
    if ty == "i32" {
        2 + random.below(4)
    } else {
        6 + random.below(4)
    }
}
fn value(random: &mut Random, ty: &str, deep: usize) -> String {
    let width = if ty == "i32" { 32 } else { 64 };
    let constant = |random: &mut Random| {
        let n = random.number(width);
        if width == 32 {
            (n as u32 as i32).to_string()
        } else {
            (n as i64).to_string()
        }
    };
    if deep == 0 {
        return if random.below(4) == 0 { format!("({ty}.const {})", constant(random)) } else { format!("(local.get {})", local(random, ty)) };
    }
    let next = deep - 1;
    match random.below(12) {
        0 => format!("({ty}.load (i32.const {}))", 3000 + random.below(24)),
        1 => {
            let size = ["8_s", "8_u", "16_s", "16_u"][random.below(4)];
            format!("({ty}.load{size} (i32.const {}))", 3000 + random.below(24))
        }
        2 => format!("(select {} {} {})", value(random, ty, next), value(random, ty, next), value(random, "i32", next)),
        3 => {
            let op = ["clz", "ctz", "popcnt", "extend8_s", "extend16_s"][random.below(5)];
            format!("({ty}.{op} {})", value(random, ty, next))
        }
        4 if ty == "i32" => {
            let of = ["i32", "i64"][random.below(2)];
            let op = ["eq", "ne", "lt_s", "lt_u", "gt_s", "gt_u", "le_s", "le_u", "ge_s", "ge_u"][random.below(10)];
            format!("({of}.{op} {} {})", value(random, of, next), value(random, of, next))
        }
        4 => format!("(i64.{} {})", ["extend_i32_s", "extend_i32_u"][random.below(2)], value(random, "i32", next)),
        5 if ty == "i32" => format!("(i32.wrap_i64 {})", value(random, "i64", next)),
        6 => {
            let op = ["div_u", "rem_u", "div_s", "rem_s"][random.below(4)];
            let d = 1 + random.below(300);
            format!("({ty}.{op} {} ({ty}.const {d}))", value(random, ty, next))
        }
        _ => {
            let op = ["add", "sub", "mul", "and", "or", "xor", "shl", "shr_s", "shr_u", "rotl", "rotr"][random.below(11)];
            format!("({ty}.{op} {} {})", value(random, ty, next), value(random, ty, next))
        }
    }
}
fn steps(random: &mut Random, out: &mut String, n: usize) {
    for _ in 0..n {
        let ty = ["i32", "i64"][random.below(2)];
        let v = value(random, ty, 3);
        let _ = if random.below(4) == 0 {
            let size = ["", "8", "16"][random.below(3)];
            writeln!(out, "({ty}.store{size} (i32.const {}) {v})", 3000 + random.below(24))
        } else {
            writeln!(out, "(local.set {} {v})", local(random, ty))
        };
    }
}

#[test]
fn random_programs_agree() {
    for seed in 0..400u64 {
        let mut random = Random(seed * 7919);
        let mut body = String::new();
        for i in 0..4 {
            let _ = writeln!(body, "(local.set {} (i32.load (i32.const {})))", 2 + i, 2048 + 4 * i);
            let _ = writeln!(body, "(local.set {} (i64.load (i32.const {})))", 6 + i, 2064 + 8 * i);
        }
        steps(&mut random, &mut body, 4);
        // A loop whose end is public, and a way that depends on its count
        let _ = writeln!(body, "(loop $again");
        steps(&mut random, &mut body, 2);
        let _ = writeln!(body, "(if (i32.and (local.get 10) (i32.const 1)) (then");
        steps(&mut random, &mut body, 1);
        let _ = writeln!(body, ") (else");
        steps(&mut random, &mut body, 1);
        let _ = writeln!(body, "))\n(local.set 10 (i32.add (local.get 10) (i32.const 1)))\n(br_if $again (i32.lt_u (local.get 10) (i32.const 3))))");
        for i in 0..4 {
            let _ = writeln!(body, "(i32.store (i32.const {}) (local.get {}))", 4096 + 4 * i, 2 + i);
            let _ = writeln!(body, "(i64.store (i32.const {}) (local.get {}))", 4112 + 8 * i, 6 + i);
        }
        let _ = writeln!(body, "(memory.copy (i32.const 4144) (i32.const 3000) (i32.const 32))");
        let text = format!("(func (export \"run\") (param i32 i32) (result i32) (local i32 i32 i32 i32 i64 i64 i64 i64 i32)\n{body}(i32.const 80))");
        let mut forms = Forms::new(module(&text), shape(&[32, 32, 32, 32, 64, 64, 64, 64], &[32, 32, 32, 32, 64, 64, 64, 64, 64, 64, 64, 64]));
        for _ in 0..8 {
            let given: Vec<u64> = (0..8).map(|i| random.number(if i < 4 { 32 } else { 64 })).collect();
            let wanted = forms.same(&given);
            assert_eq!(forms.plain(&given), wanted, "seed {seed}");
        }
    }
}
