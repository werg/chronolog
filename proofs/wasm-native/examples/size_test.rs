use chronolog_wasm_native::{sizes::{Kind, class_for, of_class}, stated::{self, Question}};
fn main() {
    let body = r#"(local $n i32) (local $a i64)
      (drop (call $size (i32.const 0) (i32.const 4)))
      (local.set $n (i32.load (i32.const 4)))
      (loop $l
        (local.set $a (i64.div_u (i64.mul (local.get $a) (i64.const 77)) (i64.const 3)))
        (br_if $l (i32.gt_s (local.tee $n (i32.sub (local.get $n) (i32.const 1))) (i32.const 0))))"#;
    let module = wat::parse_str(format!(r#"(module (import "wasi_snapshot_preview1" "args_sizes_get" (func $size (param i32 i32) (result i32))) (memory (export "memory") 1) (func (export "_start") {body}))"#)).unwrap();
    let program = stated::program(&module).unwrap();
    let of = |n: usize| Question { salt: [1; 32], args: vec![vec![b'x'; n]], max_fuel: 1 << 30, max_memory: 1 << 20, ..Default::default() };
    let rows: Vec<Vec<(&str, usize)>> = [3, 300].map(|n| stated::run(&program, None, &of(n), 1 << 24).unwrap().0.n_rows()).into();
    let table = of_class(Kind::Known, 24, 1);
    println!("{:<16} {:>8} {:>8} {:>10} needs", "table", "3", "300", "at 24");
    for (i, (a, b)) in rows[0].iter().zip(&rows[1]).enumerate() {
        let need = |n: usize| (20..=30).find(|c| of_class(Kind::Known, *c, 1)[i].is_none_or(|log| n <= 1 << log));
        println!("{:<16} {:>8} {:>8} {:>10} {:?} {:?}", a.0, a.1, b.1, table[i].map_or(0, |l| 1usize << l), need(a.1), need(b.1));
    }
    for r in &rows { let r: Vec<usize> = r.iter().map(|r| r.1).collect(); println!("{:?}", class_for(Kind::Known, &r, 0, 1 << 24).unwrap()); }
}
