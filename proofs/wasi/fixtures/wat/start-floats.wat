;; Starts with numbers of each kind it can be given and exits with a digit for each: a floating-point
;; number that is NaN counts 1 and 2, an integer that is 0 counts 4.
(module
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1 1)
  (func (export "_start") (param $a f32) (param $b f64) (param $c i32)
    (call $exit (i32.add (i32.add
      (f32.ne (local.get $a) (local.get $a))
      (i32.mul (i32.const 2) (f64.ne (local.get $b) (local.get $b))))
      (i32.mul (i32.const 4) (i32.eqz (local.get $c)))))))
