;; Numbers. For each of 118 operations it prints a digest of its answers, 16 hexadecimal digits: over
;; every pair of 28 values at the edges (zeros, halves, bounds of the integers, infinities, NaN with
;; different bits, the smallest and the largest). Before that come the values things begin with.
(module
  (type $op (func (param $a i64) (param $b i64) (result i64)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1 2)
  (global $p (mut i32) (i32.const 8192))
  (global $g64 (mut f64) (f64.const 0))
  (global $g32 (mut f32) (f32.const 0))
  (table $free 2 2 funcref)
  (table $ops 118 118 funcref)
  (data (i32.const 32) "0123456789abcdef")
  (data (i32.const 1024) "\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\80\00\00\00\00\00\00\f0\3f\00\00\00\00\00\00\f0\bf\00\00\00\00\00\00\e0\3f\00\00\00\00\00\00\f8\3f\00\00\00\00\00\00\04\40\00\00\00\00\00\00\04\c0\9a\99\99\99\99\99\b9\3f\55\55\55\55\55\55\d5\3f\00\00\00\00\00\00\f0\7f\00\00\00\00\00\00\f0\ff\ff\ff\ff\ff\ff\ff\ef\7f\00\00\e0\ff\ff\ff\df\41\cd\cc\1c\00\00\00\e0\c1\00\00\f0\ff\ff\ff\ef\41\00\00\00\00\00\00\f0\41\ff\ff\ff\ff\ff\ff\df\43\00\00\00\00\00\00\e0\c3\ff\ff\ff\ff\ff\ff\ef\43\00\00\00\10\00\00\70\41\00\00\00\f0\ff\ff\ef\47\00\00\00\00\00\00\f8\7f\01\00\00\00\00\00\f0\7f\23\01\00\00\00\00\f8\ff\01\00\00\00\00\00\00\00\ff\ff\ff\ff\ff\ff\0f\00\01\00\00\00\00\00\a0\36")
  (data (i32.const 1280) "\00\00\00\00\00\00\00\00\00\00\00\80\00\00\00\00\00\00\80\3f\00\00\00\00\00\00\80\bf\00\00\00\00\00\00\00\3f\00\00\00\00\00\00\c0\3f\00\00\00\00\00\00\20\40\00\00\00\00\00\00\20\c0\00\00\00\00\cd\cc\cc\3d\00\00\00\00\ab\aa\aa\3e\00\00\00\00\00\00\80\7f\00\00\00\00\00\00\80\ff\00\00\00\00\ff\ff\ff\4e\00\00\00\00\00\00\00\cf\00\00\00\00\ff\ff\7f\4f\00\00\00\00\00\00\80\4f\00\00\00\00\ff\ff\ff\5e\00\00\00\00\ff\ff\7f\5f\00\00\00\00\01\00\00\4b\00\00\00\00\ff\ff\ff\4a\00\00\00\00\ff\ff\7f\7f\00\00\00\00\00\00\c0\7f\00\00\00\00\01\00\80\7f\00\00\00\00\23\01\c0\ff\00\00\00\00\01\00\00\00\00\00\00\00\ff\ff\7f\00\00\00\00\00\00\00\80\00\00\00\00\00\ff\ff\7f\ff\00\00\00\00")
  (data (i32.const 1536) "\00\00\00\00\00\00\00\00\01\00\00\00\00\00\00\00\02\00\00\00\00\00\00\00\07\00\00\00\00\00\00\00\1f\00\00\00\00\00\00\00\20\00\00\00\00\00\00\00\21\00\00\00\00\00\00\00\3f\00\00\00\00\00\00\00\40\00\00\00\00\00\00\00\41\00\00\00\00\00\00\00\ff\00\00\00\00\00\00\00\80\00\00\00\00\00\00\00\00\80\00\00\00\00\00\00\ff\ff\00\00\00\00\00\00\ff\ff\ff\7f\00\00\00\00\00\00\00\80\00\00\00\00\ff\ff\ff\ff\00\00\00\00\00\00\00\00\01\00\00\00\ff\ff\ff\ff\ff\ff\ff\7f\00\00\00\00\00\00\00\80\ff\ff\ff\ff\ff\ff\ff\ff\00\00\00\00\ff\ff\ff\ff\00\00\00\80\00\00\00\80\01\00\00\00\00\00\20\00\c0\ff\ff\7f\00\00\00\00\f0\de\bc\9a\78\56\34\12\00\fc\ff\ff\ff\ff\ff\ff\bf\ff\ff\ff\ff\ff\ff\ff")
  (data (i32.const 2048) "0000000000000000000000001111111111111111111111110122222222222222222222222222222222222222222222222222222222222222222201")
  (elem (table $ops) (i32.const 0) func $op0 $op1 $op2 $op3 $op4 $op5 $op6 $op7 $op8 $op9 $op10 $op11 $op12 $op13 $op14 $op15 $op16 $op17 $op18 $op19 $op20 $op21 $op22 $op23 $op24 $op25 $op26 $op27 $op28 $op29 $op30 $op31 $op32 $op33 $op34 $op35 $op36 $op37 $op38 $op39 $op40 $op41 $op42 $op43 $op44 $op45 $op46 $op47 $op48 $op49 $op50 $op51 $op52 $op53 $op54 $op55 $op56 $op57 $op58 $op59 $op60 $op61 $op62 $op63 $op64 $op65 $op66 $op67 $op68 $op69 $op70 $op71 $op72 $op73 $op74 $op75 $op76 $op77 $op78 $op79 $op80 $op81 $op82 $op83 $op84 $op85 $op86 $op87 $op88 $op89 $op90 $op91 $op92 $op93 $op94 $op95 $op96 $op97 $op98 $op99 $op100 $op101 $op102 $op103 $op104 $op105 $op106 $op107 $op108 $op109 $op110 $op111 $op112 $op113 $op114 $op115 $op116 $op117)
  (func $print (param $v i64) (local $i i32)
    (loop $next
      (i32.store8 (i32.add (global.get $p) (local.get $i))
        (i32.load8_u offset=32 (i32.wrap_i64 (i64.and (i64.shr_u (local.get $v) (i64.extend_i32_u (i32.sub (i32.const 60) (i32.mul (local.get $i) (i32.const 4))))) (i64.const 15)))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $next (i32.lt_u (local.get $i) (i32.const 16))))
    (i32.store8 (i32.add (global.get $p) (i32.const 16)) (i32.const 10))
    (global.set $p (i32.add (global.get $p) (i32.const 17))))
  (func $pass64 (param $a f64) (param $b f64) (result f64)
    (global.set $g64 (local.get $a)) (f64.store (i32.const 0) (global.get $g64))
    (select (f64.load (i32.const 0)) (local.get $b) (f64.eq (local.get $b) (local.get $b))))
  (func $pass32 (param $a f32) (param $b f32) (result f32)
    (global.set $g32 (local.get $a)) (f32.store (i32.const 0) (global.get $g32))
    (select (f32.load (i32.const 0)) (local.get $b) (f32.eq (local.get $b) (local.get $b))))
  (func $op0 (type $op) (param $a i64) (param $b i64) (result i64) (i64.reinterpret_f64 (f64.add (f64.reinterpret_i64 (local.get $a)) (f64.reinterpret_i64 (local.get $b))))) ;; f64.add
  (func $op1 (type $op) (param $a i64) (param $b i64) (result i64) (i64.reinterpret_f64 (f64.sub (f64.reinterpret_i64 (local.get $a)) (f64.reinterpret_i64 (local.get $b))))) ;; f64.sub
  (func $op2 (type $op) (param $a i64) (param $b i64) (result i64) (i64.reinterpret_f64 (f64.mul (f64.reinterpret_i64 (local.get $a)) (f64.reinterpret_i64 (local.get $b))))) ;; f64.mul
  (func $op3 (type $op) (param $a i64) (param $b i64) (result i64) (i64.reinterpret_f64 (f64.div (f64.reinterpret_i64 (local.get $a)) (f64.reinterpret_i64 (local.get $b))))) ;; f64.div
  (func $op4 (type $op) (param $a i64) (param $b i64) (result i64) (i64.reinterpret_f64 (f64.min (f64.reinterpret_i64 (local.get $a)) (f64.reinterpret_i64 (local.get $b))))) ;; f64.min
  (func $op5 (type $op) (param $a i64) (param $b i64) (result i64) (i64.reinterpret_f64 (f64.max (f64.reinterpret_i64 (local.get $a)) (f64.reinterpret_i64 (local.get $b))))) ;; f64.max
  (func $op6 (type $op) (param $a i64) (param $b i64) (result i64) (i64.reinterpret_f64 (f64.copysign (f64.reinterpret_i64 (local.get $a)) (f64.reinterpret_i64 (local.get $b))))) ;; f64.copysign
  (func $op7 (type $op) (param $a i64) (param $b i64) (result i64) (i64.reinterpret_f64 (f64.sqrt (f64.reinterpret_i64 (local.get $a))))) ;; f64.sqrt
  (func $op8 (type $op) (param $a i64) (param $b i64) (result i64) (i64.reinterpret_f64 (f64.ceil (f64.reinterpret_i64 (local.get $a))))) ;; f64.ceil
  (func $op9 (type $op) (param $a i64) (param $b i64) (result i64) (i64.reinterpret_f64 (f64.floor (f64.reinterpret_i64 (local.get $a))))) ;; f64.floor
  (func $op10 (type $op) (param $a i64) (param $b i64) (result i64) (i64.reinterpret_f64 (f64.trunc (f64.reinterpret_i64 (local.get $a))))) ;; f64.trunc
  (func $op11 (type $op) (param $a i64) (param $b i64) (result i64) (i64.reinterpret_f64 (f64.nearest (f64.reinterpret_i64 (local.get $a))))) ;; f64.nearest
  (func $op12 (type $op) (param $a i64) (param $b i64) (result i64) (i64.reinterpret_f64 (f64.abs (f64.reinterpret_i64 (local.get $a))))) ;; f64.abs
  (func $op13 (type $op) (param $a i64) (param $b i64) (result i64) (i64.reinterpret_f64 (f64.neg (f64.reinterpret_i64 (local.get $a))))) ;; f64.neg
  (func $op14 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (f64.eq (f64.reinterpret_i64 (local.get $a)) (f64.reinterpret_i64 (local.get $b))))) ;; f64.eq
  (func $op15 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (f64.ne (f64.reinterpret_i64 (local.get $a)) (f64.reinterpret_i64 (local.get $b))))) ;; f64.ne
  (func $op16 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (f64.lt (f64.reinterpret_i64 (local.get $a)) (f64.reinterpret_i64 (local.get $b))))) ;; f64.lt
  (func $op17 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (f64.gt (f64.reinterpret_i64 (local.get $a)) (f64.reinterpret_i64 (local.get $b))))) ;; f64.gt
  (func $op18 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (f64.le (f64.reinterpret_i64 (local.get $a)) (f64.reinterpret_i64 (local.get $b))))) ;; f64.le
  (func $op19 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (f64.ge (f64.reinterpret_i64 (local.get $a)) (f64.reinterpret_i64 (local.get $b))))) ;; f64.ge
  (func $op20 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.trunc_sat_f64_s (f64.reinterpret_i64 (local.get $a))))) ;; i32.trunc_sat_f64_s
  (func $op21 (type $op) (param $a i64) (param $b i64) (result i64) (i64.trunc_sat_f64_s (f64.reinterpret_i64 (local.get $a)))) ;; i64.trunc_sat_f64_s
  (func $op22 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.trunc_sat_f64_u (f64.reinterpret_i64 (local.get $a))))) ;; i32.trunc_sat_f64_u
  (func $op23 (type $op) (param $a i64) (param $b i64) (result i64) (i64.trunc_sat_f64_u (f64.reinterpret_i64 (local.get $a)))) ;; i64.trunc_sat_f64_u
  (func $op24 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.reinterpret_f32 (f32.add (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a))) (f32.reinterpret_i32 (i32.wrap_i64 (local.get $b))))))) ;; f32.add
  (func $op25 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.reinterpret_f32 (f32.sub (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a))) (f32.reinterpret_i32 (i32.wrap_i64 (local.get $b))))))) ;; f32.sub
  (func $op26 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.reinterpret_f32 (f32.mul (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a))) (f32.reinterpret_i32 (i32.wrap_i64 (local.get $b))))))) ;; f32.mul
  (func $op27 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.reinterpret_f32 (f32.div (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a))) (f32.reinterpret_i32 (i32.wrap_i64 (local.get $b))))))) ;; f32.div
  (func $op28 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.reinterpret_f32 (f32.min (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a))) (f32.reinterpret_i32 (i32.wrap_i64 (local.get $b))))))) ;; f32.min
  (func $op29 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.reinterpret_f32 (f32.max (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a))) (f32.reinterpret_i32 (i32.wrap_i64 (local.get $b))))))) ;; f32.max
  (func $op30 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.reinterpret_f32 (f32.copysign (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a))) (f32.reinterpret_i32 (i32.wrap_i64 (local.get $b))))))) ;; f32.copysign
  (func $op31 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.reinterpret_f32 (f32.sqrt (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a))))))) ;; f32.sqrt
  (func $op32 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.reinterpret_f32 (f32.ceil (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a))))))) ;; f32.ceil
  (func $op33 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.reinterpret_f32 (f32.floor (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a))))))) ;; f32.floor
  (func $op34 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.reinterpret_f32 (f32.trunc (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a))))))) ;; f32.trunc
  (func $op35 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.reinterpret_f32 (f32.nearest (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a))))))) ;; f32.nearest
  (func $op36 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.reinterpret_f32 (f32.abs (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a))))))) ;; f32.abs
  (func $op37 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.reinterpret_f32 (f32.neg (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a))))))) ;; f32.neg
  (func $op38 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (f32.eq (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a))) (f32.reinterpret_i32 (i32.wrap_i64 (local.get $b)))))) ;; f32.eq
  (func $op39 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (f32.ne (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a))) (f32.reinterpret_i32 (i32.wrap_i64 (local.get $b)))))) ;; f32.ne
  (func $op40 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (f32.lt (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a))) (f32.reinterpret_i32 (i32.wrap_i64 (local.get $b)))))) ;; f32.lt
  (func $op41 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (f32.gt (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a))) (f32.reinterpret_i32 (i32.wrap_i64 (local.get $b)))))) ;; f32.gt
  (func $op42 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (f32.le (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a))) (f32.reinterpret_i32 (i32.wrap_i64 (local.get $b)))))) ;; f32.le
  (func $op43 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (f32.ge (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a))) (f32.reinterpret_i32 (i32.wrap_i64 (local.get $b)))))) ;; f32.ge
  (func $op44 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.trunc_sat_f32_s (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a)))))) ;; i32.trunc_sat_f32_s
  (func $op45 (type $op) (param $a i64) (param $b i64) (result i64) (i64.trunc_sat_f32_s (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a))))) ;; i64.trunc_sat_f32_s
  (func $op46 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.trunc_sat_f32_u (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a)))))) ;; i32.trunc_sat_f32_u
  (func $op47 (type $op) (param $a i64) (param $b i64) (result i64) (i64.trunc_sat_f32_u (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a))))) ;; i64.trunc_sat_f32_u
  (func $op48 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.reinterpret_f32 (f32.demote_f64 (f64.reinterpret_i64 (local.get $a)))))) ;; f32.demote_f64
  (func $op49 (type $op) (param $a i64) (param $b i64) (result i64) (i64.reinterpret_f64 (f64.promote_f32 (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a)))))) ;; f64.promote_f32
  (func $op50 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.reinterpret_f32 (f32.convert_i32_s (i32.wrap_i64 (local.get $a)))))) ;; f32.convert_i32_s
  (func $op51 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.reinterpret_f32 (f32.convert_i64_s (local.get $a))))) ;; f32.convert_i64_s
  (func $op52 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.reinterpret_f32 (f32.convert_i32_u (i32.wrap_i64 (local.get $a)))))) ;; f32.convert_i32_u
  (func $op53 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.reinterpret_f32 (f32.convert_i64_u (local.get $a))))) ;; f32.convert_i64_u
  (func $op54 (type $op) (param $a i64) (param $b i64) (result i64) (i64.reinterpret_f64 (f64.convert_i32_s (i32.wrap_i64 (local.get $a))))) ;; f64.convert_i32_s
  (func $op55 (type $op) (param $a i64) (param $b i64) (result i64) (i64.reinterpret_f64 (f64.convert_i64_s (local.get $a)))) ;; f64.convert_i64_s
  (func $op56 (type $op) (param $a i64) (param $b i64) (result i64) (i64.reinterpret_f64 (f64.convert_i32_u (i32.wrap_i64 (local.get $a))))) ;; f64.convert_i32_u
  (func $op57 (type $op) (param $a i64) (param $b i64) (result i64) (i64.reinterpret_f64 (f64.convert_i64_u (local.get $a)))) ;; f64.convert_i64_u
  (func $op58 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.add (i32.wrap_i64 (local.get $a)) (i32.wrap_i64 (local.get $b))))) ;; i32.add
  (func $op59 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.sub (i32.wrap_i64 (local.get $a)) (i32.wrap_i64 (local.get $b))))) ;; i32.sub
  (func $op60 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.mul (i32.wrap_i64 (local.get $a)) (i32.wrap_i64 (local.get $b))))) ;; i32.mul
  (func $op61 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.and (i32.wrap_i64 (local.get $a)) (i32.wrap_i64 (local.get $b))))) ;; i32.and
  (func $op62 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.or (i32.wrap_i64 (local.get $a)) (i32.wrap_i64 (local.get $b))))) ;; i32.or
  (func $op63 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.xor (i32.wrap_i64 (local.get $a)) (i32.wrap_i64 (local.get $b))))) ;; i32.xor
  (func $op64 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.shl (i32.wrap_i64 (local.get $a)) (i32.wrap_i64 (local.get $b))))) ;; i32.shl
  (func $op65 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.shr_s (i32.wrap_i64 (local.get $a)) (i32.wrap_i64 (local.get $b))))) ;; i32.shr_s
  (func $op66 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.shr_u (i32.wrap_i64 (local.get $a)) (i32.wrap_i64 (local.get $b))))) ;; i32.shr_u
  (func $op67 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.rotl (i32.wrap_i64 (local.get $a)) (i32.wrap_i64 (local.get $b))))) ;; i32.rotl
  (func $op68 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.rotr (i32.wrap_i64 (local.get $a)) (i32.wrap_i64 (local.get $b))))) ;; i32.rotr
  (func $op69 (type $op) (param $a i64) (param $b i64) (result i64) (if (result i64) (i32.or (i32.eqz (i32.wrap_i64 (local.get $b))) (i32.and (i32.eq (i32.wrap_i64 (local.get $a)) (i32.const 0x80000000)) (i32.eq (i32.wrap_i64 (local.get $b)) (i32.const -1)))) (then (i64.const 0)) (else (i64.extend_i32_u (i32.div_s (i32.wrap_i64 (local.get $a)) (i32.wrap_i64 (local.get $b))))))) ;; i32.div_s
  (func $op70 (type $op) (param $a i64) (param $b i64) (result i64) (if (result i64) (i32.eqz (i32.wrap_i64 (local.get $b))) (then (i64.const 0)) (else (i64.extend_i32_u (i32.div_u (i32.wrap_i64 (local.get $a)) (i32.wrap_i64 (local.get $b))))))) ;; i32.div_u
  (func $op71 (type $op) (param $a i64) (param $b i64) (result i64) (if (result i64) (i32.eqz (i32.wrap_i64 (local.get $b))) (then (i64.const 0)) (else (i64.extend_i32_u (i32.rem_u (i32.wrap_i64 (local.get $a)) (i32.wrap_i64 (local.get $b))))))) ;; i32.rem_u
  (func $op72 (type $op) (param $a i64) (param $b i64) (result i64) (if (result i64) (i32.eqz (i32.wrap_i64 (local.get $b))) (then (i64.const 0)) (else (i64.extend_i32_u (i32.rem_s (i32.wrap_i64 (local.get $a)) (i32.wrap_i64 (local.get $b))))))) ;; i32.rem_s
  (func $op73 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.clz (i32.wrap_i64 (local.get $a))))) ;; i32.clz
  (func $op74 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.ctz (i32.wrap_i64 (local.get $a))))) ;; i32.ctz
  (func $op75 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.popcnt (i32.wrap_i64 (local.get $a))))) ;; i32.popcnt
  (func $op76 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.extend8_s (i32.wrap_i64 (local.get $a))))) ;; i32.extend8_s
  (func $op77 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.extend16_s (i32.wrap_i64 (local.get $a))))) ;; i32.extend16_s
  (func $op78 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.lt_s (i32.wrap_i64 (local.get $a)) (i32.wrap_i64 (local.get $b))))) ;; i32.lt_s
  (func $op79 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.lt_u (i32.wrap_i64 (local.get $a)) (i32.wrap_i64 (local.get $b))))) ;; i32.lt_u
  (func $op80 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.gt_s (i32.wrap_i64 (local.get $a)) (i32.wrap_i64 (local.get $b))))) ;; i32.gt_s
  (func $op81 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.gt_u (i32.wrap_i64 (local.get $a)) (i32.wrap_i64 (local.get $b))))) ;; i32.gt_u
  (func $op82 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.le_s (i32.wrap_i64 (local.get $a)) (i32.wrap_i64 (local.get $b))))) ;; i32.le_s
  (func $op83 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.le_u (i32.wrap_i64 (local.get $a)) (i32.wrap_i64 (local.get $b))))) ;; i32.le_u
  (func $op84 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.ge_s (i32.wrap_i64 (local.get $a)) (i32.wrap_i64 (local.get $b))))) ;; i32.ge_s
  (func $op85 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.ge_u (i32.wrap_i64 (local.get $a)) (i32.wrap_i64 (local.get $b))))) ;; i32.ge_u
  (func $op86 (type $op) (param $a i64) (param $b i64) (result i64) (i64.add (local.get $a) (local.get $b))) ;; i64.add
  (func $op87 (type $op) (param $a i64) (param $b i64) (result i64) (i64.sub (local.get $a) (local.get $b))) ;; i64.sub
  (func $op88 (type $op) (param $a i64) (param $b i64) (result i64) (i64.mul (local.get $a) (local.get $b))) ;; i64.mul
  (func $op89 (type $op) (param $a i64) (param $b i64) (result i64) (i64.and (local.get $a) (local.get $b))) ;; i64.and
  (func $op90 (type $op) (param $a i64) (param $b i64) (result i64) (i64.or (local.get $a) (local.get $b))) ;; i64.or
  (func $op91 (type $op) (param $a i64) (param $b i64) (result i64) (i64.xor (local.get $a) (local.get $b))) ;; i64.xor
  (func $op92 (type $op) (param $a i64) (param $b i64) (result i64) (i64.shl (local.get $a) (local.get $b))) ;; i64.shl
  (func $op93 (type $op) (param $a i64) (param $b i64) (result i64) (i64.shr_s (local.get $a) (local.get $b))) ;; i64.shr_s
  (func $op94 (type $op) (param $a i64) (param $b i64) (result i64) (i64.shr_u (local.get $a) (local.get $b))) ;; i64.shr_u
  (func $op95 (type $op) (param $a i64) (param $b i64) (result i64) (i64.rotl (local.get $a) (local.get $b))) ;; i64.rotl
  (func $op96 (type $op) (param $a i64) (param $b i64) (result i64) (i64.rotr (local.get $a) (local.get $b))) ;; i64.rotr
  (func $op97 (type $op) (param $a i64) (param $b i64) (result i64) (if (result i64) (i32.or (i64.eqz (local.get $b)) (i32.and (i64.eq (local.get $a) (i64.const 0x8000000000000000)) (i64.eq (local.get $b) (i64.const -1)))) (then (i64.const 0)) (else (i64.div_s (local.get $a) (local.get $b))))) ;; i64.div_s
  (func $op98 (type $op) (param $a i64) (param $b i64) (result i64) (if (result i64) (i64.eqz (local.get $b)) (then (i64.const 0)) (else (i64.div_u (local.get $a) (local.get $b))))) ;; i64.div_u
  (func $op99 (type $op) (param $a i64) (param $b i64) (result i64) (if (result i64) (i64.eqz (local.get $b)) (then (i64.const 0)) (else (i64.rem_u (local.get $a) (local.get $b))))) ;; i64.rem_u
  (func $op100 (type $op) (param $a i64) (param $b i64) (result i64) (if (result i64) (i64.eqz (local.get $b)) (then (i64.const 0)) (else (i64.rem_s (local.get $a) (local.get $b))))) ;; i64.rem_s
  (func $op101 (type $op) (param $a i64) (param $b i64) (result i64) (i64.clz (local.get $a))) ;; i64.clz
  (func $op102 (type $op) (param $a i64) (param $b i64) (result i64) (i64.ctz (local.get $a))) ;; i64.ctz
  (func $op103 (type $op) (param $a i64) (param $b i64) (result i64) (i64.popcnt (local.get $a))) ;; i64.popcnt
  (func $op104 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend8_s (local.get $a))) ;; i64.extend8_s
  (func $op105 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend16_s (local.get $a))) ;; i64.extend16_s
  (func $op106 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i64.lt_s (local.get $a) (local.get $b)))) ;; i64.lt_s
  (func $op107 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i64.lt_u (local.get $a) (local.get $b)))) ;; i64.lt_u
  (func $op108 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i64.gt_s (local.get $a) (local.get $b)))) ;; i64.gt_s
  (func $op109 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i64.gt_u (local.get $a) (local.get $b)))) ;; i64.gt_u
  (func $op110 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i64.le_s (local.get $a) (local.get $b)))) ;; i64.le_s
  (func $op111 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i64.le_u (local.get $a) (local.get $b)))) ;; i64.le_u
  (func $op112 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i64.ge_s (local.get $a) (local.get $b)))) ;; i64.ge_s
  (func $op113 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i64.ge_u (local.get $a) (local.get $b)))) ;; i64.ge_u
  (func $op114 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend32_s (local.get $a))) ;; i64.extend32_s
  (func $op115 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_s (i32.wrap_i64 (local.get $a)))) ;; i64.extend_i32_s
  (func $op116 (type $op) (param $a i64) (param $b i64) (result i64) (i64.reinterpret_f64 (call $pass64 (f64.reinterpret_i64 (local.get $a)) (f64.reinterpret_i64 (local.get $b))))) ;; f64 kept
  (func $op117 (type $op) (param $a i64) (param $b i64) (result i64) (i64.extend_i32_u (i32.reinterpret_f32 (call $pass32 (f32.reinterpret_i32 (i32.wrap_i64 (local.get $a))) (f32.reinterpret_i32 (i32.wrap_i64 (local.get $b))))))) ;; f32 kept
  (func (export "_start") (local $i32 i32) (local $i64 i64) (local $f32 f32) (local $f64 f64) (local $ref funcref)
    (local $op i32) (local $a i32) (local $b i32) (local $from i32) (local $sum i64)
    ;; locals, a reference, a table's entry, memory nobody wrote and memory it grew by
    (call $print (i64.extend_i32_u (local.get $i32))) (call $print (local.get $i64))
    (call $print (i64.reinterpret_f64 (f64.copysign (f64.const 1) (local.get $f64))))
    (call $print (i64.extend_i32_u (i32.reinterpret_f32 (f32.copysign (f32.const 1) (local.get $f32)))))
    (call $print (i64.extend_i32_u (ref.is_null (local.get $ref)))) (call $print (i64.extend_i32_u (ref.is_null (table.get $free (i32.const 1)))))
    (call $print (i64.load (i32.const 65528))) (call $print (i64.extend_i32_u (memory.grow (i32.const 1)))) (call $print (i64.load (i32.const 65532)))
    ;; numbers written in the program with bits of their own, and an access at an odd place
    (call $print (i64.reinterpret_f64 (f64.const nan:0x123))) (call $print (i64.extend_i32_u (i32.reinterpret_f32 (f32.const -nan:0x123))))
    (i64.store (i32.const 3) (i64.const 0x0102030405060708)) (call $print (i64.load16_s (i32.const 5))) (call $print (i64.extend_i32_u (i32.load (i32.const 1))))
    (loop $each
      (local.set $from (i32.add (i32.const 1024) (i32.mul (i32.const 256) (i32.sub (i32.load8_u offset=2048 (local.get $op)) (i32.const 48)))))
      (local.set $sum (i64.const 0)) (local.set $a (i32.const 0))
      (loop $first
        (local.set $b (i32.const 0))
        (loop $second
          (local.set $sum (i64.xor (i64.mul (i64.rotl (local.get $sum) (i64.const 7)) (i64.const 0x100000001b3))
            (call_indirect $ops (type $op) (i64.load (i32.add (local.get $from) (local.get $a))) (i64.load (i32.add (local.get $from) (local.get $b))) (local.get $op))))
          (br_if $second (i32.lt_u (local.tee $b (i32.add (local.get $b) (i32.const 8))) (i32.const 224))))
        (br_if $first (i32.lt_u (local.tee $a (i32.add (local.get $a) (i32.const 8))) (i32.const 224))))
      (call $print (local.get $sum))
      (br_if $each (i32.lt_u (local.tee $op (i32.add (local.get $op) (i32.const 1))) (i32.const 118))))
    (i32.store (i32.const 0) (i32.const 8192)) (i32.store (i32.const 4) (i32.sub (global.get $p) (i32.const 8192)))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))
