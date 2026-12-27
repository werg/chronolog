;; Asks for content by its hash. Each argument that begins with a letter and a colon is a request, the others are only said:
;; g: a reference or a hash, whose content it prints; p: bytes that it keeps; l: a list of hashes, with which it keeps its last bytes
;; again; m: gets what it kept last; q: a question to the topic `t`; s: a request to chronolog_proc.spawn;
;; w: a write to the topic `t`. A line each, of the answer or its negative number.
(module
  (import "wasi_snapshot_preview1" "args_sizes_get" (func $sizes (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "args_get" (func $args (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "chronolog_proc" "cas_get" (func $get (param i32 i32 i32 i32) (result i32)))
  (import "chronolog_proc" "cas_put" (func $put (param i32 i32 i32 i32 i32) (result i32)))
  (import "chronolog_proc" "log_query" (func $ask (param i32 i32 i32 i32 i32 i32) (result i32)))
  (import "chronolog_proc" "spawn" (func $spawn (param i32 i32 i32 i32) (result i32)))
  (import "chronolog_proc" "topic_write" (func $stage (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 4 4)
  (data (i32.const 48) "t")
  (func $print (param $at i32) (param $n i32)
    (if (i32.lt_s (local.get $n) (i32.const 0)) (then
      (i32.store8 (i32.const 40) (i32.const 45)) (i32.store8 (i32.const 41) (i32.sub (i32.const 48) (local.get $n)))
      (local.set $at (i32.const 40)) (local.set $n (i32.const 2))))
    (i32.store8 (i32.add (local.get $at) (local.get $n)) (i32.const 10))
    (i32.store (i32.const 0) (local.get $at)) (i32.store (i32.const 4) (i32.add (local.get $n) (i32.const 1)))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
  (func $len (param $at i32) (result i32) (local $n i32)
    (loop $more (if (i32.load8_u (i32.add (local.get $at) (local.get $n))) (then
      (local.set $n (i32.add (local.get $n) (i32.const 1))) (br $more))))
    (local.get $n))
  ;; its arguments are at 65536, the hash of what it kept last at 64, where answers go 131072
  (func (export "_start") (local $i i32) (local $at i32) (local $n i32) (local $what i32) (local $bytes i32) (local $size i32)
    (drop (call $sizes (i32.const 16) (i32.const 20)))
    (drop (call $args (i32.const 1024) (i32.const 65536)))
    (loop $next
      (local.set $at (i32.load (i32.add (i32.const 1024) (i32.mul (local.get $i) (i32.const 4)))))
      (local.set $what (i32.load8_u (local.get $at)))
      (local.set $n (call $len (local.get $at)))
      (if (i32.and (i32.gt_u (local.get $n) (i32.const 1)) (i32.eq (i32.load8_u (i32.add (local.get $at) (i32.const 1))) (i32.const 58))) (then
        (local.set $at (i32.add (local.get $at) (i32.const 2))) (local.set $n (i32.sub (local.get $n) (i32.const 2)))
        (if (i32.eq (local.get $what) (i32.const 103)) (then
          (call $print (i32.const 131072) (call $get (local.get $at) (local.get $n) (i32.const 131072) (i32.const 65536)))))
        (if (i32.eq (local.get $what) (i32.const 112)) (then
          (local.set $bytes (local.get $at)) (local.set $size (local.get $n))
          (call $print (i32.const 64) (call $put (local.get $at) (local.get $n) (i32.const 0) (i32.const 0) (i32.const 64)))))
        (if (i32.eq (local.get $what) (i32.const 108)) (then
          (call $print (i32.const 64) (call $put (local.get $bytes) (local.get $size) (local.get $at) (local.get $n) (i32.const 64)))))
        (if (i32.eq (local.get $what) (i32.const 109)) (then
          (call $print (i32.const 131072) (call $get (i32.const 64) (i32.const 64) (i32.const 131072) (i32.const 65536)))))
        (if (i32.eq (local.get $what) (i32.const 113)) (then
          (call $print (i32.const 131072) (call $ask (i32.const 48) (i32.const 1) (local.get $at) (local.get $n) (i32.const 131072) (i32.const 65536)))))
        (if (i32.eq (local.get $what) (i32.const 119)) (then
          (call $print (i32.const 48) (call $stage (i32.const 48) (i32.const 1) (local.get $at) (local.get $n)))))
        (if (i32.eq (local.get $what) (i32.const 115)) (then
          (call $print (i32.const 131072) (call $spawn (local.get $at) (local.get $n) (i32.const 131072) (i32.const 65536)))))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $next (i32.lt_u (local.get $i) (i32.load (i32.const 16)))))))
