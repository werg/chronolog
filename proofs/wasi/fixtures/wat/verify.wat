;; Imports and calls `chronolog_proc.zk_verify`: the metering rewriter accepts the import in both
;; engines (else the reference would prove a false `module_rejected`), and the call is outside
;; posix/v1: not provable.
(module
  (import "chronolog_proc" "zk_verify" (func $v (param i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func (export "_start") (drop (call $v (i32.const 0) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)))))
