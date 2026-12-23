// A loop that calls and touches memory (an interpreter's shape), stopped after a third and resumed in a fresh instance
import { createRequire } from 'node:module'
const require = createRequire(new URL('../../packages/materializer/package.json', import.meta.url))
const binaryen = (await import(require.resolve('binaryen'))).default
const exnref = WebAssembly.validate(new Uint8Array([0,97,115,109,1,0,0,0,1,4,1,96,0,0,3,2,1,0,10,14,1,12,0,2,105,31,64,1,3,0,11,0,11,26,11]))
const legacy = WebAssembly.validate(new Uint8Array([0,97,115,109,1,0,0,0,1,4,1,96,0,0,3,2,1,0,10,8,1,6,0,6,64,25,11,11]))
console.log({ node: process.version, v8: process.versions.v8, exnref, legacy })
const decl = own => `(type $op (func (param i32 i32) (result i32)))
 (tag $pause (export "pause"))
 (memory (export "memory") 4 4) (memory $fr (export "frames") 1 1)
 (global $fuel (export "fuel") (mut i64) (i64.const 0)) (global $slice (export "slice") (mut i64) (i64.const 0))
 (table (export "table") 2 funcref) (elem (i32.const 0) $add $xor)
 (func $add (type $op) (i32.add (local.get 0) (i32.const 3))) (func $xor (type $op) (i32.store (i32.const 64) (local.get 0)) (i32.xor (local.get 0) (i32.load (i32.const 64))) (drop) (i32.xor (local.get 0) (i32.const 5)))`
const imports = `(type $op (func (param i32 i32) (result i32)))
 (import "n" "pause" (tag $pause)) (import "n" "memory" (memory 4 4)) (import "n" "frames" (memory $fr 1 1))
 (import "n" "fuel" (global $fuel (mut i64))) (import "n" "slice" (global $slice (mut i64))) (import "n" "table" (table 2 funcref))`
const save = `(i32.store $fr (i32.const 4) (local.get $i)) (i32.store $fr (i32.const 8) (local.get $s))`
const charge = `(local.set $f (i64.sub (local.get $f) (i64.const 20)))`
const work = `(local.set $a (i32.and (i32.mul (local.get $i) (i32.const 68)) (i32.const 262140)))
 (i32.store (local.get $a) (i32.add (i32.load (local.get $a)) (local.get $i)))
 (global.set $fuel (local.get $f))
 (local.set $s (call_indirect (type $op) (local.get $s) (i32.const 1) (i32.and (local.get $i) (i32.const 1))))
 (local.set $f (global.get $fuel))`
const next = `(br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 30000000)))`
const locals = `(local $i i32) (local $s i32) (local $a i32) (local $f i64)`
const end = `(i32.store (i32.const 0) (local.get $s))`
const stop = `(if (i64.le_s (local.get $f) (global.get $slice)) (then (global.set $fuel (local.get $f)) (throw $pause)))`
const normal = `(func $run (export "run") ${locals} (local.set $f (global.get $fuel)) (try (do (loop $l ${stop} ${charge} ${work} ${next}) ${end}) (catch $pause ${save} (rethrow 0))))`
// the resume copy: enters the loop at its stop
const resumed = `(func $resume (export "resume") ${locals} (local $site i32) (local.set $f (global.get $fuel)) (local.set $i (i32.load $fr (i32.const 4))) (local.set $s (i32.load $fr (i32.const 8))) (local.set $site (i32.const 1))
 (try (do (loop $l (block $in (br_if $in (local.get $site)) ${stop}) (local.set $site (i32.const 0)) ${charge} ${work} ${next}) ${end}) (catch $pause ${save} (rethrow 0))))`
// one copy only: enters or resumes by a flag
const both = `(func $run (export "run") (param $site i32) ${locals} (local.set $f (global.get $fuel)) (if (local.get $site) (then (local.set $i (i32.load $fr (i32.const 4))) (local.set $s (i32.load $fr (i32.const 8)))))
 (try (do (loop $l (block $in (br_if $in (local.get $site)) ${stop}) (local.set $site (i32.const 0)) ${charge} ${work} ${next}) ${end}) (catch $pause ${save} (rethrow 0))))`
const plain = `(func (export "run") ${locals} (loop $l ${work.replace(/\(global.set \$fuel \(local.get \$f\)\)|\(local.set \$f \(global.get \$fuel\)\)/g, '')} ${next}) ${end})`
const make = t => { const m = binaryen.parseText(`(module ${t})`); m.setFeatures(binaryen.Features.All); if (!m.validate()) throw new Error('invalid'); const b = m.emitBinary(); m.dispose(); return new WebAssembly.Module(b) }
const M = { plain: make(decl() + plain), two: make(decl() + normal + resumed), one: make(decl() + both), res: make(imports + resumed) }
const time = f => { const t = performance.now(); try { f() } catch (e) { if (!(e instanceof WebAssembly.Exception)) throw e } return performance.now() - t }
const T = 1n << 50n
const rows = {}
const put = (k, ms, e) => { rows[k] = [Math.min(rows[k]?.[0] ?? Infinity, ms), new Uint32Array(e.memory.buffer)[0], T - (e.fuel?.value ?? T)] }
for (let round = 0; round < 6; round++) {
  { const e = new WebAssembly.Instance(M.plain).exports; e.fuel.value = T; put('plain', time(() => e.run()), e) }
  { const e = new WebAssembly.Instance(M.two).exports; e.fuel.value = T; put('new design, no stop', time(() => e.run()), e) }
  { const e = new WebAssembly.Instance(M.one).exports; e.fuel.value = T; put('one copy with a flag, no stop', time(() => e.run(0)), e) }
  for (const kind of ['same module', 'module of its own']) {
    const a = new WebAssembly.Instance(M.two).exports; a.fuel.value = T; a.slice.value = T - 200_000_000n; const first = time(() => a.run())
    const b = new WebAssembly.Instance(M.two).exports; b.fuel.value = a.fuel.value
    new Uint8Array(b.memory.buffer).set(new Uint8Array(a.memory.buffer)); new Uint8Array(b.frames.buffer).set(new Uint8Array(a.frames.buffer))
    const r = kind === 'same module' ? b : new WebAssembly.Instance(M.res, { n: b }).exports
    put(`stopped after a third, resumed: ${kind}`, first + time(() => r.resume()), b)
  }
}
for (const [k, [ms, s, fuel]] of Object.entries(rows)) console.log(k.padEnd(52), ms.toFixed(1).padStart(7), 'ms  result', s, ' fuel', fuel)
