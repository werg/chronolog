// Hand-written forms of the checks a job's program carries (docs/OWN_PAUSING.md): what each costs.
//   node bench/pausing/checks.mjs [part of a name]
import { createRequire } from 'node:module'
const require = createRequire(new URL('../../packages/materializer/package.json', import.meta.url))
const binaryen = (await import(require.resolve('binaryen'))).default
const N = 32
const head = `(module (type $v (func)) (type $f1 (func (param i32) (result i32))) (type $f2 (func (param i32 i32) (result i32)))
 (import "h" "miss" (func $miss (param i32))) (import "h" "poll" (func $poll))
 (tag $pause) (memory (export "memory") 4 4) (memory $res 1 1) (memory $fr 1 1)
 (global $fuel (export "fuel") (mut i64) (i64.const 0)) (global $slice (export "slice") (mut i64) (i64.const 0)) (global $depth (export "depth") (mut i32) (i32.const 0)) (global $state (export "state") (mut i32) (i32.const 0))
 `
// charge styles
const chargeG = c => `(global.set $fuel (i64.sub (global.get $fuel) (i64.const ${c}))) (if (i64.lt_s (global.get $fuel) (i64.const 0)) (then (unreachable)))`
const chargeL = c => `(local.set $f (i64.sub (local.get $f) (i64.const ${c}))) (global.set $fuel (local.get $f)) (if (i64.lt_s (local.get $f) (i64.const 0)) (then (unreachable)))`
const chargeR = c => `(local.set $f (i64.sub (local.get $f) (i64.const ${c}))) (if (i64.lt_s (local.get $f) (i64.const 0)) (then (global.set $fuel (local.get $f)) (unreachable)))`
const sliceG = `(if (i64.le_s (global.get $fuel) (global.get $slice)) (then (call $poll)))`
const sliceL = `(if (i64.le_s (local.get $f) (global.get $slice)) (then (call $poll)))`
const enter = `(global.set $depth (i32.add (global.get $depth) (i32.const 1))) (if (i32.gt_u (global.get $depth) (i32.const 336)) (then (unreachable)))`
const leave = `(global.set $depth (i32.sub (global.get $depth) (i32.const 1)))`
const get = `(local.set $f (global.get $fuel))`
const n1 = `(i32.sub (local.get 0) (i32.const 1))`, n2 = `(i32.sub (local.get 0) (i32.const 2))`
const V = {}
const wrap = (fib, call, extra = '') => `${head} ${extra} ${fib} (func (export "run") ${call}))`
V['calls plain'] = wrap(`(func $fib (param i32) (result i32) (if (result i32) (i32.lt_s (local.get 0) (i32.const 2)) (then (local.get 0)) (else (i32.add (call $fib ${n1}) (call $fib ${n2})))))`, `(drop (call $fib (i32.const ${N})))`)
const body = (charge, pre, call, post, after, slice, en, le) => `(local $f i64) (local $a i32) (local $b i32) (local $site i32) ${pre} ${en} ${slice} ${charge(4)}
 (if (i32.lt_s (local.get 0) (i32.const 2)) (then ${charge(1)} (local.set $b (local.get 0))) (else ${charge(4)} ${call('$a', n1, 1)} ${after} ${call('$b', n2, 2)} ${after} (local.set $b (i32.add (local.get $a) (local.get $b))))) ${after === '' ? '' : ''} ${charge(1)} ${le} ${post} (local.get $b)`
const c1 = (r, a) => `(local.set ${r} (call $fib ${a}))`
const cd = (r, a) => `(local.set ${r} (call $fib ${a} (i32.add (local.get 1) (i32.const 1))))`
const P1 = '(param i32) (result i32)', P2 = '(param i32 i32) (result i32)', dcheck = `(if (i32.gt_u (local.get 1) (i32.const 336)) (then (unreachable)))`
V['calls today'] = wrap(`(func $fib ${P1} ${body(chargeG, '', c1, '', '', sliceG, enter, leave)})`, `(drop (call $fib (i32.const ${N})))`)
V['calls fuel local+store'] = wrap(`(func $fib ${P1} ${body(chargeL, get, c1, '', get, sliceL, enter, leave)})`, `(drop (call $fib (i32.const ${N})))`)
V['calls ... depth param'] = wrap(`(func $fib ${P2} ${body(chargeL, get, cd, '', get, sliceL, dcheck, '')})`, `(drop (call $fib (i32.const ${N}) (i32.const 0)))`)
const flush = '(global.set $fuel (local.get $f))'
V['calls ... store before calls only'] = wrap(`(func $fib ${P2} ${body(chargeR, get, (r, a, s) => flush + cd(r, a), flush, get, sliceL, dcheck, '')})`, `(drop (call $fib (i32.const ${N}) (i32.const 0)))`)
const save = `(i32.store $fr (i32.const 0) (local.get $site)) (i32.store $fr (i32.const 4) (local.get 0)) (i32.store $fr (i32.const 8) (local.get $a))`
const withTry = (b) => `(try (result i32) (do ${b}) (catch $pause ${save} (rethrow 0)))`
const decl = `(local $f i64) (local $a i32) (local $b i32) (local $site i32)`
const site = s => `(local.set $site (i32.const ${s}))`
const strip = b => b.replace(decl, '')
V['calls ... + exception pause'] = wrap(`(func $fib ${P2} ${decl} ${withTry(strip(body(chargeR, get, (r, a, s) => flush + site(s) + cd(r, a), flush, get, sliceL, dcheck, '')))})`, `(drop (call $fib (i32.const ${N}) (i32.const 0)))`)
const cdT = (r, a, s) => `(try (do ${cd(r, a)}) (catch $pause ${site(s)} ${save} (rethrow 0)))`
V['calls ... + exception per call'] = wrap(`(func $fib ${P2} ${body(chargeR, get, (r, a, s) => flush + cdT(r, a, s), flush, get, sliceL, dcheck, '')})`, `(drop (call $fib (i32.const ${N}) (i32.const 0)))`)
V['calls ... + return check'] = wrap(`(func $fib ${P2} ${body(chargeR, get, (r, a, s) => flush + cd(r, a) + `(if (global.get $state) (then ${site(s)} ${save} (return (i32.const 0))))`, flush, get, sliceL, dcheck, '')})`, `(drop (call $fib (i32.const ${N}) (i32.const 0)))`)
// fuel in registers through calls
const T = '(param i32 i32 i64) (result i32 i64)'
const cT = (r, a) => `(call $fib ${a} (i32.add (local.get 1) (i32.const 1)) (local.get $f)) (local.set $f) (local.set ${r})`
V['calls fuel+depth as params'] = wrap(`(func $fib (param i32 i32) (param $f i64) (result i32 i64) ${body(chargeR, '', cT, '', '', sliceL, dcheck, '').replace('(local $f i64)', '')} (local.get $f))`, `(call $fib (i32.const ${N}) (i32.const 0) (global.get $fuel)) (global.set $fuel) (drop)`)
V['calls fuel+depth as params + exception'] = wrap(`(func $fib (param i32 i32) (param $f i64) (result i32 i64) ${decl.replace('(local $f i64)', '')} (try (result i32 i64) (do ${strip(body(chargeR, '', (r, a, s) => site(s) + cT(r, a), '', '', sliceL, dcheck, '')).replace('(local $f i64)', '')} (local.get $f)) (catch $pause ${save} (rethrow 0))))`, `(call $fib (i32.const ${N}) (i32.const 0) (global.get $fuel)) (global.set $fuel) (drop)`)
// loop
const loop = (b, pre = '', post = '', dec = '') => `${head} (func (export "run") (local $i i32) (local $s i32) (local $f i64) ${dec} ${pre} (loop $l ${b} (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 60000000)))) ${post} (i32.store (i32.const 0) (local.get $s))))`
const hash = `(local.set $s (i32.add (i32.mul (local.get $s) (i32.const 31)) (local.get $i)))`
V['loop plain'] = loop(hash)
V['loop today'] = loop(sliceG + chargeG(12) + hash)
V['loop fuel local+store'] = loop(sliceL + chargeL(12) + hash, get)
V['loop fuel in register'] = loop(sliceL + chargeR(12) + hash, get, flush)
V['loop one check'] = loop(`(local.set $f (i64.sub (local.get $f) (i64.const 12))) (if (i64.le_s (local.get $f) (global.get $slice)) (then ${flush} (if (i64.lt_s (local.get $f) (i64.const 0)) (then (unreachable))) (call $poll)))` + hash, get, flush)
// memory
const adr = `(local.set $a (i32.and (i32.mul (local.get $i) (i32.const 68)) (i32.const 262140)))`
const chk = `(if (i32.load8_u $res (i32.shr_u (local.get $a) (i32.const 12))) (then (call $miss (local.get $a))))`
const mem = (b, pre = '', post = '') => `${head} (func (export "run") (local $i i32) (local $a i32) (local $v i32) (local $f i64) ${pre} (loop $l ${b} (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 30000000)))) ${post}))`
const one = `(call $poll)`
const oneCheck = `(local.set $f (i64.sub (local.get $f) (i64.const 14))) (if (i64.le_s (local.get $f) (global.get $slice)) (then ${flush} (if (i64.lt_s (local.get $f) (i64.const 0)) (then (unreachable))) (call $poll)))`
const st = `(i32.store (local.get $a) (i32.add (i32.load (local.get $a)) (local.get $i)))`
V['memory plain'] = mem(adr + st)
V['memory today'] = mem(sliceG + chargeG(14) + adr + chk + `(local.set $v (i32.add (i32.load (local.get $a)) (local.get $i)))` + chk + `(i32.store (local.get $a) (local.get $v))`)
V['memory one check, fuel store'] = mem(sliceL + chargeL(14) + adr + chk + st, get, flush)
V['memory one check, fuel register'] = mem(oneCheck + adr + chk + st, get, flush)
V['memory no page check'] = mem(oneCheck + adr + st, get, flush)
const only = process.argv[2]
for (const [name, wat] of Object.entries(V)) {
  if (only && !name.includes(only)) continue
  let bytes
  try { const m = binaryen.parseText(wat); m.setFeatures(binaryen.Features.All); if (!m.validate()) throw new Error('invalid'); bytes = m.emitBinary(); m.dispose() } catch (e) { console.log(name.padEnd(44), 'build', String(e).slice(0, 200)); continue }
  try {
    const e = new WebAssembly.Instance(new WebAssembly.Module(bytes), { h: { miss() {}, poll() {} } }).exports
    let best = Infinity
    for (let i = 0; i < 10; i++) { e.fuel.value = 1n << 50n; e.depth.value = 0; const t = performance.now(); e.run(); best = Math.min(best, performance.now() - t) }
    console.log(name.padEnd(44), String(bytes.length).padStart(5), best.toFixed(1).padStart(8), ' fuel', (1n << 50n) - e.fuel.value)
  } catch (e) { console.log(name.padEnd(44), 'run', String(e).slice(0, 160)) }
}
