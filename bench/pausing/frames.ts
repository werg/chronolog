/**
 * Writes where the runtime can stop programs, and what its frames hold there, for `proofs/wasm-native/lower` to compare with.
 *   npx tsx bench/pausing/frames.ts <folder> <random programs> [first seed] [--borders] [-- program.wasm...]
 * `--borders`: also programs that lie right at each rule, which random ones hardly ever do.
 *   npx tsx bench/pausing/frames.ts --fixture > proofs/wasm-native/lower/tests/stops.txt
 * `--fixture`: all at the borders and 20 random ones in one text, each in base64 after its name.
 * Otherwise each program goes into the folder as `<name>.wasm`, and what the runtime says of it as `<name>.frames`.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { basename, join } from 'node:path'
import { compilePausing, openPausing } from '../../packages/materializer/src/wasm-pausing.js'
import { assemble } from '../../packages/materializer/src/wasm-deep-calls-test-programs.js'
import { randomModule } from '../../packages/materializer/src/wasm-pausing-programs.fixture.js'

const NAMES: Readonly<Record<number, string>> = { 0x7f: 'i32', 0x7e: 'i64', 0x7d: 'f32', 0x7c: 'f64', 0x7b: 'v128' }
const split = process.argv.indexOf('--'), all = process.argv.slice(2, split < 0 ? undefined : split), borders = all.includes('--borders'), fixture = all.includes('--fixture'), own = all.filter(a => !a.startsWith('--')), [folder, count = '0', first = '0'] = own as [string, string?, string?]
if (!fixture) mkdirSync(folder, { recursive: true })

function frames(bytes: Uint8Array): string {
  const program = compilePausing(bytes, { memoryMaxBytes: 1 << 30, allowWasiImports: true, allowProcImports: true }), code = openPausing(program.source), out: string[] = []
  for (let i = 0; i < code.functions; i++) {
    const { weight, results, returning, sites } = code.framesOf(i)
    out.push(`${i} ${weight} >${results.map(t => NAMES[t]).join()}${i === code.interrupt ? ' interrupt' : returning ? ' returns' : ''}`)
    for (const [number, { values, size, callee, between }] of sites) {
      const what = callee === null ? '-' : callee.number < 0 ? '?' : callee.number
      out.push([`  ${number} ${between ? 'between' : 'in'} ${what} ${size}`, ...values.map(v => `${v.local >= 0 ? `l${v.local}` : `h${v.height}`}:${NAMES[v.type]}`)].join(' '))
    }
  }
  return `${out.join('\n')}\n`
}
const put = (name: string, bytes: Uint8Array): void => {
  const text = frames(bytes)
  if (fixture) { process.stdout.write(`= ${name} ${Buffer.from(bytes).toString('base64')}\n${text}`); return }
  writeFileSync(join(folder, `${name}.wasm`), bytes)
  writeFileSync(join(folder, `${name}.frames`), text)
}
/** Programs by name, as text. */
function atTheBorders(): Record<string, string> {
  const out: Record<string, string> = {}
  const memory = '(memory (export "memory") 1)', start = '(func (export "_start"))'
  // How long and how heavy a function may be that runs to its end: a caller has a site for its call only past that
  for (const n of [2046, 2047, 2048, 2049]) out[`length-${n}`] = `(module ${memory} (func $f ${'(nop)'.repeat(n - 1)}) (func (export "_start") (call $f)))`
  for (const n of [1020, 1021, 1022, 1023, 1024]) out[`length-of-two-${n}`] = `(module ${memory} (func $g ${'(nop)'.repeat(n)}) (func $f ${'(nop)'.repeat(n)} (call $g)) (func (export "_start") (call $f)))`
  for (const n of [236, 237, 252, 253]) out[`weight-${n}`] = `(module ${memory} (func $f (param i64) (local ${'i32 '.repeat(n - 1)}) (local.set 1 (i32.const 1))) (func $g (call $f (i64.const 1))) (func (export "_start") (call $g)))`
  for (const n of [58, 59, 62, 63]) out[`weight-of-vectors-${n}`] = `(module ${memory} (func $f (param v128) (local ${'v128 '.repeat(n - 1)})) (func $g (param $x v128) (call $f (local.get $x)) (call $f (local.get $x))) (func (export "_start") (call $g (v128.const i64x2 1 2))))`
  // Heavy calls that don't stop, below a function that may: only its entry says so
  for (const n of [205, 221, 237]) out[`entry-by-weight-${n}`] = `(module ${memory} (func $f (local ${'i32 '.repeat(n)})) (func (export "_start") (local i32) (loop $l (call $f) (br_if $l (local.get 0)))))`
  const wasi = (name: string, params: string): string => `(import "wasi_snapshot_preview1" "${name}" (func $${name} (param ${params}) (result i32)))`, ext = (name: string, params: string): string => `(import "wasi_ext" "${name}" (func $${name} (param ${params}) (result i32)))`
  const waits = `${wasi('fd_read', 'i32 i32 i32 i32')} ${wasi('sched_yield', '')} ${wasi('poll_oneoff', 'i32 i32 i32 i32')} (import "chronolog_proc" "await_input" (func $await_input (param i32) (result i32))) ${ext('fork', 'i32 i32')} ${ext('waitpid', 'i32 i32 i32')}`
  const body = `(func $only_waits (param $x i64) (result i64) (drop (i32.add (i32.const 7) (call $fd_read (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)))) (local.get $x))
    (func $waits_in_a_loop (param $x f64) (result f64) (loop $l (br_if $l (call $poll_oneoff (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)))) (local.get $x))
    (func $loops (param $n i32) (loop $l (br_if $l (local.tee $n (i32.sub (local.get $n) (i32.const 1))))))
    (func $all (param $a i32) (param $b f32) (result f32) (drop (call $sched_yield)) (drop (call $await_input (local.get $a))) (drop (call $fork (i32.const 0) (i32.const 0))) (drop (call $waitpid (i32.const 0) (i32.const 0) (i32.const 0))) (call $loops (local.get $a)) (local.get $b))
    (func (export "_start") (drop (call $only_waits (i64.const 1))) (drop (call $waits_in_a_loop (f64.const 1))) (drop (call $all (i32.const 3) (f32.const 1))))`
  const raise = { 'raise-short': '(func (export "raise") (param i32) (result i32) (i32.const 0))', 'raise-may-stop': '(func (export "raise") (param i32) (result i32) (call $loops (local.get 0)) (i32.const 0))', 'raise-other-type': '(func (export "raise") (param i64) (result i32) (i32.const 0))' }
  out['waits'] = `(module ${waits} ${memory} ${body})`
  for (const [name, text] of Object.entries(raise)) {
    out[name] = `(module ${waits} ${memory} ${body} ${text})`
    out[`${name}-asks`] = `(module ${waits} ${ext('sig_next', 'i32')} ${memory} ${body} ${text})`
  }
  out['raise-imported'] = `(module ${waits} ${ext('proc_ids', 'i32')} ${memory} ${body} (export "raise" (func $proc_ids)))`
  out['calls-in-a-ring'] = `(module ${memory} (func $a (param i32) (result i32) (call $b (local.get 0))) (func $b (param i32) (result i32) (call $a (local.get 0))) (func $c (param i32) (result i32) (call $a (call $d (local.get 0)))) (func $d (param i32) (result i32) (i32.eqz (local.get 0))) ${start})`
  out['through-the-table'] = `(module (type $t (func (param i64 f32) (result i64))) (table 2 funcref) (elem (i32.const 0) $f) ${memory} (func $f (type $t) (local.get 0)) (func (export "_start") (local $x i64) (local $y f32) (local.set $x (i64.add (i64.const 5) (call_indirect (type $t) (local.get $x) (local.get $y) (i32.const 0))))))`
  out['dead-code'] = `(module ${memory} (func $l (loop $l (br $l))) (func (export "_start") (local $a i32) (local $b i64) (block $o (br $o) (loop $d (call $l) (br_if $d (local.get $a)))) (call $l) (block $p (block $q (br_table $p $q (local.get $a))) (local.set $b (i64.const 2)) (call $l)) (if (local.get $a) (then (return)) (else (call $l) (unreachable))) (drop (local.get $b))))`
  return out
}
if (borders || fixture) for (const [name, text] of Object.entries(atTheBorders())) put(`border-${name}`, assemble(text))
for (let seed = Number(first); seed < Number(first) + (fixture ? 20 : Number(count)); seed++) put(`random-${seed}`, randomModule(seed).bytes)
for (const path of split < 0 ? [] : process.argv.slice(split + 1)) {
  // Not every program can be stopped
  try { put(basename(path, '.wasm'), new Uint8Array(readFileSync(path))) } catch (error) { console.log(path, 'refused:', (error as { reason?: string }).reason ?? error) }
}
