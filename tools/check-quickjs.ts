#!/usr/bin/env node
// What another engine changes for a reducer, before it is pinned (tools/pin-quickjs.ts): what code can reach after the prelude, what the engine's own errors, waits
// and limits say, and whether random programs do the same in it as in this Node. It prints each difference to the engine that is pinned.
//
//   tsx tools/check-quickjs.ts <quickjs.wasm> [<seeds> [<first seed>]]     4,000 random programs for each seed, 1 without a number
import assert from 'node:assert/strict'
import console from 'node:console'
import { readFileSync } from 'node:fs'
import process from 'node:process'
import { newInstance, QUICKJS_MEMORY } from '../packages/materializer/src/quickjs-engine.js'
import { DETERMINISM_PRELUDE } from '../packages/materializer/src/quickjs-prelude.js'
import { inEngine, inNode } from '../packages/materializer/src/random-programs.fixture.js'

const [file, seeds = '1', firstSeed = '1'] = process.argv.slice(2)
if (file === undefined) throw new Error('tsx tools/check-quickjs.ts <quickjs.wasm> [<seeds> [<first seed>]]')
const compile = (path: string | URL): Promise<WebAssembly.Module> => WebAssembly.compile(readFileSync(path))
// An engine that begins with less may get more, so one with another layout can be compared too
const fresh = (wasmModule: WebAssembly.Module): ReturnType<typeof newInstance> =>
  newInstance({ wasmModule, wasmMemory: new WebAssembly.Memory({ initial: Math.max(QUICKJS_MEMORY.initial, 256), maximum: QUICKJS_MEMORY.maximum }) })

/** The engine's own errors, waiting, limits and the end of memory. */
const PROGRAMS: Readonly<Record<string, string>> = {
  'wait, shared memory': 'typeof SharedArrayBuffer === "undefined" ? "no SharedArrayBuffer" : Atomics.wait(new Int32Array(new SharedArrayBuffer(8)), 0, 0, 200)',
  'wait, plain memory': 'Atomics.wait(new Int32Array(8), 0, 0, 200)',
  'waitAsync': 'typeof Atomics.waitAsync',
  'too deep': 'const f = n => 1 + f(n + 1); f(0)',
  'too deep in the engine': '"(".repeat(1e5) && JSON.parse("[".repeat(1e5))',
  'too deep in a pattern': 'new RegExp("(".repeat(1e5) + ")".repeat(1e5))',
  'too deep in a text to run': 'eval("(".repeat(1e5) + ")".repeat(1e5))',
  'too deep in toString': 'let a = []; for (let i = 0; i < 1e5; i++) a = [a]; String(a)',
  'too deep in sort': 'const g = () => [2, 1].sort(g); g()',
  'no memory for an array': 'const a = []; for (;;) a.push(new Array(1000).fill(1.5))',
  'no memory for a text': 'let s = "ab"; for (;;) s += s',
  'no memory for a buffer': 'const a = []; for (;;) a.push(new Uint8Array(1 << 20))',
  'interrupted': 'for (;;);',
  'interrupted in a pattern': '/^(a+)+$/.test("a".repeat(40) + "b")',
  'undefined name': 'nowhere', 'not a function': 'const o = {}; o.f()', 'property of null': 'null.x', 'set of undefined': 'let u; u.x = 1', 'const': 'const c = 1; c = 2', 'before declaration': 'd; let d = 1',
  'syntax': 'eval("let 1")', 'JSON': 'JSON.parse("{a}")', 'JSON end': 'JSON.parse("[1,")', 'BigInt mix': '1n + 1', 'BigInt zero': '1n / 0n', 'length': 'new Array(-1)', 'digits': '(1).toFixed(200)', 'symbol': 'String(Symbol("a")) + `${Symbol("a")}`',
  'cycle': 'const c = {}; c.c = c; JSON.stringify(c)', 'iterable': 'const [x] = 1', 'instanceof': '1 instanceof 1', 'in': '"a" in 1', 'new': 'new (() => 1)', 'class call': 'class A {} A()', 'base64': 'typeof Uint8Array.fromBase64 === "function" ? Uint8Array.fromBase64("*") : 0',
  'stack': 'function a() { return new Error("e") } class B { m() { return a() } } const o = { get x() { return new B().m() } }; [1].map(() => o.x)[0].stack',
  'stack of a promise': 'let s; const p = async () => { throw new Error("late") }; p().catch(e => { globalThis.late = e.stack }); 0',
  'code after a stack that is too deep': 'const h = n => h(n + 1); let m; try { h(0) } catch (e) { m = e.message } m',
}

/** Every built-in object, from the global one, from literals and from what iterators and async functions are made of. */
const WALK = `(() => {
  const seen = new Map(), out = []
  const visit = (at, of) => {
    if (of === null || typeof of !== 'object' && typeof of !== 'function' || seen.has(of)) return
    seen.set(of, at)
    out.push(at + ' proto ' + (seen.get(Object.getPrototypeOf(of)) ?? typeof Object.getPrototypeOf(of)) + (Object.isExtensible(of) ? '' : ' fixed'))
    for (const key of Reflect.ownKeys(of)) {
      const d = Object.getOwnPropertyDescriptor(of, key), name = at + (typeof key === 'symbol' ? '[' + key.description + ']' : '.' + key)
      if (at.startsWith('out') ) continue
      const flags = (d.writable ? 'w' : '') + (d.enumerable ? 'e' : '') + (d.configurable ? 'c' : '')
      const shown = v => typeof v === 'function' || typeof v === 'object' && v ? typeof v : typeof v === 'symbol' ? String(v) : typeof v + ':' + String(v)
      out.push(name + ' ' + flags + ' ' + ('value' in d ? shown(d.value) : 'get ' + typeof d.get + ' set ' + typeof d.set))
      if ('value' in d) visit(name, d.value); else { visit(name + '.get', d.get); visit(name + '.set', d.set) }
    }
    visit(at + '.__proto__', Object.getPrototypeOf(of))
  }
  visit('global', globalThis)
  const it = { array: [][Symbol.iterator](), string: ''[Symbol.iterator](), map: new Map()[Symbol.iterator](), set: new Set()[Symbol.iterator](), regexp: 'a'.matchAll(/a/g), generator: (function * () {})(),
    asyncgenerator: (async function * () {})(), async: async () => {}, promise: (async () => {})(), arguments: (function () { return arguments })(1), strict: (function () { 'use strict'; return arguments })(1), error: new TypeError('x'), regexpvalue: /a/dgimsuy, match: /(?<n>a)/d.exec('a') }
  for (const [name, of] of Object.entries(it)) visit('of-' + name, of)
  return out.join('\\n')
})()`

async function errors(wasm: WebAssembly.Module): Promise<Record<string, string>> {
  const said: Record<string, string> = {}
  for (const [name, code] of Object.entries(PROGRAMS)) {
    const runtime = (await fresh(wasm)).newRuntime()
    runtime.setMemoryLimit(64 * 1024 * 1024)
    runtime.setMaxStackSize(48 * 1024)
    let turns = 0
    runtime.setInterruptHandler(() => ++turns > 2000)
    const context = runtime.newContext()
    try {
      const result = context.evalCode(code, 'main.js'), value: unknown = context.dump(result.error ?? result.value)
      const { name: kind, message, stack } = (typeof value === 'object' && value !== null ? value : {}) as { name?: string; message?: string; stack?: string }
      said[name] = result.error === undefined ? JSON.stringify(value) ?? 'undefined' : kind === undefined ? `throws ${String(value)}` : `throws ${kind}: ${message} | ${String(stack).trim().split('\n').map(line => line.trim()).slice(0, 4).join(' / ')}`
      runtime.executePendingJobs()
      const late: unknown = context.dump(context.getProp(context.global, 'late'))
      if (late !== undefined) said[name] += ` then ${JSON.stringify(late)}`
      said[name] += ` (${turns} interrupts)`
    } catch (err) { said[name] = `ends the engine: ${String(err)}` }
  }
  return said
}

async function surface(wasm: WebAssembly.Module): Promise<Set<string>> {
  const context = (await fresh(wasm)).newContext()
  context.unwrapResult(context.evalCode(DETERMINISM_PRELUDE)).dispose()
  return new Set(context.unwrapResult(context.evalCode(WALK)).consume(text => context.getString(text)).split('\n'))
}

const pinned = await compile(new URL('../packages/materializer/wasm/quickjs.wasm', import.meta.url)), other = await compile(file)
const [before, after] = [await surface(pinned), await surface(other)]
for (const line of before) if (!after.has(line)) console.log(`- ${line}`)
for (const line of after) if (!before.has(line)) console.log(`+ ${line}`)
console.log(`${before.size} properties and prototypes before, ${after.size} after`)

const [was, is] = [await errors(pinned), await errors(other)]
assert.deepEqual(await errors(other), is, 'the same in another instance')
for (const name of Object.keys(PROGRAMS)) if (was[name] !== is[name]) console.log(`~ ${name}\n    ${was[name]}\n    ${is[name]}`)

const used = await fresh(other)
let differ = 0
for (let seed = Number(firstSeed); seed < Number(firstSeed) + Number(seeds); seed++) {
  const want = inNode(seed, 4_000), first = inEngine(used, seed, 4_000)
  for (const again of [inEngine(used, seed, 4_000), inEngine(await fresh(other), seed, 4_000)]) {
    if (again.interrupts !== first.interrupts || again.lines.join('\n') !== first.lines.join('\n')) { differ++; console.log(`seed ${seed}: not the same each time`) }
  }
  for (let i = 0; i < Math.max(want.length, first.lines.length); i++) if (want[i] !== first.lines[i] && differ++ < 12) console.log(`seed ${seed}, program ${i}\n  Node:   ${want[i]?.slice(0, 300)}\n  engine: ${first.lines[i]?.slice(0, 300)}`)
}
console.log(`${Number(seeds) * 4_000} random programs, ${differ} differences`)
if (differ > 0) process.exitCode = 1
