import { createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'
import { Worker } from 'node:worker_threads'
import binaryen from 'binaryen'
import { afterEach, describe, expect, it } from 'vitest'
import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, putTreeDag } from '@chronolog/records'
import { changedIn, createProcessWorkers, serveProcessWorker, touchedBy, type ProcessWorkers } from './process-workers.js'
import type { ReducerWorkerEndpoint } from './reducer-host.js'
import { compileWasmContinuation, compileWasmContinuationSync } from './wasm-continuation-compiler.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROCESSES_V1, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

// Processes that compute in workers give what they give without (docs/FASTER_PROGRAMS.md, "At the same time, with the same result").

function assemble(text: string): Uint8Array {
  const module = binaryen.parseText(text)
  try { return module.emitBinary() } finally { module.dispose() }
}

/**
 * `main` forks `children` times. Each process then computes for `rounds` rounds, longer the later it was started, and in each writes its
 * letter and what it has computed to the file /tmp/log and to stdout. The first waits for them all, then prints the file. `ends`: what a child does last.
 * `then`: what the first does before it waits.
 */
const program = (options?: Parameters<typeof programText>[0]): Uint8Array => assemble(programText(options))
const programText = ({ children = 3, rounds = 4, work = 12_000_000, ends = '', then = '' } = {}): string => `(module
  (import "wasi_ext" "proc_kill" (func $kill (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (memory (export "memory") 3 16)
  (data (i32.const 100) "tmp/log")
  (global $x (mut i32) (i32.const 1))
  (func $ok (param $rc i32) (if (local.get $rc) (then (unreachable))))
  (func $compute (param $n i32)
    (loop $l
      (global.set $x (i32.add (i32.mul (global.get $x) (i32.const 1103515245)) (i32.const 12345)))
      (i32.store (i32.add (i32.const 4096) (i32.and (global.get $x) (i32.const 0xfffc))) (global.get $x))
      (br_if $l (local.tee $n (i32.sub (local.get $n) (i32.const 1))))))
  (func $hex (param $v i32) (param $to i32) (local $i i32)
    (loop $l
      (i32.store8 (i32.add (local.get $to) (local.get $i)) (i32.add (i32.const 97) (i32.and (i32.shr_u (local.get $v) (i32.mul (local.get $i) (i32.const 4))) (i32.const 15))))
      (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 8)))))
  (func $say (param $fd i32) (param $who i32)
    (i32.store8 (i32.const 200) (i32.add (i32.const 65) (local.get $who)))
    (call $hex (i32.xor (global.get $x) (i32.load (i32.const 8192))) (i32.const 201))
    (i32.store8 (i32.const 209) (i32.const 10))
    (i32.store (i32.const 8) (i32.const 200)) (i32.store (i32.const 12) (i32.const 10))
    (call $ok (call $write (local.get $fd) (i32.const 8) (i32.const 1) (i32.const 16))))
  (func $work (param $who i32) (param $log i32) (local $round i32)
    (loop $l
      (call $compute (i32.mul (i32.const ${work}) (i32.add (local.get $who) (i32.const 1))))
      (call $say (local.get $log) (local.get $who))
      (call $say (i32.const 1) (local.get $who))
      (br_if $l (i32.lt_u (local.tee $round (i32.add (local.get $round) (i32.const 1))) (i32.const ${rounds})))))
  (func (export "_start") (local $i i32) (local $log i32)
    (call $ok (call $open (i32.const 3) (i32.const 0) (i32.const 100) (i32.const 7) (i32.const 9) (i64.const -1) (i64.const -1) (i32.const 1) (i32.const 0)))
    (local.set $log (i32.load (i32.const 0)))
    (block $done (loop $l
      (br_if $done (i32.ge_u (local.get $i) (i32.const ${children})))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (call $ok (call $fork (i32.const 0) (i32.const 24)))
      (i32.store (i32.add (i32.const 300) (i32.shl (local.get $i) (i32.const 2))) (i32.load (i32.const 24)))
      (if (i32.eqz (i32.load (i32.const 24))) (then
        (call $work (local.get $i) (local.get $log))
        ${ends}
        (call $exit (local.get $i))))
      (br $l)))
    (call $work (i32.const 0) (local.get $log))
    ${then}
    (local.set $i (i32.const 0))
    (block $none (loop $l
      (br_if $none (i32.ge_u (local.get $i) (i32.const ${children})))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (call $ok (call $waitpid (i32.load (i32.add (i32.const 300) (i32.shl (local.get $i) (i32.const 2)))) (i32.const 28) (i32.const 0)))
      (call $hex (i32.load (i32.const 28)) (i32.const 200)) (i32.store8 (i32.const 208) (i32.const 10))
      (i32.store (i32.const 8) (i32.const 200)) (i32.store (i32.const 12) (i32.const 9))
      (call $ok (call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 16)))
      (br $l)))
    (call $ok (call $open (i32.const 3) (i32.const 0) (i32.const 100) (i32.const 7) (i32.const 0) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 0)))
    (i32.store (i32.const 8) (i32.const 80000)) (i32.store (i32.const 12) (i32.const 8192))
    (call $ok (call $read (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 16)))
    (i32.store (i32.const 12) (i32.load (i32.const 16)))
    (call $ok (call $write (i32.const 2) (i32.const 8) (i32.const 1) (i32.const 16)))))`

/** `program`, with what it computes in `/pkg/lib/x.so`: it asks for the function's address in each round. */
const LIBRARY = assemble(`(module
  (import "env" "memory" (memory 1)) (import "env" "__indirect_function_table" (table 0 funcref))
  (import "env" "__memory_base" (global $m i32)) (import "env" "__table_base" (global $t i32)) (import "env" "mixed" (func $mixed (param i32) (result i32)))
  (global $x (mut i32) (i32.const 1))
  (func (export "compute") (param $n i32) (result i32)
    (loop $l
      (global.set $x (call $mixed (global.get $x)))
      (i32.store (i32.add (i32.const 4096) (i32.and (global.get $x) (i32.const 0xfffc))) (global.get $x))
      (br_if $l (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
    (i32.store (global.get $m) (i32.add (i32.load (global.get $m)) (global.get $x)))
    (i32.load (global.get $m))))`)
const about = [8, ...new TextEncoder().encode('dylink.0'), 1, 4, 16, 2, 0, 0]
const library = new Uint8Array([...LIBRARY.subarray(0, 8), 0, about.length, ...about, ...LIBRARY.subarray(8)])
function withLibrary(options: Parameters<typeof programText>[0]): Uint8Array {
  const text = programText(options), from = text.indexOf('(func $compute'), to = text.indexOf('(func $hex')
  return assemble(`${text.slice(0, from)}
  (table (export "__indirect_function_table") 1 funcref) (type $f (func (param i32) (result i32)))
  (data (i32.const 120) "/pkg/lib/x.so") (data (i32.const 140) "compute")
  (func (export "aligned_alloc") (param i32 i32) (result i32) (i32.const 100000))
  (func (export "mixed") (param $x i32) (result i32) (i32.add (i32.mul (local.get $x) (i32.const 1103515245)) (i32.const 12345)))
  (func $compute (param $n i32)
    (global.set $x (call_indirect (type $f) (local.get $n) (call $dlsym (call $dlopen (i32.const 120) (i32.const 2)) (i32.const 140)))))
  ${text.slice(to)}`.replace('(memory (export', `(import "env" "dlopen" (func $dlopen (param i32 i32) (result i32)))
  (import "env" "dlsym" (func $dlsym (param i32 i32) (result i32)))
  (memory (export`))
}

/** A worker on this thread. */
function createLocal(late = () => 0): ReducerWorkerEndpoint & { fail(error: Error): void } {
  let toHost: (message: unknown) => void = () => {}, toWorker: (message: unknown) => void = () => {}, gone = false, said = Promise.resolve(), fail: (error: Error) => void = () => {}
  serveProcessWorker({
    postMessage: message => { said = said.then(() => new Promise(resolve => { setTimeout(resolve, late()) })).then(() => { if (!gone) toHost(message) }) },
    onMessage: listener => { toWorker = listener },
  })
  return {
    postMessage: message => { queueMicrotask(() => { if (!gone) toWorker(message) }) }, onMessage: listener => { toHost = listener },
    onError(listener) { fail = listener }, terminate() { gone = true }, fail: error => { fail(error) },
  }
}

/** Workers on this thread. `late`: how much longer than what came before each thing they say takes. */
function workersHere(most = 4, late = () => 0): ProcessWorkers {
  return createProcessWorkers(() => createLocal(late), { most, environment: { hardwareConcurrency: 16 } })
}

/** The same on threads. */
function threads(): ProcessWorkers {
  const tsx = pathToFileURL(createRequire(import.meta.url).resolve('tsx/esm/api')).href, entry = new URL('./process-workers.ts', import.meta.url).href
  const code = `const { parentPort } = require('node:worker_threads')
    import(${JSON.stringify(tsx)}).then(m => m.register()).then(() => import(${JSON.stringify(entry)})).then(({ serveProcessWorker }) => {
      serveProcessWorker({ postMessage: (message, transfer) => parentPort.postMessage(message, transfer ?? []), onMessage: listener => parentPort.on('message', listener) })
    })`
  return createProcessWorkers(() => {
    const worker = new Worker(code, { eval: true })
    worker.unref()
    return {
      postMessage: (message, transfer) => { worker.postMessage(message, transfer ?? []) }, onMessage: listener => { worker.on('message', listener) },
      onError: listener => { worker.on('error', listener) }, setBusy: busy => { if (busy) worker.ref(); else worker.unref() }, terminate: () => worker.terminate(),
    }
  }, { environment: { hardwareConcurrency: 16 } })
}

const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
async function run(bytes: Uint8Array, workers?: ProcessWorkers, maxFuel = 100_000_000_000) {
  resetPerfCounters()
  const program = casRef(await cas.put(bytes, [], 'public')), lib = (await putTreeDag(cas, { 'x.so': library }, 'public')).ref
  const result = await executeWasiProcV3({
    cas, partition: 'public', context: {}, inputs: { args: ['p'] }, ...(workers === undefined ? {} : { workers }),
    descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, packages: { lib }, processes: WASI_PROC_V3_PROCESSES_V1, maxMemoryBytes: 1 << 20, maxFuel },
  })
  const counts = perfCounters()
  return { result, away: counts['wasi-proc-v3.process-away'] ?? 0, home: counts['wasi-proc-v3.process-home'] ?? 0, lost: counts['wasi-proc-v3.workers-lost'] ?? 0 }
}

describe('processes in workers', () => {
  const open: ProcessWorkers[] = []
  const workers = (...args: Parameters<typeof workersHere>): ProcessWorkers => { const w = workersHere(...args); open.push(w); return w }
  afterEach(() => { for (const w of open.splice(0)) w.close() })

  it('processes that compute in a library do too, and come home to load one', async () => {
    const bytes = withLibrary({ rounds: 3, work: 9_000_000 }), here = await run(bytes)
    expect(here.result.output).toMatchObject({ exitCode: 0 })
    expect((here.result.output as { stderr: string }).stderr.split('\n')).toHaveLength(13)
    for (const pool of [workers(4), workers(4, () => (Math.random() < 0.2 ? 4 : 0))]) {
      const there = await run(bytes, pool)
      expect(there.result).toEqual(here.result)
      expect(there.away).toBeGreaterThan(1)
      expect(there.home).toBeGreaterThan(0)
      expect(there.lost).toBe(0)
    }
  })

  it('processes that compute and write one file give the same output, file, order and fuel, however late a worker is', async () => {
    const bytes = program(), here = await run(bytes)
    expect((here.result.output as { stderr: string }).stderr.split('\n')).toHaveLength(17)
    let n = 0
    for (const late of [() => 0, () => (n++ % 5 === 0 ? 6 : 0)]) {
      const there = await run(bytes, workers(4, late))
      expect(there.result).toEqual(here.result)
      expect(there.away).toBeGreaterThan(1)
      expect(there.lost).toBe(0)
    }
  })

  it('a child that traps in a worker ends with its signal, and the others go on', async () => {
    const bytes = program({ ends: '(call $compute (i32.const 30000000)) (unreachable)' }), here = await run(bytes), there = await run(bytes, workers())
    expect((here.result.output as { stdout: string }).stdout).toContain('eaaaaaaa')
    expect(there.result).toEqual(here.result)
    expect(there.away).toBeGreaterThan(1)
    expect(there.lost).toBe(0)
  })

  it('a fork of a process that is away is made here, with its memory as it is', async () => {
    const bytes = program({ ends: '(call $ok (call $fork (i32.const 0) (i32.const 24))) (call $say (i32.const 1) (i32.add (local.get $i) (i32.const 10)))' })
    const here = await run(bytes), there = await run(bytes, workers())
    expect(there.result).toEqual(here.result)
    expect(there.home).toBeGreaterThan(0)
    expect(there.lost).toBe(0)
  })

  it('a process that computes in a worker is killed where it would be here, with the same output and fuel', async () => {
    // The last child, PID 4, computes longest
    const bytes = program({ then: '(call $ok (call $kill (i32.const 4) (i32.const 15)))' }), here = await run(bytes), there = await run(bytes, workers())
    const { stdout, stderr } = here.result.output as { stdout: string; stderr: string }
    // It waits for all three; the last one's status is its signal, and it wrote less than its four rounds
    expect(stdout.match(/^paaaaaaa$/gmu)).toHaveLength(1)
    expect(stderr.match(/^D/gmu)?.length ?? 0).toBeLessThan(4)
    expect(there.result).toEqual(here.result)
    expect(there.away).toBeGreaterThan(1)
    expect(there.lost).toBe(0)
  })

  it('a process that computes in a worker is stopped where it would be here, by another or by itself, and goes on', async () => {
    const calls = (pid: string, ...how: string[]) => how.map(does => does === 'wait' ? `(call $ok (call $waitpid ${pid} (i32.const 28) (i32.const 2)))` : `(call $ok (call $kill ${pid} (i32.const ${does === 'stop' ? 19 : 18})))`).join(' ')
    const other = program({ then: calls('(i32.const 4)', 'stop', 'wait', 'goes') })
    const itself = program({ ends: `${calls('(i32.add (local.get $i) (i32.const 1))', 'stop')} (call $work (local.get $i) (local.get $log))`, then: [2, 3, 4].map(pid => calls(`(i32.const ${pid})`, 'wait', 'goes')).join(' ') })
    for (const [bytes, rounds] of [[other, 4], [itself, 8]] as const) {
      const here = await run(bytes), there = await run(bytes, workers())
      expect((here.result.output as { stderr: string }).stderr.match(/^D/gmu)).toHaveLength(rounds)
      expect(there.result).toEqual(here.result)
      expect(there.away).toBeGreaterThan(1)
      expect(there.lost).toBe(0)
    }
  })

  it('a wait with a time limit runs out at the same fuel with and without workers', async () => {
    // The first sleeps 100 ms beside children that compute longer, then kills the last
    const sleep = `(memory.fill (i32.const 700) (i32.const 0) (i32.const 48)) (i32.store (i32.const 716) (i32.const 1))
      (i64.store (i32.const 724) (i64.const 100000000)) (call $ok (call $poll (i32.const 700) (i32.const 800) (i32.const 1) (i32.const 840)))`
    const text = programText({ then: `${sleep} (call $ok (call $kill (i32.const 4) (i32.const 15)))`, work: 30_000_000 })
    const bytes = assemble(text.replace('(import "wasi_ext" "proc_kill"', '(import "wasi_snapshot_preview1" "poll_oneoff" (func $poll (param i32 i32 i32 i32) (result i32)))\n  (import "wasi_ext" "proc_kill"'))
    const here = await run(bytes), there = await run(bytes, workers())
    expect((here.result.output as { stderr: string }).stderr.match(/^D/gmu)?.length ?? 0).toBeLessThan(4)
    expect(there.result).toEqual(here.result)
    expect(there.away).toBeGreaterThan(1)
    expect(there.lost).toBe(0)
  })

  it('the run ends at the same fuel limit, wherever it is reached', async () => {
    const bytes = program(), all = await run(bytes), used = (all.result.output as { usage: { wasmOps: number } }).usage.wasmOps
    for (const part of [0.35, 0.6, 0.93]) {
      const limit = Math.floor(used * part), here = await run(bytes, undefined, limit).catch((error: unknown) => error), there = await run(bytes, workers(), limit).catch((error: unknown) => error)
      expect(String((there as { result?: unknown }).result === undefined ? there : JSON.stringify((there as { result: unknown }).result)))
        .toBe(String((here as { result?: unknown }).result === undefined ? here : JSON.stringify((here as { result: unknown }).result)))
    }
  })

  it('a run whose worker dies is made again without workers', async () => {
    const bytes = program(), here = await run(bytes)
    const dying = createProcessWorkers(() => {
      let fail: (error: Error) => void = () => {}
      return { postMessage() { setTimeout(() => { fail(new Error('gone')) }, 1) }, onMessage: listener => { setTimeout(() => { listener({ t: 'ready' }) }, 0) }, onError: listener => { fail = listener }, terminate() {} }
    }, { most: 2, environment: { hardwareConcurrency: 16 } })
    open.push(dying)
    const there = await run(bytes, dying)
    expect(there.lost).toBe(1)
    expect(there.result).toEqual(here.result)
  })

  it('one that yields before it computes goes at once, and all compute at the same time', async () => {
    // Less than a turn each: without the yield they would compute here, one after the other
    const options = { children: 3, rounds: 1, work: 500_000 }, yielding = assemble(programText(options)
      .replace('(memory (export', '(import "wasi_snapshot_preview1" "sched_yield" (func $yield (result i32)))\n  (memory (export')
      .replace('(loop $l\n      (call $compute', '(call $ok (call $yield))\n    (loop $l\n      (call $compute'))
    const ready = workers(4)
    await run(program({ rounds: 3 }), ready)
    expect(await run(program(options), ready)).toMatchObject({ away: 0, result: { output: { exitCode: 0 } } })
    const here = await run(yielding), there = await run(yielding, ready)
    expect(here.result.output).toMatchObject({ exitCode: 0 })
    expect(there.result).toEqual(here.result)
    expect(there.away).toBeGreaterThanOrEqual(3)
  })

  it('on threads of their own they give the same, and the run ends sooner', { timeout: 60_000 }, async () => {
    const bytes = program({ children: 7, rounds: 3, work: 20_000_000 }), w = threads()
    open.push(w)
    const timed = async (workers?: ProcessWorkers) => { const start = performance.now(), ran = await run(bytes, workers); return { ...ran, ms: performance.now() - start } }
    // Compiled, and with the workers up
    await timed(w)
    const here = await timed(), there = await timed(w)
    expect(there.result).toEqual(here.result)
    expect(there.away).toBeGreaterThan(3)
    expect(there.lost).toBe(0)
    // (other work on this machine may take the processors for a while)
    let sooner = there.ms < here.ms
    for (let i = 0; i < 4 && !sooner; i++) sooner = (await timed(w)).ms < (await timed()).ms
    expect(sooner).toBe(true)
  })

  it('emit a large program in parts, also when some of them die', { timeout: 60_000 }, async () => {
    const compute = Array.from({ length: 4000 }, (_, i) => `(func $f${i} (param $a i32) (result i32) (loop $l ${`(i32.store offset=${i * 4} (local.get $a) (i32.load (local.get $a)))`.repeat(120)} (br_if $l (i32.load (local.get $a)))) (local.get $a))`)
    const bytes = assemble(`(module (memory (export "memory") 1 1) ${compute.join('\n')} (func (export "_start") (drop (call $f7 (i32.const 0)))))`)
    const options = { maxMemoryBytes: 1 << 24, polls: 'io+fuel' as const, residency: true }, whole = compileWasmContinuationSync(bytes, options)
    let started = 0
    const dying = createProcessWorkers(() => {
      const dies = ++started > 1, real = createLocal()
      return dies ? { ...real, postMessage() { setTimeout(() => { real.fail(new Error('gone')) }, 1) } } : real
    }, { most: 3, environment: { hardwareConcurrency: 16 } })
    for (const w of [workers(3), threads(), dying]) {
      open.push(w)
      resetPerfCounters()
      const made = await compileWasmContinuation(bytes, options, works => { expect(works.length).toBeGreaterThan(1); return w.emit(works) })
      expect([made.moduleHash, made.preparedHash]).toEqual([whole.moduleHash, whole.preparedHash])
      expect(perfCounters()['wasi-proc-v3.program-emitted-elsewhere']).toBe(1)
    }
    expect(started).toBe(3)
    // What a phone has
    expect(await createProcessWorkers(() => expect.unreachable(), { environment: { hardwareConcurrency: 8, mobile: true } }).emit([])).toBeNull()
    // And they take processes again
    const ready = workers(3)
    await compileWasmContinuation(bytes, options, works => ready.emit(works))
    const text = program(), here = await run(text), there = await run(text, ready)
    expect(there.result).toEqual(here.result)
    expect(there.away).toBeGreaterThan(0)
  })

  it('a call takes the bytes it may touch along, and brings back what changed', () => {
    const memory = new Uint8Array(65_536), view = new DataView(memory.buffer)
    view.setUint32(8, 1000, true); view.setUint32(12, 5000, true)
    view.setUint32(16, 65_530, true); view.setUint32(20, 100, true)
    const sent = touchedBy('wasi_snapshot_preview1', 'fd_read', [4, 8, 2, 40], memory)
    expect(sent.map(([at, bytes]) => [at, bytes.length])).toEqual([[8, 16], [40, 4], [1000, 5000], [65_530, 6]])
    memory[5500] = 7
    expect(changedIn(sent, memory).map(([at, bytes]) => [at, bytes.length])).toEqual([[5500, 500]])
    expect(touchedBy('chronolog_proc', 'cas_put', [0, 0], memory).map(([at, bytes]) => [at, bytes.length])).toEqual([[0, 65_536]])
  })

  it('starts no worker for a batch to hash or compress that would not repay one', async () => {
    let started = 0
    const w = createProcessWorkers(() => {
      started++
      return { postMessage: () => undefined, onMessage: () => undefined, onError: () => undefined, terminate: () => undefined }
    }, { environment: { hardwareConcurrency: 8, deviceMemory: 8 } })
    open.push(w)
    const nodes = (bytes: number): Uint8Array[] => Array.from({ length: 16 }, () => new Uint8Array(bytes / 16))
    expect(await w.hashCas(nodes(512 * 1024))).toBeNull()
    expect(await w.compressCas(nodes(512 * 1024), 'deflate-raw')).toBeNull()
    expect(started).toBe(0)
    expect(await w.hashCas(nodes(4 * 1024 * 1024))).toBeNull()
    expect(started).toBeGreaterThan(0)
  })

  it('work that waits for a worker is done here once none is coming, though another is busy', async () => {
    const tell: ((message: unknown) => void)[] = []
    const w = createProcessWorkers(() => {
      const n = tell.push(() => undefined) - 1
      return { postMessage: () => undefined, onMessage: listener => { tell[n] = listener }, onError: () => undefined, terminate: () => undefined }
    }, { most: 2, environment: { hardwareConcurrency: 8, deviceMemory: 8 } })
    open.push(w)
    const emit = (): Promise<unknown> => w.emitModule(new Uint8Array(1), { pages: false, exactTrap: false, importMemory: true })
    const turn = (): Promise<void> => new Promise(resolve => { setTimeout(resolve, 0) })
    const busy = emit()
    tell[0]!({ t: 'ready' })
    await turn()
    const second = emit(), third = emit()
    expect(tell.length).toBe(2)
    tell[1]!({ t: 'ready' })
    await turn()
    tell[1]!({ t: 'failed', message: 'lost' })
    expect(await Promise.all([second, third])).toEqual([null, null])
    w.close()
    expect(await busy).toBeNull()
    expect([w.free(), await w.emit([]), tell.length]).toEqual([false, null, 2])
  })

  it('offloads module emission, CAS hashing, and CAS compression onto workers with identical results (Part C)', async () => {
    const w = threads()
    open.push(w)
    // 1) Off-thread module emission matches local emitWasmContinuationModule bit-for-bit
    const wasm = assemble(`(module (memory (export "memory") 1 4) (func (export "run") (param i32) (result i32) (i32.add (local.get 0) (i32.const 1))))`)
    const prog = compileWasmContinuationSync(wasm, { maxMemoryBytes: 4 * 65_536, polls: 'io+fuel', residency: true })
    const { emitWasmContinuationModule } = await import('./wasm-continuation-prototype.js')
    const variant = { pages: false, exactTrap: false, importMemory: true }
    resetPerfCounters()
    const offloadedModule = await w.emitModule(prog.prepared, variant)
    expect(offloadedModule).toEqual(emitWasmContinuationModule(prog, variant))
    expect(perfCounters()['wasi-proc-v3.module-emitted-elsewhere']).toBe(1)

    // 2) Off-thread CAS hashing and compression through ContentAddressedStore.setOffload
    const { ContentAddressedStore, MemoryBytesStore, encodeCasNode, hashCasNode } = await import('@chronolog/records')
    const store = new MemoryBytesStore()
    const writer = new ContentAddressedStore({ store, offload: w.casOffload() })
    const pages = Array.from({ length: 40 }, (_, i) => {
      const p = new Uint8Array(4096)
      for (let j = 0; j < p.length; j++) p[j] = (i + (j >> 4)) & 0xff
      return p
    })
    resetPerfCounters()
    const batch = writer.beginBatch()
    const hashes = pages.map(p => writer.putSync(p, [], 'public'))
    await writer.flushBatch(batch)
    expect(perfCounters()['cas.compress.offloaded']).toBe(40)

    // Read cold through a second CAS with offload enabled: verifiedNodes already knows those 16 pages
    const reader = new ContentAddressedStore({ store, offload: w.casOffload() })
    resetPerfCounters()
    const loaded = await reader.getMany(hashes, 'public')
    expect(loaded.map(n => n?.bytes)).toEqual(pages)
    expect(perfCounters()['cas.hash.offloaded'] ?? 0).toBe(0)
    // Nodes larger than MAX_VERIFIED_NODE_BYTES (128 KiB) aren't memoized in verifiedNodes, so getMany offloads their hashing!
    const largeNodes = Array.from({ length: 2 }, (_, i) => {
      const p = new Uint8Array(140 * 1024).fill(i + 1)
      return p
    })
    const largeHashes = await Promise.all(largeNodes.map(p => writer.put(p, [], 'public')))
    const coldReader = new ContentAddressedStore({ store, offload: w.casOffload() })
    resetPerfCounters()
    const loadedLarge = await coldReader.getMany(largeHashes, 'public')
    expect(loadedLarge.map(n => n?.bytes)).toEqual(largeNodes)
    expect(perfCounters()['cas.hash.offloaded']).toBe(2)
    // Explicitly test hashCas directly with fresh buffers
    const fresh = pages.map((p, i) => encodeCasNode(new Uint8Array(p.map(b => b ^ (i + 77)))))
    const expected = fresh.map(b => hashCasNode(b))
    resetPerfCounters()
    const hashed = await w.hashCas(fresh)
    expect(hashed).toEqual(expected)
    expect(perfCounters()['cas.hash.offloaded']).toBe(40)
  })
})
