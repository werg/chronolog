/**
 * What stopping a runaway one-shot program costs (docs/WASI_PROCESSES.md#stopping-a-runaway-program).
 *
 *   npx tsx tools/bench-stoppable-runs.ts [program.wasm [arg...]] [--repeat N] [--quantum FUEL] [--loop N]
 *
 * Without a program it runs a built-in CPU loop of `--loop` iterations (default 2^31 - 1). For each it reports, in milliseconds (median of
 * `--repeat`, default 5):
 * - `plain`: the one-shot run on this thread (`executeWasiProcV3`), cold then warm;
 * - `lane`: the same run on a run lane (`createWasiRunLane`), on a new worker then a warm one;
 * - `compile`: building the `polls: 'io+fuel'` continuation (once per program, never at run time);
 * - `sliced`: the continuation run to its end in steps of `--quantum` fuel (default 500 M), and the
 *   steps it took.
 * and each one's fuel (a sliced run's summed over its steps), to compare with the one-shot run's.
 */
// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.mjs'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'
import { Worker } from 'node:worker_threads'
import binaryen from 'binaryen'
import {
  clearPureWasiProcV3Memo, createWasiRunLane, executeWasiProcV3, putWasmContinuationProgram,
  WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE, type WasiProcV3Descriptor,
} from '@chronolog/materializer'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { compileWasmContinuation } from '../packages/materializer/src/wasm-continuation-compiler.js'
import { nodeReducerEndpoint } from '../packages/peer-session/src/reducer-host-node.js'

const argv = process.argv.slice(2)
const flag = (name: string, fallback: number): number => {
  const at = argv.indexOf(name)
  if (at < 0) return fallback
  const value = Number(argv[at + 1])
  argv.splice(at, 2)
  return value
}
const repeat = flag('--repeat', 5)
const quantumFuel = flag('--quantum', 500_000_000)
const loop = flag('--loop', 0x7fffffff)
const MEMORY = 512 * 1024 * 1024
const MAX_FUEL = 2 ** 52

/** A loop of `loop` iterations that prints `done`. */
function builtin(): Uint8Array {
  const module = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 16) "done\\n")
    (func (export "_start") (local $i i32)
      (loop $l (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $l (i32.lt_u (local.get $i) (i32.const ${loop | 0}))))
      (i32.store (i32.const 0) (i32.const 16)) (i32.store (i32.const 4) (i32.const 5))
      (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`)
  module.setFeatures(binaryen.Features.All)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
}

const [path, ...args] = argv
const source = path === undefined ? builtin() : new Uint8Array(readFileSync(path))
const name = path ?? 'builtin-loop'
const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
const descriptor: WasiProcV3Descriptor = {
  format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
  program: casRef(await cas.put(source, [], 'public')), maxMemoryBytes: MEMORY, maxFuel: MAX_FUEL,
}
const inputs = { args: [name, ...args] }

const median = (xs: number[]): number => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)]!
const fuelOf = (output: JsonValue): unknown => (output as { usage?: unknown } | null)?.usage ?? null
async function timed<T>(run: () => Promise<T>): Promise<{ ms: number; value: T }> {
  const start = performance.now()
  const value = await run()
  return { ms: performance.now() - start, value }
}
const report = (row: Record<string, unknown>): void => { console.log(JSON.stringify({ program: name, ...row })) }

// One-shot on this thread
clearPureWasiProcV3Memo()
const plainRun = () => { clearPureWasiProcV3Memo(); return executeWasiProcV3({ cas, descriptor, inputs, context: null, partition: 'public' }) }
const plainCold = await timed(plainRun)
const plainWarm: number[] = []
for (let i = 0; i < repeat; i++) plainWarm.push((await timed(plainRun)).ms)
report({ kind: 'plain', coldMs: Math.round(plainCold.ms), warmMs: Math.round(median(plainWarm)), usage: fuelOf(plainCold.value.output) })

// One-shot on a run lane
const tsx = pathToFileURL(createRequire(import.meta.url).resolve('tsx/esm/api')).href
const entry = new URL('../packages/peer-session/src/reducer-worker-serve.ts', import.meta.url).href
const code = `
  const { parentPort, workerData } = require('node:worker_threads');
  import(${JSON.stringify(tsx)}).then(m => m.register()).then(() => import(${JSON.stringify(entry)})).then(({ serveReducerWorkerPort }) => {
    serveReducerWorkerPort({ postMessage: (m, t) => parentPort.postMessage(m, t ?? []), onMessage: l => parentPort.on('message', l) }, workerData.lane);
  });`
const lane = createWasiRunLane(() => nodeReducerEndpoint(new Worker(code, { eval: true, workerData: { lane: 'run' } })))
const laneRun = () => lane.run({ cas, descriptor, inputs, context: null, partition: 'public' }, new AbortController().signal)
const laneCold = await timed(laneRun)
const laneWarm: number[] = []
for (let i = 0; i < repeat; i++) laneWarm.push((await timed(laneRun)).ms)
lane.close()
report({ kind: 'lane', coldMs: Math.round(laneCold.ms), warmMs: Math.round(median(laneWarm)), usage: fuelOf(laneCold.value.output),
  sameOutput: JSON.stringify(laneCold.value.output) === JSON.stringify(plainCold.value.output) })

// The continuation, built once, run to its end in steps
const compiled = await timed(() => compileWasmContinuation(source, { maxMemoryBytes: MEMORY, allowWasi: true, polls: 'io+fuel' }))
report({ kind: 'compile', ms: Math.round(compiled.ms), bytes: source.byteLength })
const sliced: WasiProcV3Descriptor = { ...descriptor, program: await putWasmContinuationProgram(cas, compiled.value) }
async function slicedRun(): Promise<{ steps: number; output: JsonValue; wasmOps: number }> {
  let checkpointRoot: string | undefined
  let wasmOps = 0
  for (let steps = 1; ; steps++) {
    clearPureWasiProcV3Memo()
    const { output } = await executeWasiProcV3({ cas, descriptor: sliced, context: {}, partition: 'public',
      inputs: { quantum: { entry: '_start', quantumFuel, args: inputs.args, ...(checkpointRoot === undefined ? {} : { checkpointRoot }) } } })
    const { status, waitReason, usage } = (output ?? {}) as { status?: string; waitReason?: string; usage?: { wasmOps?: number } }
    wasmOps += usage?.wasmOps ?? 0
    if (status !== 'suspended' || waitReason !== 'quantum') return { steps, output, wasmOps }
    checkpointRoot = (output as { checkpointRoot: string }).checkpointRoot
  }
}
const slicedCold = await timed(slicedRun)
const slicedWarm: number[] = []
for (let i = 0; i < repeat; i++) slicedWarm.push((await timed(slicedRun)).ms)
report({ kind: 'sliced', coldMs: Math.round(slicedCold.ms), warmMs: Math.round(median(slicedWarm)), steps: slicedCold.value.steps, quantumFuel,
  status: (slicedCold.value.output as { status?: string } | null)?.status ?? null, wasmOps: slicedCold.value.wasmOps,
  overhead: Number((median(slicedWarm) / median(plainWarm)).toFixed(3)) })
