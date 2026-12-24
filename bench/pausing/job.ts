/**
 * A real program through the executor (`executeWasiProcV3`), as a program that can be stopped: whole, in slices on a device
 * that keeps its instance, and in slices on one that starts each step from the store alone. All three have to agree.
 *   npx tsx bench/pausing/job.ts <program> [--dir name=path]... [--env NAME=value]... [--stdin text] [--quantum fuel] [--steps n] [--once] -- args...
 * `--dir`: a folder that the program finds as `/pkg/<name>`. `--steps`: the most steps the cold device takes. `--once`: also as a one-shot run.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { basename, join, relative } from 'node:path'
import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag, putTreeDag } from '@chronolog/records'
import { compileWasmContinuation } from '../../packages/materializer/src/wasm-continuation-compiler.js'
import { clearWarmContinuationInstances } from '../../packages/materializer/src/wasm-continuation-prototype.js'
import { putWasmContinuationProgram } from '../../packages/materializer/src/wasi-proc-v3-quantum.js'
import { clearPureWasiProcV3Memo, executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '../../packages/materializer/src/wasi-proc-v3.js'

const all = process.argv.slice(2), split = all.indexOf('--'), own = split < 0 ? all : all.slice(0, split), args = [basename(own[0]!), ...split < 0 ? [] : all.slice(split + 1)]
const values = (name: string): string[] => own.flatMap((a, i) => a === name ? [own[i + 1]!] : [])
const pairs = (name: string): [string, string][] => values(name).map(v => [v.slice(0, v.indexOf('=')), v.slice(v.indexOf('=') + 1)])
const quantumFuel = Number(values('--quantum')[0] ?? 200_000_000), most = Number(values('--steps')[0] ?? 1e9), stdin = values('--stdin')[0]
const MEMORY = 1 << 30, MAX_FUEL = 2 ** 50
const timed = async <T>(label: string, f: () => Promise<T>): Promise<T> => {
  const start = performance.now(), result = await f()
  console.log(label.padEnd(44), (performance.now() - start).toFixed(0).padStart(8), 'ms')
  return result
}
const files = (root: string): Record<string, Uint8Array> => {
  const out: Record<string, Uint8Array> = {}
  const walk = (dir: string): void => { for (const name of readdirSync(dir)) { const path = join(dir, name); if (statSync(path).isDirectory()) walk(path); else out[relative(root, path)] = new Uint8Array(readFileSync(path)) } }
  walk(root)
  return out
}

const source = new Uint8Array(readFileSync(own[0]!)), store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
const packages: Record<string, string> = {}
for (const [name, path] of pairs('--dir')) packages[name] = (await putTreeDag(cas, files(path), 'public')).ref
const program = await timed('compile', () => compileWasmContinuation(source, { maxMemoryBytes: MEMORY, allowWasi: true, polls: 'io+fuel', residency: true }))
console.log(`${(source.length / 1024).toFixed(0)} KiB, compiled ${(program.bytes.length / 1024).toFixed(0)} KiB`)
const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, packages, maxMemoryBytes: MEMORY, maxFuel: MAX_FUEL, program: await putWasmContinuationProgram(cas, program, 'public') } as const
interface Output { readonly status?: string; readonly waitReason?: string; readonly checkpointRoot?: string; readonly stdout?: string; readonly stderr?: string; readonly exitCode?: number; readonly cumulativeFuelUsed?: string; readonly rejected?: string }
const start = { entry: '_start', argv: args, env: Object.fromEntries(pairs('--env')), ...(stdin === undefined ? {} : { stdin }) }
const step = async (on: ContentAddressedStore, quantum: Record<string, JsonValue>): Promise<Output> => {
  const result = await executeWasiProcV3({ cas: on, descriptor, partition: 'public', context: {}, inputs: { quantum } })
  if ('diagnostic' in result) console.log('  ', result.diagnostic)
  return result.output as Output
}
const forget = (): ContentAddressedStore => { clearPureWasiProcV3Memo(); clearWarmContinuationInstances(); return new ContentAddressedStore({ store }) }

/** Every step's output, up to `limit` steps. */
async function run(slice: number | undefined, device: () => ContentAddressedStore, limit = 1e9): Promise<Output[]> {
  const steps: Output[] = [], took: number[] = [], fuel = slice === undefined ? {} : { quantumFuel: slice }
  for (let at: string | undefined; steps.length < limit;) {
    const begun = performance.now(), out = await step(device(), at === undefined ? { ...start, ...fuel } : { entry: '_start', checkpointRoot: at, ...fuel })
    took.push(performance.now() - begun)
    steps.push(out)
    if (out.status !== 'suspended' || out.waitReason !== 'quantum') break
    at = out.checkpointRoot
  }
  took.sort((a, b) => a - b)
  console.log(`  ${steps.length} steps, the middle one ${took[took.length >> 1]!.toFixed(0)} ms`)
  return steps
}
const short = (o: Output): Record<string, unknown> => ({ ...o, stdout: o.stdout?.slice(-300), stderr: o.stderr?.slice(-600) })
const whole = (await timed('whole', () => run(undefined, () => cas)))[0]!
console.log(short(whole))
const again = (await timed('whole, once more', () => { clearPureWasiProcV3Memo(); return run(undefined, () => cas) }))[0]!
clearPureWasiProcV3Memo()
resetPerfCounters()
const kept = await timed('in slices, a device that keeps its instance', () => run(quantumFuel, () => cas))
const counts = perfCounters()
console.log(`  warm instances: ${counts['wasm-continuation.warm-instance-hit'] ?? 0} hits, ${counts['wasm-continuation.warm-instance-miss'] ?? 0} misses`)
const cold = await timed('in slices, a device that starts from the store', () => run(quantumFuel, forget, most))
const same = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b)
const last = kept.at(-1)!, outcome = (o: Output): unknown => [o.status, o.waitReason, o.exitCode, o.stdout, o.stderr, o.cumulativeFuelUsed]
console.log('again the same:', same(again, whole), ' slices end the same:', same(outcome(last), outcome(whole)), ' every cold step the same:', cold.every((o, i) => same(o, kept[i])))
if (own.includes('--once')) {
  const { quantumFuel: _, ...once } = { ...start, quantumFuel }
  const single = { ...descriptor, program: casRef((await putBlobDag(cas, source, 'public')).hash) }
  const out = await timed('one-shot', async () => (await executeWasiProcV3({ cas, descriptor: single, partition: 'public', context: {}, inputs: { args: once.argv, env: once.env, ...(stdin === undefined ? {} : { stdin }) } })).output as Output)
  console.log(short(out))
}
