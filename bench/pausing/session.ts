/**
 * A person at a program: one small step for each line typed, on a device that keeps the instance, and what of it is saving.
 *   npx tsx bench/pausing/session.ts <program> [--dir name=path]... [--env NAME=value]... [--line text]... [--rounds n] [--public] [--prof] -- args...
 * `--dir`: a folder that the program finds as `/pkg/<name>`. `--public`: in a public domain.
 * `--prof`: the functions that took the most time themselves.
 */
import { Session } from 'node:inspector/promises'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { basename, join, relative } from 'node:path'
import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, putTreeDag } from '@chronolog/records'
import { compileWasmContinuation } from '../../packages/materializer/src/wasm-continuation-compiler.js'
import { putWasmContinuationProgram } from '../../packages/materializer/src/wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '../../packages/materializer/src/wasi-proc-v3.js'

const all = process.argv.slice(2), split = all.indexOf('--'), own = split < 0 ? all : all.slice(0, split)
const values = (name: string): string[] => own.flatMap((a, i) => a === name ? [own[i + 1]!] : [])
const pairs = (name: string): [string, string][] => values(name).map(v => [v.slice(0, v.indexOf('=')), v.slice(v.indexOf('=') + 1)])
const files = (root: string): Record<string, Uint8Array> => {
  const out: Record<string, Uint8Array> = {}
  const walk = (dir: string): void => { for (const name of readdirSync(dir)) { const path = join(dir, name); if (statSync(path).isDirectory()) walk(path); else out[relative(root, path)] = new Uint8Array(readFileSync(path)) } }
  walk(root)
  return out
}
const MEMORY = 1 << 30, MAX_FUEL = 2 ** 50, partition = own.includes('--public') ? 'public' : 'private'
const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
const packages: Record<string, string> = {}
for (const [name, path] of pairs('--dir')) packages[name] = (await putTreeDag(cas, files(path), partition)).ref
const program = await compileWasmContinuation(new Uint8Array(readFileSync(own[0]!)), { maxMemoryBytes: MEMORY, allowWasi: true, polls: 'io+fuel', residency: true })
const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, packages, maxMemoryBytes: MEMORY, maxFuel: MAX_FUEL, program: await putWasmContinuationProgram(cas, program, partition) }
interface Output { readonly status?: string; readonly waitReason?: string; readonly checkpointRoot?: string; readonly stdout?: string; readonly stderr?: string; readonly quantumFuelUsed?: number; readonly usage?: { readonly pageWrites: number } }
const step = async (quantum: Record<string, JsonValue>): Promise<Output> => {
  const result = await executeWasiProcV3({ cas, descriptor, partition, context: {}, inputs: { quantum } })
  if ('diagnostic' in result) console.log('  ', result.diagnostic)
  return result.output as Output
}
let at = await step({ entry: '_start', argv: [basename(own[0]!), ...split < 0 ? [] : all.slice(split + 1)], env: Object.fromEntries(pairs('--env')), tty: { cols: 80, rows: 24 }, quantumFuel: 2_000_000_000 })
while (at.waitReason === 'quantum') at = await step({ entry: '_start', checkpointRoot: at.checkpointRoot!, quantumFuel: 2_000_000_000 })
console.log('ready', at.status, at.waitReason, at.stderr?.slice(0, 300) ?? '')
const inspector = new Session()
if (own.includes('--prof')) { inspector.connect(); await inspector.post('Profiler.enable'); await inspector.post('Debugger.enable') }
for (const line of values('--line')) {
  const took: number[] = []
  let last = at, fuel = 0
  const go = async (): Promise<void> => {
    const begun = performance.now()
    last = at = await step({ entry: '_start', checkpointRoot: at.checkpointRoot!, quantumFuel: 2_000_000_000, deliveries: [{ kind: 'stdin', data: `${line}\n` }] })
    fuel = at.quantumFuelUsed ?? 0
    // A line that takes longer than a slice goes on until the program waits for the next one
    for (; at.status === 'suspended' && at.waitReason === 'quantum'; fuel += at.quantumFuelUsed ?? 0) last = at = await step({ entry: '_start', checkpointRoot: at.checkpointRoot!, quantumFuel: 2_000_000_000 })
    took.push(performance.now() - begun)
    if (at.status !== 'suspended') throw new Error(JSON.stringify(at).slice(0, 500))
  }
  for (let i = 0; i < 5; i++) await go()
  took.length = 0
  resetPerfCounters()
  if (own.includes('--prof')) await inspector.post('Profiler.start')
  for (let i = 0; i < Number(values('--rounds')[0] ?? 30); i++) await go()
  took.sort((a, b) => a - b)
  console.log(line.slice(0, 50).padEnd(52), `${took[took.length >> 1]!.toFixed(1)} ms, fuel ${fuel}, pages written ${last.usage?.pageWrites}, says ${JSON.stringify(last.stdout?.slice(0, 40))}`)
  if (own.includes('--prof')) {
    const { profile } = await inspector.post('Profiler.stop')
    // By function, all of the program's own as one
    const self = new Map<string, { ms: number; frame: (typeof profile.nodes)[number]['callFrame'] }>(), nodes = new Map(profile.nodes.map(n => [n.id, n.callFrame]))
    profile.samples!.forEach((id, i) => {
      const frame = nodes.get(id)!, name = frame.url.startsWith('wasm') ? 'the program' : `${frame.functionName}:${frame.scriptId}:${frame.lineNumber}:${frame.columnNumber}`
      const entry = self.get(name) ?? { ms: 0, frame }
      entry.ms += profile.timeDeltas![i]! / 1000 / took.length
      self.set(name, entry)
    })
    for (const [name, { ms, frame }] of [...self].sort((x, y) => y[1].ms - x[1].ms).slice(0, 16)) {
      const text = name === 'the program' || frame.functionName !== '' ? '' : (await inspector.post('Debugger.getScriptSource', { scriptId: frame.scriptId })).scriptSource.split('\n')[frame.lineNumber]!.slice(frame.columnNumber, frame.columnNumber + 140)
      console.log('   ', ms.toFixed(2).padStart(7), 'ms', name === 'the program' ? name : `${frame.functionName || text} ${basename(frame.url)}`)
    }
  }
}
console.log(Object.fromEntries(Object.entries(perfCounters()).slice(0, 40)))
