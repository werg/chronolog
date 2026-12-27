/**
 * What a slice of a real job touches of its state, which is what a proof of it would open (docs/WASM_NATIVE_JOBS.md).
 *   npx tsx bench/pausing/states.ts <program> [--dir name=path]... [--env NAME=value]... [--quantum fuel]... [--steps n] [--line text]... [--tty] [--name argv0] -- args...
 * Each step starts from the store alone, so the pages it fills are those that it touches. `--line`: what is typed, one step after another, once the program waits.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { basename, join, relative } from 'node:path'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, putTreeDag } from '@chronolog/records'
import { compileWasmContinuation } from '../../packages/materializer/src/wasm-continuation-compiler.js'
import { clearWarmContinuationInstances } from '../../packages/materializer/src/wasm-continuation-prototype.js'
import { putWasmContinuationProgram } from '../../packages/materializer/src/wasi-proc-v3-quantum.js'
import { clearPureWasiProcV3Memo, executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '../../packages/materializer/src/wasi-proc-v3.js'

const all = process.argv.slice(2), split = all.indexOf('--'), own = split < 0 ? all : all.slice(0, split)
const values = (name: string): string[] => own.flatMap((a, i) => a === name ? [own[i + 1]!] : [])
const pairs = (name: string): [string, string][] => values(name).map(v => [v.slice(0, v.indexOf('=')), v.slice(v.indexOf('=') + 1)])
const files = (root: string): Record<string, Uint8Array> => {
  const out: Record<string, Uint8Array> = {}
  const walk = (dir: string): void => { for (const name of readdirSync(dir)) { const path = join(dir, name); if (statSync(path).isDirectory()) walk(path); else out[relative(root, path)] = new Uint8Array(readFileSync(path)) } }
  walk(root)
  return out
}
const MEMORY = 1 << 30, MAX_FUEL = 2 ** 50, store = new MemoryBytesStore(), first = new ContentAddressedStore({ store })
const packages: Record<string, string> = {}
for (const [name, path] of pairs('--dir')) packages[name] = (await putTreeDag(first, files(path), 'public')).ref
const program = await compileWasmContinuation(new Uint8Array(readFileSync(own[0]!)), { maxMemoryBytes: MEMORY, allowWasi: true, polls: 'io+fuel', residency: true })
const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, packages, maxMemoryBytes: MEMORY, maxFuel: MAX_FUEL, program: await putWasmContinuationProgram(first, program, 'public') }
interface Output { readonly status?: string; readonly waitReason?: string; readonly checkpointRoot?: string; readonly stderr?: string; readonly quantumFuelUsed?: number; readonly usage?: { readonly pageWrites?: number } }
interface Slice { readonly fuel: number; readonly touched: number; readonly written: number; readonly blocks: number; readonly small: number; readonly bytes: number; readonly live: number; readonly frames: number; readonly globals: number; readonly host: number }

const bytesOf = async (cas: ContentAddressedStore, hash: string): Promise<Uint8Array> => (await cas.get(hash, 'public'))!.bytes
/** The leaves of a page file, by page; nothing for a page of zeros. */
async function leaves(cas: ContentAddressedStore, root: string): Promise<Map<number, string>> {
  const { depth, treeRoot } = JSON.parse(new TextDecoder().decode(await bytesOf(cas, root))) as { depth: number; treeRoot: string | null }
  let level = new Map<number, string>(treeRoot === null ? [] : [[0, treeRoot]])
  for (let d = 0; d < depth; d++) {
    const next = new Map<number, string>()
    for (const [i, hash] of level) {
      const node = await bytesOf(cas, hash)
      for (let j = 0; j < 64; j++) { const child = Buffer.from(node.subarray(32 * j, 32 * j + 32)).toString('hex'); if (/[^0]/u.test(child)) next.set(64 * i + j, child) }
    }
    level = next
  }
  return level
}
const refHash = (ref: string): string => ref.slice('cas:sha256-'.length)

async function measure(from: string | undefined, quantum: Record<string, JsonValue>): Promise<{ out: Output; slice?: Slice }> {
  clearPureWasiProcV3Memo(); clearWarmContinuationInstances()
  const cas = new ContentAddressedStore({ store }), result = await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, inputs: { quantum: { ...quantum, save: true } } }), out = result.output as Output
  if ('diagnostic' in result) console.log('  ', result.diagnostic)
  if (out.checkpointRoot === undefined) return { out }
  const headerOf = async (ref: string) => JSON.parse(new TextDecoder().decode(await bytesOf(cas, refHash(ref)))) as { memoryRoot: string; memoryBytes: number; stackRoot: string; globalsBase64: string; wasiState?: unknown; wasiStateRoot?: string }
  const header = await headerOf(out.checkpointRoot)
  if (header.memoryRoot === undefined) return { out }
  const after = await leaves(cas, refHash(header.memoryRoot)), before = from === undefined ? new Map<number, string>() : await leaves(cas, refHash((await headerOf(from)).memoryRoot))
  const zeros = new Uint8Array(4096), page = async (of: Map<number, string>, i: number): Promise<Uint8Array> => of.has(i) ? await bytesOf(cas, of.get(i)!) : zeros
  let written = 0, blocks = 0, small = 0
  for (const i of new Set([...before.keys(), ...after.keys()])) {
    if (before.get(i) === after.get(i)) continue
    written++
    const [a, b] = [await page(before, i), await page(after, i)]
    for (let at = 0; at < 4096; at += 1024) if (!Buffer.from(a.subarray(at, at + 1024)).equals(b.subarray(at, at + 1024))) blocks++
    for (let at = 0; at < 4096; at += 64) if (!Buffer.from(a.subarray(at, at + 64)).equals(b.subarray(at, at + 64))) small++
  }
  const touched = 'workingSet' in result ? result.workingSet?.pages.length ?? 0 : 0
  return { out, slice: { fuel: out.quantumFuelUsed ?? 0, touched, written, blocks, small, bytes: header.memoryBytes, live: after.size, frames: (await bytesOf(cas, refHash(header.stackRoot))).length,
    globals: header.globalsBase64.length * 3 / 4, host: header.wasiStateRoot === undefined ? JSON.stringify(header.wasiState ?? null).length : (await bytesOf(cas, refHash(header.wasiStateRoot))).length } }
}
const middle = (all: readonly number[]): number => [...all].sort((a, b) => a - b)[all.length >> 1] ?? 0, most = (all: readonly number[]): number => Math.max(0, ...all)
function say(label: string, slices: readonly Slice[]): void {
  const of = (key: keyof Slice): string => `${middle(slices.map(s => s[key])).toFixed(0)}/${most(slices.map(s => s[key])).toFixed(0)}`
  const last = slices.at(-1)
  console.log(`${label}: ${slices.length} slices, middle/most: fuel ${of('fuel')}, pages touched ${of('touched')}, written ${of('written')} (1 KiB ${of('blocks')}, 64 B ${of('small')}), frames ${of('frames')} B, globals ${of('globals')} B, host ${of('host')} B; memory ${((last?.bytes ?? 0) / 2 ** 20).toFixed(1)} MiB, ${last?.live ?? 0} pages not zero`)
}
const start = { entry: '_start', argv: [values('--name')[0] ?? basename(own[0]!), ...split < 0 ? [] : all.slice(split + 1)], env: Object.fromEntries(pairs('--env')), ...(own.includes('--tty') ? { tty: { cols: 80, rows: 24 } } : {}) }
if (own.includes('--say')) console.log(JSON.stringify((await measure(undefined, { ...start, quantumFuel: 2_000_000_000 })).out).slice(0, 1500))
const steps = Number(values('--steps')[0] ?? 24)
for (const quantumFuel of values('--quantum').map(Number)) {
  const slices: Slice[] = []
  let at: string | undefined, out: Output = {}
  for (let i = 0; i < steps; i++) {
    const got = await measure(at, at === undefined ? { ...start, quantumFuel } : { entry: '_start', checkpointRoot: at, quantumFuel })
    out = got.out
    if (got.slice !== undefined) slices.push(got.slice)
    if (out.status !== 'suspended' || out.waitReason !== 'quantum') break
    at = out.checkpointRoot
  }
  // The first slice begins with the program's own memory
  say(`slices of ${quantumFuel} (${out.status} ${out.waitReason ?? ''})`, slices.slice(1))
}
if (values('--line').length > 0) {
  let { out } = await measure(undefined, { ...start, quantumFuel: 2_000_000_000 })
  while (out.status === 'suspended' && out.waitReason === 'quantum') ({ out } = await measure(out.checkpointRoot, { entry: '_start', checkpointRoot: out.checkpointRoot!, quantumFuel: 2_000_000_000 }))
  for (const line of values('--line')) {
    const { out: next, slice } = await measure(out.checkpointRoot, { entry: '_start', checkpointRoot: out.checkpointRoot!, quantumFuel: 2_000_000_000, deliveries: [{ kind: 'stdin', data: `${line}\n` }] })
    if (slice !== undefined) say(`typed ${JSON.stringify(line)} (${next.waitReason ?? next.status})`, [slice])
    out = next
    if (out.status !== 'suspended') break
  }
}
