/**
 * What a device has in memory decides how often a call runs, never how it ends. Trees with a broken,
 * absent or oversized node at a random place are read on devices that hold a random part of them and
 * keep a random number of bytes. Outcome, fuel and usage are those of a device that has everything in
 * memory; a device whose memory is too small for the call fails as a device (`HostFaultError`), and
 * says nothing about the program.
 */
import * as fc from 'fast-check'
import { expect, it } from 'vitest'
import { casRef, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { utf8 } from '@chronolog/canonical'
import { computeTotalFuel, DEFAULT_COST_SCHEDULE } from '@chronolog/kernel'
import { HostFaultError, MissingDependencyError, QuickJsSandbox, type ReducerInvocationResult } from '@chronolog/materializer'
import { DEFAULT_RUNTIME_MANIFEST } from '@chronolog/protocol'
import {
  computeCasHashPure, encodeProllyBranchNode, encodeProllyLeafNode, encodeProllyRootHeader, validateChunkerConfig, type ProllyBranchChild,
} from '@chronolog/prolly'

interface Node { readonly hash: string; readonly bytes: Uint8Array; readonly links: readonly string[] }
type Harm = { readonly kind: 'broken' | 'absent' | 'swapped'; readonly at: number } | null

const node = (bytes: Uint8Array, links: readonly string[] = []): Node => ({ hash: computeCasHashPure(bytes, links), bytes, links })
const keyOf = (i: number): string => `k${String(i).padStart(3, '0')}`

/** An order-keyed tree of `sizes.length` values, made by hand so that any of its nodes can be harmed. */
function treeOf(sizes: readonly number[], perLeaf: number, perBranch: number, harm: Harm): { root: string; nodes: Node[]; lost: string | null } {
  const nodes: Node[] = [], total = sizes.length
  let lost: string | null = null, made = 0
  /** Every node goes through here; the harmed one is named by its parent as it now is. */
  const add = (good: Node): string => {
    const harmed = harm !== null && made === harm.at
    made++
    if (!harmed) { nodes.push(good); return good.hash }
    if (harm.kind === 'absent') { lost = good.hash; return good.hash }
    // A node of another kind is one that decodes and does not fit
    const bad = harm.kind === 'broken' ? node(utf8(`no node ${harm.at}`)) : node(encodeProllyLeafNode([{ storageKey: utf8('zzz'), valueHash: '0'.repeat(64) }]).bytes, ['0'.repeat(64)])
    nodes.push(bad)
    return bad.hash
  }
  const values = sizes.map((size, i) => add(node(utf8(`${i}:`.padEnd(size, 'v')))))
  let level: ProllyBranchChild[] = []
  for (let at = 0; at < total; at += perLeaf) {
    const entries = values.slice(at, at + perLeaf).map((valueHash, i) => ({ storageKey: utf8(keyOf(at + i)), valueHash }))
    const { bytes, links, merkleHash } = encodeProllyLeafNode(entries)
    level.push({ maxKey: entries.at(-1)!.storageKey, casHash: add(node(bytes, links)), merkleHash, count: entries.length })
  }
  let height = 0
  while (level.length > 1) {
    height++
    const above: ProllyBranchChild[] = []
    for (let at = 0; at < level.length; at += perBranch) {
      const children = level.slice(at, at + perBranch), { bytes, links, merkleHash, count } = encodeProllyBranchNode(height, children)
      above.push({ maxKey: children.at(-1)!.maxKey, casHash: add(node(bytes, links)), merkleHash, count })
    }
    level = above
  }
  const top = level[0]!, header = encodeProllyRootHeader({ keyMode: 'order-keyed', domain: '', chunker: validateChunkerConfig(), count: total, height, merkleRoot: top.merkleHash, nodeCasHash: top.casHash })
  const root = node(header.bytes, header.links)
  nodes.push(root)
  return { root: root.hash, nodes, lost }
}

const READER = `
import { get, range } from 'chronolog:prolly'
const tried = f => { try { return f() } catch (error) { return 'refused ' + error.message } }
export default { query(_state, { root, calls }) {
  return calls.map(call => tried(() => call.key === undefined ? range(root, call).map(e => [e.key, e.valueHash, e.value.length]) : get(root, call.key)?.valueHash ?? null))
} }
`
const bound = fc.integer({ min: 0, max: 60 }).map(keyOf)
const call = fc.oneof(
  { weight: 3, arbitrary: fc.record({ start: bound, end: bound, limit: fc.integer({ min: 0, max: 30 }) }, { requiredKeys: [] }) },
  { weight: 1, arbitrary: fc.record({ key: bound }) },
)
// Sizes around what one request loads, what a small device keeps, and what a program may hold
const size = fc.oneof({ weight: 8, arbitrary: fc.integer({ min: 5, max: 400 }) }, { weight: 2, arbitrary: fc.integer({ min: 4_000, max: 40_000 }) }, { weight: 1, arbitrary: fc.constantFrom(300_000, 1_500_000) })

const scene = fc.record({
  sizes: fc.oneof(fc.array(size, { minLength: 1, maxLength: 8 }), fc.array(size, { minLength: 12, maxLength: 48 })),
  perLeaf: fc.integer({ min: 1, max: 5 }),
  perBranch: fc.integer({ min: 2, max: 6 }),
  harm: fc.option(fc.record({ kind: fc.constantFrom('broken' as const, 'absent' as const, 'swapped' as const), place: fc.nat(999).map(n => n / 1000), upper: fc.boolean() }), { freq: 5 }),
  calls: fc.array(call, { minLength: 1, maxLength: 3 }),
  // In hundredths of what the call needs
  fuel: fc.oneof(fc.constant(200), fc.integer({ min: 1, max: 100 })),
  held: fc.array(fc.boolean(), { minLength: 1, maxLength: 60 }),
  /** All above the values is here, as after their siblings brought it. */
  above: fc.boolean(),
  cacheBytes: fc.constantFrom(20_000, 100_000, 600_000, 4_000_000, undefined),
  partial: fc.boolean(),
})

it('what a device has in memory never decides how a call ends, what it costs or what it used', async () => {
  const seen = { ok: 0, refused: 0, fuel: 0, absent: 0, device: 0 }
  await fc.assert(fc.asyncProperty(scene, async s => {
    // MemoryBytesStore and cached QuickJS resolve as microtasks alone, which would starve the worker's event loop across 1,200 runs
    await new Promise(resolve => { setImmediate(resolve) })
    const count = treeOf(s.sizes, s.perLeaf, s.perBranch, null).nodes.length - 1, values = s.sizes.length
    // Half of the harm above the values: there are fewer nodes there, and more hangs on each
    const harm: Harm = s.harm === null ? null : { kind: s.harm.kind, at: s.harm.upper ? values + Math.floor(s.harm.place * (count - values)) : Math.floor(s.harm.place * count) }
    const { root, nodes, lost } = treeOf(s.sizes, s.perLeaf, s.perBranch, harm)
    const module = node(utf8(READER)), all = [module, ...nodes], held = new MemoryBytesStore()
    const service = new ContentAddressedStore({ store: held })
    for (const n of all) await service.put(n.bytes, n.links, 'public')
    const run = async (has: (i: number) => boolean, maxFuel: number, maxCacheBytes?: number, partial = false): Promise<unknown> => {
      const cas = new ContentAddressedStore({ store: held, ...(maxCacheBytes === undefined ? {} : { maxCacheBytes }) })
      if (partial) cas.markPartial()
      for (const [i, n] of all.entries()) if (has(i)) await cas.ensureLoaded(n.hash, 'public', { prefetch: false })
      return new QuickJsSandbox().invoke({
        imports: { r: casRef(module.hash) }, builtins: DEFAULT_RUNTIME_MANIFEST.builtins, moduleSpecifier: 'r', exportName: 'default', logId: 'a'.repeat(64), topics: {}, config: {},
        cas, casPartition: 'public', maxMemoryBytes: 16 * 1024 * 1024, maxFuel, reportUsage: true,
        method: 'query', state: null, payload: { root: casRef(root), calls: s.calls }, readOnly: true,
      }).catch((error: unknown) => {
        if (error instanceof HostFaultError) return 'device'
        if (error instanceof MissingDependencyError) return { absent: error.hash }
        throw error
      })
    }
    const everything = 256 * 1024 * 1024, whole = await run(() => true, 50_000_000, everything) as Partial<ReducerInvocationResult>
    // A budget that ends somewhere in the call
    const budget = Math.max(1, Math.floor(s.fuel / 100 * (whole.usage === undefined ? 200_000 : computeTotalFuel(whole.usage, DEFAULT_COST_SCHEDULE)))), expected = await run(() => true, budget, everything)
    const there = await run(i => (s.above && i > values) || s.held[i % s.held.length]!, budget, s.cacheBytes, s.partial)
    if (there === 'device') { expect(s.cacheBytes).toBeDefined(); seen.device++; return }
    expect(there).toEqual(expected)
    if (typeof expected === 'object' && expected !== null && 'absent' in expected) { expect(expected.absent).toBe(lost ?? '0'.repeat(64)); seen.absent++ }
    else if (!(expected as { ok: boolean }).ok) seen.fuel++
    else if (JSON.stringify(expected).includes('refused')) seen.refused++
    else seen.ok++
  }), { numRuns: 1_200, plugins: [fc.interruptAfterTimeLimit(200_000)], examples: [
    // The broken leaf is here, the values before it are not: whoever names them must not trip over it
    [{ sizes: Array(12).fill(20) as number[], perLeaf: 4, perBranch: 4, harm: { kind: 'broken', place: 0.4, upper: true }, calls: [{}], fuel: 200, held: [true, ...Array(12).fill(false) as boolean[], ...Array(5).fill(true) as boolean[]], above: true, cacheBytes: undefined, partial: false }],
  ] })
  // Each way a call can end came up
  expect(Math.min(...Object.values(seen)), JSON.stringify(seen)).toBeGreaterThan(3)
}, 260_000)
