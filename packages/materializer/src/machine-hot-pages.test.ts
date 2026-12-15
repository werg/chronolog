import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { signClaimFact } from '@chronolog/derivations'
import type { UsageVector } from '@chronolog/kernel'
import { ContentAddressedStore, MemoryBytesStore, MerklePageFile, prefetchMerklePages } from '@chronolog/records'
import { DerivationClaimIndex, DerivationTable, type DerivationAnswer, type DerivationClaim, type DerivePolicy } from './derivation-table.js'
import { MACHINE_BUILTIN_ID, MACHINE_PAGE_SIZE } from './machine-bridge.js'
import { MACHINE_DESCRIPTOR_FORMAT, MACHINE_PROFILE, putMachineDescriptor } from './machine-derivation.js'
import { encodeMachineHotPages, parseMachineHotPages } from './machine-hot-pages.js'
import { QuickJsSandbox } from './quickjs-sandbox.js'
import { MissingDependencyError } from './sandbox-errors.js'

const EMULATOR = new Uint8Array(readFileSync(new URL('../assets/machine/riscv-reactor.wasm', import.meta.url)))
const missing = (h: string): never => { throw new Error(`missing ${h}`) }

/** A guest that counts in x5 and stores the count to RAM_BASE + 256, forever: it touches page 0 alone. */
const COUNTER_PROGRAM = new Uint8Array(new Uint32Array([0x00000317, 0x00128293, 0x10533023, 0xff9ff06f]).buffer)

/** A machine host: resume the machine the inputs name, run some cycles, checkpoint it. */
const HOST = `
import { open } from 'chronolog:machine';
export default {
  derive({ inputs, emulator }) {
    const m = open({ emulator, snapshot: inputs.snapshot, ramRoot: inputs.ramRoot, ramSize: 1048576 });
    m.step(inputs.cycles);
    const roots = m.checkpoint();
    m.close();
    return { output: roots, reads: {} };
  },
  query(context, q) { return q.query === 'valid'; },
};
`

const hex = (ref: string) => ref.slice('cas:sha256-'.length)
const ref = (h: string) => `cas:sha256-${h}`
const RAM_SIZE = 1 << 20
/** Pages the guest's first emulator page (64 KiB) holds: all of them are read when it runs. */
const TOUCHED = Array.from({ length: 16 }, (_, i) => i)
/** Pages of the image nobody runs near. */
const UNTOUCHED = Array.from({ length: 16 }, (_, i) => 64 + i)

async function origin(program = COUNTER_PROGRAM) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const emulator = await cas.put(EMULATOR, [], 'public')
  const host = ref(await cas.put(utf8(HOST), [], 'public'))
  const fn = await putMachineDescriptor(cas, {
    format: MACHINE_DESCRIPTOR_FORMAT, profile: MACHINE_PROFILE, emulator: ref(emulator), builtin: MACHINE_BUILTIN_ID,
    host: { module: host, imports: {} }, maxRamBytes: RAM_SIZE, maxFuel: 1_000_000,
  })
  const ram = new MerklePageFile({ dbRoot: null, cas, partition: 'public', pageSize: MACHINE_PAGE_SIZE, onMissingCas: missing })
  for (const page of [...TOUCHED, ...UNTOUCHED]) ram.writeFrom(page * MACHINE_PAGE_SIZE, new Uint8Array(MACHINE_PAGE_SIZE).fill(page + 1))
  ram.writeFrom(0, program)
  ram.writeFrom(RAM_SIZE - MACHINE_PAGE_SIZE, new Uint8Array(MACHINE_PAGE_SIZE))
  const ramRoot = ram.commit()
  const leaf = async (page: number) => cas.put(new Uint8Array(MACHINE_PAGE_SIZE).fill(page + 1), [], 'public')
  return { cas, emulator, host, fn, ramRoot, untouchedLeaves: await Promise.all(UNTOUCHED.map(leaf)) }
}
type Origin = Awaited<ReturnType<typeof origin>>

async function copy(from: ContentAddressedStore, to: ContentAddressedStore, hash: string, closure: boolean): Promise<number> {
  const seen = new Set<string>()
  const queue = [hash]
  for (let h = queue.shift(); h !== undefined; h = queue.shift()) {
    if (seen.has(h)) continue
    seen.add(h)
    const node = await from.get(h, 'public')
    if (node === null) continue
    await to.put(node.bytes, node.links, 'public')
    if (closure) queue.push(...node.links)
  }
  return seen.size
}

/**
 * A cold replica: it holds the program (emulator, host, descriptor) and no RAM. Its log answers
 * `fetchClaimNodes` one node each (as the session does), and a fold that faults on a node fetches
 * what it links too (the session's `fetchContent`).
 */
async function replica(o: Origin, policy: DerivePolicy, claims: (drvHash: string) => readonly DerivationClaim[] = () => []) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  for (const h of [o.emulator, hex(o.host), hex(o.fn)]) await copy(o.cas, cas, h, true)
  const counts = { runs: 0, requests: 0, nodes: 0, faults: [] as string[] }
  const usage: UsageVector[] = []
  const sandbox = new QuickJsSandbox()
  const t = new DerivationTable({
    cas, sandbox, allowed: new Set([o.fn]), policy, claims,
    onRun: () => { counts.runs++ },
    onUsage: u => { usage.push(u) },
    fetchClaimNodes: async hashes => {
      counts.requests++
      for (const h of hashes) counts.nodes += await copy(o.cas, cas, h, false)
    },
  })
  /** The fold's loop: resolve, and on a missing node fetch it with what it links, then go again. */
  const resolve = async (request: { fn: string; inputs: never; context: null }): Promise<DerivationAnswer> => {
    for (let i = 0; i < 64; i++) {
      try {
        await t.resolve(request)
        return t.known(request)!
      } catch (err) {
        if (!(err instanceof MissingDependencyError)) throw err
        counts.faults.push(err.hash)
        counts.requests++
        counts.nodes += await copy(o.cas, cas, err.hash, true)
      }
    }
    throw new Error('too many faults')
  }
  const holds = (h: string) => cas.get(h, 'public').then(n => n !== null)
  return { cas, t, counts, usage, resolve, holds, dispose: () => sandbox.dispose() }
}

const first = (o: Origin) => ({ fn: o.fn, inputs: { ramRoot: ref(o.ramRoot), snapshot: null, cycles: 2000 } as never, context: null })
const ALICE = '1'.repeat(64)

describe('machine working sets (docs/LAZY_MEMORY.md, D)', () => {
  it('a run records the pages it touched as advice outside its output and read set; a cold replica that has it fetches just those pages, runs once, and folds the same output with the same fuel', async () => {
    // A read-only guest (jal x0, 0) cannot mask a missed fetch by writing
    // the same emulator page back at checkpoint time.
    const readOnly = await origin(Uint8Array.of(0x6f, 0, 0, 0))
    const reader = new QuickJsSandbox()
    try {
      const table = new DerivationTable({ cas: readOnly.cas, sandbox: reader, allowed: new Set([readOnly.fn]), policy: { mode: 'execute' } })
      const request = first(readOnly)
      await table.resolve(request)
      const advice = table.known(request)?.hotPagesRef
      expect(advice).toBeDefined()
      const pages = parseMachineHotPages((await readOnly.cas.get(hex(advice!), 'public'))!.bytes)
      expect(pages?.[0]?.pages).toEqual(expect.arrayContaining(TOUCHED))
    } finally { reader.dispose() }

    const o = await origin()
    // The device that ran it first holds everything
    const sandbox = new QuickJsSandbox()
    const usage: UsageVector[] = []
    const ran = new DerivationTable({ cas: o.cas, sandbox, allowed: new Set([o.fn]), policy: { mode: 'execute' }, onUsage: u => { usage.push(u) } })
    await ran.resolve(first(o))
    const a = ran.known(first(o))!
    sandbox.dispose()
    expect(a.basis).toBe('executed')
    expect(a.hotPagesRef).toMatch(/^cas:sha256-[0-9a-f]{64}$/u)
    const sets = parseMachineHotPages((await o.cas.get(hex(a.hotPagesRef!), 'public'))!.bytes)!
    const out = a.output as { snapshot: string; ramRoot: string }
    expect(sets).toEqual([{ from: o.ramRoot, to: [hex(out.ramRoot)], pages: expect.arrayContaining(TOUCHED) as unknown }])
    expect(sets[0]!.pages.some(p => UNTOUCHED.includes(p))).toBe(false)
    // Advice: nothing a run computes names it
    expect(JSON.stringify([a.output, a.reads])).not.toContain(hex(a.hotPagesRef!))

    // Without advice, the fold's fault on the RAM root fetches the whole image, and the run starts again
    const eager = await replica(o, { mode: 'execute' })
    const e = await eager.resolve(first(o))
    expect(e.outputRoot).toBe(a.outputRoot)
    expect(eager.counts.runs).toBe(2)
    expect(eager.counts.faults).toEqual([o.ramRoot])
    for (const leaf of o.untouchedLeaves) expect(await eager.holds(leaf)).toBe(true)

    // With the claim's advice: one run, no fault, one request per tree level, and no page it did not touch
    const claim: DerivationClaim = { runtime: MACHINE_PROFILE, signerHex: ALICE, outputRoot: a.outputRoot, readsRoot: a.readsRoot, factId: 'f'.repeat(64), hotPages: a.hotPagesRef! }
    const lazy = await replica(o, { mode: 'execute' }, drv => drv === a.keys.drvHash ? [claim] : [])
    const l = await lazy.resolve(first(o))
    expect(l.outputRoot).toBe(a.outputRoot)
    expect(lazy.counts.runs).toBe(1)
    expect(lazy.counts.faults).toEqual([])
    // The advice node, the manifest, the tree root, one interior level, the leaves
    expect(lazy.counts.requests).toBe(5)
    for (const leaf of o.untouchedLeaves) expect(await lazy.holds(leaf)).toBe(false)
    expect(lazy.counts.nodes).toBeLessThan(eager.counts.nodes)
    // Tier-1: the same charge however the pages arrived
    expect(lazy.usage.at(-1)).toEqual(usage.at(-1))
    expect(eager.usage.at(-1)).toEqual(usage.at(-1))
    eager.dispose()
    lazy.dispose()
  })

  it('the next step resumes from the root a claimed answer named: its run prefetches by that claim\'s advice', async () => {
    const o = await origin()
    const sandbox = new QuickJsSandbox()
    const ran = new DerivationTable({ cas: o.cas, sandbox, allowed: new Set([o.fn]), policy: { mode: 'execute' } })
    await ran.resolve(first(o))
    const a = ran.known(first(o))!
    const out = a.output as { snapshot: string; ramRoot: string }
    const next = { fn: o.fn, inputs: { ramRoot: out.ramRoot, snapshot: out.snapshot, cycles: 2000 } as never, context: null }
    await ran.resolve(next)
    const b = ran.known(next)!
    sandbox.dispose()

    const claim: DerivationClaim = { runtime: MACHINE_PROFILE, signerHex: ALICE, outputRoot: a.outputRoot, readsRoot: a.readsRoot, factId: 'f'.repeat(64), hotPages: a.hotPagesRef! }
    const r = await replica(o, { mode: 'trust', trustedSigners: '*', threshold: 1 }, drv => drv === a.keys.drvHash ? [claim] : [])
    expect((await r.resolve(first(o))).basis).toBe('claimed')
    expect(r.counts.runs).toBe(0)
    const n = await r.resolve(next)
    expect(n.outputRoot).toBe(b.outputRoot)
    // The device snapshot is read whole (one fault); no RAM page faults, and none it did not touch arrives
    expect(r.counts.faults).toEqual([hex(out.snapshot)])
    expect(r.counts.runs).toBe(2)
    for (const leaf of o.untouchedLeaves) expect(await r.holds(leaf)).toBe(false)
    r.dispose()
  })

  it('a prefetch asks one request per level for exactly the named pages, and skips pages it holds or that are zero', async () => {
    const o = await origin()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const asked: string[][] = []
    const fetch = async (hashes: readonly string[]) => {
      asked.push([...hashes])
      for (const h of hashes) await copy(o.cas, cas, h, false)
    }
    // Pages 0, 64 (non-zero) and 200 (zero: no leaf)
    expect(await prefetchMerklePages(cas, o.ramRoot, [0, 64, 200, -1, 1e9], { partition: 'public', fetch })).toBe(1 + 1 + 2 + 2)
    expect(asked.map(a => a.length)).toEqual([1, 1, 2, 2])
    const file = new MerklePageFile({ dbRoot: o.ramRoot, cas, partition: 'public', pageSize: MACHINE_PAGE_SIZE, onMissingCas: missing })
    expect(file.readRange(64 * MACHINE_PAGE_SIZE, 4)).toEqual(new Uint8Array(4).fill(65))
    expect(file.readRange(200 * MACHINE_PAGE_SIZE, 4)).toEqual(new Uint8Array(4))
    expect(() => file.readRange(MACHINE_PAGE_SIZE, 4)).toThrow(/missing/u)
    // Held now: nothing is asked again
    asked.length = 0
    expect(await prefetchMerklePages(cas, o.ramRoot, [0, 64], { partition: 'public', fetch })).toBe(0)
    expect(asked).toEqual([])
  })

  it('a signed claim carries the advice beside its read set, and the claim index keeps it', () => {
    const seed = new Uint8Array(32).fill(7)
    const drv = 'd'.repeat(64)
    const context = { reads: ref('e'.repeat(64)), hotPages: ref('a'.repeat(64)) }
    const fact = signClaimFact({
      target: { kind: 'log', logId: 'c'.repeat(64) }, label: 'public', authorPublicKey: mldsa65PublicKeyFromSeedSync(seed), signingSeed: seed,
      claim: { kind: 'execution', derivationHash: drv, outputRoot: ref('b'.repeat(64)), runtime: MACHINE_PROFILE, context },
    })
    const index = new DerivationClaimIndex()
    index.ingest(fact)
    expect(index.claims(drv)).toMatchObject([{ readsRoot: context.reads, hotPages: context.hotPages }])
    // Malformed advice is dropped, the claim kept
    const bad = signClaimFact({
      target: { kind: 'log', logId: 'c'.repeat(64) }, label: 'public', authorPublicKey: mldsa65PublicKeyFromSeedSync(seed), signingSeed: seed,
      claim: { kind: 'execution', derivationHash: 'f'.repeat(64), outputRoot: ref('b'.repeat(64)), runtime: MACHINE_PROFILE, context: { ...context, hotPages: 'x' } },
    })
    index.ingest(bad)
    expect(index.claims('f'.repeat(64))).toHaveLength(1)
    expect(index.claims('f'.repeat(64))[0]!.hotPages).toBeUndefined()
  })

  it('advice nodes are bounded and parsed strictly', () => {
    const bytes = encodeMachineHotPages([{ from: 'a'.repeat(64), to: ['b'.repeat(64)], pages: [3, 0, 1, 2, 9] }])!
    expect(new TextDecoder().decode(bytes)).toContain('"pages":[[0,4],[9,1]]')
    expect(parseMachineHotPages(bytes)).toEqual([{ from: 'a'.repeat(64), to: ['b'.repeat(64)], pages: [0, 1, 2, 3, 9] }])
    expect(encodeMachineHotPages([{ from: null, to: [], pages: [1] }])).toBeNull()
    const forged = (pages: unknown) => utf8(JSON.stringify({ format: 'chronolog-machine-hot-pages/v1', pageSize: 4096, sets: [{ from: null, to: ['b'.repeat(64)], pages }] }))
    expect(parseMachineHotPages(forged([[0, 1025]]))).toBeNull()
    expect(parseMachineHotPages(forged([[-1, 1]]))).toBeNull()
    expect(parseMachineHotPages(forged([[0, 0]]))).toBeNull()
    expect(parseMachineHotPages(utf8('{"format":"other"}'))).toBeNull()
  })
})
