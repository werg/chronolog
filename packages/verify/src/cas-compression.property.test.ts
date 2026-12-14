/**
 * Layer 3: CAS body compression is physical framing only. For random CAS DAGs and random
 * page-log histories, every node hash, root, stored node and replica state root is the same with
 * compression on, off, and mixed between the writer, the transfer and the receiver.
 */
import { expect, it } from 'vitest'
import fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import {
  computeCasHash,
  ContentAddressedStore,
  isCompressedCasBody,
  MemoryBytesStore,
  type CasCompression,
} from '@chronolog/records'
import { LogApplicationSession, LogService, createLog, createLogIdentity } from '@chronolog/peer-session'
import { createCasAdapterMirrorStore, createCasMirrorClient, createCasMirrorHandler } from '@chronolog/peer-session/mirror'

type Kind = 'zero' | 'text' | 'noise' | 'tiny'
interface NodeSpec { readonly kind: Kind; readonly size: number; readonly seed: number; readonly links: readonly number[] }

function payload(spec: NodeSpec): Uint8Array {
  const out = new Uint8Array(spec.kind === 'tiny' ? spec.size % 64 : spec.size)
  let x = (spec.seed * 2654435761) >>> 0 || 1
  for (let i = 0; i < out.length; i++) {
    x ^= x << 13; x ^= x >>> 17; x ^= x << 5
    if (spec.kind === 'noise' || spec.kind === 'tiny') out[i] = x & 0xff
    else if (spec.kind === 'text') out[i] = 97 + ((i * 7 + spec.seed) % 23)
    else if ((x & 0x3ff) === 0) out[i] = x >>> 24
  }
  return out
}

const nodeSpec = fc.record({
  kind: fc.constantFrom<Kind>('zero', 'text', 'noise', 'tiny'),
  size: fc.integer({ min: 0, max: 12_288 }),
  seed: fc.integer({ min: 1, max: 1 << 30 }),
  links: fc.uniqueArray(fc.nat(), { maxLength: 4 }),
})
const compression = fc.constantFrom<CasCompression>('deflate-raw', 'none')

/** Write a DAG (each node may link earlier ones): the hashes (root last) and each node's links. */
async function writeDag(cas: ContentAddressedStore, specs: readonly NodeSpec[]): Promise<{ readonly hashes: string[]; readonly links: string[][] }> {
  const hashes: string[] = [], links: string[][] = []
  for (const spec of specs) {
    const own = hashes.length === 0 ? [] : [...new Set(spec.links.map(link => hashes[link % hashes.length]!))]
    links.push(own)
    hashes.push(await cas.put(payload(spec), own, 'public'))
  }
  // One root links every node, so one subgraph walk reaches the whole DAG.
  hashes.push(await cas.put(new Uint8Array(0), hashes, 'public'))
  return { hashes, links }
}

/** Every CAS node a store holds, as plain canonical bytes read by a cold reader that writes plain. */
async function plainNodes(store: MemoryBytesStore): Promise<Map<string, Uint8Array>> {
  const reader = new ContentAddressedStore({ store, compression: 'none' })
  reader.markPartial()
  const out = new Map<string, Uint8Array>()
  for (const key of await store.keys('cas/pub/')) {
    const hash = key.slice('cas/pub/'.length)
    out.set(hash, (await reader.getRaw(hash, 'public'))!)
  }
  return out
}

it('CAS hashes, stored nodes and transfers are identical with compression on, off and mixed', async () => {
  await fc.assert(fc.asyncProperty(
    fc.array(nodeSpec, { minLength: 1, maxLength: 12 }), compression, compression, compression, compression,
    async (specs, writer, transfer, receiver, mirrorClient) => {
      const source = new ContentAddressedStore({ store: new MemoryBytesStore(), compression: writer })
      const { hashes, links } = await writeDag(source, specs)
      const root = hashes[hashes.length - 1]!
      // Hashes never depend on the writer's encoding: they are the hashes of the plain nodes.
      const referenceStore = new MemoryBytesStore()
      const reference = new ContentAddressedStore({ store: referenceStore, compression: 'none' })
      expect((await writeDag(reference, specs)).hashes).toEqual(hashes)
      specs.forEach((spec, index) => expect(computeCasHash(payload(spec), links[index])).toBe(hashes[index]))
      const expected = await plainNodes(referenceStore)

      // Peer transfer: collected in one encoding, received by a store writing in another.
      const sent = await source.collectSubgraph([root], { allowedPartition: 'public', compression: transfer, maxNodes: 1024 })
      if (transfer === 'none') expect(sent.some(node => isCompressedCasBody(node.bytes))).toBe(false)
      const sinkStore = new MemoryBytesStore()
      await new ContentAddressedStore({ store: sinkStore, compression: receiver }).putManyVerified(sent)

      // HTTP mirror: the source served through the handler to a client of either setting.
      const handler = createCasMirrorHandler({ store: createCasAdapterMirrorStore(source), compression: transfer })
      const client = createCasMirrorClient('https://mirror.test', { compression: mirrorClient, fetch: (input, init) => handler(new Request(input, init)) })
      const mirrored = await client.fetchSubgraph(root, { maxNodes: 256 })
      const mirrorStore = new MemoryBytesStore()
      await new ContentAddressedStore({ store: mirrorStore, compression: receiver }).putManyVerified(mirrored.map(node => ({ ...node, partition: 'public' as const })))

      // Cold readers of every store see the same nodes, byte for byte, as the plain reference.
      for (const store of [sinkStore, mirrorStore]) {
        const got = await plainNodes(store)
        expect([...got.keys()].sort()).toEqual([...expected.keys()].sort())
        for (const [hash, bytes] of expected) expect(Buffer.compare(got.get(hash)!, bytes)).toBe(0)
      }
    },
  ), { numRuns: 40 })
})

const MODULE = `import { put, get } from 'chronolog:cas';
export default {
  reduce(state, tx) {
    const prior = state === null ? '' : JSON.parse(get(state.slice('cas:sha256-'.length))).bytesHex;
    const text = String(tx.payload).repeat(64) + prior.slice(0, 2048);
    return { ok: true, state: 'cas:sha256-' + put(text, state === null ? [] : [state.slice('cas:sha256-'.length)]) };
  },
};`

it('replica state roots are identical with compression on, off and mixed, also after a cold reopen', async () => {
  await fc.assert(fc.asyncProperty(
    fc.array(fc.string({ minLength: 1, maxLength: 24 }), { minLength: 1, maxLength: 6 }), compression,
    async (inputs, mixedWriter) => {
      const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
      const identity = createLogIdentity()
      const genesis = await createLog(host, { creator: identity, domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['value'] }] })
      const stores: MemoryBytesStore[] = []
      const open = async (mode: CasCompression) => {
        const store = new MemoryBytesStore()
        stores.push(store)
        return LogApplicationSession.open({ genesis, identity, host, store, cas: new ContentAddressedStore({ store, compression: mode }), syncIntervalMs: 0 })
      }
      const writer = await open('deflate-raw')
      const replicas = [writer, await open('none'), await open(mixedWriter)]
      try {
        await writer.sync()
        const module = 'cas:sha256-' + await writer.cas.put(utf8(MODULE), [], 'public')
        expect((await writer.session.bindTopic({ domain: 'app', topic: 'value', module, initialState: null })).ok).toBe(true)
        // A long first value, so the compressing replica has state worth compressing
        for (const input of ['compressible state text', ...inputs]) expect((await (await writer.write('value', 'set', input)).materialized()).outcome).toBe('accepted')
        await writer.sync()
        for (const replica of replicas) await replica.sync()
        const roots = replicas.map(replica => replica.session.computeStateRoot())
        expect(new Set(roots).size).toBe(1)
        expect(replicas.map(replica => replica.topic('value'))).toEqual(replicas.map(() => writer.topic('value')))
        // Not vacuous: the compressing replica holds compressed state nodes, the plain one none.
        const encodings = async (store: MemoryBytesStore) => Promise.all((await store.keys('cas/pub/')).map(async key => isCompressedCasBody((await store.get(key))!)))
        expect((await encodings(stores[0]!)).some(Boolean)).toBe(true)
        expect((await encodings(stores[1]!)).some(Boolean)).toBe(false)
        // Every node two replicas both hold reads back as identical plain bytes.
        const [compressed, plain, mixed] = await Promise.all(stores.map(plainNodes))
        for (const other of [compressed!, mixed!])
          for (const [hash, bytes] of plain!) if (other.has(hash)) expect(Buffer.compare(other.get(hash)!, bytes)).toBe(0)
      } finally { for (const replica of replicas) await replica.close() }
      // A cold reopen over the plain replica's store folds to the same root
      const reopened = await LogApplicationSession.open({ genesis, identity, host, store: stores[1]!, cas: new ContentAddressedStore({ store: stores[1]!, compression: 'deflate-raw' }), syncIntervalMs: 0 })
      try {
        await reopened.sync()
        expect(reopened.session.computeStateRoot()).toBe((await (async () => {
          const fresh = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
          try { await fresh.sync(); return fresh.session.computeStateRoot() } finally { await fresh.close() }
        })()))
      } finally { await reopened.close() }
    },
  ), { numRuns: 12 })
}, 240_000)
