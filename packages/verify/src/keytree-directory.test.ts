import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { createHash } from 'node:crypto'
import { bytesToHex, hexToBytes, utf8, type JsonValue } from '@chronolog/protocol'
import { KEY_BOX_SUITE_MLKEM, KEY_TREE_SUITE_MLKEM, generateMlKemKeyPair, readKeyTreeFromCas, writeKeyTreeToCas, type KeyTreeEpochPayload, type KeyTreeNodePublic } from '@chronolog/crypto'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox, seedStandardModules, CAS_BUILTIN_ID, CRYPTO_BUILTIN_ID } from '@chronolog/materializer'
import type { ReducerOutcome } from '../../materializer/src/reducer-types.js'

const PREFIX = 'cas:sha256-'
const hashOf = (ref: string) => ref.slice(PREFIX.length)
const decode = (bytes: Uint8Array) => JSON.parse(new TextDecoder().decode(bytes))
const wrap = bytesToHex(generateMlKemKeyPair(new Uint8Array(64).fill(17)).publicKey)
const digest = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex')
const wrapHash = digest(hexToBytes(wrap))

/** Storage-only fixtures keep full wire widths; signatures and KEM correctness have independent vector tests. */
function tree(slots: readonly number[], leafCount = 65_536): KeyTreeEpochPayload {
  const nodes: Record<string, KeyTreeNodePublic> = {
    '1': { index: 1, suite: KEY_BOX_SUITE_MLKEM, pubKey: wrap, pubKeyHash: wrapHash },
  }
  const memberLeaves: Record<string, number> = {}
  for (const slot of slots) {
    const member = slot.toString(16).padStart(3904, '0')
    memberLeaves[member] = slot
    nodes[String(leafCount + slot)] = { index: leafCount + slot, suite: KEY_BOX_SUITE_MLKEM, pubKey: wrap, pubKeyHash: wrapHash, member }
  }
  return { format: 'chronolog-keytree/v1', suite: KEY_TREE_SUITE_MLKEM, epoch: 0, leafCount, nodes, memberLeaves, copathBoxes: [] }
}

function memoryCas() {
  const bytes = new Map<string, Uint8Array>(), links = new Map<string, readonly string[]>()
  return {
    bytes, links,
    put: async (value: Uint8Array, children: readonly string[] = []) => {
      const hash = digest(value)
      bytes.set(hash, value); links.set(hash, children)
      return hash
    },
    get: async (hash: string) => bytes.get(hash) ?? null,
  }
}

describe('bounded post-quantum tree directories', () => {
  it('keeps a root with 4,096 full-size leaf chunks bounded and retains its exact CAS closure', async () => {
    const payload = tree(Array.from({ length: 4096 }, (_, index) => index * 16))
    const cas = memoryCas(), rootHash = await writeKeyTreeToCas(payload, cas.put)
    const rootBytes = cas.bytes.get(rootHash)!, root = decode(rootBytes)
    expect(root.leafDirectoryRefs).toHaveLength(16)
    expect(rootBytes.byteLength).toBeLessThan(4096)
    for (const [hash, bytes] of cas.bytes) if (hash !== rootHash) expect(bytes.byteLength).toBeLessThanOrEqual(64 * 1024)
    // The old flat list alone would exceed the 256 KiB root budget.
    expect(JSON.stringify(Array.from({ length: 4096 }, () => `${PREFIX}${'a'.repeat(64)}`)).length).toBeGreaterThan(256 * 1024)
    const retained = new Set<string>()
    const visit = (hash: string) => {
      expect(cas.bytes.has(hash)).toBe(true)
      if (retained.has(hash)) return
      retained.add(hash)
      for (const child of cas.links.get(hash)!) visit(child)
    }
    visit(rootHash)
    expect(retained.size).toBe(cas.bytes.size)
    const read = await readKeyTreeFromCas(rootHash, cas.get)
    expect(read.ok).toBe(true)
    if (read.ok) expect(read.payload.memberLeaves).toEqual(payload.memberLeaves)
    const updated = tree([1, ...Array.from({ length: 4096 }, (_, index) => index * 16)])
    const updatedHash = await writeKeyTreeToCas(updated, cas.put)
    const updatedRoot = decode(cas.bytes.get(updatedHash)!)
    expect(updatedRoot.leafDirectoryRefs[0]).not.toBe(root.leafDirectoryRefs[0])
    expect(updatedRoot.leafDirectoryRefs.slice(1)).toEqual(root.leafDirectoryRefs.slice(1))
  }, 30_000)

  it('agrees with deterministic control replay across directory boundaries and rejects forged directory pages in the key-group program', async () => {
    await fc.assert(fc.asyncProperty(fc.uniqueArray(fc.integer({ min: 16, max: 65_535 }), { minLength: 1, maxLength: 8 }), async slots => {
      const payload = tree([0, 1, ...slots]), memory = memoryCas()
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const rootHash = await writeKeyTreeToCas(payload, async (bytes, links) => {
        const hash = await cas.put(bytes, links, 'public')
        memory.bytes.set(hash, bytes); memory.links.set(hash, links)
        return hash
      })
      const members = Object.keys(payload.memberLeaves).sort(), admin = members[0]!
      // The standard key-group program run on its own: the same deterministic call every replica's fold makes
      const imports = await seedStandardModules(cas), logId = 'cd'.repeat(32)
      const topicBindings = {
        $admission: { module: 'chronolog/admission', export: 'attestedAdmission' },
        $keys: { module: 'chronolog/groups', export: 'keyGroups' },
      }
      const topics: Record<string, JsonValue> = {
        $admission: { members: Object.fromEntries(members.map(publicKey => [publicKey, { publicKey, wrapKey: wrap, reader: true, writer: true, administrator: publicKey === admin }])), admission: { hostKey: admin } },
        $keys: { groups: { default: { currentEpoch: -1, epochs: {} } } },
      }
      const sandbox = new QuickJsSandbox()
      const run = async (hash: string) => {
        const input = { action: 'rotateGroupEpoch', epoch: 0, suite: payload.suite, scopeLogId: logId, keyCommitment: '11'.repeat(32), treeRef: `${PREFIX}${hash}` }
        const result = await sandbox.invoke({
          imports, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID, 'chronolog:cas': CAS_BUILTIN_ID }, topicBindings,
          moduleSpecifier: 'chronolog/groups', exportName: 'keyGroups', method: 'reduce', logId, state: topics.$keys!, payload: input, topics,
          tx: { logId, author: admin, authorTimestampMs: 1, operationId: 'rotate', opId: '01'.repeat(32), updates: [{ topic: '$keys', input }], updateIndex: 0, visibility: 'public' },
          cas, casPartition: 'public', readOnly: false, publicOnly: true, executionState: null, maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 400_000,
        })
        if (!result.ok) throw new Error(`${result.code}: ${result.detail ?? ''}`)
        const outcome = result.value as ReducerOutcome
        return { outcome, keys: outcome.ok ? outcome.state : topics.$keys }
      }
      const good = await run(rootHash)
      expect(good.outcome.ok).toBe(true)
      expect(good.keys).toMatchObject({ groups: { default: { epochs: { '0': { activeMembers: members } } } } })
      expect((await readKeyTreeFromCas(rootHash, memory.get)).ok).toBe(true)
      const root = decode(memory.bytes.get(rootHash)!), pageHash = hashOf(root.leafDirectoryRefs[0])
      const page = decode(memory.bytes.get(pageHash)!)
      const firstChunk = decode(memory.bytes.get(hashOf(page.refs[0]))!)
      const splitRefs: string[] = []
      for (const leaf of firstChunk.leaves) {
        const bytes = utf8(JSON.stringify({ ...firstChunk, leaves: [leaf] }))
        const hash = await cas.put(bytes, [], 'public'); memory.bytes.set(hash, bytes); splitRefs.push(`${PREFIX}${hash}`)
      }
      for (const malformed of [{ ...page, refs: [...page.refs, page.refs[0]] }, { ...page, index: page.index + 1 }, { ...page, kind: 'boxes' },
        { ...page, refs: [...splitRefs, ...page.refs.slice(1)] }]) {
        const forgedPage = await cas.put(utf8(JSON.stringify(malformed)), [], 'public')
        memory.bytes.set(forgedPage, utf8(JSON.stringify(malformed)))
        const forgedRootBytes = utf8(JSON.stringify({ ...root, leafDirectoryRefs: [`${PREFIX}${forgedPage}`, ...root.leafDirectoryRefs.slice(1)] }))
        const forgedRoot = await cas.put(forgedRootBytes, [], 'public')
        memory.bytes.set(forgedRoot, forgedRootBytes)
        expect(await readKeyTreeFromCas(forgedRoot, memory.get)).toMatchObject({ ok: false, corrupt: true })
        expect((await run(forgedRoot)).outcome).toMatchObject({ ok: false, code: 'tree_invalid' })
      }
      expect(await readKeyTreeFromCas(rootHash, async hash => hash === pageHash ? null : memory.get(hash))).toEqual({ ok: false, missingHashes: [pageHash] })
      sandbox.dispose()
    }), { numRuns: 12, seed: 78213 })
  }, 30_000)
})
