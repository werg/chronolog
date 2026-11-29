import { describe, expect, it } from 'vitest'
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex } from '@chronolog/protocol'
import {
  buildTreeEpochUpdate,
  epochKeyCommitment,
  generateX25519KeyPair,
  generateXWingKeyPair,
  KEY_TREE_BOXES_FORMAT,
  KEY_TREE_SUITE_X25519,
  KEY_TREE_SUITE_XWING,
  openTreeEpochFromCas,
  readKeyTreeFromCas,
  writeKeyTreeToCas,
} from './index.js'

function hexKey(n: number): string {
  return bytesToHex(sha256(new TextEncoder().encode(`member:${n}`)))
}

describe('Key-Tagged TreeKEM scaling (O(log N) open & chunked copath boxes)', () => {
  it('opens a 64-member tree epoch in O(log N) CAS reads and tolerates missing unrelated subtrees', async () => {
    const scope = 'ab'.repeat(32)
    const devices = await Promise.all(
      Array.from({ length: 64 }, async (_, i) => ({
        publicKey: hexKey(i),
        wrap: await generateX25519KeyPair(),
      })),
    )

    const built = await buildTreeEpochUpdate({
      scope,
      epoch: 0,
      updaterPublicKey: devices[0]!.publicKey,
      activeMembers: devices.map(d => ({ publicKey: d.publicKey, wrapKey: bytesToHex(d.wrap.publicKeyBytes) })),
      suite: KEY_TREE_SUITE_X25519,
    })

    const cas = new Map<string, Uint8Array>()
    const rootHash = await writeKeyTreeToCas(built.payload, async bytes => {
      const h = bytesToHex(sha256(bytes))
      cas.set(h, bytes)
      return h
    })

    // Full readKeyTreeFromCas reads every subtree node + leaf chunks.
    let fullReads = 0
    const full = await readKeyTreeFromCas(rootHash, async h => {
      fullReads++
      return cas.get(h) ?? null
    })
    expect(full.ok).toBe(true)

    // Targeted openTreeEpochFromCas for an arbitrary member reads ONLY O(log N) nodes.
    const reader = devices[42]!
    const touched = new Set<string>()
    let targetedReads = 0
    const opened = await openTreeEpochFromCas({
      rootHash,
      getCas: async h => {
        targetedReads++
        touched.add(h)
        return cas.get(h) ?? null
      },
      scope,
      keyCommitment: epochKeyCommitment(built.epochKey),
      wrapPrivateKey: reader.wrap.privateKey,
      wrapPublicKeyHex: bytesToHex(reader.wrap.publicKeyBytes),
    })
    expect(opened.ok).toBe(true)
    if (!opened.ok) return
    expect(bytesToHex(opened.epochKey)).toBe(bytesToHex(built.epochKey))
    expect(targetedReads).toBeLessThan(fullReads)
    expect(targetedReads).toBeLessThanOrEqual(8) // root + <= 6 levels for 64 leaves

    // Drop every CAS node NOT on reader's path: reader STILL opens without needing unrelated subtrees!
    const prunedCas = new Map<string, Uint8Array>()
    for (const h of touched) prunedCas.set(h, cas.get(h)!)
    const openedPruned = await openTreeEpochFromCas({
      rootHash,
      getCas: async h => prunedCas.get(h) ?? null,
      scope,
      keyCommitment: epochKeyCommitment(built.epochKey),
      wrapPrivateKey: reader.wrap.privateKey,
      wrapPublicKeyHex: bytesToHex(reader.wrap.publicKeyBytes),
    })
    expect(openedPruned.ok).toBe(true)

    // Drop one node on reader's path (not the root): reports ONLY that missing hash.
    const pathNodeHash = [...touched].find(h => h !== rootHash)!
    prunedCas.delete(pathNodeHash)
    const missing = await openTreeEpochFromCas({
      rootHash,
      getCas: async h => prunedCas.get(h) ?? null,
      scope,
      keyCommitment: epochKeyCommitment(built.epochKey),
      wrapPrivateKey: reader.wrap.privateKey,
      wrapPublicKeyHex: bytesToHex(reader.wrap.publicKeyBytes),
    })
    expect(missing.ok).toBe(false)
    if (missing.ok) return
    expect(missing.missingHashes).toEqual([pathNodeHash])
  })

  it('chunks large hybrid PQ X-Wing copathBoxes into chronolog-keytree-boxes/v1 CAS nodes', async () => {
    const scope = 'cd'.repeat(32)
    // 64 hybrid PQ X-Wing members on a blank initial tree produce ~64 X-Wing boxes (~160 KiB > 128 KiB inline cap).
    const members = Array.from({ length: 64 }, (_, i) => {
      const pq = generateXWingKeyPair()
      return { publicKey: hexKey(100 + i), pq }
    })

    const built = await buildTreeEpochUpdate({
      scope,
      epoch: 0,
      updaterPublicKey: members[0]!.publicKey,
      activeMembers: members.map(m => ({ publicKey: m.publicKey, pqWrapKey: bytesToHex(m.pq.publicKey) })),
      suite: KEY_TREE_SUITE_XWING,
    })
    expect(built.payload.copathBoxes.length).toBeGreaterThanOrEqual(64)

    const cas = new Map<string, Uint8Array>()
    const rootHash = await writeKeyTreeToCas(built.payload, async bytes => {
      const h = bytesToHex(sha256(bytes))
      cas.set(h, bytes)
      return h
    })

    const rootJson = JSON.parse(new TextDecoder().decode(cas.get(rootHash))) as {
      copathBoxes: unknown[]
      copathBoxChunkRefs?: string[]
    }
    expect(rootJson.copathBoxes).toEqual([])
    expect(Array.isArray(rootJson.copathBoxChunkRefs)).toBe(true)
    expect(rootJson.copathBoxChunkRefs!.length).toBeGreaterThanOrEqual(4)
    const firstChunkHash = rootJson.copathBoxChunkRefs![0]!.slice('cas:sha256-'.length)
    const firstChunk = JSON.parse(new TextDecoder().decode(cas.get(firstChunkHash))) as { format: string; boxes: unknown[] }
    expect(firstChunk.format).toBe(KEY_TREE_BOXES_FORMAT)

    // Both full readKeyTreeFromCas and targeted openTreeEpochFromCas work seamlessly.
    const full = await readKeyTreeFromCas(rootHash, async h => cas.get(h) ?? null)
    expect(full.ok).toBe(true)
    if (full.ok) expect(full.payload.copathBoxes.length).toBe(built.payload.copathBoxes.length)

    const sample = members[33]!
    const dummyWrap = await generateX25519KeyPair()
    const opened = await openTreeEpochFromCas({
      rootHash,
      getCas: async h => cas.get(h) ?? null,
      scope,
      keyCommitment: epochKeyCommitment(built.epochKey),
      wrapPrivateKey: dummyWrap.privateKey,
      wrapPublicKeyHex: bytesToHex(dummyWrap.publicKeyBytes),
      pqSecretKey: sample.pq.secretKey,
      pqPublicKeyHex: bytesToHex(sample.pq.publicKey),
    })
    expect(opened.ok).toBe(true)
    if (opened.ok) expect(bytesToHex(opened.epochKey)).toBe(bytesToHex(built.epochKey))
  })
})
