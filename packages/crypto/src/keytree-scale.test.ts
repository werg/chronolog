import { describe, expect, it } from 'vitest'
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex, mldsa65PublicKeyFromSeedSync } from '@chronolog/protocol'
import {
  buildTreeEpochUpdate,
  epochKeyCommitment,
  generateMlKemKeyPair,
  KEY_TREE_BOXES_FORMAT,
  KEY_TREE_SUITE_MLKEM,
  openTreeEpochFromCas,
  pubKeyHashHex,
  readKeyTreeFromCas,
  writeKeyTreeToCas,
} from './index.js'

function hexKey(n: number): string {
  return bytesToHex(mldsa65PublicKeyFromSeedSync(sha256(new TextEncoder().encode(`member:${n}`))))
}

describe('Key-Tagged TreeKEM scaling (O(log N) open & chunked copath boxes)', () => {
  it('opens a 64-member tree epoch in O(log N) CAS reads and tolerates missing unrelated subtrees', async () => {
    const scope = 'ab'.repeat(32)
    const devices = await Promise.all(
      Array.from({ length: 64 }, async (_, i) => ({
        publicKey: hexKey(i),
        wrap: generateMlKemKeyPair(),
      })),
    )

    const built = await buildTreeEpochUpdate({
      scope,
      epoch: 0,
      updaterPublicKey: devices[0]!.publicKey,
      activeMembers: devices.map(d => ({ publicKey: d.publicKey, wrapKey: bytesToHex(d.wrap.publicKey) })),
      suite: KEY_TREE_SUITE_MLKEM,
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
      wrapPrivateKey: reader.wrap.secretKey,
      wrapPublicKeyHex: bytesToHex(reader.wrap.publicKey),
    })
    expect(opened.ok).toBe(true)
    if (!opened.ok) return
    expect(bytesToHex(opened.epochKey)).toBe(bytesToHex(built.epochKey))
    expect(targetedReads).toBeLessThan(fullReads)
    expect(targetedReads).toBeLessThanOrEqual(12) // root + copath chunks + <= 6 subtree levels

    // Drop every CAS node NOT on reader's path: reader STILL opens without needing unrelated subtrees!
    const prunedCas = new Map<string, Uint8Array>()
    for (const h of touched) prunedCas.set(h, cas.get(h)!)
    const openedPruned = await openTreeEpochFromCas({
      rootHash,
      getCas: async h => prunedCas.get(h) ?? null,
      scope,
      keyCommitment: epochKeyCommitment(built.epochKey),
      wrapPrivateKey: reader.wrap.secretKey,
      wrapPublicKeyHex: bytesToHex(reader.wrap.publicKey),
    })
    expect(openedPruned.ok).toBe(true)

    // Drop one node on reader's path (not the root): reports ONLY that missing hash.
    const pathNodeHash = (JSON.parse(new TextDecoder().decode(cas.get(rootHash))) as { treeRootRef: string }).treeRootRef.slice('cas:sha256-'.length)
    prunedCas.delete(pathNodeHash)
    const missing = await openTreeEpochFromCas({
      rootHash,
      getCas: async h => prunedCas.get(h) ?? null,
      scope,
      keyCommitment: epochKeyCommitment(built.epochKey),
      wrapPrivateKey: reader.wrap.secretKey,
      wrapPublicKeyHex: bytesToHex(reader.wrap.publicKey),
    })
    expect(missing.ok).toBe(false)
    if (missing.ok) return
    expect(missing.missingHashes).toEqual([pathNodeHash])

    // Two decryptable candidates sharing an unavailable path remain a missing dependency,
    // not a false cycle/corruption report on the second attempt.
    const candidate = built.payload.copathBoxes.find(box => box.targetPubKeyHash === pubKeyHashHex(bytesToHex(reader.wrap.publicKey)))!
    const duplicatedRoot = await writeKeyTreeToCas({ ...built.payload, copathBoxes: [candidate, candidate] }, async bytes => {
      const h = bytesToHex(sha256(bytes)); cas.set(h, bytes); return h
    })
    expect(await openTreeEpochFromCas({
      rootHash: duplicatedRoot, getCas: async h => h === pathNodeHash ? null : cas.get(h) ?? null,
      scope, keyCommitment: epochKeyCommitment(built.epochKey), wrapPrivateKey: reader.wrap.secretKey,
      wrapPublicKeyHex: bytesToHex(reader.wrap.publicKey),
    })).toEqual({ ok: false, missingHashes: [pathNodeHash] })
  })

  it('chunks large pure PQ ML-KEM-768 copathBoxes into chronolog-keytree-boxes/v1 CAS nodes', async () => {
    const scope = 'cd'.repeat(32)
    // 64 pure PQ ML-KEM-768 members on a blank initial tree produce ~64 ML-KEM-768 boxes (~160 KiB > 128 KiB inline cap).
    const members = Array.from({ length: 64 }, (_, i) => {
      const pq = generateMlKemKeyPair()
      return { publicKey: hexKey(100 + i), pq }
    })

    const built = await buildTreeEpochUpdate({
      scope,
      epoch: 0,
      updaterPublicKey: members[0]!.publicKey,
      activeMembers: members.map(m => ({ publicKey: m.publicKey, wrapKey: bytesToHex(m.pq.publicKey) })),
      suite: KEY_TREE_SUITE_MLKEM,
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
      copathBoxDirectoryRefs?: string[]
    }
    expect(rootJson.copathBoxes).toEqual([])
    expect(rootJson.copathBoxDirectoryRefs).toHaveLength(1)
    const pageHash = rootJson.copathBoxDirectoryRefs![0]!.slice('cas:sha256-'.length)
    const page = JSON.parse(new TextDecoder().decode(cas.get(pageHash))) as { refs: string[] }
    expect(page.refs.length).toBeGreaterThanOrEqual(4)
    const firstChunkHash = page.refs[0]!.slice('cas:sha256-'.length)
    const firstChunk = JSON.parse(new TextDecoder().decode(cas.get(firstChunkHash))) as { format: string; boxes: unknown[] }
    expect(firstChunk.format).toBe(KEY_TREE_BOXES_FORMAT)
    // Box directory pages are bounded, typed and cannot alias a ciphertext chunk twice.
    for (const changes of [{ kind: 'leaves' }, { refs: [...page.refs, page.refs[0]] }, { index: 1 }]) {
      const forgedPageBytes = new TextEncoder().encode(JSON.stringify({ ...page, ...changes }))
      const forgedPageHash = bytesToHex(sha256(forgedPageBytes)); cas.set(forgedPageHash, forgedPageBytes)
      const forgedRootBytes = new TextEncoder().encode(JSON.stringify({ ...rootJson, copathBoxDirectoryRefs: [`cas:sha256-${forgedPageHash}`] }))
      const forgedRootHash = bytesToHex(sha256(forgedRootBytes)); cas.set(forgedRootHash, forgedRootBytes)
      expect(await readKeyTreeFromCas(forgedRootHash, async h => cas.get(h) ?? null)).toMatchObject({ ok: false, corrupt: true })
      expect(await openTreeEpochFromCas({ rootHash: forgedRootHash, getCas: async h => cas.get(h) ?? null,
        scope, keyCommitment: epochKeyCommitment(built.epochKey), wrapPrivateKey: members[0]!.pq.secretKey,
        wrapPublicKeyHex: bytesToHex(members[0]!.pq.publicKey) })).toMatchObject({ ok: false, corrupt: true })
    }

    // Both full readKeyTreeFromCas and targeted openTreeEpochFromCas work seamlessly.
    const full = await readKeyTreeFromCas(rootHash, async h => cas.get(h) ?? null)
    expect(full.ok).toBe(true)
    if (full.ok) expect(full.payload.copathBoxes.length).toBe(built.payload.copathBoxes.length)

    const sample = members[33]!
    const opened = await openTreeEpochFromCas({
      rootHash,
      getCas: async h => cas.get(h) ?? null,
      scope,
      keyCommitment: epochKeyCommitment(built.epochKey),
      wrapPrivateKey: sample.pq.secretKey,
      wrapPublicKeyHex: bytesToHex(sample.pq.publicKey),
    })
    expect(opened.ok).toBe(true)
    if (opened.ok) expect(bytesToHex(opened.epochKey)).toBe(bytesToHex(built.epochKey))
  })
})
