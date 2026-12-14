import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex } from '@chronolog/canonical'
import { createSigningIdentity } from '@chronolog/authority'
import {
  buildTreeEpochUpdate,
  epochKeyCommitment,
  KEY_TREE_SUITE_MLKEM,
  openTreeEpoch,
  openTreeEpochFromCas,
  readKeyTreeFromCas,
  writeKeyTreeToCas,
  type KeyTreeEpochPayload,
  type TreeMemberLeafInput,
} from '@chronolog/crypto'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createWrapKeyPair, importWrapPrivateKey } from '@chronolog/peer-session'
import {
  firstMatchingSignalRule,
  signalRulesAllow,
  signalTopicMatches,
  type ResolvedSignalRule,
} from '../../signals/src/rules.js'

interface TestTreeMember {
  readonly publicKey: string
  readonly wrapPublicKey: string
  readonly wrapPrivateKey: Uint8Array
  cachedSeeds: Map<string, Uint8Array>
}

async function createTreeMembers(count: number): Promise<TestTreeMember[]> {
  const out: TestTreeMember[] = []
  for (let i = 0; i < count; i++) {
    const id = await createSigningIdentity()
    const wrap = await createWrapKeyPair()
    out.push({
      publicKey: id.publicKey,
      wrapPublicKey: wrap.publicKey,
      wrapPrivateKey: await importWrapPrivateKey(wrap.privateKey),
      cachedSeeds: new Map(),
    })
  }
  return out
}

describe('Verification Islands 3 and 5 — Key-Tagged TreeKEM & Signal Rules', () => {
  it.each([KEY_TREE_SUITE_MLKEM])(
    'fast-check: TreeKEM (%s) satisfies active-member availability, removed-member forward secrecy, CAS round-trip, and junk-box resilience',
    async suite => {
      const members = await createTreeMembers(5)
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const scope = 'a'.repeat(64)

      type TreeAction =
        | { readonly type: 'add'; readonly idx: number }
        | { readonly type: 'remove'; readonly idx: number }
        | { readonly type: 'rotate'; readonly updaterIdx: number }

      const actionArb: fc.Arbitrary<TreeAction> = fc.oneof(
        fc.integer({ min: 0, max: members.length - 1 }).map(idx => ({ type: 'add' as const, idx })),
        fc.integer({ min: 0, max: members.length - 1 }).map(idx => ({ type: 'remove' as const, idx })),
        fc.integer({ min: 0, max: members.length - 1 }).map(updaterIdx => ({ type: 'rotate' as const, updaterIdx })),
      )

      await fc.assert(
        fc.asyncProperty(fc.array(actionArb, { minLength: 2, maxLength: 6 }), async actions => {
          // Reset cached node seeds per run
          for (const m of members) m.cachedSeeds = new Map()
          const active = new Set<number>([0, 1])
          let prevTree: KeyTreeEpochPayload | null = null
          let epoch = 0

          for (const act of actions) {
            if (act.type === 'add') {
              active.add(act.idx)
            } else if (act.type === 'remove') {
              if (active.size <= 1) continue
              active.delete(act.idx)
            }
            const activeList = [...active].sort((a, b) => a - b)
            const updaterIdx = act.type === 'rotate' && active.has(act.updaterIdx) ? act.updaterIdx : activeList[0]!
            const updater = members[updaterIdx]!

            const leafInputs: TreeMemberLeafInput[] = activeList.map(i => ({
              publicKey: members[i]!.publicKey,
              wrapKey: members[i]!.wrapPublicKey,
            }))

            const updated = await buildTreeEpochUpdate({
              scope,
              epoch,
              updaterPublicKey: updater.publicKey,
              activeMembers: leafInputs,
              previousTree: prevTree,
              suite,
            })
            const commitment = epochKeyCommitment(updated.epochKey)
            // Cache updater's derived internal seeds
            for (const [h, seed] of updated.derivedSeeds) updater.cachedSeeds.set(h, seed)

            // Write to CAS and verify round-trip open via CAS!
            const getCas = async (hash: string): Promise<Uint8Array | null> => (await cas.get(hash, 'public'))?.bytes ?? null
            const treeRootHash = await writeKeyTreeToCas(updated.payload, (bytes, links) => cas.put(bytes, links, 'public'))
            const reread = await readKeyTreeFromCas(treeRootHash, getCas)
            expect(reread.ok).toBe(true)
            if (reread.ok) {
              expect(reread.payload.epoch).toBe(epoch)
              expect(reread.payload.suite).toBe(suite)
            }

            // Prepend a corrupted junk box targeting active members to prove junk-box resilience
            const poisonedPayload: KeyTreeEpochPayload = {
              ...updated.payload,
              copathBoxes: [
                ...(updated.payload.copathBoxes.length > 0
                  ? [{
                      ...updated.payload.copathBoxes[0]!,
                      ciphertext: '00'.repeat(48),
                    }]
                  : []),
                ...updated.payload.copathBoxes,
              ],
            }

            // 1. Every active member MUST open the EXACT epochKey matching commitment (even with junk box!)
            for (const idx of activeList) {
              const m = members[idx]!
              const opened = await openTreeEpoch({
                scope,
                payload: poisonedPayload,
                keyCommitment: commitment,
                wrapPrivateKey: m.wrapPrivateKey,
                wrapPublicKeyHex: m.wrapPublicKey,
                cachedNodeSeeds: m.cachedSeeds,
              })
              expect(opened).not.toBeNull()
              expect(bytesToHex(opened!.epochKey)).toBe(bytesToHex(updated.epochKey))
              expect(epochKeyCommitment(opened!.epochKey)).toBe(commitment)
              for (const [h, seed] of opened!.derivedSeeds) m.cachedSeeds.set(h, seed)

              // Also check CAS-backed direct open on one member
              if (idx === activeList[activeList.length - 1]) {
                const casOpened = await openTreeEpochFromCas({
                  rootHash: treeRootHash,
                  getCas,
                  scope,
                  keyCommitment: commitment,
                  wrapPrivateKey: m.wrapPrivateKey,
                  wrapPublicKeyHex: m.wrapPublicKey,
                  cachedNodeSeeds: m.cachedSeeds,
                })
                expect(casOpened.ok).toBe(true)
                if (casOpened.ok) {
                  expect(bytesToHex(casOpened.epochKey)).toBe(bytesToHex(updated.epochKey))
                }
              }
            }

            // 2. Every REMOVED / inactive member MUST FAIL (null) to open this epoch, even with stale cachedNodeSeeds!
            for (let idx = 0; idx < members.length; idx++) {
              if (active.has(idx)) continue
              const removed = members[idx]!
              const attempt = await openTreeEpoch({
                scope,
                payload: updated.payload,
                keyCommitment: commitment,
                wrapPrivateKey: removed.wrapPrivateKey,
                wrapPublicKeyHex: removed.wrapPublicKey,
                cachedNodeSeeds: removed.cachedSeeds,
              })
              expect(attempt).toBeNull()
            }

            prevTree = updated.payload
            epoch += 1
          }
        }),
        { seed: 20261130, numRuns: 8 },
      )
    },
    30_000,
  )

  it('fast-check: signal rule grammar is strictly fail-closed, first-match, and rejects multi-wildcard globs', () => {
    const topicArb = fc.stringMatching(/^[a-z0-9._-]{1,20}$/u)
    const patternArb = fc.oneof(
      fc.constant('*'),
      topicArb,
      topicArb.map(p => `${p}*`),
      fc.tuple(topicArb, topicArb).map(([a, b]) => `${a}*${b}*`),
      fc.constant(''),
    )
    const ruleArb: fc.Arbitrary<ResolvedSignalRule> = fc.record({
      topicPattern: patternArb,
      effect: fc.constantFrom<'allow' | 'deny'>('allow', 'deny'),
    })

    fc.assert(
      fc.property(fc.array(ruleArb, { maxLength: 15 }), topicArb, fc.array(ruleArb, { maxLength: 5 }), (rules, topic, tail) => {
        // 1. Empty rules ALWAYS deny (fail-closed)
        expect(signalRulesAllow([], topic)).toBe(false)

        // 2. First-match semantics
        const first = firstMatchingSignalRule(rules, topic)
        expect(signalRulesAllow(rules, topic)).toBe(first?.effect === 'allow')

        // 3. Monotonic prefix stability: once a matching rule exists in `rules`, appending `tail` can NEVER flip the verdict!
        if (first !== null) {
          expect(signalRulesAllow([...rules, ...tail], topic)).toBe(first.effect === 'allow')
        }

        // 4. Prepending a matching deny rule ALWAYS forces deny regardless of trailing allow rules!
        expect(signalRulesAllow([{ topicPattern: '*', effect: 'deny' }, ...rules], topic)).toBe(false)

        // 5. Multi-wildcard patterns like `a*b*` never match as globs (only literal equality)
        expect(signalTopicMatches('chat*room*', 'chat1room2')).toBe(false)
        expect(signalTopicMatches('chat*room*', 'chat*room*')).toBe(true)
      }),
      { seed: 20261130, numRuns: 500 },
    )
  })
})
