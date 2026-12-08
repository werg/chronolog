import { describe, expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { signFact } from './codec.js'
import type { AuthorityOracle, DomainProgram } from './domain-fold.js'
import { EphemeralTopicEngine } from './ephemeral.js'

const LOG_ID = 'a'.repeat(64)

function signer(fill: number) {
  const seed = new Uint8Array(32).fill(fill)
  const pub = mldsa65PublicKeyFromSeedSync(seed)
  return { seed, pub, hex: bytesToHex(pub) }
}

describe('Milestone 1: Self-sovereign EphemeralTopicEngine', () => {
  it('verifies ML-DSA-65 signatures, enforces Datalog authority, reads durable topics one-way, and drops superseded streams', async () => {
    const alice = signer(1)
    const mallory = signer(2)
    const authority: AuthorityOracle = {
      can: (principalHex, action) => principalHex === alice.hex && (action === 'write' || action === 'admin'),
      isSealed: () => false,
      fuelBudget: () => ({ mode: 'unmetered' }),
    }

    const cursorProgram: DomainProgram = {
      hash: '1'.repeat(64),
      reduce(state, command, input, ctx) {
        const cur = (state && typeof state === 'object' ? { ...(state as Record<string, unknown>) } : {}) as Record<string, unknown>
        const docTitle = (ctx.readTopic('doc') as { title?: string } | undefined)?.title ?? 'untitled'
        if (command === 'move') {
          cur[ctx.authorHex] = { ...(input as Record<string, unknown>), docTitle, intentId: ctx.intentId }
        }
        return { state: cur }
      },
    }

    const engine = new EphemeralTopicEngine({ logId: LOG_ID })
    engine.registerTopic({
      topic: 'presence/cursors',
      label: 'public',
      persistence: 'ephemeral-shared',
      program: cursorProgram,
      initialState: {},
      ttlMs: 5_000,
    })

    // 1. Authorized ML-DSA-65 signed ephemeral fact folds cleanly and reads durable topic `doc`
    const f1 = signFact(
      {
        v: 1,
        author: alice.pub,
        authorTime: 1000,
        target: { kind: 'log', logId: LOG_ID },
        label: 'public',
        parts: [{ kind: 'command', topic: 'presence/cursors', command: 'move', input: { x: 10, y: 20 } }],
      },
      alice.seed,
    )
    const [r1] = await engine.applySignedFact({
      fact: f1,
      authority,
      authorityPosition: 1,
      durableTopics: { doc: { title: 'Spec v2' } },
      stream: { streamId: 'stream-old', seq: 1, anchorStateRoot: 'b'.repeat(64) },
      nowMs: 1000,
    })
    expect(r1?.ok).toBe(true)
    expect((engine.getState('presence/cursors') as Record<string, { x: number; docTitle: string }>)[alice.hex]).toMatchObject({
      x: 10,
      docTitle: 'Spec v2',
    })

    // 2. Unauthorized author Mallory is rejected by Datalog AuthorityOracle!
    const fBad = signFact(
      {
        v: 1,
        author: mallory.pub,
        authorTime: 1001,
        target: { kind: 'log', logId: LOG_ID },
        label: 'public',
        parts: [{ kind: 'command', topic: 'presence/cursors', command: 'move', input: { x: 99, y: 99 } }],
      },
      mallory.seed,
    )
    const [rBad] = await engine.applySignedFact({ fact: fBad, authority, authorityPosition: 1, nowMs: 1001 })
    expect(rBad?.ok).toBe(false)
    expect(rBad?.reason).toContain('EPHEMERAL_UNAUTHORIZED')

    // 3. New stream supersedes `stream-old`; late frame from `stream-old` is dropped cleanly!
    const f2 = signFact(
      {
        v: 1,
        author: alice.pub,
        authorTime: 1002,
        target: { kind: 'log', logId: LOG_ID },
        label: 'public',
        parts: [{ kind: 'command', topic: 'presence/cursors', command: 'move', input: { x: 42, y: 84 } }],
      },
      alice.seed,
    )
    const [r2] = await engine.applySignedFact({
      fact: f2,
      authority,
      authorityPosition: 1,
      stream: { streamId: 'stream-new', seq: 1, supersedesStream: 'stream-old', anchorStateRoot: 'b'.repeat(64) },
      nowMs: 1002,
    })
    expect(r2?.ok).toBe(true)

    const fLate = signFact(
      {
        v: 1,
        author: alice.pub,
        authorTime: 1003,
        target: { kind: 'log', logId: LOG_ID },
        label: 'public',
        parts: [{ kind: 'command', topic: 'presence/cursors', command: 'move', input: { x: 1, y: 1 } }],
      },
      alice.seed,
    )
    const [rLate] = await engine.applySignedFact({
      fact: fLate,
      authority,
      authorityPosition: 1,
      stream: { streamId: 'stream-old', seq: 2, anchorStateRoot: 'b'.repeat(64) },
      nowMs: 1003,
    })
    expect(rLate?.ok).toBe(false)
    expect(rLate?.superseded).toBe(true)
    expect((engine.getState('presence/cursors') as Record<string, { x: number }>)[alice.hex]!.x).toBe(42)

    // 4. TTL GC evicts expired dedup records without leaking memory
    expect(engine.gc(10_000)).toBe(2)
  })
})
