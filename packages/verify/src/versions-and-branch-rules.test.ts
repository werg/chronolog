import { isDeepStrictEqual } from 'node:util'
import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { mayReadBranch, resolveBranch, type BranchReader, type BranchReads, type BranchStateLike } from '@chronolog/protocol/branch-policy'

describe('Version, sandbox and branch rules (fast-check)', () => {
  it('a program gets each UTF-16 code unit, U+0000 and lone surrogates included', async () => {
    const sandbox = new QuickJsSandbox()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const echoSrc = 'export default { reduce(_s, tx) { return { ok: true, state: { s: tx.payload.s, len: tx.payload.s.length } }; } }'
    const modHash = await cas.put(utf8(echoSrc), [], 'public')
    const modRef = `cas:sha256-${modHash}`

    const arbEdgeString = fc.array(
      fc.oneof(
        fc.constant('\u0000'),
        fc.constant('\uD800'),
        fc.constant('\uDC00'),
        fc.constant('\uDFFF'),
        fc.constant('🚀'),
        fc.constant('a'),
      ),
      { minLength: 0, maxLength: 24 },
    ).map(parts => parts.join(''))

    try {
      await fc.assert(
        fc.asyncProperty(arbEdgeString, async sample => {
          const res = await sandbox.invoke({
            cas,
            casPartition: 'public',
            moduleSpecifier: modRef,
            exportName: 'default',
            logId: '00'.repeat(32),
            method: 'reduce',
            imports: {},
            builtins: {},
            topicBindings: {},
            state: null,
            payload: { s: sample },
            tx: {
              logId: '00'.repeat(32),
              opId: '11'.repeat(32),
              operationId: 'op-1',
              author: '22'.repeat(1952),
              authorTimestampMs: 1,
              visibility: 'public',
            },
            topics: {},
            readOnly: false,
            maxMemoryBytes: 32 * 1024 * 1024,
            maxFuel: 50_000,
          })
          expect(res.ok).toBe(true)
          if (!res.ok) return
          const out = res.value as { readonly ok: boolean; readonly state: { readonly s: string; readonly len: number } }
          expect(out.ok).toBe(true)
          expect(out.state.len).toBe(sample.length)
          // What is recorded is well-formed text
          expect(out.state.s).toBe(sample.toWellFormed())
        }),
        { numRuns: 25 },
      )
    } finally {
      sandbox.dispose()
    }
  })

  it('a branch, its default one too, is never read or given to somebody who has no `read` there', () => {
    const names = ['main', 'next', 'own'] as const, who = { keys: ['aa'.repeat(32)], accountId: 'acc', linkId: 'l1', inviteIds: ['11'.repeat(16)] }
    // A link by what it is: no name says one
    const subjects = [`pid:${who.keys[0]!}`, 'acct:acc', { link: 'l1' }, '@anyone', `pid:${'bb'.repeat(32)}`, 'acct:other']
    let none = 0, other = 0
    fc.assert(fc.property(
      fc.array(fc.tuple(fc.constantFrom(...subjects), fc.constantFrom(...names)), { maxLength: 6 }),
      fc.array(fc.tuple(fc.constantFrom('acct:acc', `pid:${who.keys[0]!}`, `invite:${who.inviteIds[0]!}`, 'link:l1', 'acct:other'), fc.constantFrom(...names, 'nonexistent')), { maxLength: 4 }),
      fc.boolean(),
      (given, routes, unknown) => {
        const state: BranchStateLike = { defaultBranch: 'main', branches: { main: {}, next: {}, own: {} }, routes: Object.fromEntries(routes) }
        const reader: BranchReader | null = unknown ? null : who, reads: BranchReads = (subject, branch) => given.some(([to, at]) => isDeepStrictEqual(to, subject) && at === branch)
        const readable = names.filter(name => given.some(([to, at]) => at === name && (unknown ? to === '@anyone' : subjects.indexOf(to) < 4)))
        for (const name of names) expect(mayReadBranch(state, name, reader, reads)).toBe(readable.includes(name))
        const got = resolveBranch(state, reader, reads)
        expect(got.readable).toEqual(readable)
        if (got.branch === null) { none++; expect(readable).not.toContain('main') } else { if (got.branch !== 'main') other++; expect(readable).toContain(got.branch) }
        // One that isn't there is nobody's, whoever asks
        expect(mayReadBranch(state, 'nonexistent', reader, () => true)).toBe(false)
      },
    ), { numRuns: 300 })
    expect(Math.min(none, other)).toBeGreaterThan(0)
  })
})
