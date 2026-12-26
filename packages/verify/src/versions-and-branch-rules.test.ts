import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { branchAdmissionFromMembers, evaluateBranchRead, resolveBranchForPrincipal, type BranchAdmissionMemberLike, type BranchReadPrincipal, type BranchStateLike } from '@chronolog/protocol/branch-policy'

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

  it('evaluateBranchRead and resolveBranchForPrincipal fail closed for unauthorized principals', async () => {
    const pkAllowed = 'aa'.repeat(32)
    const pkStranger = 'bb'.repeat(32)
    const members: readonly BranchAdmissionMemberLike[] = [
      { id: pkAllowed, accountId: 'acc-allowed', groups: ['team:core'] },
      { id: pkStranger, accountId: 'acc-stranger', groups: ['team:other'] },
    ]

    await fc.assert(
      fc.asyncProperty(
        fc.constantFrom<'members' | 'restricted'>('members', 'restricted'),
        fc.boolean(),
        fc.boolean(),
        async (mode, hidden, isAnonymous) => {
          const state: BranchStateLike = {
            defaultBranch: 'main',
            branches: {
              main: {
                policy: {
                  kind: 'shared',
                  read: mode === 'members'
                    ? { mode: 'members', hidden }
                    : { mode: 'restricted', hidden, accounts: ['acc-allowed'], groups: ['team:core'], keys: [pkAllowed] },
                },
              },
            },
            routes: { 'acct:acc-stranger': 'main', [`pid:${pkStranger}`]: 'main' },
          }
          const stranger: BranchReadPrincipal = isAnonymous
            ? { isAnonymous: true }
            : { accountId: 'acc-stranger', keys: [pkStranger], isAnonymous: false }
          const canRead = evaluateBranchRead(state, 'main', stranger, branchAdmissionFromMembers(members))
          const resolved = resolveBranchForPrincipal(state, stranger, branchAdmissionFromMembers(members))

          const shouldAllow = mode === 'members' && !isAnonymous
          expect(canRead.allowed).toBe(shouldAllow)
          if (!shouldAllow) {
            // Fail-closed: never resolves a restricted/member-only default branch to an unpermitted viewer!
            expect(resolved.branch).toBeNull()
            expect(resolved.readable).toEqual([])
          } else {
            expect(resolved.branch).toBe('main')
          }

          // Unknown branch always fails closed and hidden.
          expect(evaluateBranchRead(state, 'nonexistent', { isOwner: true }, branchAdmissionFromMembers(members))).toEqual({ allowed: false, hidden: true })
        },
      ),
      { numRuns: 30 },
    )
  })
})
