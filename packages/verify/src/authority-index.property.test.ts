/**
 * Layer 3: a log service keeps its committed authority state in O(changed) per fact.
 *
 * The authority index root every authority statement signs is mutated from the previous root by
 * the entries a fact changed (`commitAuthorityIndex` with a base), and the registers are stored
 * as rows of which a fact rewrites only those it changed (`RegisterRowOrder.place`). After every
 * random authority fact (admissions, removals, account roles, wrap keys, group epochs and
 * pseudonyms, invites, admission settings, a quorum and its proposals):
 *   - the incremental root equals the root built whole from the same registers (what a successor
 *     adopting the log, or a restore, rebuilds);
 *   - the stored rows read back to the same registers, each map and set in the same iteration
 *     order (pending proposals and join requests give way oldest first), with the same root.
 */
import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  STANDARD_RULES,
  AuthorityRegisters,
  RegisterRowOrder,
  applyAuthorityFact,
  commitAuthorityIndex,
  createAuthorityFact,
  createLogIdentity,
  evaluateAuthority,
  registerRowAt,
  registerRowChanges,
  registerRowPath,
  registersFromRows,
  type AuthorityAssertion,
  type AuthorityGenesis,
  type AuthorityIndexState,
  type AuthorityRole,
  type StoredRegisterRow,
} from '@chronolog/peer-session'

function deviceHex(seed: string): string {
  let hex = ''
  for (let k = 0; k < 61; k++) hex += bytesToHex(sha256Sync(utf8(`${seed}:${k}`)))
  return hex
}
const sha = (s: string): string => bytesToHex(sha256Sync(utf8(s)))

const owner = createLogIdentity({ accountId: 'acct:owner' })
const DEVICES = Array.from({ length: 10 }, (_, i) => deviceHex(`authority-index:device:${i}`))
const GROUPS = ['a'.repeat(64), 'b'.repeat(64)]

type Step =
  | { readonly kind: 'admit'; readonly device: number; readonly role: AuthorityRole; readonly account: number | null }
  | { readonly kind: 'revoke'; readonly device: number }
  | { readonly kind: 'account_role'; readonly account: number; readonly role: AuthorityRole | null }
  | { readonly kind: 'wrap_key'; readonly device: number; readonly key: number }
  | { readonly kind: 'epoch'; readonly group: number; readonly pseudonyms: number }
  | { readonly kind: 'pseudonyms'; readonly group: number; readonly count: number }
  | { readonly kind: 'invite'; readonly n: number; readonly role: AuthorityRole }
  | { readonly kind: 'admission_mode'; readonly approval: boolean }
  | { readonly kind: 'default_join_role'; readonly role: AuthorityRole | null }
  | { readonly kind: 'quorum'; readonly on: boolean }
  | { readonly kind: 'propose'; readonly device: number }

const role = fc.constantFrom<AuthorityRole>('admin', 'writer', 'reader', 'key-courier')
const arbStep: fc.Arbitrary<Step> = fc.oneof(
  fc.record({ kind: fc.constant('admit' as const), device: fc.integer({ min: 0, max: 9 }), role, account: fc.option(fc.integer({ min: 0, max: 3 })) }),
  fc.record({ kind: fc.constant('revoke' as const), device: fc.integer({ min: 0, max: 9 }) }),
  fc.record({ kind: fc.constant('account_role' as const), account: fc.integer({ min: 0, max: 3 }), role: fc.option(fc.constantFrom<AuthorityRole>('writer', 'reader')) }),
  fc.record({ kind: fc.constant('wrap_key' as const), device: fc.integer({ min: 0, max: 9 }), key: fc.integer({ min: 0, max: 3 }) }),
  fc.record({ kind: fc.constant('epoch' as const), group: fc.integer({ min: 0, max: 1 }), pseudonyms: fc.integer({ min: 0, max: 3 }) }),
  fc.record({ kind: fc.constant('pseudonyms' as const), group: fc.integer({ min: 0, max: 1 }), count: fc.integer({ min: 1, max: 3 }) }),
  fc.record({ kind: fc.constant('invite' as const), n: fc.integer({ min: 0, max: 1_000 }), role: fc.constantFrom<AuthorityRole>('writer', 'reader') }),
  fc.record({ kind: fc.constant('admission_mode' as const), approval: fc.boolean() }),
  fc.record({ kind: fc.constant('default_join_role' as const), role: fc.option(fc.constantFrom<AuthorityRole>('writer', 'reader')) }),
  fc.record({ kind: fc.constant('quorum' as const), on: fc.boolean() }),
  fc.record({ kind: fc.constant('propose' as const), device: fc.integer({ min: 0, max: 9 }) }),
)

/** Maps and sets in iteration order, so equal output means equal order too. */
function ordered(value: unknown): unknown {
  if (value instanceof Map) return { map: [...value].map(([k, v]) => [ordered(k), ordered(v)]) }
  if (value instanceof Set) return { set: [...value].map(ordered) }
  if (Array.isArray(value)) return value.map(ordered)
  if (value !== null && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, ordered(v)]))
  return value
}

describe('page-log authority: the committed index and stored rows change by what a fact changed', () => {
  it('mutates to the root a whole build gives, and stores rows that read back to the same registers in order', async () => {
    let run = 0
    await fc.assert(
      fc.asyncProperty(fc.array(arbStep, { minLength: 1, maxLength: 16 }), async steps => {
        const genesis: AuthorityGenesis = {
          logId: sha(`authority-index:${run++}`),
          creatorPublicKeyHex: owner.publicKeyHex,
          creatorAccountId: 'acct:owner',
          authorityRules: STANDARD_RULES.attestedAdmission,
          trustedIssuers: [],
          defaultSelfAdmitRole: 'writer',
          openRoles: ['writer', 'reader'],
          maxAttestationSkewMs: 300_000,
        }
        const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
        let regs = AuthorityRegisters.initial(genesis)
        let t = 1_000
        let index: AuthorityIndexState = await commitAuthorityIndex(cas, null, regs, evaluateAuthority(genesis, regs, t))
        const order = new RegisterRowOrder()
        const store = new Map<string, StoredRegisterRow>()
        const save = (prev: AuthorityRegisters | null, next: AuthorityRegisters): void => {
          for (const stored of order.place(next, registerRowChanges(prev, next))) {
            const path = registerRowPath(stored.row)
            if (stored.row.value === undefined) store.delete(path)
            else store.set(path, stored)
          }
        }
        save(null, regs)
        const epochs = new Map<string, number>()
        for (const step of steps) {
          const g = GROUPS[(step as { group?: number }).group ?? 0]!
          const assertion: AuthorityAssertion =
            step.kind === 'admit'
              ? { relation: 'admit', principalHex: DEVICES[step.device]!, role: step.role, ...(step.account !== null ? { accountId: `acct:${step.account}` } : {}) }
              : step.kind === 'revoke'
                ? { relation: 'revoke_device', principalHex: DEVICES[step.device]! }
                : step.kind === 'account_role'
                  ? { relation: 'account_role', accountId: `acct:${step.account}`, role: step.role }
                  : step.kind === 'wrap_key'
                    ? { relation: 'member_wrap_key', principalHex: DEVICES[step.device]!, wrapKeyHex: sha(`wrap:${step.key}`).repeat(37).slice(0, 2368) }
                    : step.kind === 'epoch'
                      ? { relation: 'group_epoch', group: g, epoch: (epochs.get(g) ?? 0) + 1, keyCommitment: sha(`key:${g}:${t}`), pseudonyms: Array.from({ length: step.pseudonyms }, (_, i) => sha(`p:${g}:${t}:${i}`)).sort() }
                      : step.kind === 'pseudonyms'
                        ? { relation: 'group_pseudonyms', group: g, epoch: epochs.get(g) ?? 1, pseudonyms: Array.from({ length: step.count }, (_, i) => sha(`q:${g}:${t}:${i}`)).sort() }
                        : step.kind === 'invite'
                          ? { relation: 'invite', publicKeyHex: deviceHex(`invite:${step.n}`), role: step.role, maxUses: 2, expiresAtMs: 1_000_000 }
                          : step.kind === 'admission_mode'
                            ? { relation: 'admission_mode', mode: step.approval ? 'approval' : 'attested' }
                            : step.kind === 'default_join_role'
                              ? { relation: 'default_join_role', role: step.role }
                              : step.kind === 'quorum'
                                ? { relation: 'quorum', quorum: step.on ? { threshold: 2, approvers: { roles: ['admin', 'owner'] } } : null }
                                : { relation: 'propose', nonce: sha(`nonce:${t}`), expiresAtMs: 900_000, assertions: [{ relation: 'admit', principalHex: DEVICES[step.device]!, role: 'admin' }] }
          t += 1
          const fact = createAuthorityFact({ logId: genesis.logId, author: owner, authorTimeMs: t, assertions: [assertion] })
          const res = applyAuthorityFact(genesis, regs, evaluateAuthority(genesis, regs, t), fact, t)
          if (!res.ok) continue
          if (assertion.relation === 'group_epoch') epochs.set(g, assertion.epoch)
          const prev = regs
          regs = res.registers
          index = await commitAuthorityIndex(cas, index, regs, res.evaluation)
          const whole = await commitAuthorityIndex(cas, null, regs, res.evaluation)
          expect(index.root).toBe(whole.root)
          save(prev, regs)
          // Read back from the stored rows, as a service loading the log does
          const rows = [...store.entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([path, s]) => ({ ...s, row: registerRowAt(path, s.row.value) }))
          const loaded = registersFromRows(rows)
          expect(ordered(loaded.toRecord())).toEqual(ordered(regs.toRecord()))
          expect((await commitAuthorityIndex(cas, null, loaded, evaluateAuthority(genesis, loaded, t))).root).toBe(
            (await commitAuthorityIndex(cas, null, regs, evaluateAuthority(genesis, regs, t))).root,
          )
          // A service that loads them goes on from the same order
          const reloaded = RegisterRowOrder.of(rows)
          expect(reloaded.place(regs, [])).toEqual([])
        }
      }),
      { numRuns: 30 },
    )
  }, 300_000)

  it('writes a field whole again when its keys were reordered, so it reads back in the new order', () => {
    const a = new AuthorityRegisters()
    for (const k of ['k1', 'k2', 'k3']) a.wrapKeys.set(k, `wrap:${k}`)
    const order = new RegisterRowOrder()
    const store = new Map<string, StoredRegisterRow>()
    const save = (prev: AuthorityRegisters | null, next: AuthorityRegisters): StoredRegisterRow[] => {
      const placed = order.place(next, registerRowChanges(prev, next))
      for (const stored of placed) store.set(registerRowPath(stored.row), stored)
      return placed
    }
    save(null, a)
    const b = a.clone()
    b.wrapKeys.delete('k1')
    b.wrapKeys.set('k1', 'wrap:k1')
    expect(registerRowChanges(a, b)).toEqual([])
    expect(save(a, b).map(s => s.row.key).sort()).toEqual(['k1', 'k2', 'k3'])
    const back = registersFromRows([...store.values()])
    expect([...back.wrapKeys.keys()]).toEqual(['k2', 'k3', 'k1'])
  })
})
