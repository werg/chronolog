/**
 * Layer 3: incremental delegation imports. A page log follows a Home's `chronolog-delegation-view/v1`
 * view by importing only what changed since the cut it holds, in facts of bounded size (all but
 * the last `partial`), and recomputes the signed view root from the prolly tree it keeps. Under
 * random sequences of cuts, chunk sizes, expiring grants and a relayer that tampers with the
 * changes (drops one, changes a role, adds an entry, or abandons a partial import):
 *   - an honest import leaves exactly the cut's grants (less those lapsed), and every account and
 *     device holds the delegated role a page importing the whole cut at once gives it;
 *   - a tampered import is refused when it completes and leaves the held grants as they were, and
 *     its staging never spoils another author's later import of the same cut;
 *   - an earlier cut is refused;
 *   - the authority index mutates to the root a whole build gives, and the stored register rows
 *     (one per grant and staged change) read back to the same imports.
 */
import { beforeAll, describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  AuthorityRegisters,
  RegisterRowOrder,
  applyAuthorityFact,
  chunkDelegationChanges,
  commitAuthorityIndex,
  createAuthorityFact,
  createLog,
  createLogIdentity,
  delegatedAccountRole,
  delegatedRole,
  delegationGrantKey,
  delegationViewChanges,
  delegationViewEntries,
  evaluateAuthority,
  LogService,
  registerRowAt,
  registerRowChanges,
  registerRowPath,
  registersFromRows,
  signHostRequest,
  type AuthorityAssertion,
  type AuthorityGenesis,
  type AuthorityIndexState,
  type DelegableRole,
  type DelegationGrant,
  type DelegationViewChanges,
  type DomainLogGenesis,
  type ImportRegister,
  type PublishedExportView,
  type SourceGenesis,
  type StoredRegisterRow,
} from '@chronolog/peer-session'

const sha = (s: string): string => bytesToHex(sha256Sync(utf8(s)))
const num = (s: string): number => parseInt(sha(s).slice(0, 8), 16)
const LOG = 'e'.repeat(64)
const DELEGABLE: readonly DelegableRole[] = ['reader', 'writer', 'key-courier', 'admin']

const owner = createLogIdentity({ accountId: 'acct:owner' })
const relayer = createLogIdentity({ accountId: 'acct:relayer' })
const ACCOUNTS = Array.from({ length: 120 }, (_, i) => `acct:u${i}`)
// Device keys a Home lists (any 1952-byte key: the page never checks it signs)
const DEVICES = Array.from({ length: 4 }, (_, d) => Array.from({ length: 61 }, (_, k) => sha(`device:${d}:${k}`)).join(''))
const INTRUDER: DelegationGrant = { accountId: 'acct:intruder', role: 'admin' }

/** Cut k: most accounts and devices, roles and expiries changing from cut to cut (some expire mid-run). */
const CUTS = 6
const listing = (k: number): DelegationGrant[] => [
  ...ACCOUNTS.flatMap((accountId, i): DelegationGrant[] => {
    const h = num(`${k}:${i}`)
    if (h % 5 === 0) return []
    return [{ accountId, role: DELEGABLE[(h >>> 3) % 4]!, ...(h % 7 === 0 ? { expiresAtMs: 1_000 + ((h >>> 5) % 80) } : {}) }]
  }),
  ...DEVICES.flatMap((deviceHex, d): DelegationGrant[] => (num(`${k}:d${d}`) % 3 === 0 ? [] : [{ deviceHex, role: DELEGABLE[num(`${k}:r${d}`) % 4]! }])),
]
const grantMap = (grants: readonly DelegationGrant[]): Map<string, DelegationGrant> => new Map(grants.map(g => [delegationGrantKey(g), g]))
const sortedGrants = (m: ReadonlyMap<string, DelegationGrant> | undefined): [string, DelegationGrant][] | null =>
  m === undefined ? null : [...m].sort(([a], [b]) => (a < b ? -1 : 1))

let homeGenesis: DomainLogGenesis
const cuts: { readonly view: PublishedExportView; readonly grants: DelegationGrant[] }[] = []

beforeAll(async () => {
  const host = new LogService()
  const homeOwner = createLogIdentity({ accountId: 'acct:home' })
  homeGenesis = await createLog(host, { creator: homeOwner })
  for (let k = 0; k < CUTS; k++) {
    const grants = listing(k)
    const view = await host.publishExportedView(homeGenesis.logId, signHostRequest({
      action: 'publish_export', logId: homeGenesis.logId, issuedAtMs: Date.now(), signer: homeOwner,
      body: { domain: 'public', viewName: 'delegation', entries: delegationViewEntries(grants), keyMode: 'order-keyed' as const },
    }))
    cuts.push({ view, grants })
  }
}, 120_000)

const genesis: AuthorityGenesis = {
  logId: LOG, creatorPublicKeyHex: owner.publicKeyHex, creatorAccountId: 'acct:owner',
  admissionPreset: 'attestedAdmission', trustedIssuers: [], defaultSelfAdmitRole: 'writer',
  openRoles: [], maxAttestationSkewMs: 300_000,
}

/** One page log, and its registers as stored rows (as a service keeps them) and its authority index. */
class Page {
  regs = AuthorityRegisters.initial(genesis)
  readonly order = new RegisterRowOrder()
  readonly rows = new Map<string, StoredRegisterRow>()
  readonly cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  index: AuthorityIndexState | null = null

  constructor() {
    this.#save(null)
  }

  #save(prev: AuthorityRegisters | null): void {
    for (const stored of this.order.place(this.regs, registerRowChanges(prev, this.regs))) {
      const path = registerRowPath(stored.row)
      if (stored.row.value === undefined) this.rows.delete(path)
      else this.rows.set(path, stored)
    }
  }

  submit(author: typeof owner, assertions: AuthorityAssertion[], t: number) {
    const fact = createAuthorityFact({ logId: LOG, author, authorTimeMs: t, assertions })
    const res = applyAuthorityFact(genesis, this.regs, evaluateAuthority(genesis, this.regs, t), fact, t)
    if (res.ok) {
      const prev = this.regs
      this.regs = res.registers
      this.#save(prev)
    }
    return res
  }

  imported(): ImportRegister | undefined {
    return this.regs.imports.get('home')
  }

  importFacts(k: number, facts: readonly DelegationViewChanges[]): AuthorityAssertion[][] {
    const declared = this.imported() !== undefined
    return facts.map((grants, i) => [{
      relation: 'import', alias: 'home', sourceLogId: homeGenesis.logId, viewName: 'delegation',
      ...(!declared && i === 0 ? { sourceGenesis: homeGenesis as unknown as SourceGenesis } : {}),
      statement: cuts[k]!.view.statement, grants,
    }])
  }

  /** The changes from the held cut to cut `k`, in facts of at most `maxBytes`. */
  changesTo(k: number, maxBytes: number): DelegationViewChanges[] {
    const held = this.imported()
    return chunkDelegationChanges(delegationViewChanges(held?.cut ?? held?.grants ?? null, grantMap(cuts[k]!.grants)), maxBytes)
  }
}

type Tamper = 'none' | 'drop' | 'role' | 'extra' | 'abandon'

function tampered(facts: DelegationViewChanges[], how: Tamper, at: number): DelegationViewChanges[] | null {
  const out = facts.map(f => ({ ...f, set: [...f.set], removed: [...f.removed] }))
  const f = out[at % out.length]!
  switch (how) {
    case 'drop':
      if (f.set.length > 0) f.set.shift()
      else if (f.removed.length > 0) f.removed.shift()
      else return null
      return out
    case 'role': {
      const g = f.set[0]
      if (g === undefined) return null
      f.set[0] = { ...g, role: DELEGABLE[(DELEGABLE.indexOf(g.role) + 1) % 4]! }
      return out
    }
    case 'extra':
      f.set.push(INTRUDER)
      f.set.sort((a, b) => (delegationGrantKey(a) < delegationGrantKey(b) ? -1 : 1))
      return out
    default:
      return null
  }
}

describe('incremental delegation imports (Layer 3)', () => {
  const step = fc.record({
    cut: fc.nat({ max: CUTS - 1 }),
    maxBytes: fc.oneof(fc.integer({ min: 150, max: 1_500 }), fc.constant(1 << 20)),
    tamper: fc.constantFrom<Tamper>('none', 'none', 'drop', 'role', 'extra', 'abandon'),
    at: fc.nat({ max: 50 }),
  })

  it('reaches the cut a whole import gives, refuses tampered changes and earlier cuts, and stores and indexes the same', async () => {
    await fc.assert(fc.asyncProperty(fc.array(step, { minLength: 1, maxLength: 7 }), async steps => {
      const page = new Page()
      let t = 990
      expect(page.submit(owner, [{ relation: 'admit', principalHex: relayer.publicKeyHex, role: 'reader' }], t).ok).toBe(true)
      let current = -1
      let lastOk = t
      let delegated = false

      for (const [n, s] of steps.entries()) {
        const label = `step ${n}: cut ${s.cut} over ${current} (${s.tamper}, ${s.maxBytes} B)`
        const before = sortedGrants(page.imported()?.grants)
        // A relayer (a reader: it relays a declared import) tampers with the changes or abandons
        // them; the owner then imports them honestly
        if (s.tamper !== 'none' && s.cut >= current && page.imported() !== undefined) {
          const honest = page.changesTo(s.cut, s.maxBytes)
          const facts = s.tamper === 'abandon' ? (honest.length > 1 ? honest.slice(0, -1) : null) : tampered(honest, s.tamper, s.at)
          if (facts !== null) {
            const assertions = page.importFacts(s.cut, facts)
            for (const [i, a] of assertions.entries()) {
              const res = page.submit(relayer, a, ++t)
              if (res.ok) lastOk = t
              // Partial facts stage; a tampered last fact does not give the signed root
              if (i < assertions.length - 1 || s.tamper === 'abandon') expect(res.ok, `${label}: partial ${i}`).toBe(true)
              else expect(res, label).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
            }
            if (before !== null) expect(sortedGrants(page.imported()?.grants)?.map(([k]) => k), label).toEqual(
              // Nothing but lapses moved the held grants
              before.filter(([, g]) => !delegated || g.expiresAtMs === undefined || lastOk <= g.expiresAtMs).map(([k]) => k))
          }
        }
        const assertions = page.importFacts(s.cut, page.changesTo(s.cut, s.maxBytes))
        let ok = true
        for (const a of assertions) {
          const res = page.submit(owner, a, ++t)
          if (res.ok) lastOk = t
          ok &&= res.ok
        }
        expect(ok, label).toBe(s.cut >= current)
        if (!ok) continue
        current = s.cut
        if (!delegated) {
          expect(page.submit(owner, [{ relation: 'delegate', alias: 'home', maxRole: 'admin' }], ++t).ok).toBe(true)
          lastOk = t
          delegated = true
        }

        // Exactly the cut, less what lapsed by the last fact
        const imp = page.imported()!
        const cut = grantMap(cuts[current]!.grants)
        expect(sortedGrants(imp.cut ?? imp.grants), label).toEqual(sortedGrants(cut))
        expect(sortedGrants(imp.grants), label).toEqual(sortedGrants(cut)!.filter(([, g]) => g.expiresAtMs === undefined || lastOk <= g.expiresAtMs))
        // The roles a page importing the whole cut at once gives
        const whole = new Page()
        expect(whole.submit(owner, [...whole.importFacts(current, [delegationViewChanges(null, cut)])[0]!, { relation: 'delegate', alias: 'home', maxRole: 'admin' }], lastOk).ok).toBe(true)
        for (const accountId of [...ACCOUNTS, INTRUDER.accountId]) {
          expect(delegatedAccountRole(page.regs, accountId), `${label}: ${accountId}`).toBe(delegatedAccountRole(whole.regs, accountId))
        }
        for (const d of DEVICES) expect(delegatedRole(page.regs, d), label).toBe(delegatedRole(whole.regs, d))
      }

      // The stored rows read back to the same imports, and the index root is a whole build's
      const rows = [...page.rows.entries()].map(([path, stored]) => ({ ...stored, row: registerRowAt(path, stored.row.value) }))
      const loaded = registersFromRows(rows)
      const same = (r: AuthorityRegisters) => [...r.imports].map(([alias, imp]) => ({
        ...imp, grants: sortedGrants(imp.grants), cut: sortedGrants(imp.cut),
        staged: imp.staged === undefined ? null : { ...imp.staged, changes: [...imp.staged.changes].sort(([a], [b]) => (a < b ? -1 : 1)) }, alias,
      }))
      expect(same(loaded)).toEqual(same(page.regs))
      const evaluation = evaluateAuthority(genesis, page.regs, lastOk)
      const whole = await commitAuthorityIndex(page.cas, null, page.regs, evaluation)
      expect((await commitAuthorityIndex(page.cas, null, loaded, evaluateAuthority(genesis, loaded, lastOk))).root).toBe(whole.root)
      const start = await commitAuthorityIndex(page.cas, null, AuthorityRegisters.initial(genesis), evaluateAuthority(genesis, AuthorityRegisters.initial(genesis), lastOk))
      expect((await commitAuthorityIndex(page.cas, start, page.regs, evaluation)).root).toBe(whole.root)
    }), { numRuns: 15 })
  }, 300_000)

  it('refuses changes that are not canonical, and takes the honest ones in any order', () => {
    const page = new Page()
    const fact = (grants: DelegationViewChanges) => page.importFacts(0, [grants])[0]!
    const g = cuts[0]!.grants
    // A key both set and removed, a removed key that is no account or device
    expect(() => page.submit(owner, fact({ set: [g[0]!], removed: [delegationGrantKey(g[0]!)] }), 1_000)).toThrow(/AUTHORITY_MALFORMED/u)
    expect(() => page.submit(owner, fact({ set: [], removed: ['nobody'] }), 1_000)).toThrow(/AUTHORITY_MALFORMED/u)
    expect(() => page.submit(owner, fact({ set: [g[0]!, g[0]!], removed: [] }), 1_000)).toThrow(/AUTHORITY_MALFORMED/u)
    // The honest changes, sorted by the sender or not, give the cut
    expect(page.submit(owner, fact({ set: [...g].reverse(), removed: [] }), 1_000).ok).toBe(true)
    expect(sortedGrants(page.imported()?.grants)).toEqual(sortedGrants(grantMap(g)))
  })
})
