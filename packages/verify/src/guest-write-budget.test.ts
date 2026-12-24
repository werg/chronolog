/**
 * Layer 3: what guests may write in a domain (`domain_guest_limits`: in each window so many entries of a key, of a new key, of a signed-in account over all
 * its keys, and of all guests together), against two models that keep the whole history instead of rows.
 *
 * `spendGuest`, by which every replica counts the entries of a domain one after the other: random entries of keys and accounts, with times that mostly rise.
 *
 * The service, which takes twice of everything, by its own clock, entries and content uploads (`putContent`) together, so that nobody fills its store with
 * what counts nowhere. Past that it refuses an entry with `INGRESS_RATE_LIMITED` and an upload with `CONTENT_RATE_LIMITED:INGRESS_RATE_LIMITED`, before it
 * stores or keeps anything. An empty batch, a member's write and the same entry again count for nothing. Generated schedules of guest and member entries,
 * content batches and clock moves run against it directly and over the HTTP wire (`createLogServiceHandler`, `connectLogService`): each answer, each node
 * stored and each root kept must match the model.
 */
import { handIn, written } from '../../peer-session/src/entries.fixture.js'
import { expect, it } from 'vitest'
import * as fc from 'fast-check'
import { encodeCasNode, hashCasNode, MemoryBytesStore } from '@chronolog/records'
import { type GuestLimits, type GuestSpent, guestLeft, spendGuest } from '@chronolog/kernel'
import { createAuthorityEntry, type AuthoredEntry, credentialNote } from '@chronolog/peer-session'
import { decodeRecord } from '../../peer-session/src/log-session-storage.js'
import {
  connectLogService,
  createLog,
  createLogIdentity,
  createLogServiceHandler,
  openLogServiceHost,
  signHostRequest,
  type LogPrincipalIdentity,
  type LogService,
  type LogServiceApi,
} from '@chronolog/peer-session/log-service'

type Who = 'anyone' | 'signed-in'
type Shape = 'node' | 'node-and-root' | 'root' | 'empty'
type Step =
  | { readonly kind: 'facts'; readonly guest: number; readonly n: number }
  | { readonly kind: 'content'; readonly guest: number; readonly shape: Shape }
  | { readonly kind: 'replay'; readonly guest: number }
  | { readonly kind: 'member'; readonly content: boolean }
  | { readonly kind: 'advance'; readonly ms: number }

/** Guest keys: the first writes unsigned-in; the next two share account A; the last is account B. */
const GUEST_ACCOUNTS: readonly (string | null)[] = [null, 'acct:a', 'acct:a', 'acct:b']
const BASE_MS = 1_800_000_000_000

const guest = fc.integer({ min: 0, max: GUEST_ACCOUNTS.length - 1 })
const step = (windowMs: number): fc.Arbitrary<Step> => fc.oneof(
  { arbitrary: fc.record({ kind: fc.constant('facts' as const), guest, n: fc.integer({ min: 1, max: 3 }) }), weight: 4 },
  { arbitrary: fc.record({ kind: fc.constant('content' as const), guest, shape: fc.constantFrom<Shape>('node', 'node-and-root', 'root', 'empty') }), weight: 5 },
  { arbitrary: fc.record({ kind: fc.constant('replay' as const), guest }), weight: 1 },
  { arbitrary: fc.record({ kind: fc.constant('member' as const), content: fc.boolean() }), weight: 1 },
  { arbitrary: fc.record({ kind: fc.constant('advance' as const), ms: fc.integer({ min: 0, max: Math.floor(windowMs * 1.5) }) }), weight: 2 },
)

/** The scenario: who may write as a guest, the limits, where in a window it starts, and the steps. */
const scenario = fc.record({
  who: fc.constantFrom<Who>('anyone', 'signed-in'),
  windowMs: fc.constantFrom(1_000, 60_000),
  perKey: fc.integer({ min: 1, max: 4 }),
  perAccount: fc.integer({ min: 1, max: 5 }),
  perDomain: fc.integer({ min: 1, max: 8 }),
  startOffset: fc.nat({ max: 59_999 }),
}).chain(s => fc.record({ s: fc.constant(s), steps: fc.array(step(s.windowMs), { minLength: 1, maxLength: 18 }) }))

/** What was admitted, and when. */
class GuestBudgetModel {
  readonly #admitted: { readonly window: number; readonly key: number; readonly account: string | null }[] = []
  constructor(readonly limits: { readonly windowMs: number; readonly perKey: number; readonly perAccount: number; readonly perDomain: number }) {}

  /** Admit one more at `t`, or say whose limit it would pass. */
  one(t: number, key: number): 'guests' | 'key' | 'account' | null {
    const window = Math.floor(t / this.limits.windowMs), account = GUEST_ACCOUNTS[key]!, same = this.#admitted.filter(a => a.window === window)
    if (same.length >= this.limits.perDomain) return 'guests'
    if (same.filter(a => a.key === key).length >= this.limits.perKey) return 'key'
    if (account !== null && same.filter(a => a.account === account).length >= this.limits.perAccount) return 'account'
    this.#admitted.push({ window, key, account })
    return null
  }
}

/** The same for `spendGuest`, with what makes a key new. */
function counted(entries: readonly { readonly at: number; readonly key: number; readonly bytes: number }[], limits: GuestLimits): boolean[] {
  const model = new GuestBudgetModel(limits)
  const times = new Map<number, number[]>(), window = (t: number) => Math.floor(t / limits.windowMs)
  return entries.map(({ at, key, bytes }) => {
    const mine = times.get(key) ?? []
    let since = at
    // Back from its last entry to the first one without a pause longer than twice the time a key is new
    for (let i = mine.length - 1, next = at; i >= 0 && next - mine[i]! <= 2 * limits.newKeyMs; i--) since = next = mine[i]!
    const isNew = limits.newKeyMs > 0 && at - since < limits.newKeyMs
    if (bytes > limits.maxEntryBytes || (isNew && mine.filter(t => window(t) === window(at)).length >= limits.perNewKey)) return false
    if (model.one(at, key) !== null) return false
    times.set(key, [...mine, at])
    return true
  })
}

/** A log service reached directly, or through its HTTP handler and client (the wire codec in both directions). */
function serviceOver(transport: 'direct' | 'http', now: () => number): { readonly api: LogServiceApi; readonly service: LogService } {
  const host = openLogServiceHost({ origins: ['https://guests.test'], identity: createLogIdentity(), store: new MemoryBytesStore(), now })
  if (transport === 'direct') return { api: host.service, service: host.service }
  const handler = createLogServiceHandler(host, { prefix: '/log' })
  const api = connectLogService('https://guests.test/log', { signals: false, fetch: async (url, init) => (await handler(new Request(url, init)))! })
  return { api, service: host.service }
}

let unique = 0
/** A fresh public CAS node, never stored anywhere before. */
function freshNode(): { readonly hash: string; readonly encoded: Uint8Array; readonly partition: 'public' } {
  const encoded = encodeCasNode(new TextEncoder().encode(`guest-budget node ${unique++}`))
  return { hash: hashCasNode(encoded), encoded, partition: 'public' }
}

interface Scenario { readonly who: Who; readonly windowMs: number; readonly perKey: number; readonly perAccount: number; readonly perDomain: number; readonly startOffset: number }

async function runScenario(transport: 'direct' | 'http', s: Scenario, steps: readonly Step[]): Promise<readonly string[]> {
  const clock = { ms: BASE_MS + s.startOffset }
  const { api, service } = serviceOver(transport, () => clock.ms)
  const owner = createLogIdentity()
  // Invitation-only but for the guest grant below: only `book` takes guest writes
  const genesis = await createLog(api, { creator: owner, grants: [], domains: [{ domain: 'app', isDefaultDomain: true, topics: ['book'] }] })
  const logId = genesis.logId
  const limits = { windowMs: s.windowMs, perKey: s.perKey, perAccount: s.perAccount, perDomain: s.perDomain }
  const opened = await handIn(api, logId, { domain: 'authority', ...createAuthorityEntry({ logId, author: owner, authorTimeMs: clock.ms,
    assertions: [
      { relation: 'grant', subject: s.who === 'anyone' ? '@anyone' : '@signed-in', role: 'writer', target: 'topic:book' },
      { relation: 'domain_guest_limits', domain: 'app', limits },
    ] }) })
  expect(opened.ok, JSON.stringify(opened)).toBe(true)

  const keys: LogPrincipalIdentity[] = GUEST_ACCOUNTS.map(() => createLogIdentity())
  const credentials = keys.map((key, i) => {
    const accountId = GUEST_ACCOUNTS[i]!
    if (accountId === null) return null
    return { accountId, attestation: service.issueJoinAttestation(logId, { deviceHex: key.publicKeyHex, accountId, issuedAtMs: clock.ms, ttlMs: 86_400_000 }) }
  })
  const model = new GuestBudgetModel({ windowMs: s.windowMs, perKey: 2 * s.perKey, perAccount: 2 * s.perAccount, perDomain: 2 * s.perDomain })
  const accepted: AuthoredEntry[][] = keys.map(() => [])
  let serial = 0

  const fact = (signer: LogPrincipalIdentity, i: number | null): AuthoredEntry => {
    const credential = i === null ? null : credentials[i]!
    return written(signer, { logId, domain: 'app', at: clock.ms, commands: [{ topic: 'book', command: 'sign', input: { n: serial++ } }],
      notes: credential === null ? [] : [credentialNote(credential.accountId, credential.attestation)] })
  }
  const putContent = (signer: LogPrincipalIdentity, i: number | null, nodes: readonly ReturnType<typeof freshNode>[], roots: readonly string[]) => {
    const credential = i === null ? null : credentials[i]!
    return api.putContent(signHostRequest({ to: api.address, action: 'put_content', logId, issuedAtMs: clock.ms, signer,
      body: { nodes, roots, ...(credential === null ? {} : { credential: { accountId: credential.accountId, ...credential.attestation } }) } }))
  }
  /** Whether the log keeps a node put as a root (its `ContentMark`). */
  const keptRoot = async (hash: string) => {
    const mark = await service.store.get(`content/${hash}/${logId}`)
    return mark !== null && decodeRecord<number[]>(mark)[2] === 1
  }
  /** A node a member stored for the log without keeping it: a guest's roots-only batch may have it kept. */
  const unretained = async (): Promise<string> => {
    const n = freshNode()
    await expect(putContent(owner, null, [n], [])).resolves.toEqual({ stored: 1 })
    expect(await keptRoot(n.hash)).toBe(false)
    return n.hash
  }
  const stored = async (hash: string) => (await service.cas.get(hash, 'public')) !== null

  const trace: string[] = []
  for (const st of steps) {
    if (st.kind === 'advance') {
      clock.ms += st.ms
      trace.push(`+${st.ms}`)
    } else if (st.kind === 'member') {
      // A member's writes never count against the guests' budget
      if (st.content) {
        const n = freshNode()
        await expect(putContent(owner, null, [n], [n.hash])).resolves.toEqual({ stored: 1 })
      } else {
        const [res] = await api.submitEntries(logId, { domain: 'app', items: [fact(owner, null)] })
        expect(res?.ok, JSON.stringify(res)).toBe(true)
      }
      trace.push(st.content ? 'member content' : 'member fact')
    } else if (st.kind === 'replay') {
      // Resending a fact already sequenced answers its entry again and counts for nothing
      const prior = accepted[st.guest]!.at(-1)
      if (prior === undefined) continue
      const [res] = await api.submitEntries(logId, { domain: 'app', items: [prior] })
      expect(res?.ok, JSON.stringify(res)).toBe(true)
      trace.push(`g${st.guest} replay`)
    } else if (st.kind === 'facts') {
      const facts = Array.from({ length: st.n }, () => fact(keys[st.guest]!, st.guest))
      const results = await api.submitEntries(logId, { domain: 'app', items: facts.map(entry => (entry)) })
      expect(results).toHaveLength(st.n)
      for (const [j, res] of results.entries()) {
        if (s.who === 'signed-in' && GUEST_ACCOUNTS[st.guest] === null) {
          expect(res).toMatchObject({ ok: false, code: 'UNAUTHORIZED' })
          trace.push(`g${st.guest} fact unauthorized`)
          continue
        }
        const over = model.one(clock.ms, st.guest)
        if (over === null) {
          expect(res.ok, JSON.stringify(res)).toBe(true)
          accepted[st.guest]!.push(facts[j]!)
          trace.push(`g${st.guest} fact`)
        } else {
          expect(res).toMatchObject({ ok: false, code: 'INGRESS_RATE_LIMITED' })
          trace.push(`g${st.guest} fact refused ${over}`)
        }
      }
    } else {
      const k = keys[st.guest]!
      const nodes = st.shape === 'node' || st.shape === 'node-and-root' ? [freshNode()] : []
      const roots = st.shape === 'node-and-root' ? [nodes[0]!.hash] : st.shape === 'root' ? [await unretained()] : []
      const upload = putContent(k, st.guest, nodes, roots)
      if (s.who === 'signed-in' && GUEST_ACCOUNTS[st.guest] === null) {
        await expect(upload).rejects.toThrow(/^CONTENT_UNAUTHORIZED:REQUEST_UNAUTHORIZED:write$/u)
        trace.push(`g${st.guest} ${st.shape} unauthorized`)
      } else if (st.shape === 'empty') {
        // A batch that stores no node and retains no root is not counted, even past a limit
        await expect(upload).resolves.toEqual({ stored: 0 })
        trace.push(`g${st.guest} empty`)
      } else {
        const over = model.one(clock.ms, st.guest)
        if (over === null) {
          await expect(upload).resolves.toEqual({ stored: nodes.length })
          for (const n of nodes) expect(await stored(n.hash)).toBe(true)
          for (const r of roots) expect(await keptRoot(r)).toBe(true)
          trace.push(`g${st.guest} ${st.shape}`)
          continue
        }
        await expect(upload).rejects.toThrow(/^CONTENT_RATE_LIMITED:INGRESS_RATE_LIMITED$/u)
        trace.push(`g${st.guest} ${st.shape} refused ${over}`)
      }
      // Refused (or empty): nothing stored, nothing retained
      for (const n of nodes) expect(await stored(n.hash)).toBe(false)
      for (const r of roots) expect(await keptRoot(r)).toBe(false)
    }
  }
  return trace
}


it('spendGuest counts as a model that keeps every entry does', () => {
  const entry = fc.record({ dt: fc.oneof(fc.integer({ min: 0, max: 400 }), fc.integer({ min: 0, max: 5_000 })), key: guest, bytes: fc.constantFrom(10, 10, 10, 101) })
  fc.assert(fc.property(fc.array(entry, { maxLength: 60 }), fc.record({
    windowMs: fc.constantFrom(700, 1_000), perKey: fc.integer({ min: 1, max: 5 }), perAccount: fc.integer({ min: 1, max: 6 }), perDomain: fc.integer({ min: 1, max: 9 }),
    maxEntryBytes: fc.constant(100), perNewKey: fc.integer({ min: 1, max: 3 }), newKeyMs: fc.constantFrom(0, 600, 2_500),
  }), (steps, limits) => {
    let at = BASE_MS
    const entries = steps.map(({ dt, key, bytes }) => ({ at: at += dt, key, bytes })), held = new Map<string, Uint8Array>()
    const got = entries.map(({ at, key, bytes }) => {
      const who = { key: `k${key}`, account: GUEST_ACCOUNTS[key]!, bytes }, before = guestLeft(held, at, who, limits), spent: GuestSpent = spendGuest(held, at, who, limits)
      expect('refused' in spent).toBe(bytes > limits.maxEntryBytes || before.left === 0)
      if ('refused' in spent) return false
      for (const [name, row] of spent.rows) if (row === null) held.delete(name); else held.set(name, row)
      expect(guestLeft(held, at, who, limits).left).toBeLessThan(before.left)
      return true
    })
    expect(got).toEqual(counted(entries, limits))
    // What says nothing any more goes
    const ages = 2 * limits.newKeyMs + 2 * limits.windowMs
    for (const [name, key] of [...held.keys()].flatMap(n => n.startsWith('key:k') ? [[n, Number(n.slice(5))] as const] : [])) {
      const last = entries.filter((e, i) => e.key === key && got[i] === true).at(-1)!.at, newest = entries.filter((_, i) => got[i] === true).at(-1)!.at
      expect(newest - last, name).toBeLessThan(ages)
    }
  }), { numRuns: 500 })
})

it('the service takes twice the limits, entries and content uploads together, directly and over HTTP', async () => {
  await fc.assert(fc.asyncProperty(scenario, fc.constantFrom<'direct' | 'http'>('direct', 'http'), async ({ s, steps }, transport) => {
    await runScenario(transport, s, steps)
  }), { numRuns: 30 })
}, 300_000)
