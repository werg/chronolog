/**
 * Layer 3: guest facts and guest content uploads (`putContent`) against the log's guest budget. A
 * log's `guest_limits` cap, per fixed window of `windowMs`, how many guest facts each key,
 * each signed-in account (over all its keys) and all guests of the log together may write, counted
 * in windows of their author time among the log's guest facts alone: every replica counts them so
 * (log-guest-quota.ts), and the service refuses a fact past a limit as `quota`. A guest's upload
 * that stores nodes or retains roots counts against the same limits together with the guest facts
 * of the current window; past a limit the service refuses it with
 * `CONTENT_RATE_LIMITED:INGRESS_RATE_LIMITED` before it stores or retains anything. Uploads never
 * count against facts: they are no part of the log, so no replica could count them. An empty
 * batch, a member's write and an idempotent resubmission of a fact already sequenced count for
 * nothing.
 *
 * The model below is independent of the service's counters: it keeps the history of the guest
 * facts and uploads it admitted. It admits the next fact when, going through the facts of its window
 * in authored order (author time, then fact id: facts in one millisecond are ordered by id, so a
 * fact can come before one admitted earlier) and counting each that finds its key, its account and
 * the log under their limits, the new fact does too. It admits the next upload when the facts and
 * uploads of the current window leave its key, account and the log under their limits. Generated schedules of guest and
 * member facts, content batches and clock moves run against the service directly and over the HTTP
 * wire (`createLogServiceHandler`, `connectLogService`); each answer, each node stored and each
 * root retained must match the model.
 */
import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { encodeCasNode, hashCasNode, MemoryBytesStore } from '@chronolog/records'
import { computeFactId, signFact, type SignedFact } from '@chronolog/kernel'
import { createAuthorityFact } from '@chronolog/peer-session'
import { decodeRecord } from '../../peer-session/src/log-session-storage.js'
import {
  connectLogService, createLog, createLogIdentity, createLogServiceHandler, credentialPart, openLogServiceHost, signHostRequest,
  type GuestLimits, type LogPrincipalIdentity, type LogService, type LogServiceApi,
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
  perLog: fc.integer({ min: 1, max: 8 }),
  startOffset: fc.nat({ max: 59_999 }),
}).chain(s => fc.record({ s: fc.constant(s), steps: fc.array(step(s.windowMs), { minLength: 1, maxLength: 18 }) }))

/** Window-history model of `guest_limits`: what was admitted, and when. */
class GuestBudgetModel {
  readonly #admitted: { readonly window: number; readonly t: number; readonly id: string; readonly key: number; readonly account: string | null; readonly fact: boolean }[] = []
  constructor(readonly limits: Required<Pick<GuestLimits, 'windowMs' | 'perKey' | 'perAccount' | 'perLog'>>) {}

  /** Admit one upload at `nowMs`, or name the budget it would pass (`guests`, `key:…`, `account:…`). */
  upload(nowMs: number, key: number, keyHex: string): { readonly ok: true } | { readonly ok: false; readonly principal: string } {
    const window = Math.floor(nowMs / this.limits.windowMs)
    const account = GUEST_ACCOUNTS[key]!
    const same = this.#admitted.filter(a => a.window === window)
    if (same.length >= this.limits.perLog) return { ok: false, principal: 'guests' }
    if (same.filter(a => a.key === key).length >= this.limits.perKey) return { ok: false, principal: `key:${keyHex}` }
    if (account !== null && same.filter(a => a.account === account).length >= this.limits.perAccount) return { ok: false, principal: `account:${account}` }
    this.#admitted.push({ window, t: nowMs, id: '', key, account, fact: false })
    return { ok: true }
  }

  /** Admit one fact authored at `t` with id `id`, or name the budget it would pass. */
  fact(t: number, id: string, key: number, keyHex: string): { readonly ok: true } | { readonly ok: false; readonly principal: string } {
    const window = Math.floor(t / this.limits.windowMs)
    const account = GUEST_ACCOUNTS[key]!
    const mine = { window, t, id, key, account, fact: true }
    // The service keeps at most twice each limit of a window's facts (displaced ones included)
    const held = this.#admitted.filter(a => a.fact && a.window === window)
    if (held.length >= 2 * this.limits.perLog) return { ok: false, principal: 'guests' }
    if (held.filter(a => a.key === key).length >= 2 * this.limits.perKey) return { ok: false, principal: `key:${keyHex}` }
    if (account !== null && held.filter(a => a.account === account).length >= 2 * this.limits.perAccount) return { ok: false, principal: `account:${account}` }
    const ordered = [...this.#admitted.filter(a => a.fact && a.window === window), mine].sort((a, b) => a.t - b.t || (a.id < b.id ? -1 : 1))
    const counted: typeof ordered = []
    for (const f of ordered) {
      const over = counted.length >= this.limits.perLog ? 'guests'
        : counted.filter(c => c.key === f.key).length >= this.limits.perKey ? `key:${keyHex}`
          : f.account !== null && counted.filter(c => c.account === f.account).length >= this.limits.perAccount ? `account:${f.account}` : null
      if (over === null) counted.push(f)
      else if (f === mine) return { ok: false, principal: over }
    }
    this.#admitted.push(mine)
    return { ok: true }
  }
}

/** A log service reached directly, or through its HTTP handler and client (the wire codec in both directions). */
function serviceOver(transport: 'direct' | 'http', now: () => number): { readonly api: LogServiceApi; readonly service: LogService } {
  const host = openLogServiceHost({ identity: createLogIdentity(), store: new MemoryBytesStore(), now })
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

interface Scenario { readonly who: Who; readonly windowMs: number; readonly perKey: number; readonly perAccount: number; readonly perLog: number; readonly startOffset: number }

async function runScenario(transport: 'direct' | 'http', s: Scenario, steps: readonly Step[]): Promise<readonly string[]> {
  const clock = { ms: BASE_MS + s.startOffset }
  const { api, service } = serviceOver(transport, () => clock.ms)
  const owner = createLogIdentity()
  // Invitation-only but for the guest grant below: only `book` takes guest writes
  const genesis = await createLog(api, { creator: owner, grants: [], domains: [{ domain: 'app', isDefaultDomain: true, topics: ['book'] }] })
  const logId = genesis.logId
  const limits = { windowMs: s.windowMs, perKey: s.perKey, perAccount: s.perAccount, perLog: s.perLog }
  const opened = await api.submitAuthorityFact(logId, createAuthorityFact({ logId, author: owner, authorTimeMs: clock.ms,
    assertions: [
      { relation: 'grant', subject: s.who === 'anyone' ? '@anyone' : '@signed-in', role: 'writer', target: 'topic:book' },
      { relation: 'guest_limits', limits },
    ] }))
  expect(opened.ok, JSON.stringify(opened)).toBe(true)

  const keys: LogPrincipalIdentity[] = GUEST_ACCOUNTS.map(() => createLogIdentity())
  const credentials = keys.map((key, i) => {
    const accountId = GUEST_ACCOUNTS[i]!
    if (accountId === null) return null
    return { accountId, attestation: service.issueJoinAttestation(logId, { deviceHex: key.publicKeyHex, accountId, issuedAtMs: clock.ms, ttlMs: 86_400_000 }) }
  })
  const model = new GuestBudgetModel(limits)
  const accepted: SignedFact[][] = keys.map(() => [])
  let serial = 0

  const fact = (signer: LogPrincipalIdentity, i: number | null): SignedFact => {
    const credential = i === null ? null : credentials[i]!
    return signFact({ v: 1, author: signer.publicKey, authorTime: clock.ms, target: { kind: 'log', logId }, label: 'public',
      parts: [{ kind: 'command', topic: 'book', command: 'sign', input: { n: serial++ } }, ...(credential === null ? [] : [credentialPart(credential.accountId, credential.attestation)])] }, signer.signingSeed)
  }
  const putContent = (signer: LogPrincipalIdentity, i: number | null, nodes: readonly ReturnType<typeof freshNode>[], roots: readonly string[]) => {
    const credential = i === null ? null : credentials[i]!
    return api.putContent(signHostRequest({ action: 'put_content', logId, issuedAtMs: clock.ms, signer,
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
        const [res] = await api.submitEntries(logId, { domain: 'app', items: [{ publicFact: fact(owner, null) }] })
        expect(res?.ok, JSON.stringify(res)).toBe(true)
      }
      trace.push(st.content ? 'member content' : 'member fact')
    } else if (st.kind === 'replay') {
      // Resending a fact already sequenced answers its entry again and counts for nothing
      const prior = accepted[st.guest]!.at(-1)
      if (prior === undefined) continue
      const [res] = await api.submitEntries(logId, { domain: 'app', items: [{ publicFact: prior }] })
      expect(res?.ok, JSON.stringify(res)).toBe(true)
      trace.push(`g${st.guest} replay`)
    } else if (st.kind === 'facts') {
      const facts = Array.from({ length: st.n }, () => fact(keys[st.guest]!, st.guest))
      const results = await api.submitEntries(logId, { domain: 'app', items: facts.map(publicFact => ({ publicFact })) })
      expect(results).toHaveLength(st.n)
      for (const [j, res] of results.entries()) {
        if (s.who === 'signed-in' && GUEST_ACCOUNTS[st.guest] === null) {
          expect(res).toMatchObject({ ok: false, code: 'UNAUTHORIZED' })
          trace.push(`g${st.guest} fact unauthorized`)
          continue
        }
        const want = model.fact(facts[j]!.authorTime!, computeFactId(facts[j]!), st.guest, keys[st.guest]!.publicKeyHex)
        if (want.ok) {
          expect(res.ok, JSON.stringify(res)).toBe(true)
          accepted[st.guest]!.push(facts[j]!)
          trace.push(`g${st.guest} fact`)
        } else {
          expect(res).toMatchObject({ ok: false, code: 'quota' })
          trace.push(`g${st.guest} fact refused ${want.principal.split(':')[0]!}`)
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
        const want = model.upload(clock.ms, st.guest, k.publicKeyHex)
        if (want.ok) {
          await expect(upload).resolves.toEqual({ stored: nodes.length })
          for (const n of nodes) expect(await stored(n.hash)).toBe(true)
          for (const r of roots) expect(await keptRoot(r)).toBe(true)
          trace.push(`g${st.guest} ${st.shape}`)
          continue
        }
        await expect(upload).rejects.toThrow(/^CONTENT_RATE_LIMITED:INGRESS_RATE_LIMITED$/u)
        trace.push(`g${st.guest} ${st.shape} refused ${want.principal.split(':')[0]!}`)
      }
      // Refused (or empty): nothing stored, nothing retained
      for (const n of nodes) expect(await stored(n.hash)).toBe(false)
      for (const r of roots) expect(await keptRoot(r)).toBe(false)
    }
  }
  return trace
}

const facts = (g: number, n = 1): Step => ({ kind: 'facts', guest: g, n })
const content = (g: number, shape: Shape = 'node'): Step => ({ kind: 'content', guest: g, shape })
const advance = (ms: number): Step => ({ kind: 'advance', ms })
const limits = (who: Who, perKey: number, perAccount: number, perLog: number): Scenario => ({ who, windowMs: 60_000, perKey, perAccount, perLog, startOffset: 0 })

describe('Layer 3: guest facts count against the guest budget alone; guest content uploads count with them', () => {
  it('generated schedules of guest facts, content batches, member writes and clock moves match a window-history model of the key, account and log budgets, directly and over HTTP', async () => {
    const result = await fc.check(fc.asyncProperty(scenario, fc.constantFrom<'direct' | 'http'>('direct', 'http'), async ({ s, steps }, transport) => {
      await runScenario(transport, s, steps)
    }), { numRuns: 30 })
    expect(result.failed, `${fc.defaultReportMessage(result) ?? ''}\n${String((result.errorInstance as Error | null)?.stack)}`).toBe(false)
  }, 300_000)

  // Each schedule below also runs against the model inside `runScenario`; the traces are written out
  // by hand so that a defect shared by the model and the service would still show
  for (const transport of ['direct', 'http'] as const) {
    it(`${transport}: facts use a key's budget for its uploads, uploads leave its facts theirs; the next window restores it`, async () => {
      expect(await runScenario(transport, limits('anyone', 2, 10, 10), [
        facts(0, 2), content(0), content(0, 'root'), content(0, 'empty'), content(3), advance(60_000), content(0, 'node-and-root'), facts(0, 2),
      ])).toEqual([
        'g0 fact', 'g0 fact', 'g0 node refused key', 'g0 root refused key', 'g0 empty', 'g3 node', '+60000', 'g0 node-and-root', 'g0 fact', 'g0 fact',
      ])
      expect(await runScenario(transport, limits('anyone', 2, 10, 10), [
        content(1, 'node-and-root'), content(1, 'root'), facts(1), { kind: 'member', content: true }, { kind: 'member', content: false },
        advance(59_999), facts(1), content(1), advance(1), facts(1), content(1), content(1),
      ])).toEqual([
        'g1 node-and-root', 'g1 root', 'g1 fact', 'member content', 'member fact',
        '+59999', 'g1 fact', 'g1 node refused key', '+1', 'g1 fact', 'g1 node', 'g1 node refused key',
      ])
    }, 60_000)

    it(`${transport}: one account's keys share its budget, facts counted before content; unsigned-in guests are refused, not counted, where only signed-in guests write`, async () => {
      expect(await runScenario(transport, limits('signed-in', 5, 3, 10), [
        facts(1, 2), content(2), facts(2), content(1), content(1, 'root'), content(3), facts(3),
        content(0), facts(0), content(0, 'empty'), advance(60_000), content(2), facts(1),
      ])).toEqual([
        'g1 fact', 'g1 fact', 'g2 node', 'g2 fact', 'g1 node refused account', 'g1 root refused account', 'g3 node', 'g3 fact',
        'g0 node unauthorized', 'g0 fact unauthorized', 'g0 empty unauthorized', '+60000', 'g2 node', 'g1 fact',
      ])
    }, 60_000)

    it(`${transport}: all guests share the log's budget, facts counted before content; replays, empty batches and members do not count`, async () => {
      expect(await runScenario(transport, limits('anyone', 5, 5, 3), [
        facts(0), content(3), content(1, 'root'), facts(2), content(0), content(2, 'node-and-root'), content(0, 'empty'),
        { kind: 'replay', guest: 0 }, { kind: 'member', content: true }, { kind: 'member', content: false }, advance(60_000), content(2), facts(3, 3), advance(1), facts(0),
      ])).toEqual([
        'g0 fact', 'g3 node', 'g1 root', 'g2 fact', 'g0 node refused guests', 'g2 node-and-root refused guests', 'g0 empty',
        'g0 replay', 'member content', 'member fact', '+60000', 'g2 node', 'g3 fact', 'g3 fact', 'g3 fact', '+1', 'g0 fact refused guests',
      ])
    }, 60_000)
  }
})
