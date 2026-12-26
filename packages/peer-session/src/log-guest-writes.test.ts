import type { WholeKey } from './log-keys.js'
import { handIn, give, given, said, written } from './entries.fixture.js'
import { MemoryBytesStore, ContentAddressedStore } from '@chronolog/records'
import { perfCounters } from '@chronolog/canonical'
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { describe, expect, it } from 'vitest'
import { stateRootOf } from './domain-tree.js'
import { LogApplicationSession, type LogMaterialized, type LogOperation } from './log-application.js'
import { LogService, LogSession, createLog, createLogIdentity, type DomainLogGenesis, type StoredLogEntry } from './log-session.js'
import { restoreLog } from './log-restore.js'
import { ANYONE, SIGNED_IN } from '@chronolog/authority'
import { credentialNote, domainFactKey, guestNameNote, guestStanding, type AuthoredEntry } from './datalog-authority.js'
import { notaryPolicy } from './log-anchors.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import type { EntryCommand, EntryDraft, EntryStatement, GuestLimits } from '@chronolog/kernel'
import { claimNote } from '@chronolog/derivations'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/** The service anchors alone with a short window, so writes become final within a test. */
const quickFinality = (service: { info(): { readonly voterId: string } }) => notaryPolicy(service.info().voterId, { quietMs: SLACK_MS, intervalMs: 0 })

/** A few settlement windows: a write here is final well within it, or the cut is held. */
const FINAL_WITHIN_MS = 4 * SLACK_MS

/**
 * A write's final outcome, waited on for `FINAL_WITHIN_MS` at most: a held cut (a listing that
 * should block nothing blocking it) fails the test by assertion here, never at its timeout.
 */
async function final(op: LogOperation): Promise<LogMaterialized> {
  try {
    return await op.finalized({ signal: AbortSignal.timeout(FINAL_WITHIN_MS) })
  } catch (error) {
    if (!(error instanceof Error) || error.message !== 'ABORTED') throw error
    expect.fail(`not final within ${FINAL_WITHIN_MS} ms: the cut is held`)
  }
}

// Counts writes and remembers who the last one was: a member, or a guest (and its account)
const GUESTBOOK = `export default {
  reduce(state, tx) {
    const n = (state && state.n) || 0
    const who = tx.guest === undefined ? 'member' : (tx.guest.account === null ? 'anyone' : tx.guest.account)
    return { ok: true, state: { n: n + 1, last: who } }
  },
  query(state) { return state }
}`

/**
 * Open guest writes as a page does: a grant of the `guest` role (read and write, no decide) to
 * `@signed-in` or `@anyone` on each topic (`null`: the page, which opens the page: a visitor's write
 * then joins it), and the limits of the domain.
 */
async function openGuests(app: LogApplicationSession, who: 'signed-in' | 'anyone', topics: readonly string[] | null, limits?: Partial<GuestLimits>): Promise<void> {
  if (!app.roles().some(r => r.name === 'guest')) await app.defineRole('guest', { label: 'Guest', caps: ['read', 'write'] })
  const subject = who === 'anyone' ? ANYONE : SIGNED_IN
  for (const target of topics === null ? ['page'] : topics.map(t => `topic:${t}`)) await app.grant({ subject, role: 'guest', target })
  if (limits !== undefined) await app.setGuestLimits(limits)
}

async function guestbookPage() {
  const sequencer = createLogIdentity()
  const host = new LogService({ identity: sequencer, store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  // Closed to anyone who has not joined: no genesis grant to `@signed-in` or `@anyone`
  const genesis = await createLog(host, { finality: quickFinality(host),
    creator: owner,
    grants: [],
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['book', 'admin'] }],
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(GUESTBOOK), [], 'public')}`
  for (const topic of ['book', 'admin']) expect((await setup.bindTopic({ domain: 'app', topic, module, initialState: { n: 0 } })).ok).toBe(true)
  const owned = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  await owned.sync()
  return { host, sequencer, owner, owned, genesis }
}

/** A public log's whole history as its service serves it (`restoreLog`'s source). */
async function historyOf(service: LogService, genesis: DomainLogGenesis) {
  const out = new Map<string, { entries: StoredLogEntry[]; keys: WholeKey[] }>()
  for (const domain of ['authority', ...genesis.domains.map(d => d.domain)]) {
    const entries: StoredLogEntry[] = [], keys: WholeKey[] = []
    let cursor = ''
    for (;;) {
      const page = await service.pullAfter(genesis.logId, domain, cursor)
      entries.push(...page.entries); keys.push(...page.keys)
      if (!page.more) break
      cursor = page.next
    }
    out.set(domain, { entries, keys })
  }
  return out
}
const sourceOf = (genesis: DomainLogGenesis, history: Awaited<ReturnType<typeof historyOf>>) => ({genesis, entries: [...history.values()].flatMap(r => r.entries), keys: [...history.values()].flatMap(r => r.keys) })

const book = async (app: LogApplicationSession) => app.query<{ n: number; last?: string }>('book', null)

// Remembers the name the last guest wrote under (or that it wrote unnamed)
const NAMEBOOK = `export default {
  reduce(state, tx) {
    return { ok: true, state: { last: tx.guest === undefined ? 'member' : (tx.guest.displayName === undefined ? null : tx.guest.displayName) } }
  },
  query(state) { return state }
}`

describe('guest names', () => {
  it('a signed-in guest writes under the name it keeps, or anonymously; anyone\'s write carries no name', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host), creator: owner, grants: [], domains: [{ domain: 'app', isDefaultDomain: true, topics: ['book'] }] })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(NAMEBOOK), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'app', topic: 'book', module, initialState: {} })).ok).toBe(true)
    const owned = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await owned.sync()
    await openGuests(owned, 'signed-in', ['book'])
    const visitor = createLogIdentity()
    const guest = await LogApplicationSession.open({ genesis, identity: visitor, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await guest.sync()
    const signIn = (displayName?: string) => ({ accountId: 'acct:visitor', attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: visitor.publicKeyHex, accountId: 'acct:visitor', issuedAtMs: Date.now() }), ...(displayName !== undefined ? { displayName } : {}) })
    const last = async () => { await owned.sync(); return (await owned.query<{ last: string | null }>('book', null)).last }
    expect(() => guest.writeAsGuest(signIn('\u0007'))).toThrow('DISPLAY_NAME_INVALID')
    guest.writeAsGuest(signIn('Ada'))
    await final(await guest.write('book', 'sign', 1))
    expect(await last()).toBe('Ada')
    // Posting anonymously: the same sign-in, no name
    guest.writeAsGuest(signIn())
    await final(await guest.write('book', 'sign', 2))
    expect(await last()).toBeNull()
    // A name the guest carries without a sign-in names no one: anyone's write is anonymous
    await openGuests(owned, 'anyone', ['book'])
    const stranger = createLogIdentity()
    const anyone = await LogApplicationSession.open({ genesis, identity: stranger, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await anyone.sync()
    const forged = written(stranger, { logId: genesis.logId, domain: 'app', at: Date.now(), commands: [{ topic: 'book', command: 'sign', input: 3 }], notes: [guestNameNote('Mallory')] })
    expect(guestStanding(authorityGenesisOf(genesis), owned.session.authority!.latest().registers, forged.said, 'book', Date.now())).toEqual({ account: null })
    await final(await anyone.write('book', 'sign', 4))
    expect(await last()).toBeNull()
    await anyone.close()
    await owned.close()
    await guest.close()
  }, 120_000)
})

describe('guest writes: writing to a public log without joining it', () => {
  it('a log takes no guest writes until an administrator opens them; then signed-in guests write under their account, and nobody joins', async () => {
    const { host, owned, genesis } = await guestbookPage()
    const visitor = createLogIdentity()
    const guest = await LogApplicationSession.open({ genesis, identity: visitor, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await guest.sync()

    // Closed: the service refuses a stranger's write, and no replica would fold it
    await guest.write('book', 'sign', { hi: 1 })
    await guest.sync()
    await owned.sync()
    expect((await book(owned)).n).toBe(0)

    // Signed-in guests may write the guestbook (and only it)
    await openGuests(owned, 'signed-in', ['book'])
    await guest.sync()
    guest.writeAsGuest({ accountId: 'acct:visitor', attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: visitor.publicKeyHex, accountId: 'acct:visitor', issuedAtMs: Date.now() }) })
    await final(await guest.write('book', 'sign', { hi: 2 }))
    await guest.write('admin', 'sign', { sneaky: true })
    await guest.sync()
    await owned.sync()
    expect(await book(owned)).toEqual({ n: 1, last: 'acct:visitor' })
    expect((await owned.query<{ n: number }>('admin', null)).n).toBe(0)
    // The guest never joined: it holds no grant of its own, and the authority names no new device
    expect(owned.members().some(m => m.principalHex === visitor.id)).toBe(false)

    // Without a credential, a signed-in-only log refuses it
    const stranger = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await stranger.sync()
    await stranger.write('book', 'sign', { hi: 3 })
    await stranger.sync()
    await owned.sync()
    expect((await book(owned)).n).toBe(1)

    // Anyone: the stranger's write lands, as anyone's
    await openGuests(owned, 'anyone', ['book'])
    await stranger.sync()
    await final(await stranger.write('book', 'sign', { hi: 4 }))
    await owned.sync()
    expect(await book(owned)).toEqual({ n: 2, last: 'anyone' })

    // A member's write is a member's
    await final(await owned.write('book', 'sign', { hi: 5 }))
    expect(await book(owned)).toEqual({ n: 3, last: 'member' })
    await Promise.all([guest.close(), stranger.close(), owned.close()])
  }, 120_000)

  it('replicas decide guest writes from the fact itself: a forged or foreign credential is no sign-in', async () => {
    const { host, owned, genesis } = await guestbookPage()
    await openGuests(owned, 'signed-in', ['book'])
    const regs = owned.session.authority!.latest().registers
    const authority = authorityGenesisOf(genesis)
    const visitor = createLogIdentity()
    const command = { topic: 'book', command: 'sign', input: {} }
    const now = Date.now()
    const att = host.issueJoinAttestation(genesis.logId, { deviceHex: visitor.publicKeyHex, accountId: 'acct:v', issuedAtMs: now })
    const factWith = (notes: readonly EntryStatement[], who = visitor) => written(who, { logId: genesis.logId, domain: 'app', at: now, commands: [command], notes }).said
    expect(guestStanding(authority, regs, factWith([credentialNote('acct:v', att)]), 'book', now)).toEqual({ account: 'acct:v' })
    // Another device's credential, another account, an issuer the log does not trust, an expired one
    const other = createLogIdentity()
    expect(guestStanding(authority, regs, factWith([credentialNote('acct:v', att)], other), 'book', now)).toBeUndefined()
    expect(guestStanding(authority, regs, factWith([credentialNote('acct:w', att)]), 'book', now)).toBeUndefined()
    expect(guestStanding({ ...authority, trustedIssuers: [other.publicKeyHex] }, regs, factWith([credentialNote('acct:v', att)]), 'book', now)).toBeUndefined()
    expect(guestStanding(authority, regs, factWith([credentialNote('acct:v', att)]), 'book', att.expiresAtMs + 1)).toBeUndefined()
    // A credential is evidence: the fact's intent is the same with or without it
    expect(factWith([]).id).not.toBe(factWith([credentialNote('acct:v', att)]).id)
    await owned.close()
  }, 60_000)

  it('bans stop a guest key or a whole account; a withdrawn fact never happened: devices fold without it, a new checkpoint leaves it out, the service drops its body and refuses it again', async () => {
    const { host, sequencer, owner, owned, genesis } = await guestbookPage()
    await openGuests(owned, 'signed-in', ['book'])
    const signIn = (id: ReturnType<typeof createLogIdentity>, accountId: string) =>
      ({ accountId, attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: id.publicKeyHex, accountId, issuedAtMs: Date.now() }) })
    const k1 = createLogIdentity()
    const k2 = createLogIdentity()
    const g1 = await LogApplicationSession.open({ genesis, identity: k1, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const g2 = await LogApplicationSession.open({ genesis, identity: k2, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await Promise.all([g1.sync(), g2.sync()])
    g1.writeAsGuest(signIn(k1, 'acct:spam'))
    g2.writeAsGuest(signIn(k2, 'acct:spam'))
    const spam = await g1.write('book', 'sign', { spam: 1 })
    await final(spam)
    await owned.sync()
    expect((await book(owned)).n).toBe(1)

    // The account is banned: neither of its keys writes as a guest
    await owned.ban('acct:acct:spam')
    await Promise.all([g1.sync(), g2.sync()])
    await g2.write('book', 'sign', { spam: 2 })
    await g2.sync()
    await owned.sync()
    expect((await book(owned)).n).toBe(1)
    await expect(owned.ban(owned.session.identity.id)).rejects.toThrow(/creator is never banned/u)

    // Withdrawn: it never happened. The owner's device, which holds the history, folds again
    // without it, and publishes a checkpoint without it once the withdrawal is final, which a new reader starts from
    const settled = (await owned.history()).commands.find(c => c.authorHex === k1.id)!
    expect(settled.parts.map(p => p.topic)).toEqual(['book'])
    expect(settled.credentialAccount).toBe('acct:spam')
    const body = (await given(owned.session, 'app', [settled.factId]))[0]!
    expect(await owned.withdrawBy('acct:acct:spam')).toEqual([settled.factId])
    expect((await owned.history()).commands.some(c => c.factId === settled.factId)).toBe(false)
    expect(await owned.withdrawBy('acct:acct:spam')).toEqual([])
    expect(owned.session.authority!.latest().registers.withdrawn.has(domainFactKey('app', settled.factId))).toBe(true)
    expect((await book(owned)).n).toBe(0)
    await expect.poll(async () => {
      await owned.sync()
      return (await host.getLatestCheckpoint(genesis.logId, 'app')) !== null
    }, { timeout: FINAL_WITHIN_MS }).toBe(true)
    expect([...owned.checkpointNotes]).toEqual([])
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await reader.caughtUp()
    expect(reader.session.checkpointBaseOf('app')?.withdrawn).toBe(1)
    expect(reader.session.checkpointStale('app')).toBe(false)
    expect((await book(reader)).n).toBe(0)
    // A replaying reader folds without it too
    const replaying = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, checkpoints: { trust: 'none' } })
    await replaying.sync()
    expect((await book(replaying)).n).toBe(0)
    await Promise.all([reader.close(), replaying.close()])
    // The service dropped its body and keeps its place; it never sequences it again
    const pulled = await host.pullAfter(genesis.logId, 'app', '', { limit: 100 })
    const entry = pulled.entries.find(e => e.id === settled.factId)!
    expect(said(entry.entry)).toBeUndefined()
    expect((await given(owned.session, 'app', [settled.factId]))).toEqual([])
    const again = await handIn(host, genesis.logId, { domain: 'app', ...body })
    expect(again).toMatchObject({ ok: false, code: 'UNAUTHORIZED' })
    expect((again as { reason: string }).reason).toMatch(/FACT_WITHDRAWN/u)
    expect((await spam.inspect()).finalized).toBe(true)

    // A service restored from that history keeps the withdrawn entry's place without its body; one
    // restored from a replica that still holds the body drops it; a body is never made up for a fact not withdrawn
    await final(await owned.write('book', 'sign', { member: true }))
    const history = await historyOf(host, genesis)
    for (const withBody of [false, true]) {
      const restored = new LogService({ identity: sequencer, store: new MemoryBytesStore() })
      const app = history.get('app')!
      const entries = withBody ? app.entries.map(e => (e.id === settled.factId ? { ...e, entry: body.entry } : e)) : app.entries
      await restoreLog({ service: restored, history: sourceOf(genesis, new Map([...history, ['app', { entries, keys: [...app.keys, ...body.keys] }]])), signer: owner })
      const back = (await restored.pullAfter(genesis.logId, 'app', '')).entries.find(e => e.id === settled.factId)!
      expect(back).toMatchObject({ id: entry.id, at: entry.at })
      expect(said(back.entry)).toBeUndefined()
    }
    const other = history.get('app')!.entries.find(e => e.id !== settled.factId && said(e.entry) !== undefined)
    expect(other).toBeDefined()
    const forged: StoredLogEntry[] = history.get('app')!.entries.map(e => { if (e !== other) return e; const { entry: _dropped, ...rest } = e; return rest })
    await expect(restoreLog({ service: new LogService({ identity: sequencer, store: new MemoryBytesStore() }), history: sourceOf(genesis, new Map([...history, ['app', { ...history.get('app')!, entries: forged }]])), signer: owner }))
      .rejects.toThrow(/COPY_ENTRY_INVALID/u)
    const fresh = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await Promise.all([g1.close(), g2.close(), fresh.close(), owned.close()])
  }, 120_000)

  it('signed-in guest writers can simulate and run local ephemeral branches with their guest credential', async () => {
    const { host, owned, genesis } = await guestbookPage()
    await openGuests(owned, 'signed-in', ['book'])
    const visitorId = createLogIdentity()
    const guest = await LogApplicationSession.open({ genesis, identity: visitorId, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await guest.sync()
    const att = host.issueJoinAttestation(genesis.logId, { deviceHex: visitorId.publicKeyHex, accountId: 'acct:branch-guest', issuedAtMs: Date.now() })
    guest.writeAsGuest({ accountId: 'acct:branch-guest', attestation: att, displayName: 'Branch Guest' })

    const branch = await guest.branch({ domain: 'app' })
    const sim = await branch.simulate({ updates: [{ topic: 'book', command: 'sign', input: { hello: 'sim' } }] })
    expect(sim.outcomes.every(o => o.outcome === 'accepted')).toBe(true)

    const ran = await branch.submit({ updates: [{ topic: 'book', command: 'sign', input: { hello: 'local' } }] })
    expect(ran.accepted).toBe(true)
    expect((await book(owned)).n).toBe(0)

    const published = await branch.publish()
    expect(published).toHaveLength(1)
    expect((await final(published[0]!)).outcome).toBe('accepted')
    await owned.sync()
    expect((await book(owned)).n).toBe(1)

    await branch.close()
    await Promise.all([guest.close(), owned.close()])
  }, 60_000)

  it('signed-in guest writers can upload public CAS content (derivation outputs/files) while unauthenticated or banned guests are rejected', async () => {
    const { host, owned, genesis } = await guestbookPage()
    await openGuests(owned, 'signed-in', ['book'])
    const visitorId = createLogIdentity()
    const guest = await LogApplicationSession.open({ genesis, identity: visitorId, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await guest.sync()

    const payload = new TextEncoder().encode('guest-public-cas-node')
    const hash = await guest.cas.put(payload, [], 'public')
    // Without a guest credential, putContent is refused on a signed-in-only log
    await expect(guest.session.publishContent([hash])).rejects.toThrow(/CONTENT_UNAUTHORIZED:REQUEST_UNAUTHORIZED:write/u)

    // With a valid signed-in guest credential, putContent succeeds and another device can fetch it
    const att = host.issueJoinAttestation(genesis.logId, { deviceHex: visitorId.publicKeyHex, accountId: 'acct:cas-guest', issuedAtMs: Date.now() })
    guest.writeAsGuest({ accountId: 'acct:cas-guest', attestation: att })
    expect(await guest.session.publishContent([hash])).toBe(1)
    await owned.session.fetchContent([hash])
    expect(await owned.cas.get(hash, 'public')).not.toBeNull()

    // Once banned, the guest can no longer upload public CAS content
    await owned.ban('acct:acct:cas-guest')
    await guest.sync()
    const payload2 = new TextEncoder().encode('banned-guest-cas-node')
    const hash2 = await guest.cas.put(payload2, [], 'public')
    await expect(guest.session.publishContent([hash2])).rejects.toThrow(/CONTENT_UNAUTHORIZED:REQUEST_UNAUTHORIZED:write/u)

    await Promise.all([guest.close(), owned.close()])
  }, 60_000)

  it('guest command facts may carry same-fact execution claims, but never checkpoint claims or command-less claims', async () => {
    const { host, owned, genesis } = await guestbookPage()
    await openGuests(owned, 'signed-in', ['book'])
    const outHash = await owned.cas.put(new TextEncoder().encode('execution-output'), [], 'public')
    await owned.session.publishContent([outHash])
    const visitor = createLogIdentity()
    const now = Date.now()
    const att = host.issueJoinAttestation(genesis.logId, { deviceHex: visitor.publicKeyHex, accountId: 'acct:attest-guest', issuedAtMs: now })
    const cred = credentialNote('acct:attest-guest', att)
    const cmd = { topic: 'book', command: 'sign', input: { ok: true } }
    const execClaim = claimNote({ kind: 'execution', derivationHash: 'a'.repeat(64), outputRoot: `cas:sha256-${outHash}`, runtime: 'wasi-proc-v3' })
    const ckptClaim = { relation: 'claim', value: { kind: 'checkpoint', derivationHash: 'a'.repeat(64), outputRoot: `cas:sha256-${outHash}`, runtime: null, context: null } }
    const mk = (commands: readonly EntryCommand[], notes: readonly EntryStatement[]) => written(visitor, { logId: genesis.logId, domain: 'app', at: now, commands, notes })

    // Guests write but do not decide: the guest role has no decide
    const refusedDefault = await handIn(host, genesis.logId, { domain: 'app', ...mk([cmd], [cred, execClaim]) })
    expect(refusedDefault).toMatchObject({ ok: false, code: 'UNAUTHORIZED' })

    // Once signed-in accounts decide (the writer role on the page, which has decide), same-fact
    // execution claims alongside an authorized guest command are accepted
    await owned.grant({ subject: SIGNED_IN, role: 'writer' })
    const okRes = await handIn(host, genesis.logId, { domain: 'app', ...mk([cmd], [cred, execClaim]) })
    expect(okRes.ok, JSON.stringify(okRes)).toBe(true)

    // Checkpoint claim from a guest is refused
    const badCkpt = await handIn(host, genesis.logId, { domain: 'app', ...mk([cmd], [cred, ckptClaim]) })
    expect(badCkpt.ok).toBe(false)

    // Standalone execution claim without any command part is refused
    const badAlone = await handIn(host, genesis.logId, { domain: 'app', ...mk([], [cred, execClaim]) })
    expect(badAlone.ok).toBe(false)

    await owned.close()
  }, 60_000)

  it('a key new to the log uploads at the newcomer rate (perNewKey) too; with no newcomer limit, at perKey', async () => {
    const { host, owned, genesis } = await guestbookPage()
    const put = async (app: LogApplicationSession, text: string) =>
      app.session.publishContent([await app.cas.put(new TextEncoder().encode(text), [], 'public')])
    const guestOf = async () => {
      const app = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      await app.sync()
      return app
    }
    await openGuests(owned, 'anyone', ['book'], { perKey: 3, perNewKey: 1, newKeyMs: 600_000, windowMs: 86_400_000 })
    const newcomer = await guestOf()
    for (const text of ['new 1', 'new 2']) expect(await put(newcomer, text)).toBe(1)
    await expect(put(newcomer, 'new 3')).rejects.toThrow(/CONTENT_RATE_LIMITED:INGRESS_RATE_LIMITED/u)
    // The nearest allowed: no newcomer limit, so a fresh key uploads up to perKey
    await owned.setGuestLimits({ perKey: 2, perNewKey: 1, windowMs: 86_400_000 })
    const other = await guestOf()
    for (const text of ['a', 'b', 'c', 'd']) expect(await put(other, `other ${text}`)).toBe(1)
    await expect(put(other, 'other e')).rejects.toThrow(/CONTENT_RATE_LIMITED:INGRESS_RATE_LIMITED/u)
    await Promise.all([newcomer.close(), other.close(), owned.close()])
  }, 60_000)

  it('the service takes twice what counts, entries and content uploads together, and of the entries every replica counts only what the limits let through', async () => {
    const { host, owned, genesis } = await guestbookPage()
    await openGuests(owned, 'anyone', ['book'], { perKey: 2, windowMs: 86_400_000 })
    const open = async () => {
      const app = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      await app.sync()
      return app
    }
    const put = async (app: LogApplicationSession, text: string) =>
      app.session.publishContent([await app.cas.put(new TextEncoder().encode(text), [], 'public')])
    const fact = (app: LogApplicationSession) => handIn(host, genesis.logId, { domain: 'app', ...written(app.session.identity, { logId: genesis.logId, domain: 'app', at: Date.now(), commands: [{ topic: 'book', command: 'sign', input: {} }] }) })

    // Entries first: two count, two more are taken and refused by everybody, and nothing after them is stored, not even an upload
    const first = await open()
    for (let i = 0; i < 4; i++) expect((await fact(first)).ok).toBe(true)
    expect(await fact(first)).toMatchObject({ ok: false, code: 'INGRESS_RATE_LIMITED' })
    const hash = await first.cas.put(new TextEncoder().encode('after four entries'), [], 'public')
    await expect(first.session.publishContent([hash])).rejects.toThrow(/CONTENT_RATE_LIMITED:INGRESS_RATE_LIMITED/u)
    expect(await host.cas.get(hash, 'public')).toBeNull()
    expect(await host.holdsContent(genesis.logId, [hash])).toEqual({ held: [] })

    // Uploads first: they take from the same count, and leave another key's entries alone in the log
    const second = await open()
    for (const text of ['upload 1', 'upload 2']) expect(await put(second, text)).toBe(1)
    for (let i = 0; i < 2; i++) expect((await fact(second)).ok).toBe(true)
    await expect(put(second, 'upload 3')).rejects.toThrow(/CONTENT_RATE_LIMITED:INGRESS_RATE_LIMITED/u)
    await owned.sync()
    expect(await book(owned)).toEqual({ n: 4, last: 'anyone' })
    await Promise.all([first.close(), second.close(), owned.close()])
  }, 60_000)

  it('the service counts entries and uploads of an account over its keys, and those of all guests together', async () => {
    const { host, owned, genesis } = await guestbookPage()
    const open = async (accountId: string | null) => {
      const identity = createLogIdentity()
      const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      await app.sync()
      const attestation = accountId === null ? null : host.issueJoinAttestation(genesis.logId, { deviceHex: identity.publicKeyHex, accountId, issuedAtMs: Date.now() })
      if (accountId !== null) app.writeAsGuest({ accountId, attestation: attestation! })
      const fact = () => handIn(host, genesis.logId, { domain: 'app', ...written(identity, { logId: genesis.logId, domain: 'app', at: Date.now(),
        commands: [{ topic: 'book', command: 'sign', input: {} }], notes: attestation === null ? [] : [credentialNote(accountId!, attestation)] }) })
      const put = async (text: string) => app.session.publishContent([await app.cas.put(new TextEncoder().encode(text), [], 'public')])
      return { app, fact, put }
    }

    // Per account: two keys of one account share twice its limit of 2, whatever they send
    await openGuests(owned, 'signed-in', ['book'], { perKey: 5, perAccount: 2, perDomain: 100, windowMs: 86_400_000 })
    const k1 = await open('acct:shared')
    const k2 = await open('acct:shared')
    const other = await open('acct:other')
    expect((await k1.fact()).ok).toBe(true)
    expect(await k2.put('account upload 1')).toBe(1)
    expect((await k2.fact()).ok).toBe(true)
    expect(await k1.put('account upload 2')).toBe(1)
    expect(await k1.fact()).toMatchObject({ ok: false, code: 'INGRESS_RATE_LIMITED' })
    await expect(k2.put('account upload 3')).rejects.toThrow(/CONTENT_RATE_LIMITED:INGRESS_RATE_LIMITED/u)
    expect(await other.put('other account upload')).toBe(1)
    expect((await other.fact()).ok).toBe(true)

    // All guests of the domain: twice 4 in this window, 6 of them above
    await openGuests(owned, 'anyone', ['book'], { perKey: 5, perAccount: 5, perDomain: 4, windowMs: 86_400_000 })
    await Promise.all([k1.app.sync(), k2.app.sync(), other.app.sync()])
    const anon = await open(null)
    expect(await anon.put('domain upload')).toBe(1)
    expect((await anon.fact()).ok).toBe(true)
    expect(await anon.fact()).toMatchObject({ ok: false, code: 'INGRESS_RATE_LIMITED' })
    await expect(other.put('past the domain')).rejects.toThrow(/CONTENT_RATE_LIMITED:INGRESS_RATE_LIMITED/u)
    // Members are not counted
    expect(await owned.session.publishContent([await owned.cas.put(new TextEncoder().encode('member upload'), [], 'public')])).toBe(1)
    await Promise.all([k1.app.close(), k2.app.close(), other.app.close(), anon.app.close(), owned.close()])
  }, 60_000)
})

it('runs admitted guests on native VFS, SQL, and proc-tree commands without granting writer standing', async context => {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(host, { finality: quickFinality(host),
    creator: owner,
    domains: [{ domain: 'os', isDefaultDomain: true, topics: ['vfs', 'db', 'proc'] }],
  })
  const open = async (identity: typeof owner) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    context.onTestFinished(() => app.close())
    await app.sync()
    return app
  }
  const admin = await open(owner)
  const std = await seedStandardModules(admin.cas)
  // Spawning without the first quantum needs a pinned descriptor name but never opens it.
  const descriptor = `cas:sha256-${await admin.cas.put(new TextEncoder().encode('{}'), [], 'public')}`
  for (const [topic, name] of [['vfs', 'vfs'], ['db', 'sql'], ['proc', 'proc-tree']] as const) {
    expect(await admin.session.bindTopic({ domain: 'os', topic, module: std[`chronolog/${name}`]!, imports: std,
      ...(topic === 'proc' ? { config: { derive: { descriptors: [descriptor] } } } : {}),
    })).toMatchObject({ ok: true })
  }
  const write = (app: LogApplicationSession, topic: string, command: string, args: Record<string, unknown>) =>
    app.write(topic, command, { command, arguments: args })
  expect(await final(await write(admin, 'db', 'migrate', { statements: ['CREATE TABLE entries (value TEXT)'] }))).toMatchObject({ outcome: 'accepted' })
  await openGuests(admin, 'anyone', ['vfs', 'db', 'proc'])
  const guest = await open(createLogIdentity())
  expect(guest.isWriter()).toBe(false)
  expect(await final(await write(guest, 'vfs', 'writeFile', { path: '/note', text: 'guest' }))).toMatchObject({ outcome: 'accepted' })
  expect(await final(await write(guest, 'db', 'exec', { sql: "INSERT INTO entries VALUES ('guest')" }))).toMatchObject({ outcome: 'accepted' })
  expect(await final(await write(guest, 'proc', 'spawn', { pid: 'guest', runFirstQuantum: false }))).toMatchObject({ outcome: 'accepted' })
  expect(await final(await write(guest, 'db', 'exec', { mode: 'admin', sql: 'DROP TABLE entries' }))).toMatchObject({ outcome: 'rejected', rejectionCode: 'admin_required' })
  // A guest may complete only its own process's HTTP wait; this one has none, so the fence refuses it.
  expect(await final(await write(admin, 'proc', 'spawn', { pid: 'admin', runFirstQuantum: false }))).toMatchObject({ outcome: 'accepted' })
  expect(await final(await write(guest, 'proc', 'deliver', { pid: 'admin', kind: 'http' }))).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:http_owner_required' })
  expect(await final(await write(guest, 'proc', 'deliver', { pid: 'guest', kind: 'http' }))).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:continuation_fenced' })
})

/**
 * An open page never gains a join step (docs/AUTHORITY_MODEL.md §2.8). A grant on the page itself
 * makes a visitor's first write a member's: it lands at once, joins the page and
 * carries the role's limits. A grant on topics only keeps the visitor a guest
 * under the guest limits. The grants decide, never whether the key joined before.
 */
describe('a visitor\'s first write', () => {
  const visitorOf = async (host: LogService, genesis: DomainLogGenesis) => {
    const app = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await app.sync()
    return app
  }
  const unjoinedFact = (genesis: DomainLogGenesis, said: Pick<EntryDraft, 'commands' | 'says' | 'notes'>) => written(createLogIdentity(), { logId: genesis.logId, domain: 'app', at: Date.now(), ...said })
  const sign = { topic: 'book', command: 'sign', input: {} }

  it('on a page open to anyone lands at once as a member\'s, joins the page under its role, and draws no guest budget', async () => {
    const { host, owned, genesis } = await guestbookPage()
    // The page is open to anyone as a poster (read and write, no decide); a guest budget of one per key
    await owned.defineRole('poster', { label: 'Can post', caps: ['read', 'write'] })
    await owned.grant({ subject: ANYONE, role: 'poster' })
    await owned.setGuestLimits({ perKey: 1, windowMs: 86_400_000 })
    const visitor = await visitorOf(host, genesis)
    expect(visitor.isMember()).toBe(false)

    // The first write is the visitor's at once, folded locally before any round trip
    const first = await visitor.write('book', 'sign', { hi: 1 })
    expect(await book(visitor)).toEqual({ n: 1, last: 'member' })
    // A second write in the same window: a member's write, under no guest budget
    const second = await visitor.write('book', 'sign', { hi: 2 })
    expect((await final(first)).outcome).toBe('accepted')
    expect((await final(second)).outcome).toBe('accepted')
    // Another member sees both, as a member's
    await owned.sync()
    expect(await book(owned)).toEqual({ n: 2, last: 'member' })
    // The write joined the page: the visitor is a member under the role, with no approval step
    await visitor.joining
    await visitor.sync()
    expect(visitor.isMember()).toBe(true)
    const member = owned.members().find(m => m.principalHex === visitor.id)
    expect(member?.capabilities).toContain('write')
    expect(member?.capabilities).not.toContain('decide')

    // Service ingress judges a fresh key the same way, from the grants: its command is taken (as a
    // member's, past the guest budget), and the role's limits hold: no decide, so no execution claim
    expect((await handIn(host, genesis.logId, { domain: 'app', ...unjoinedFact(genesis, { commands: [sign] }) })).ok).toBe(true)
    const claim = claimNote({ kind: 'execution', derivationHash: 'a'.repeat(64), outputRoot: 'cas:sha256-' + 'b'.repeat(64), runtime: 'wasi-proc-v3' })
    expect(await handIn(host, genesis.logId, { domain: 'app', ...unjoinedFact(genesis, { commands: [sign], notes: [claim] }) })).toMatchObject({ ok: false, code: 'UNAUTHORIZED' })
    await Promise.all([visitor.close(), owned.close()])
  }, 120_000)

  it('on a page open to anyone on some topics lands at once as a guest\'s, under the guest limits, and joins nothing', async () => {
    const { host, owned, genesis } = await guestbookPage()
    await openGuests(owned, 'anyone', ['book'], { perKey: 1, windowMs: 86_400_000 })
    const visitor = await visitorOf(host, genesis)

    const first = await visitor.write('book', 'sign', { hi: 1 })
    expect(await book(visitor)).toEqual({ n: 1, last: 'anyone' })
    expect((await final(first)).outcome).toBe('accepted')
    await owned.sync()
    expect(await book(owned)).toEqual({ n: 1, last: 'anyone' })
    // The limit holds: the key's second write in the window waits here for the next one
    expect(visitor.joining).toBeUndefined()
    const { left, again } = visitor.guestAllowance()!
    expect([left, again % 86_400_000, again > Date.now()]).toEqual([0, 0, true])
    expect((await (await visitor.write('book', 'sign', { hi: 2 })).inspect())).toMatchObject({ materialized: null, pending: { reason: 'guest-limit', againMs: again } })
    await owned.sync()
    expect(await book(owned)).toEqual({ n: 1, last: 'anyone' })
    expect(owned.guestAllowance()).toBeNull()
    // It stays a guest: no join, not a member
    await visitor.sync()
    expect(visitor.isMember()).toBe(false)
    expect(owned.members().some(m => m.principalHex === visitor.id)).toBe(false)
    await Promise.all([visitor.close(), owned.close()])
  }, 120_000)
})

/**
 * The fold counts a guest's entries (`spendGuest`): one after the other in the domain's order, in windows that begin at fixed times. So every replica
 * counts alike, and one past a limit is refused by everybody, with the time from which on its author can write again.
 */
describe('guest limits in the fold', () => {
  const WINDOW = 10_000
  async function limitedPage(finality: 'owners' | 'service', limits: Partial<GuestLimits> = { perKey: 2, perAccount: 2, perDomain: 100, windowMs: WINDOW }) {
    const clock = { t: 1_000_000 }
    const now = () => clock.t
    const sequencer = createLogIdentity()
    const store = new MemoryBytesStore()
    const host = new LogService({ identity: sequencer, store, now, autoVote: false })
    const owner = createLogIdentity()
    const genesis = await createLog(host, {
      finality: finality === 'owners' ? { signers: { roles: ['owner'] }, quietMs: 1_000, intervalMs: 0 } : notaryPolicy(host.info().voterId, { quietMs: 1_000, intervalMs: 0 }),
      creator: owner,
      // Closed to anyone who has not joined: a guest writes only the topic `openGuests` opens
      grants: [],
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['book'] }],
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, now, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(SIGNED_BOOK), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'app', topic: 'book', module, initialState: [] })).ok).toBe(true)
    const open = async (identity = createLogIdentity(), accountId?: string) => {
      const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), now, syncIntervalMs: 0 })
      await app.caughtUp()
      if (accountId !== undefined) app.writeAsGuest({ accountId, attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: identity.publicKeyHex, accountId, issuedAtMs: clock.t }) })
      return app
    }
    const owned = await open(owner)
    clock.t += 10
    await openGuests(owned, 'signed-in', ['book'], limits)
    // Into a fresh window
    clock.t = Math.ceil((clock.t + 1) / WINDOW) * WINDOW + 100
    return { clock, host, owner, owned, genesis, open, sequencer, store, now }
  }
  const texts = async (app: LogApplicationSession) => (await app.query<string[]>('book', null)).slice()
  /** Why the fold here refused an entry, or null. */
  const refused = (app: LogApplicationSession, id: string) => app.session.getEngine('app').getOutcome(id, 0)?.reason ?? null
  /** What an entry of the window of `t` is refused with. */
  const past = (t: number) => `GUEST_LIMIT:${(Math.floor(t / WINDOW) + 1) * WINDOW}`
  const factsOf = async (host: LogService, logId: string) => (await host.pullAfter(logId, 'app', '')).entries.map(e => e.id)
  const finalTexts = async (app: LogApplicationSession) => {
    const answer = await app.session.queryFinal('app', 'book', null)
    return answer.kind === 'final' ? (answer.value as string[]).slice() : answer
  }

  it('a key new to the log writes at the newcomer rate (perNewKey) until it has written for newKeyMs; an established key keeps perKey', async () => {
    const { clock, host, owned, genesis } = await limitedPage('owners', { perKey: 3, perAccount: 100, perDomain: 100, windowMs: WINDOW, perNewKey: 1, newKeyMs: WINDOW })
    const signed = (who: ReturnType<typeof createLogIdentity>, account: string, text: string) => written(who, { logId: genesis.logId, domain: 'app', at: clock.t, commands: [{ topic: 'book', command: 'sign', input: text }], notes: [credentialNote(account, host.issueJoinAttestation(genesis.logId, { deviceHex: who.publicKeyHex, accountId: account, issuedAtMs: clock.t - 5 }))] })
    const submit = async (fact: AuthoredEntry) => { expect(await handIn(host, genesis.logId, { domain: 'app', ...fact })).toMatchObject({ ok: true }) }
    const veteran = createLogIdentity(), newcomer = createLogIdentity()
    // The veteran's first write: new then, so one in its window
    clock.t += 10
    await submit(signed(veteran, 'acct:vet', 'v0'))
    clock.t += 10
    const vetSecond = signed(veteran, 'acct:vet', 'v1')
    await submit(vetSecond)
    // A window later it has written for newKeyMs: three in the window. The newcomer, in the same window, one
    clock.t += WINDOW
    for (const text of ['v2', 'v3', 'v4']) { clock.t += 10; await submit(signed(veteran, 'acct:vet', text)) }
    clock.t += 10
    const vetFourth = signed(veteran, 'acct:vet', 'v5')
    await submit(vetFourth)
    clock.t += 10
    await submit(signed(newcomer, 'acct:new', 'n0'))
    clock.t += 10
    const newSecond = signed(newcomer, 'acct:new', 'n1')
    await submit(newSecond)
    await owned.sync()
    expect([vetSecond, vetFourth, newSecond].map(f => refused(owned, f.said.id))).toEqual([vetSecond, vetFourth, newSecond].map(f => past(f.said.head.at!)))
    expect(await texts(owned)).toEqual(['v0', 'v2', 'v3', 'v4', 'n0'])
    await owned.close()
  }, 60_000)

  it('an entry past the limit is refused by everybody, whichever way it comes, and final like any other', async () => {
    const { clock, host, owned, genesis, open } = await limitedPage('owners')
    const visitor = createLogIdentity()
    const guest = await open(visitor, 'acct:visitor')
    for (const text of ['a', 'b']) { clock.t += 10; await guest.write('book', 'sign', text) }
    await guest.sync()
    await owned.sync()
    clock.t += 10
    const attestation = host.issueJoinAttestation(genesis.logId, { deviceHex: visitor.publicKeyHex, accountId: 'acct:visitor', issuedAtMs: clock.t - 5 })
    const third = written(visitor, { logId: genesis.logId, domain: 'app', at: clock.t, commands: [{ topic: 'book', command: 'sign', input: 'c' }], notes: [credentialNote('acct:visitor', attestation)] })
    // Over a link, and at the service
    await give(owned.session, 'app', [third])
    expect([await texts(owned), refused(owned, third.said.id)]).toEqual([['a', 'b'], past(clock.t)])
    expect(await handIn(host, genesis.logId, { domain: 'app', ...third })).toMatchObject({ ok: true })
    clock.t += 1_500
    await owned.session.publishVotes()
    await owned.sync()
    // A fresh device, from the service alone, holds and finalizes the same
    const fresh = await open(createLogIdentity())
    await owned.admitMember({ principalHex: fresh.id, role: 'reader' })
    await fresh.sync()
    for (const app of [owned, fresh]) {
      expect(await finalTexts(app)).toEqual(['a', 'b'])
      expect([app.session.factStatus('app', third.said.id), refused(app, third.said.id)]).toEqual(['final', past(third.said.head.at!)])
    }
    expect(stateRootOf(fresh.session.getEngine('app'))).toBe(stateRootOf(owned.session.getEngine('app')))
    await Promise.all([guest.close(), owned.close(), fresh.close()])
  }, 60_000)

  it('a write past the limit waits here for the next window, also while the page is closed, and goes then by itself', async () => {
    const { clock, host, owned, genesis } = await limitedPage('service')
    const visitor = createLogIdentity(), store = new MemoryBytesStore(), now = () => clock.t
    const reopen = async () => {
      const app = await LogApplicationSession.open({ genesis, identity: visitor, host, store, now, syncIntervalMs: 0 })
      app.writeAsGuest({ accountId: 'acct:visitor', attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: visitor.publicKeyHex, accountId: 'acct:visitor', issuedAtMs: clock.t }) })
      await app.sync()
      return app
    }
    let guest = await reopen()
    const again = (Math.floor(clock.t / WINDOW) + 1) * WINDOW, left = []
    const say = (text: string) => { clock.t += 10; return guest.submit({ operationId: `op-${text}`, updates: [{ topic: 'book', command: 'sign', input: text }] }) }
    for (const text of ['a', 'b']) { left.push(guest.guestAllowance()); await say(text) }
    expect([...left, guest.guestAllowance()]).toEqual([{ left: 2, again }, { left: 1, again }, { left: 0, again }])
    const waits = { materialized: null, finalized: false, pending: { reason: 'guest-limit', againMs: again } }
    const third = await say('c'), fourth = await say('d'), dropped = await say('e')
    for (const op of [third, fourth, dropped]) expect(await op.inspect()).toMatchObject(waits)
    await guest.sync()
    // Nobody was given them, so their author can still take one back
    expect([...await factsOf(host, genesis.logId)].length).toBe(2)
    expect(guest.status.pendingOperations).toBe(3)
    await guest.withdraw([dropped.id])
    expect(await dropped.materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'withdrawn' })
    // The log goes on, past their dates, and the page is closed and opened
    await host.vote()
    clock.t += 1_500
    await host.vote()
    await guest.sync()
    expect(await (await guest.operations.get('op-c'))!.inspect()).toMatchObject(waits)
    await guest.close()
    guest = await reopen()
    expect([guest.status.pendingOperations, (await (await guest.operations.get('op-d'))!.inspect()).pending]).toEqual([2, waits.pending])
    expect([...await factsOf(host, genesis.logId)].length).toBe(2)
    clock.t = again + 5
    await guest.session.writeLateAgain()
    await guest.sync()
    expect([guest.guestAllowance(), guest.status.pendingOperations]).toEqual([{ left: 0, again: again + WINDOW }, 0])
    const c = (await guest.operations.get('op-c'))!
    expect(await c.materialized()).toMatchObject({ outcome: 'accepted' })
    expect((await c.inspect()).revisions.map(r => r.factId)).toContain(third.id)
    await host.vote()
    clock.t += 1_500
    await host.vote()
    await owned.sync()
    expect(await finalTexts(owned)).toEqual(['a', 'b', 'c', 'd'])
    // A member is no guest
    expect(owned.guestAllowance()).toBeNull()
    await Promise.all([guest.close(), owned.close()])
  }, 60_000)

  it('writes that came too late show, and take nothing from what a guest may write: they go again in the same window', async () => {
    const { clock, host, owned, open } = await limitedPage('service')
    const guest = await open(createLogIdentity(), 'acct:visitor'), again = (Math.floor(clock.t / WINDOW) + 1) * WINDOW
    guest.setOnline(false)
    for (const text of ['a', 'b']) { clock.t += 10; await guest.write('book', 'sign', text) }
    expect(guest.guestAllowance()).toEqual({ left: 0, again })
    // The log goes on without them
    await owned.write('book', 'sign', 'theirs')
    await owned.sync()
    await host.vote()
    clock.t += 1_500
    await host.vote()
    const seen: string[][] = [], left: unknown[] = []
    const stop = guest.session.onChange(() => {
      seen.push(guest.session.getEngine('app').getTopicState('book') as string[])
      if (guest.session.finality('app').refused === 2 && guest.status.pendingOperations === 2 && left.length === 0) left.push(guest.guestAllowance())
    })
    guest.setOnline(true)
    await guest.sync()
    await guest.session.writeLateAgain()
    await guest.sync()
    stop()
    expect(seen.length).toBeGreaterThan(0)
    expect(seen.filter(list => !list.includes('a') || !list.includes('b'))).toEqual([])
    expect(left).toEqual([{ left: 2, again }])
    expect([guest.guestAllowance(), guest.status.pendingOperations]).toEqual([{ left: 0, again }, 0])
    await host.vote()
    clock.t += 1_500
    await host.vote()
    await owned.sync()
    expect(await finalTexts(owned)).toEqual(['theirs', 'a', 'b'])
    await Promise.all([guest.close(), owned.close()])
  }, 60_000)

  it('a write sent before its device knew that the limit was reached is written again once its refusal is final, and counts once', async () => {
    const { clock, host, owned, open } = await limitedPage('service')
    const [d1, d2] = [await open(createLogIdentity(), 'acct:shared'), await open(createLogIdentity(), 'acct:shared')]
    const again = (Math.floor(clock.t / WINDOW) + 1) * WINDOW
    for (const text of ['a', 'b']) { clock.t += 10; await d1.write('book', 'sign', text) }
    await d1.sync()
    // The other device of the account has not heard of them
    clock.t += 10
    const sent = await d2.write('book', 'sign', 'c')
    expect(await sent.materialized()).toMatchObject({ outcome: 'accepted' })
    await d2.sync()
    expect(await sent.inspect()).toMatchObject({ opId: sent.id, materialized: null, pending: { reason: 'guest-limit', againMs: again } })
    await host.vote()
    clock.t += 1_500
    await host.vote()
    await d2.sync()
    await d2.session.writeLateAgain()
    // Its refusal is final now, and it is written again once the window opens
    expect(await sent.inspect()).toMatchObject({ opId: sent.id, materialized: null, finalized: false, pending: { reason: 'guest-limit', againMs: again }, revisions: [] })
    clock.t = again + 5
    await d2.session.writeLateAgain()
    expect(await sent.inspect()).toMatchObject({ pending: null, revisions: [{ factId: sent.id, code: 'limit' }] })
    await d2.sync()
    await host.vote()
    clock.t += 1_500
    await host.vote()
    await owned.sync()
    expect(await finalTexts(owned)).toEqual(['a', 'b', 'c'])
    await Promise.all([d1.close(), d2.close(), owned.close()])
  }, 60_000)

  it('a write that outlasts its sign-in waits for a new one of the same account', async () => {
    const { clock, host, owned, genesis } = await limitedPage('service')
    await openGuests(owned, 'signed-in', ['book'], { perKey: 1, perAccount: 1, perDomain: 100, windowMs: WINDOW })
    const visitor = createLogIdentity()
    const app = await LogApplicationSession.open({ genesis, identity: visitor, host, store: new MemoryBytesStore(), now: () => clock.t, syncIntervalMs: 0 })
    const signIn = (accountId: string) => app.writeAsGuest({ accountId, attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: visitor.publicKeyHex, accountId, issuedAtMs: clock.t, ttlMs: WINDOW / 4 }) })
    clock.t = Math.ceil(clock.t / WINDOW) * WINDOW + 100
    await app.sync()
    signIn('acct:visitor')
    const again = (Math.floor(clock.t / WINDOW) + 1) * WINDOW
    await app.write('book', 'sign', 'a')
    await app.sync()
    clock.t += 10
    const waits = await app.write('book', 'sign', 'b')
    expect((await waits.inspect()).pending).toEqual({ reason: 'guest-limit', againMs: again })
    clock.t = again + 5
    await app.session.writeLateAgain()
    expect((await waits.inspect()).pending).toEqual({ reason: 'sign-in' })
    // Somebody else on the same device doesn't write it for them
    signIn('acct:other')
    await app.session.writeLateAgain()
    expect((await waits.inspect()).pending).toEqual({ reason: 'sign-in' })
    signIn('acct:visitor')
    await app.session.writeLateAgain()
    await app.sync()
    expect(await waits.materialized()).toMatchObject({ outcome: 'accepted' })
    // One that reached the service too late, and after its sign-in was over
    clock.t = again + WINDOW + 5
    signIn('acct:visitor')
    const late = await app.write('book', 'sign', 'c')
    clock.t += 10
    await owned.write('book', 'sign', 'the owner')
    await owned.sync()
    await host.vote()
    clock.t += WINDOW + 5
    await host.vote()
    await app.sync()
    await app.session.writeLateAgain()
    expect((await late.inspect()).pending).toEqual({ reason: 'sign-in' })
    signIn('acct:visitor')
    await app.session.writeLateAgain()
    await app.sync()
    expect(await late.materialized()).toMatchObject({ outcome: 'accepted' })
    await owned.sync()
    expect(await texts(owned)).toEqual(['a', 'b', 'the owner', 'c'])
    await Promise.all([app.close(), owned.close()])
  }, 60_000)

  it('an entry larger than the limit is refused, and one that the program refuses counts for the work it made', async () => {
    const { clock, owned, open } = await limitedPage('service', { perKey: 2, perAccount: 2, perDomain: 100, windowMs: WINDOW, maxEntryBytes: 600 })
    const guest = await open(createLogIdentity())
    await openGuests(owned, 'anyone', ['book'])
    await guest.sync()
    clock.t += 10
    const large = await guest.write('book', 'sign', 'x'.repeat(600))
    expect((await large.inspect()).materialized).toMatchObject({ outcome: 'rejected', rejectionCode: 'GUEST_ENTRY_TOO_LARGE:600' })
    expect(guest.guestAllowance()!.left).toBe(2)
    clock.t += 10
    const bad = await guest.write('book', 'sign', 'no')
    expect((await bad.inspect()).materialized).toMatchObject({ outcome: 'rejected', rejectionCode: 'reducer:rejected' })
    expect(guest.guestAllowance()!.left).toBe(1)
    await Promise.all([guest.close(), owned.close()])
  }, 60_000)

  it('a device that starts from a checkpoint goes on counting the window it cuts through', async () => {
    const { clock, host, owned, genesis, open } = await limitedPage('service')
    const visitor = createLogIdentity()
    const guest = await open(visitor, 'acct:visitor')
    for (const text of ['a', 'b']) { clock.t += 10; await guest.write('book', 'sign', text) }
    await guest.sync()
    await host.vote()
    clock.t += 1_500
    await host.vote()
    await owned.sync()
    expect(await finalTexts(owned)).toEqual(['a', 'b'])
    await owned.publishCheckpoint('app')
    const fresh = await open(createLogIdentity())
    const base = fresh.session.checkpointBaseOf('app')
    expect(base).toBeDefined()
    expect(base!.throughMs).toBe(clock.t - 1_500)
    // Still in the window of a and b, which lie behind the checkpoint
    expect(Math.floor(clock.t / WINDOW)).toBe(Math.floor(base!.throughMs / WINDOW))
    const attestation = host.issueJoinAttestation(genesis.logId, { deviceHex: visitor.publicKeyHex, accountId: 'acct:visitor', issuedAtMs: clock.t })
    const third = written(visitor, { logId: genesis.logId, domain: 'app', at: (clock.t += 10), commands: [{ topic: 'book', command: 'sign', input: 'c' }], notes: [credentialNote('acct:visitor', attestation)] })
    await give(fresh.session, 'app', [third])
    expect([refused(fresh, third.said.id), await texts(fresh)]).toEqual([past(clock.t), ['a', 'b']])
    await Promise.all([guest.close(), owned.close(), fresh.close()])
  }, 60_000)

  it('a ban judges a fact at its own date: the service refuses a banned key\'s fact dated before the ban, a peer link may still deliver it, and a provisional sweep since a time withdraws it', async () => {
    const { clock, host, owned, genesis, open } = await limitedPage('owners', { perKey: 10, perAccount: 10, perDomain: 100, windowMs: WINDOW })
    const visitor = createLogIdentity()
    const guest = await open(visitor, 'acct:visitor')
    clock.t += 10
    await guest.write('book', 'sign', 'old')
    clock.t += 600
    await guest.write('book', 'sign', 'a')
    await guest.sync()
    clock.t += 10
    const banAt = clock.t
    await owned.ban(visitor.publicKeyHex)
    // Signed after the ban, dated before it (within the slack)
    clock.t += 10
    const attestation = host.issueJoinAttestation(genesis.logId, { deviceHex: visitor.publicKeyHex, accountId: 'acct:visitor', issuedAtMs: banAt - 200 })
    const early = written(visitor, { logId: genesis.logId, domain: 'app', at: banAt - 100, commands: [{ topic: 'book', command: 'sign', input: 'early' }], notes: [credentialNote('acct:visitor', attestation)] })
    // The service judges by the ban it holds now: refused
    expect(await handIn(host, genesis.logId, { domain: 'app', ...early })).toMatchObject({ ok: false })
    // A peer link delivers it: by its date it was before the ban, so it folds
    await owned.sync()
    await give(owned.session, 'app', [early])
    expect(await texts(owned)).toEqual(['old', 'early', 'a'])
    // Nothing is final yet: a sweep of final facts alone withdraws nothing (the nearest refusal)
    const sinceMs = banAt - 500
    expect(await owned.withdrawBy(visitor.id, { sinceMs })).toEqual([])
    // With provisional facts: those dated since sinceMs go, the older one stays
    const a = owned.session.provisionalCommands('app').find(c => c.parts[0]?.input === 'a')!.factId
    expect(await owned.withdrawBy(visitor.id, { sinceMs, provisional: true })).toEqual([early.said.id, a].sort())
    expect(await texts(owned)).toEqual(['old'])
    // Withdrawn for good: delivered again, it does not fold
    await give(owned.session, 'app', [early])
    expect(await texts(owned)).toEqual(['old'])
    await Promise.all([guest.close(), owned.close()])
  }, 60_000)

  it('a checkpoint says which keys are no longer new, also past their window', async () => {
    const { clock, host, owned, genesis, open } = await limitedPage('service', { perKey: 3, perAccount: 100, perDomain: 100, windowMs: WINDOW, perNewKey: 1, newKeyMs: WINDOW })
    const signed = (who: ReturnType<typeof createLogIdentity>, account: string, text: string) => written(who, { logId: genesis.logId, domain: 'app', at: (clock.t += 10), commands: [{ topic: 'book', command: 'sign', input: text }], notes: [credentialNote(account, host.issueJoinAttestation(genesis.logId, { deviceHex: who.publicKeyHex, accountId: account, issuedAtMs: clock.t - 5 }))] })
    const submit = async (fact: AuthoredEntry) => { expect(await handIn(host, genesis.logId, { domain: 'app', ...fact })).toMatchObject({ ok: true }); return fact }
    const veteran = createLogIdentity(), newcomer = createLogIdentity()
    const v0 = await submit(signed(veteran, 'acct:vet', 'v0'))
    // A checkpoint in the next window, through the newcomer's first write: v0's window lies wholly behind it
    clock.t += WINDOW
    await submit(signed(newcomer, 'acct:new', 'n0'))
    await host.vote()
    clock.t += 1_500
    await host.vote()
    await owned.sync()
    await owned.publishCheckpoint('app')
    const after: AuthoredEntry[] = []
    for (const text of ['v1', 'v2', 'v3']) after.push(await submit(signed(veteran, 'acct:vet', text)))
    const n1 = await submit(signed(newcomer, 'acct:new', 'n1'))
    const fresh = await open(createLogIdentity())
    const base = fresh.session.checkpointBaseOf('app')
    expect(base).toBeDefined()
    expect(Math.floor(base!.throughMs / WINDOW)).toBeGreaterThan(Math.floor(v0.said.head.at! / WINDOW))
    expect(base!.throughMs).toBeLessThan(after[0]!.said.head.at!)
    // The veteran's three count; the newcomer's second does not
    expect(await texts(fresh)).toEqual(['v0', 'n0', 'v1', 'v2', 'v3'])
    expect([...after, n1].map(f => refused(fresh, f.said.id))).toEqual([null, null, null, past(n1.said.head.at!)])
    await Promise.all([owned.close(), fresh.close()])
  }, 60_000)

  // Every way a device reaches its fold (log-session.ts): onto the live fold at its tip, again from
  // a kept copy (one every 8 facts over the last 64, one every 128 over the last 512), from the start, or from the fold kept across reopen. Each
  // must decide the guest limits the same: the same fold, the same refusals.
  describe('on every fold path', () => {
    const counter = (name: string) => perfCounters()[`session.${name}`] ?? 0
    /** A copy of a device store with no kept fold: opening it folds every fact again from the start. */
    const refoldedCopy = async (store: MemoryBytesStore) => {
      const copy = new MemoryBytesStore()
      for (const key of await store.keys()) if (!/\/fs\//u.test(key)) await copy.put(key, (await store.get(key))!)
      return copy
    }
    /** What a fold leaves that a reader sees, and which entries it refused as past a limit. */
    const foldOf = async (app: LogApplicationSession, ids: readonly string[]) => {
      const engine = app.session.getEngine('app')
      const outcomes = [...engine.listOutcomes()].sort((a, b) => `${a.factId}:${a.index}`.localeCompare(`${b.factId}:${b.index}`))
      return { root: stateRootOf(engine), outcomes, book: await texts(app), past: ids.filter(id => refused(app, id)?.startsWith('GUEST_LIMIT:') === true) }
    }
    /** Facts folded again by a rebuild, from a kept engine or from the start. */
    const refoldedFacts = () => counter('live-fold.refolded') + counter('live-fold.extended')

    it('a guest\'s third write at the tip of the live fold is refused there as on a refold and a reopen', async () => {
      const { clock, host, owned, genesis, now } = await limitedPage('service')
      // Enough facts that the device keeps its fold across reopen
      for (let i = 0; i < 34; i++) { clock.t += 10; await owned.write('book', 'sign', `m${i}`) }
      await owned.sync()
      const visitor = createLogIdentity()
      const disk = new MemoryBytesStore()
      const openGuest = async (store: MemoryBytesStore) => {
        const app = await LogApplicationSession.open({ genesis, identity: visitor, host, store, now, syncIntervalMs: 0 })
        await app.sync()
        return app
      }
      const guest = await openGuest(disk)
      guest.writeAsGuest({ accountId: 'acct:visitor', attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: visitor.publicKeyHex, accountId: 'acct:visitor', issuedAtMs: clock.t }) })
      const appended = counter('live-fold.appended')
      const ops = []
      for (const text of ['a', 'b', 'c']) { clock.t += 10; ops.push(await guest.write('book', 'sign', text)) }
      expect(counter('live-fold.appended') - appended).toBeGreaterThanOrEqual(2)
      const third = ops[2]!.id
      // Its own device refuses the third at once, before any service
      expect(refused(guest, third)).toBe(past(clock.t))
      const ids = [...await factsOf(host, genesis.logId), third]
      const incremental = await foldOf(guest, ids)
      expect(incremental.book.slice(-2)).toEqual(['a', 'b'])
      expect(incremental.past).toEqual([third])
      // Refolded from the start over the same store, and reopened from the fold it kept
      const refolded = await openGuest(await refoldedCopy(disk))
      expect(await foldOf(refolded, ids)).toEqual(incremental)
      await refolded.close()
      await guest.close()
      const restoredBefore = counter('fold-snapshot.restored')
      const restored = await openGuest(disk)
      expect(counter('fold-snapshot.restored')).toBeGreaterThan(restoredBefore)
      expect(await foldOf(restored, ids)).toEqual(incremental)
      await Promise.all([restored.close(), owned.close()])
    }, 120_000)

    it('an earlier-authored guest fact arriving late, inside the kept 64, displaces the account\'s later one: refolded from the kept engine, from the start and on reopen alike', async () => {
      const { clock, host, owned, genesis, now, open } = await limitedPage('service')
      for (let i = 0; i < 70; i++) { clock.t += 10; await owned.write('book', 'sign', `m${i}`) }
      await owned.sync()
      const disk = new MemoryBytesStore()
      const watcher = createLogIdentity()
      const openWatcher = async (store: MemoryBytesStore) => {
        const app = await LogApplicationSession.open({ genesis, identity: watcher, host, store, now, syncIntervalMs: 0 })
        await app.sync()
        return app
      }
      const replica = await openWatcher(disk)
      const d1 = await open(createLogIdentity(), 'acct:visitor')
      const d2 = await open(createLogIdentity(), 'acct:visitor')
      // The second device writes first, offline; the first device's two land before it
      d2.setOnline(false)
      clock.t += 10
      const early = await d2.write('book', 'sign', 'g0')
      for (const text of ['g1', 'g2']) { clock.t += 10; await d1.write('book', 'sign', text) }
      await d1.sync()
      await replica.sync()
      expect((await texts(replica)).slice(-2)).toEqual(['g1', 'g2'])
      const g2 = (await factsOf(host, genesis.logId)).at(-1)!
      // Late: authored first, it counts, and g2 is past the account's limit
      d2.setOnline(true)
      await d2.sync()
      const before = refoldedFacts()
      await replica.sync()
      const refoldedNow = refoldedFacts() - before
      expect(refoldedNow).toBeGreaterThan(0)
      // From the engine kept at 64 facts, not from the start
      expect(refoldedNow).toBeLessThan(64)
      const ids = [...await factsOf(host, genesis.logId)]
      expect(ids).toContain(early.id)
      const incremental = await foldOf(replica, ids)
      expect(incremental.book.slice(-2)).toEqual(['g0', 'g1'])
      expect(incremental.past).toEqual([g2])
      const refolded = await openWatcher(await refoldedCopy(disk))
      expect(await foldOf(refolded, ids)).toEqual(incremental)
      await refolded.close()
      await replica.close()
      const restoredBefore = counter('fold-snapshot.restored')
      const restored = await openWatcher(disk)
      expect(counter('fold-snapshot.restored')).toBeGreaterThan(restoredBefore)
      expect(await foldOf(restored, ids)).toEqual(incremental)
      await Promise.all([restored.close(), d1.close(), d2.close(), owned.close()])
    }, 120_000)

    it('a device booted from a checkpoint keeps counting the window it cut through after reopening from its kept fold: the link-delivered third write stays refused', async () => {
      const { clock, host, owned, genesis, now } = await limitedPage('service')
      for (let i = 0; i < 34; i++) { clock.t += 10; await owned.write('book', 'sign', `m${i}`) }
      const visitor = createLogIdentity()
      const guest = await LogApplicationSession.open({ genesis, identity: visitor, host, store: new MemoryBytesStore(), now, syncIntervalMs: 0 })
      await guest.sync()
      guest.writeAsGuest({ accountId: 'acct:visitor', attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: visitor.publicKeyHex, accountId: 'acct:visitor', issuedAtMs: clock.t }) })
      for (const text of ['a', 'b']) { clock.t += 10; await guest.write('book', 'sign', text) }
      await guest.sync()
      await owned.sync()
      await host.vote()
      clock.t += 1_500
      await host.vote()
      await owned.sync()
      await owned.publishCheckpoint('app')
      // Booted from the checkpoint, more facts after it (so its fold is kept across reopen)
      const disk = new MemoryBytesStore()
      const openReader = async (store: MemoryBytesStore) => {
        const app = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store, now, syncIntervalMs: 0 })
        await app.caughtUp()
        return app
      }
      const reader = await openReader(disk)
      expect(reader.session.checkpointBaseOf('app')).toBeDefined()
      for (let i = 0; i < 34; i++) { clock.t += 10; await owned.write('book', 'sign', `n${i}`) }
      await owned.sync()
      await reader.sync()
      expect(Math.floor(clock.t / WINDOW)).toBe(Math.floor(reader.session.checkpointBaseOf('app')!.throughMs / WINDOW))
      await reader.close()
      const restoredBefore = counter('fold-snapshot.restored')
      const reopened = await openReader(disk)
      expect(counter('fold-snapshot.restored')).toBeGreaterThan(restoredBefore)
      const attestation = host.issueJoinAttestation(genesis.logId, { deviceHex: visitor.publicKeyHex, accountId: 'acct:visitor', issuedAtMs: clock.t })
      const third = written(visitor, { logId: genesis.logId, domain: 'app', at: (clock.t += 10), commands: [{ topic: 'book', command: 'sign', input: 'c' }], notes: [credentialNote('acct:visitor', attestation)] })
      await give(reopened.session, 'app', [third])
      expect(refused(reopened, third.said.id)).toBe(past(clock.t))
      const ids = [...await factsOf(host, genesis.logId), third.said.id]
      const incremental = await foldOf(reopened, ids)
      expect(incremental.book).not.toContain('c')
      expect(incremental.past).toEqual([third.said.id])
      // The same refusal from the start of the checkpoint (no kept fold)
      await reopened.close()
      const refolded = await openReader(await refoldedCopy(disk))
      await give(refolded.session, 'app', [third])
      expect(await foldOf(refolded, ids)).toEqual(incremental)
      await Promise.all([refolded.close(), guest.close(), owned.close()])
    }, 120_000)
  })

  it('two devices of one guest account writing at once: the account\'s first two entries in authored order count, on every replica', async () => {
    const { clock, host, owned, open } = await limitedPage('service')
    const d1 = await open(createLogIdentity(), 'acct:visitor')
    const d2 = await open(createLogIdentity(), 'acct:visitor')
    d1.setOnline(false)
    d2.setOnline(false)
    // The second device writes first (earlier author times) but reaches the service last
    for (const t of ['d2-1', 'd2-2', 'd2-3']) { clock.t += 10; await d2.write('book', 'sign', t) }
    for (const t of ['d1-1', 'd1-2', 'd1-3']) { clock.t += 10; await d1.write('book', 'sign', t) }
    d1.setOnline(true)
    await d1.sync()
    d2.setOnline(true)
    await d2.sync()
    await Promise.all([d1.sync(), owned.sync()])
    // Authored order decides: d2's first two, wherever they were folded
    expect(await texts(owned)).toEqual(['d2-1', 'd2-2'])
    // The last one is past the limit, so its device gives it to nobody
    const written = clock.t - 10
    await host.vote()
    clock.t += 1_500
    await host.vote()
    // All six are decided, so the cut passes them, and every device ends with the same book
    const fresh = await open(createLogIdentity())
    for (const app of [owned, d1, d2, fresh]) {
      await app.sync()
      expect(app.session.finality('app').finalThroughMs).toBeGreaterThanOrEqual(written)
      expect(await finalTexts(app)).toEqual(['d2-1', 'd2-2'])
    }
    await Promise.all([d1.close(), d2.close(), owned.close(), fresh.close()])
  }, 120_000)
})

const SIGNED_BOOK = `export default {
  reduce(state, tx) { return tx.payload === 'no' ? { ok: false, reason: 'not that' } : { ok: true, state: [...(Array.isArray(state) ? state : []), String(tx.payload)] } },
  query(state) { return state }
}`

it('each domain counts its own guests, and one that is behind holds back no other', async () => {
  const clock = { t: 1_000_000 }, now = () => clock.t
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
  const [owner, notary] = [createLogIdentity(), createLogIdentity()], policy = { quietMs: 1_000, intervalMs: 0 } as const
  const genesis = await createLog(host, {
    finality: { signers: { roles: ['owner'] }, ...policy }, creator: owner, grants: [],
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['book'] }, { domain: 'side', topics: ['note'], finality: notaryPolicy(notary.publicKeyHex, policy) }],
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, now, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(SIGNED_BOOK), [], 'public')}`
  for (const [domain, topic] of [['app', 'book'], ['side', 'note']] as const) expect((await setup.bindTopic({ domain, topic, module, initialState: [] })).ok).toBe(true)
  const open = async (identity: ReturnType<typeof createLogIdentity>) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), now, syncIntervalMs: 0 })
    await app.sync()
    return app
  }
  const owned = await open(owner)
  clock.t += 10
  await openGuests(owned, 'anyone', ['book', 'note'])
  await owned.setGuestLimits({ perKey: 1, windowMs: 10_000 }, 'side')
  await owned.setGuestLimits({ perKey: 2, windowMs: 10_000 }, 'app')
  clock.t = Math.ceil((clock.t + 1) / 10_000) * 10_000 + 100
  const guest = await open(createLogIdentity())
  expect([guest.guestAllowance('app')!.left, guest.guestAllowance('side')!.left]).toEqual([2, 1])
  for (const text of ['a', 'b']) for (const topic of ['book', 'note']) { clock.t += 10; await guest.write(topic, 'sign', text) }
  await guest.sync()
  await owned.sync()
  expect([await owned.query('book', null), await owned.query('note', null)]).toEqual([['a', 'b'], ['a']])
  // Only `app` is closed: whoever closes `side` hasn't shown up. The last one, on `side`, is past the limit and with its author alone
  const written = clock.t - 10
  for (let i = 0; i < 2; i++) { clock.t += 1_500; await owned.session.publishVotes(); await owned.sync() }
  expect(owned.session.finality('app').finalThroughMs).toBeGreaterThanOrEqual(written)
  expect(owned.session.finality('side').finalThroughMs ?? 0).toBeLessThan(written)
  await Promise.all([guest.close(), owned.close(), setup.close()])
}, 60_000)

describe('a guest admitted while its write is on its way', () => {
  /** A signed-in guest's write, held on its device (not yet at the service), then the owner admits the guest. */
  async function admittedInFlight(topic: 'book' | 'admin') {
    const { host, owner, owned, genesis } = await guestbookPage()
    await openGuests(owned, 'signed-in', ['book'])
    const visitor = createLogIdentity()
    const guest = await LogApplicationSession.open({ genesis, identity: visitor, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await guest.sync()
    guest.writeAsGuest({ accountId: 'acct:bob', attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: visitor.publicKeyHex, accountId: 'acct:bob', issuedAtMs: Date.now() }) })
    const op = await guest.write(topic, 'sign', { fork: 1 })
    const inFlight = (await op.inspect()).opId
    expect((await host.pullAfter(genesis.logId, 'app', '')).entries).toHaveLength(0)
    await owned.admitMember({ principalHex: visitor.id, role: 'writer' })
    await owned.sync()
    // The guest learns of its admission and pushes the write after it, then everyone catches up
    await guest.sync()
    await owned.sync()
    await guest.sync()
    return { host, owner, owned, genesis, guest, visitor, op, inFlight }
  }

  it('the write lands as the guest\'s, on the service and every replica, and stays in its author\'s history: it is judged by the authority at its own time', async () => {
    const { host, owner, owned, genesis, guest, visitor, op, inFlight } = await admittedInFlight('book')
    expect(guest.session.refusalOf(inFlight)).toBeUndefined()
    expect((await op.materialized()).outcome).toBe('accepted')
    expect(await book(guest)).toEqual({ n: 1, last: 'acct:bob' })
    expect(await book(owned)).toEqual({ n: 1, last: 'acct:bob' })
    expect((await host.pullAfter(genesis.logId, 'app', '')).entries.map(e => e.id)).toContain(inFlight)
    for (const app of [guest, owned]) expect((await app.history({ topics: ['book'] })).commands.map(c => c.factId)).toContain(inFlight)
    // Its next write is a member's, under the role it was admitted with
    await guest.write('book', 'sign', { fork: 2 })
    await guest.sync()
    await owned.sync()
    expect(await book(owned)).toEqual({ n: 2, last: 'member' })
    // A service restored from the log after the admission takes a guest write dated before it too
    const restored = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    await restoreLog({ service: restored, history: sourceOf(genesis, await historyOf(host, genesis)), signer: owner })
    const before = (await op.inspect()).authorTimestampMs
    const attestation = host.issueJoinAttestation(genesis.logId, { deviceHex: visitor.publicKeyHex, accountId: 'acct:bob', issuedAtMs: Date.now() })
    const late = written(visitor, { logId: genesis.logId, domain: 'app', at: Number(before) + 1, commands: [{ topic: 'book', command: 'sign', input: { fork: 3 } }], notes: [credentialNote('acct:bob', attestation)] })
    expect(await handIn(restored, genesis.logId, { domain: 'app', ...late }), 'a guest write dated before the admission, at a restored service').toMatchObject({ ok: true })
    await Promise.all([guest.close(), owned.close()])
  }, 120_000)

  it('a write the guest had no standing for at its time stays refused after the admission, and says so: never silently gone', async () => {
    const { owned, guest, op, inFlight } = await admittedInFlight('admin')
    expect(guest.session.refusalOf(inFlight)).toMatchObject({ code: 'UNAUTHORIZED' })
    expect(await op.materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'UNAUTHORIZED' })
    expect((await op.inspect()).status).toBe('refused')
    expect((await owned.query<{ n: number }>('admin', null)).n).toBe(0)
    await Promise.all([guest.close(), owned.close()])
  }, 120_000)
})
