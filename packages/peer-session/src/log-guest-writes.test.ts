import { MemoryBytesStore, ContentAddressedStore, parseCasRef } from '@chronolog/records'
import { perfCounters } from '@chronolog/canonical'
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { computeFactId, signFact } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { stateRootOf } from './domain-tree.js'
import { LogApplicationSession, type LogMaterialized, type LogOperation } from './log-application.js'
import { LogService, LogSession, createLog, createLogIdentity, restoreLog, type DomainLogGenesis, type StoredLogEntry } from './log-session.js'
import { ANYONE, SIGNED_IN } from '@chronolog/authority'
import { accountBanSubject, createAuthorityFact, credentialPart, domainFactKey, guestNamePart, guestStanding, type GuestLimits } from './datalog-authority.js'
import { notaryPolicy } from './log-anchors.js'
import { guestQuotaExcluded, type GuestQuotaItem } from './log-guest-quota.js'
import { DEFAULT_GUEST_LIMITS, parseGuestLimits } from './datalog-authority.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { certifyDomain, finalityExclusionCommitment, putDecidedSet, putFinalityCertificate, readDecidedSet, readFinalityCertificate, verifyFinalityCertificate } from './finality-certificate.js'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/** The service anchors alone with a short window, so writes become final within a test. */
const quickFinality = (service: { info(): { readonly anchorKeyHex: string } }) => notaryPolicy(service.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 })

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
 * then joins it), and the service's intake limits.
 */
async function openGuests(app: LogApplicationSession, who: 'signed-in' | 'anyone', topics: readonly string[] | null, limits?: GuestLimits): Promise<void> {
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
  const out = new Map<string,{entries: StoredLogEntry[]}>()
  for (const domain of ['authority', ...genesis.domains.map(d => d.domain)]) {
    const entries: StoredLogEntry[] = []
    let cursor = '', anchorsAfter = ''
    for (;;) {
      const page = await service.pullAfter(genesis.logId, domain, cursor, { anchorsAfter })
      entries.push(...page.entries)
      if (!page.more) break
      cursor = page.next
      anchorsAfter = page.nextAnchors
    }
    out.set(domain,{entries})
  }
  return out
}
const sourceOf = (genesis: DomainLogGenesis, history: Awaited<ReturnType<typeof historyOf>>) => ({genesis, entries:[...history.values()].flatMap(r => r.entries)})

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
    const forged = signFact({ v: 1, author: stranger.publicKey, authorTime: Date.now(), target: { kind: 'log', logId: genesis.logId }, label: 'public',
      parts: [{ kind: 'command', topic: 'book', command: 'sign', input: 3 }, guestNamePart('Mallory')], nonce: new Uint8Array(12) }, stranger.signingSeed)
    expect(guestStanding(authorityGenesisOf(genesis), owned.session.authority!.latest().registers, forged, 'book', Date.now())).toEqual({ account: null })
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
    expect(owned.members().some(m => m.principalHex === visitor.publicKeyHex)).toBe(false)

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
    const command = { kind: 'command' as const, topic: 'book', command: 'sign', input: {} }
    const now = Date.now()
    const att = host.issueJoinAttestation(genesis.logId, { deviceHex: visitor.publicKeyHex, accountId: 'acct:v', issuedAtMs: now })
    const factWith = (parts: Parameters<typeof signFact>[0]['parts'], who = visitor) =>
      signFact({ v: 1, author: who.publicKey, authorTime: now, target: { kind: 'log', logId: genesis.logId }, label: 'public', parts }, who.signingSeed)
    expect(guestStanding(authority, regs, factWith([command, credentialPart('acct:v', att)]), 'book', now)).toEqual({ account: 'acct:v' })
    // Another device's credential, another account, an issuer the log does not trust, an expired one
    const other = createLogIdentity()
    expect(guestStanding(authority, regs, factWith([command, credentialPart('acct:v', att)], other), 'book', now)).toBeUndefined()
    expect(guestStanding(authority, regs, factWith([command, credentialPart('acct:w', att)]), 'book', now)).toBeUndefined()
    expect(guestStanding({ ...authority, trustedIssuers: [other.publicKeyHex] }, regs, factWith([command, credentialPart('acct:v', att)]), 'book', now)).toBeUndefined()
    expect(guestStanding(authority, regs, factWith([command, credentialPart('acct:v', att)]), 'book', att.expiresAtMs + 1)).toBeUndefined()
    // A credential is evidence: the fact's intent is the same with or without it
    expect(computeFactId(factWith([command]))).not.toBe(computeFactId(factWith([command, credentialPart('acct:v', att)])))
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
    await owned.ban(accountBanSubject('acct:spam'))
    await Promise.all([g1.sync(), g2.sync()])
    await g2.write('book', 'sign', { spam: 2 })
    await g2.sync()
    await owned.sync()
    expect((await book(owned)).n).toBe(1)
    await expect(owned.ban(owned.session.identity.publicKeyHex)).rejects.toThrow(/creator is never banned/u)

    // Withdrawn: it never happened. The owner's device, which holds the history, folds again
    // without it; its next sync publishes a checkpoint without it, which a new reader starts from
    const settled = (await owned.history()).commands.find(c => c.authorHex === k1.publicKeyHex)!
    expect(settled.parts.map(p => p.topic)).toEqual(['book'])
    expect(settled.credentialAccount).toBe('acct:spam')
    const body = (await owned.session.peerFacts('app', [settled.factId])).facts[0]!
    expect(await owned.withdrawBy('account:acct:spam')).toEqual([settled.factId])
    expect((await owned.history()).commands.some(c => c.factId === settled.factId)).toBe(false)
    expect(await owned.withdrawBy('account:acct:spam')).toEqual([])
    expect(owned.session.authority!.latest().registers.withdrawn.has(domainFactKey('app', settled.factId))).toBe(true)
    expect((await book(owned)).n).toBe(0)
    await owned.sync()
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
    const entry = pulled.entries.find(e => e.factId === settled.factId)!
    expect(entry.publicFact).toBeUndefined()
    expect(entry.encryptedEnvelope).toBeUndefined()
    expect((await owned.session.peerFacts('app', [settled.factId])).facts).toEqual([])
    const again = await host.submitEntry(genesis.logId, { domain: 'app', publicFact: body })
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
      const entries = withBody ? app.entries.map(e => (e.factId === settled.factId ? { ...e, publicFact: body } : e)) : app.entries
      await restoreLog({ service: restored, history: sourceOf(genesis, new Map([...history, ['app', { ...app, entries }]])), signer: owner })
      const back = (await restored.pullAfter(genesis.logId, 'app', '')).entries.find(e => e.factId === settled.factId)!
      expect(back).toMatchObject({ factId: entry.factId, authorTime: entry.authorTime })
      expect(back.publicFact).toBeUndefined()
    }
    const other = history.get('app')!.entries.find(e => e.factId !== settled.factId && e.publicFact !== undefined)
    expect(other).toBeDefined()
    const forged: StoredLogEntry[] = history.get('app')!.entries.map(e => { if (e !== other) return e; const { publicFact: _dropped, ...rest } = e; return rest })
    await expect(restoreLog({ service: new LogService({ identity: sequencer, store: new MemoryBytesStore() }), history: sourceOf(genesis, new Map([...history, ['app', { ...history.get('app')!, entries: forged }]])), signer: owner }))
      .rejects.toThrow(/RESTORE_ENTRY_INVALID/u)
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
    await owned.ban(accountBanSubject('acct:cas-guest'))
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
    const cred = credentialPart('acct:attest-guest', att)
    const cmd = { kind: 'command' as const, topic: 'book', command: 'sign', input: { ok: true } }
    const execClaim = { kind: 'assertion' as const, relation: 'claim', tuple: ['execution', 'a'.repeat(64), `cas:sha256-${outHash}`, null, 'wasi-proc-v3', null, null] }
    const ckptClaim = { kind: 'assertion' as const, relation: 'claim', tuple: ['checkpoint', 'a'.repeat(64), `cas:sha256-${outHash}`, 1, null, null, null] }
    const mk = (parts: Parameters<typeof signFact>[0]['parts']) =>
      signFact({ v: 1, author: visitor.publicKey, authorTime: now, target: { kind: 'log', logId: genesis.logId }, label: 'public', parts, nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)) }, visitor.signingSeed)

    // Guests write but do not decide: the guest role has no decide
    const refusedDefault = await host.submitEntry(genesis.logId, { domain: 'app', publicFact: mk([cmd, cred, execClaim]) })
    expect(refusedDefault).toMatchObject({ ok: false, code: 'UNAUTHORIZED' })

    // Once signed-in accounts decide (the writer role on the page, which has decide), same-fact
    // execution claims alongside an authorized guest command are accepted
    await owned.grant({ subject: SIGNED_IN, role: 'writer' })
    const okRes = await host.submitEntry(genesis.logId, { domain: 'app', publicFact: mk([cmd, cred, execClaim]) })
    expect(okRes.ok, JSON.stringify(okRes)).toBe(true)

    // Checkpoint claim from a guest is refused
    const badCkpt = await host.submitEntry(genesis.logId, { domain: 'app', publicFact: mk([cmd, cred, ckptClaim]) })
    expect(badCkpt.ok).toBe(false)

    // Standalone execution claim without any command part is refused
    const badAlone = await host.submitEntry(genesis.logId, { domain: 'app', publicFact: mk([cred, execClaim]) })
    expect(badAlone.ok).toBe(false)

    await owned.close()
  }, 60_000)

  it('a guest\'s content uploads count against the log\'s guest limits; a member\'s do not', async () => {
    const { host, owned, genesis } = await guestbookPage()
    await openGuests(owned, 'anyone', ['book'], { perKey: 2, windowMs: 86_400_000 })
    const guest = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await guest.sync()
    const put = async (app: LogApplicationSession, text: string) =>
      app.session.publishContent([await app.cas.put(new TextEncoder().encode(text), [], 'public')])
    expect(await put(guest, 'guest upload 1')).toBe(1)
    expect(await put(guest, 'guest upload 2')).toBe(1)
    // The third upload in the window passes the guest's per-key limit: refused, nothing stored
    await expect(put(guest, 'guest upload 3')).rejects.toThrow(/CONTENT_RATE_LIMITED:INGRESS_RATE_LIMITED/u)
    // A member uploads without a guest limit
    for (let i = 0; i < 4; i++) expect(await put(owned, `member upload ${i}`)).toBe(1)
    await Promise.all([guest.close(), owned.close()])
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
    expect(await put(newcomer, 'new 1')).toBe(1)
    await expect(put(newcomer, 'new 2')).rejects.toThrow(/CONTENT_RATE_LIMITED:INGRESS_RATE_LIMITED/u)
    // The nearest allowed: no newcomer limit, so a fresh key uploads up to perKey
    await owned.setGuestLimits({ perKey: 3, perNewKey: 1, windowMs: 86_400_000 })
    const other = await guestOf()
    for (const text of ['a', 'b', 'c']) expect(await put(other, `other ${text}`)).toBe(1)
    await expect(put(other, 'other d')).rejects.toThrow(/CONTENT_RATE_LIMITED:INGRESS_RATE_LIMITED/u)
    await Promise.all([newcomer.close(), other.close(), owned.close()])
  }, 60_000)

  it('a guest\'s facts count against its content uploads, per key; uploads never count against facts, which every replica counts alone', async () => {
    const { host, owned, genesis } = await guestbookPage()
    await openGuests(owned, 'anyone', ['book'], { perKey: 2, windowMs: 86_400_000 })
    const open = async () => {
      const app = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      await app.sync()
      return app
    }
    const put = async (app: LogApplicationSession, text: string) =>
      app.session.publishContent([await app.cas.put(new TextEncoder().encode(text), [], 'public')])
    const fact = (app: LogApplicationSession) => host.submitEntry(genesis.logId, { domain: 'app', publicFact: signFact({ v: 1, author: app.session.identity.publicKey, authorTime: Date.now(),
      target: { kind: 'log', logId: genesis.logId }, label: 'public', parts: [{ kind: 'command', topic: 'book', command: 'sign', input: {} }],
      nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)) }, app.session.identity.signingSeed) })

    // Facts first: two facts use the key's budget, and its upload is refused before anything is stored
    const first = await open()
    expect((await fact(first)).ok).toBe(true)
    expect((await fact(first)).ok).toBe(true)
    const hash = await first.cas.put(new TextEncoder().encode('after two facts'), [], 'public')
    await expect(first.session.publishContent([hash])).rejects.toThrow(/CONTENT_RATE_LIMITED:INGRESS_RATE_LIMITED/u)
    expect(await host.cas.get(hash, 'public')).toBeNull()
    expect(await host.holdsContent(genesis.logId, [hash])).toEqual({ held: [] })

    // Content first: two uploads use another key's upload budget, and leave its facts theirs (an
    // upload is no part of the log, so no replica could count it against a fact)
    const second = await open()
    expect(await put(second, 'upload 1')).toBe(1)
    expect(await put(second, 'upload 2')).toBe(1)
    expect((await fact(second)).ok).toBe(true)
    expect((await fact(second)).ok).toBe(true)
    // Past the key's facts in the window: refused as `quota`, as every replica would
    expect(await fact(second)).toMatchObject({ ok: false, code: 'quota' })
    await expect(put(second, 'upload 3')).rejects.toThrow(/CONTENT_RATE_LIMITED:INGRESS_RATE_LIMITED/u)
    await Promise.all([first.close(), second.close(), owned.close()])
  }, 60_000)

  it('a guest\'s facts count against its content uploads per account over its keys, and for all guests together', async () => {
    const { host, owned, genesis } = await guestbookPage()
    const open = async (accountId: string | null) => {
      const identity = createLogIdentity()
      const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      await app.sync()
      const attestation = accountId === null ? null : host.issueJoinAttestation(genesis.logId, { deviceHex: identity.publicKeyHex, accountId, issuedAtMs: Date.now() })
      if (accountId !== null) app.writeAsGuest({ accountId, attestation: attestation! })
      const fact = () => host.submitEntry(genesis.logId, { domain: 'app', publicFact: signFact({ v: 1, author: identity.publicKey, authorTime: Date.now(),
        target: { kind: 'log', logId: genesis.logId }, label: 'public',
        parts: [{ kind: 'command', topic: 'book', command: 'sign', input: {} }, ...(attestation === null ? [] : [credentialPart(accountId!, attestation)])],
        nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)) }, identity.signingSeed) })
      const put = async (text: string) => app.session.publishContent([await app.cas.put(new TextEncoder().encode(text), [], 'public')])
      return { app, fact, put }
    }

    // Per account: two keys of one account share its budget of 2, whatever they send
    await openGuests(owned, 'signed-in', ['book'], { perKey: 5, perAccount: 2, perLog: 100, windowMs: 86_400_000 })
    const k1 = await open('acct:shared')
    const k2 = await open('acct:shared')
    const other = await open('acct:other')
    expect((await k1.fact()).ok).toBe(true)
    expect(await k2.put('account upload 1')).toBe(1)
    expect((await k2.fact()).ok).toBe(true)
    expect(await k1.fact()).toMatchObject({ ok: false, code: 'quota' })
    await expect(k1.put('account upload 2')).rejects.toThrow(/CONTENT_RATE_LIMITED:INGRESS_RATE_LIMITED/u)
    expect(await other.put('other account upload')).toBe(1)
    expect((await other.fact()).ok).toBe(true)

    // All guests: a log budget of 6 this window, with 3 facts and 2 uploads above; anyone's upload
    // takes the last upload, and facts still count only facts
    await openGuests(owned, 'anyone', ['book'], { perKey: 5, perAccount: 5, perLog: 6, windowMs: 86_400_000 })
    await Promise.all([k1.app.sync(), k2.app.sync(), other.app.sync()])
    const anon = await open(null)
    expect(await anon.put('log upload')).toBe(1)
    await expect(other.put('past the log budget')).rejects.toThrow(/CONTENT_RATE_LIMITED:INGRESS_RATE_LIMITED/u)
    for (let i = 0; i < 3; i++) expect((await anon.fact()).ok).toBe(true)
    expect(await anon.fact()).toMatchObject({ ok: false, code: 'quota' })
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
  const unjoinedFact = (genesis: DomainLogGenesis, parts: Parameters<typeof signFact>[0]['parts']) => {
    const key = createLogIdentity()
    return signFact({ v: 1, author: key.publicKey, authorTime: Date.now(), target: { kind: 'log', logId: genesis.logId }, label: 'public', parts,
      nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)) }, key.signingSeed)
  }
  const sign = { kind: 'command' as const, topic: 'book', command: 'sign', input: {} }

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
    const member = owned.members().find(m => m.principalHex === visitor.publicKeyHex)
    expect(member?.capabilities).toContain('write')
    expect(member?.capabilities).not.toContain('decide')

    // Service ingress judges a fresh key the same way, from the grants: its command is taken (as a
    // member's, past the guest budget), and the role's limits hold: no decide, so no execution claim
    expect((await host.submitEntry(genesis.logId, { domain: 'app', publicFact: unjoinedFact(genesis, [sign]) })).ok).toBe(true)
    const claim = { kind: 'assertion' as const, relation: 'claim', tuple: ['execution', 'a'.repeat(64), 'cas:sha256-' + 'b'.repeat(64), null, 'wasi-proc-v3', null, null] }
    expect(await host.submitEntry(genesis.logId, { domain: 'app', publicFact: unjoinedFact(genesis, [sign, claim]) })).toMatchObject({ ok: false, code: 'UNAUTHORIZED' })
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
    // The guest budget holds: the key's second write in the window is refused at ingress (`quota`)
    expect(visitor.joining).toBeUndefined()
    const fact = signFact({ v: 1, author: visitor.session.identity.publicKey, authorTime: Date.now(), target: { kind: 'log', logId: genesis.logId }, label: 'public',
      parts: [sign], nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)) }, visitor.session.identity.signingSeed)
    expect(await host.submitEntry(genesis.logId, { domain: 'app', publicFact: fact })).toMatchObject({ ok: false, code: 'quota' })
    // It stays a guest: no join, not a member
    await visitor.sync()
    expect(visitor.isMember()).toBe(false)
    expect(owned.members().some(m => m.principalHex === visitor.publicKeyHex)).toBe(false)
    await Promise.all([visitor.close(), owned.close()])
  }, 120_000)
})

/**
 * Guest limits are decided from the facts (log-guest-quota.ts): every replica and the service count
 * a guest's facts in windows of their author time, in authored order, so a fact past a limit is
 * refused as `quota` wherever it arrives from, and its author writes it again in a later window.
 */
describe('guest limits in the fold', () => {
  const WINDOW = 10_000
  async function limitedPage(finality: 'owners' | 'service', limits: GuestLimits = { perKey: 2, perAccount: 2, perLog: 100, windowMs: WINDOW }) {
    const clock = { t: 1_000_000 }
    const now = () => clock.t
    const sequencer = createLogIdentity()
    const store = new MemoryBytesStore()
    const host = new LogService({ identity: sequencer, store, now, autoAnchor: false })
    const owner = createLogIdentity()
    const genesis = await createLog(host, {
      finality: finality === 'owners' ? { signers: { roles: ['owner'] }, slackMs: 1_000, intervalMs: 0 } : notaryPolicy(host.info().anchorKeyHex, { slackMs: 1_000, intervalMs: 0 }),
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
  const finalTexts = async (app: LogApplicationSession) => {
    const answer = await app.session.queryFinal('app', 'book', null)
    return answer.kind === 'final' ? (answer.value as string[]).slice() : answer
  }

  it('a key new to the log writes at the newcomer rate (perNewKey) until it has written for newKeyMs; an established key keeps perKey: the service and an owner\'s replica agree', async () => {
    const { clock, host, owned, genesis } = await limitedPage('owners', { perKey: 3, perAccount: 100, perLog: 100, windowMs: WINDOW, perNewKey: 1, newKeyMs: WINDOW })
    const signed = (who: ReturnType<typeof createLogIdentity>, account: string, text: string) => signFact({ v: 1, author: who.publicKey, authorTime: clock.t, target: { kind: 'log', logId: genesis.logId }, label: 'public',
      parts: [{ kind: 'command', topic: 'book', command: 'sign', input: text }, credentialPart(account, host.issueJoinAttestation(genesis.logId, { deviceHex: who.publicKeyHex, accountId: account, issuedAtMs: clock.t - 5 }))],
      nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)) }, who.signingSeed)
    const submit = (fact: ReturnType<typeof signFact>) => host.submitEntry(genesis.logId, { domain: 'app', publicFact: fact })
    const veteran = createLogIdentity(), newcomer = createLogIdentity()
    // The veteran's first write: new then, so one in its window
    clock.t += 10
    expect(await submit(signed(veteran, 'acct:vet', 'v0'))).toMatchObject({ ok: true })
    clock.t += 10
    const vetSecond = signed(veteran, 'acct:vet', 'v1')
    expect(await submit(vetSecond)).toMatchObject({ ok: false, code: 'quota' })
    // An owner's replica, handed it over a link in time, refuses it as quota too
    await owned.sync()
    await owned.session.ingestPeerFacts('app', [vetSecond])
    expect(owned.session.refusalOf(computeFactId(vetSecond))).toMatchObject({ code: 'quota' })
    // A window later it has written for newKeyMs: three in the window. The newcomer, in the same window, one
    clock.t += WINDOW
    const accepted: ReturnType<typeof signFact>[] = []
    for (const text of ['v2', 'v3', 'v4']) { clock.t += 10; const f = signed(veteran, 'acct:vet', text); expect(await submit(f)).toMatchObject({ ok: true }); accepted.push(f) }
    clock.t += 10
    const vetFourth = signed(veteran, 'acct:vet', 'v5')
    expect(await submit(vetFourth)).toMatchObject({ ok: false, code: 'quota' })
    clock.t += 10
    expect(await submit(signed(newcomer, 'acct:new', 'n0'))).toMatchObject({ ok: true })
    clock.t += 10
    const newSecond = signed(newcomer, 'acct:new', 'n1')
    expect(await submit(newSecond)).toMatchObject({ ok: false, code: 'quota' })
    // And so are these, and the rest fold
    await owned.sync()
    await owned.session.ingestPeerFacts('app', [vetFourth, newSecond])
    for (const f of [vetFourth, newSecond]) expect(owned.session.refusalOf(computeFactId(f))).toMatchObject({ code: 'quota' })
    expect(await texts(owned)).toEqual(['v0', 'v2', 'v3', 'v4', 'n0'])
    await owned.close()
  }, 60_000)

  it('a guest\'s write the service refused, handed to an owner over a peer link, is refused there too: every replica folds and finalizes [a, b]', async () => {
    const { clock, host, owned, genesis, open } = await limitedPage('owners')
    const visitor = createLogIdentity()
    const guest = await open(visitor, 'acct:visitor')
    for (const text of ['a', 'b']) { clock.t += 10; await guest.write('book', 'sign', text) }
    await guest.sync()
    // The third, signed as the guest's device would, never reaches the service's log
    clock.t += 10
    const attestation = host.issueJoinAttestation(genesis.logId, { deviceHex: visitor.publicKeyHex, accountId: 'acct:visitor', issuedAtMs: clock.t - 5 })
    const third = signFact({ v: 1, author: visitor.publicKey, authorTime: clock.t, target: { kind: 'log', logId: genesis.logId }, label: 'public',
      parts: [{ kind: 'command', topic: 'book', command: 'sign', input: 'c' }, credentialPart('acct:visitor', attestation)],
      nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)) }, visitor.signingSeed)
    expect(await host.submitEntry(genesis.logId, { domain: 'app', publicFact: third })).toMatchObject({ ok: false, code: 'quota' })
    // Over a link: the owner's device holds it and refuses it as past the limit
    await owned.sync()
    await owned.session.ingestPeerFacts('app', [third])
    expect(await texts(owned)).toEqual(['a', 'b'])
    expect(owned.session.refusalOf(computeFactId(third))).toMatchObject({ code: 'quota' })
    // The owner signs the window closed: it never lists the refused fact, and the cut passes it
    clock.t += 1_500
    await owned.session.publishAnchors()
    await owned.sync()
    expect(await finalTexts(owned)).toEqual(['a', 'b'])
    // A fresh device of the owner, from the service alone, holds and finalizes the same
    const fresh = await open(createLogIdentity())
    await owned.admitMember({ principalHex: fresh.publicKeyHex, role: 'reader' })
    await fresh.sync()
    expect(await texts(fresh)).toEqual(['a', 'b'])
    expect(await finalTexts(fresh)).toEqual(['a', 'b'])
    // And the cut passed the refused fact on both: it holds nothing back
    for (const app of [owned, fresh]) expect(app.session.finality('app').finalThroughMs).toBeGreaterThanOrEqual(third.authorTime!)
    await Promise.all([guest.close(), owned.close(), fresh.close()])
  }, 60_000)

  it('a finality certificate counts the guest limits again from the held facts and commits only to what they exclude', async () => {
    const { clock, owned, genesis, open } = await limitedPage('owners')
    // An anonymous guest (no account, so no join): its key may write twice in the window
    await openGuests(owned, 'anyone', ['book'])
    const visitor = createLogIdentity()
    const guest = await open(visitor)
    const ab: string[] = []
    for (const text of ['a', 'b']) { clock.t += 10; ab.push((await guest.write('book', 'sign', text)).id) }
    await guest.sync()
    // The owner closes a window over both: final
    await owned.sync()
    clock.t += 10
    await owned.session.publishAnchors()
    clock.t += 1_500
    await owned.session.publishAnchors()
    await owned.sync()
    // The window's third write reaches the owner over a link: past the key's limit, refused as quota at once
    clock.t += 10
    const third = signFact({ v: 1, author: visitor.publicKey, authorTime: clock.t, target: { kind: 'log', logId: genesis.logId }, label: 'public',
      parts: [{ kind: 'command', topic: 'book', command: 'sign', input: 'c' }], nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)) }, visitor.signingSeed)
    await owned.session.ingestPeerFacts('app', [third])
    const s = owned.session, thirdId = computeFactId(third)
    expect(s.refusalOf(thirdId)).toMatchObject({ code: 'quota' })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const certify = () => certifyDomain(cas, {
      genesis, domain: 'app', authorityFacts: s.heldFacts(AUTHORITY_DOMAIN)!, facts: s.heldFacts('app')!,
      authorityStatements: s.anchorStatements(AUTHORITY_DOMAIN), statements: s.anchorStatements('app'),
    })
    // Past the cut the refusal is provisional: the certificate commits to none, and leaves the fact undecided
    const early = await certify()
    expect(early.certificate.quota).toMatchObject({ excluded: finalityExclusionCommitment([]), peers: [] })
    const verifyingEarly = verifyFinalityCertificate(early.certificate, cas)
    await expect(verifyingEarly).resolves.toHaveProperty('decided')
    const earlyVerdict = await verifyingEarly
    expect([...earlyVerdict.decided.accepted, ...earlyVerdict.decided.refused]).not.toContain(thirdId)
    // The owner closes a window over it without listing it (a signer lists no fact past the limits):
    // its verifier refuses it as late, so nothing is left past a limit, in the session and the certificate
    clock.t += 1_500
    await owned.session.publishAnchors()
    expect(s.refusalOf(thirdId)).toMatchObject({ code: 'late' })
    const { certificate, ref } = await certify()
    expect(certificate.quota).toMatchObject({ excluded: finalityExclusionCommitment([]) })
    expect(certificate.quota!.window).toBeGreaterThanOrEqual(third.authorTime!)
    expect(certificate.quota!.facts).toHaveLength(s.heldFacts('app')!.length)
    const verifying = verifyFinalityCertificate(await readFinalityCertificate(cas, ref), cas)
    await expect(verifying).resolves.toHaveProperty('decided')
    const verdict = await verifying
    expect(verdict.decided.refused).toContain(thirdId)
    for (const id of ab) expect(verdict.decided.accepted).toContain(id)
    // A producer cannot choose the set: naming the fact, dropping a held fact or omitting the counts refuses
    await expect(verifyFinalityCertificate({ ...certificate, quota: { ...certificate.quota!, excluded: finalityExclusionCommitment([thirdId]) } }, cas)).rejects.toThrow('FINALITY_CERTIFICATE_INVALID:quota-mismatch')
    await expect(verifyFinalityCertificate({ ...certificate, quota: { ...certificate.quota!, facts: certificate.quota!.facts.slice(1) } }, cas)).rejects.toThrow('FINALITY_CERTIFICATE_INVALID:quota-facts')
    await expect(verifyFinalityCertificate({ ...certificate, quota: null }, cas)).rejects.toThrow('FINALITY_CERTIFICATE_INVALID:quota')
    await Promise.all([guest.close(), owned.close()])
  }, 60_000)

  it('the third write in a window is refused as quota, shown provisionally, and lands in the next window as a new fact', async () => {
    const { clock, host, owned, open } = await limitedPage('service')
    const guest = await open(createLogIdentity(), 'acct:visitor')
    const ops = []
    for (const text of ['a', 'b', 'c']) { clock.t += 10; ops.push(await guest.write('book', 'sign', text)) }
    // Locally first: all three show, provisionally
    expect(await texts(guest)).toEqual(['a', 'b', 'c'])
    await guest.sync()
    // Refused, or written again and waiting for its window: the log does not have it yet
    expect(guest.status.pendingOperations).toBe(1)
    await guest.session.requeueQuotaWrites()
    expect(guest.status.pendingOperations).toBe(1)
    // The service refused the third for good; the session wrote it again at the next window's start
    const third = await ops[2]!.inspect()
    expect(third.revisions).toEqual([{ factId: ops[2]!.id, code: 'quota' }])
    expect(third.opId).not.toBe(ops[2]!.id)
    expect(Number(third.authorTimestampMs) % WINDOW).toBe(0)
    expect(third.materialized?.outcome).toBe('accepted')
    expect(await texts(guest)).toEqual(['a', 'b', 'c'])
    // Due: the service takes it in its window, and everyone folds it
    clock.t = Number(third.authorTimestampMs) + 10
    await guest.sync()
    await host.anchor()
    clock.t += 1_500
    await host.anchor()
    await guest.sync()
    await owned.sync()
    expect(await texts(owned)).toEqual(['a', 'b', 'c'])
    expect(await final(ops[2]!)).toMatchObject({ outcome: 'accepted' })
    expect(await finalTexts(owned)).toEqual(['a', 'b', 'c'])
    await Promise.all([guest.close(), owned.close()])
  }, 60_000)

  it('the service counts from the log it keeps, not from memory: reopened over its store, or restored from history, it still refuses the window\'s third write', async () => {
    const { clock, host, owner, owned, genesis, open, sequencer, store, now } = await limitedPage('service')
    const visitor = createLogIdentity()
    const guest = await open(visitor, 'acct:visitor')
    for (const text of ['a', 'b']) { clock.t += 10; await guest.write('book', 'sign', text) }
    await guest.sync()
    const attestation = host.issueJoinAttestation(genesis.logId, { deviceHex: visitor.publicKeyHex, accountId: 'acct:visitor', issuedAtMs: clock.t })
    const third = () => signFact({ v: 1, author: visitor.publicKey, authorTime: (clock.t += 10), target: { kind: 'log', logId: genesis.logId }, label: 'public',
      parts: [{ kind: 'command', topic: 'book', command: 'sign', input: 'c' }, credentialPart('acct:visitor', attestation)],
      nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)) }, visitor.signingSeed)
    const reopened = new LogService({ identity: sequencer, store, now, autoAnchor: false })
    expect(await reopened.submitEntry(genesis.logId, { domain: 'app', publicFact: third() })).toMatchObject({ ok: false, code: 'quota' })
    const restored = new LogService({ identity: sequencer, store: new MemoryBytesStore(), now, autoAnchor: false })
    await restoreLog({ service: restored, history: sourceOf(genesis, await historyOf(host, genesis)), signer: owner })
    expect(await restored.submitEntry(genesis.logId, { domain: 'app', publicFact: third() })).toMatchObject({ ok: false, code: 'quota' })
    // The next window takes it
    clock.t = (Math.floor(clock.t / WINDOW) + 1) * WINDOW
    expect((await restored.submitEntry(genesis.logId, { domain: 'app', publicFact: third() })).ok).toBe(true)
    await Promise.all([guest.close(), owned.close()])
  }, 60_000)

  it.each(['taken', 'refused'])('a write past the limits whose withdrawal is open waits for the signers: the withdrawal is %s', async outcome => {
    const { clock, owner, owned, genesis, open } = await limitedPage('owners')
    const guest = await open(createLogIdentity(), 'acct:visitor')
    const ops = []
    for (const text of ['a', 'b', 'c']) { clock.t += 10; ops.push(await guest.write('book', 'sign', text)) }
    const third = (await ops[2]!.inspect()).opId
    // The guest hears of the withdrawal before the signer does
    clock.t += 10
    const withdraw = createAuthorityFact({ logId: genesis.logId, author: owner, authorTimeMs: clock.t, assertions: [{ relation: 'withdraw', domain: 'app', factIds: [third] }] })
    await guest.session.ingestPeerFacts(AUTHORITY_DOMAIN, [withdraw])
    await guest.sync()
    expect(guest.session.refusalOf(third)).toMatchObject({ code: 'quota' })
    expect([await guest.session.requeueQuotaWrites(), guest.session.requeuePending(third), guest.session.rewritesDue]).toEqual([0, true, 1])
    if (outcome === 'taken') await owned.session.ingestPeerFacts(AUTHORITY_DOMAIN, [withdraw])
    for (let i = 0; i < 2; i++) { await owned.session.publishAnchors(); await owned.sync(); clock.t += 1_500 }
    await owned.session.publishAnchors()
    await owned.sync()
    await guest.sync()
    await guest.session.requeueQuotaWrites()
    expect(guest.session.authority!.latest().registers.withdrawn.has(domainFactKey('app', third))).toBe(outcome === 'taken')
    expect(guest.session.revisedWrite(third) !== undefined).toBe(outcome === 'refused')
    expect(guest.session.requeuePending(third)).toBe(false)
    expect(await texts(guest)).toEqual(outcome === 'refused' ? ['a', 'b', 'c'] : ['a', 'b'])
    await Promise.all([guest.close(), owned.close()])
  }, 60_000)

  it('a write the service refused as quota survives a restart before it is written again: the reopened device writes it in the next window, once, under the same operation and command', async () => {
    const { clock, host, owned, genesis, now } = await limitedPage('service')
    const visitor = createLogIdentity()
    // The device's store, as it stood when the refused write left the outbox (a crash right then)
    const disk = new CrashPointStore()
    const guest = await LogApplicationSession.open({ genesis, identity: visitor, host, store: disk, now, syncIntervalMs: 0 })
    await guest.sync()
    guest.writeAsGuest({ accountId: 'acct:visitor', attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: visitor.publicKeyHex, accountId: 'acct:visitor', issuedAtMs: clock.t }) })
    const ops = []
    for (const text of ['a', 'b', 'c']) { clock.t += 10; ops.push(await guest.write('book', 'sign', text)) }
    const third = await ops[2]!.inspect()
    disk.at = third.opId
    await guest.sync()
    expect(guest.session.refusalOf(third.opId)).toMatchObject({ code: 'quota' })
    const crashed = disk.crashed
    expect(crashed).not.toBeNull()
    guest.setOnline(false)
    await guest.close()

    // Reopened from that store, without signing in again: the refusal is read back and written again
    const back = await LogApplicationSession.open({ genesis, identity: visitor, host, store: crashed!, now, syncIntervalMs: 0 })
    await back.sync()
    await back.session.requeueQuotaWrites()
    const op = (await back.operations.get(third.operationId))!
    expect(op.id).toBe(third.opId)
    const revised = await op.inspect()
    expect(revised.revisions).toEqual([{ factId: third.opId, code: 'quota' }])
    expect(Number(revised.authorTimestampMs) % WINDOW).toBe(0)
    // The same command, by the id programs and events know the first fact's by (it named none of its own)
    expect(back.session.knownFact('app', revised.opId)!.commandId).toBe(third.operationId)
    expect(await texts(back)).toEqual(['a', 'b', 'c'])
    // Due: it lands once, everywhere
    clock.t = Number(revised.authorTimestampMs) + 10
    await back.sync()
    expect(await back.session.requeueQuotaWrites()).toBe(0)
    await host.anchor()
    clock.t += 1_500
    await host.anchor()
    await back.sync()
    await owned.sync()
    expect(await final(op)).toMatchObject({ outcome: 'accepted' })
    expect(await finalTexts(owned)).toEqual(['a', 'b', 'c'])
    // A second reopen writes nothing again
    await back.close()
    const again = await LogApplicationSession.open({ genesis, identity: visitor, host, store: crashed!, now, syncIntervalMs: 0 })
    await again.sync()
    expect(await again.session.requeueQuotaWrites()).toBe(0)
    await Promise.all([again.close(), owned.close()])
  }, 60_000)

  it('a checkpoint carries the guest facts counted in a window it cuts through: a device booted from it refuses the window\'s third write over a link', async () => {
    const { clock, host, owned, genesis, open } = await limitedPage('service')
    const visitor = createLogIdentity()
    const guest = await open(visitor, 'acct:visitor')
    for (const text of ['a', 'b']) { clock.t += 10; await guest.write('book', 'sign', text) }
    await guest.sync()
    await host.anchor()
    clock.t += 1_500
    await host.anchor()
    await owned.sync()
    expect(await finalTexts(owned)).toEqual(['a', 'b'])
    await owned.publishCheckpoint('app')
    const fresh = await open(createLogIdentity())
    const base = fresh.session.checkpointBaseOf('app')
    expect(base).toBeDefined()
    expect(base!.throughMs).toBeGreaterThan(clock.t - 1_500)
    // Still in the window of a and b, which lie behind the checkpoint
    expect(Math.floor(clock.t / WINDOW)).toBe(Math.floor(base!.throughMs / WINDOW))
    const attestation = host.issueJoinAttestation(genesis.logId, { deviceHex: visitor.publicKeyHex, accountId: 'acct:visitor', issuedAtMs: clock.t })
    const third = signFact({ v: 1, author: visitor.publicKey, authorTime: (clock.t += 10), target: { kind: 'log', logId: genesis.logId }, label: 'public',
      parts: [{ kind: 'command', topic: 'book', command: 'sign', input: 'c' }, credentialPart('acct:visitor', attestation)],
      nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)) }, visitor.signingSeed)
    await fresh.session.ingestPeerFacts('app', [third])
    expect(fresh.session.refusalOf(computeFactId(third))).toMatchObject({ code: 'quota' })
    expect(await texts(fresh)).toEqual(['a', 'b'])
    await Promise.all([guest.close(), owned.close(), fresh.close()])
  }, 60_000)

  it('a ban judges a fact at its own date: the service refuses a banned key\'s fact dated before the ban, a peer link may still deliver it, and a provisional sweep since a time withdraws it', async () => {
    const { clock, host, owned, genesis, open } = await limitedPage('owners', { perKey: 10, perAccount: 10, perLog: 100, windowMs: WINDOW })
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
    const early = signFact({ v: 1, author: visitor.publicKey, authorTime: banAt - 100, target: { kind: 'log', logId: genesis.logId }, label: 'public',
      parts: [{ kind: 'command', topic: 'book', command: 'sign', input: 'early' }, credentialPart('acct:visitor', attestation)],
      nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)) }, visitor.signingSeed)
    // The service judges by the ban it holds now: refused
    expect(await host.submitEntry(genesis.logId, { domain: 'app', publicFact: early })).toMatchObject({ ok: false })
    // A peer link delivers it: by its date it was before the ban, so it folds
    await owned.sync()
    await owned.session.ingestPeerFacts('app', [early])
    expect(await texts(owned)).toEqual(['old', 'early', 'a'])
    // Nothing is final yet: a sweep of final facts alone withdraws nothing (the nearest refusal)
    const sinceMs = banAt - 500
    expect(await owned.withdrawBy(visitor.publicKeyHex, { sinceMs })).toEqual([])
    // With provisional facts: those dated since sinceMs go, the older one stays
    const a = owned.session.provisionalCommands('app').find(c => c.parts[0]?.input === 'a')!.factId
    expect(await owned.withdrawBy(visitor.publicKeyHex, { sinceMs, provisional: true })).toEqual([computeFactId(early), a].sort())
    expect(await texts(owned)).toEqual(['old'])
    // Withdrawn for good: delivered again, it does not fold
    await owned.session.ingestPeerFacts('app', [early])
    expect(await texts(owned)).toEqual(['old'])
    await Promise.all([guest.close(), owned.close()])
  }, 60_000)

  it('a checkpoint carries the facts that say a key is no longer new, past their window: a device booted from it keeps an established key at perKey', async () => {
    const { clock, host, owned, genesis, open } = await limitedPage('service', { perKey: 3, perAccount: 100, perLog: 100, windowMs: WINDOW, perNewKey: 1, newKeyMs: WINDOW })
    const signed = (who: ReturnType<typeof createLogIdentity>, account: string, text: string) => signFact({ v: 1, author: who.publicKey, authorTime: (clock.t += 10), target: { kind: 'log', logId: genesis.logId }, label: 'public',
      parts: [{ kind: 'command', topic: 'book', command: 'sign', input: text }, credentialPart(account, host.issueJoinAttestation(genesis.logId, { deviceHex: who.publicKeyHex, accountId: account, issuedAtMs: clock.t - 5 }))],
      nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)) }, who.signingSeed)
    const submit = (fact: ReturnType<typeof signFact>) => host.submitEntry(genesis.logId, { domain: 'app', publicFact: fact })
    const veteran = createLogIdentity(), newcomer = createLogIdentity()
    const v0 = signed(veteran, 'acct:vet', 'v0')
    expect(await submit(v0)).toMatchObject({ ok: true })
    // A checkpoint in the next window, through the newcomer's first write: v0's window lies wholly behind it
    clock.t += WINDOW
    expect(await submit(signed(newcomer, 'acct:new', 'n0'))).toMatchObject({ ok: true })
    await host.anchor()
    clock.t += 1_500
    await host.anchor()
    await owned.sync()
    await owned.publishCheckpoint('app')
    const after: ReturnType<typeof signFact>[] = []
    for (const text of ['v1', 'v2', 'v3']) { const f = signed(veteran, 'acct:vet', text); expect(await submit(f)).toMatchObject({ ok: true }); after.push(f) }
    const n1 = signed(newcomer, 'acct:new', 'n1')
    expect(await submit(n1)).toMatchObject({ ok: false, code: 'quota' })
    const fresh = await open(createLogIdentity())
    const base = fresh.session.checkpointBaseOf('app')
    expect(base).toBeDefined()
    expect(Math.floor(base!.throughMs / WINDOW)).toBeGreaterThan(Math.floor(v0.authorTime! / WINDOW))
    expect(base!.throughMs).toBeLessThan(after[0]!.authorTime!)
    // The veteran's three count (v0, carried, says it is established); the newcomer's second does not
    expect(await texts(fresh)).toEqual(['v0', 'n0', 'v1', 'v2', 'v3'])
    for (const f of after) expect(fresh.session.refusalOf(computeFactId(f))).toBeUndefined()
    await fresh.session.ingestPeerFacts('app', [n1])
    expect(fresh.session.refusalOf(computeFactId(n1))).toMatchObject({ code: 'quota' })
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
    /**
     * What a fold leaves that a reader sees, and which facts this device holds as refused as `quota`
     * (by its fold, or by the service when a reopened device sent a write its fold had refused).
     */
    const foldOf = async (app: LogApplicationSession, ids: readonly string[]) => {
      const engine = app.session.getEngine('app')
      const outcomes = [...engine.listOutcomes()].sort((a, b) => `${a.factId}:${a.partIndex}`.localeCompare(`${b.factId}:${b.partIndex}`))
      return { root: stateRootOf(engine), outcomes, book: await texts(app), quota: ids.filter(id => app.session.refusalOf(id)?.code === 'quota') }
    }
    /** Facts folded again by a rebuild, from a kept engine or from the start. */
    const refoldedFacts = () => counter('live-fold.refolded') + counter('live-fold.extended')
    const factsOf = async (host: LogService, logId: string) => (await host.pullAfter(logId, 'app', '')).entries.map(e => e.factId)

    it('a guest\'s third write folded at the tip of the live fold is refused as quota there as on a refold and a reopen', async () => {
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
      // Its own device counts the third write past the key's limit at once, before any service
      expect(guest.session.refusalOf(third)).toMatchObject({ code: 'quota' })
      await guest.session.requeueQuotaWrites()
      const revised = (await ops[2]!.inspect()).opId
      expect(revised).not.toBe(third)
      const ids = [...await factsOf(host, genesis.logId), third, revised]
      const incremental = await foldOf(guest, ids)
      expect(incremental.book.slice(-3)).toEqual(['a', 'b', 'c'])
      expect(incremental.quota).toEqual([third])
      // Refolded from the start over the same store, and reopened from the fold it kept
      const refolded = await openGuest(await refoldedCopy(disk))
      expect(await foldOf(refolded, ids)).toEqual(incremental)
      await refolded.close()
      await guest.close()
      const restoredBefore = counter('fold-snapshot.restored')
      const restored = await openGuest(disk)
      expect(counter('fold-snapshot.restored')).toBeGreaterThan(restoredBefore)
      expect(await foldOf(restored, ids)).toEqual(incremental)
      expect(await restored.session.requeueQuotaWrites()).toBe(0)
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
      // Late: authored first, it counts, and g2 is past the account's limit on the service and here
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
      expect(incremental.quota).toEqual([g2])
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
      await host.anchor()
      clock.t += 1_500
      await host.anchor()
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
      const third = signFact({ v: 1, author: visitor.publicKey, authorTime: (clock.t += 10), target: { kind: 'log', logId: genesis.logId }, label: 'public',
        parts: [{ kind: 'command', topic: 'book', command: 'sign', input: 'c' }, credentialPart('acct:visitor', attestation)],
        nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)) }, visitor.signingSeed)
      await reopened.session.ingestPeerFacts('app', [third])
      expect(reopened.session.refusalOf(computeFactId(third))).toMatchObject({ code: 'quota' })
      const ids = [...await factsOf(host, genesis.logId), computeFactId(third)]
      const incremental = await foldOf(reopened, ids)
      expect(incremental.book).not.toContain('c')
      expect(incremental.quota).toEqual([computeFactId(third)])
      // The same refusal from the start of the checkpoint (no kept fold)
      await reopened.close()
      const refolded = await openReader(await refoldedCopy(disk))
      await refolded.session.ingestPeerFacts('app', [third])
      expect(await foldOf(refolded, ids)).toEqual(incremental)
      await Promise.all([refolded.close(), guest.close(), owned.close()])
    }, 120_000)
  })

  it('two devices of one guest account writing at once: the account\'s first two facts in authored order count, on the service and every replica; the rest land later', async () => {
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
    // The service took d1's first two before d2's earlier-authored ones reached it, and its anchors
    // list them; the fold refuses them here (past the limits). Those listings hold no cut: two
    // anchors past the window and the cut is past every write, with d2's first two final
    const written = clock.t
    await host.anchor()
    clock.t += 1_500
    await host.anchor()
    await owned.sync()
    expect(owned.session.finality('app').finalThroughMs, 'a listing of a fact the fold refused holds the cut').toBeGreaterThanOrEqual(written)
    expect(await finalTexts(owned)).toEqual(['d2-1', 'd2-2'])
    // Every refused write is written again in a later window, until all have landed
    for (let round = 0; round < 6 && (await texts(owned)).length < 6; round++) {
      await Promise.all([d1.session.requeueQuotaWrites(), d2.session.requeueQuotaWrites()])
      clock.t = (Math.floor(clock.t / WINDOW) + 1) * WINDOW + 50
      await d1.sync()
      await d2.sync()
      await d1.sync()
      await owned.sync()
    }
    expect((await texts(owned)).slice().sort()).toEqual(['d1-1', 'd1-2', 'd1-3', 'd2-1', 'd2-2', 'd2-3'])
    // Never more than two of the account's facts in one window, on the service's word and the fold's
    await host.anchor()
    clock.t += 1_500
    await host.anchor()
    await owned.sync()
    expect(((await finalTexts(owned)) as string[]).slice().sort()).toEqual(['d1-1', 'd1-2', 'd1-3', 'd2-1', 'd2-2', 'd2-3'])
    const perWindow = new Map<number, number>()
    for (const c of (await owned.history({ final: true })).commands) {
      if (c.parts[0]?.outcome !== 'accepted') continue
      const w = Math.floor(c.authorTimeMs! / WINDOW)
      perWindow.set(w, (perWindow.get(w) ?? 0) + 1)
    }
    expect(Math.max(...perWindow.values())).toBe(2)
    // Both devices, and a device that only ever read the service, finalize the same book
    const fresh = await open(createLogIdentity())
    await Promise.all([d1.sync(), d2.sync()])
    for (const app of [d1, d2, fresh]) expect(await finalTexts(app)).toEqual(await finalTexts(owned))
    await Promise.all([d1.close(), d2.close(), owned.close(), fresh.close()])
  }, 120_000)
})

const SIGNED_BOOK = `export default {
  reduce(state, tx) { return { ok: true, state: [...(Array.isArray(state) ? state : []), String(tx.payload)] } },
  query(state) { return state }
}`

/**
 * A device store that keeps a copy of itself as it stood the moment a given write left the outbox
 * (`ls/<log>/o/<fact>` deleted): what a restart right then would read back.
 */
class CrashPointStore extends MemoryBytesStore {
  /** The fact whose leaving the outbox is the crash point. */
  at: string | null = null
  crashed: MemoryBytesStore | null = null
  override async delete(key: string): Promise<void> {
    await super.delete(key)
    if (this.crashed !== null || this.at === null || !key.endsWith(`/o/${this.at}`)) return
    const copy = new MemoryBytesStore()
    for await (const e of this.iteratePrefix('')) await copy.put(e.key, e.value)
    this.crashed = copy
  }
}

describe('the newcomer limit (perNewKey, newKeyMs)', () => {
  const limits = { ...DEFAULT_GUEST_LIMITS, windowMs: 1_000, perKey: 3, perNewKey: 1, newKeyMs: 1_000, perLog: 100 }
  const item = (id: string, t: number, key: string, extra: Partial<GuestQuotaItem> = {}): GuestQuotaItem => ({ id, t, key, account: null, bytes: 10, limits, ...extra })

  it('limits a key per window to perNewKey until one of its counted facts is between newKeyMs and twice that old, and again after a longer pause', () => {
    const items = [
      item('a1', 100, 'a'), item('a2', 200, 'a'), // new: one
      item('a3', 1_100, 'a'), item('a4', 1_200, 'a'), item('a5', 1_300, 'a'), item('a6', 1_400, 'a'), // a1 is 1 000 old: three
      item('a7', 5_000, 'a'), item('a8', 5_100, 'a'), // back after a pause past 2 000: new again
      item('b1', 1_150, 'b'), item('b2', 1_250, 'b'), // another new key alongside
    ]
    expect([...guestQuotaExcluded(items)].sort()).toEqual(['a2', 'a6', 'a8', 'b2'])
    // Off while newKeyMs is 0: perKey alone
    expect([...guestQuotaExcluded(items.map(i => ({ ...i, limits: { ...limits, newKeyMs: 0 } })))].sort()).toEqual(['a6'])
    // A fact refused as new counts toward nothing, so it never makes its key established
    expect([...guestQuotaExcluded([item('c1', 100, 'c'), item('c2', 900, 'c'), item('c3', 2_200, 'c'), item('c4', 2_300, 'c')])].sort()).toEqual(['c2', 'c4'])
  })

  it('counts a decided fact (a checkpoint carries it) as it stands, so the look back holds across a checkpoint', () => {
    // Two carried facts of a new key in one window (the first page's facts before them are gone): both
    // count, and the second establishes the key for the window it reaches
    const later = [item('a2', 2_075, 'a'), item('a3', 2_080, 'a')]
    expect([...guestQuotaExcluded([item('a0', 50, 'a', { decided: true }), item('a1', 100, 'a', { decided: true }), ...later])]).toEqual([])
    // Judged again instead, the second would not count and the key would be new: the nearest refusal
    expect([...guestQuotaExcluded([item('a0', 50, 'a'), item('a1', 100, 'a'), ...later])].sort()).toEqual(['a1', 'a3'])
  })

  it('takes newKeyMs of at most ten windows', () => {
    expect(parseGuestLimits({ windowMs: 1_000, newKeyMs: 10_000, perNewKey: 2 })).not.toBeNull()
    expect(parseGuestLimits({ windowMs: 1_000, newKeyMs: 10_001 })).toBeNull()
    expect(parseGuestLimits({ newKeyMs: 600_000 })).not.toBeNull()
    expect(parseGuestLimits({ newKeyMs: 600_001 })).toBeNull()
  })
})

describe('guest limits across public domains whose cuts differ', () => {
  const WINDOW = 10_000
  /**
   * Two public domains open to signed-in guests, one write per key in a window: `app` finalized by
   * the owner's device, `side` by a notary device of its own, so `side`'s cut can lag behind.
   */
  async function twoDomains() {
    const clock = { t: 1_000_000 }
    const now = () => clock.t
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoAnchor: false })
    const [owner, notary] = [createLogIdentity(), createLogIdentity()]
    const policy = { slackMs: 1_000, intervalMs: 0 } as const
    const genesis = await createLog(host, {
      finality: { signers: { roles: ['owner'] }, ...policy },
      creator: owner,
      grants: [],
      domains: [
        { domain: 'app', isDefaultDomain: true, topics: ['book'] },
        { domain: 'side', topics: ['note'], finality: notaryPolicy(notary.publicKeyHex, policy) },
      ],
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
    await openGuests(owned, 'signed-in', ['book', 'note'], { perKey: 1, perAccount: 1, perLog: 100, windowMs: WINDOW })
    const watcher = await open(notary)
    clock.t = Math.ceil((clock.t + 1) / WINDOW) * WINDOW + 100
    // One guest's facts, signed as its device would: G in `side` authored before F in `app`
    const visitor = createLogIdentity()
    const guestFact = (topic: string, text: string, authorTime: number) => signFact({
      v: 1, author: visitor.publicKey, authorTime, target: { kind: 'log', logId: genesis.logId }, label: 'public',
      parts: [{ kind: 'command', topic, command: 'sign', input: text },
        credentialPart('acct:visitor', host.issueJoinAttestation(genesis.logId, { deviceHex: visitor.publicKeyHex, accountId: 'acct:visitor', issuedAtMs: authorTime - 5 }))],
      nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)),
    }, visitor.signingSeed)
    const g = guestFact('note', 'g', clock.t + 10)
    const f = guestFact('book', 'f', clock.t + 20)
    clock.t += 30
    return { clock, host, owned, watcher, open, genesis, f, g, F: computeFactId(f), G: computeFactId(g) }
  }
  /** The owner signs `app` and the notary signs `side` as far as their clocks allow, and both sync. */
  const sign = async (clock: { t: number }, ...apps: LogApplicationSession[]) => {
    clock.t += 1_500
    for (const app of apps) { await app.session.publishAnchors(); await app.sync() }
    for (const app of apps) await app.sync()
  }
  const state = (app: LogApplicationSession, F: string) => ({ status: app.session.factStatus('app', F), refusal: app.session.refusalOf(F)?.code ?? null })

  for (const late of [false, true]) {
    it(late
      ? 'an earlier guest fact the lagging domain refuses as late releases the later one: refused provisionally meanwhile, never decided refused, and accepted once the shared cut passes it'
      : 'an earlier guest fact arriving late in the lagging domain displaces a later one the leading domain already decided: provisional until the shared cut passes both, never accepted first, and refused for good there', async () => {
      const { clock, owned, watcher, open, f, g, F, G } = await twoDomains()
      const seen: ReturnType<typeof state>[] = []
      // F reaches everyone; only the owner signs: `app`'s cut passes F, `side`'s does not
      await owned.session.ingestPeerFacts('app', [f])
      await owned.sync()
      await watcher.sync()
      await sign(clock, owned)
      // `app`'s own verifier passed F, the shared cut did not
      expect(owned.session.finalityRecord('app').finalThroughMs).toBeGreaterThanOrEqual(f.authorTime!)
      expect(owned.session.finality('app').finalThroughMs ?? 0).toBeLessThan(f.authorTime!)
      seen.push(state(owned, F))
      // G arrives at the owner's device: counted first, it pushes F past the limit, provisionally
      await owned.session.ingestPeerFacts('side', [g])
      seen.push(state(owned, F))
      expect(seen.at(-1)).toEqual({ status: 'provisional', refusal: 'quota' })
      expect(await owned.query<string[]>('book', null)).toEqual([])
      // The notary lists G (or, never having seen it, closes its window without it, over a member's
      // later note); the shared cut passes both
      if (!late) await watcher.session.ingestPeerFacts('side', [g])
      await owned.write('note', 'sign', 'member')
      await owned.sync()
      await watcher.sync()
      await sign(clock, owned, watcher)
      await sign(clock, owned, watcher)
      seen.push(state(owned, F))
      expect(owned.session.finality('app').finalThroughMs).toBeGreaterThanOrEqual(f.authorTime!)
      // Never decided one way and then the other: undecided until the cut, then for good
      const decided = seen.filter(s => s.status === 'accepted' || s.status === 'final' || s.status === 'refused').map(s => s.status === 'refused' ? 'refused' : 'accepted')
      expect(new Set(decided).size).toBe(1)
      expect(seen.at(-1)!.status === 'refused' ? 'refused' : 'accepted').toBe(late ? 'accepted' : 'refused')
      // G itself: refused as late by the notary that never saw it, else taken
      if (late) expect(owned.session.factStatus('side', G)).toBe('refused')
      else expect(['accepted', 'final']).toContain(owned.session.factStatus('side', G))
      // Decided for good: more statements later change nothing (a fact refused as quota stays counted, and refused)
      const settled = state(owned, F)
      await sign(clock, owned, watcher)
      expect(state(owned, F)).toEqual(settled)
      expect(settled.refusal).toBe(late ? null : 'quota')
      // A replica that got G before anything else, then the rest, ends the same
      const fresh = await open(createLogIdentity())
      await fresh.session.ingestPeerFacts('side', [g])
      await fresh.session.ingestPeerFacts('app', [f])
      await fresh.sync()
      for (const id of [F, G]) {
        const domain = id === F ? 'app' : 'side'
        expect([fresh.session.factStatus(domain, id), fresh.session.refusalOf(id)?.code ?? null]).toEqual([owned.session.factStatus(domain, id), owned.session.refusalOf(id)?.code ?? null])
      }
      expect(await fresh.query<string[]>('book', null)).toEqual(await owned.query<string[]>('book', null))
      expect(await fresh.query<string[]>('note', null)).toEqual(await owned.query<string[]>('note', null))
      await Promise.all([owned.close(), watcher.close(), fresh.close()])
    }, 120_000)
  }

  /**
   * `side` lags: its notary closed a window once, before G's time; F reaches the owner's device and
   * the owner seals `app` past it, then G arrives. F is past the limit only provisionally.
   */
  async function lagging() {
    const fixture = await twoDomains()
    const { clock, owned, watcher, f, g, F } = fixture
    await watcher.session.publishAnchors()
    await watcher.sync()
    await owned.session.ingestPeerFacts('app', [f])
    await owned.sync()
    await watcher.sync()
    await sign(clock, owned)
    await owned.session.ingestPeerFacts('side', [g])
    expect(state(owned, F)).toEqual({ status: 'provisional', refusal: 'quota' })
    return fixture
  }
  /** `domain`'s certificate from what `app`'s device holds, both public domains included. */
  const certifyFrom = (genesis: DomainLogGenesis, session: LogSession, cas: ContentAddressedStore, domain: 'app' | 'side' = 'app') => certifyDomain(cas, {
    genesis, domain, authorityFacts: session.heldFacts(AUTHORITY_DOMAIN)!, facts: session.heldFacts(domain)!,
    authorityStatements: session.anchorStatements(AUTHORITY_DOMAIN), statements: session.anchorStatements(domain),
    peers: (['app', 'side'] as const).filter(d => d !== domain).map(d => ({ domain: d, facts: session.heldFacts(d)!, statements: session.anchorStatements(d) })),
  })
  /** A store holding only a certificate's closure: what an outsider receives. */
  const closure = async (cas: ContentAddressedStore, ref: string) => {
    const out = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const nodes = await cas.collectSubgraph([parseCasRef(ref)], { allowedPartition: 'public', maxNodes: 100_000, maxBytes: 64 * 1024 * 1024 })
    await out.putManyVerified(nodes.map(n => ({ hash: n.hash, bytes: n.bytes, partition: 'public' as const })))
    return out
  }
  /** Every held fact of `domain` decided in the certificate exactly as the session commits it: accepted, refused, or neither (undecided). */
  const agrees = (session: LogSession, domain: string, verdict: { decided: { accepted: readonly string[]; refused: readonly string[] } }) => {
    for (const fact of session.heldFacts(domain)!) {
      const id = computeFactId(fact), status = session.factStatus(domain, id)
      const committed = status === 'final' || status === 'accepted' ? 'accepted' : status === 'refused' ? 'refused' : 'undecided'
      const certified = verdict.decided.accepted.includes(id) ? 'accepted' : verdict.decided.refused.includes(id) ? 'refused' : 'undecided'
      expect([id, certified]).toEqual([id, committed])
    }
  }

  it('a finality certificate excludes guest facts only up to the shared cut of the public domains and agrees with the session\'s committed decisions while one domain lags', async () => {
    const { clock, owned, watcher, genesis, g, f, F } = await lagging()
    const s = owned.session
    // The session: `app`'s own verifier passed F, the shared cut (`side`'s) did not
    expect(s.finalityRecord('app').finalThroughMs).toBeGreaterThanOrEqual(f.authorTime!)
    const shared = s.finality('app').finalThroughMs
    expect(shared).not.toBeNull()
    expect(shared!).toBeLessThan(g.authorTime!)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const lag = await certifyFrom(genesis, s, cas)
    // The certificate: the same cut, the window it commits is `side`'s, and F, past it, is excluded from nothing
    expect(lag.certificate.cut).toEqual({ lane: 'authored-order', finalThroughMs: shared })
    expect(lag.certificate.quota!.window).toBeLessThan(f.authorTime!)
    expect(lag.certificate.quota!.excluded).toBe(finalityExclusionCommitment([]))
    expect(lag.certificate.quota!.peers.map(p => p.domain)).toEqual(['side'])
    // An outsider verifies it from its closure alone: F is undecided, as on the page
    const outsider = await closure(cas, lag.ref)
    const lagVerdict = await verifyFinalityCertificate(await readFinalityCertificate(outsider, lag.ref), outsider)
    expect(lagVerdict.decided.accepted).not.toContain(F)
    expect(lagVerdict.decided.refused).not.toContain(F)
    agrees(s, 'app', lagVerdict)
    // The notary lists G and the shared cut passes both: now F is excluded for good, in the session and the certificate
    await watcher.session.ingestPeerFacts('side', [g])
    await owned.write('note', 'sign', 'member')
    await owned.sync()
    await watcher.sync()
    await sign(clock, owned, watcher)
    await sign(clock, owned, watcher)
    expect(state(owned, F)).toEqual({ status: 'refused', refusal: 'quota' })
    const passed = await certifyFrom(genesis, s, cas)
    expect(passed.certificate.cut).toEqual({ lane: 'authored-order', finalThroughMs: s.finality('app').finalThroughMs })
    expect(passed.certificate.quota!.window).toBeGreaterThanOrEqual(f.authorTime!)
    expect(passed.certificate.quota!.excluded).toBe(finalityExclusionCommitment([F]))
    const passedVerdict = await verifyFinalityCertificate(passed.certificate, await closure(cas, passed.ref))
    expect(passedVerdict.decided.refused).toContain(F)
    agrees(s, 'app', passedVerdict)
    // `side`'s certificate, from the same replica, counts across both domains too: G is accepted
    const side = await certifyFrom(genesis, s, cas, 'side')
    const sideVerdict = await verifyFinalityCertificate(side.certificate, await closure(cas, side.ref))
    expect(sideVerdict.decided.accepted).toContain(computeFactId(g))
    agrees(s, 'side', sideVerdict)
    await Promise.all([owned.close(), watcher.close()])
  }, 120_000)

  it('a finality certificate that commits a guest exclusion past the shared cut, or another window, or leaves out a public domain, is refused', async () => {
    const { owned, watcher, genesis, F } = await lagging()
    const s = owned.session
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const { certificate: c } = await certifyFrom(genesis, s, cas)
    const verify = async (changed: typeof c) => verifyFinalityCertificate(changed, await closure(cas, await putFinalityCertificate(cas, changed)))
    // F refused for good, as its leading domain's own count would have it: the page has not decided it
    const accepted = (await readDecidedSet(cas, c.decided.accepted)).filter(id => id !== F)
    const refused = [...await readDecidedSet(cas, c.decided.refused), F]
    const decided = { accepted: await putDecidedSet(cas, accepted), refused: await putDecidedSet(cas, refused), count: { accepted: accepted.length, refused: refused.length } }
    await expect(verify({ ...c, decided, quota: { ...c.quota!, excluded: finalityExclusionCommitment([F]) } })).rejects.toThrow('FINALITY_CERTIFICATE_INVALID:quota-mismatch')
    // A window past the lagging domain's cut
    await expect(verify({ ...c, quota: { ...c.quota!, window: c.quota!.window + 10_000 } })).rejects.toThrow('FINALITY_CERTIFICATE_INVALID:quota-window')
    // Without the lagging domain nothing shows its cut
    await expect(verify({ ...c, quota: { ...c.quota!, peers: [] } })).rejects.toThrow('FINALITY_CERTIFICATE_INVALID:quota-peers')
    // The certificate as made verifies
    expect((await verify(c)).cut).toEqual(c.cut)
    await Promise.all([owned.close(), watcher.close()])
  }, 120_000)
})

describe('a guest admitted while its write is on its way', () => {
  /** A signed-in guest's write, held on its device (not yet at the service), then the owner admits the guest. */
  async function admittedInFlight(topic: 'book' | 'admin', then?: (owned: LogApplicationSession, visitorHex: string) => Promise<void>) {
    const { host, owner, owned, genesis } = await guestbookPage()
    await openGuests(owned, 'signed-in', ['book'])
    const visitor = createLogIdentity()
    const guest = await LogApplicationSession.open({ genesis, identity: visitor, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await guest.sync()
    guest.writeAsGuest({ accountId: 'acct:bob', attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: visitor.publicKeyHex, accountId: 'acct:bob', issuedAtMs: Date.now() }) })
    const op = await guest.write(topic, 'sign', { fork: 1 })
    const inFlight = (await op.inspect()).opId
    expect((await host.pullAfter(genesis.logId, 'app', '', { anchorsAfter: '' })).entries).toHaveLength(0)
    await owned.admitMember({ principalHex: visitor.publicKeyHex, role: 'writer' })
    await then?.(owned, visitor.publicKeyHex)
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
    expect((await host.pullAfter(genesis.logId, 'app', '', { anchorsAfter: '' })).entries.map(e => e.factId)).toContain(inFlight)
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
    const late = signFact({ v: 1, author: visitor.publicKey, authorTime: Number(before) + 1, target: { kind: 'log', logId: genesis.logId }, label: 'public',
      parts: [{ kind: 'command', topic: 'book', command: 'sign', input: { fork: 3 } }, credentialPart('acct:bob', attestation)],
      nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)) }, visitor.signingSeed)
    expect(await restored.submitEntry(genesis.logId, { domain: 'app', publicFact: late }), 'a guest write dated before the admission, at a restored service').toMatchObject({ ok: true })
    await Promise.all([guest.close(), owned.close()])
  }, 120_000)

  it('a ban after the admission refuses the write still on its way, as any guest write dated back, and says so', async () => {
    const { owned, guest, op, inFlight } = await admittedInFlight('book', (owner, visitorHex) => owner.ban(visitorHex))
    expect(guest.session.refusalOf(inFlight)).toMatchObject({ code: 'UNAUTHORIZED' })
    expect(await op.materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'UNAUTHORIZED' })
    expect(await book(owned)).toEqual({ n: 0 })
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
