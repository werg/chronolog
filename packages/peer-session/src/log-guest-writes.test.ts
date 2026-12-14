import { MemoryBytesStore, ContentAddressedStore } from '@chronolog/records'
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { computeFactId, signFact } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { LogService, LogSession, createLog, createLogIdentity, restoreLog, type DomainLogGenesis, type StoredLogEntry } from './log-session.js'
import { ANYONE, SIGNED_IN } from '@chronolog/authority'
import { accountBanSubject, credentialPart, guestNamePart, guestStanding, type GuestLimits } from './datalog-authority.js'
import { notaryPolicy } from './log-anchors.js'
import { authorityGenesisOf } from './log-session-genesis.js'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/** The service anchors alone with a short window, so writes become final within a test. */
const quickFinality = (service: { info(): { readonly anchorKeyHex: string } }) => notaryPolicy(service.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 })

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
    await (await guest.write('book', 'sign', 1)).finalized()
    expect(await last()).toBe('Ada')
    // Posting anonymously: the same sign-in, no name
    guest.writeAsGuest(signIn())
    await (await guest.write('book', 'sign', 2)).finalized()
    expect(await last()).toBeNull()
    // A name the guest carries without a sign-in names no one: anyone's write is anonymous
    await openGuests(owned, 'anyone', ['book'])
    const stranger = createLogIdentity()
    const anyone = await LogApplicationSession.open({ genesis, identity: stranger, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await anyone.sync()
    const forged = signFact({ v: 1, author: stranger.publicKey, authorTime: Date.now(), target: { kind: 'log', logId: genesis.logId }, label: 'public',
      parts: [{ kind: 'command', topic: 'book', command: 'sign', input: 3 }, guestNamePart('Mallory')], nonce: new Uint8Array(12) }, stranger.signingSeed)
    expect(guestStanding(authorityGenesisOf(genesis), owned.session.authority!.latest().registers, forged, 'book', Date.now())).toEqual({ account: null })
    await (await anyone.write('book', 'sign', 4)).finalized()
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
    await (await guest.write('book', 'sign', { hi: 2 })).finalized()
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
    await (await stranger.write('book', 'sign', { hi: 4 })).finalized()
    await owned.sync()
    expect(await book(owned)).toEqual({ n: 2, last: 'anyone' })

    // A member's write is a member's
    await (await owned.write('book', 'sign', { hi: 5 })).finalized()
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
    await spam.finalized()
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
    const settled = owned.history().commands.find(c => c.authorHex === k1.publicKeyHex)!
    expect(settled.parts.map(p => p.topic)).toEqual(['book'])
    expect(settled.credentialAccount).toBe('acct:spam')
    expect(await owned.withdrawBy('account:acct:spam')).toEqual([settled.factId])
    expect(owned.history().commands.find(c => c.factId === settled.factId)?.withdrawn).toBe(true)
    expect(await owned.withdrawBy('account:acct:spam')).toEqual([])
    expect(owned.session.authority!.latest().registers.withdrawn.has(settled.factId)).toBe(true)
    expect((await book(owned)).n).toBe(0)
    await owned.sync()
    expect([...owned.checkpointNotes]).toEqual([])
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await reader.sync()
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
    const body = (await owned.session.peerFacts('app', [settled.factId])).facts[0]!
    const again = await host.submitEntry(genesis.logId, { domain: 'app', publicFact: body })
    expect(again).toMatchObject({ ok: false, code: 'UNAUTHORIZED' })
    expect((again as { reason: string }).reason).toMatch(/FACT_WITHDRAWN/u)
    expect((await spam.inspect()).finalized).toBe(true)

    // A service restored from that history keeps the withdrawn entry's place without its body; one
    // restored from a replica that still holds the body drops it; a body is never made up for a fact not withdrawn
    await (await owned.write('book', 'sign', { member: true })).finalized()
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
    expect((await published[0]!.finalized()).outcome).toBe('accepted')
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
    const execClaim = { kind: 'assertion' as const, relation: 'claim', tuple: ['execution', 'a'.repeat(64), `cas:sha256-${outHash}`, null, 'wasi-proc-v3', null, null, null] }
    const ckptClaim = { kind: 'assertion' as const, relation: 'claim', tuple: ['checkpoint', 'a'.repeat(64), `cas:sha256-${outHash}`, 1, null, null, null, null] }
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

  it('a guest\'s facts and content uploads draw from one budget: per key, in either order', async () => {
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
    const refusedFor = (app: LogApplicationSession) => ({ ok: false, code: 'INGRESS_RATE_LIMITED', principalHex: `key:${app.session.identity.publicKeyHex}` })

    // Facts first: two facts use the key's budget, and its upload is refused before anything is stored
    const first = await open()
    expect((await fact(first)).ok).toBe(true)
    expect((await fact(first)).ok).toBe(true)
    const hash = await first.cas.put(new TextEncoder().encode('after two facts'), [], 'public')
    await expect(first.session.publishContent([hash])).rejects.toThrow(/CONTENT_RATE_LIMITED:INGRESS_RATE_LIMITED/u)
    expect(await host.cas.get(hash, 'public')).toBeNull()
    expect(await host.getRootRefCount(hash)).toBe(0)

    // Content first: two uploads use another key's budget, and its fact is refused
    const second = await open()
    expect(await put(second, 'upload 1')).toBe(1)
    expect(await put(second, 'upload 2')).toBe(1)
    expect(await fact(second)).toMatchObject(refusedFor(second))
    // One of each, and the third request in the window, a fact or an upload, is refused
    const third = await open()
    expect(await put(third, 'upload 3')).toBe(1)
    expect((await fact(third)).ok).toBe(true)
    expect(await fact(third)).toMatchObject(refusedFor(third))
    await expect(put(third, 'upload 4')).rejects.toThrow(/CONTENT_RATE_LIMITED:INGRESS_RATE_LIMITED/u)
    await Promise.all([first.close(), second.close(), third.close(), owned.close()])
  }, 60_000)

  it('a guest\'s facts and content uploads draw from one budget: per account over its keys, and all guests together', async () => {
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
    expect(await k2.fact()).toMatchObject({ ok: false, code: 'INGRESS_RATE_LIMITED', principalHex: 'account:acct:shared' })
    await expect(k1.put('account upload 2')).rejects.toThrow(/CONTENT_RATE_LIMITED:INGRESS_RATE_LIMITED/u)
    expect(await other.put('other account upload')).toBe(1)
    expect((await other.fact()).ok).toBe(true)

    // All guests: a log budget of 5 this window, two already used by each account above; anyone's
    // upload takes the last, and every guest is refused after it
    await openGuests(owned, 'anyone', ['book'], { perKey: 5, perAccount: 5, perLog: 5, windowMs: 86_400_000 })
    await Promise.all([k1.app.sync(), k2.app.sync(), other.app.sync()])
    const anon = await open(null)
    expect(await anon.put('log upload')).toBe(1)
    expect(await anon.fact()).toMatchObject({ ok: false, code: 'INGRESS_RATE_LIMITED', principalHex: 'guests' })
    await expect(other.put('past the log budget')).rejects.toThrow(/CONTENT_RATE_LIMITED:INGRESS_RATE_LIMITED/u)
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
  expect(await (await write(admin, 'db', 'migrate', { statements: ['CREATE TABLE entries (value TEXT)'] })).finalized()).toMatchObject({ outcome: 'accepted' })
  await openGuests(admin, 'anyone', ['vfs', 'db', 'proc'])
  const guest = await open(createLogIdentity())
  expect(guest.isWriter()).toBe(false)
  expect(await (await write(guest, 'vfs', 'writeFile', { path: '/note', text: 'guest' })).finalized()).toMatchObject({ outcome: 'accepted' })
  expect(await (await write(guest, 'db', 'exec', { sql: "INSERT INTO entries VALUES ('guest')" })).finalized()).toMatchObject({ outcome: 'accepted' })
  expect(await (await write(guest, 'proc', 'spawn', { pid: 'guest', runFirstQuantum: false })).finalized()).toMatchObject({ outcome: 'accepted' })
  expect(await (await write(guest, 'db', 'exec', { mode: 'admin', sql: 'DROP TABLE entries' })).finalized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'admin_required' })
  // A guest may complete only its own process's HTTP wait; this one has none, so the fence refuses it.
  expect(await (await write(admin, 'proc', 'spawn', { pid: 'admin', runFirstQuantum: false })).finalized()).toMatchObject({ outcome: 'accepted' })
  expect(await (await write(guest, 'proc', 'deliver', { pid: 'admin', kind: 'http' })).finalized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:http_owner_required' })
  expect(await (await write(guest, 'proc', 'deliver', { pid: 'guest', kind: 'http' })).finalized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:continuation_fenced' })
})

/**
 * An open page never gains a join step (docs/AUTHORITY_MODEL.md §2.8). A grant on the page itself
 * (the old open role) makes a visitor's first write a member's: it lands at once, joins the page and
 * carries the role's limits. A grant on topics only (the old guest writes) keeps the visitor a guest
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
    expect((await first.finalized()).outcome).toBe('accepted')
    expect((await second.finalized()).outcome).toBe('accepted')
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
    const claim = { kind: 'assertion' as const, relation: 'claim', tuple: ['execution', 'a'.repeat(64), 'cas:sha256-' + 'b'.repeat(64), 'wasi-proc-v2', 'c'.repeat(64), 'd'.repeat(64)] }
    expect(await host.submitEntry(genesis.logId, { domain: 'app', publicFact: unjoinedFact(genesis, [sign, claim]) })).toMatchObject({ ok: false, code: 'UNAUTHORIZED' })
    await Promise.all([visitor.close(), owned.close()])
  }, 120_000)

  it('on a page open to anyone on some topics lands at once as a guest\'s, under the guest limits, and joins nothing', async () => {
    const { host, owned, genesis } = await guestbookPage()
    await openGuests(owned, 'anyone', ['book'], { perKey: 1, windowMs: 86_400_000 })
    const visitor = await visitorOf(host, genesis)

    const first = await visitor.write('book', 'sign', { hi: 1 })
    expect(await book(visitor)).toEqual({ n: 1, last: 'anyone' })
    expect((await first.finalized()).outcome).toBe('accepted')
    await owned.sync()
    expect(await book(owned)).toEqual({ n: 1, last: 'anyone' })
    // The guest budget holds: the key's second write in the window is refused at ingress
    expect(visitor.joining).toBeUndefined()
    const fact = signFact({ v: 1, author: visitor.session.identity.publicKey, authorTime: Date.now(), target: { kind: 'log', logId: genesis.logId }, label: 'public',
      parts: [sign], nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)) }, visitor.session.identity.signingSeed)
    expect(await host.submitEntry(genesis.logId, { domain: 'app', publicFact: fact })).toMatchObject({ ok: false, code: 'INGRESS_RATE_LIMITED' })
    // It stays a guest: no join, not a member
    await visitor.sync()
    expect(visitor.isMember()).toBe(false)
    expect(owned.members().some(m => m.principalHex === visitor.publicKeyHex)).toBe(false)
    await Promise.all([visitor.close(), owned.close()])
  }, 120_000)
})
