import { MemoryBytesStore, ContentAddressedStore } from '@chronolog/records'
import { perfCounters } from '@chronolog/canonical'
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { computeFactId, signFact } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { LogService, LogSession, createLog, createLogIdentity, restoreLog, type DomainLogGenesis, type StoredLogEntry } from './log-session.js'
import { accountBanSubject, credentialPart, guestNamePart, guestStanding } from './datalog-authority.js'
import { notaryPolicy } from './log-anchors.js'
import { guestQuotaExcluded, type GuestQuotaItem } from './log-guest-quota.js'
import { DEFAULT_GUEST_LIMITS, parseGuestWrites, type GuestLimits } from './datalog-authority.js'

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

async function guestbookPage() {
  const sequencer = createLogIdentity()
  const host = new LogService({ identity: sequencer, store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(host, { settlement: quickFinality(host),
    creator: owner,
    domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['book', 'admin'] }],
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
    const genesis = await createLog(host, { settlement: quickFinality(host), creator: owner, domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['book'] }] })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(NAMEBOOK), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'app', topic: 'book', module, initialState: {} })).ok).toBe(true)
    const owned = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await owned.sync()
    await owned.setGuestWrites({ who: 'signed-in', topics: ['book'] })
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
    await owned.setGuestWrites({ who: 'anyone', topics: ['book'] })
    const stranger = createLogIdentity()
    const anyone = await LogApplicationSession.open({ genesis, identity: stranger, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await anyone.sync()
    const forged = signFact({ v: 1, author: stranger.publicKey, authorTime: Date.now(), target: { kind: 'log', logId: genesis.logId }, label: 'public',
      parts: [{ kind: 'command', topic: 'book', command: 'sign', input: 3 }, guestNamePart('Mallory')], nonce: new Uint8Array(12) }, stranger.signingSeed)
    expect(guestStanding({ logId: genesis.logId, trustedIssuers: [host.identity.publicKeyHex] }, { guestWrites: { who: 'anyone', topics: null }, banned: new Set() }, forged, 'book', Date.now())).toEqual({ account: null })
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
    await owned.setGuestWrites({ who: 'signed-in', topics: ['book'] })
    await guest.sync()
    guest.writeAsGuest({ accountId: 'acct:visitor', attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: visitor.publicKeyHex, accountId: 'acct:visitor', issuedAtMs: Date.now() }) })
    await (await guest.write('book', 'sign', { hi: 2 })).finalized()
    await guest.write('admin', 'sign', { sneaky: true })
    await guest.sync()
    await owned.sync()
    expect(await book(owned)).toEqual({ n: 1, last: 'acct:visitor' })
    expect((await owned.query<{ n: number }>('admin', null)).n).toBe(0)
    // The guest never joined: it holds no role, and the authority names no new device
    expect(owned.members().some(m => m.principalHex === visitor.publicKeyHex)).toBe(false)

    // Without a credential, a signed-in-only log refuses it
    const stranger = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await stranger.sync()
    await stranger.write('book', 'sign', { hi: 3 })
    await stranger.sync()
    await owned.sync()
    expect((await book(owned)).n).toBe(1)

    // Anyone: the stranger's write lands, as anyone's
    await owned.setGuestWrites({ who: 'anyone', topics: null })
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
    await owned.setGuestWrites({ who: 'signed-in', topics: null })
    const regs = owned.session.authority!.latest().registers
    const authority = { logId: genesis.logId, trustedIssuers: [host.identity.publicKeyHex] }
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
    await owned.setGuestWrites({ who: 'signed-in', topics: ['book'] })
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
    await owned.setGuestWrites({ who: 'signed-in', topics: ['book'] })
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
    await owned.setGuestWrites({ who: 'signed-in', topics: ['book'] })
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
    await owned.setGuestWrites({ who: 'signed-in', topics: ['book'] })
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

    // By default, guests are excluded from derivation_deciders even when guest_writes is open
    const refusedDefault = await host.submitEntry(genesis.logId, { domain: 'app', publicFact: mk([cmd, cred, execClaim]) })
    expect(refusedDefault).toMatchObject({ ok: false, code: 'UNAUTHORIZED' })

    // Once signed-in guests are opted into derivation_deciders, same-fact execution claims alongside an authorized guest command are accepted
    await owned.setDerivationDeciders({ roles: ['writer'], guests: 'signed-in' })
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
    await owned.setGuestWrites({ who: 'anyone', topics: ['book'], limits: { perKey: 2, windowMs: 86_400_000 } })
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
    await owned.setGuestWrites({ who: 'anyone', topics: ['book'], limits: { perKey: 3, perNewKey: 1, newKeyMs: 600_000, windowMs: 86_400_000 } })
    const newcomer = await guestOf()
    expect(await put(newcomer, 'new 1')).toBe(1)
    await expect(put(newcomer, 'new 2')).rejects.toThrow(/CONTENT_RATE_LIMITED:INGRESS_RATE_LIMITED/u)
    // The nearest allowed: no newcomer limit, so a fresh key uploads up to perKey
    await owned.setGuestWrites({ who: 'anyone', topics: ['book'], limits: { perKey: 3, perNewKey: 1, windowMs: 86_400_000 } })
    const other = await guestOf()
    for (const text of ['a', 'b', 'c']) expect(await put(other, `other ${text}`)).toBe(1)
    await expect(put(other, 'other d')).rejects.toThrow(/CONTENT_RATE_LIMITED:INGRESS_RATE_LIMITED/u)
    await Promise.all([newcomer.close(), other.close(), owned.close()])
  }, 60_000)

  it('a guest\'s facts count against its content uploads, per key; uploads never count against facts, which every replica counts alone', async () => {
    const { host, owned, genesis } = await guestbookPage()
    await owned.setGuestWrites({ who: 'anyone', topics: ['book'], limits: { perKey: 2, windowMs: 86_400_000 } })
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
    expect(await host.getRootRefCount(hash)).toBe(0)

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
    await owned.setGuestWrites({ who: 'signed-in', topics: ['book'], limits: { perKey: 5, perAccount: 2, perLog: 100, windowMs: 86_400_000 } })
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
    await owned.setGuestWrites({ who: 'anyone', topics: ['book'], limits: { perKey: 5, perAccount: 5, perLog: 6, windowMs: 86_400_000 } })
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
  const genesis = await createLog(host, { settlement: quickFinality(host),
    creator: owner,
    domains: [{ domain: 'os', label: 'public', isDefaultDomain: true, topics: ['vfs', 'db', 'proc'] }],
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
  await admin.setGuestWrites({ who: 'anyone', topics: ['vfs', 'db', 'proc'] })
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
 * Guest limits are decided from the facts (log-guest-quota.ts): every replica and the service count
 * a guest's facts in windows of their author time, in authored order, so a fact past a limit is
 * refused as `quota` wherever it arrives from, and its author writes it again in a later window.
 */
describe('guest limits in the fold', () => {
  const WINDOW = 10_000
  async function limitedPage(settlement: 'owners' | 'service', limits: GuestLimits = { perKey: 2, perAccount: 2, perLog: 100, windowMs: WINDOW }) {
    const clock = { t: 1_000_000 }
    const now = () => clock.t
    const sequencer = createLogIdentity()
    const store = new MemoryBytesStore()
    const host = new LogService({ identity: sequencer, store, now, autoAnchor: false })
    const owner = createLogIdentity()
    const genesis = await createLog(host, {
      settlement: settlement === 'owners' ? { signers: { roles: ['owner'] }, slackMs: 1_000, intervalMs: 0 } : notaryPolicy(host.info().anchorKeyHex, { slackMs: 1_000, intervalMs: 0 }),
      creator: owner,
      domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['book'] }],
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, now, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(SIGNED_BOOK), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'app', topic: 'book', module, initialState: [] })).ok).toBe(true)
    const open = async (identity = createLogIdentity(), accountId?: string) => {
      const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), now, syncIntervalMs: 0 })
      await app.sync()
      if (accountId !== undefined) app.writeAsGuest({ accountId, attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: identity.publicKeyHex, accountId, issuedAtMs: clock.t }) })
      return app
    }
    const owned = await open(owner)
    clock.t += 10
    await owned.setGuestWrites({ who: 'signed-in', topics: ['book'], limits })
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

  it('the third write in a window is refused as quota, shown provisionally, and lands in the next window as a new fact', async () => {
    const { clock, host, owned, open } = await limitedPage('service')
    const guest = await open(createLogIdentity(), 'acct:visitor')
    const ops = []
    for (const text of ['a', 'b', 'c']) { clock.t += 10; ops.push(await guest.write('book', 'sign', text)) }
    // Locally first: all three show, provisionally
    expect(await texts(guest)).toEqual(['a', 'b', 'c'])
    await guest.sync()
    await guest.session.requeueQuotaWrites()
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
    expect(await ops[2]!.finalized()).toMatchObject({ outcome: 'accepted' })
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
    // The same command, by the first fact's id (it named none of its own)
    expect(back.session.knownFact('app', revised.opId)!.commandId).toBe(third.opId)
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
    expect(await op.finalized()).toMatchObject({ outcome: 'accepted' })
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
  // a kept engine at most 64 facts back, from the start, or from the fold kept across reopen. Each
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
      return { root: engine.computeStateRoot(), outcomes, book: await texts(app), quota: ids.filter(id => app.session.refusalOf(id)?.code === 'quota') }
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
        await app.sync()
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
    for (const c of owned.history({ final: true }).commands) {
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
    expect(parseGuestWrites({ who: 'anyone', topics: null, limits: { windowMs: 1_000, newKeyMs: 10_000, perNewKey: 2 } })).not.toBeNull()
    expect(parseGuestWrites({ who: 'anyone', topics: null, limits: { windowMs: 1_000, newKeyMs: 10_001 } })).toBeNull()
    expect(parseGuestWrites({ who: 'anyone', topics: null, limits: { newKeyMs: 600_000 } })).not.toBeNull()
    expect(parseGuestWrites({ who: 'anyone', topics: null, limits: { newKeyMs: 600_001 } })).toBeNull()
  })
})
