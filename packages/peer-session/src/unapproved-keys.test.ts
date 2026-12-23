import { SIGNED_IN } from '@chronolog/authority'
import { signFact } from '@chronolog/kernel'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { credentialPart, guestContentStanding } from './datalog-authority.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import { createLog, createLogIdentity, encryptFactForGroup, LogService, LogSession, type LogPrincipalIdentity } from './log-session.js'

/** Counts the writes the program takes and names who made the last one. */
const BOOK = `export default {
  reduce(state, tx) {
    return { ok: true, state: { n: ((state && state.n) || 0) + 1, last: tx.guest === undefined ? 'member' : 'guest' } }
  },
  query(state) { return state }
}`
const GROUP = 'a'.repeat(64)
const OWNER = 'acct:owner'

interface Book { readonly n: number; readonly last?: string }

/** A page of the owner's account that holds every join for approval, its program bound, and a reader of it on another device. */
async function page(options: { readonly private?: boolean; readonly grants?: { subject: string; role: string; target: string }[] } = {}) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const [owner, reader] = [createLogIdentity(), createLogIdentity()]
  const genesis = await createLog(host, {
    finality: notaryPolicy(host.info().anchorKeyHex, { slackMs: 60_000, intervalMs: 0 }),
    creator: owner, creatorAccountId: OWNER, grants: options.grants ?? [], trustedIssuers: [host.identity.publicKeyHex],
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['book'], ...(options.private === true ? { privacy: { content: { group: GROUP } } } : {}) }],
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(BOOK), [], 'public')}`
  expect((await setup.bindTopic({ domain: 'app', topic: 'book', module, initialState: { n: 0 } })).ok).toBe(true)
  const open = async (identity: LogPrincipalIdentity) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await app.sync()
    return app
  }
  const a = await open(owner)
  await a.setAdmissionMode('approval')
  await a.setApprovalScope('every')
  await a.admitMember({ principalHex: reader.publicKeyHex, role: 'reader', wrapKeyHex: Buffer.from(reader.wrapPublicKey).toString('hex') })
  await a.write('book', 'sign', 0)
  await a.sync()
  const b = await open(reader)
  const attest = (id: LogPrincipalIdentity) => host.issueJoinAttestation(genesis.logId, { deviceHex: id.publicKeyHex, accountId: OWNER, issuedAtMs: Date.now() })
  /** A write of `id` that carries its sign-in, as it would go out beside any join. */
  const write = (id: LogPrincipalIdentity, epoch?: number) => signFact({
    v: 1, author: id.publicKey, authorTime: Date.now(), target: { kind: 'log', logId: genesis.logId }, label: options.private === true ? GROUP : 'public',
    ...(epoch !== undefined ? { epoch } : {}),
    parts: [{ kind: 'command', topic: 'book', command: 'sign', input: 1 }, credentialPart(OWNER, attest(id))], nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)),
  }, id.signingSeed)
  const book = (app: LogApplicationSession) => app.query<Book>('book', null)
  return { host, genesis, owner, open, a, b, attest, write, book, close: async () => { for (const s of [a, b]) await s.close() } }
}

describe('a key nobody approved, on a page that holds every join for approval', () => {
  it('has the standing of a guest on every device; approved, it writes as its account', async () => {
    const p = await page()
    const fresh = createLogIdentity()
    const fact = p.write(fresh)
    for (const app of [p.a, p.b]) {
      await app.session.ingestPeerFacts('app', [fact])
      expect(await p.book(app)).toEqual({ n: 1, last: 'member' })
    }
    // The same person's device, once it is let in
    const phone = createLogIdentity()
    const c = await p.open(phone)
    await c.join({ accountId: OWNER, attestation: p.attest(phone) })
    expect(c.isWriter()).toBe(false)
    await p.a.sync()
    await p.a.approveJoin(phone.publicKeyHex)
    await c.sync()
    await c.write('book', 'sign', 2)
    await c.sync()
    for (const app of [p.a, p.b]) {
      await app.sync()
      expect(await p.book(app)).toEqual({ n: 2, last: 'member' })
    }
    await c.close()
    await p.close()
  }, 180_000)

  it('is a guest in a private domain too, whoever sealed its write', async () => {
    const p = await page({ private: true })
    const held = p.b.session.getGroupKey(GROUP)!
    const fresh = createLogIdentity()
    const envelope = await encryptFactForGroup({ fact: p.write(fresh, held.epoch), authorSigningSeed: fresh.signingSeed, groupKey: held.key, epoch: held.epoch })
    for (const app of [p.a, p.b]) {
      await app.session.ingestPeerEnvelopes('app', [envelope])
      expect(await p.book(app)).toEqual({ n: 1, last: 'member' })
    }
    await p.close()
  }, 180_000)

  it('is sealed no keys and uploads nothing while it waits', async () => {
    const p = await page({ private: true })
    const waiting = createLogIdentity()
    const c = await p.open(waiting)
    await c.join({ accountId: OWNER, attestation: p.attest(waiting) })
    for (const app of [p.a, p.b, p.a, c]) await app.sync()
    expect(p.a.joinRequests().map(r => r.principalHex)).toEqual([waiting.publicKeyHex])
    expect(p.a.members().map(m => m.principalHex)).not.toContain(waiting.publicKeyHex)
    expect(c.session.getGroupKey(GROUP)).toBeNull()
    expect(await c.session.listLockboxes(waiting.publicKeyHex).catch(() => [])).toEqual([])
    const regs = p.a.session.authority!.latest().registers
    expect(guestContentStanding(authorityGenesisOf(p.genesis), regs, waiting.publicKeyHex, { accountId: OWNER, ...p.attest(waiting) }, Date.now())).toBeUndefined()
    // Let in, it is sealed the group's key like any member
    await p.a.approveJoin(waiting.publicKeyHex)
    await c.sync()
    expect(c.session.getGroupKey(GROUP)).not.toBeNull()
    await c.close()
    await p.close()
  }, 180_000)

  it('writes as a guest where a topic is open to every sign-in, and a role on the page waits for approval', async () => {
    const p = await page()
    await p.a.grant({ subject: SIGNED_IN, role: 'writer', target: 'page' })
    const fresh = createLogIdentity()
    await p.b.sync()
    for (const app of [p.a, p.b]) {
      await app.session.ingestPeerFacts('app', [p.write(fresh)])
      expect((await p.book(app)).last).toBe('member')
      expect((await p.book(app)).n).toBe(1)
    }
    await p.a.grant({ subject: SIGNED_IN, role: 'writer', target: 'topic:book' })
    await p.b.sync()
    const open = p.write(fresh)
    for (const app of [p.a, p.b]) {
      await app.session.ingestPeerFacts('app', [open])
      expect(await p.book(app)).toEqual({ n: 2, last: 'guest' })
    }
    await p.close()
  }, 180_000)
})
