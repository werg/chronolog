/**
 * A signature check that this device could not carry out is no answer: nothing is refused for it and nothing is recorded, what was taken
 * before it stays whole, and the same thing is taken when it comes again.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { CLAIM_FORMAT, clearMLDSA65Memo, DEFAULT_RUNTIME_MANIFEST, HostFaultError, verifyClaim, type SignedClaim } from '@chronolog/protocol'
import { signOuterNoticeHeader, verifyEnvelopeOuter, verifyOuterNoticeHeader, verifySignedFact, type EncryptedFactEnvelope } from '@chronolog/kernel'
import { QuickJsSandbox, type ReducerInvocationInput } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import type * as Mldsa65 from '../../protocol/src/mldsa65.js'
import { admitAs, AUTHORITY_DOMAIN, createAuthorityFact, signHostRequest, signJoinAttestation, verifyHostRequestSignature } from './datalog-authority.js'
import { anchorStatementHash, signAnchorStatement, verifyAnchorStatement, type AnchorStatement } from './log-anchors.js'
import type { LogApplicationSession } from './log-application.js'
import { LogAuthorityView } from './log-authority-view.js'
import { encodePeerFactMessage, memoryFrameLanePair, PeerFactLink } from './log-peer-facts.js'
import { closePagesAfterEach, meshPage, SECRET } from './log-peer-mesh-fixture.js'
import { createLog, createLogIdentity, LogService, LogSession } from './log-session.js'
import { createBootAuthProof, sealGroupLockbox, verifyBootAuthProof } from './log-session-identity.js'
import { signCheckpointClaim, verifyCheckpointClaim } from './log-signatures.js'
import { encodeLogWire } from './log-wire.js'

/** How many more checks this device can make before it fails; the module sits under every caller. */
const device = vi.hoisted(() => ({ checks: Infinity }))
vi.mock('../../protocol/src/mldsa65.js', async original => {
  const real = await original<typeof Mldsa65>()
  const { HostFaultError } = await import('../../protocol/src/errors.js')
  return {
    ...real,
    mldsa65Verify: (...args: Parameters<typeof real.mldsa65Verify>) => {
      if (device.checks <= 0) throw new HostFaultError('no memory')
      device.checks--
      return real.mldsa65Verify(...args)
    },
  }
})
/** From now on, only so many signatures can be checked, and none is remembered. */
function failAfter(checks: number): void { clearMLDSA65Memo(); device.checks = checks }
const recover = (): void => { device.checks = Infinity }

afterEach(recover)
closePagesAfterEach()

describe('a signature that this device could not check', () => {
  it('is neither good nor bad, whoever asks', () => {
    const me = createLogIdentity(), logId = 'ab'.repeat(32), now = 1_700_000_000_000
    const signer = { publicKey: me.publicKey, signingSeed: me.signingSeed }
    const statement = signAnchorStatement(me, { logId, domain: 'feed', seq: 0, prev: null, atMs: now, covers: [] })
    const claim = signCheckpointClaim(signer, { logId, domain: 'feed', throughMs: now, stateRoot: 'cd'.repeat(32) })
    const request = signHostRequest({ action: 'pull', logId, body: {}, issuedAtMs: now, signer })
    const proof = createBootAuthProof(me, logId, 'nonce', now)
    const notice = signOuterNoticeHeader({ v: 1, factHash: 'ab'.repeat(32), group: 'default', epoch: 1, viewHash: 'cd'.repeat(32), tags: [], signer: me.publicKey }, me.signingSeed)
    const fact = createAuthorityFact({ logId, author: me, authorTimeMs: now, assertions: admitAs(createLogIdentity().publicKeyHex, 'reader') })
    const envelope: EncryptedFactEnvelope = { v: 1, format: 'chronolog-enc-fact/v1', target: { kind: 'log', logId }, label: 'default', epoch: 1, author: me.publicKey, authorTime: now, ciphertext: utf8('x'), authorSignature: new Uint8Array(3309) }
    const signed: SignedClaim = { payload: { format: CLAIM_FORMAT, kind: 'audit', outputRef: `cas:sha256-${'ab'.repeat(32)}`, verdict: 'approved' }, signer: me.publicKeyHex, signature: '00'.repeat(3309) }
    const askers: [string, () => unknown, unknown][] = [
      ['anchor', () => verifyAnchorStatement(statement), true],
      ['checkpoint', () => verifyCheckpointClaim(claim), true],
      ['request', () => verifyHostRequestSignature(request), true],
      ['boot', () => verifyBootAuthProof(logId, proof), true],
      ['notice', () => verifyOuterNoticeHeader(notice), true],
      ['fact', () => verifySignedFact(fact), true],
      ['envelope', () => verifyEnvelopeOuter(envelope).ok, false],
      ['claim', () => verifyClaim(signed), false],
    ]
    for (const [name, ask, answer] of askers) {
      recover()
      clearMLDSA65Memo()
      expect([name, ask()]).toEqual([name, answer])
      failAfter(0)
      expect(ask, name).toThrow(HostFaultError)
    }
  })

  it('ends a reducer call, whatever the program catches', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const program = `import { verifyMLDSA65 } from 'chronolog:crypto';
      export default { reduce() { try { return { ok: true, state: verifyMLDSA65('00'.repeat(1952), 'm', '00'.repeat(3309)) } } catch { return { ok: true, state: 'caught' } } } }`
    const module = await cas.put(utf8(program), [], 'private')
    const input: ReducerInvocationInput = {
      imports: { 'app/m': `cas:sha256-${module}` }, builtins: DEFAULT_RUNTIME_MANIFEST.builtins, moduleSpecifier: 'app/m', exportName: 'default', logId: 'ab'.repeat(32),
      method: 'reduce', state: null, payload: null, tx: { opId: '0'.repeat(64), author: '1'.repeat(3904), authorTimestampMs: 5, operationId: 'op' }, topics: {}, cas,
      casPartition: 'private', readOnly: false, executionState: null, publicOnly: false, maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 200_000,
    }
    const call = () => new QuickJsSandbox().invoke(input)
    failAfter(0)
    await expect(call()).rejects.toThrow(HostFaultError)
    recover()
    expect(await call()).toMatchObject({ ok: true, value: { ok: true, state: false } })
  })
})

describe('the authority view', () => {
  it('holds nothing of a fold it could not finish, and folds the same facts when they come again', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity(), issuer = createLogIdentity()
    const genesis = await createLog(service, { creator: owner, trustedIssuers: [issuer.publicKeyHex], domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['feed'] }] })
    const base = (await service.pullAfter(genesis.logId, AUTHORITY_DOMAIN, '')).entries.flatMap(e => e.publicFact ?? [])
    const t = Math.max(Date.now(), ...base.map(f => f.authorTime ?? 0))
    const join = (n: number) => {
      const guest = createLogIdentity(), body = { accountId: `account-${n}`, issuedAtMs: t, expiresAtMs: t + 60_000 }
      return createAuthorityFact({
        logId: genesis.logId, author: guest, authorTimeMs: t + n,
        assertions: [{ relation: 'join', issuerHex: issuer.publicKeyHex, ...body, signatureHex: signJoinAttestation(issuer.signingSeed, { logId: genesis.logId, deviceHex: guest.publicKeyHex, ...body }) }],
      })
    }
    const joins = [join(1), join(2), join(3)]
    const view = new LogAuthorityView(genesis)
    view.ingest(base)
    const before = encodeLogWire(view.latest().registers.toRecord())
    failAfter(1)
    expect(() => view.ingest(joins)).toThrow(HostFaultError)
    expect(view.size).toBe(base.length)
    expect(encodeLogWire(view.latest().registers.toRecord())).toBe(before)
    recover()
    expect(view.ingest(joins)).toBe(3)
    const whole = new LogAuthorityView(genesis)
    whole.ingest([...base, ...joins])
    expect(encodeLogWire(view.latest().registers.toRecord())).toBe(encodeLogWire(whole.latest().registers.toRecord()))
    expect(encodeLogWire(view.latest().registers.toRecord())).not.toBe(before)
    expect(view.latest().evaluation).toEqual(whole.latest().evaluation)
  })
})

describe('a private entry', () => {
  it('that this device could not decrypt is not junk: it is taken at the next sync', async () => {
    const page = await meshPage(2, { mesh: false })
    const [a, b] = page.apps as [LogApplicationSession, LogApplicationSession]
    await b.sync()
    for (const text of ['one', 'two']) await a.write('notes', 'add', text)
    await a.sync()
    const ids = a.session.peerItems('secret').map(i => i.id)
    const held = (): number => b.session.peerItems('secret').filter(i => ids.includes(i.id)).length
    expect(ids.length).toBeGreaterThanOrEqual(2)
    const before = held()
    const real = crypto.subtle.decrypt.bind(crypto.subtle)
    for (const error of [new DOMException('the key store is gone', 'UnknownError'), new TypeError('no such parameter'), new RangeError('Array buffer allocation failed')]) {
      let asked = 0
      crypto.subtle.decrypt = () => { asked++; return Promise.reject(error) }
      try {
        await expect(b.session.syncWithHost()).rejects.toThrow(HostFaultError)
      } finally {
        crypto.subtle.decrypt = real
      }
      expect(asked).toBeGreaterThan(0)
      expect(b.session.invalidEntries()).toEqual([])
      expect(held()).toBe(before)
    }
    await b.sync()
    expect(held()).toBe(ids.length)
    expect(await b.query('notes', null)).toEqual(await a.query('notes', null))
    expect(b.session.invalidEntries()).toEqual([])
  }, 120_000)
})

describe('a key a linked member hands over', () => {
  it('that this device could not open is taken when it comes again', async () => {
    const page = await meshPage(2, { mesh: false, writers: 1 })
    const identity = page.identities[1]!, logId = page.apps[1]!.session.logId
    const { genesis } = await page.service.boot({ logId })
    const session = new LogSession({ logId, identity, host: page.service, domains: genesis.domains })
    await session.bootFromHost()
    expect(session.getGroupKey(SECRET)).toBeNull()
    const box = await sealGroupLockbox({
      logId, group: SECRET, epoch: 1, epochKey: page.secretKey, recipientPublicKeyHex: identity.publicKeyHex, recipientWrapPublicKey: identity.wrapPublicKey,
    })
    const real = crypto.subtle.decrypt.bind(crypto.subtle)
    crypto.subtle.decrypt = () => Promise.reject(new DOMException('the key store is gone', 'UnknownError'))
    try {
      await expect(session.ingestPeerLockboxes([box])).rejects.toThrow(HostFaultError)
    } finally {
      crypto.subtle.decrypt = real
    }
    expect(session.lockboxFailures.size).toBe(0)
    expect(await session.ingestPeerLockboxes([box])).toEqual({ opened: 1, rejected: 0 })
    expect(session.getGroupKey(SECRET)?.key).toEqual(page.secretKey)
  }, 60_000)
})

describe('what a peer sends', () => {
  it('is taken as far as it was checked, and the rest when it comes again', async () => {
    const page = await meshPage(2, { mesh: false })
    const [a, b] = page.apps as [LogApplicationSession, LogApplicationSession]
    for (const text of ['one', 'two', 'three']) await a.write('feed', 'add', text)
    await a.sync()
    const ids = a.session.peerItems('feed').map(i => i.id)
    const { facts } = await a.session.peerFacts('feed', ids)
    expect(facts).toHaveLength(3)
    const held = (): number => b.session.peerItems('feed').filter(i => ids.includes(i.id)).length
    failAfter(1)
    await expect(b.session.ingestPeerFacts('feed', facts)).rejects.toThrow(HostFaultError)
    expect(held()).toBe(1)

    // A link that hears of it ends, and holds nothing against the peer
    const heard: Error[] = []
    const [mine, theirs] = memoryFrameLanePair()
    const stop = new AbortController()
    const link = new PeerFactLink({ session: b.session, lane: mine, peerMayRead: () => true, selfReads: () => true, initiator: false, signal: stop.signal, onViolation: e => heard.push(e) })
    link.start()
    failAfter(0)
    await theirs.send(encodePeerFactMessage({ v: 2, t: 'facts', d: 'feed', facts }))
    await expect.poll(() => heard.length, { timeout: 5_000 }).toBe(1)
    expect(heard[0]).toBeInstanceOf(HostFaultError)
    expect(link.stats.rejected).toBe(0)
    stop.abort()

    recover()
    expect(await b.session.ingestPeerFacts('feed', facts)).toMatchObject({ accepted: ids, rejected: 0 })
    expect(held()).toBe(3)

    // Statements of a signer: one after the other
    const statements: AnchorStatement[] = []
    for (let seq = 0; seq < 3; seq++) {
      const last = statements.at(-1)
      statements.push(signAnchorStatement(a.identity, { logId: a.logId, domain: 'feed', seq, prev: last === undefined ? null : anchorStatementHash(last), atMs: Date.now(), covers: [] }))
    }
    const count = (): number => b.session.anchorStatements('feed').filter(s => s.signer === a.publicKeyHex).length
    failAfter(2)
    await expect(b.session.ingestPeerAnchors('feed', statements)).rejects.toThrow(HostFaultError)
    expect(count()).toBe(2)
    recover()
    expect(await b.session.ingestPeerAnchors('feed', statements)).toMatchObject({ rejected: 0 })
    expect(count()).toBe(3)
  }, 120_000)
})
