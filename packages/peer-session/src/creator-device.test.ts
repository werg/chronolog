/** The device that made a page is one of its person's devices: they remove it like the others. */
import { hexToBytes, type PrincipalId } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { AUTHORITY_DOMAIN, createAuthorityEntry, delegationViewEntries, delegationViewRoot, signHostRequest, type AuthorityAssertion, type DelegationGrant } from './datalog-authority.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { activateForeignImport, createLog, createLogIdentity, LogService, publishExportedView, type BootResponse, type LogPrincipalIdentity } from './log-session.js'
import { signExportedViewCutQuorum, signQuorumRotationCert, verifyExportedViewCutQuorum, type ExportedViewCutQuorumAuth } from './log-signatures.js'
import { encodeLogValue } from './log-wire.js'
import { handIn } from './entries.fixture.js'

const [ADA, BEN] = ['acct:ada', 'acct:ben']
const codeOf = (p: Promise<unknown>): Promise<string> => p.then(() => 'done', (e: { code?: string; message: string }) => e.code ?? e.message)

/** Ada's page, made on `laptop`; her phone and Ben's device (an owner too) came in by signing in. */
async function page(options: { readonly creatorAccount?: boolean; readonly every?: boolean; readonly slackMs?: number } = {}) {
  const service = createLogIdentity()
  const host = new LogService({ identity: service, store: new MemoryBytesStore() })
  const laptop = createLogIdentity()
  const genesis = await createLog(host, {
    finality: notaryPolicy(host.info().voterId, { slackMs: options.slackMs ?? 60_000, intervalMs: 0 }), creator: laptop, ...(options.creatorAccount === false ? {} : { creatorAccountId: ADA }), grants: [],
    trustedIssuers: [service.publicKeyHex], domains: [{ domain: 'app', isDefaultDomain: true, topics: ['book'] }],
  })
  const open = async (identity: LogPrincipalIdentity, on: LogService = host) => {
    const app = await LogApplicationSession.open({ genesis, identity, host: on, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await app.sync()
    return app
  }
  const a = await open(laptop)
  const does = async (app: LogApplicationSession, ...assertions: AuthorityAssertion[]) => {
    const r = await app.session.submitAuthority(assertions)
    return r.ok ? 'done' : r.code
  }
  expect(await does(a, ...[ADA, BEN].map(who => ({ relation: 'grant', subject: `acct:${who}`, role: 'owner', target: 'page' }) as const))).toBe('done')
  const signIn = async (accountId: string, identity = createLogIdentity()) => {
    const app = await open(identity)
    await app.join({ accountId, attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: identity.publicKeyHex, accountId, issuedAtMs: Date.now() }) })
    return app
  }
  const phoneIdentity = createLogIdentity(), phone = await signIn(ADA, phoneIdentity), ben = await signIn(BEN)
  if (options.every === true) expect(await does(a, { relation: 'admission_mode', mode: 'approval' }, { relation: 'approval_scope', scope: 'every' })).toBe('done')
  for (const app of [a, phone]) await app.sync()
  const remove: AuthorityAssertion = { relation: 'revoke_device', principalHex: laptop.id }
  const isIn = async (app: LogApplicationSession) => { await app.sync(); return app.members().some(m => m.principalHex === laptop.id) }
  const close = async (...more: LogApplicationSession[]) => { for (const app of [a, phone, ben, ...more]) await app.close() }
  return { host, service, genesis, laptop, phoneIdentity, a, phone, ben, open, does, signIn, remove, isIn, close }
}

describe('the device that made the page', () => {
  it('goes on the word of another device of its account, of nobody else, and does not come back', async () => {
    const p = await page()
    expect([p.phone.isMember(), p.ben.can('admin')]).toEqual([true, true])
    expect(await p.does(p.ben, p.remove)).toBe('AUTHORITY_UNAUTHORIZED')
    expect(await p.does(p.ben, { relation: 'ban', subject: `pid:${p.laptop.id}`, banned: true })).not.toBe('done')
    await p.phone.removeDevice(p.laptop.publicKeyHex)
    expect([await p.isIn(p.phone), await p.isIn(p.ben), p.phone.can('admin')]).toEqual([false, false, true])
    await p.a.sync()
    // It neither writes, nor lets itself in, nor signs in again; and nobody else brings it back
    expect(p.a.isMember()).toBe(false)
    expect((await p.a.write('book', 'sign', 1).then(w => w.finalized())).outcome).toBe('rejected')
    const admit: AuthorityAssertion = { relation: 'admit', principalHex: p.laptop.id }
    expect(await p.does(p.a, admit)).not.toBe('done')
    expect(await codeOf(p.a.join({ accountId: ADA, attestation: p.host.issueJoinAttestation(p.genesis.logId, { deviceHex: p.laptop.id, accountId: ADA, issuedAtMs: Date.now() }) }))).not.toBe('done')
    for (const app of [p.phone, p.ben]) expect(await p.does(app, admit)).toBe('AUTHORITY_UNAUTHORIZED')
    expect(await codeOf(p.a.publishDelegationView([{ accountId: ADA, role: 'admin' }]))).not.toBe('done')
    expect([await p.isIn(p.phone), await p.isIn(p.ben)]).toEqual([false, false])
    await p.close()
  }, 180_000)

  it('goes on the word of its account\'s Home keyring, not of a keyring for something else, nor of another\'s', async () => {
    const p = await page()
    const [home, code, bens, nobodys] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]
    expect((await p.a.enrollKeyring(home, { scope: 'home', role: 'owner' })).accountId).toBe(ADA)
    expect((await p.a.enrollKeyring(code, { scope: 'recovery', role: 'owner' })).accountId).toBe(ADA)
    // Ben's device and the phone are here on the sign-in's word alone: what they enroll is nobody's
    expect((await p.ben.enrollKeyring(bens, { scope: 'home', role: 'owner' })).accountId).toBe(null)
    expect((await p.phone.enrollKeyring(nobodys, { scope: 'recovery', role: 'owner' })).accountId).toBe(null)
    for (const k of [code, bens, nobodys]) { const app = await p.open(k); expect(await p.does(app, p.remove)).toBe('AUTHORITY_UNAUTHORIZED'); await app.close() }
    const h = await p.open(home)
    await h.removeDevice(p.laptop.publicKeyHex)
    expect(await p.isIn(p.phone)).toBe(false)
    await p.close(h)
  }, 180_000)

  it('goes on the word of the Home keyring that a device here by sign-in alone enrolled, not where every device is approved', async () => {
    for (const every of [false, true]) {
      const p = await page(), home = createLogIdentity()
      expect((await p.phone.enrollKeyring(home, { scope: 'home', role: 'owner' })).accountId).toBe(null)
      if (every) expect(await p.does(p.a, { relation: 'admission_mode', mode: 'approval' }, { relation: 'approval_scope', scope: 'every' })).toBe('done')
      const h = await p.open(home)
      expect(await p.does(h, p.remove)).toBe(every ? 'AUTHORITY_UNAUTHORIZED' : 'done')
      expect(await p.isIn(p.phone)).toBe(every)
      await p.close(h)
    }
  }, 180_000)

  it('stays where the page approves every device, or names no account for its creator', async () => {
    for (const options of [{ every: true }, { creatorAccount: false }]) {
      const p = await page(options)
      for (const app of [p.phone, p.ben]) expect(await p.does(app, p.remove), JSON.stringify(options)).toBe('AUTHORITY_UNAUTHORIZED')
      await p.close()
    }
  }, 180_000)

  it('gone, leaves the owner grant to its account\'s devices, and never to another owner', async () => {
    const p = await page()
    const grant = { subject: `acct:${ADA}`, role: 'owner', target: 'page' } as const
    const change: AuthorityAssertion = { relation: 'revoke_grant', ...grant }
    for (const app of [p.phone, p.ben]) expect(await p.does(app, change)).toBe('AUTHORITY_UNAUTHORIZED')
    // Not with the removal in one fact either
    expect(await p.does(p.phone, p.remove, change)).toBe('AUTHORITY_UNAUTHORIZED')
    expect(await p.isIn(p.phone)).toBe(true)
    await p.phone.removeDevice(p.laptop.publicKeyHex)
    await p.ben.sync()
    expect(await p.does(p.ben, change)).toBe('AUTHORITY_UNAUTHORIZED')
    expect(await p.does(p.ben, { relation: 'grant', ...grant, untilMs: Date.now() + 60_000 })).toBe('AUTHORITY_UNAUTHORIZED')
    expect(await p.does(p.phone, change)).toBe('done')
    await p.close()
  }, 180_000)

  it('gone, neither opens nor drops a restore of the page', async () => {
    const p = await page()
    const logId = p.genesis.logId
    await p.phone.removeDevice(p.laptop.publicKeyHex)
    const authority = await p.host.pullAfter(logId, AUTHORITY_DOMAIN, '')
    const other = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const request = (step: 'begin' | 'records' | 'complete' | 'abort', by: LogPrincipalIdentity) => signHostRequest({ to: other.address, action: 'restore_log', logId, body: { step }, issuedAtMs: Date.now(), signer: by })
    await other.beginRestore({ genesis: p.genesis, request: request('begin', p.laptop) })
    await other.restoreRecords(logId, { domain: AUTHORITY_DOMAIN, entries: authority.entries, keys: authority.keys }, request('records', p.laptop))
    await expect(other.completeRestore(logId, request('complete', p.laptop))).rejects.toThrow(/RESTORE_UNAUTHORIZED/u)
    await expect(other.abortRestore(logId, request('abort', p.laptop))).rejects.toThrow(/RESTORE_UNAUTHORIZED/u)
    await other.completeRestore(logId, request('complete', p.phoneIdentity))
    expect((await other.genesisOf(logId)).logId).toBe(logId)
    await p.close()
  }, 180_000)
})

describe('a list other pages follow', () => {
  const viewName = 'home/delegation'
  const list = (...roles: [string, DelegationGrant['role']][]): DelegationGrant[] => roles.map(([accountId, role]) => ({ accountId, role }))
  /** Ada's Home, and a page of another service that follows its list. */
  async function homes(options: Parameters<typeof page>[0] = {}, slackMs = 1_500) {
    const home = await page(options), other = await page({ slackMs })
    await home.a.publishDelegationView(list([ADA, 'admin'], [BEN, 'writer']), { viewName })
    await other.a.importView({ alias: 'home', sourceHost: home.host, sourceLogId: home.genesis.logId, viewName })
    const follow = async () => { await other.a.importView({ alias: 'home', sourceHost: home.host }); return [...other.a.session.authority!.latest().registers.imports.get('home')!.grants!.values()].map(g => g.accountId) }
    const signers = () => other.a.session.authority!.latest().registers.imports.get('home')!.quorum
    return { home, other, follow, signers, close: async () => { await home.close(); await other.close() } }
  }
  /** Take the devices Ben's account has here out of the owners, so that the sets below are Ada's. */
  const adasOnly = async (home: Awaited<ReturnType<typeof page>>) => {
    expect(await home.does(home.a, { relation: 'revoke_grant', subject: `acct:${BEN}`, role: 'owner', target: 'page' })).toBe('done')
    await home.phone.sync()
  }

  it('is signed on by the phone once the laptop took it in, also after the laptop is gone, and takes a role away', async () => {
    const h = await homes()
    await adasOnly(h.home)
    const { a: laptop, phone } = h.home, both = [laptop.id, phone.id].sort()
    // The laptop's first publication took the phone in. A device that came later says that no signer did, and changes nothing
    const tablet = await h.home.signIn(ADA)
    expect(await codeOf(tablet.publishDelegationView(list([ADA, 'admin']), { viewName }))).toBe('VIEW_SIGNER_REQUIRED')
    expect(await codeOf(tablet.updateViewSigners(viewName))).toBe('VIEW_SIGNER_REQUIRED')
    await phone.updateViewSigners(viewName, { without: tablet.publicKeyHex })
    await phone.removeDevice(tablet.publicKeyHex)
    await tablet.close()
    for (const app of [laptop, phone]) expect(await app.updateViewSigners(viewName)).toEqual({ changed: false, signers: both })
    expect(await h.follow()).toEqual([ADA, BEN])
    // The phone signs the set without the laptop, removes it, and goes on alone
    expect(await phone.updateViewSigners(viewName, { without: laptop.id })).toEqual({ changed: true, signers: [phone.id] })
    await phone.removeDevice(laptop.publicKeyHex)
    expect(await phone.updateViewSigners(viewName)).toEqual({ changed: false, signers: [phone.id] })
    await phone.publishDelegationView(list([ADA, 'admin']), { viewName })
    expect(await h.follow()).toEqual([ADA])
    expect(h.signers()).toMatchObject({ signers: [phone.id], threshold: 1 })
    // What the laptop signs now counts neither here nor, carried past Home's service, on the page
    await laptop.sync()
    expect(await codeOf(laptop.publishDelegationView(list([ADA, 'admin'], [BEN, 'admin']), { viewName }))).not.toBe('done')
    const now = h.signers().authoritySeq
    for (const authoritySeq of [0, now - 1, now]) {
      const cut = signExportedViewCutQuorum([h.home.laptop], { logId: h.home.genesis.logId, domain: 'app', viewName, cutTimeMs: Date.now(), viewRoot: delegationViewRoot(viewName, list([BEN, 'admin'])), authoritySeq })
      expect(await h.other.does(h.other.a, { relation: 'import', alias: 'home', sourceLogId: h.home.genesis.logId, viewName, cut })).toBe('AUTHORITY_MALFORMED')
    }
    await h.close()
  }, 180_000)

  it('ends at the right set when two devices call at once', async () => {
    const h = await homes()
    const { a: laptop, phone, ben } = h.home, all = [laptop, phone, ben].map(x => x.id).sort()
    await laptop.updateViewSigners(viewName)
    const tablet = await h.home.signIn(ADA), now = [...all, tablet.id].sort()
    const done = await Promise.all([laptop, phone, ben].map(app => app.updateViewSigners(viewName)))
    expect(done.map(d => d.signers)).toEqual([now, now, now])
    // Also while one publishes
    await tablet.removeDevice(ben.publicKeyHex)
    await Promise.all([laptop.updateViewSigners(viewName), phone.publishDelegationView(list([ADA, 'admin']), { viewName }), tablet.updateViewSigners(viewName)])
    const rest = now.filter(k => k !== ben.id)
    expect(await tablet.updateViewSigners(viewName)).toEqual({ changed: false, signers: rest })
    expect(await h.follow()).toEqual([ADA])
    expect(h.signers()?.signers).toEqual(rest)
    await tablet.close(); await h.close()
  }, 180_000)

  it('is not handed to a set the log does not give', async () => {
    const h = await homes()
    const { a: laptop, phone, ben, host, genesis } = h.home, logId = genesis.logId, stranger = createLogIdentity()
    const all = [laptop, phone, ben].map(x => x.id)
    /** What a changed program on the laptop would publish. */
    const step = async (nextSigners: PrincipalId[], options: { seq?: number; threshold?: number; steps?: number } = {}) => {
      const view = await host.readExportedView(logId, viewName, { limit: 1 }), cutTimeMs = Math.max(Date.now(), view.cutTimeMs + 1), seq = view.quorumState!.authoritySeq
      const steps = options.steps ?? 1
      const rotationChain = Array.from({ length: steps }, (_, i) => signQuorumRotationCert([h.home.laptop], { logId, authoritySeq: seq + 1 + i, nextSigners: i === steps - 1 ? nextSigners : all, nextThreshold: options.threshold ?? 1, effectiveAtMs: cutTimeMs }))
      const cut = signExportedViewCutQuorum([h.home.laptop], { logId, domain: 'app', viewName, cutTimeMs, viewRoot: view.viewRoot, authoritySeq: seq + steps, rotationChain })
      const body = { domain: 'app', viewName, changes: { set: [], removed: [] }, keyMode: 'order-keyed' as const, cut }
      return host.publishExportedView(logId, signHostRequest({ to: host.address, action: 'publish_export', logId, body, issuedAtMs: Date.now(), signer: h.home.laptop })).then(() => 'done', (e: Error) => e.message.split(':')[0])
    }
    expect(await step([...all, stranger.id])).toBe('EXPORT_SIGNERS_INVALID')
    expect(await step([laptop.id, stranger.id])).toBe('EXPORT_SIGNERS_INVALID')
    expect(await step([laptop.id])).toBe('EXPORT_SIGNERS_INVALID')
    expect(await step(all, { steps: 2 })).toBe('EXPORT_SIGNERS_INVALID')
    expect(await step(all, { threshold: 2 })).not.toBe('done')
    // Without one device, only by whoever may remove it: the laptop its own account's phone, or Ben's as an owner
    expect(await step([laptop.id, ben.id])).toBe('done')
    expect(await laptop.updateViewSigners(viewName)).toMatchObject({ changed: true })
    // Ben may not remove the laptop that made the page, so he does not leave it out either
    expect(await codeOf(ben.updateViewSigners(viewName, { without: laptop.id }))).toMatch(/EXPORT_SIGNERS_INVALID/u)
    await h.close()
  }, 180_000)

  it('broken off between the new set and the removal, is made good by another device', async () => {
    const h = await homes()
    await adasOnly(h.home)
    const { a: laptop, phone } = h.home, tablet = await h.home.signIn(ADA)
    const [l, p, t] = [laptop, phone, tablet].map(x => x.id) as [PrincipalId, PrincipalId, PrincipalId]
    await laptop.updateViewSigners(viewName)
    await phone.updateViewSigners(viewName, { without: l })
    // Not removed after all: the next call takes it in again
    expect(await tablet.updateViewSigners(viewName)).toEqual({ changed: true, signers: [l, p, t].sort() })
    // Removed without the call: the next one leaves it out
    await phone.removeDevice(l)
    expect(await tablet.updateViewSigners(viewName)).toEqual({ changed: true, signers: [p, t].sort() })
    expect(await h.follow()).toEqual([ADA, BEN])
    expect(h.signers()?.signers).toEqual([p, t].sort())
    await tablet.close(); await h.close()
  }, 180_000)

  it('is not signed by a removed device that another publication took in again before the removal', async () => {
    const h = await homes()
    await adasOnly(h.home)
    const { a: laptop, phone } = h.home, tablet = await h.home.signIn(ADA)
    const [l, p, t] = [laptop, phone, tablet].map(x => x.id) as [PrincipalId, PrincipalId, PrincipalId]
    await laptop.updateViewSigners(viewName)
    // The tablet publishes between the new set and the removal
    const submit = phone.session.submitAuthority.bind(phone.session)
    let between: readonly string[] = []
    phone.session.submitAuthority = async (...args) => {
      if (args[0].some(a => a.relation === 'revoke_device')) {
        expect((await h.home.host.readExportedView(h.home.genesis.logId, viewName, { limit: 1 })).quorumState!.signers).not.toContain(l)
        between = (await tablet.publishDelegationView(list([ADA, 'admin']), { viewName })).quorumState!.signers
      }
      return submit(...args)
    }
    await phone.removeDevice(l, { views: [viewName] })
    expect([between, h.home.genesis.creator]).toEqual([[l, p, t].sort(), l])
    expect((await h.home.host.readExportedView(h.home.genesis.logId, viewName, { limit: 1 })).quorumState!.signers).toEqual([p, t].sort())
    expect(await h.follow()).toEqual([ADA])
    const { authoritySeq } = h.signers()
    for (const seq of [authoritySeq - 1, authoritySeq]) {
      const cut = signExportedViewCutQuorum([h.home.laptop], { logId: h.home.genesis.logId, domain: 'app', viewName, cutTimeMs: Date.now(), viewRoot: delegationViewRoot(viewName, list([BEN, 'admin'])), authoritySeq: seq })
      expect(await h.other.does(h.other.a, { relation: 'import', alias: 'home', sourceLogId: h.home.genesis.logId, viewName, cut })).toBe('AUTHORITY_MALFORMED')
    }
    // A device that is no signer removes nobody by this call
    const late = await h.home.signIn(ADA)
    expect(await codeOf(late.removeDevice(p, { views: [viewName] }))).toBe('VIEW_SIGNER_REQUIRED')
    expect(late.members().map(m => m.principalHex)).toContain(p)
    await tablet.close(); await late.close(); await h.close()
  }, 180_000)

  it('goes on after every device was lost, signed by the recovery code', async () => {
    const h = await homes({ every: true })
    const { a: laptop } = h.home, code = createLogIdentity()
    await laptop.enrollKeyring(code, { scope: 'recovery', role: 'owner' })
    // Not the keyring of a service or of another log, whatever it holds
    const others = [createLogIdentity(), createLogIdentity()], passkey = createLogIdentity()
    await laptop.enrollKeyring(passkey, { scope: 'account', role: 'owner' })
    for (const [i, scope] of ['central', 'home'].entries()) await laptop.enrollKeyring(others[i]!, { scope, role: 'owner' })
    const { signers } = await laptop.updateViewSigners(viewName)
    expect(signers).toEqual(expect.arrayContaining([code.id, passkey.id]))
    for (const k of others) expect(signers).not.toContain(k.id)
    const fresh = await h.home.signIn(ADA)
    expect(await fresh.approveJoinWith(code)).toEqual({ applied: true })
    for (const app of [laptop, h.home.phone]) await fresh.removeDevice(app.publicKeyHex)
    expect(await codeOf(fresh.publishDelegationView(list([ADA, 'admin']), { viewName }))).toBe('VIEW_SIGNER_REQUIRED')
    expect(await fresh.updateViewSigners(viewName, { signer: code })).toMatchObject({ changed: true })
    await fresh.publishDelegationView(list([ADA, 'admin']), { viewName })
    expect(await h.follow()).toEqual([ADA])
    await fresh.close(); await h.close()
  }, 180_000)

  it('names the keys a page knows by number, and refuses every number but the right one', async () => {
    const h = await homes()
    const { a: laptop, phone, ben, host, genesis } = h.home, page = h.other
    const tablet = await h.home.signIn(ADA)
    await laptop.updateViewSigners(viewName); await h.follow()
    await laptop.publishDelegationView(list([ADA, 'admin']), { viewName }); await h.follow()
    await laptop.updateViewSigners(viewName, { without: tablet.publicKeyHex }); await h.follow()
    await laptop.updateViewSigners(viewName); await h.follow()
    // A host relays with no session
    await laptop.publishDelegationView(list([ADA, 'admin'], [BEN, 'writer']), { viewName })
    const latest = await host.readExportedView(genesis.logId, viewName, { limit: 1 })
    await activateForeignImport(page.host, page.genesis.logId, { activator: page.laptop, alias: 'home', sourceLogId: genesis.logId, viewName, held: (await page.host.authorityRegisters(page.genesis.logId)).imports.get('home')!, cut: latest.cut, grants: { set: list([BEN, 'writer']), removed: [] } })
    // Every key but the one that signed is refused, as a wrong signature is
    const view = await host.readExportedView(genesis.logId, viewName, { limit: 1 }), held = h.signers()
    const cut = signExportedViewCutQuorum([h.home.laptop], { logId: genesis.logId, domain: 'app', viewName, cutTimeMs: Date.now(), viewRoot: view.viewRoot, authoritySeq: held.authoritySeq })
    const auth = cut.auth as ExportedViewCutQuorumAuth, right = auth.signers[0]!.key
    const relay = (key: Uint8Array) => page.does(page.a, { relation: 'import', alias: 'home', sourceLogId: genesis.logId, viewName, grants: { set: [], removed: [] }, cut: { ...cut, auth: { ...auth, signers: [{ ...auth.signers[0]!, key }] } } })
    for (const wrong of [phone, createLogIdentity()].map(who => hexToBytes(who.publicKeyHex)).concat(new Uint8Array(0), hexToBytes(laptop.id))) expect(await relay(wrong)).toBe('AUTHORITY_MALFORMED')
    expect(await relay(right)).toBe('done')
    // A step that names nobody, or somebody twice
    const next = [0, 1].map(i => held.signers[i]!), step = signQuorumRotationCert([h.home.laptop], { logId: genesis.logId, authoritySeq: held.authoritySeq + 1, nextSigners: next, nextThreshold: 1, effectiveAtMs: Date.now() })
    const moved = (nextSigners: PrincipalId[]) => verifyExportedViewCutQuorum({ ...cut, auth: { ...auth, authoritySeq: held.authoritySeq + 1, rotationChain: [{ ...step, nextSigners }] } }, held)
    for (const wrong of [[next[0]!, 'x' as PrincipalId], [next[0]!, next[0]!], held.signers.slice(1, 3), next.slice(0, 1), []]) expect(moved(wrong)).toMatchObject({ ok: false, reason: expect.stringMatching(/next quorum|rotation quorum/u) })
    expect(ben.id).not.toBe(phone.id)
    await tablet.close(); await h.close()
  }, 180_000)

  it('is published by a creator who is its only signer with no session and no step', async () => {
    const service = createLogIdentity(), team = createLogIdentity(), other = await page()
    const host = new LogService({ identity: service, store: new MemoryBytesStore() })
    const genesis = await createLog(host, { creator: team, grants: [], domains: [{ domain: 'app', isDefaultDomain: true, topics: ['book'] }] })
    const publish = (...roles: [string, DelegationGrant['role']][]) =>
      publishExportedView(host, genesis.logId, team, { domain: 'app', viewName, entries: delegationViewEntries(list(...roles)), keyMode: 'order-keyed' })
    const grants = () => [...other.a.session.authority!.latest().registers.imports.get('team')!.grants!.values()].map(g => [g.accountId, g.role])
    await publish([ADA, 'admin'], [BEN, 'writer'])
    await other.a.importView({ alias: 'team', sourceHost: host, sourceLogId: genesis.logId, viewName })
    expect(grants()).toEqual([[ADA, 'admin'], [BEN, 'writer']])
    for (const role of ['reader', 'admin'] as const) {
      expect((await publish([ADA, role])).quorumState).toEqual({ authoritySeq: 0, signers: [team.id], threshold: 1 })
      await other.a.importView({ alias: 'team', sourceHost: host })
      expect(grants()).toEqual([[ADA, role]])
    }
    await other.close()
  }, 180_000)

  it('costs a new device with a checkpoint the present set, however often it changed, and the votes of the last window', async () => {
    // Its window is longer than all the changes below take: the worst case, with a vote for each of them after the checkpoint's cut
    const slackMs = 6_000, h = await homes({}, slackMs)
    const { a: laptop, phone } = h.home, { a: owner, host, genesis } = h.other
    const more = [await h.home.signIn(ADA), await h.home.signIn(ADA)]
    /** Open a new device while the history stays unanswered: what it loads until it knows the signers. */
    const opened = async () => {
      await owner.sync()
      await new Promise(resolve => { setTimeout(resolve, slackMs + 1_000) })
      await host.vote()
      await owner.sync()
      expect((await owner.publishCheckpoint()).length).toBeGreaterThan(0)
      let bytes = 0, history = 0, voted = 0, votesBytes = 0
      let answer = () => {}
      const later = new Promise<void>(resolve => { answer = resolve })
      const metered = new Proxy(host, { get(target, name) {
        const value = Reflect.get(target, name, target) as unknown
        if (typeof value !== 'function') return value
        return (...args: unknown[]) => {
          const result = (value as (...a: unknown[]) => unknown).apply(target, args)
          if (!(result instanceof Promise)) return result
          // The history is read from the start; the authority's new entries from the checkpoint on
          const past = name === 'pullAfter' && args[1] === AUTHORITY_DOMAIN && args[2] === ''
          return result.then(async (x: unknown) => {
            // Of the votes only those from after the cut, and those the checkpoint names
            if (name === 'boot') {
              const { votes, bestCheckpoints } = x as BootResponse
              for (const [domain, those] of Object.entries(votes)) {
                const { throughMs, before = [] } = bestCheckpoints[domain]!, named = new Set(before.map(([, copy]) => copy))
                expect(those.filter(v => v.at <= throughMs && !named.has(v.copy))).toEqual([])
                voted += those.length
              }
              votesBytes += encodeLogValue(votes).length
            }
            const size = encodeLogValue(name === 'boot' ? { ...x as BootResponse, votes: {} } : x).length
            if (past) { await later; history += size } else if (name === 'boot' || name === 'getContent') bytes += size
            return x
          })
        }
      } })
      const app = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host: metered, store: new MemoryBytesStore(), syncIntervalMs: 0, checkpoints: { trust: 'admins', publishEvery: 0 } })
      await app.sync()
      expect(history).toBe(0)
      expect(app.session.authority!.latest().registers.imports.get('home')!.quorum).toEqual(h.signers())
      const until = bytes, registers = encodeLogValue([...app.session.authority!.latest().registers.imports]).length
      answer()
      await app.caughtUp()
      expect(app.session.wrongRoots).toEqual([])
      await app.close()
      return { until, history, registers, voted, votesBytes }
    }
    await laptop.updateViewSigners(viewName)
    await h.follow()
    const once = await opened()
    const changes = 8
    for (let i = 0; i < changes / 2; i++) {
      await laptop.updateViewSigners(viewName, { without: phone.publicKeyHex }); await h.follow()
      await laptop.updateViewSigners(viewName); await h.follow()
    }
    expect(h.signers().signers).toHaveLength(5)
    const often = await opened()
    // Beside the ids of the new entries, nothing grew: a step is some 30 KB
    expect(Math.abs(often.registers - once.registers)).toBeLessThan(16)
    expect(often.until - once.until).toBeLessThan(8_000)
    // The votes come on top, and only those of the last window. At worst each change was listed and closed by votes of its own, in both domains,
    // and each domain has one that names its state: 26 votes, 104 KB. Changes this close together share them: 11 votes, 42 KB
    const worst = 3 * changes + 2
    expect(often.voted).toBeLessThanOrEqual(worst)
    expect(often.until + often.votesBytes).toBeLessThan(once.until + 8_000 + worst * 4_000)
    // The history, read in the background once, holds every step
    expect(often.history - once.history).toBeLessThan(8 * 45_000)
    for (const app of more) await app.close()
    await h.close()
  }, 180_000)

  it('is taken in by a page far behind in several entries, and by a new one from the start', async () => {
    const h = await homes()
    await adasOnly(h.home)
    const { a: laptop, phone } = h.home
    for (let i = 0; i < 9; i++) {
      await laptop.updateViewSigners(viewName, { without: phone.publicKeyHex })
      await laptop.updateViewSigners(viewName)
    }
    await phone.publishDelegationView(list([ADA, 'admin']), { viewName })
    expect(await h.follow()).toEqual([ADA])
    expect(h.signers()?.authoritySeq).toBe(19)
    const fresh = await page()
    await fresh.a.importView({ alias: 'home', sourceHost: h.home.host, sourceLogId: h.home.genesis.logId, viewName })
    expect(fresh.a.session.authority!.latest().registers.imports.get('home')!.quorum).toEqual(h.signers())
    await fresh.close(); await h.close()
  }, 180_000)
})

describe('an imported list', () => {
  it('dated ahead of the page\'s time is refused, so the next true one still counts', async () => {
    const source = await page(), target = await page()
    const list = [{ accountId: BEN, role: 'writer' }] as const, viewName = 'home/delegation'
    await source.a.publishDelegationView(list, { viewName })
    await target.a.importView({ alias: 'home', sourceHost: source.host, sourceLogId: source.genesis.logId, viewName })
    const { authoritySeq } = target.a.session.authority!.latest().registers.imports.get('home')!.quorum
    const cut = signExportedViewCutQuorum([source.laptop], { logId: source.genesis.logId, domain: 'app', viewName, cutTimeMs: Date.now() + 365 * 86_400_000, viewRoot: delegationViewRoot(viewName, list), authoritySeq })
    const ahead = createAuthorityEntry({ logId: target.genesis.logId, author: target.laptop, authorTimeMs: Date.now(), assertions: [{ relation: 'import', alias: 'home', sourceLogId: source.genesis.logId, viewName, cut }] })
    expect(await handIn(target.host, target.genesis.logId, { domain: 'authority', ...ahead })).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED', reason: expect.stringContaining('dated ahead') as string })
    await source.a.publishDelegationView([...list, { accountId: ADA, role: 'admin' }], { viewName })
    const moved = await target.a.importView({ alias: 'home', sourceHost: source.host })
    expect(moved.cutTimeMs).toBeLessThanOrEqual(Date.now() + 60_000)
    await source.close(); await target.close()
  }, 180_000)
})
