/** The device that made a page is one of its person's devices: they remove it like the others. */
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { AUTHORITY_DOMAIN, signHostRequest, type AuthorityAssertion } from './datalog-authority.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService, type LogPrincipalIdentity } from './log-session.js'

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
